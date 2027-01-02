//! Document intake, owner approval, and transaction polling endpoints.
use super::*;

pub(super) const LINK_ONLY_HOLDER: &str = r#"{"mode":"link_only"}"#;
pub(super) fn is_link_only(raw: &str) -> bool {
    raw == LINK_ONLY_HOLDER
}
pub(super) fn link_completion_url(ctx: &RouteContext<()>) -> worker::Result<Option<String>> {
    let Ok(raw) = ctx.env.var("IDENTITY_LINK_COMPLETION_URL") else {
        return Ok(None);
    };
    let root = issuer(ctx)?
        .trim_end_matches("/identity/issuer")
        .to_string();
    mikaki_identity::verified_claims::validate_link_completion_url(&raw.to_string(), &root)
        .map(Some)
        .map_err(|_| server_error())
}
pub(super) fn link_complete_response(
    message: &str,
    completion_url: Option<&str>,
) -> worker::Result<Response> {
    let escape = crate::i18n::html_escape;
    let app_link = match completion_url {
        Some(url) => format!(
            "<p><a href='{}' rel='noopener noreferrer'>アプリに戻る</a></p>",
            escape(url)
        ),
        None => String::new(),
    };
    Response::builder()
        .with_header("Cache-Control", "no-store")?
        .with_header("Referrer-Policy", "no-referrer")?
        .with_header("X-Content-Type-Options", "nosniff")?
        .with_header(
            "Content-Security-Policy",
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )?
        .from_html(format!(
            "<!doctype html><html lang=ja><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>紐付け完了</title><main><p>{}</p>{app_link}<p><a href=/identity>紐付けた属性を確認</a></p></main></html>",
            escape(message),
        ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intake {
    evidence: Evidence,
    holder_jwk: Option<PublicJwk>,
    holder_jwks: Option<Vec<PublicJwk>>,
    credential_configuration_id: Option<String>,
    #[serde(default)]
    mode: Option<String>,
}
pub async fn intake(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    let Ok((trust, policy_hash)) = policy(&ctx) else {
        return error(503, "issuer_unavailable");
    };
    if signing(&ctx).is_err() {
        return error(503, "issuer_unavailable");
    }
    if !limited(&req, &ctx, "intake").await? {
        return error(429, "slow_down");
    }
    let Some(body) = json_body::<Intake>(&mut req, 48 * 1024).await? else {
        return error(400, "invalid_request");
    };
    let link_only = match (
        body.mode.as_deref(),
        body.holder_jwk.as_ref(),
        body.holder_jwks.as_ref(),
        body.credential_configuration_id.as_ref(),
    ) {
        (Some("link_only"), None, None, None) => true,
        (Some(_), _, _, _) => return error(400, "invalid_request"),
        (None, _, _, _) => false,
    };
    if link_only {
        let Ok(document) = verify(&body.evidence, &trust, now()?) else {
            return error(422, "document_verification_failed");
        };
        let tx = random()?;
        let db = ctx.env.d1("DB")?;
        db.prepare("DELETE FROM identity_transaction WHERE expires_at<=unixepoch() AND NOT EXISTS(SELECT 1 FROM identity_document d WHERE d.document_id=identity_transaction.tx_id)").run().await?;
        db.prepare("DELETE FROM identity_nonce WHERE expires_at<=unixepoch()")
            .run()
            .await?;
        let result=db.prepare("INSERT INTO identity_transaction(tx_id,poll_hash,holder_json,document_json,policy_hash,created_at,expires_at,state) SELECT ?1,?1,?2,?3,?4,unixepoch(),unixepoch()+600,'pending' WHERE (SELECT count(*) FROM identity_transaction WHERE state='pending' AND expires_at>unixepoch())<10000")
            .bind(&[js(&tx),js(LINK_ONLY_HOLDER),js(&serde_json::to_string(&document)?),js(&policy_hash)])?.run().await?;
        if result.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
            return error(429, "slow_down");
        }
        let root = issuer(&ctx)?
            .trim_end_matches("/identity/issuer")
            .to_string();
        return response(
            json!({"transaction_id":tx,"mode":"link_only","approval_url":format!("{root}/identity/approve?tx={tx}"),"expires_in":600}),
        );
    }
    let (holder_json, holders) = match (
        body.holder_jwk,
        body.holder_jwks,
        body.credential_configuration_id,
    ) {
        (Some(key), None, None) if key.verifying_key().is_ok() => {
            (serde_json::to_string(&key)?, vec![key])
        }
        (None, Some(keys), Some(configuration)) if age_batch_enabled(&ctx)? => {
            if configuration == mdoc::CONFIGURATION && mdoc_certificate(&ctx)?.is_none() {
                return error(400, "unknown_credential_configuration");
            }
            let grant = match mikaki_identity::age_batch::Grant::new(
                keys,
                configuration,
                &claim_profile(&ctx)?,
            ) {
                Ok(g) => g,
                Err(_) => return error(400, "invalid_age_batch"),
            };
            (serde_json::to_string(&grant)?, grant.holder_jwks)
        }
        _ => return error(400, "invalid_key"),
    };
    let Ok(document) = verify(&body.evidence, &trust, now()?) else {
        return error(422, "document_verification_failed");
    };
    let tx = random()?;
    let secret = random()?;
    let db = ctx.env.d1("DB")?;
    // Remove abandoned transactions/expired nonces. Linked documents have their own retention API.
    db.prepare("DELETE FROM identity_transaction WHERE expires_at<=unixepoch() AND NOT EXISTS(SELECT 1 FROM identity_document d WHERE d.document_id=identity_transaction.tx_id)").run().await?;
    db.prepare("DELETE FROM identity_nonce WHERE expires_at<=unixepoch()")
        .run()
        .await?;
    let result=db.prepare("INSERT INTO identity_transaction(tx_id,poll_hash,holder_json,document_json,policy_hash,created_at,expires_at,state) SELECT ?1,?2,?3,?4,?5,unixepoch(),unixepoch()+600,'pending' WHERE (SELECT count(*) FROM identity_transaction WHERE state='pending' AND expires_at>unixepoch())<10000")
        .bind(&[js(&tx),js(&hash(&secret)),js(&holder_json),js(&serde_json::to_string(&document)?),js(&policy_hash)])?.run().await?;
    if result.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(429, "slow_down");
    }
    let root = issuer(&ctx)?
        .trim_end_matches("/identity/issuer")
        .to_string();
    response(
        json!({"transaction_id":tx,"poll_secret":secret,"approval_url":format!("{root}/identity/approve?tx={tx}"),"holder_thumbprint":holders[0].thumbprint().map_err(|_|server_error())?,"holder_thumbprints":holders.iter().map(PublicJwk::thumbprint).collect::<Result<Vec<_>,_>>().map_err(|_|server_error())?,"credential_count":holders.len(),"expires_in":600}),
    )
}
#[derive(Deserialize)]
pub(super) struct Row {
    pub(super) tx_id: String,
    pub(super) holder_json: String,
    pub(super) document_json: String,
    pub(super) policy_hash: String,
    pub(super) state: String,
    #[serde(default)]
    pub(super) document_id: Option<String>,
    #[serde(default)]
    pub(super) client_id: Option<String>,
    #[serde(default)]
    pub(super) dpop_jkt: Option<String>,
    #[serde(default)]
    pub(super) issuance_count: usize,
    #[serde(default)]
    pub(super) client_binding: Option<String>,
}
pub(super) const COLUMNS: &str =
    "tx_id,holder_json,document_json,policy_hash,state,account_id,epoch";
fn query_tx(req: &Request) -> worker::Result<Option<String>> {
    let url = req.url()?;
    let pairs = url.query_pairs().collect::<Vec<_>>();
    Ok(match pairs.as_slice() {
        [(key, value)] if key == "tx" && valid_id(value) => Some(value.to_string()),
        _ => None,
    })
}
pub async fn approve_get(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    let Some(tx) = query_tx(&req)? else {
        return error(404, "not_found");
    };
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    let csrf = random()?;
    let r=db.prepare("UPDATE identity_transaction SET account_id=?1,epoch=(SELECT epoch FROM account_security WHERE account_id=?1),session_hash=?2,csrf_hash=?3 WHERE tx_id=?4 AND state='pending' AND expires_at>unixepoch() AND (session_hash IS NULL OR session_hash=?2)")
        .bind(&[js(&owner.account_id),js(&owner.secret_hash),js(&hash(&csrf)),js(&tx)])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(404, "not_found");
    }
    let row = db
        .prepare(format!(
            "SELECT {COLUMNS} FROM identity_transaction WHERE tx_id=?1 AND session_hash=?2"
        ))
        .bind(&[js(&tx), js(&owner.secret_hash)])?
        .first::<Row>(None)
        .await?
        .ok_or_else(server_error)?;
    let document: VerifiedDocument =
        serde_json::from_str(&row.document_json).map_err(|_| server_error())?;
    let a = &document.attributes;
    let escape = crate::i18n::html_escape;
    let html = if is_link_only(&row.holder_json) {
        format!(
            "<!doctype html><html lang=ja><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>身分証の紐付け</title><main><h1>このアカウントに身分証の属性を紐付けます</h1><p>発行者の署名を検証しました。カードの現在の所持、顔の一致、現在の免許状態は確認していません。免許証は交付時の記載情報を対象とし、署名の対象外である変更記録を含めません。Walletへの証明書発行は行いません。</p><dl><dt>アカウント</dt><dd>{}</dd><dt>氏名</dt><dd>{}</dd><dt>住所</dt><dd>{}</dd><dt>生年月日</dt><dd>{}</dd><dt>カード種別</dt><dd>{:?}</dd></dl><p>本籍・写真・暗証番号・個人番号は保存しません。属性は削除するまで保存され、再発行には24時間以内の読取が必要です。</p><form method=post action=/identity/approve><input type=hidden name=tx value='{}'><input type=hidden name=csrf value='{}'><button name=decision value=link>属性をアカウントに紐付ける</button><button name=decision value=deny>拒否</button></form></main></html>",
            escape(&owner.account_id),
            escape(&a.name),
            escape(&a.address),
            escape(&a.birth_date),
            a.document_type,
            tx,
            csrf
        )
    } else {
        let (holders, batch) = intake_holders(&row.holder_json)?;
        let issuance_notice = if let Some(batch) = &batch {
            if !age_batch_enabled(&ctx)? || batch.claims_json != claim_profile(&ctx)?.to_json() {
                return error(403, "document_revalidation_required");
            }
            let format = if batch.credential_configuration_id == mdoc::CONFIGURATION {
                "mdoc"
            } else {
                "SD-JWT"
            };
            let profile = batch.validate().map_err(|_| server_error())?;
            let claims = profile
                .metadata(None)
                .as_array()
                .ok_or_else(server_error)?
                .iter()
                .filter_map(|c| c["display"][0]["name"].as_str())
                .collect::<Vec<_>>()
                .join("、");
            format!(
                "年齢専用の証明書を{}件、形式{}、属性{}で発行します。各証明書には別の端末鍵を使い、この承認で一度だけまとめて受け取れます。",
                holders.len(),
                format,
                claims
            )
        } else {
            "証明書を1件発行します。".into()
        };
        let thumbprints = holders
            .iter()
            .map(PublicJwk::thumbprint)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| server_error())?
            .join(", ");
        format!(
            "<!doctype html><html lang=ja><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>身分証の紐付け</title><main><h1>このアカウントに身分証の属性を紐付けます</h1><p>発行者の署名を検証しました。カードの現在の所持、顔の一致、現在の免許状態は確認していません。免許証は交付時の記載情報を対象とし、署名の対象外である変更記録を含めません。政府発行の証明書ではなく、Mikakiの属性証明書をこの端末の鍵に発行します。</p><p>端末に表示された鍵の識別子と一致することを確認してください。</p><dl><dt>アカウント</dt><dd>{}</dd><dt>氏名</dt><dd>{}</dd><dt>住所</dt><dd>{}</dd><dt>生年月日</dt><dd>{}</dd><dt>カード種別</dt><dd>{:?}</dd><dt>端末鍵</dt><dd>{}</dd></dl><p>本籍・写真・暗証番号・個人番号は保存しません。属性は削除するまで保存され、再発行には24時間以内の読取が必要です。今回の証明書は最長5分で失効します。</p><p>{}</p><form method=post action=/identity/approve><input type=hidden name=tx value='{}'><input type=hidden name=csrf value='{}'><button name=decision value=approve>紐付けとこの端末への発行を許可</button><button name=decision value=link>属性のみ紐付ける</button><button name=decision value=deny>拒否</button></form></main></html>",
            escape(&owner.account_id),
            escape(&a.name),
            escape(&a.address),
            escape(&a.birth_date),
            a.document_type,
            escape(&thumbprints),
            escape(&issuance_notice),
            tx,
            csrf
        )
    };
    Response::builder()
        .with_header("Cache-Control", "no-store")?
        .with_header("Referrer-Policy", "no-referrer")?
        .with_header("X-Content-Type-Options", "nosniff")?
        .with_header(
            "Content-Security-Policy",
            "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        )?
        .from_html(html)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    tx: String,
    csrf: String,
    decision: String,
}
pub(super) async fn form<T: serde::de::DeserializeOwned>(
    req: &mut Request,
) -> worker::Result<Option<T>> {
    if !req.headers().get("content-type")?.is_some_and(|s| {
        s.split(';').next().is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    }) {
        return Ok(None);
    }
    let body = Zeroizing::new(read_bounded_body(req, 4096).await?);
    let Ok(pairs) = serde_urlencoded::from_bytes::<Vec<(String, String)>>(body.as_bytes()) else {
        return Ok(None);
    };
    let mut names = std::collections::HashSet::new();
    if !pairs.iter().all(|(name, _)| names.insert(name)) {
        return Ok(None);
    }
    Ok(serde_urlencoded::from_bytes(body.as_bytes()).ok())
}
pub async fn approve_post(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    let root = issuer(&ctx)?
        .trim_end_matches("/identity/issuer")
        .to_string();
    if req.headers().get("origin")?.as_deref() != Some(&root) {
        return error(403, "invalid_origin");
    }
    let Some(body) = form::<Approval>(&mut req).await? else {
        return error(400, "invalid_request");
    };
    if !valid_id(&body.tx)
        || !valid_id(&body.csrf)
        || !matches!(body.decision.as_str(), "approve" | "link" | "deny")
    {
        return error(400, "invalid_request");
    }
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    let state = if body.decision != "deny" {
        "approved"
    } else {
        "denied"
    };
    let Ok((_, policy_hash)) = policy(&ctx) else {
        return error(503, "issuer_unavailable");
    };
    let Some(snapshot) = db
        .prepare("SELECT holder_json FROM identity_transaction WHERE tx_id=?1")
        .bind(&[js(&body.tx)])?
        .first::<Value>(None)
        .await?
    else {
        return error(409, "transaction_unavailable");
    };
    let holder_json = snapshot["holder_json"].as_str().ok_or_else(server_error)?;
    if is_link_only(holder_json) {
        if body.decision == "approve" {
            return error(400, "invalid_request");
        }
    } else {
        let (_, batch) = intake_holders(holder_json)?;
        if batch.as_ref().is_some_and(|b| {
            b.claims_json != claim_profile(&ctx).map(|p| p.to_json()).unwrap_or_default()
        }) || (batch.is_some() && !age_batch_enabled(&ctx)?)
        {
            return error(403, "document_revalidation_required");
        }
    }
    let completion = if body.decision == "link" {
        let Ok(url) = link_completion_url(&ctx) else {
            return error(503, "issuer_unavailable");
        };
        url
    } else {
        None
    };
    let r=db.prepare("UPDATE identity_transaction SET state=?1,csrf_hash=NULL,poll_hash=CASE WHEN ?7='link' THEN tx_id ELSE poll_hash END WHERE tx_id=?2 AND csrf_hash=?3 AND session_hash=?4 AND account_id=?5 AND state='pending' AND expires_at>unixepoch() AND policy_hash=?6 AND holder_json=?8")
        .bind(&[js(state),js(&body.tx),js(&hash(&body.csrf)),js(&owner.secret_hash),js(&owner.account_id),js(&policy_hash),js(&body.decision),js(holder_json)])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(409, "transaction_unavailable");
    }
    if body.decision == "link" {
        return link_complete_response(
            "属性をアカウントに紐付けました。証明書の受領は、利用するwalletから開始して別途承認してください。",
            completion.as_deref(),
        );
    }
    Response::builder().with_header("Cache-Control","no-store")?.from_html("<!doctype html><html lang=ja><meta charset=utf-8><title>操作完了</title><p>操作が完了しました。Mikakiアプリに戻って受取操作を続けてください。</p></html>")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Poll {
    pub(super) transaction_id: String,
    pub(super) poll_secret: String,
}
pub async fn poll(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    if !limited(&req, &ctx, "poll").await? {
        return error(429, "slow_down");
    }
    let Some(body) = json_body::<Poll>(&mut req, 4096).await? else {
        return error(400, "invalid_request");
    };
    if !valid_id(&body.transaction_id) || !valid_id(&body.poll_secret) {
        return error(400, "invalid_request");
    }
    let db = ctx.env.d1("DB")?;
    let row=db.prepare(format!("SELECT {COLUMNS} FROM identity_transaction WHERE tx_id=?1 AND poll_hash=?2 AND expires_at>unixepoch()"))
        .bind(&[js(&body.transaction_id),js(&hash(&body.poll_secret))])?.first::<Row>(None).await?;
    let Some(row) = row else {
        return error(404, "transaction_unavailable");
    };
    if is_link_only(&row.holder_json) {
        return error(404, "transaction_unavailable");
    }
    if row.state == "pending" {
        return response(json!({"state":"pending","interval":3}));
    }
    if row.state == "denied" {
        return error(403, "access_denied");
    }
    if row.state != "approved" {
        return error(409, "transaction_consumed");
    }
    let code = random()?;
    let r=db.prepare("UPDATE identity_transaction SET state='offered',offer_hash=?1,expires_at=unixepoch()+90 WHERE tx_id=?2 AND poll_hash=?3 AND state='approved' AND expires_at>unixepoch()")
        .bind(&[js(&hash(&code)),js(&body.transaction_id),js(&hash(&body.poll_secret))])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(409, "transaction_consumed");
    }
    let mut configurations = vec![issuance::CONFIGURATION];
    if mdoc_certificate(&ctx)?.is_some() {
        configurations.push(mdoc::CONFIGURATION);
    }
    response(
        json!({"state":"approved","credential_offer":{"credential_issuer":issuer(&ctx)?,"credential_configuration_ids":configurations,"grants":{"urn:ietf:params:oauth:grant-type:pre-authorized_code":{"pre-authorized_code":code}}}}),
    )
}
