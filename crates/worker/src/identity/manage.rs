//! Owner identity document management, revocation, and scheduled purge.
use super::*;

pub async fn documents(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    let records=db.prepare("SELECT document_id,document_json,linked_at,valid_until,revoked FROM identity_document WHERE account_id=?1 ORDER BY linked_at DESC LIMIT 100").bind(&[js(&owner.account_id)])?.all().await?.results::<Value>()?;
    response(json!({"documents":records}))
}
pub async fn revoke(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    let root = issuer(&ctx)?
        .trim_end_matches("/identity/issuer")
        .to_string();
    if req.headers().get("origin")?.as_deref() != Some(&root) {
        return error(403, "invalid_origin");
    }
    let Some(id) = ctx.param("document").filter(|id| valid_id(id)) else {
        return error(404, "not_found");
    };
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    let r=db.prepare("UPDATE identity_document SET revoked=1,document_json='{}' WHERE document_id=?1 AND account_id=?2 AND revoked=0").bind(&[js(id),js(&owner.account_id)])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(404, "not_found");
    }
    response(json!({"revoked":true,"credential_max_remaining_lifetime":300}))
}

/// Owner can inspect/erase linked attributes even when new issuance is disabled.
pub async fn manage_get(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    let rows=db.prepare("SELECT document_id,document_json,revoked FROM identity_document WHERE account_id=?1 ORDER BY linked_at DESC LIMIT 100")
        .bind(&[js(&owner.account_id)])?.all().await?.results::<Value>()?;
    let release_management = claims::management(&ctx.env, &db, &owner).await?;
    let escape = crate::i18n::html_escape;
    let mut items = String::new();
    for row in rows {
        let id = row["document_id"]
            .as_str()
            .filter(|id| valid_id(id))
            .ok_or_else(server_error)?;
        if row["revoked"] == 1 {
            continue;
        }
        let document: VerifiedDocument =
            serde_json::from_str(row["document_json"].as_str().ok_or_else(server_error)?)
                .map_err(|_| server_error())?;
        let a = &document.attributes;
        let csrf = hash(&format!("{}:identity-erase:{id}", owner.secret_hash));
        let nationality = match a.nationality.as_deref() {
            Some(value) => format!("<dt>国籍</dt><dd>{}</dd>", escape(value)),
            None => String::new(),
        };
        items.push_str(&format!("<section><h2>{:?}</h2><dl><dt>氏名</dt><dd>{}</dd><dt>住所</dt><dd>{}</dd><dt>生年月日</dt><dd>{}</dd>{nationality}</dl><form method=post action=/identity/erase><input type=hidden name=document value='{id}'><input type=hidden name=csrf value='{csrf}'><button>紐付けを解除し属性を削除</button></form></section>",a.document_type,escape(&a.name),escape(&a.address),escape(&a.birth_date)));
        items.push_str(&release_management.controls(id)?);
    }
    if items.is_empty() {
        items = "<p>紐付けられた身分証はありません。</p>".into();
    }
    Response::builder().with_header("Cache-Control","no-store")?.with_header("Referrer-Policy","no-referrer")?.with_header("X-Content-Type-Options","nosniff")?.with_header("Content-Security-Policy","default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")?.from_html(format!("<!doctype html><html lang=ja><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>身分証の属性</title><main><h1>紐付けた身分証の属性</h1><p>アカウント: {}</p><p>解除後は再発行できません。すでに受け取った証明書は最長5分で失効します。</p>{items}</main></html>",escape(&owner.account_id)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EraseForm {
    document: String,
    csrf: String,
}
pub async fn manage_post(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    let root = issuer(&ctx)?
        .trim_end_matches("/identity/issuer")
        .to_string();
    if req.headers().get("origin")?.as_deref() != Some(&root) {
        return error(403, "invalid_origin");
    }
    let Some(body) = form::<EraseForm>(&mut req).await? else {
        return error(400, "invalid_request");
    };
    if !valid_id(&body.document) || !valid_id(&body.csrf) {
        return error(400, "invalid_request");
    }
    let db = ctx.env.d1("DB")?;
    let Some(owner) = owner(&req, &db).await? else {
        return error(401, "authentication_required");
    };
    use subtle::ConstantTimeEq;
    let expected = hash(&format!(
        "{}:identity-erase:{}",
        owner.secret_hash, body.document
    ));
    if !bool::from(expected.as_bytes().ct_eq(body.csrf.as_bytes())) {
        return error(403, "invalid_request");
    }
    let r=db.prepare("UPDATE identity_document SET revoked=1,document_json='{}' WHERE document_id=?1 AND account_id=?2 AND revoked=0")
        .bind(&[js(&body.document),js(&owner.account_id)])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(404, "not_found");
    }
    Ok(Response::builder()
        .with_status(303)
        .with_header("Cache-Control", "no-store")?
        .with_header("Location", "/identity")?
        .empty())
}

pub async fn purge(env: &worker::Env) -> worker::Result<()> {
    let db = env.d1("DB")?;
    // Rollout and rollback can temporarily leave issuance disabled or the migration absent.
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_transaction'").first::<Value>(None).await?.is_none() { return Ok(()); }
    db.prepare("DELETE FROM identity_transaction WHERE tx_id IN (SELECT tx_id FROM identity_transaction WHERE expires_at<=unixepoch() AND NOT EXISTS(SELECT 1 FROM identity_document d WHERE d.document_id=identity_transaction.tx_id) LIMIT 1000)").run().await?;
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_wallet_grant'").first::<Value>(None).await?.is_some() {
        db.prepare("DELETE FROM identity_wallet_grant WHERE grant_id IN (SELECT grant_id FROM identity_wallet_grant WHERE max(expires_at,coalesce(token_expires_at,0))<=unixepoch() LIMIT 1000)").run().await?;
    }
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_wallet_par'").first::<Value>(None).await?.is_some() {
        db.prepare("DELETE FROM identity_wallet_par WHERE request_hash IN (SELECT request_hash FROM identity_wallet_par WHERE expires_at<=unixepoch()-300 LIMIT 1000)").run().await?;
    }
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_passport_transaction'").first::<Value>(None).await?.is_some() {
        db.prepare("DELETE FROM identity_passport_transaction WHERE tx_id IN (SELECT tx_id FROM identity_passport_transaction WHERE expires_at<=unixepoch() LIMIT 1000)").run().await?;
    }
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_attester_challenge'").first::<Value>(None).await?.is_some() {
        db.prepare("DELETE FROM identity_attester_challenge WHERE challenge_hash IN (SELECT challenge_hash FROM identity_attester_challenge WHERE expires_at<=unixepoch() LIMIT 1000)").run().await?;
    }
    if db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type='table' AND name='identity_wallet_attestation_replay'").first::<Value>(None).await?.is_some() {
        db.prepare("DELETE FROM identity_wallet_attestation_replay WHERE replay_hash IN (SELECT replay_hash FROM identity_wallet_attestation_replay WHERE expires_at<=unixepoch() LIMIT 1000)").run().await?;
    }
    db.prepare("DELETE FROM identity_nonce WHERE nonce_hash IN (SELECT nonce_hash FROM identity_nonce WHERE expires_at<=unixepoch() LIMIT 1000)").run().await?;
    Ok(())
}
