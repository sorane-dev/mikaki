//! Authorization code context loading, replay revocation, and atomic code exchange commit.
use super::*;

/// before signing. The commit step must repeat the conditional predicates.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn load_authorization_code_context(
    db: &worker::d1::D1Database,
    input: &AuthenticatedTokenRequest,
    signer: &WorkerTokenSigner,
    fapi: bool,
    access_client: Option<&str>,
    dpop_proof: Option<&mikaki_oidc::VerifiedDpopProof>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<AuthorizationCodeContext> {
    use wasm_bindgen::JsValue;

    let exchange = input.exchange();
    let values = [
        JsValue::from_str(input.client_id()),
        JsValue::from_str(exchange.code_digest()),
        JsValue::from_str(exchange.redirect_uri()),
        JsValue::from_str(exchange.pkce_challenge()),
        JsValue::from_str(&input.client_revision.to_string()),
        JsValue::from_str(&input.credential_id),
        JsValue::from_str(&input.credential_revision.to_string()),
        JsValue::from_str(input.method),
        JsValue::from_str(&input.endpoint),
        JsValue::from_str(input.reservation_id()),
        JsValue::from_str(&input.retain_until.to_string()),
        JsValue::from_str(signer.kid()),
        JsValue::from_str(signer.algorithm()),
        JsValue::from_f64(if fapi { 1.0 } else { 0.0 }),
    ];
    let row = db
        .prepare(
            "SELECT ac.client_id, cs.account_id, ac.dpop_jkt, cs.sid, v.sub, cc.nonce, cc.scope, sx.auth_time, \
             EXISTS(SELECT 1 FROM authorization_email_scope es WHERE es.code_hash=ac.code_hash) AS email_requested, \
             CASE WHEN EXISTS(SELECT 1 FROM authorization_email_scope es WHERE es.code_hash=ac.code_hash) THEN (SELECT er.email FROM eligible_verified_email_release er WHERE er.account_id=cs.account_id AND er.client_id=ac.client_id) ELSE NULL END AS verified_email, \
             CASE WHEN EXISTS(SELECT 1 FROM authorization_email_scope es WHERE es.code_hash=ac.code_hash) THEN (SELECT er.email_revision FROM eligible_verified_email_release er WHERE er.account_id=cs.account_id AND er.client_id=ac.client_id) ELSE NULL END AS email_revision, \
             CASE WHEN EXISTS(SELECT 1 FROM authorization_email_scope es WHERE es.code_hash=ac.code_hash) THEN (SELECT er.release_revision FROM eligible_verified_email_release er WHERE er.account_id=cs.account_id AND er.client_id=ac.client_id) ELSE NULL END AS email_release_revision, \
             v.expires_at AS parent_expires_at, sk.generation AS signing_generation, \
             sk.algorithm AS signing_algorithm, \
             sk.public_jwk AS public_jwk \
             FROM authorization_code ac \
             JOIN eligible_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
             JOIN client_session cs ON cs.client_id=ac.client_id AND cs.sid=ac.sid \
             JOIN sso_context sx ON sx.sso_id=cs.sso_id \
             JOIN code_context cc ON cc.code_hash=ac.code_hash \
             JOIN client c ON c.client_id=ac.client_id \
             JOIN client_auth_use au ON au.client_id=c.client_id \
             JOIN signing_key sk ON sk.kid=?12 \
             WHERE c.client_id=?1 AND c.active=1 AND c.revision=?5 \
             AND ac.code_hash=?2 AND ac.client_id=?1 AND ac.client_revision=?5 AND ac.consumed_by IS NULL \
             AND (?14=0 OR EXISTS (SELECT 1 FROM par_request p \
               WHERE p.consumed_by=ac.code_hash AND p.client_id=ac.client_id)) \
             AND (CASE WHEN ac.redirect_uri_actual='' THEN ac.redirect_uri ELSE ac.redirect_uri_actual END)=?3 \
             AND ac.pkce_challenge=?4 \
             AND ac.expires_at > CAST(strftime('%s','now') AS INTEGER) \
             AND c.auth_method=?8 \
             AND au.method=?8 AND au.credential_id=?6 AND au.client_revision=?5 \
             AND au.credential_revision=?7 AND au.endpoint=?9 AND au.accepted_by=?10 \
             AND au.retain_until=?11 AND au.retain_until > CAST(strftime('%s','now') AS INTEGER) \
             AND ((?8='private_key_jwt' AND EXISTS (SELECT 1 FROM client_key ck WHERE ck.client_id=c.client_id \
               AND ck.kid=?6 AND ck.revision=?7 AND ck.active=1)) \
               OR (?8 IN ('client_secret_basic','client_secret_post') AND EXISTS (SELECT 1 FROM client_secret s \
               WHERE s.client_id=c.client_id AND s.revision=?7 AND s.active=1)) \
               OR (?8='none' AND c.client_type='native' AND ?6='' AND CAST(?7 AS INTEGER)=0)) \
             AND sk.active=1 AND sk.algorithm=?13 LIMIT 1",
        )
        .bind(&values)?
        .first::<AuthorizationCodeContextRow>(None)
        .await?;
    let Some(row) = row else {
        revoke_reused_code(db, input, dpop_proof, random).await?;
        return Err(worker::Error::RustError("invalid_grant".into()));
    };
    if row.client_id != input.client_id() || !signer.matches_public_jwk(&row.public_jwk) {
        return Err(worker::Error::RustError("server_error".into()));
    }
    let auth_time = u64::try_from(row.auth_time)
        .map_err(|_| worker::Error::RustError("invalid_grant".into()))?;
    let parent_expires_at = u64::try_from(row.parent_expires_at)
        .map_err(|_| worker::Error::RustError("invalid_grant".into()))?;
    let signing_generation = u64::try_from(row.signing_generation)
        .map_err(|_| worker::Error::RustError("invalid_grant".into()))?;
    let base_scope = match row.scope.as_str() {
        "openid" => "openid",
        "openid profile" | "profile openid" => "openid profile",
        "openid email profile" if access_client == Some(row.client_id.as_str()) => {
            "openid email profile"
        }
        _ => return Err(worker::Error::RustError("invalid_grant".into())),
    };
    let scope = match (base_scope, row.email_requested) {
        ("openid", 0) => "openid",
        ("openid profile", 0) => "openid profile",
        ("openid", 1) => "openid email",
        ("openid profile", 1) => "openid profile email",
        ("openid email profile", 0) => "openid email profile",
        _ => return Err(worker::Error::RustError("invalid_grant".into())),
    };
    #[derive(Deserialize)]
    struct EmailBinding {
        email: String,
        revision: i64,
    }
    let binding = if scope == "openid email profile" {
        Some(db.prepare("SELECT email,revision FROM access_email_binding WHERE client_id=?1 AND account_id=?2 AND active=1")
            .bind(&[JsValue::from_str(&row.client_id), JsValue::from_str(&row.account_id)])?
            .first::<EmailBinding>(None).await?
            .ok_or_else(|| worker::Error::RustError("invalid_grant".into()))?)
    } else {
        None
    };
    if binding.is_some() && row.verified_email.is_some() {
        return Err(worker::Error::RustError("invalid_grant".into()));
    }
    if input.requested_resource.is_some() {
        return Err(worker::Error::RustError("invalid_target".into()));
    }
    Ok(AuthorizationCodeContext {
        client_id: row.client_id,
        account_id: row.account_id,
        access_email: binding.as_ref().map(|binding| binding.email.clone()),
        access_email_revision: binding.map(|binding| binding.revision),
        dpop_jkt: row.dpop_jkt,
        sid: row.sid,
        sub: row.sub,
        nonce: row.nonce,
        scope,
        base_scope,
        verified_email: row.verified_email,
        email_revision: row.email_revision,
        email_release_revision: row.email_release_revision,
        auth_time,
        parent_expires_at,
        signing_kid: signer.kid().to_owned(),
        signing_algorithm: row.signing_algorithm,
        signing_generation,
        public_jwk: row.public_jwk,
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn revoke_reused_code(
    db: &worker::d1::D1Database,
    input: &AuthenticatedTokenRequest,
    dpop_proof: Option<&mikaki_oidc::VerifiedDpopProof>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<()> {
    use wasm_bindgen::JsValue;

    let exchange = input.exchange();
    let mut operation = [0u8; 32];
    random
        .fill(&mut operation)
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let operation_id = URL_SAFE_NO_PAD.encode(operation);
    let values = [
        JsValue::from_str(exchange.code_digest()),
        JsValue::from_str(input.client_id()),
        JsValue::from_str(exchange.redirect_uri()),
        JsValue::from_str(exchange.pkce_challenge()),
        JsValue::from_str(&input.client_revision.to_string()),
        JsValue::from_str(&input.credential_id),
        JsValue::from_str(&input.credential_revision.to_string()),
        JsValue::from_str(input.method),
        JsValue::from_str(&input.endpoint),
        JsValue::from_str(input.reservation_id()),
        JsValue::from_str(&input.retain_until.to_string()),
        JsValue::from_str(&operation_id),
        dpop_proof.map_or(JsValue::NULL, |proof| JsValue::from_str(proof.thumbprint())),
    ];
    db.batch(vec![
        db.prepare(
            "UPDATE token_issue SET revoked=1 WHERE code_hash=?1 AND revoked=0 \
             AND (dpop_jkt IS NULL OR dpop_jkt=?13) \
             AND EXISTS (SELECT 1 FROM authorization_code ac \
               JOIN client c ON c.client_id=ac.client_id \
               JOIN client_auth_use au ON au.client_id=c.client_id \
               WHERE ac.code_hash=?1 AND ac.client_id=?2 \
                 AND (CASE WHEN ac.redirect_uri_actual='' THEN ac.redirect_uri ELSE ac.redirect_uri_actual END)=?3 \
                 AND ac.pkce_challenge=?4 AND ac.consumed_by IS NOT NULL \
                 AND ac.client_revision=c.revision \
                 AND c.active=1 AND c.revision=?5 AND c.auth_method=?8 \
                 AND au.method=?8 AND au.credential_id=?6 AND au.credential_revision=?7 \
                 AND au.client_revision=?5 AND au.endpoint=?9 AND au.accepted_by=?10 \
                 AND ((?8='private_key_jwt' AND EXISTS (SELECT 1 FROM client_key ck WHERE ck.client_id=c.client_id \
                   AND ck.kid=?6 AND ck.revision=?7 AND ck.active=1)) \
                   OR (?8 IN ('client_secret_basic','client_secret_post') AND EXISTS (SELECT 1 FROM client_secret s \
                   WHERE s.client_id=c.client_id AND s.revision=?7 AND s.active=1)) \
                   OR (?8='none' AND c.client_type='native' AND ?6='' AND CAST(?7 AS INTEGER)=0)) \
                 AND au.retain_until=?11 AND au.retain_until > CAST(strftime('%s','now') AS INTEGER))",
        )
        .bind(&values)?,
        db.prepare(
            "INSERT INTO atomic_guard(operation_id,passed) VALUES(?12,CASE WHEN NOT EXISTS ( \
             SELECT 1 FROM token_issue ti \
             JOIN authorization_code ac ON ac.code_hash=ti.code_hash \
             JOIN client c ON c.client_id=ac.client_id \
             JOIN client_auth_use au ON au.client_id=c.client_id \
             WHERE ti.code_hash=?1 AND ti.revoked=0 AND ac.client_id=?2 \
               AND (ti.dpop_jkt IS NULL OR ti.dpop_jkt=?13) \
               AND ac.client_revision=c.revision \
               AND (CASE WHEN ac.redirect_uri_actual='' THEN ac.redirect_uri ELSE ac.redirect_uri_actual END)=?3 \
               AND ac.pkce_challenge=?4 \
               AND ac.consumed_by IS NOT NULL AND c.active=1 AND c.revision=?5 AND c.auth_method=?8 \
               AND au.method=?8 AND au.credential_id=?6 AND au.credential_revision=?7 \
               AND au.client_revision=?5 AND au.endpoint=?9 AND au.accepted_by=?10 \
               AND ((?8='private_key_jwt' AND EXISTS (SELECT 1 FROM client_key ck WHERE ck.client_id=c.client_id \
                 AND ck.kid=?6 AND ck.revision=?7 AND ck.active=1)) \
                 OR (?8 IN ('client_secret_basic','client_secret_post') AND EXISTS (SELECT 1 FROM client_secret s \
                 WHERE s.client_id=c.client_id AND s.revision=?7 AND s.active=1)) \
                 OR (?8='none' AND c.client_type='native' AND ?6='' AND CAST(?7 AS INTEGER)=0)) \
               AND au.retain_until=?11 AND au.retain_until > CAST(strftime('%s','now') AS INTEGER) \
             ) THEN 1 ELSE 0 END)",
        )
        .bind(&values)?,
        db.prepare("DELETE FROM atomic_guard WHERE operation_id=?12").bind(&values[..12])?,
    ])
    .await?;
    Ok(())
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct CodeExchangeCommit<'a> {
    pub input: &'a AuthenticatedTokenRequest,
    pub context: &'a AuthorizationCodeContext,
    pub signer: &'a WorkerTokenSigner,
    pub issuer: &'a str,
    pub now: u64,
    pub access_ttl_seconds: u64,
    pub id_token_ttl_seconds: u64,
    pub response_bytes: usize,
    pub dpop_proof: Option<(&'a mikaki_oidc::VerifiedDpopProof, &'a str)>,
    pub fapi: bool,
}

/// Sign the response first, then consume the code and persist the opaque token
/// in a single D1 batch guarded by all authorization and key revisions.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn commit_authorization_code_exchange(
    db: &worker::d1::D1Database,
    commit: CodeExchangeCommit<'_>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<TokenEndpointSuccess> {
    use wasm_bindgen::JsValue;

    let CodeExchangeCommit {
        input,
        context,
        signer,
        issuer,
        now,
        access_ttl_seconds,
        id_token_ttl_seconds,
        response_bytes,
        dpop_proof,
        fapi,
    } = commit;

    if context.client_id() != input.client_id()
        || context.signing_kid() != signer.kid()
        || context.signing_algorithm != signer.algorithm()
        || context
            .dpop_jkt
            .as_deref()
            .is_some_and(|jkt| dpop_proof.is_none_or(|(proof, _)| proof.thumbprint() != jkt))
        || now > i64::MAX as u64
    {
        return Err(worker::Error::RustError("invalid_grant".into()));
    }
    let access_expires_at = now
        .checked_add(access_ttl_seconds)
        .ok_or_else(|| worker::Error::RustError("invalid_grant".into()))?
        .min(context.parent_expires_at());
    let id_token_expires_at = now
        .checked_add(id_token_ttl_seconds)
        .ok_or_else(|| worker::Error::RustError("invalid_grant".into()))?
        .min(context.parent_expires_at());
    if access_expires_at <= now || id_token_expires_at <= now {
        return Err(worker::Error::RustError("invalid_grant".into()));
    }
    let id_token = signer
        .sign_id_token(&mikaki_oidc::IdTokenPayload {
            issuer,
            subject: context.subject(),
            audience: context.client_id(),
            sid: context.sid(),
            nonce: context.nonce(),
            auth_time: context.auth_time(),
            issued_at: now,
            expires_at: id_token_expires_at,
            verified_email: context
                .access_email
                .as_deref()
                .or(context.verified_email.as_deref()),
        })
        .await?;

    let mut access_secret = [0u8; 32];
    random
        .fill(&mut access_secret)
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let access_token = URL_SAFE_NO_PAD.encode(access_secret);
    let access_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(access_token.as_bytes()));
    access_secret.fill(0);
    let mut operation = [0u8; 32];
    random
        .fill(&mut operation)
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let operation_id = URL_SAFE_NO_PAD.encode(operation);
    let response = TokenEndpointSuccess {
        access_token,
        token_type: if dpop_proof.is_some() {
            "DPoP"
        } else {
            "Bearer"
        },
        expires_in: access_expires_at - now,
        scope: context.scope,
        id_token,
    };
    let id_token_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(response.id_token.as_bytes()));
    if serde_json::to_vec(&response)
        .map_err(worker::Error::from)?
        .len()
        > response_bytes
    {
        return Err(worker::Error::RustError("server_error".into()));
    }

    let exchange = input.exchange();
    let values = [
        JsValue::from_str(exchange.code_digest()),
        JsValue::from_str(input.client_id()),
        JsValue::from_str(exchange.redirect_uri()),
        JsValue::from_str(exchange.pkce_challenge()),
        JsValue::from_str(&input.client_revision.to_string()),
        JsValue::from_str(&input.credential_id),
        JsValue::from_str(&input.credential_revision.to_string()),
        JsValue::from_str(input.method),
        JsValue::from_str(&input.endpoint),
        JsValue::from_str(input.reservation_id()),
        JsValue::from_str(&input.retain_until.to_string()),
        JsValue::from_str(context.signing_kid()),
        JsValue::from_str(&context.signing_generation().to_string()),
        JsValue::from_str(context.sid()),
        JsValue::from_str(context.subject()),
        context
            .nonce()
            .map(JsValue::from_str)
            .unwrap_or(JsValue::NULL),
        JsValue::from_str(&context.auth_time().to_string()),
        JsValue::from_str(&context.parent_expires_at().to_string()),
        JsValue::from_str(&operation_id),
        JsValue::from_str(&access_expires_at.to_string()),
        JsValue::from_str(&id_token_expires_at.to_string()),
        JsValue::from_str(&access_hash),
        JsValue::from_str(&context.public_jwk),
        JsValue::from_str(&context.signing_algorithm),
        dpop_proof
            .map(|(proof, _)| JsValue::from_str(proof.thumbprint()))
            .unwrap_or(JsValue::NULL),
        dpop_proof
            .map(|(proof, _)| JsValue::from_str(proof.jti_hash()))
            .unwrap_or(JsValue::NULL),
        dpop_proof
            .map(|(_, receipt)| JsValue::from_str(receipt))
            .unwrap_or(JsValue::NULL),
        JsValue::from_f64(if fapi { 1.0 } else { 0.0 }),
        JsValue::from_str(context.base_scope),
        context
            .verified_email
            .as_deref()
            .map(JsValue::from_str)
            .unwrap_or(JsValue::NULL),
        JsValue::from_f64(
            if context.access_email.is_none() && context.scope.split(' ').any(|s| s == "email") {
                1.0
            } else {
                0.0
            },
        ),
        context
            .email_revision
            .map(|v| JsValue::from_f64(v as f64))
            .unwrap_or(JsValue::NULL),
        context
            .email_release_revision
            .map(|v| JsValue::from_f64(v as f64))
            .unwrap_or(JsValue::NULL),
        context
            .access_email
            .as_deref()
            .map(JsValue::from_str)
            .unwrap_or(JsValue::NULL),
        context
            .access_email_revision
            .map(|v| JsValue::from_str(&v.to_string()))
            .unwrap_or(JsValue::NULL),
        JsValue::from_str(&context.account_id),
    ];
    let mut issue_values = values[..22].to_vec();
    issue_values.push(JsValue::from_str(&id_token_hash));
    issue_values.push(values[24].clone());
    issue_values.push(values[34].clone());
    let mut statements = vec![
        db.prepare(
            include_str!("../../sql/commit-authorization-code.sql"),
        )
        .bind(&values)?,
        db.prepare(
            "INSERT INTO token_issue(code_hash,operation_id,access_hash,access_expires_at,signing_kid,issued_at,revoked,id_token_hash,dpop_jkt,access_email_revision) \
             SELECT ac.code_hash,?19,?22,?20,?12,ac.consumed_at,0,?23,?24,?25 \
             FROM authorization_code ac JOIN eligible_client_session v \
               ON v.client_id=ac.client_id AND v.sid=ac.sid \
             WHERE ac.code_hash=?1 AND ac.consumed_by=?19 \
               AND CAST(?20 AS INTEGER) > CAST(strftime('%s','now') AS INTEGER)",
        )
        .bind(&issue_values)?,
        db.prepare(
            "INSERT INTO atomic_guard(operation_id,passed) VALUES(?19,CASE WHEN EXISTS ( \
             SELECT 1 FROM authorization_code ac JOIN token_issue ti ON ti.code_hash=ac.code_hash \
             JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
             WHERE ac.code_hash=?1 AND ac.client_id=?2 AND ac.sid=?14 \
               AND ac.consumed_by=?19 AND ti.operation_id=?19 AND ti.access_hash=?22 \
               AND (ac.dpop_jkt IS NULL OR ac.dpop_jkt=?24) \
               AND ti.id_token_hash=?23 \
               AND ti.dpop_jkt IS ?24 \
               AND ti.access_expires_at=?20 AND ac.expires_at > CAST(strftime('%s','now') AS INTEGER) \
               AND CAST(?21 AS INTEGER) > CAST(strftime('%s','now') AS INTEGER) AND CAST(?21 AS INTEGER) <= CAST(?18 AS INTEGER) \
             ) THEN 1 ELSE 0 END)",
        )
        .bind(&issue_values[..24])?,
    ];
    statements.push(
        db.prepare("DELETE FROM atomic_guard WHERE operation_id=?19")
            .bind(&values[..19])?,
    );
    let commit = db.batch(statements).await;
    if let Err(error) = commit {
        let consumed = db
            .prepare("SELECT consumed_by FROM authorization_code WHERE code_hash=?1")
            .bind(&[JsValue::from_str(exchange.code_digest())])?
            .first::<ConsumedCodeRow>(None)
            .await;
        if consumed
            .ok()
            .flatten()
            .and_then(|row| row.consumed_by)
            .is_some_and(|winner| winner != operation_id)
        {
            revoke_reused_code(db, input, dpop_proof.map(|(proof, _)| proof), random).await?;
            return Err(worker::Error::RustError("invalid_grant".into()));
        }
        return Err(error);
    }

    Ok(response)
}
