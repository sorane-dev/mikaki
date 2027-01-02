//! Token endpoint client authentication (private_key_jwt, client_secret_basic, native).
use super::*;

#[cfg(target_arch = "wasm32")]
pub(crate) fn decode_basic_component(input: &str) -> Option<String> {
    let mut result = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => result.push(b' '),
            b'%' => {
                let digit = |value: u8| match value {
                    b'0'..=b'9' => Some(value - b'0'),
                    b'a'..=b'f' => Some(value - b'a' + 10),
                    b'A'..=b'F' => Some(value - b'A' + 10),
                    _ => None,
                };
                let high = digit(bytes.next()?)?;
                let low = digit(bytes.next()?)?;
                result.push(high * 16 + low);
            }
            _ => result.push(byte),
        }
    }
    String::from_utf8(result).ok()
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn basic_credentials(header: &str) -> worker::Result<(String, String)> {
    let (scheme, encoded) = header
        .split_once(' ')
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    if !scheme.eq_ignore_ascii_case("Basic") || encoded.len() > 1024 {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    let decoded = std::str::from_utf8(&decoded)
        .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    let (id, secret) = decoded
        .split_once(':')
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    let id = decode_basic_component(id)
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    let secret = decode_basic_component(secret)
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    Ok((id, secret))
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn secret_form(body: &str) -> worker::Result<SecretTokenForm> {
    serde_urlencoded::from_str(body).map_err(|_| worker::Error::RustError("invalid_request".into()))
}

#[cfg(target_arch = "wasm32")]
pub(super) struct SecretAuthContext<'a> {
    pub(super) token_endpoint: &'a str,
    pub(super) now: u64,
    pub(super) policy: &'a WorkerRuntimePolicy,
    pub(super) conformance: bool,
    pub(super) normal_secret_basic: bool,
    pub(super) access_client_id: Option<&'a str>,
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn authenticate_secret_token_request(
    db: &worker::d1::D1Database,
    form: SecretTokenForm,
    header: Option<&str>,
    context: SecretAuthContext<'_>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<AuthenticatedTokenRequest> {
    use wasm_bindgen::JsValue;
    let SecretAuthContext {
        token_endpoint,
        now,
        policy,
        conformance,
        normal_secret_basic,
        access_client_id,
    } = context;

    let (client_id, secret, method) = if let Some(header) = header {
        if form.client_secret.is_some() {
            return Err(worker::Error::RustError("invalid_request".into()));
        }
        let (id, secret) = basic_credentials(header)?;
        if form
            .client_id
            .as_deref()
            .is_some_and(|body_id| body_id != id)
        {
            return Err(worker::Error::RustError("invalid_client".into()));
        }
        (id, secret, "client_secret_basic")
    } else {
        let id = form
            .client_id
            .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
        let secret = form
            .client_secret
            .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
        (id, secret, "client_secret_post")
    };
    if client_id.is_empty()
        || client_id.len() > 128
        || client_id.bytes().any(|byte| byte.is_ascii_control())
        || !(32..=256).contains(&secret.len())
    {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let is_access_client = access_client_id == Some(client_id.as_str());
    if !conformance
        && !is_access_client
        && !(normal_secret_basic && method == "client_secret_basic")
    {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let row = db
        .prepare(
            "SELECT c.revision AS client_revision,s.revision AS secret_revision,c.auth_method,s.secret_hash,c.allow_missing_pkce \
             FROM client c JOIN client_secret s ON s.client_id=c.client_id \
             WHERE c.client_id=?1 AND c.active=1 AND s.active=1 LIMIT 1",
        )
        .bind(&[JsValue::from_str(&client_id)])?
        .first::<ClientSecretRow>(None)
        .await?
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    if row.auth_method != method {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let expected = URL_SAFE_NO_PAD
        .decode(&row.secret_hash)
        .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    let actual = Sha256::digest(secret.as_bytes());
    if expected.len() != 32 || actual.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1 {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let now = i64::try_from(now).map_err(|_| worker::Error::RustError("server_error".into()))?;
    #[derive(Deserialize)]
    struct AttemptCount {
        attempts: u64,
    }
    // Rate-limit authenticated client exchanges atomically via RETURNING so unauthenticated
    // callers knowing only the public client_id cannot lock out legitimate clients.
    let count = db
        .prepare(
            "INSERT INTO client_secret_attempt(client_id,window_start,attempts) VALUES(?1,?2,1) \
             ON CONFLICT(client_id) DO UPDATE SET \
             window_start=CASE WHEN window_start<=?2-?3 THEN ?2 ELSE window_start END, \
             attempts=CASE WHEN window_start<=?2-?3 THEN 1 ELSE MIN(attempts+1,1000) END \
             RETURNING attempts",
        )
        .bind(&[
            JsValue::from_str(&client_id),
            JsValue::from_f64(now as f64),
            JsValue::from_f64(policy.token_rate_window_seconds as f64),
        ])?
        .first::<AttemptCount>(None)
        .await?
        .ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    if count.attempts > policy.token_attempts_per_client {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    if form.grant_type != "authorization_code" {
        return Err(worker::Error::RustError("unsupported_grant_type".into()));
    }
    if is_access_client && row.allow_missing_pkce != 0 {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let allow_missing_pkce = conformance && row.allow_missing_pkce == 1;
    let code_verifier = match form.code_verifier {
        Some(value) if !value.is_empty() => value,
        None if allow_missing_pkce => String::new(),
        _ => return Err(worker::Error::RustError("invalid_request".into())),
    };
    let exchange = mikaki_oidc::CodeExchangeInput {
        grant_type: form.grant_type,
        code: form.code,
        redirect_uri: form.redirect_uri,
        code_verifier,
    }
    .validate_with_optional_pkce(allow_missing_pkce)
    .map_err(|_| worker::Error::RustError("invalid_request".into()))?;
    let mut operation = [0u8; 32];
    random
        .fill(&mut operation)
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let reservation_id = URL_SAFE_NO_PAD.encode(operation);
    let retain_until = now + 300;
    db.batch(vec![
        db.prepare(
            "INSERT INTO client_auth_use(accepted_by,client_id,method,endpoint,credential_id,client_revision,credential_revision,retain_until) \
             SELECT ?1,?2,?3,?7,'',?4,?5,?6 FROM client c JOIN client_secret s ON s.client_id=c.client_id \
             WHERE c.client_id=?2 AND c.active=1 AND c.revision=?4 AND c.auth_method=?3 \
             AND s.active=1 AND s.revision=?5",
        )
        .bind(&[
            JsValue::from_str(&reservation_id),
            JsValue::from_str(&client_id),
            JsValue::from_str(method),
            JsValue::from_f64(row.client_revision as f64),
            JsValue::from_f64(row.secret_revision as f64),
            JsValue::from_f64(retain_until as f64),
            JsValue::from_str(token_endpoint),
        ])?,
        db.prepare(
            "INSERT INTO atomic_guard(operation_id,passed) VALUES(?1,CASE WHEN EXISTS ( \
             SELECT 1 FROM client_auth_use WHERE accepted_by=?1 AND client_id=?2 \
             ) THEN 1 ELSE 0 END)",
        )
        .bind(&[JsValue::from_str(&reservation_id), JsValue::from_str(&client_id)])?,
        db.prepare("DELETE FROM atomic_guard WHERE operation_id=?1")
            .bind(&[JsValue::from_str(&reservation_id)])?,
    ])
    .await?;
    Ok(AuthenticatedTokenRequest {
        client_id,
        exchange,
        client_revision: row.client_revision,
        method,
        endpoint: token_endpoint.to_owned(),
        credential_id: String::new(),
        credential_revision: row.secret_revision,
        reservation_id,
        retain_until: retain_until as u64,
        requested_resource: None,
    })
}

#[cfg(target_arch = "wasm32")]
impl mikaki_oidc::CryptographicRandom for WorkersCryptoRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), mikaki_oidc::CodeEntropyError> {
        let global = js_sys::global();
        let crypto = js_sys::Reflect::get(&global, &"crypto".into())
            .map_err(|_| mikaki_oidc::CodeEntropyError)?
            .dyn_into::<web_sys::Crypto>()
            .map_err(|_| mikaki_oidc::CodeEntropyError)?;
        crypto
            .get_random_values_with_u8_array(output)
            .map(|_| ())
            .map_err(|_| mikaki_oidc::CodeEntropyError)
    }
}

/// Atomically reserve a signature-verified private_key_jwt `jti` and recheck
/// its client/key revisions. A D1 constraint failure rolls back the assertion
/// insert, so callers must reject the assertion and must not continue the grant.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn accept_client_assertion(
    db: &worker::d1::D1Database,
    assertion: &mikaki_oidc::VerifiedClientAssertion,
    audience: &str,
    endpoint: &str,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<String> {
    use wasm_bindgen::JsValue;

    if endpoint.is_empty() || assertion.audience() != audience {
        return Err(worker::Error::RustError(
            "client assertion endpoint mismatch".into(),
        ));
    }
    let retain_until = assertion.retain_until();
    if retain_until > i64::MAX as u64
        || assertion.client_revision() > i64::MAX as u64
        || assertion.key_revision() > i64::MAX as u64
    {
        return Err(worker::Error::RustError(
            "client assertion revision or expiry is out of range".into(),
        ));
    }
    let mut operation = [0u8; 32];
    random
        .fill(&mut operation)
        .map_err(|_| worker::Error::RustError("secure randomness unavailable".into()))?;
    let operation_id = URL_SAFE_NO_PAD.encode(operation);
    let values = [
        JsValue::from_str(assertion.client_id()),
        JsValue::from_str(assertion.jti()),
        JsValue::from_str(endpoint),
        JsValue::from_str(&operation_id),
        JsValue::from_str(&retain_until.to_string()),
        JsValue::from_str(assertion.key_id()),
        JsValue::from_str(&assertion.client_revision().to_string()),
        JsValue::from_str(&assertion.key_revision().to_string()),
    ];
    db.batch(vec![
        db.prepare(
            "INSERT INTO assertion_use(client_id,jti,endpoint,accepted_by,retain_until) \
             SELECT ?1,?2,?3,?4,?5 FROM client c JOIN client_key k ON k.client_id=c.client_id \
             WHERE c.client_id=?1 AND c.active=1 AND c.revision=?7 \
             AND k.kid=?6 AND k.revision=?8 AND k.active=1 AND ?5 > CAST(strftime('%s','now') AS INTEGER)",
        )
        .bind(&values)?,
        db.prepare(
            "INSERT INTO client_auth_use(accepted_by,client_id,method,endpoint,credential_id,client_revision,credential_revision,retain_until) \
             SELECT ?4,?1,'private_key_jwt',?3,?6,?7,?8,?5 FROM client c JOIN client_key k ON k.client_id=c.client_id \
             WHERE c.client_id=?1 AND c.active=1 AND c.auth_method='private_key_jwt' AND c.revision=?7 \
             AND k.kid=?6 AND k.revision=?8 AND k.active=1",
        )
        .bind(&values)?,
        db.prepare(
            "INSERT INTO atomic_guard(operation_id,passed) VALUES(?1,CASE WHEN EXISTS ( \
             SELECT 1 FROM assertion_use a JOIN client_auth_use u ON u.accepted_by=a.accepted_by \
             WHERE a.accepted_by=?1 AND a.client_id=?2 AND a.jti=?3 AND a.endpoint=?4 \
             ) THEN 1 ELSE 0 END)",
        )
        .bind(&[
            values[3].clone(),
            values[0].clone(),
            values[1].clone(),
            values[2].clone(),
        ])?,
        db.prepare("DELETE FROM atomic_guard WHERE operation_id=?1")
            .bind(&[JsValue::from_str(&operation_id)])?,
    ])
    .await?;
    Ok(operation_id)
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct ClientAssertionContext<'a> {
    pub client_id: &'a str,
    pub compact: &'a str,
    pub audience: &'a str,
    pub endpoint: &'a str,
    pub fapi: bool,
    pub now: u64,
    pub policy: &'a WorkerRuntimePolicy,
}

/// Load one registered key, verify a private_key_jwt with strict Rust checks and
/// native ES256, and
/// atomically reserve its jti after rechecking the same registration revisions.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn verify_and_accept_client_assertion(
    db: &worker::d1::D1Database,
    ctx: ClientAssertionContext<'_>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<(mikaki_oidc::VerifiedClientAssertion, String)> {
    use wasm_bindgen::JsValue;

    let ClientAssertionContext {
        client_id,
        compact,
        audience,
        endpoint,
        fapi,
        now,
        policy,
    } = ctx;
    if client_id.is_empty() || client_id.len() > 128 {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let kid = mikaki_oidc::client_assertion_key_id(compact, policy.jwt_bytes)
        .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    let values = [JsValue::from_str(client_id), JsValue::from_str(&kid)];
    let row = db
        .prepare(
            "SELECT c.client_id, k.kid, c.revision AS client_revision, c.auth_method, \
             k.revision AS key_revision, c.active AS client_active, \
             k.active AS key_active, k.algorithm, k.public_key_sec1 \
             FROM client c JOIN client_key k ON k.client_id=c.client_id \
             WHERE c.client_id=?1 AND k.kid=?2 LIMIT 1",
        )
        .bind(&values)?
        .first::<ClientAssertionKeyRow>(None)
        .await?
        .ok_or_else(|| worker::Error::RustError("invalid_client".into()))?;
    if row.client_id != client_id
        || row.kid != kid
        || row.client_active != 1
        || row.key_active != 1
        || row.auth_method != "private_key_jwt"
        || row.algorithm != "ES256"
    {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let key = mikaki_oidc::ClientAssertionKey::new(
        row.client_id,
        row.kid,
        row.client_revision,
        row.key_revision,
        true,
        row.public_key_sec1,
    );
    let assertion = if fapi {
        key.verify_fapi_private_key_jwt_async(compact, audience, now, policy.jwt_bytes)
            .await
    } else {
        key.verify_private_key_jwt_async(compact, audience, now, policy.assertion, policy.jwt_bytes)
            .await
    }
    .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    let reservation_id =
        accept_client_assertion(db, &assertion, audience, endpoint, random).await?;
    Ok((assertion, reservation_id))
}

#[cfg(target_arch = "wasm32")]
pub struct TokenAuthContext<'a> {
    pub token_endpoint: &'a str,
    pub issuer: &'a str,
    pub fapi: bool,
    pub now: u64,
    pub policy: &'a WorkerRuntimePolicy,
}

#[cfg(target_arch = "wasm32")]
pub async fn authenticate_token_request(
    db: &worker::d1::D1Database,
    input: mikaki_oidc::ValidatedTokenEndpointInput,
    ctx: TokenAuthContext<'_>,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<AuthenticatedTokenRequest> {
    let TokenAuthContext {
        token_endpoint,
        issuer,
        fapi,
        now,
        policy,
    } = ctx;
    let audience = if fapi { issuer } else { token_endpoint };
    let (assertion, assertion_reservation_id) = verify_and_accept_client_assertion(
        db,
        ClientAssertionContext {
            client_id: input.client_id(),
            compact: input.assertion().as_str(),
            audience,
            endpoint: token_endpoint,
            fapi,
            now,
            policy,
        },
        random,
    )
    .await?;
    let request = input
        .authenticate(assertion, audience)
        .map_err(|_| worker::Error::RustError("invalid_client".into()))?;
    Ok(AuthenticatedTokenRequest {
        client_id: request.client_id().to_owned(),
        exchange: request.exchange().clone(),
        client_revision: request.assertion().client_revision(),
        method: "private_key_jwt",
        endpoint: token_endpoint.to_owned(),
        credential_id: request.assertion().key_id().to_owned(),
        credential_revision: request.assertion().key_revision(),
        reservation_id: assertion_reservation_id,
        retain_until: request.assertion().retain_until(),
        requested_resource: None,
    })
}

/// A public native request proves possession of the PKCE verifier, not a
/// shared application secret. Registration and the one-use code are checked
/// before recording a short-lived exchange receipt.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn accept_native_token_request(
    db: &worker::d1::D1Database,
    body: &str,
    token_endpoint: &str,
    now: u64,
    random: &mut impl mikaki_oidc::CryptographicRandom,
) -> worker::Result<AuthenticatedTokenRequest> {
    use wasm_bindgen::JsValue;

    let form: mikaki_oidc::PublicTokenEndpointInput = serde_urlencoded::from_str(body)
        .map_err(|_| worker::Error::RustError("invalid_request".into()))?;
    let input = form.validate().map_err(|error| {
        let code = match error {
            mikaki_oidc::TokenEndpointInputError::UnsupportedGrantType => "unsupported_grant_type",
            mikaki_oidc::TokenEndpointInputError::InvalidClient => "invalid_client",
            _ => "invalid_request",
        };
        worker::Error::RustError(code.into())
    })?;
    let exchange = input.exchange();
    let loopback_template = loopback_redirect_template(exchange.redirect_uri());
    let registered_redirect_uri = loopback_template
        .as_deref()
        .unwrap_or(exchange.redirect_uri());
    if exchange.redirect_uri().starts_with("http:") && loopback_template.is_none() {
        return Err(worker::Error::RustError("invalid_grant".into()));
    }
    let row = db
        .prepare(
            "SELECT c.revision AS client_revision FROM client c \
             JOIN client_redirect_uri r ON r.client_id=c.client_id \
             JOIN authorization_code ac ON ac.client_id=c.client_id \
             WHERE c.client_id=?1 AND c.client_type='native' AND c.auth_method='none' \
             AND c.active=1 AND r.redirect_uri=?5 AND r.active=1 \
             AND ac.code_hash=?3 AND ac.redirect_uri=?5 \
             AND ac.redirect_uri_actual=CASE WHEN ?2=?5 THEN '' ELSE ?2 END \
             AND ac.pkce_challenge=?4 AND ac.client_revision=c.revision \
             AND (ac.expires_at>CAST(strftime('%s','now') AS INTEGER) \
               OR (ac.consumed_by IS NOT NULL AND EXISTS (SELECT 1 FROM token_issue ti \
                 WHERE ti.code_hash=ac.code_hash AND ti.revoked=0 \
                 AND ti.access_expires_at>CAST(strftime('%s','now') AS INTEGER)))) \
             LIMIT 1",
        )
        .bind(&[
            JsValue::from_str(input.client_id()),
            JsValue::from_str(exchange.redirect_uri()),
            JsValue::from_str(exchange.code_digest()),
            JsValue::from_str(exchange.pkce_challenge()),
            JsValue::from_str(registered_redirect_uri),
        ])?
        .first::<NativeClientTokenRow>(None)
        .await?
        .ok_or_else(|| worker::Error::RustError("invalid_grant".into()))?;
    let mut receipt = [0u8; 32];
    random
        .fill(&mut receipt)
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let receipt = URL_SAFE_NO_PAD.encode(receipt);
    let retain_until = now.saturating_add(60);
    let values = [
        JsValue::from_str(&receipt),
        JsValue::from_str(input.client_id()),
        JsValue::from_str(token_endpoint),
        JsValue::from_str(&row.client_revision.to_string()),
        JsValue::from_str(&retain_until.to_string()),
        JsValue::from_str(exchange.code_digest()),
        JsValue::from_str(exchange.redirect_uri()),
        JsValue::from_str(exchange.pkce_challenge()),
        JsValue::from_str(registered_redirect_uri),
    ];
    db.batch(vec![
        db.prepare(
            "INSERT INTO client_auth_use(accepted_by,client_id,method,endpoint,credential_id,client_revision,credential_revision,retain_until) \
             SELECT ?1,c.client_id,'none',?3,'',c.revision,0,?5 FROM client c \
             JOIN client_redirect_uri r ON r.client_id=c.client_id AND r.redirect_uri=?9 \
             JOIN authorization_code ac ON ac.client_id=c.client_id AND ac.code_hash=?6 \
             WHERE c.client_id=?2 AND c.client_type='native' AND c.auth_method='none' \
             AND c.active=1 AND c.revision=?4 AND r.active=1 \
             AND ac.redirect_uri=?9 AND ac.redirect_uri_actual=CASE WHEN ?7=?9 THEN '' ELSE ?7 END \
             AND ac.pkce_challenge=?8 AND ac.client_revision=c.revision \
             AND (ac.expires_at>CAST(strftime('%s','now') AS INTEGER) \
               OR (ac.consumed_by IS NOT NULL AND EXISTS (SELECT 1 FROM token_issue ti \
                 WHERE ti.code_hash=ac.code_hash AND ti.revoked=0 \
                 AND ti.access_expires_at>CAST(strftime('%s','now') AS INTEGER)))) \
             AND ?5>CAST(strftime('%s','now') AS INTEGER)",
        )
        .bind(&values)?,
        db.prepare(
            "INSERT INTO atomic_guard(operation_id,passed) VALUES(?1,CASE WHEN EXISTS ( \
             SELECT 1 FROM client_auth_use WHERE accepted_by=?1 AND client_id=?2 \
             AND method='none' AND client_revision=?4 AND endpoint=?3 AND retain_until=?5 \
             ) THEN 1 ELSE 0 END)",
        )
        .bind(&values[..5])?,
        db.prepare("DELETE FROM atomic_guard WHERE operation_id=?1")
            .bind(&values[..1])?,
    ])
    .await?;
    Ok(AuthenticatedTokenRequest {
        client_id: input.client_id().to_owned(),
        exchange: exchange.clone(),
        client_revision: row.client_revision,
        method: "none",
        endpoint: token_endpoint.to_owned(),
        credential_id: String::new(),
        credential_revision: 0,
        reservation_id: receipt,
        retain_until,
        requested_resource: input.resource().map(str::to_owned),
    })
}
