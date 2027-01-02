//! Cloudflare Workers platform adapter. Protocol decisions remain in `mikaki-oidc`.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg(target_arch = "wasm32")]
mod admin_invitations;
#[cfg(any(target_arch = "wasm32", test))]
mod app_association;
#[cfg(target_arch = "wasm32")]
mod auth_resources;
#[cfg(target_arch = "wasm32")]
mod authorize;
#[cfg(target_arch = "wasm32")]
mod branding;
#[cfg(any(target_arch = "wasm32", test))]
mod checkpoint_diagnostics;
#[cfg(target_arch = "wasm32")]
mod dbsc;
#[cfg(target_arch = "wasm32")]
mod dpop;

#[cfg(target_arch = "wasm32")]
mod enrollment_mail;
#[cfg(target_arch = "wasm32")]
mod enrollment_waitlist;
#[cfg(target_arch = "wasm32")]
mod native_session;
#[cfg(any(target_arch = "wasm32", test))]
mod native_webauthn;
#[cfg(target_arch = "wasm32")]
pub mod op_authority;
#[cfg(target_arch = "wasm32")]
mod token;
#[cfg(target_arch = "wasm32")]
pub mod work_store;
#[cfg(target_arch = "wasm32")]
use token::*;
#[cfg(target_arch = "wasm32")]
mod enrollment;
#[cfg(target_arch = "wasm32")]
mod home;
#[cfg(target_arch = "wasm32")]
mod identity;
#[cfg(target_arch = "wasm32")]
mod login_review;
#[cfg(target_arch = "wasm32")]
mod logout;
#[cfg(target_arch = "wasm32")]
mod logout_delivery;
#[cfg(any(target_arch = "wasm32", test))]
mod owner_schema;
#[cfg(target_arch = "wasm32")]
mod par;
#[cfg(target_arch = "wasm32")]
mod passkey_login;
#[cfg(target_arch = "wasm32")]
mod session_check;
#[cfg(target_arch = "wasm32")]
mod userinfo;

#[cfg(target_arch = "wasm32")]
mod i18n;
#[cfg(any(target_arch = "wasm32", test))]
mod vault_authzen;

#[cfg(target_arch = "wasm32")]
mod owner_passkeys;
#[cfg(target_arch = "wasm32")]
mod release_profile;
#[cfg(target_arch = "wasm32")]
mod vault_claim_releases;
#[cfg(all(target_arch = "wasm32", feature = "worker-entry"))]
mod vault_gc;
#[cfg(target_arch = "wasm32")]
mod vault_http;
#[cfg(target_arch = "wasm32")]
mod vault_owner_keys;
#[cfg(target_arch = "wasm32")]
mod vault_owner_records;
#[cfg(target_arch = "wasm32")]
mod vault_record_sharing;
#[cfg(target_arch = "wasm32")]
mod vault_ui;
#[cfg(target_arch = "wasm32")]
mod verified_email;

#[cfg(target_arch = "wasm32")]
use serde::{Deserialize, Serialize};

#[cfg(target_arch = "wasm32")]
use sha2::{Digest, Sha256};

#[cfg(target_arch = "wasm32")]
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

#[cfg(target_arch = "wasm32")]
use std::collections::{HashMap, HashSet};

#[cfg(target_arch = "wasm32")]
use mikaki_oidc::CryptographicRandom;

#[cfg(target_arch = "wasm32")]
use subtle::ConstantTimeEq;

#[cfg(target_arch = "wasm32")]
pub struct WorkersCryptoRandom;

/// Token request whose assertion replay reservation is tied to this request.
/// The reservation ID is persisted by D1 and must be reused by code exchange.
#[cfg(target_arch = "wasm32")]
#[must_use = "use the assertion reservation receipt in the final code exchange"]
pub struct AuthenticatedTokenRequest {
    client_id: String,
    exchange: mikaki_oidc::AuthorizationCodeExchange,
    client_revision: u64,
    method: &'static str,
    endpoint: String,
    credential_id: String,
    credential_revision: u64,
    reservation_id: String,
    retain_until: u64,
    requested_resource: Option<String>,
}

#[cfg(target_arch = "wasm32")]
impl AuthenticatedTokenRequest {
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn exchange(&self) -> &mikaki_oidc::AuthorizationCodeExchange {
        &self.exchange
    }

    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct ClientAssertionKeyRow {
    client_id: String,
    kid: String,
    client_revision: u64,
    key_revision: u64,
    client_active: i64,
    key_active: i64,
    auth_method: String,
    algorithm: String,
    public_key_sec1: Vec<u8>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct ClientSecretRow {
    client_revision: u64,
    secret_revision: u64,
    auth_method: String,
    secret_hash: String,
    allow_missing_pkce: i64,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct NativeClientTokenRow {
    client_revision: u64,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretTokenForm {
    grant_type: String,
    code: String,
    redirect_uri: String,
    code_verifier: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct AuthorizationCodeContextRow {
    client_id: String,
    account_id: String,
    dpop_jkt: Option<String>,
    sid: String,
    sub: String,
    nonce: Option<String>,
    scope: String,
    email_requested: i64,
    verified_email: Option<String>,
    email_revision: Option<i64>,
    email_release_revision: Option<i64>,
    auth_time: i64,
    parent_expires_at: i64,
    signing_generation: i64,
    signing_algorithm: String,
    public_jwk: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct ConsumedCodeRow {
    consumed_by: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct SigningPublicKeyRow {
    public_jwk: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct UserInfoRow {
    sub: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct LoginTransactionRow {
    authorization_url: String,
    client_id: String,
    challenge: String,
    expires_at: i64,
    failures: u32,
    // 0: RP authorization, 1: agent owner login, 2: first-party Web sign-in.
    owner_login: i64,
    connection_review_required: i64,
    requested_scope: Option<String>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct PasskeyCredentialRow {
    credential_id: String,
    account_id: String,
    epoch: i64,
    public_key: String,
    user_handle: String,
    counter: u32,
    backup_eligible: i64,
    revision: i64,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginFinishInput {
    tx: String,
    consent: bool,
    response: mikaki_webauthn::Assertion,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
struct LoginFinishOutput {
    location: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
struct JwksResponse {
    keys: Vec<serde_json::Value>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
struct DiscoveryResponse {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pushed_authorization_request_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    require_pushed_authorization_requests: Option<bool>,
    jwks_uri: String,
    userinfo_endpoint: String,
    end_session_endpoint: String,
    backchannel_logout_supported: bool,
    backchannel_logout_session_supported: bool,
    response_types_supported: [&'static str; 1],
    response_modes_supported: [&'static str; 1],
    grant_types_supported: [&'static str; 1],
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: [&'static str; 2],
    scopes_supported: Vec<&'static str>,
    claims_supported: Vec<&'static str>,
    acr_values_supported: [&'static str; 1],
    token_endpoint_auth_methods_supported: Vec<&'static str>,
    token_endpoint_auth_signing_alg_values_supported: [&'static str; 1],
    dpop_signing_alg_values_supported: [&'static str; 1],
    code_challenge_methods_supported: [&'static str; 1],
    authorization_response_iss_parameter_supported: bool,
    request_parameter_supported: bool,
    request_uri_parameter_supported: bool,
    claims_parameter_supported: bool,
}

/// Current authorization and session facts needed to create the signed token
/// response. The final D1 exchange must recheck every fact before consuming the
/// code because this read is only a preflight for signing.
#[cfg(target_arch = "wasm32")]
#[must_use = "use this snapshot only to prepare tokens for a conditional D1 exchange"]
pub struct AuthorizationCodeContext {
    client_id: String,
    account_id: String,
    access_email: Option<String>,
    access_email_revision: Option<i64>,
    dpop_jkt: Option<String>,
    sid: String,
    sub: String,
    nonce: Option<String>,
    scope: &'static str,
    base_scope: &'static str,
    verified_email: Option<String>,
    email_revision: Option<i64>,
    email_release_revision: Option<i64>,
    auth_time: u64,
    parent_expires_at: u64,
    signing_kid: String,
    signing_algorithm: String,
    signing_generation: u64,
    public_jwk: String,
}

#[cfg(target_arch = "wasm32")]
mod token_signer;
#[cfg(target_arch = "wasm32")]
use token_signer::WorkerTokenSigner;

#[cfg(target_arch = "wasm32")]
impl AuthorizationCodeContext {
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    pub fn sid(&self) -> &str {
        &self.sid
    }

    pub fn subject(&self) -> &str {
        &self.sub
    }

    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }

    pub fn auth_time(&self) -> u64 {
        self.auth_time
    }

    pub fn parent_expires_at(&self) -> u64 {
        self.parent_expires_at
    }

    pub fn signing_kid(&self) -> &str {
        &self.signing_kid
    }

    pub fn signing_generation(&self) -> u64 {
        self.signing_generation
    }
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
struct TokenEndpointSuccess {
    access_token: String,
    token_type: &'static str,
    expires_in: u64,
    scope: &'static str,
    id_token: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Serialize)]
struct TokenEndpointErrorBody {
    error: String,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompiledWorkerPolicy {
    schema_version: u32,
    policy_revision: String,
    projection_revision: String,
    assertion_ttl_seconds: u64,
    clock_skew_seconds: u64,
    authorization_code_ttl_seconds: u64,
    request_target_bytes: u64,
    parameter_count: u64,
    state_bytes: u64,
    nonce_bytes: u64,
    access_token_ttl_seconds: u64,
    id_token_ttl_seconds: u64,
    response_bytes: u64,
    jwt_bytes: u64,
    form_body_bytes: u64,
    token_rate_window_seconds: u64,
    token_attempts_per_client: u64,
    sso_absolute_ttl_seconds: u64,
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct ActiveWorkerPolicyRow {
    projection_revision: String,
    policy_revision: String,
    projection_json: String,
}

#[cfg(target_arch = "wasm32")]
pub struct WorkerRuntimePolicy {
    assertion: mikaki_oidc::ClientAssertionPolicy,
    authorization_code_ttl_seconds: u64,
    request_target_bytes: usize,
    parameter_count: usize,
    state_bytes: usize,
    nonce_bytes: usize,
    jwt_bytes: usize,
    form_body_bytes: usize,
    token_rate_window_seconds: u64,
    token_attempts_per_client: u64,
    sso_absolute_ttl_seconds: u64,
    access_token_ttl_seconds: u64,
    id_token_ttl_seconds: u64,
    response_bytes: usize,
    policy_revision: String,
    projection_revision: String,
}

#[cfg(target_arch = "wasm32")]
impl WorkerRuntimePolicy {
    pub async fn from_db(db: &worker::d1::D1Database) -> worker::Result<Self> {
        let row = db
            .prepare(
                "SELECT v.projection_revision,v.policy_revision,v.projection_json \
                 FROM runtime_policy_active a JOIN runtime_policy_version v \
                   ON v.projection_revision=a.projection_revision WHERE a.id=1",
            )
            .first::<ActiveWorkerPolicyRow>(None)
            .await?
            .ok_or_else(|| worker::Error::RustError("runtime policy is unavailable".into()))?;
        let policy = Self::from_compiled_json(&row.projection_json)?;
        if policy.policy_revision != row.policy_revision
            || policy.projection_revision != row.projection_revision
        {
            return Err(worker::Error::RustError("invalid runtime policy".into()));
        }
        Ok(policy)
    }

    pub fn from_compiled_json(json: &str) -> worker::Result<Self> {
        let compiled: CompiledWorkerPolicy = serde_json::from_str(json)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        if compiled.schema_version != 5
            || compiled.policy_revision.len() != 64
            || compiled.projection_revision.len() != 64
            || !compiled
                .policy_revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || compiled.jwt_bytes == 0
            || compiled.jwt_bytes > 1_048_576
            || compiled.form_body_bytes == 0
            || compiled.form_body_bytes > 1_048_576
            || compiled.jwt_bytes.saturating_add(4096) > compiled.form_body_bytes
            || compiled.access_token_ttl_seconds == 0
            || compiled.id_token_ttl_seconds == 0
            || compiled.authorization_code_ttl_seconds == 0
            || compiled.access_token_ttl_seconds > i32::MAX as u64
            || compiled.id_token_ttl_seconds > i32::MAX as u64
            || compiled.authorization_code_ttl_seconds > i32::MAX as u64
            || compiled.request_target_bytes == 0
            || compiled.request_target_bytes > 1_048_576
            || compiled.parameter_count == 0
            || compiled.parameter_count > 128
            || compiled.state_bytes == 0
            || compiled.state_bytes > compiled.request_target_bytes
            || compiled.nonce_bytes == 0
            || compiled.nonce_bytes > compiled.request_target_bytes
            || compiled.response_bytes == 0
            || compiled.response_bytes > 1_048_576
            || ![10, 60].contains(&compiled.token_rate_window_seconds)
            || compiled.token_attempts_per_client == 0
            || compiled.token_attempts_per_client > 1000
            || compiled.sso_absolute_ttl_seconds == 0
            || compiled.sso_absolute_ttl_seconds > 365 * 86400
        {
            return Err(worker::Error::RustError("invalid runtime policy".into()));
        }
        let canonical = serde_json::json!({
            "assertion_ttl_seconds": compiled.assertion_ttl_seconds,
            "clock_skew_seconds": compiled.clock_skew_seconds,
            "authorization_code_ttl_seconds": compiled.authorization_code_ttl_seconds,
            "request_target_bytes": compiled.request_target_bytes,
            "parameter_count": compiled.parameter_count,
            "state_bytes": compiled.state_bytes,
            "nonce_bytes": compiled.nonce_bytes,
            "access_token_ttl_seconds": compiled.access_token_ttl_seconds,
            "form_body_bytes": compiled.form_body_bytes,
            "id_token_ttl_seconds": compiled.id_token_ttl_seconds,
            "response_bytes": compiled.response_bytes,
            "jwt_bytes": compiled.jwt_bytes,
            "token_rate_window_seconds": compiled.token_rate_window_seconds,
            "token_attempts_per_client": compiled.token_attempts_per_client,
            "sso_absolute_ttl_seconds": compiled.sso_absolute_ttl_seconds,
            "policy_revision": compiled.policy_revision,
            "schema_version": compiled.schema_version,
        });
        let canonical = serde_json::to_vec(&canonical)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let digest = Sha256::digest(canonical);
        let actual_projection_revision: String =
            digest.iter().map(|byte| format!("{byte:02x}")).collect();
        if actual_projection_revision != compiled.projection_revision {
            return Err(worker::Error::RustError("invalid runtime policy".into()));
        }
        let valid_revision = |revision: &str| {
            revision.len() == 64
                && revision
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if !valid_revision(&compiled.policy_revision)
            || !valid_revision(&compiled.projection_revision)
            || compiled.assertion_ttl_seconds > i32::MAX as u64
            || compiled.clock_skew_seconds > i32::MAX as u64
        {
            return Err(worker::Error::RustError("invalid runtime policy".into()));
        }
        let jwt_bytes = usize::try_from(compiled.jwt_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let form_body_bytes = usize::try_from(compiled.form_body_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let response_bytes = usize::try_from(compiled.response_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let request_target_bytes = usize::try_from(compiled.request_target_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let parameter_count = usize::try_from(compiled.parameter_count)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let state_bytes = usize::try_from(compiled.state_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let nonce_bytes = usize::try_from(compiled.nonce_bytes)
            .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        let assertion = mikaki_oidc::ClientAssertionPolicy::from_seconds(
            compiled.assertion_ttl_seconds,
            compiled.clock_skew_seconds,
        )
        .map_err(|_| worker::Error::RustError("invalid runtime policy".into()))?;
        Ok(Self {
            assertion,
            authorization_code_ttl_seconds: compiled.authorization_code_ttl_seconds,
            request_target_bytes,
            parameter_count,
            state_bytes,
            nonce_bytes,
            jwt_bytes,
            form_body_bytes,
            token_rate_window_seconds: compiled.token_rate_window_seconds,
            token_attempts_per_client: compiled.token_attempts_per_client,
            sso_absolute_ttl_seconds: compiled.sso_absolute_ttl_seconds,
            access_token_ttl_seconds: compiled.access_token_ttl_seconds,
            id_token_ttl_seconds: compiled.id_token_ttl_seconds,
            response_bytes,
            policy_revision: compiled.policy_revision,
            projection_revision: compiled.projection_revision,
        })
    }

    pub fn policy_revision(&self) -> &str {
        &self.policy_revision
    }

    pub fn authorization_code_ttl_seconds(&self) -> u64 {
        self.authorization_code_ttl_seconds
    }

    pub fn sso_absolute_ttl_seconds(&self) -> u64 {
        self.sso_absolute_ttl_seconds
    }

    pub fn request_target_bytes(&self) -> usize {
        self.request_target_bytes
    }
    pub fn parameter_count(&self) -> usize {
        self.parameter_count
    }
    pub fn state_bytes(&self) -> usize {
        self.state_bytes
    }
    pub fn nonce_bytes(&self) -> usize {
        self.nonce_bytes
    }

    pub fn access_token_ttl_seconds(&self) -> u64 {
        self.access_token_ttl_seconds
    }

    pub fn id_token_ttl_seconds(&self) -> u64 {
        self.id_token_ttl_seconds
    }

    pub fn response_bytes(&self) -> usize {
        self.response_bytes
    }
}

#[cfg(target_arch = "wasm32")]
pub fn parse_token_endpoint_form(
    body: &str,
    policy: &WorkerRuntimePolicy,
    fapi: bool,
) -> worker::Result<mikaki_oidc::ValidatedTokenEndpointInput> {
    if body.len() > policy.form_body_bytes {
        return Err(worker::Error::RustError("invalid_request".into()));
    }
    let input: mikaki_oidc::TokenEndpointInput = serde_urlencoded::from_str(body)
        .map_err(|_| worker::Error::RustError("invalid_request".into()))?;
    (if fapi {
        input.validate_for_fapi(policy.jwt_bytes)
    } else {
        input.validate(policy.jwt_bytes)
    })
    .map_err(|error| {
        let code = match error {
            mikaki_oidc::TokenEndpointInputError::UnsupportedGrantType => "unsupported_grant_type",
            mikaki_oidc::TokenEndpointInputError::InvalidClient => "invalid_client",
            mikaki_oidc::TokenEndpointInputError::InvalidRequest => "invalid_request",
            mikaki_oidc::TokenEndpointInputError::InvalidGrant => "invalid_grant",
        };
        worker::Error::RustError(code.into())
    })
}

#[cfg(target_arch = "wasm32")]
fn browser_cookie(request: &worker::Request, cookie_name: &str) -> worker::Result<Option<String>> {
    let Some(header) = request.headers().get("cookie")? else {
        return Ok(None);
    };
    if header.len() > 4096 {
        return Ok(None);
    }
    let mut found = None;
    for part in header.split(';') {
        let Some((name, value)) = part.trim().split_once('=') else {
            continue;
        };
        if name == cookie_name {
            if found.is_some() || value.is_empty() || value.len() > 512 {
                return Ok(None);
            }
            found = Some(value.to_owned());
        }
    }
    Ok(found)
}

/// RFC 8252 loopback registration uses port 0 as the exact registered
/// template. Only the port may vary in the authorization request.
#[cfg(target_arch = "wasm32")]
fn loopback_redirect_template(actual: &str) -> Option<String> {
    let mut url = url::Url::parse(actual).ok()?;
    if url.scheme() != "http"
        || url.as_str() != actual
        || url.username() != ""
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() == "/"
        || !matches!(
            url.host(),
            Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
                | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
        )
        || url.port().is_none_or(|port| port == 0)
    {
        return None;
    }
    url.set_port(Some(0)).ok()?;
    Some(url.into())
}

#[cfg(target_arch = "wasm32")]
fn now_seconds() -> Option<u64> {
    let milliseconds = js_sys::Date::now();
    if milliseconds.is_finite() && milliseconds >= 0.0 {
        Some((milliseconds / 1000.0).floor() as u64)
    } else {
        None
    }
}

#[cfg(target_arch = "wasm32")]
async fn jwks_route(
    _request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    let db = context.env.d1("DB")?;
    let rows = db
        .prepare(
            "SELECT public_jwk FROM signing_key \
             WHERE active=1 AND algorithm IN ('ES256','RS256') ORDER BY kid",
        )
        .all()
        .await?
        .results::<SigningPublicKeyRow>()?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let jwk = mikaki_oidc::canonical_public_jwk_async(&row.public_jwk)
            .await
            .ok_or_else(|| worker::Error::RustError("invalid signing key configuration".into()))?;
        keys.push(
            serde_json::from_str(&jwk).map_err(|_| {
                worker::Error::RustError("invalid signing key configuration".into())
            })?,
        );
    }
    worker::Response::builder()
        .with_header("Cache-Control", "public, max-age=60")?
        .from_json(&JwksResponse { keys })
}

#[cfg(target_arch = "wasm32")]
async fn discovery_route(
    _request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    let issuer = context
        .env
        .var("MIKAKI_ISSUER")
        .map_err(|_| worker::Error::RustError("server_error".into()))?
        .to_string();
    let issuer = configured_issuer(&issuer)
        .ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let name_release_available = if context.env.service("USERINFO_CLAIMS").is_ok()
        && context.env.bucket("VAULT_BLOBS").is_ok()
    {
        context
            .env
            .d1("DB")?
            .prepare(
                "SELECT 1 AS active FROM vault_claim_release_policy rp \
             JOIN vault_record_share_policy sp ON sp.id=rp.id \
             WHERE rp.id=1 AND rp.enabled=1 AND sp.enabled=1",
            )
            .first::<i64>(Some("active"))
            .await?
            .is_some()
    } else {
        false
    };
    worker::Response::builder()
        .with_header("Cache-Control", "public, max-age=300")?
        .from_json(&DiscoveryResponse {
            authorization_endpoint: format!("{issuer}/authorize"),
            token_endpoint: format!("{issuer}/token"),
            pushed_authorization_request_endpoint: par::required(&context.env)?
                .then(|| format!("{issuer}/par")),
            require_pushed_authorization_requests: par::required(&context.env)?.then_some(true),
            jwks_uri: format!("{issuer}/jwks"),
            userinfo_endpoint: format!("{issuer}/userinfo"),
            end_session_endpoint: format!("{issuer}/logout"),
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: true,
            issuer,
            response_types_supported: ["code"],
            response_modes_supported: ["query"],
            grant_types_supported: ["authorization_code"],
            subject_types_supported: ["pairwise"],
            id_token_signing_alg_values_supported: ["ES256", "RS256"],
            scopes_supported: if context
                .env
                .var("MIKAKI_VERIFIED_EMAIL")
                .is_ok_and(|v| v.to_string() == "on")
                && !fapi2_deployment(&context.env)?
                || access_secret_client(&context.env)?.is_some()
            {
                vec!["openid", "profile", "email"]
            } else {
                vec!["openid", "profile"]
            },
            claims_supported: {
                let mut claims = vec![
                    "iss",
                    "sub",
                    "aud",
                    "exp",
                    "iat",
                    "nonce",
                    "auth_time",
                    "sid",
                    "acr",
                ];
                if name_release_available {
                    claims.push("name");
                }
                if context
                    .env
                    .var("MIKAKI_VERIFIED_EMAIL")
                    .is_ok_and(|v| v.to_string() == "on")
                    && !fapi2_deployment(&context.env)?
                    || access_secret_client(&context.env)?.is_some()
                {
                    claims.push("email");
                    claims.push("email_verified");
                }
                if identity::claims_enabled(&context.env) {
                    claims.push(identity::CLAIM);
                }
                claims
            },
            acr_values_supported: [mikaki_oidc::PASSKEY_UV_ACR],
            token_endpoint_auth_methods_supported: if conformance_deployment(&context.env)? {
                vec![
                    "private_key_jwt",
                    "client_secret_basic",
                    "client_secret_post",
                ]
            } else if fapi2_deployment(&context.env)? {
                vec!["private_key_jwt"]
            } else if access_secret_client(&context.env)?.is_some() {
                vec![
                    "private_key_jwt",
                    "none",
                    "client_secret_basic",
                    "client_secret_post",
                ]
            } else if normal_secret_basic_enabled(&context.env)? {
                vec!["private_key_jwt", "client_secret_basic", "none"]
            } else {
                vec!["private_key_jwt", "none"]
            },
            token_endpoint_auth_signing_alg_values_supported: ["ES256"],
            dpop_signing_alg_values_supported: ["ES256"],
            code_challenge_methods_supported: ["S256"],
            authorization_response_iss_parameter_supported: true,
            request_parameter_supported: false,
            request_uri_parameter_supported: par::required(&context.env)?,
            claims_parameter_supported: false,
        })
}

#[cfg(target_arch = "wasm32")]
#[derive(Deserialize)]
struct LatestMigrationRow {
    name: String,
}

#[cfg(target_arch = "wasm32")]
fn ready_token_bytes(value: &str) -> Option<[u8; 32]> {
    if value.len() != 43 {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(value).ok()?;
    let bytes: [u8; 32] = decoded.try_into().ok()?;
    (URL_SAFE_NO_PAD.encode(bytes) == value).then_some(bytes)
}

#[cfg(target_arch = "wasm32")]
fn authorized_ready(request: &worker::Request, env: &worker::Env) -> bool {
    let Ok(secret) = env.secret("MIKAKI_READY_TOKEN") else {
        return false;
    };
    let Some(expected) = ready_token_bytes(&secret.to_string()) else {
        return false;
    };
    let Ok(Some(header)) = request.headers().get("authorization") else {
        return false;
    };
    let Some(actual) = header.strip_prefix("Bearer ").and_then(ready_token_bytes) else {
        return false;
    };
    expected.ct_eq(&actual).unwrap_u8() == 1
}

#[cfg(target_arch = "wasm32")]
async fn ready_route(
    request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    if !authorized_ready(&request, &context.env) {
        return Ok(worker::Response::builder()
            .with_status(404)
            .with_header("Cache-Control", "no-store")?
            .empty());
    }
    let ready = async {
        let version = context
            .env
            .get_binding::<worker::WorkerVersionMetadata>("CF_VERSION_METADATA")?;
        if version.id().is_empty() {
            return Err(worker::Error::RustError("missing Worker version".into()));
        }
        let bucket = context.env.bucket("VAULT_BLOBS")?;
        // Probe only metadata in a reserved namespace; absence is healthy.
        // Bound this dependency check without writing or reading Vault ciphertext.
        match futures_util::future::select(
            Box::pin(bucket.head("__mikaki_readiness__/r2-head")),
            Box::pin(worker::Delay::from(std::time::Duration::from_secs(3))),
        )
        .await
        {
            futures_util::future::Either::Left((result, _)) => {
                result?;
            }
            futures_util::future::Either::Right(_) => {
                return Err(worker::Error::RustError("R2 readiness timed out".into()));
            }
        }
        let issuer = context.env.var("MIKAKI_ISSUER")?.to_string();
        if configured_issuer(&issuer).is_none() {
            return Err(worker::Error::RustError("invalid issuer".into()));
        }
        let private_jwk = context.env.secret("OP_PRIVATE_JWK")?.to_string();
        let signer = WorkerTokenSigner::from_secret(&private_jwk).await?;
        let db = context.env.d1("DB")?;
        WorkerRuntimePolicy::from_db(&db).await?;
        let migration = db
            .prepare("SELECT group_concat(name, ',' ORDER BY id) AS name FROM d1_migrations")
            .first::<LatestMigrationRow>(None)
            .await?;
        if !migration
            .as_ref()
            .is_some_and(|row| owner_schema::ready(&row.name, env!("MIKAKI_LATEST_MIGRATION")))
        {
            return Err(worker::Error::RustError(
                "Worker migrations are incomplete".into(),
            ));
        }
        identity::passport_ready(&context.env).await?;
        let signing_key = db
            .prepare("SELECT public_jwk FROM signing_key WHERE active=1 AND kid=?1 AND algorithm=?2 LIMIT 1")
            .bind(&[
                wasm_bindgen::JsValue::from_str(signer.kid()),
                wasm_bindgen::JsValue::from_str(signer.algorithm()),
            ])?
            .first::<SigningPublicKeyRow>(None)
            .await?;
        if !signing_key.is_some_and(|row| signer.matches_public_jwk(&row.public_jwk)) {
            return Err(worker::Error::RustError(
                "signing key is unavailable".into(),
            ));
        }
        let response = context
            .env
            .service("USERINFO_CLAIMS")?
            .fetch("https://userinfo.internal/internal/ready", None)
            .await?;
        if response.status_code() != 204 {
            return Err(worker::Error::RustError(
                "claim Worker is unavailable".into(),
            ));
        }
        Ok::<(), worker::Error>(())
    };
    // Bound the complete read-only probe, including D1 and the Claim Worker.
    let ready = match futures_util::future::select(
        Box::pin(ready),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(5))),
    )
    .await
    {
        futures_util::future::Either::Left((result, _)) => result,
        futures_util::future::Either::Right(_) => {
            Err(worker::Error::RustError("readiness timed out".into()))
        }
    };
    if ready.is_err() {
        worker::console_warn!("readiness unavailable");
    }
    Ok(worker::Response::builder()
        .with_status(if ready.is_ok() { 204 } else { 503 })
        .with_header("Cache-Control", "no-store")?
        .empty())
}

#[cfg(all(target_arch = "wasm32", feature = "worker-entry"))]
#[worker::event(fetch)]
pub async fn main(
    req: worker::Request,
    env: worker::Env,
    ctx: worker::Context,
) -> worker::Result<worker::Response> {
    // The native callback host must not become a second OP origin. A browser
    // reaching the callback gets a fixed redirect that drops the code and
    // state query before displaying recovery instructions.
    let url = req.url()?;
    if matches!(
        url.host_str(),
        Some("app.mikaki.org" | "mikaki-native.tossa.app")
    ) {
        return match native_host_route(req.method() == worker::Method::Get, url.path()) {
            NativeHostRoute::Apple => app_association::apple_for_env(&env),
            NativeHostRoute::Android => app_association::android_for_env(&env),
            NativeHostRoute::CallbackFallback => app_association::callback_fallback(),
            NativeHostRoute::Help => app_association::callback_help(),
            NativeHostRoute::NotFound => Ok(worker::Response::builder()
                .with_status(404)
                .with_header("Cache-Control", "no-store")?
                .with_header("Referrer-Policy", "no-referrer")?
                .fixed(b"not found".to_vec())),
        };
    }
    if url.path().starts_with("/fonts/")
        && matches!(req.method(), worker::Method::Get | worker::Method::Head)
    {
        return env.service("FONT_ASSETS")?.fetch_request(req).await;
    }
    if !auth_resources::admit(&req, &env).await? {
        return auth_resources::limited();
    }
    if req.method() == worker::Method::Get
        && env
            .var("MIKAKI_ISSUER")
            .ok()
            .and_then(|value| configured_issuer(&value.to_string()))
            .is_some_and(|issuer| issuer == url.origin().ascii_serialization())
    {
        match url.path() {
            "/.well-known/apple-app-site-association" => {
                return app_association::apple_credentials_for_env(&env);
            }
            "/.well-known/assetlinks.json" => {
                return app_association::android_credentials_for_env(&env);
            }
            _ => {}
        }
    }
    let logout_context = std::rc::Rc::new(ctx);
    worker::Router::with_data(())
        .get_async("/", home::get)
        .get_async("/signin", passkey_login::web_signin)
        .get_async("/favicon.svg", branding::get)
        .get_async("/favicon.ico", branding::get)
        .get_async("/favicon-32x32.png", branding::get)
        .get_async("/health", |_req, _ctx| async { worker::Response::ok("ok") })
        .get_async("/ready", ready_route)
        .get_async("/version", |_req, ctx| async move {
            let version = match ctx
                .env
                .get_binding::<worker::WorkerVersionMetadata>("CF_VERSION_METADATA")
            {
                Ok(version) => version,
                Err(_) => return worker::Response::error("version metadata unavailable", 503),
            };
            let commit = env!("MIKAKI_SOURCE_COMMIT");
            worker::Response::builder()
                .with_header("Cache-Control", "no-store")?
                .from_json(&serde_json::json!({
                    "worker": "mikaki-op",
                    "version_id": version.id(),
                    "source_commit": if commit.is_empty() { None } else { Some(commit) },
                    "source_clean": env!("MIKAKI_SOURCE_CLEAN") == "true",
                    "build_profile": "default",
                }))
        })
        .get_async("/.well-known/openid-configuration", discovery_route)
        .get_async("/authorize", authorize::route)
        .get_async("/login", passkey_login::get)
        .get_async("/login/cue", passkey_login::cue)
        .get_async("/login/login.js", passkey_login::script)
        .get_async("/login/login.css", passkey_login::stylesheet)
        .get_async("/ui/product.css", passkey_login::product_stylesheet)
        .get_async("/ui/session-events.js", logout::script)
        .post_async("/login/finish", passkey_login::finish)
        .post_async("/login/deny", passkey_login::deny)
        .post_async("/register/start", enrollment::start)
        .post_async("/register/finish", enrollment::finish)
        .get_async("/enroll", enrollment::entry)
        .get_async("/waitlist", enrollment_waitlist::page)
        .get_async("/waitlist/waitlist.js", enrollment_waitlist::script)
        .post_async("/waitlist/request", enrollment_waitlist::request)
        .post_async("/waitlist/confirm", enrollment_waitlist::confirm)
        .get_async("/admin/waitlist", enrollment_waitlist::list)
        .post_async("/admin/waitlist/start", admin_invitations::start)
        .get_async("/enroll/complete", enrollment::complete)
        .get_async("/enroll/complete.js", enrollment::complete_script)
        .post_async("/admin/invitations/start", admin_invitations::start)
        .post_async("/admin/invitations/finish", admin_invitations::finish)
        .post_async("/session/check", session_check::check)
        .get_async("/account/email", verified_email::status)
        .post_async("/account/email/start", verified_email::start)
        .post_async("/account/email/confirm", verified_email::confirm)
        .post_async("/account/email/release", verified_email::release)
        .post_async("/account/email/remove", verified_email::remove)
        .post_async("/dbsc/register", dbsc::register)
        .post_async("/dbsc/refresh", dbsc::refresh)
        .post_async("/native/session", native_session::session)
        .get_async("/logout", logout::get)
        .post_async("/logout", {
            let logout_context = std::rc::Rc::clone(&logout_context);
            move |request, route_context| {
                let logout_context = std::rc::Rc::clone(&logout_context);
                async move { logout::post(request, route_context, logout_context).await }
            }
        })
        .get_async("/admin", admin_invitations::page)
        .get_async("/admin/admin.js", admin_invitations::script)
        .get_async("/jwks", jwks_route)
        .get_async("/userinfo", userinfo::route)
        .post_async("/userinfo", userinfo::route)
        .post_async("/token", token_route)
        .post_async("/par", par::route)
        .get_async("/identity", identity::manage_get)
        .get_async("/identity/ready", identity::ready)
        .post_async("/identity/erase", identity::manage_post)
        .post_async("/identity/passport/intake", identity::passport_intake)
        .get_async("/identity/passport/approve", identity::passport_approve_get)
        .post_async(
            "/identity/passport/approve",
            identity::passport_approve_post,
        )
        .post_async("/identity/passport/poll", identity::passport_poll)
        .get_async(
            "/identity/issuer/types/passport-dg1",
            identity::passport_type_metadata,
        )
        .post_async("/identity/intake", identity::intake)
        .get_async("/identity/approve", identity::approve_get)
        .post_async("/identity/approve", identity::approve_post)
        .post_async("/identity/poll", identity::poll)
        .get_async("/identity/documents", identity::documents)
        .delete_async("/identity/documents/:document", identity::revoke)
        .get_async(
            "/.well-known/openid-credential-issuer/identity/issuer",
            identity::metadata,
        )
        .get_async(
            "/.well-known/oauth-authorization-server/identity/issuer",
            identity::oauth_metadata,
        )
        .get_async("/identity/issuer/jwks", identity::jwks)
        .get_async(
            "/identity/issuer/types/linked-document",
            identity::type_metadata,
        )
        .post_async("/identity/release", identity::release_post)
        .get_async("/identity/issuer/authorize", identity::authorize_get)
        .post_async("/identity/issuer/authorize", identity::authorize_post)
        .post_async("/identity/issuer/par", identity::par)
        .post_async("/identity/issuer/token", identity::token)
        .post_async("/identity/issuer/nonce", identity::nonce)
        .post_async("/identity/issuer/credential", identity::credential)
        .post_async("/identity/attester/challenge", identity::attester_challenge)
        .post_async("/identity/attester/attestation", identity::attester_redeem)
        .get_async("/vault", vault_ui::page)
        .get_async("/vault/session", vault_ui::session)
        .get_async(
            "/vault/record-recipient-keys/userinfo",
            vault_record_sharing::recipient,
        )
        .get_async(
            "/vault/records/personal/name/sharing",
            vault_record_sharing::status,
        )
        .post_async(
            "/vault/records/personal/name/sharing",
            vault_record_sharing::share,
        )
        .delete_async(
            "/vault/records/personal/name/sharing",
            vault_record_sharing::revoke,
        )
        .get_async(
            "/vault/records/personal/name/releases",
            vault_claim_releases::status_record,
        )
        .post_async(
            "/vault/records/personal/name/releases",
            vault_claim_releases::grant_record,
        )
        .delete_async(
            "/vault/records/personal/name/releases",
            vault_claim_releases::revoke_record,
        )
        .get_async("/vault/records/:collection", vault_owner_records::list)
        .get_async(
            "/vault/records/:collection/:record",
            vault_owner_records::get,
        )
        .put_async(
            "/vault/records/:collection/:record",
            vault_owner_records::put,
        )
        .delete_async(
            "/vault/records/:collection/:record",
            vault_owner_records::delete,
        )
        .get_async("/vault/owner-key", vault_owner_keys::get)
        .put_async("/vault/owner-key", vault_owner_keys::create)
        .get_async(
            "/vault/owner-key/login-wrap",
            vault_owner_keys::get_login_wrap,
        )
        .put_async(
            "/vault/owner-key/login-wrap",
            vault_owner_keys::add_login_wrap,
        )
        .get_async("/vault/owner-key/wrappers", vault_owner_keys::wrappers)
        .put_async("/vault/owner-key/wrappers", vault_owner_keys::add_wrapper)
        .delete_async(
            "/vault/owner-key/wrappers",
            vault_owner_keys::remove_wrapper,
        )
        .get_async("/vault/passkeys", owner_passkeys::list)
        .post_async("/vault/passkeys/start", owner_passkeys::start)
        .post_async("/vault/passkeys/finish", owner_passkeys::finish)
        .get_async("/vault/vault.js", vault_ui::script)
        .run(req, env)
        .await
        .or_else(|error| {
            if error.to_string().contains("auth_capacity_exceeded") {
                auth_resources::limited()
            } else {
                Err(error)
            }
        })
}

#[cfg(any(test, all(target_arch = "wasm32", feature = "worker-entry")))]
#[derive(Debug, PartialEq, Eq)]
enum NativeHostRoute {
    Apple,
    Android,
    CallbackFallback,
    Help,
    NotFound,
}

#[cfg(any(test, all(target_arch = "wasm32", feature = "worker-entry")))]
fn native_host_route(is_get: bool, path: &str) -> NativeHostRoute {
    match (is_get, path) {
        (true, "/.well-known/apple-app-site-association") => NativeHostRoute::Apple,
        (true, "/.well-known/assetlinks.json") => NativeHostRoute::Android,
        (true, "/oidc/native/callback") => NativeHostRoute::CallbackFallback,
        (true, "/identity/issuance/callback") => NativeHostRoute::CallbackFallback,
        (true, "/native-link-help") => NativeHostRoute::Help,
        _ => NativeHostRoute::NotFound,
    }
}

#[cfg(test)]
mod native_host_tests {
    use super::{NativeHostRoute, native_host_route};

    #[test]
    fn native_host_exposes_association_and_callback_recovery() {
        assert_eq!(
            native_host_route(true, "/.well-known/apple-app-site-association"),
            NativeHostRoute::Apple
        );
        assert_eq!(
            native_host_route(true, "/.well-known/assetlinks.json"),
            NativeHostRoute::Android
        );
        assert_eq!(
            native_host_route(true, "/oidc/native/callback"),
            NativeHostRoute::CallbackFallback
        );
        assert_eq!(
            native_host_route(true, "/identity/issuance/callback"),
            NativeHostRoute::CallbackFallback
        );
        assert_eq!(
            native_host_route(true, "/native-link-help"),
            NativeHostRoute::Help
        );
        for path in ["/authorize", "/token", "/jwks"] {
            assert_eq!(native_host_route(true, path), NativeHostRoute::NotFound);
        }
        assert_eq!(
            native_host_route(false, "/oidc/native/callback"),
            NativeHostRoute::NotFound
        );
        assert_eq!(
            native_host_route(false, "/identity/issuance/callback"),
            NativeHostRoute::NotFound
        );
        assert_eq!(
            native_host_route(false, "/.well-known/apple-app-site-association"),
            NativeHostRoute::NotFound
        );
    }
}

#[cfg(all(target_arch = "wasm32", feature = "worker-entry"))]
#[worker::event(scheduled)]
pub async fn scheduled(
    event: worker::ScheduledEvent,
    env: worker::Env,
    _ctx: worker::ScheduleContext,
) {
    if enrollment_mail::run_due(&env).await.is_err() {
        worker::console_error!("{{\"event\":\"enrollment_mail_delivery_failure\"}}");
    }
    if verified_email::collect(&env).await.is_err() {
        worker::console_error!("{{\"event\":\"verified_email_gc_failure\"}}");
    }
    if matches!(event.cron().as_str(), "*/10 * * * *" | "0 3 * * *")
        && vault_gc::run(&env, event.schedule() as u64).await.is_err()
    {
        worker::console_error!("{{\"event\":\"vault_gc_failure\"}}");
    }
    if auth_resources::collect(&env).await.is_err() {
        worker::console_error!("{{\"event\":\"auth_gc_failure\"}}");
    }
    if identity::purge(&env).await.is_err() {
        worker::console_error!("{{\"event\":\"identity_gc_failure\"}}");
    }
    if logout_delivery::run_due(&env).await.is_err() {
        worker::console_error!("{{\"event\":\"logout_delivery_failure\"}}");
    }
    if event.cron() == "* * * * *"
        && vault_owner_records::collect(&env, event.schedule() as u64)
            .await
            .is_err()
    {
        worker::console_error!("{{\"event\":\"owner_record_gc_failure\"}}");
    }
}
