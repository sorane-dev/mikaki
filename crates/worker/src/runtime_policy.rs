//! Worker runtime policy loading, form parsing, cookie extraction, and clock helpers.
use super::*;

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
    pub(crate) assertion: mikaki_oidc::ClientAssertionPolicy,
    pub(crate) authorization_code_ttl_seconds: u64,
    pub(crate) request_target_bytes: usize,
    pub(crate) parameter_count: usize,
    pub(crate) state_bytes: usize,
    pub(crate) nonce_bytes: usize,
    pub(crate) jwt_bytes: usize,
    pub(crate) form_body_bytes: usize,
    pub(crate) token_rate_window_seconds: u64,
    pub(crate) token_attempts_per_client: u64,
    pub(crate) sso_absolute_ttl_seconds: u64,
    pub(crate) access_token_ttl_seconds: u64,
    pub(crate) id_token_ttl_seconds: u64,
    pub(crate) response_bytes: usize,
    pub(crate) policy_revision: String,
    pub(crate) projection_revision: String,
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
pub(crate) fn browser_cookie(
    request: &worker::Request,
    cookie_name: &str,
) -> worker::Result<Option<String>> {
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
pub(crate) fn loopback_redirect_template(actual: &str) -> Option<String> {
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
pub(crate) fn now_seconds() -> Option<u64> {
    let milliseconds = js_sys::Date::now();
    if milliseconds.is_finite() && milliseconds >= 0.0 {
        Some((milliseconds / 1000.0).floor() as u64)
    } else {
        None
    }
}
