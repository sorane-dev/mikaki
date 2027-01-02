//! Client authentication, code exchange and replay revocation.
use super::*;

mod client_auth;
mod exchange;

pub(super) use client_auth::*;
pub(super) use exchange::*;

#[cfg(target_arch = "wasm32")]
pub(super) async fn read_bounded_body(
    request: &mut worker::Request,
    maximum_bytes: usize,
) -> worker::Result<String> {
    use futures_util::StreamExt;

    let mut stream = request.stream()?;
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if body.len().saturating_add(chunk.len()) > maximum_bytes {
            return Err(worker::Error::RustError("invalid_request".into()));
        }
        body.extend_from_slice(&chunk);
    }
    String::from_utf8(body).map_err(|_| worker::Error::RustError("invalid_request".into()))
}

#[cfg(target_arch = "wasm32")]
pub(super) fn oauth_error_response(
    code: &str,
    status: u16,
    basic_challenge: bool,
) -> worker::Result<worker::Response> {
    let body = TokenEndpointErrorBody {
        error: code.to_owned(),
    };
    let builder = worker::Response::builder()
        .with_status(status)
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?;
    let builder = if basic_challenge && status == 401 {
        builder.with_header("WWW-Authenticate", "Basic realm=\"mikaki-token\"")?
    } else {
        builder
    };
    builder.from_json(&body)
}

#[cfg(target_arch = "wasm32")]
pub(super) fn oauth_error_from_worker(error: worker::Error) -> (&'static str, u16) {
    match error {
        worker::Error::RustError(code) if code == "invalid_request" => ("invalid_request", 400),
        worker::Error::RustError(code) if code == "unsupported_grant_type" => {
            ("unsupported_grant_type", 400)
        }
        worker::Error::RustError(code) if code == "invalid_client" => ("invalid_client", 401),
        worker::Error::RustError(code) if code == "invalid_grant" => ("invalid_grant", 400),
        worker::Error::RustError(code) if code == "invalid_target" => ("invalid_target", 400),
        worker::Error::RustError(code) if code == "invalid_dpop_proof" => {
            ("invalid_dpop_proof", 400)
        }
        worker::Error::RustError(code) if code == "use_dpop_nonce" => ("use_dpop_nonce", 400),
        _ => ("server_error", 500),
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn configured_issuer(input: &str) -> Option<String> {
    if input.len() < 9
        || input.len() > 2048
        || !input.starts_with("https://")
        || input.ends_with('/')
        || input
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || input.contains(['?', '#'])
    {
        return None;
    }
    let remainder = input.strip_prefix("https://")?;
    let authority = remainder.split('/').next()?;
    if authority.is_empty() || authority.contains('@') || authority != remainder {
        return None;
    }
    Some(input.to_owned())
}

#[cfg(target_arch = "wasm32")]
pub(super) fn conformance_deployment(env: &worker::Env) -> worker::Result<bool> {
    match env.var("MIKAKI_DEPLOYMENT_PROFILE") {
        Err(_) => Ok(false),
        Ok(value) if value.to_string() == "normal" => Ok(false),
        Ok(value) if value.to_string() == "fapi2" => Ok(false),
        Ok(value) if value.to_string() == "conformance" => Ok(true),
        _ => Err(worker::Error::RustError(
            "invalid deployment profile".into(),
        )),
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn fapi2_deployment(env: &worker::Env) -> worker::Result<bool> {
    match env.var("MIKAKI_DEPLOYMENT_PROFILE") {
        Err(_) => Ok(false),
        Ok(value) if value.to_string() == "normal" || value.to_string() == "conformance" => {
            Ok(false)
        }
        Ok(value) if value.to_string() == "fapi2" => Ok(true),
        _ => Err(worker::Error::RustError(
            "invalid deployment profile".into(),
        )),
    }
}

/// A single explicitly configured production client may use a shared secret.
/// This is disabled by default and never applies to the FAPI profile.
#[cfg(target_arch = "wasm32")]
pub(super) fn access_secret_client(env: &worker::Env) -> worker::Result<Option<String>> {
    let Ok(value) = env.var("MIKAKI_ACCESS_SECRET_CLIENT_ID") else {
        return Ok(None);
    };
    let value = value.to_string();
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(worker::Error::RustError(
            "invalid Access client configuration".into(),
        ));
    }
    if conformance_deployment(env)? || fapi2_deployment(env)? {
        return Err(worker::Error::RustError(
            "invalid Access client profile".into(),
        ));
    }
    Ok(Some(value))
}

#[cfg(target_arch = "wasm32")]
pub(super) fn normal_secret_basic_enabled(env: &worker::Env) -> worker::Result<bool> {
    let enabled = match env.var("MIKAKI_CLIENT_SECRET_BASIC") {
        Err(_) => false,
        Ok(value) if value.to_string() == "off" => false,
        Ok(value) if value.to_string() == "on" => true,
        _ => {
            return Err(worker::Error::RustError(
                "invalid client secret mode".into(),
            ));
        }
    };
    Ok(enabled && !conformance_deployment(env)? && !fapi2_deployment(env)?)
}

#[cfg(target_arch = "wasm32")]
pub(super) fn dpop_nonce_required(env: &worker::Env) -> worker::Result<bool> {
    if fapi2_deployment(env)? {
        return Ok(true);
    }
    match env.var("MIKAKI_DPOP_NONCE_MODE") {
        Err(_) => Ok(false),
        Ok(value) if value.to_string() == "off" => Ok(false),
        Ok(value) if value.to_string() == "required" => Ok(true),
        _ => Err(worker::Error::RustError("invalid DPoP nonce mode".into())),
    }
}

#[cfg(target_arch = "wasm32")]
pub(super) fn dpop_nonce_error_response(
    nonce: &str,
    resource: bool,
) -> worker::Result<worker::Response> {
    let builder = worker::Response::builder()
        .with_status(if resource { 401 } else { 400 })
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .with_header("DPoP-Nonce", nonce)?;
    let builder = if resource {
        builder.with_header("WWW-Authenticate", "DPoP error=\"use_dpop_nonce\"")?
    } else {
        builder
    };
    builder.from_json(&TokenEndpointErrorBody {
        error: "use_dpop_nonce".into(),
    })
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn issue_token_response(
    request: &mut worker::Request,
    env: &worker::Env,
) -> worker::Result<TokenEndpointSuccess> {
    let db = env.d1("DB")?;
    let policy = WorkerRuntimePolicy::from_db(&db).await?;
    let issuer = env
        .var("MIKAKI_ISSUER")
        .map_err(|_| worker::Error::RustError("server_error".into()))?
        .to_string();
    let issuer = configured_issuer(&issuer)
        .ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let token_endpoint = format!("{issuer}/token");
    if request.url()?.to_string() != token_endpoint {
        return Err(worker::Error::RustError("invalid_client".into()));
    }
    let content_type = request
        .headers()
        .get("content-type")?
        .ok_or_else(|| worker::Error::RustError("invalid_request".into()))?;
    if !content_type.split(';').next().is_some_and(|value| {
        value
            .trim()
            .eq_ignore_ascii_case("application/x-www-form-urlencoded")
    }) {
        return Err(worker::Error::RustError("invalid_request".into()));
    }
    let body = read_bounded_body(request, policy.form_body_bytes).await?;
    let authorization = request.headers().get("authorization")?;
    let conformance = conformance_deployment(env)?;
    let fapi = fapi2_deployment(env)?;
    let normal_secret_basic = normal_secret_basic_enabled(env)?;
    let access_client = access_secret_client(env)?;
    let now = now_seconds().ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let mut random = WorkersCryptoRandom;
    let dpop_proof = if let Some(compact) = request.headers().get("dpop")? {
        Some(
            mikaki_oidc::verify_dpop_proof_async(
                &compact,
                "POST",
                &token_endpoint,
                mikaki_oidc::DpopTarget::Token,
                now,
            )
            .await
            .map_err(|_| worker::Error::RustError("invalid_dpop_proof".into()))?,
        )
    } else {
        None
    };
    if fapi && dpop_proof.is_none() {
        return Err(worker::Error::RustError("invalid_dpop_proof".into()));
    }
    let require_nonce = dpop_nonce_required(env)?;
    if require_nonce && let Some(proof) = &dpop_proof {
        let _ =
            dpop::current_nonce(&db, dpop::NonceScope::AuthorizationServer, &mut random).await?;
        if !dpop::accepts_nonce(&db, dpop::NonceScope::AuthorizationServer, proof.nonce()).await? {
            return Err(worker::Error::RustError("use_dpop_nonce".into()));
        }
    }
    let authenticated = if let Some(header) = authorization.as_deref() {
        if !conformance && !normal_secret_basic && access_client.is_none() {
            return Err(worker::Error::RustError("invalid_client".into()));
        }
        authenticate_secret_token_request(
            &db,
            secret_form(&body)?,
            Some(header),
            SecretAuthContext {
                token_endpoint: &token_endpoint,
                now,
                policy: &policy,
                conformance,
                normal_secret_basic,
                access_client_id: access_client.as_deref(),
            },
            &mut random,
        )
        .await?
    } else if (conformance || access_client.is_some())
        && let Ok(form) = secret_form(&body)
        && form.client_secret.is_some()
    {
        authenticate_secret_token_request(
            &db,
            form,
            None,
            SecretAuthContext {
                token_endpoint: &token_endpoint,
                now,
                policy: &policy,
                conformance,
                normal_secret_basic,
                access_client_id: access_client.as_deref(),
            },
            &mut random,
        )
        .await?
    } else if !conformance
        && !fapi
        && serde_urlencoded::from_str::<mikaki_oidc::PublicTokenEndpointInput>(&body).is_ok()
    {
        accept_native_token_request(&db, &body, &token_endpoint, now, &mut random).await?
    } else {
        let input = parse_token_endpoint_form(&body, &policy, fapi)?;
        authenticate_token_request(
            &db,
            input,
            TokenAuthContext {
                token_endpoint: &token_endpoint,
                issuer: &issuer,
                fapi,
                now,
                policy: &policy,
            },
            &mut random,
        )
        .await?
    };
    let dpop_receipt = if let Some(proof) = &dpop_proof {
        let mut receipt = [0u8; 32];
        mikaki_oidc::CryptographicRandom::fill(&mut random, &mut receipt)
            .map_err(|_| worker::Error::RustError("server_error".into()))?;
        let receipt = URL_SAFE_NO_PAD.encode(receipt);
        dpop::accept_token_proof(&db, proof, &receipt, require_nonce).await?;
        Some(receipt)
    } else {
        None
    };
    let private_jwk = env
        .secret("OP_PRIVATE_JWK")
        .map_err(|_| worker::Error::RustError("server_error".into()))?
        .to_string();
    let signer = WorkerTokenSigner::from_secret(&private_jwk).await?;
    let context = load_authorization_code_context(
        &db,
        &authenticated,
        &signer,
        fapi,
        access_client.as_deref(),
        dpop_proof.as_ref(),
        &mut random,
    )
    .await?;
    if context.access_email.is_none()
        && context.scope.split(' ').any(|s| s == "email")
        && !env
            .var("MIKAKI_VERIFIED_EMAIL")
            .is_ok_and(|v| v.to_string() == "on")
    {
        return Err(worker::Error::RustError("invalid_grant".into()));
    }
    let response = commit_authorization_code_exchange(
        &db,
        CodeExchangeCommit {
            input: &authenticated,
            context: &context,
            signer: &signer,
            issuer: &issuer,
            now,
            access_ttl_seconds: policy.access_token_ttl_seconds(),
            id_token_ttl_seconds: policy.id_token_ttl_seconds(),
            response_bytes: policy.response_bytes(),
            dpop_proof: dpop_proof.as_ref().zip(dpop_receipt.as_deref()),
            fapi,
        },
        &mut random,
    )
    .await?;
    Ok(response)
}

#[cfg(target_arch = "wasm32")]
pub(super) async fn token_route(
    mut request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    let basic_challenge = request
        .headers()
        .get("authorization")?
        .and_then(|header| header.split_once(' ').map(|(scheme, _)| scheme.to_owned()))
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("Basic"));
    match issue_token_response(&mut request, &context.env).await {
        Ok(body) => worker::Response::builder()
            .with_header("Cache-Control", "no-store")?
            .with_header("Pragma", "no-cache")?
            .from_json(&body),
        Err(error) => {
            let (code, status) = oauth_error_from_worker(error);
            if code == "use_dpop_nonce" {
                let db = context.env.d1("DB")?;
                let nonce = dpop::current_nonce(
                    &db,
                    dpop::NonceScope::AuthorizationServer,
                    &mut WorkersCryptoRandom,
                )
                .await?;
                return dpop_nonce_error_response(&nonce, false);
            }
            oauth_error_response(code, status, basic_challenge)
        }
    }
}
