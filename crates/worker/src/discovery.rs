//! OIDC discovery metadata, JWKS endpoint, and readiness probe.
use super::*;

#[cfg(target_arch = "wasm32")]
pub(crate) async fn jwks_route(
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
pub(crate) async fn discovery_route(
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
pub(crate) fn authorized_ready(request: &worker::Request, env: &worker::Env) -> bool {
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
pub(crate) async fn ready_route(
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
