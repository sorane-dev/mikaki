//! OIDC UserInfo endpoint (`/userinfo`) with Bearer and DPoP resource protection.
use super::*;

#[derive(Deserialize)]
struct UserInfoScopeRow {
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserInfoNameRow {
    name: String,
}

#[derive(Deserialize)]
struct TokenBindingRow {
    dpop_jkt: Option<String>,
}

#[derive(Serialize)]
struct UserInfoResponse {
    sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mikaki_linked_document: Option<serde_json::Value>,
}

async fn userinfo_name(
    env: &worker::Env,
    db: &worker::d1::D1Database,
    token_hash: &str,
) -> worker::Result<Option<String>> {
    use wasm_bindgen::JsValue;

    let scope = db
        .prepare(
            "SELECT cc.scope FROM token_issue ti \
         JOIN authorization_code ac ON ac.code_hash=ti.code_hash \
         JOIN code_context cc ON cc.code_hash=ac.code_hash \
         JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
         WHERE ti.access_hash=?1 AND ti.revoked=0 AND ti.access_expires_at>unixepoch()",
        )
        .bind(&[JsValue::from_str(token_hash)])?
        .first::<UserInfoScopeRow>(None)
        .await?;
    let Some(scope) = scope else {
        return Err(worker::Error::RustError("invalid_token".into()));
    };
    if scope.scope == "openid" || scope.scope == "openid email profile" {
        return Ok(None);
    }
    if !matches!(scope.scope.as_str(), "openid profile" | "profile openid") {
        return Err(worker::Error::RustError("invalid_token".into()));
    }
    let body = serde_json::json!({"access_hash": token_hash}).to_string();
    let mut init = worker::RequestInit::new();
    init.with_method(worker::Method::Post)
        .with_body(Some(JsValue::from_str(&body)));
    init.headers.set("Content-Type", "application/json")?;
    let mut response = env
        .service("USERINFO_CLAIMS")?
        .fetch("https://userinfo.internal/internal/claims/name", Some(init))
        .await?;
    if response.status_code() == 204 {
        return Ok(None);
    }
    if response.status_code() != 200 {
        return Err(worker::Error::RustError("claim release unavailable".into()));
    }
    let bytes = response.bytes().await?;
    if bytes.len() > 2048 {
        return Err(worker::Error::RustError("claim release unavailable".into()));
    }
    let value: UserInfoNameRow = serde_json::from_slice(&bytes)
        .map_err(|_| worker::Error::RustError("claim release unavailable".into()))?;
    if value.name.is_empty() || value.name.len() > 1024 {
        return Err(worker::Error::RustError("claim release unavailable".into()));
    }
    Ok(Some(value.name))
}

async fn userinfo_email(
    env: &worker::Env,
    db: &worker::d1::D1Database,
    token_hash: &str,
) -> worker::Result<Option<String>> {
    if !env
        .var("MIKAKI_VERIFIED_EMAIL")
        .is_ok_and(|v| v.to_string() == "on")
    {
        return Ok(None);
    }
    #[derive(Deserialize)]
    struct Email {
        email: String,
    }
    Ok(db.prepare("SELECT er.email FROM token_issue ti JOIN authorization_code ac ON ac.code_hash=ti.code_hash JOIN authorization_email_scope es ON es.code_hash=ac.code_hash JOIN code_context cc ON cc.code_hash=ac.code_hash AND cc.scope IN ('openid','openid profile','profile openid') JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid JOIN client_session cs ON cs.client_id=ac.client_id AND cs.sid=ac.sid JOIN eligible_verified_email_release er ON er.client_id=ac.client_id AND er.account_id=cs.account_id WHERE ti.access_hash=?1 AND ti.revoked=0 AND ti.access_expires_at>unixepoch() LIMIT 1").bind(&[wasm_bindgen::JsValue::from_str(token_hash)])?.first::<Email>(None).await?.map(|r| r.email))
}

async fn userinfo_access_email(
    env: &worker::Env,
    db: &worker::d1::D1Database,
    token_hash: &str,
) -> worker::Result<Option<String>> {
    let Some(client_id) = access_secret_client(env)? else {
        return Ok(None);
    };
    #[derive(Deserialize)]
    struct EmailRow {
        email: String,
    }
    let row = db
        .prepare(
            "SELECT b.email FROM token_issue ti \
        JOIN authorization_code ac ON ac.code_hash=ti.code_hash \
        JOIN code_context cc ON cc.code_hash=ac.code_hash \
        JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
        JOIN access_email_binding b ON b.client_id=v.client_id AND b.account_id=v.account_id \
        WHERE ti.access_hash=?1 AND ti.revoked=0 AND ti.access_expires_at>unixepoch() \
        AND ac.client_id=?2 AND cc.scope='openid email profile' AND b.active=1 \
        AND b.revision=ti.access_email_revision",
        )
        .bind(&[
            wasm_bindgen::JsValue::from_str(token_hash),
            wasm_bindgen::JsValue::from_str(&client_id),
        ])?
        .first::<EmailRow>(None)
        .await?;
    Ok(row.map(|row| row.email))
}

async fn userinfo_profile_email(
    env: &worker::Env,
    db: &worker::d1::D1Database,
    token_hash: &str,
) -> worker::Result<Option<String>> {
    let verified = userinfo_email(env, db, token_hash).await?;
    let access = userinfo_access_email(env, db, token_hash).await?;
    match (verified, access) {
        (Some(_), Some(_)) => Err(worker::Error::RustError("invalid_token".into())),
        (Some(email), None) | (None, Some(email)) => Ok(Some(email)),
        (None, None) => Ok(None),
    }
}

fn userinfo_unavailable() -> worker::Result<worker::Response> {
    Ok(worker::Response::builder()
        .with_status(503)
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .with_header("Retry-After", "5")?
        .empty())
}

pub(super) async fn route(
    request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    match route_inner(request, context).await {
        Ok(response) => Ok(response),
        Err(_) => userinfo_unavailable(),
    }
}

async fn route_inner(
    mut request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    let header = request.headers().get("authorization")?;
    let requested_dpop = header
        .as_deref()
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("DPoP"));
    let unauthorized = || {
        worker::Response::builder()
            .with_status(401)
            .with_header("Cache-Control", "no-store")?
            .with_header("Pragma", "no-cache")?
            .with_header(
                "WWW-Authenticate",
                if requested_dpop {
                    "DPoP error=\"invalid_token\", algs=\"ES256\""
                } else {
                    "Bearer error=\"invalid_token\""
                },
            )?
            .from_json(&TokenEndpointErrorBody {
                error: "invalid_token".into(),
            })
    };
    if fapi2_deployment(&context.env)? && !requested_dpop {
        return unauthorized();
    }
    if request.url()?.query_pairs().next().is_some() {
        return worker::Response::builder()
            .with_status(400)
            .with_header("Cache-Control", "no-store")?
            .from_json(&TokenEndpointErrorBody {
                error: "invalid_request".into(),
            });
    }
    let token = if let Some(header) = header {
        if request.method() == worker::Method::Post {
            let db = context.env.d1("DB")?;
            let policy = WorkerRuntimePolicy::from_db(&db).await?;
            if !read_bounded_body(&mut request, policy.form_body_bytes)
                .await?
                .is_empty()
            {
                return unauthorized();
            }
        }
        let Some((scheme, token)) = header.split_once(' ') else {
            return unauthorized();
        };
        if !scheme.eq_ignore_ascii_case("Bearer") && !scheme.eq_ignore_ascii_case("DPoP") {
            return unauthorized();
        }
        token.to_owned()
    } else if request.method() == worker::Method::Post && conformance_deployment(&context.env)? {
        let Some(content_type) = request.headers().get("content-type")? else {
            return unauthorized();
        };
        if !content_type.split(';').next().is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        }) {
            return unauthorized();
        }
        let db = context.env.d1("DB")?;
        let policy = WorkerRuntimePolicy::from_db(&db).await?;
        let body = read_bounded_body(&mut request, policy.form_body_bytes).await?;
        let fields = url::form_urlencoded::parse(body.as_bytes()).collect::<Vec<_>>();
        match fields.as_slice() {
            [(key, value)] if key == "access_token" => value.to_string(),
            _ => return unauthorized(),
        }
    } else {
        return unauthorized();
    };
    if token.len() != 43
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return unauthorized();
    }
    let accept_jwt = request.headers().get("accept")?.is_some_and(|header| {
        header.split(',').any(|part| {
            part.split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/jwt"))
        })
    });
    let token_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
    let now = now_seconds().ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let db = context.env.d1("DB")?;
    let sub = if requested_dpop {
        let invalid_proof = || {
            worker::Response::builder()
                .with_status(401)
                .with_header("Cache-Control", "no-store")?
                .with_header("Pragma", "no-cache")?
                .with_header(
                    "WWW-Authenticate",
                    "DPoP error=\"invalid_dpop_proof\", algs=\"ES256\"",
                )?
                .from_json(&TokenEndpointErrorBody {
                    error: "invalid_dpop_proof".into(),
                })
        };
        let issuer = configured_issuer(&context.env.var("MIKAKI_ISSUER")?.to_string())
            .ok_or_else(|| worker::Error::RustError("server_error".into()))?;
        let endpoint = format!("{issuer}/userinfo");
        if request.url()?.to_string() != endpoint {
            return unauthorized();
        }
        let binding = db
            .prepare(
                "SELECT ti.dpop_jkt FROM token_issue ti \
                JOIN authorization_code ac ON ac.code_hash=ti.code_hash \
                JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
                WHERE ti.access_hash=?1 AND ti.revoked=0 \
                AND ti.access_expires_at>CAST(strftime('%s','now') AS INTEGER)",
            )
            .bind(&[wasm_bindgen::JsValue::from_str(&token_hash)])?
            .first::<TokenBindingRow>(None)
            .await?;
        let Some(jkt) = binding.and_then(|row| row.dpop_jkt) else {
            return unauthorized();
        };
        let require_nonce = dpop_nonce_required(&context.env)?;
        let challenge = if require_nonce {
            Some(
                dpop::current_nonce(
                    &db,
                    dpop::NonceScope::ResourceServer,
                    &mut WorkersCryptoRandom,
                )
                .await?,
            )
        } else {
            None
        };
        let Some(compact) = request.headers().get("dpop")? else {
            if let Some(nonce) = challenge.as_deref() {
                return dpop_nonce_error_response(nonce, true);
            }
            return invalid_proof();
        };
        let method = match request.method() {
            worker::Method::Get => "GET",
            worker::Method::Post => "POST",
            _ => return unauthorized(),
        };
        let Ok(proof) = mikaki_oidc::verify_dpop_proof_async(
            &compact,
            method,
            &endpoint,
            mikaki_oidc::DpopTarget::Resource {
                access_token: &token,
                thumbprint: &jkt,
            },
            now,
        )
        .await
        else {
            return invalid_proof();
        };
        if let Some(nonce) = challenge.as_deref()
            && !dpop::accepts_nonce(&db, dpop::NonceScope::ResourceServer, proof.nonce()).await?
        {
            return dpop_nonce_error_response(nonce, true);
        }
        let mut receipt = [0u8; 32];
        mikaki_oidc::CryptographicRandom::fill(&mut WorkersCryptoRandom, &mut receipt)
            .map_err(|_| worker::Error::RustError("server_error".into()))?;
        let Some(sub) = dpop::authorize_resource(
            &db,
            &proof,
            &URL_SAFE_NO_PAD.encode(receipt),
            &token_hash,
            require_nonce,
        )
        .await?
        else {
            return invalid_proof();
        };
        sub
    } else {
        let subject = db
            .prepare(
                "SELECT v.sub FROM token_issue ti \
                 JOIN authorization_code ac ON ac.code_hash=ti.code_hash \
                 JOIN valid_client_session v ON v.client_id=ac.client_id AND v.sid=ac.sid \
                 WHERE ti.access_hash=?1 AND ti.revoked=0 AND ti.access_expires_at>?2 AND ti.dpop_jkt IS NULL",
            )
            .bind(&[
                wasm_bindgen::JsValue::from_str(&token_hash),
                wasm_bindgen::JsValue::from_f64(now as f64),
            ])?
            .first::<UserInfoRow>(None)
            .await?;
        let Some(subject) = subject else {
            return unauthorized();
        };
        subject.sub
    };
    if let Some(response) =
        identity::age_request::userinfo(&context.env, &db, &token_hash, &sub, accept_jwt).await?
    {
        return Ok(response);
    }
    let name = userinfo_name(&context.env, &db, &token_hash).await?;
    let document = identity::userinfo(&context.env, &db, &token_hash).await?;
    let email = userinfo_profile_email(&context.env, &db, &token_hash).await?;
    worker::Response::builder()
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .from_json(&UserInfoResponse {
            sub,
            name,
            email_verified: email.as_ref().map(|_| true),
            email,
            mikaki_linked_document: document,
        })
}
