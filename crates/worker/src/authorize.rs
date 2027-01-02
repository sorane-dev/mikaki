//! OIDC / FAPI 2.0 authorization endpoint (`/authorize`).
//!
//! Resolves optional PAR references, validates client/redirect registration and
//! OAuth/OIDC/FAPI2 parameters, enforces SSO and connection-review requirements,
//! and issues authorization codes atomically via D1 `atomic_guard` batches.
use super::*;
use wasm_bindgen::JsValue;

#[derive(Deserialize)]
struct AuthorizationContextRow {
    client_revision: i64,
    sector_identifier: String,
    sso_id: String,
    account_id: String,
    parent_expires_at: i64,
    auth_time: i64,
    connection_reviewed: i64,
}

#[derive(Deserialize)]
struct ClientRegistrationRow {
    client_revision: i64,
    sector_identifier: String,
    allow_missing_pkce: i64,
}

struct ParsedAuthorizationParameters {
    values: HashMap<String, String>,
    duplicates: HashSet<String>,
    too_many: bool,
}

enum AuthorizeStep<T> {
    Continue(T),
    Respond(worker::Response),
}

struct InteractionTarget<'a> {
    issuer: &'a str,
    client_id: &'a str,
    redirect_uri: &'a str,
    state: Option<&'a str>,
    requested_scope: &'a str,
}

impl InteractionTarget<'_> {
    async fn respond(
        &self,
        request: &worker::Request,
        db: &worker::d1::D1Database,
        error: &str,
        prompt_none: bool,
    ) -> worker::Result<worker::Response> {
        if prompt_none {
            authorization_error_response(self.redirect_uri, self.state, self.issuer, error)
        } else {
            passkey_login::start(
                request,
                db,
                passkey_login::LoginStart {
                    issuer: self.issuer,
                    client_id: self.client_id,
                    redirect_uri: self.redirect_uri,
                    state: self.state,
                    review_required: matches!(
                        error,
                        "consent_required" | "account_selection_required"
                    ),
                    requested_scope: self.requested_scope,
                },
            )
            .await
        }
    }
}

struct CodeIssuance<'a> {
    issuer: &'a str,
    client_id: &'a str,
    redirect_uri: &'a str,
    registered_redirect_uri: &'a str,
    is_loopback: bool,
    access_scope: bool,
    requested_scope: &'a str,
    claims_raw: Option<&'a str>,
    cookie_hash: &'a str,
    now: u64,
    policy: &'a WorkerRuntimePolicy,
    sso: &'a AuthorizationContextRow,
    validated: mikaki_oidc::ValidatedAuthorization,
    pushed: Option<&'a par::PushedRequest>,
    age_request: Option<&'a identity::age_request::ClaimsRequest>,
    age_snapshot: Option<identity::age_request::ReleaseSnapshot>,
}

fn parse_authorization_parameters(
    request_url: &url::Url,
    request_target_bytes: usize,
    parameter_count: usize,
) -> Option<ParsedAuthorizationParameters> {
    if request_url.as_str().len() > request_target_bytes {
        return None;
    }
    let mut parameters = HashMap::new();
    let mut duplicates = HashSet::new();
    let mut count = 0usize;
    for (key, value) in request_url.query_pairs() {
        count += 1;
        let key = key.into_owned();
        match parameters.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => {
                duplicates.insert(entry.key().clone());
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(value.into_owned());
            }
        }
    }
    Some(ParsedAuthorizationParameters {
        values: parameters,
        duplicates,
        too_many: count > parameter_count,
    })
}

fn authorization_error_response(
    redirect_uri: &str,
    state: Option<&str>,
    issuer: &str,
    error: &str,
) -> worker::Result<worker::Response> {
    let mut target = url::Url::parse(redirect_uri)
        .map_err(|_| worker::Error::RustError("invalid registered redirect".into()))?;
    {
        let mut query = target.query_pairs_mut();
        query.append_pair("error", error);
        if let Some(state) = state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    Ok(worker::Response::builder()
        .with_status(302)
        .with_header("Location", target.as_str())?
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .with_header("Referrer-Policy", "no-referrer")?
        .empty())
}

pub(crate) fn authorization_par_error_page(
    request: &worker::Request,
    missing_reference: bool,
) -> worker::Result<worker::Response> {
    let strings = i18n::catalog(i18n::select(request, None)?);
    let title = i18n::html_escape(strings.message("parInvalidTitle"));
    let body = i18n::html_escape(strings.message(if missing_reference {
        "parMissingBody"
    } else {
        "parInvalidBody"
    }));
    let html = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{title}</title><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"></head><body><main><h1>{title}</h1><p>{body}</p></main></body></html>",
        strings.locale,
    );
    worker::Response::builder()
        .with_status(400)
        .with_header("Cache-Control", "no-store")?
        .with_header("X-Content-Type-Options", "nosniff")?
        .with_header(
            "Content-Security-Policy",
            "default-src 'none'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )?
        .with_header("Referrer-Policy", "no-referrer")?
        .from_html(html)
}

async fn resolve_pushed_request(
    request: &worker::Request,
    db: &worker::d1::D1Database,
    env: &worker::Env,
    policy: &WorkerRuntimePolicy,
    request_url: &mut url::Url,
) -> worker::Result<AuthorizeStep<Option<par::PushedRequest>>> {
    if !par::required(env)? {
        return Ok(AuthorizeStep::Continue(None));
    }
    if policy.authorization_code_ttl_seconds() > 60 {
        return Err(worker::Error::RustError(
            "PAR code lifetime exceeds 60 seconds".into(),
        ));
    }
    let Some(reference) = parse_authorization_parameters(
        request_url,
        policy.request_target_bytes(),
        policy.parameter_count(),
    ) else {
        return Ok(AuthorizeStep::Respond(oauth_error_response(
            "invalid_request",
            400,
            false,
        )?));
    };
    // RFC 9101 makes the authenticated pushed request authoritative. Query
    // duplicates may be present for compatibility, but never override it.
    if reference.too_many
        || reference.duplicates.contains("client_id")
        || reference.duplicates.contains("request_uri")
        || reference.values.contains_key("request")
        || reference.values.contains_key("claims")
    {
        return Ok(AuthorizeStep::Respond(oauth_error_response(
            "invalid_request",
            400,
            false,
        )?));
    }
    let (Some(client_id), Some(request_uri)) = (
        reference.values.get("client_id"),
        reference.values.get("request_uri"),
    ) else {
        return Ok(AuthorizeStep::Respond(authorization_par_error_page(
            request, true,
        )?));
    };
    let Some(pushed) = par::load(db, client_id, request_uri).await? else {
        return Ok(AuthorizeStep::Respond(authorization_par_error_page(
            request, false,
        )?));
    };
    request_url.set_query(Some(&pushed.request_query));
    Ok(AuthorizeStep::Continue(Some(pushed)))
}

async fn load_client_registration(
    request: &worker::Request,
    db: &worker::d1::D1Database,
    client_id: &str,
    registered_redirect_uri: &str,
    ui_locales: Option<&str>,
    fapi: bool,
    is_loopback: bool,
) -> worker::Result<AuthorizeStep<ClientRegistrationRow>> {
    let registration = db
        .prepare(
            "SELECT c.revision AS client_revision,c.sector_identifier,c.allow_missing_pkce \
             FROM client c JOIN client_redirect_uri r ON r.client_id=c.client_id \
             WHERE c.client_id=?1 AND c.active=1 AND r.redirect_uri=?2 AND r.active=1 \
             AND (?3=0 OR c.client_type='web') \
             AND (?4=0 OR (c.client_type='native' AND c.auth_method='none'))",
        )
        .bind(&[
            JsValue::from_str(client_id),
            JsValue::from_str(registered_redirect_uri),
            JsValue::from_f64(if fapi { 1.0 } else { 0.0 }),
            JsValue::from_f64(if is_loopback { 1.0 } else { 0.0 }),
        ])?
        .first::<ClientRegistrationRow>(None)
        .await?;
    let Some(registration) = registration else {
        let strings = i18n::catalog(i18n::select(request, ui_locales)?);
        let html = format!(
            "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title><link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\"></head><body><main><h1>{}</h1><p>{}</p></main></body></html>",
            strings.locale,
            i18n::html_escape(strings.message("invalidRedirectTitle")),
            i18n::html_escape(strings.message("invalidRedirectTitle")),
            i18n::html_escape(strings.message("invalidRedirectBody")),
        );
        return Ok(AuthorizeStep::Respond(
            worker::Response::builder()
                .with_status(400)
                .with_header("Cache-Control", "no-store")?
                .with_header("X-Content-Type-Options", "nosniff")?
                .with_header("Referrer-Policy", "no-referrer")?
                .with_header(
                    "Content-Security-Policy",
                    "default-src 'none'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
                )?
                .from_html(html)?,
        ));
    };
    Ok(AuthorizeStep::Continue(registration))
}

async fn issue_authorization_code(
    request: &worker::Request,
    db: &worker::d1::D1Database,
    issuance: CodeIssuance<'_>,
) -> worker::Result<worker::Response> {
    let mut random = WorkersCryptoRandom;
    let prepared = issuance
        .validated
        .prepare_code(
            &mut random,
            issuance.now,
            issuance.policy.authorization_code_ttl_seconds(),
            issuance.sso.parent_expires_at as u64,
        )
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let (validated, presented_code, digest, expires_at) = prepared.into_parts();
    let mut sid_secret = [0u8; 32];
    let mut subject_secret = [0u8; 32];
    random
        .fill(&mut sid_secret)
        .and_then(|_| random.fill(&mut subject_secret))
        .map_err(|_| worker::Error::RustError("server_error".into()))?;
    let sid = URL_SAFE_NO_PAD.encode(sid_secret);
    let candidate_sub = URL_SAFE_NO_PAD.encode(subject_secret);
    let expires_at =
        i64::try_from(expires_at).map_err(|_| worker::Error::RustError("server_error".into()))?;
    let code_hash = digest.as_base64url();
    let pairwise_values = [
        JsValue::from_str(&issuance.sso.account_id),
        JsValue::from_str(&issuance.sso.sector_identifier),
        JsValue::from_str(&candidate_sub),
    ];
    let session_values = [
        JsValue::from_str(&sid),
        JsValue::from_str(&issuance.sso.sso_id),
        JsValue::from_str(issuance.cookie_hash),
        JsValue::from_str(issuance.client_id),
        JsValue::from_str(&issuance.sso.client_revision.to_string()),
        JsValue::from_str(issuance.registered_redirect_uri),
        JsValue::from_str(&issuance.now.to_string()),
        JsValue::from_str(login_review::scope(issuance.requested_scope)),
    ];
    let code_values = [
        JsValue::from_str(code_hash),
        JsValue::from_str(issuance.client_id),
        JsValue::from_str(&sid),
        JsValue::from_str(&issuance.sso.client_revision.to_string()),
        JsValue::from_str(issuance.registered_redirect_uri),
        JsValue::from_str(validated.code_challenge()),
        JsValue::from_str(&expires_at.to_string()),
        JsValue::from_str(&issuance.now.to_string()),
        JsValue::from_str(if issuance.is_loopback {
            issuance.redirect_uri
        } else {
            ""
        }),
    ];
    let guard_values = [
        JsValue::from_str(code_hash),
        JsValue::from_str(issuance.client_id),
        JsValue::from_str(issuance.redirect_uri),
        validated
            .nonce()
            .map(JsValue::from_str)
            .unwrap_or(JsValue::NULL),
    ];
    let mut statements = vec![
        db.prepare(include_str!("../sql/insert-pairwise-subject.sql"))
            .bind(&pairwise_values)?,
        db.prepare(include_str!(
            "../sql/insert-authorization-client-session.sql"
        ))
        .bind(&session_values)?,
        db.prepare(include_str!("../sql/insert-authorization-code.sql"))
            .bind(&code_values)?,
        db.prepare(include_str!("../sql/insert-authorization-code-context.sql"))
            .bind(&[
                code_values[0].clone(),
                validated
                    .nonce()
                    .map(JsValue::from_str)
                    .unwrap_or(JsValue::NULL),
                JsValue::from_str(if issuance.access_scope {
                    "openid email profile"
                } else if issuance
                    .requested_scope
                    .split(' ')
                    .any(|part| part == "profile")
                {
                    "openid profile"
                } else {
                    "openid"
                }),
            ])?,
    ];
    if !issuance.access_scope
        && issuance
            .requested_scope
            .split(' ')
            .any(|part| part == "email")
    {
        statements.push(
            db.prepare("INSERT INTO authorization_email_scope(code_hash) VALUES(?1)")
                .bind(&[JsValue::from_str(code_hash)])?,
        );
    }
    if let (Some(snapshot), Some(age), Some(claims_raw)) = (
        issuance.age_snapshot,
        issuance.age_request,
        issuance.claims_raw,
    ) {
        statements.push(snapshot.insert(db, code_hash, claims_raw, age)?);
    }
    if let Some(pushed) = issuance.pushed {
        statements.push(
            db.prepare(
                "UPDATE authorization_code SET dpop_jkt=?2 \
            WHERE code_hash=?1 AND dpop_jkt IS NULL",
            )
            .bind(&[
                JsValue::from_str(code_hash),
                pushed
                    .dpop_jkt
                    .as_deref()
                    .map(JsValue::from_str)
                    .unwrap_or(JsValue::NULL),
            ])?,
        );
        statements.push(
            db.prepare(
                "UPDATE par_request SET consumed_by=?1 \
            WHERE request_uri=?2 AND client_id=?3 AND client_revision=?4 \
            AND key_id=?5 AND key_revision=?6 AND consumed_by IS NULL \
            AND expires_at>CAST(strftime('%s','now') AS INTEGER) \
            AND EXISTS (SELECT 1 FROM client c JOIN client_key k \
                ON k.client_id=c.client_id AND k.kid=?5 \
                WHERE c.client_id=?3 AND c.active=1 AND c.revision=?4 \
                AND k.active=1 AND k.revision=?6)",
            )
            .bind(&[
                JsValue::from_str(code_hash),
                JsValue::from_str(&pushed.request_uri),
                JsValue::from_str(issuance.client_id),
                JsValue::from_str(&pushed.client_revision.to_string()),
                JsValue::from_str(&pushed.key_id),
                JsValue::from_str(&pushed.key_revision.to_string()),
            ])?,
        );
    }
    statements.push(
        db.prepare(include_str!("../sql/guard-authorization-code.sql"))
            .bind(&[
                guard_values[0].clone(),
                guard_values[1].clone(),
                guard_values[2].clone(),
                guard_values[3].clone(),
                JsValue::from_str(&issuance.now.to_string()),
            ])?,
    );
    if let Some(claims_raw) = issuance.claims_raw
        && issuance.age_request.is_some()
    {
        statements.push(db.prepare("UPDATE atomic_guard SET passed=CASE WHEN EXISTS (SELECT 1 FROM identity_age_request WHERE code_hash=?1 AND request_hash=?2) THEN 1 ELSE 0 END WHERE operation_id=?1")
            .bind(&[JsValue::from_str(code_hash),JsValue::from_str(&URL_SAFE_NO_PAD.encode(Sha256::digest(claims_raw.as_bytes())))])?);
    }
    if let Some(pushed) = issuance.pushed {
        statements.push(
            db.prepare(
                "UPDATE atomic_guard SET passed=CASE WHEN EXISTS ( \
            SELECT 1 FROM par_request p JOIN authorization_code ac ON ac.code_hash=p.consumed_by \
            WHERE p.request_uri=?2 AND p.consumed_by=?1 AND p.client_id=?3 \
            AND p.client_revision=?4 AND p.key_id=?5 AND p.key_revision=?6 \
            AND p.expires_at>CAST(strftime('%s','now') AS INTEGER) \
            AND ac.client_id=?3 AND ac.dpop_jkt IS p.dpop_jkt \
            ) THEN 1 ELSE 0 END WHERE operation_id=?1",
            )
            .bind(&[
                JsValue::from_str(code_hash),
                JsValue::from_str(&pushed.request_uri),
                JsValue::from_str(issuance.client_id),
                JsValue::from_str(&pushed.client_revision.to_string()),
                JsValue::from_str(&pushed.key_id),
                JsValue::from_str(&pushed.key_revision.to_string()),
            ])?,
        );
    }
    statements.push(
        db.prepare(include_str!("../sql/delete-authorization-code-guard.sql"))
            .bind(&[guard_values[0].clone()])?,
    );
    if let Err(error) = db.batch(statements).await {
        if let Some(pushed) = issuance.pushed {
            let consumed = db
                .prepare("SELECT consumed_by FROM par_request WHERE request_uri=?1")
                .bind(&[JsValue::from_str(&pushed.request_uri)])?
                .first::<ConsumedCodeRow>(None)
                .await;
            if consumed
                .ok()
                .flatten()
                .and_then(|row| row.consumed_by)
                .is_some_and(|winner| winner != code_hash)
            {
                return authorization_par_error_page(request, false);
            }
        }
        return Err(error);
    }

    let mut target = url::Url::parse(validated.redirect_uri())
        .map_err(|_| worker::Error::RustError("invalid registered redirect".into()))?;
    {
        let mut query = target.query_pairs_mut();
        query.append_pair("code", presented_code.as_str());
        if !validated.state().is_empty() {
            query.append_pair("state", validated.state());
        }
        query.append_pair("iss", issuance.issuer);
    }
    Ok(worker::Response::builder()
        .with_status(302)
        .with_header("Location", target.as_str())?
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .with_header("Referrer-Policy", "no-referrer")?
        .empty())
}

pub(super) async fn route(
    request: worker::Request,
    context: worker::RouteContext<()>,
) -> worker::Result<worker::Response> {
    let db = context.env.d1("DB")?;
    let policy = WorkerRuntimePolicy::from_db(&db).await?;
    let mut request_url = request.url()?;
    let pushed =
        match resolve_pushed_request(&request, &db, &context.env, &policy, &mut request_url).await?
        {
            AuthorizeStep::Continue(value) => value,
            AuthorizeStep::Respond(response) => return Ok(response),
        };
    let Some(parsed) = parse_authorization_parameters(
        &request_url,
        policy.request_target_bytes(),
        policy.parameter_count(),
    ) else {
        return oauth_error_response("invalid_request", 400, false);
    };
    let parameters = &parsed.values;
    let Some(client_id) = parameters.get("client_id") else {
        return oauth_error_response("invalid_request", 400, false);
    };
    if parsed.duplicates.contains("client_id") || parsed.duplicates.contains("redirect_uri") {
        return oauth_error_response("invalid_request", 400, false);
    }
    let Some(redirect_uri) = parameters.get("redirect_uri") else {
        return oauth_error_response("invalid_request", 400, false);
    };
    if client_id.is_empty() || client_id.len() > 128 || redirect_uri.len() > 2048 {
        return oauth_error_response("invalid_request", 400, false);
    }
    let loopback_template = loopback_redirect_template(redirect_uri);
    let registered_redirect_uri = loopback_template.as_deref().unwrap_or(redirect_uri);
    if redirect_uri.starts_with("http:") && loopback_template.is_none() {
        return oauth_error_response("invalid_request", 400, false);
    }

    let issuer = context
        .env
        .var("MIKAKI_ISSUER")
        .map_err(|_| worker::Error::RustError("server_error".into()))?
        .to_string();
    let issuer = configured_issuer(&issuer)
        .ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let fapi = fapi2_deployment(&context.env)?;
    let authorization_endpoint = format!("{issuer}/authorize");
    if request_url.as_str().split('?').next() != Some(authorization_endpoint.as_str()) {
        return Err(worker::Error::RustError("invalid_request".into()));
    }

    let registration = match load_client_registration(
        &request,
        &db,
        client_id,
        registered_redirect_uri,
        parameters.get("ui_locales").map(String::as_str),
        fapi,
        loopback_template.is_some(),
    )
    .await?
    {
        AuthorizeStep::Continue(row) => row,
        AuthorizeStep::Respond(response) => return Ok(response),
    };

    let state = if parsed.duplicates.contains("state") {
        None
    } else {
        parameters.get("state").map(String::as_str)
    };
    let allow_missing_pkce =
        conformance_deployment(&context.env)? && registration.allow_missing_pkce == 1;
    let access_client = access_secret_client(&context.env)?;
    let access_scope = access_client.as_deref() == Some(client_id.as_str())
        && parameters
            .get("scope")
            .is_some_and(|scope| login_review::scope(scope) == "openid profile email");
    let has_pkce = parameters.contains_key("code_challenge")
        || parameters.contains_key("code_challenge_method");
    let oauth_error = if parsed.too_many || !parsed.duplicates.is_empty() {
        Some("invalid_request")
    } else if parameters.contains_key("request") || parameters.contains_key("request_uri") {
        Some("request_not_supported")
    } else if parameters
        .get("response_type")
        .is_some_and(|value| value != "code")
    {
        Some("unsupported_response_type")
    } else if parameters.contains_key("resource") {
        Some("invalid_target")
    } else if parameters.contains_key("authorization_details")
        || parameters.contains_key("vault_consent")
    {
        Some("invalid_request")
    } else if parameters.get("scope").is_some_and(|value| {
        mikaki_oidc::email_scope_profile(
            value,
            fapi,
            context
                .env
                .var("MIKAKI_VERIFIED_EMAIL")
                .is_ok_and(|v| v.to_string() == "on"),
            access_client.as_deref() == Some(client_id.as_str()),
        )
        .is_none()
    }) {
        Some("invalid_scope")
    } else if parameters
        .get("response_mode")
        .is_some_and(|value| value != "query")
        || ["client_id", "redirect_uri", "response_type", "scope"]
            .iter()
            .any(|name| !parameters.contains_key(*name))
        || (!fapi && !parameters.contains_key("state"))
        || (!has_pkce && !allow_missing_pkce)
    {
        Some("invalid_request")
    } else {
        None
    };
    if let Some(error) = oauth_error {
        return authorization_error_response(redirect_uri, state, &issuer, error);
    }

    let age_request = if let Some(raw) = parameters.get("claims") {
        if pushed.is_none() {
            if identity::claims_enabled(&context.env) {
                return authorization_error_response(
                    redirect_uri,
                    state,
                    &issuer,
                    "invalid_request",
                );
            }
            None
        } else {
            let Some(request) =
                identity::age_request::parse(&context.env, raw, &parameters["scope"])
            else {
                return authorization_error_response(
                    redirect_uri,
                    state,
                    &issuer,
                    "invalid_request",
                );
            };
            Some(request)
        }
    } else {
        None
    };

    let raw = mikaki_oidc::Authorization {
        client_id: client_id.clone(),
        redirect_uri: redirect_uri.clone(),
        response_type: parameters["response_type"].clone(),
        scope: if access_scope {
            "openid email profile".into()
        } else if parameters["scope"].split(' ').any(|part| part == "profile") {
            "openid profile".into()
        } else {
            "openid".into()
        },
        state: parameters.get("state").cloned().unwrap_or_default(),
        nonce: parameters.get("nonce").cloned(),
        code_challenge: parameters
            .get("code_challenge")
            .cloned()
            .unwrap_or_default(),
        code_challenge_method: parameters
            .get("code_challenge_method")
            .cloned()
            .unwrap_or_default(),
    };
    let validated = match if fapi {
        raw.validate_for_fapi(
            client_id,
            redirect_uri,
            policy.state_bytes(),
            policy.nonce_bytes(),
        )
    } else if access_scope {
        raw.validate_for_cloudflare_access(
            client_id,
            redirect_uri,
            policy.request_target_bytes().min(4096),
            policy.nonce_bytes(),
        )
    } else {
        raw.validate_with_optional_pkce(
            client_id,
            redirect_uri,
            policy.state_bytes(),
            policy.nonce_bytes(),
            allow_missing_pkce,
        )
    } {
        Ok(validated) => validated,
        Err(_) => {
            return authorization_error_response(redirect_uri, state, &issuer, "invalid_request");
        }
    };

    let interaction = InteractionTarget {
        issuer: &issuer,
        client_id,
        redirect_uri,
        state,
        requested_scope: &parameters["scope"],
    };

    let mut prompts = Vec::new();
    if let Some(prompt) = parameters.get("prompt") {
        for item in prompt.split_ascii_whitespace() {
            if !["none", "login", "consent", "select_account"].contains(&item)
                || prompts.contains(&item)
            {
                return authorization_error_response(
                    redirect_uri,
                    state,
                    &issuer,
                    "invalid_request",
                );
            }
            prompts.push(item);
        }
    }
    if prompts.contains(&"none") && prompts.len() > 1 {
        return authorization_error_response(redirect_uri, state, &issuer, "invalid_request");
    }
    if prompts.contains(&"login") || prompts.contains(&"consent") {
        return interaction
            .respond(&request, &db, "consent_required", false)
            .await;
    }
    if prompts.contains(&"select_account") {
        return interaction
            .respond(&request, &db, "account_selection_required", false)
            .await;
    }

    let now = now_seconds().ok_or_else(|| worker::Error::RustError("server_error".into()))?;
    let prompt_none = prompts.contains(&"none");

    let Some(cookie) = browser_cookie(&request, "__Host-op-sso")? else {
        return interaction
            .respond(&request, &db, "login_required", prompt_none)
            .await;
    };
    let cookie_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(cookie.as_bytes()));
    let sso_values = [JsValue::from_str(&cookie_hash)];
    let sso = db
        .prepare(
            "SELECT ss.sso_id,ss.account_id,ss.expires_at AS parent_expires_at, \
             sx.auth_time,c.revision AS client_revision,c.sector_identifier, \
             CASE WHEN g.reviewed_redirect_uri=r.redirect_uri AND g.reviewed_scope=?5 \
               AND g.reviewed_client_revision=c.revision AND g.reviewed_grant_version=g.grant_version \
               THEN 1 ELSE 0 END AS connection_reviewed \
             FROM sso_context sx JOIN sso_session ss ON ss.sso_id=sx.sso_id \
             JOIN account_security a ON a.account_id=ss.account_id \
             JOIN credential cr ON cr.credential_id=ss.credential_id AND cr.account_id=ss.account_id \
             JOIN client c ON c.client_id=?2 JOIN client_redirect_uri r \
               ON r.client_id=c.client_id AND r.redirect_uri=?3 AND r.active=1 \
             JOIN app_connection g ON g.account_id=ss.account_id AND g.client_id=c.client_id \
             WHERE sx.secret_hash=?1 AND ss.revoked=0 AND ss.expires_at>?4 \
             AND NOT EXISTS(SELECT 1 FROM dbsc_session ds WHERE ds.sso_id=ss.sso_id AND ds.cookie_expires_at<=?4) \
             AND a.active=1 AND a.epoch=ss.epoch AND cr.active=1 \
             AND c.active=1 AND g.active=1",
        )
        .bind(&[
            sso_values[0].clone(),
            JsValue::from_str(client_id),
            JsValue::from_str(registered_redirect_uri),
            JsValue::from_f64(now as f64),
            JsValue::from_str(login_review::scope(&parameters["scope"])),
        ])?
        .first::<AuthorizationContextRow>(None)
        .await?;
    let Some(sso) = sso else {
        return interaction
            .respond(&request, &db, "login_required", prompt_none)
            .await;
    };
    if registration.client_revision != sso.client_revision
        || registration.sector_identifier != sso.sector_identifier
    {
        return authorization_error_response(
            redirect_uri,
            state,
            &issuer,
            "temporarily_unavailable",
        );
    }
    if let Some(max_age) = parameters.get("max_age") {
        let Ok(max_age) = max_age.parse::<u64>() else {
            return authorization_error_response(redirect_uri, state, &issuer, "invalid_request");
        };
        if sso.auth_time < 0 || (sso.auth_time as u64).saturating_add(max_age) <= now {
            let error = if sso.connection_reviewed != 1 && !prompt_none {
                "consent_required"
            } else {
                "login_required"
            };
            return interaction.respond(&request, &db, error, prompt_none).await;
        }
    }

    if sso.connection_reviewed != 1 {
        return interaction
            .respond(&request, &db, "consent_required", prompt_none)
            .await;
    }

    let age_snapshot = if let Some(age) = &age_request {
        use identity::age_request::AuthorizationSnapshot;
        match identity::age_request::authorization_snapshot(
            &context.env,
            &db,
            &sso.account_id,
            client_id,
            age,
        )
        .await?
        {
            AuthorizationSnapshot::Granted(snapshot) => Some(snapshot),
            AuthorizationSnapshot::Unavailable => {
                return authorization_error_response(redirect_uri, state, &issuer, "access_denied");
            }
            AuthorizationSnapshot::ConsentRequired => {
                return authorization_error_response(
                    redirect_uri,
                    state,
                    &issuer,
                    "consent_required",
                );
            }
        }
    } else {
        None
    };

    issue_authorization_code(
        &request,
        &db,
        CodeIssuance {
            issuer: &issuer,
            client_id,
            redirect_uri,
            registered_redirect_uri,
            is_loopback: loopback_template.is_some(),
            access_scope,
            requested_scope: &parameters["scope"],
            claims_raw: parameters.get("claims").map(String::as_str),
            cookie_hash: &cookie_hash,
            now,
            policy: &policy,
            sso: &sso,
            validated,
            pushed: pushed.as_ref(),
            age_request: age_request.as_ref(),
            age_snapshot,
        },
    )
    .await
}
