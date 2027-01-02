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
mod discovery;
#[cfg(target_arch = "wasm32")]
mod runtime_policy;
#[cfg(target_arch = "wasm32")]
use discovery::{authorized_ready, discovery_route, jwks_route, ready_route};
#[cfg(target_arch = "wasm32")]
pub use runtime_policy::{WorkerRuntimePolicy, parse_token_endpoint_form};
#[cfg(target_arch = "wasm32")]
use runtime_policy::{browser_cookie, loopback_redirect_template, now_seconds};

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
