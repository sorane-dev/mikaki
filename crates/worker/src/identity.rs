//! Dedicated document intake and OID4VCI issuer. Ordinary OP/Vault tokens have no authority here.
pub(crate) mod age_request;
mod attester;
mod claims;
mod config;
mod credential;
mod intake;
mod manage;
mod passport;
mod wallet;
pub(crate) use attester::{challenge as attester_challenge, redeem as attester_redeem};
pub(crate) use claims::{CLAIM, enabled as claims_enabled, release_post, userinfo};
pub(crate) use config::ready;
pub use credential::{credential, jwks, metadata, nonce, oauth_metadata, token, type_metadata};
pub use intake::{approve_get, approve_post, intake, poll};
pub use manage::{documents, manage_get, manage_post, purge, revoke};
pub(crate) use passport::{
    approve_get as passport_approve_get, approve_post as passport_approve_post,
    intake as passport_intake, poll as passport_poll, ready as passport_ready,
    type_metadata as passport_type_metadata,
};
pub(crate) use wallet::{authorize_get, authorize_post, par};

use config::{
    age_batch_enabled, claim_profile, credential_trust, enabled, encryption_key, intake_holders,
    issuance_enabled, issuer, json_body, limited, mdoc_certificate, optional_trust_policy,
    p256_key, policy, signing, trust_policy,
};
use credential::{CredentialProofs, CredentialRequest};
use intake::{
    COLUMNS, LINK_ONLY_HOLDER, Poll, Row, form, is_link_only, link_complete_response,
    link_completion_url,
};

use crate::{
    WorkersCryptoRandom, configured_issuer, now_seconds, read_bounded_body,
    vault_http::{error, owner},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use mikaki_identity::{
    claim_profile::ClaimProfile,
    evidence::{Evidence, TrustedKey, VerifiedDocument, verify},
    issuance::{self, PublicJwk},
    mdoc,
};
use mikaki_oidc::CryptographicRandom;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wasm_bindgen::JsValue;
use worker::{Request, Response, RouteContext};
use zeroize::Zeroizing;

fn server_error() -> worker::Error {
    worker::Error::RustError("identity_unavailable".into())
}
fn now() -> worker::Result<u64> {
    now_seconds().ok_or_else(server_error)
}
fn random() -> worker::Result<String> {
    let mut bytes = [0; 32];
    WorkersCryptoRandom
        .fill(&mut bytes)
        .map_err(|_| server_error())?;
    Ok(B64.encode(bytes))
}
fn hash(s: &str) -> String {
    B64.encode(Sha256::digest(s.as_bytes()))
}
fn hash_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn js(s: &str) -> JsValue {
    JsValue::from_str(s)
}
fn valid_id(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn response(value: Value) -> worker::Result<Response> {
    Response::builder()
        .with_header("Cache-Control", "no-store")?
        .with_header("Pragma", "no-cache")?
        .from_json(&value)
}
