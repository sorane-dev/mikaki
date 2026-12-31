//! Standard-protocol bounded delegation wire profile (ADR 0019 / #352).
//!
//! Combines:
//! - RFC 8693 OAuth 2.0 Token Exchange request parsing
//! - RFC 9396 Rich Authorization Requests (`authorization_details`)
//! - RFC 9068 JWT Access Token (`typ: "at+jwt"`) signing input and verification
//!   with `act.sub` (actor), `cnf.jkt` (DPoP key binding), and consent/grant refs
//! - RFC 9449 DPoP-bound Reference Resource Server request verification

use crate::dpop::{DpopTarget, VerifiedDpopProof, endpoint, verify_dpop_proof_async};
use crate::es256::Es256Verification;
#[cfg(not(target_arch = "wasm32"))]
use crate::{dpop::verify_dpop_proof, signing::P256TokenSigner};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const RAR_TYPE_BOUNDED_DELEGATION: &str = "https://mikaki.org/rar/bounded-delegation/v1";

pub const MAX_DELEGATED_TOKEN_TTL_SECONDS: u64 = 3_600;
pub const MAX_CLOCK_SKEW_SECONDS: u64 = 30;
pub const MAX_FORM_BYTES: usize = 16_384;

const MAX_TOKEN_LEN: usize = 8_192;
const MAX_DETAILS: usize = 8;
const MAX_LOCATIONS: usize = 8;
const MAX_ACTIONS: usize = 16;
const MAX_DATATYPES: usize = 16;
const MAX_ACTION_LEN: usize = 64;
const MAX_ID_LEN: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenExchangeError {
    InvalidForm,
    UnsupportedGrantType,
    UnsupportedTokenType,
    UnsupportedRarType,
    InvalidRar,
    InvalidClaims,
    InvalidKey,
    InvalidToken,
    InvalidSignature,
    Expired,
    NotYetValid,
    InvalidDpop,
}

impl std::fmt::Display for TokenExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for TokenExchangeError {}

fn decode_b64url(value: &str) -> Result<Vec<u8>, TokenExchangeError> {
    let bytes = B64
        .decode(value)
        .map_err(|_| TokenExchangeError::InvalidToken)?;
    if B64.encode(&bytes) != value {
        return Err(TokenExchangeError::InvalidToken);
    }
    Ok(bytes)
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn valid_visible_ascii(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn valid_token_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ACTION_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(&b))
}

fn valid_thumbprint(value: &str) -> bool {
    value.len() == 43
        && B64
            .decode(value)
            .ok()
            .is_some_and(|bytes| bytes.len() == 32 && B64.encode(&bytes) == value)
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn canonical_https_no_query(value: &str) -> Result<String, TokenExchangeError> {
    if value.len() > 256
        || value.contains('?')
        || value.contains('#')
        || value.contains('@')
        || value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(TokenExchangeError::InvalidRar);
    }
    let normalized = endpoint(value).map_err(|_| TokenExchangeError::InvalidRar)?;
    if normalized != value {
        return Err(TokenExchangeError::InvalidRar);
    }
    Ok(normalized)
}

/// RFC 9396 Rich Authorization Request element for bounded delegation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RarAuthorizationDetail {
    #[serde(rename = "type")]
    pub kind: String,
    pub locations: Vec<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub datatypes: Vec<String>,
    #[serde(default)]
    pub identifier: Option<String>,
}

impl RarAuthorizationDetail {
    pub fn validate(&self) -> Result<(), TokenExchangeError> {
        if self.kind != RAR_TYPE_BOUNDED_DELEGATION {
            return Err(TokenExchangeError::UnsupportedRarType);
        }
        if self.locations.is_empty() || self.locations.len() > MAX_LOCATIONS {
            return Err(TokenExchangeError::InvalidRar);
        }
        let mut seen_locations = BTreeSet::new();
        for location in &self.locations {
            let normalized = canonical_https_no_query(location)?;
            if !seen_locations.insert(normalized) {
                return Err(TokenExchangeError::InvalidRar);
            }
        }
        if self.actions.is_empty() || self.actions.len() > MAX_ACTIONS {
            return Err(TokenExchangeError::InvalidRar);
        }
        let mut seen_actions = BTreeSet::new();
        for action in &self.actions {
            if !valid_token_name(action) || !seen_actions.insert(action.as_str()) {
                return Err(TokenExchangeError::InvalidRar);
            }
        }
        if self.datatypes.len() > MAX_DATATYPES {
            return Err(TokenExchangeError::InvalidRar);
        }
        let mut seen_types = BTreeSet::new();
        for datatype in &self.datatypes {
            if !valid_token_name(datatype) || !seen_types.insert(datatype.as_str()) {
                return Err(TokenExchangeError::InvalidRar);
            }
        }
        if let Some(identifier) = &self.identifier
            && !valid_id(identifier)
        {
            return Err(TokenExchangeError::InvalidRar);
        }
        Ok(())
    }
}

fn validate_details_for_resource(
    details: &[RarAuthorizationDetail],
    resource: &str,
) -> Result<(), TokenExchangeError> {
    if details.is_empty() || details.len() > MAX_DETAILS {
        return Err(TokenExchangeError::InvalidRar);
    }
    let mut covers_resource = false;
    for detail in details {
        detail.validate()?;
        if detail.locations.iter().any(|l| l == resource) {
            covers_resource = true;
        }
    }
    if !covers_resource {
        return Err(TokenExchangeError::InvalidRar);
    }
    Ok(())
}

/// Validated RFC 8693 token exchange input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedTokenExchangeInput {
    pub subject_token: String,
    pub actor_token: String,
    pub resource: String,
    pub authorization_details: Vec<RarAuthorizationDetail>,
}

/// Strictly parses an `application/x-www-form-urlencoded` RFC 8693 request.
pub fn parse_token_exchange_form(
    body: &str,
) -> Result<ValidatedTokenExchangeInput, TokenExchangeError> {
    if body.is_empty() || body.len() > MAX_FORM_BYTES || body.bytes().any(|b| b.is_ascii_control())
    {
        return Err(TokenExchangeError::InvalidForm);
    }
    let mut grant_type = None;
    let mut subject_token = None;
    let mut subject_token_type = None;
    let mut actor_token = None;
    let mut actor_token_type = None;
    let mut requested_token_type = None;
    let mut resource = None;
    let mut authorization_details = None;
    let mut seen = BTreeSet::new();

    for (key, value) in url::form_urlencoded::parse(body.as_bytes()) {
        if !seen.insert(key.to_string()) {
            return Err(TokenExchangeError::InvalidForm);
        }
        match key.as_ref() {
            "grant_type" => grant_type = Some(value.into_owned()),
            "subject_token" => subject_token = Some(value.into_owned()),
            "subject_token_type" => subject_token_type = Some(value.into_owned()),
            "actor_token" => actor_token = Some(value.into_owned()),
            "actor_token_type" => actor_token_type = Some(value.into_owned()),
            "requested_token_type" => requested_token_type = Some(value.into_owned()),
            "resource" => resource = Some(value.into_owned()),
            "authorization_details" => authorization_details = Some(value.into_owned()),
            _ => return Err(TokenExchangeError::InvalidForm),
        }
    }

    if grant_type.as_deref() != Some(TOKEN_EXCHANGE_GRANT_TYPE) {
        return Err(TokenExchangeError::UnsupportedGrantType);
    }
    if subject_token_type.as_deref() != Some(ACCESS_TOKEN_TYPE)
        || actor_token_type.as_deref() != Some(JWT_TOKEN_TYPE)
        || requested_token_type
            .as_deref()
            .is_some_and(|value| value != ACCESS_TOKEN_TYPE)
    {
        return Err(TokenExchangeError::UnsupportedTokenType);
    }
    let subject_token = subject_token.ok_or(TokenExchangeError::InvalidForm)?;
    let actor_token = actor_token.ok_or(TokenExchangeError::InvalidForm)?;
    if !valid_visible_ascii(&subject_token, 4_096) || !valid_visible_ascii(&actor_token, 8_192) {
        return Err(TokenExchangeError::InvalidForm);
    }
    let resource_raw = resource.ok_or(TokenExchangeError::InvalidForm)?;
    let resource = canonical_https_no_query(&resource_raw)?;
    let details_raw = authorization_details.ok_or(TokenExchangeError::InvalidForm)?;
    let details: Vec<RarAuthorizationDetail> =
        serde_json::from_str(&details_raw).map_err(|_| TokenExchangeError::InvalidRar)?;
    validate_details_for_resource(&details, &resource)?;

    Ok(ValidatedTokenExchangeInput {
        subject_token,
        actor_token,
        resource,
        authorization_details: details,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActorClaim {
    pub sub: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationClaim {
    pub jkt: String,
}

/// RFC 9068 `at+jwt` claim set carrying delegation actor, DPoP key, RAR, and consent refs.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedAccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    pub client_id: String,
    pub act: ActorClaim,
    pub cnf: ConfirmationClaim,
    pub authorization_details: Vec<RarAuthorizationDetail>,
    pub mikaki_grant_id: String,
    pub mikaki_grant_revision: u64,
    pub mikaki_consent_digest: String,
}

impl DelegatedAccessTokenClaims {
    pub fn validate(&self) -> Result<(), TokenExchangeError> {
        let iss = endpoint(&self.iss).map_err(|_| TokenExchangeError::InvalidClaims)?;
        if self.iss.contains('?')
            || self.iss.contains('#')
            || self.iss.contains('@')
            || (iss != self.iss && iss.strip_suffix('/') != Some(self.iss.as_str()))
        {
            return Err(TokenExchangeError::InvalidClaims);
        }
        let aud =
            canonical_https_no_query(&self.aud).map_err(|_| TokenExchangeError::InvalidClaims)?;
        if self.iat == 0
            || self.exp <= self.iat
            || self.exp - self.iat > MAX_DELEGATED_TOKEN_TTL_SECONDS
            || !valid_id(&self.sub)
            || !valid_visible_ascii(&self.jti, MAX_ID_LEN)
            || !valid_id(&self.client_id)
            || !valid_id(&self.act.sub)
            || !valid_thumbprint(&self.cnf.jkt)
            || !valid_id(&self.mikaki_grant_id)
            || self.mikaki_grant_revision == 0
            || !valid_sha256_hex(&self.mikaki_consent_digest)
        {
            return Err(TokenExchangeError::InvalidClaims);
        }
        validate_details_for_resource(&self.authorization_details, &aud)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct AccessTokenHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    kid: &'a str,
}

#[derive(Deserialize)]
struct ParsedHeader {
    alg: String,
    typ: String,
    kid: String,
    #[serde(flatten)]
    extensions: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Prepared RFC 9068 `at+jwt` signing input ready for Web Crypto or `P256TokenSigner`.
pub struct DelegatedAccessTokenSigningInput {
    kid: String,
    signing_input: String,
}

impl DelegatedAccessTokenSigningInput {
    pub fn new(kid: &str, claims: &DelegatedAccessTokenClaims) -> Result<Self, TokenExchangeError> {
        if !valid_visible_ascii(kid, MAX_ID_LEN) {
            return Err(TokenExchangeError::InvalidKey);
        }
        claims.validate()?;
        let header_bytes = serde_json::to_vec(&AccessTokenHeader {
            alg: "ES256",
            typ: "at+jwt",
            kid,
        })
        .map_err(|_| TokenExchangeError::InvalidClaims)?;
        let claims_bytes =
            serde_json::to_vec(claims).map_err(|_| TokenExchangeError::InvalidClaims)?;
        if claims_bytes.len() > MAX_TOKEN_LEN {
            return Err(TokenExchangeError::InvalidClaims);
        }
        Ok(Self {
            kid: kid.into(),
            signing_input: format!("{}.{}", B64.encode(header_bytes), B64.encode(claims_bytes)),
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.signing_input.as_bytes()
    }

    pub fn finish(self, signature: &[u8]) -> Result<String, TokenExchangeError> {
        if signature.len() != 64 {
            return Err(TokenExchangeError::InvalidSignature);
        }
        Ok(format!("{}.{}", self.signing_input, B64.encode(signature)))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(self, signer: &P256TokenSigner) -> Result<String, TokenExchangeError> {
        if signer.kid() != self.kid {
            return Err(TokenExchangeError::InvalidKey);
        }
        let signature = signer.sign_raw_es256(self.as_bytes());
        self.finish(&signature)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicP256Jwk {
    kty: String,
    crv: String,
    kid: String,
    x: String,
    y: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    use_: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    ext: Option<bool>,
}

/// Validated P-256 issuer public key used by a Reference Resource Server.
#[derive(Clone, Debug)]
pub struct IssuerPublicKey {
    kid: String,
    sec1: [u8; 65],
}

impl IssuerPublicKey {
    pub fn from_public_jwk(jwk_json: &str) -> Result<Self, TokenExchangeError> {
        if jwk_json.len() > 4_096 {
            return Err(TokenExchangeError::InvalidKey);
        }
        let jwk: PublicP256Jwk =
            serde_json::from_str(jwk_json).map_err(|_| TokenExchangeError::InvalidKey)?;
        if jwk.kty != "EC"
            || jwk.crv != "P-256"
            || !valid_visible_ascii(&jwk.kid, MAX_ID_LEN)
            || jwk.alg.as_deref().is_some_and(|alg| alg != "ES256")
            || jwk.use_.as_deref().is_some_and(|use_| use_ != "sig")
            || jwk.key_ops.as_ref().is_some_and(|ops| ops != &["verify"])
            || jwk.ext == Some(false)
        {
            return Err(TokenExchangeError::InvalidKey);
        }
        let x = decode_b64url(&jwk.x).map_err(|_| TokenExchangeError::InvalidKey)?;
        let y = decode_b64url(&jwk.y).map_err(|_| TokenExchangeError::InvalidKey)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(TokenExchangeError::InvalidKey);
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 4;
        sec1[1..33].copy_from_slice(&x);
        sec1[33..65].copy_from_slice(&y);
        Ok(Self { kid: jwk.kid, sec1 })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }
}

/// Verified RFC 9068 `at+jwt` capability. Cannot be deserialized.
#[must_use = "check revocation and authorization_details against live policy before serving"]
#[derive(Clone, Debug)]
pub struct VerifiedDelegatedAccessToken {
    kid: String,
    claims: DelegatedAccessTokenClaims,
}

impl VerifiedDelegatedAccessToken {
    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn claims(&self) -> &DelegatedAccessTokenClaims {
        &self.claims
    }
}

fn prepare_token_verification(
    compact: &str,
    issuer_key: &IssuerPublicKey,
    expected_issuer: &str,
    expected_audience: &str,
    now: u64,
    skew_seconds: u64,
) -> Result<(Es256Verification, VerifiedDelegatedAccessToken), TokenExchangeError> {
    if compact.len() > MAX_TOKEN_LEN || skew_seconds > MAX_CLOCK_SKEW_SECONDS {
        return Err(TokenExchangeError::InvalidToken);
    }
    endpoint(expected_issuer).map_err(|_| TokenExchangeError::InvalidClaims)?;
    let expected_aud = canonical_https_no_query(expected_audience)?;

    let mut parts = compact.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(TokenExchangeError::InvalidToken);
    };
    let header: ParsedHeader =
        serde_json::from_slice(&decode_b64url(h)?).map_err(|_| TokenExchangeError::InvalidToken)?;
    if ["crit", "b64", "jku", "x5u"]
        .iter()
        .any(|key| header.extensions.contains_key(*key))
        || header.alg != "ES256"
        || header.typ != "at+jwt"
        || header.kid != issuer_key.kid
    {
        return Err(TokenExchangeError::InvalidToken);
    }

    let claims: DelegatedAccessTokenClaims = serde_json::from_slice(&decode_b64url(p)?)
        .map_err(|_| TokenExchangeError::InvalidClaims)?;
    claims.validate()?;
    if claims.iss != expected_issuer || claims.aud != expected_aud {
        return Err(TokenExchangeError::InvalidClaims);
    }
    if claims.iat > now.saturating_add(skew_seconds) {
        return Err(TokenExchangeError::NotYetValid);
    }
    if now >= claims.exp.saturating_add(skew_seconds) {
        return Err(TokenExchangeError::Expired);
    }

    let signature_bytes = decode_b64url(s).map_err(|_| TokenExchangeError::InvalidSignature)?;
    let verification = Es256Verification::new(
        &issuer_key.sec1,
        &signature_bytes,
        format!("{h}.{p}").as_bytes(),
    )
    .map_err(|_| TokenExchangeError::InvalidSignature)?;

    Ok((
        verification,
        VerifiedDelegatedAccessToken {
            kid: header.kid,
            claims,
        },
    ))
}

#[cfg(not(target_arch = "wasm32"))]
pub fn verify_delegated_access_token(
    compact: &str,
    issuer_key: &IssuerPublicKey,
    expected_issuer: &str,
    expected_audience: &str,
    now: u64,
    skew_seconds: u64,
) -> Result<VerifiedDelegatedAccessToken, TokenExchangeError> {
    let (verification, token) = prepare_token_verification(
        compact,
        issuer_key,
        expected_issuer,
        expected_audience,
        now,
        skew_seconds,
    )?;
    verification
        .verify_reference()
        .map_err(|_| TokenExchangeError::InvalidSignature)?;
    Ok(token)
}

pub async fn verify_delegated_access_token_async(
    compact: &str,
    issuer_key: &IssuerPublicKey,
    expected_issuer: &str,
    expected_audience: &str,
    now: u64,
    skew_seconds: u64,
) -> Result<VerifiedDelegatedAccessToken, TokenExchangeError> {
    let (verification, token) = prepare_token_verification(
        compact,
        issuer_key,
        expected_issuer,
        expected_audience,
        now,
        skew_seconds,
    )?;
    verification
        .verify_async()
        .await
        .map_err(|_| TokenExchangeError::InvalidSignature)?;
    Ok(token)
}

/// Reference RS check: validates both the `at+jwt` and its bound RFC 9449 DPoP proof.
#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn verify_dpop_bound_resource_request(
    access_token: &str,
    dpop_proof: &str,
    method: &str,
    request_uri: &str,
    issuer_key: &IssuerPublicKey,
    expected_issuer: &str,
    expected_audience: &str,
    now: u64,
    skew_seconds: u64,
) -> Result<(VerifiedDelegatedAccessToken, VerifiedDpopProof), TokenExchangeError> {
    let token = verify_delegated_access_token(
        access_token,
        issuer_key,
        expected_issuer,
        expected_audience,
        now,
        skew_seconds,
    )?;
    let proof = verify_dpop_proof(
        dpop_proof,
        method,
        request_uri,
        DpopTarget::Resource {
            access_token,
            thumbprint: &token.claims.cnf.jkt,
        },
        now,
    )
    .map_err(|_| TokenExchangeError::InvalidDpop)?;
    Ok((token, proof))
}

#[allow(clippy::too_many_arguments)]
pub async fn verify_dpop_bound_resource_request_async(
    access_token: &str,
    dpop_proof: &str,
    method: &str,
    request_uri: &str,
    issuer_key: &IssuerPublicKey,
    expected_issuer: &str,
    expected_audience: &str,
    now: u64,
    skew_seconds: u64,
) -> Result<(VerifiedDelegatedAccessToken, VerifiedDpopProof), TokenExchangeError> {
    let token = verify_delegated_access_token_async(
        access_token,
        issuer_key,
        expected_issuer,
        expected_audience,
        now,
        skew_seconds,
    )
    .await?;
    let proof = verify_dpop_proof_async(
        dpop_proof,
        method,
        request_uri,
        DpopTarget::Resource {
            access_token,
            thumbprint: &token.claims.cnf.jkt,
        },
        now,
    )
    .await
    .map_err(|_| TokenExchangeError::InvalidDpop)?;
    Ok((token, proof))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use sha2::{Digest, Sha256};

    struct TestKey {
        key: SigningKey,
        kid: &'static str,
        x: String,
        y: String,
        thumbprint: String,
    }

    impl TestKey {
        fn new(seed: u8, kid: &'static str) -> Self {
            let mut scalar = [0u8; 32];
            scalar[31] = seed;
            let key = SigningKey::from_slice(&scalar).unwrap();
            let point = key.verifying_key().to_sec1_point(false);
            let x = B64.encode(point.x().unwrap());
            let y = B64.encode(point.y().unwrap());
            let thumbprint = B64.encode(Sha256::digest(
                format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes(),
            ));
            Self {
                key,
                kid,
                x,
                y,
                thumbprint,
            }
        }

        fn private_jwk(&self) -> String {
            let d = B64.encode(self.key.to_bytes());
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "kid": self.kid,
                "d": d,
                "x": self.x,
                "y": self.y,
            })
            .to_string()
        }

        fn public_jwk(&self) -> String {
            serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "kid": self.kid,
                "alg": "ES256",
                "use": "sig",
                "key_ops": ["verify"],
                "x": self.x,
                "y": self.y,
            })
            .to_string()
        }

        fn dpop_proof(
            &self,
            method: &str,
            uri: &str,
            iat: u64,
            jti: &str,
            access_token: Option<&str>,
        ) -> String {
            let header = serde_json::json!({
                "alg": "ES256",
                "typ": "dpop+jwt",
                "jwk": {
                    "kty": "EC",
                    "crv": "P-256",
                    "x": self.x,
                    "y": self.y,
                }
            });
            let mut claims = serde_json::json!({
                "jti": jti,
                "htm": method,
                "htu": uri,
                "iat": iat,
            });
            if let Some(token) = access_token {
                claims["ath"] =
                    serde_json::Value::String(B64.encode(Sha256::digest(token.as_bytes())));
            }
            let input = format!(
                "{}.{}",
                B64.encode(serde_json::to_vec(&header).unwrap()),
                B64.encode(serde_json::to_vec(&claims).unwrap())
            );
            let sig: Signature = self.key.sign(input.as_bytes());
            format!("{input}.{}", B64.encode(sig.to_bytes()))
        }
    }

    fn rar_json() -> String {
        serde_json::json!([{
            "type": RAR_TYPE_BOUNDED_DELEGATION,
            "locations": ["https://rs.example.org/items"],
            "actions": ["read"],
            "datatypes": ["profile"],
            "identifier": "item-42"
        }])
        .to_string()
    }

    fn exchange_form(rar: &str, resource: &str) -> String {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", TOKEN_EXCHANGE_GRANT_TYPE)
            .append_pair("subject_token", "subj.token.value")
            .append_pair("subject_token_type", ACCESS_TOKEN_TYPE)
            .append_pair("actor_token", "actor.jwt.value")
            .append_pair("actor_token_type", JWT_TOKEN_TYPE)
            .append_pair("requested_token_type", ACCESS_TOKEN_TYPE)
            .append_pair("resource", resource)
            .append_pair("authorization_details", rar)
            .finish()
    }

    fn sample_claims(
        now: u64,
        jkt: &str,
        details: Vec<RarAuthorizationDetail>,
    ) -> DelegatedAccessTokenClaims {
        DelegatedAccessTokenClaims {
            iss: "https://auth.mikaki.org".into(),
            sub: "owner-1".into(),
            aud: "https://rs.example.org/items".into(),
            exp: now + 300,
            iat: now,
            jti: "tok-1".into(),
            client_id: "ref-client".into(),
            act: ActorClaim {
                sub: "agent-alpha".into(),
            },
            cnf: ConfirmationClaim { jkt: jkt.into() },
            authorization_details: details,
            mikaki_grant_id: "grant-1".into(),
            mikaki_grant_revision: 1,
            mikaki_consent_digest: "a".repeat(64),
        }
    }

    #[test]
    fn reference_rp_rs_full_standard_protocol_flow() {
        let now = 1_700_000_000;
        let issuer = TestKey::new(11, "issuer-k1");
        let signer = P256TokenSigner::from_private_jwk(&issuer.private_jwk()).unwrap();
        let issuer_pub = IssuerPublicKey::from_public_jwk(&issuer.public_jwk()).unwrap();
        let workload = TestKey::new(22, "workload-k1");

        // 1. Parse RFC 8693 + RFC 9396 token exchange request.
        let form = exchange_form(&rar_json(), "https://rs.example.org/items");
        let parsed = parse_token_exchange_form(&form).unwrap();
        assert_eq!(parsed.resource, "https://rs.example.org/items");
        assert_eq!(parsed.authorization_details.len(), 1);

        // 2. Verify token-endpoint DPoP proof and capture jkt.
        let token_dpop = workload.dpop_proof(
            "POST",
            "https://auth.mikaki.org/token",
            now,
            "dpop-tok-1",
            None,
        );
        let verified_token_dpop = verify_dpop_proof(
            &token_dpop,
            "POST",
            "https://auth.mikaki.org/token",
            DpopTarget::Token,
            now,
        )
        .unwrap();
        assert_eq!(verified_token_dpop.thumbprint(), workload.thumbprint);

        // 3. Issue RFC 9068 `at+jwt` bound to actor and DPoP key.
        let claims = sample_claims(
            now,
            verified_token_dpop.thumbprint(),
            parsed.authorization_details,
        );
        let access_token = DelegatedAccessTokenSigningInput::new("issuer-k1", &claims)
            .unwrap()
            .sign(&signer)
            .unwrap();

        // 4. Reference RS verifies both `at+jwt` and resource DPoP proof (`ath`).
        let rs_dpop = workload.dpop_proof(
            "GET",
            "https://rs.example.org/items",
            now,
            "dpop-rs-1",
            Some(&access_token),
        );
        let (verified_tok, verified_rs_dpop) = verify_dpop_bound_resource_request(
            &access_token,
            &rs_dpop,
            "GET",
            "https://rs.example.org/items",
            &issuer_pub,
            "https://auth.mikaki.org",
            "https://rs.example.org/items",
            now,
            5,
        )
        .unwrap();
        assert_eq!(verified_tok.claims().act.sub, "agent-alpha");
        assert_eq!(verified_tok.claims().cnf.jkt, workload.thumbprint);
        assert_eq!(verified_rs_dpop.thumbprint(), workload.thumbprint);
    }

    #[test]
    fn rejects_replay_wrong_audience_wrong_typ_and_bad_expiry() {
        let now = 1_700_000_000;
        let issuer = TestKey::new(11, "issuer-k1");
        let signer = P256TokenSigner::from_private_jwk(&issuer.private_jwk()).unwrap();
        let issuer_pub = IssuerPublicKey::from_public_jwk(&issuer.public_jwk()).unwrap();
        let workload = TestKey::new(22, "workload-k1");
        let attacker = TestKey::new(33, "attacker-k1");

        let details: Vec<RarAuthorizationDetail> = serde_json::from_str(&rar_json()).unwrap();
        let claims = sample_claims(now, &workload.thumbprint, details.clone());
        let token = DelegatedAccessTokenSigningInput::new("issuer-k1", &claims)
            .unwrap()
            .sign(&signer)
            .unwrap();

        // Stolen token replayed with attacker's DPoP key.
        let attacker_dpop = attacker.dpop_proof(
            "GET",
            "https://rs.example.org/items",
            now,
            "dpop-atk-1",
            Some(&token),
        );
        assert_eq!(
            verify_dpop_bound_resource_request(
                &token,
                &attacker_dpop,
                "GET",
                "https://rs.example.org/items",
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .err(),
            Some(TokenExchangeError::InvalidDpop)
        );

        // Wrong `ath`, `htu`, `htm`.
        let wrong_ath = workload.dpop_proof(
            "GET",
            "https://rs.example.org/items",
            now,
            "dpop-ath",
            Some("different.token"),
        );
        assert_eq!(
            verify_dpop_bound_resource_request(
                &token,
                &wrong_ath,
                "GET",
                "https://rs.example.org/items",
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .err(),
            Some(TokenExchangeError::InvalidDpop)
        );
        let wrong_htm = workload.dpop_proof(
            "POST",
            "https://rs.example.org/items",
            now,
            "dpop-htm",
            Some(&token),
        );
        assert_eq!(
            verify_dpop_bound_resource_request(
                &token,
                &wrong_htm,
                "GET",
                "https://rs.example.org/items",
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .err(),
            Some(TokenExchangeError::InvalidDpop)
        );
        let wrong_htu = workload.dpop_proof(
            "GET",
            "https://rs.example.org/other",
            now,
            "dpop-htu",
            Some(&token),
        );
        assert_eq!(
            verify_dpop_bound_resource_request(
                &token,
                &wrong_htu,
                "GET",
                "https://rs.example.org/items",
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .err(),
            Some(TokenExchangeError::InvalidDpop)
        );

        // Cross-RS audience replay.
        assert_eq!(
            verify_delegated_access_token(
                &token,
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://other.example.org/items",
                now,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::InvalidClaims
        );

        // Wrong `kid`.
        let other_pub =
            IssuerPublicKey::from_public_jwk(&TestKey::new(44, "issuer-k2").public_jwk()).unwrap();
        assert_eq!(
            verify_delegated_access_token(
                &token,
                &other_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::InvalidToken
        );

        // Wrong `typ` ("JWT" instead of "at+jwt").
        let bad_header = B64.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "ES256",
                "typ": "JWT",
                "kid": "issuer-k1"
            }))
            .unwrap(),
        );
        let parts: Vec<&str> = token.split('.').collect();
        let bad_typ_input = format!("{bad_header}.{}", parts[1]);
        let bad_typ_sig = signer.sign_raw_es256(bad_typ_input.as_bytes());
        let bad_typ_token = format!("{bad_typ_input}.{}", B64.encode(bad_typ_sig));
        assert_eq!(
            verify_delegated_access_token(
                &bad_typ_token,
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::InvalidToken
        );

        // Tampered payload.
        let tampered_payload = B64.encode(
            serde_json::to_vec(&sample_claims(now, &attacker.thumbprint, details.clone())).unwrap(),
        );
        let tampered_token = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
        assert_eq!(
            verify_delegated_access_token(
                &tampered_token,
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::InvalidSignature
        );

        // Expiry / NotYetValid / TTL > 3600.
        assert_eq!(
            verify_delegated_access_token(
                &token,
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now + 305,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::Expired
        );
        assert_eq!(
            verify_delegated_access_token(
                &token,
                &issuer_pub,
                "https://auth.mikaki.org",
                "https://rs.example.org/items",
                now - 10,
                5,
            )
            .unwrap_err(),
            TokenExchangeError::NotYetValid
        );
        let mut long_ttl = sample_claims(now, &workload.thumbprint, details);
        long_ttl.exp = now + MAX_DELEGATED_TOKEN_TTL_SECONDS + 1;
        assert_eq!(
            DelegatedAccessTokenSigningInput::new("issuer-k1", &long_ttl).err(),
            Some(TokenExchangeError::InvalidClaims)
        );
    }

    #[test]
    fn rejects_invalid_form_and_rar_parameters() {
        let base = exchange_form(&rar_json(), "https://rs.example.org/items");
        assert_eq!(
            parse_token_exchange_form(&format!("{base}&extra=1")).unwrap_err(),
            TokenExchangeError::InvalidForm
        );
        assert_eq!(
            parse_token_exchange_form(&format!("{base}&resource=https://rs.example.org/items"))
                .unwrap_err(),
            TokenExchangeError::InvalidForm
        );
        let bad_grant = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("subject_token", "subj.token.value")
            .append_pair("subject_token_type", ACCESS_TOKEN_TYPE)
            .append_pair("actor_token", "actor.jwt.value")
            .append_pair("actor_token_type", JWT_TOKEN_TYPE)
            .append_pair("resource", "https://rs.example.org/items")
            .append_pair("authorization_details", &rar_json())
            .finish();
        assert_eq!(
            parse_token_exchange_form(&bad_grant).unwrap_err(),
            TokenExchangeError::UnsupportedGrantType
        );
        let bad_token_type = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", TOKEN_EXCHANGE_GRANT_TYPE)
            .append_pair("subject_token", "subj.token.value")
            .append_pair("subject_token_type", "urn:other")
            .append_pair("actor_token", "actor.jwt.value")
            .append_pair("actor_token_type", JWT_TOKEN_TYPE)
            .append_pair("resource", "https://rs.example.org/items")
            .append_pair("authorization_details", &rar_json())
            .finish();
        assert_eq!(
            parse_token_exchange_form(&bad_token_type).unwrap_err(),
            TokenExchangeError::UnsupportedTokenType
        );

        let unknown_rar_type = serde_json::json!([{
            "type": "https://other.example/rar",
            "locations": ["https://rs.example.org/items"],
            "actions": ["read"]
        }])
        .to_string();
        assert_eq!(
            parse_token_exchange_form(&exchange_form(
                &unknown_rar_type,
                "https://rs.example.org/items"
            ))
            .unwrap_err(),
            TokenExchangeError::UnsupportedRarType
        );

        let unknown_rar_field = serde_json::json!([{
            "type": RAR_TYPE_BOUNDED_DELEGATION,
            "locations": ["https://rs.example.org/items"],
            "actions": ["read"],
            "unknown": true
        }])
        .to_string();
        assert_eq!(
            parse_token_exchange_form(&exchange_form(
                &unknown_rar_field,
                "https://rs.example.org/items"
            ))
            .unwrap_err(),
            TokenExchangeError::InvalidRar
        );

        // Resource absent from locations.
        assert_eq!(
            parse_token_exchange_form(&exchange_form(&rar_json(), "https://rs.example.org/other"))
                .unwrap_err(),
            TokenExchangeError::InvalidRar
        );
    }
}
