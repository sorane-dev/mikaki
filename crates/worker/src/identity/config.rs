//! Issuer configuration, trust policies, key loading, and request helpers.
use super::*;

pub(super) fn issuer(ctx: &RouteContext<()>) -> worker::Result<String> {
    let root =
        configured_issuer(&ctx.env.var("MIKAKI_ISSUER")?.to_string()).ok_or_else(server_error)?;
    Ok(format!("{root}/identity/issuer"))
}
pub(super) fn enabled(ctx: &RouteContext<()>) -> bool {
    ctx.env
        .var("IDENTITY_ENABLED")
        .is_ok_and(|v| v.to_string() == "true")
}
pub(crate) async fn ready(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !crate::authorized_ready(&req, &ctx.env) || !wallet::haip(&ctx) {
        return Ok(Response::builder()
            .with_status(404)
            .with_header("Cache-Control", "no-store")?
            .empty());
    }
    let result = match futures_util::future::select(
        Box::pin(attester::readiness(&ctx)),
        Box::pin(worker::Delay::from(std::time::Duration::from_secs(10))),
    )
    .await
    {
        futures_util::future::Either::Left((result, _)) => result,
        futures_util::future::Either::Right(_) => Err(server_error()),
    };
    Ok(Response::builder()
        .with_status(if result.is_ok() { 204 } else { 503 })
        .with_header("Cache-Control", "no-store")?
        .empty())
}
pub(super) fn issuance_enabled(ctx: &RouteContext<()>) -> bool {
    ctx.env
        .var("IDENTITY_ISSUANCE_ENABLED")
        .map_or(true, |v| v.to_string() == "true")
}
pub(super) fn policy(ctx: &RouteContext<()>) -> worker::Result<(Vec<TrustedKey>, String)> {
    if !enabled(ctx) || !issuance_enabled(ctx) {
        return Err(server_error());
    }
    trust_policy(&ctx.env)
}
pub(super) fn optional_trust_policy(
    env: &worker::Env,
) -> worker::Result<Option<(Vec<TrustedKey>, String)>> {
    if env.secret("IDENTITY_TRUSTED_KEYS").is_ok() {
        return trust_policy(env).map(Some);
    }
    if env.var("IDENTITY_TRUST_POLICY_SHA256").is_ok()
        || env.var("IDENTITY_OPERATOR_CARD_KEY_SHA256").is_ok()
    {
        return Err(server_error());
    }
    Ok(None)
}
pub(super) fn trust_policy(env: &worker::Env) -> worker::Result<(Vec<TrustedKey>, String)> {
    let raw = Zeroizing::new(env.secret("IDENTITY_TRUSTED_KEYS")?.to_string());
    if let Ok(expected) = env.var("IDENTITY_TRUST_POLICY_SHA256")
        && expected.to_string() != hash_hex(raw.trim().as_bytes())
    {
        return Err(server_error());
    }
    let keys: Vec<TrustedKey> = serde_json::from_str(&raw).map_err(|_| server_error())?;
    let mut ids = std::collections::HashSet::new();
    if keys.is_empty()
        || keys.len() > 16
        || !keys
            .iter()
            .all(|k| !k.id.is_empty() && k.id.len() <= 128 && ids.insert(&k.id))
    {
        return Err(server_error());
    }
    if let Ok(expected) = env.var("IDENTITY_OPERATOR_CARD_KEY_SHA256") {
        let expected = expected.to_string();
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(server_error());
        }
        let key = &keys[0];
        let modulus = B64.decode(&key.n).map_err(|_| server_error())?;
        let time = now()?;
        if keys.len() != 1
            || key.document_type != mikaki_identity::card::DocumentType::MyNumberCard
            || modulus.len() != 256
            || B64.encode(&modulus) != key.n
            || hash_hex(&modulus) != expected
            || key.id != format!("mnc-operator-test-{}", &expected[..16])
            || key.e != "AQAB"
            || key.subject_key_identifier.is_some()
            || !(key.not_before <= time && time < key.not_after)
            || env.var("IDENTITY_TRUST_POLICY_SHA256").is_err()
            || env.var("IDENTITY_ISSUANCE_CLAIMS")?.to_string() != "[\"age_over_18\"]"
        {
            return Err(server_error());
        }
    }
    Ok((keys, hash(&raw)))
}
pub(super) fn signing(ctx: &RouteContext<()>) -> worker::Result<(p256_key::Key, String)> {
    let raw = Zeroizing::new(ctx.env.secret("IDENTITY_ISSUER_JWK")?.to_string());
    issuance::issuer_key(&raw).map_err(|_| server_error())
}
pub(super) fn claim_profile(ctx: &RouteContext<()>) -> worker::Result<ClaimProfile> {
    match ctx.env.var("IDENTITY_ISSUANCE_CLAIMS") {
        Ok(raw) => ClaimProfile::from_json(&raw.to_string()).map_err(|_| server_error()),
        Err(_) => Ok(ClaimProfile::default()),
    }
}
pub(super) fn age_batch_enabled(ctx: &RouteContext<()>) -> worker::Result<bool> {
    Ok(!wallet::haip(ctx)
        && ctx
            .env
            .var("IDENTITY_AGE_BATCH_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
        && claim_profile(ctx)?.is_age_only())
}
pub(super) fn intake_holders(
    raw: &str,
) -> worker::Result<(Vec<PublicJwk>, Option<mikaki_identity::age_batch::Grant>)> {
    if let Ok(key) = serde_json::from_str::<PublicJwk>(raw) {
        key.verifying_key().map_err(|_| server_error())?;
        return Ok((vec![key], None));
    }
    let batch: mikaki_identity::age_batch::Grant =
        serde_json::from_str(raw).map_err(|_| server_error())?;
    batch.validate().map_err(|_| server_error())?;
    Ok((batch.holder_jwks.clone(), Some(batch)))
}
pub(super) fn encryption_key(
    ctx: &RouteContext<()>,
) -> worker::Result<Option<mikaki_identity::issuance_encryption::RequestKey>> {
    let Ok(raw) = ctx.env.secret("IDENTITY_CREDENTIAL_ENCRYPTION_JWK") else {
        return Ok(None);
    };
    let raw = Zeroizing::new(raw.to_string());
    let key = mikaki_identity::issuance_encryption::RequestKey::parse(&raw)
        .map_err(|_| server_error())?;
    if key.public().public().map_err(|_| server_error())?
        == PublicJwk::from_key(signing(ctx)?.0.verifying_key())
    {
        return Err(server_error());
    }
    Ok(Some(key))
}
// The shared library owns the key type; this alias keeps a second crypto implementation out.
pub(super) mod p256_key {
    pub type Key = mikaki_identity::issuance::IssuerSigningKey;
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialCertificates {
    sd_jwt: Option<mikaki_identity::credential_certificate::SigningTrust>,
    mdoc: Option<mikaki_identity::credential_certificate::SigningTrust>,
}
pub(super) fn credential_trust(
    ctx: &RouteContext<()>,
    purpose: mikaki_identity::credential_certificate::Purpose,
) -> worker::Result<Option<mikaki_identity::credential_certificate::SigningTrust>> {
    use mikaki_identity::credential_certificate::Purpose;
    let raw = ctx
        .env
        .var("IDENTITY_CREDENTIAL_CERTIFICATES")
        .ok()
        .map(|v| v.to_string());
    let configured = if let Some(raw) = raw {
        if raw.len() > 65536 {
            return Err(server_error());
        }
        let config: CredentialCertificates =
            serde_json::from_str(&raw).map_err(|_| server_error())?;
        match purpose {
            Purpose::SdJwt => config.sd_jwt,
            Purpose::Mdoc => config.mdoc,
        }
    } else {
        None
    };
    if configured.is_none() && purpose == Purpose::SdJwt && wallet::haip(ctx) {
        return Err(server_error());
    }
    if let Some(trust) = &configured {
        let (key, _) = signing(ctx)?;
        mikaki_identity::credential_certificate::verify(
            trust,
            &PublicJwk::from_key(key.verifying_key()),
            purpose,
            now()?,
        )
        .map_err(|_| server_error())?;
    }
    Ok(configured)
}
pub(super) fn mdoc_certificate(ctx: &RouteContext<()>) -> worker::Result<Option<Vec<u8>>> {
    use mikaki_identity::credential_certificate::{Purpose, verify};
    if let Some(trust) = credential_trust(ctx, Purpose::Mdoc)? {
        let (key, _) = signing(ctx)?;
        let (chain, _) = verify(
            &trust,
            &PublicJwk::from_key(key.verifying_key()),
            Purpose::Mdoc,
            now()?,
        )
        .map_err(|_| server_error())?;
        if ctx.env.var("IDENTITY_MDOC_CERT_DER").is_ok() {
            return Err(server_error());
        }
        return Ok(Some(chain[0].clone()));
    }
    if wallet::haip(ctx) {
        return Ok(None);
    }

    let Ok(raw) = ctx.env.var("IDENTITY_MDOC_CERT_DER") else {
        return Ok(None);
    };
    let raw = raw.to_string();
    if raw.len() > 5500 {
        return Err(server_error());
    }
    let cert = B64.decode(raw).map_err(|_| server_error())?;
    let (key, _) = signing(ctx)?;
    mdoc::validate_certificate(&cert, &PublicJwk::from_key(key.verifying_key()), now()?)
        .map_err(|_| server_error())?;
    Ok(Some(cert))
}
pub(super) async fn limited(
    req: &Request,
    ctx: &RouteContext<()>,
    operation: &str,
) -> worker::Result<bool> {
    let ip = req
        .headers()
        .get("cf-connecting-ip")?
        .unwrap_or_else(|| "unknown".into());
    // Mandatory binding: missing deployment configuration never enables anonymous intake.
    Ok(ctx
        .env
        .rate_limiter("IDENTITY_RATE_LIMIT")?
        .limit(format!("{operation}:{}", hash(&ip)))
        .await?
        .success)
}
pub(super) async fn json_body<T: serde::de::DeserializeOwned>(
    req: &mut Request,
    max: usize,
) -> worker::Result<Option<T>> {
    if !req.headers().get("content-type")?.is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
    }) {
        return Ok(None);
    }
    let body = Zeroizing::new(read_bounded_body(req, max).await?);
    Ok(serde_json::from_slice(body.as_bytes()).ok())
}
