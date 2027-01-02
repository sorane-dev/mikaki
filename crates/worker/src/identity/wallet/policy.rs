//! Wallet HAIP trust policy, client registration, attester verification, and age-pool helpers.
use super::*;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::identity) struct Client {
    pub(in crate::identity) client_id: String,
    pub(in crate::identity) name: String,
    pub(in crate::identity) redirect_uri: String,
    pub(in crate::identity) attesters: Option<Vec<String>>,
}
pub(in crate::identity) fn enabled(ctx: &RouteContext<()>) -> bool {
    crate::identity::enabled(ctx)
        && crate::identity::issuance_enabled(ctx)
        && ctx
            .env
            .var("IDENTITY_WALLET_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
}
pub(in crate::identity) fn haip_configured(ctx: &RouteContext<()>) -> bool {
    ctx.env
        .var("IDENTITY_HAIP_ENABLED")
        .is_ok_and(|v| v.to_string() == "true")
}
pub(in crate::identity) fn haip_misconfigured(ctx: &RouteContext<()>) -> bool {
    haip_configured(ctx)
        && !ctx
            .env
            .var("IDENTITY_WALLET_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
}
pub(in crate::identity) fn haip(ctx: &RouteContext<()>) -> bool {
    enabled(ctx) && haip_configured(ctx)
}
fn attester_policy(
    ctx: &RouteContext<()>,
) -> worker::Result<(
    Vec<mikaki_identity::client_attestation::AttesterTrust>,
    String,
)> {
    let raw = ctx.env.var("IDENTITY_WALLET_ATTESTERS")?.to_string();
    if raw.len() > 65536 {
        return Err(server_error());
    }
    let policies: Vec<mikaki_identity::client_attestation::AttesterTrust> =
        serde_json::from_str(&raw).map_err(|_| server_error())?;
    let mut seen = std::collections::HashSet::new();
    if policies.is_empty()
        || policies.len() > 8
        || policies.iter().any(|p| {
            p.issuer.is_empty()
                || p.issuer.len() > 2048
                || !seen.insert(&p.issuer)
                || p.trust_anchors.is_empty()
                || p.trust_anchors.len() > 8
                || p.trust_anchors
                    .iter()
                    .any(|c| mikaki_identity::certificate::decode_certificate(c).is_err())
        })
    {
        return Err(server_error());
    }
    for p in &policies {
        mikaki_identity::certificate::validate_attester_roots(&p.trust_anchors)
            .map_err(|_| server_error())?;
    }
    Ok((policies, raw))
}
pub(in crate::identity) fn key_attestation_policy(
    ctx: &RouteContext<()>,
) -> worker::Result<(mikaki_identity::key_attestation::Trust, String)> {
    let raw = ctx.env.var("IDENTITY_KEY_ATTESTATION_TRUST")?.to_string();
    if raw.len() > 65536 {
        return Err(server_error());
    }
    let policy: mikaki_identity::key_attestation::Trust =
        serde_json::from_str(&raw).map_err(|_| server_error())?;
    policy.validate().map_err(|_| server_error())?;
    Ok((policy, raw))
}
pub(in crate::identity) fn validate_haip(ctx: &RouteContext<()>) -> worker::Result<()> {
    if haip(ctx) {
        clients(ctx)?;
    }
    Ok(())
}
pub(in crate::identity) async fn authenticate(
    req: &Request,
    ctx: &RouteContext<()>,
    client: &str,
) -> worker::Result<
    Result<Option<mikaki_identity::client_attestation::VerifiedAttestation>, &'static str>,
> {
    let attestation = req.headers().get("oauth-client-attestation")?;
    let pop = req.headers().get("oauth-client-attestation-pop")?;
    if !haip(ctx) {
        return Ok(if attestation.is_some() || pop.is_some() {
            Err("invalid_client")
        } else {
            Ok(None)
        });
    }
    let (Some(attestation), Some(pop)) = (attestation, pop) else {
        return Ok(Err("invalid_client"));
    };
    let (policies, _) = attester_policy(ctx)?;
    let (registry, _) = clients(ctx)?;
    let allowed = registry
        .iter()
        .find(|c| c.client_id == client)
        .and_then(|c| c.attesters.as_ref())
        .ok_or_else(server_error)?;
    let policies: Vec<_> = policies
        .into_iter()
        .filter(|p| allowed.contains(&p.issuer))
        .collect();
    let Ok(proof) = mikaki_identity::client_attestation::verify(
        &attestation,
        &pop,
        client,
        &issuer(ctx)?,
        &policies,
        now()?,
    ) else {
        return Ok(Err("invalid_client"));
    };
    Ok(Ok(Some(proof)))
}
pub(in crate::identity) fn binding(
    proof: &Option<mikaki_identity::client_attestation::VerifiedAttestation>,
) -> worker::Result<JsValue> {
    Ok(match proof {
        Some(p) => js(&hash(&serde_json::to_string(&(
            &p.attester,
            &p.thumbprint,
        ))?)),
        None => JsValue::NULL,
    })
}
pub(in crate::identity) async fn accept_attestation(
    ctx: &RouteContext<()>,
    client: &str,
    proof: &Option<mikaki_identity::client_attestation::VerifiedAttestation>,
) -> worker::Result<bool> {
    let Some(proof) = proof else {
        return Ok(true);
    };
    let replay = hash(&serde_json::to_string(&(
        &proof.attester,
        client,
        &proof.thumbprint,
        &proof.replay_id,
    ))?);
    let db = ctx.env.d1("DB")?;
    db.prepare("DELETE FROM identity_wallet_attestation_replay WHERE replay_hash IN (SELECT replay_hash FROM identity_wallet_attestation_replay WHERE expires_at<=unixepoch() LIMIT 1000)").run().await?;
    let result = db.prepare("INSERT INTO identity_wallet_attestation_replay(replay_hash,expires_at) SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM identity_wallet_attestation_replay WHERE replay_hash=?1) AND (SELECT count(*) FROM identity_wallet_attestation_replay)<10000")
        .bind(&[js(&replay), JsValue::from_f64(proof.replay_until as f64)])?.run().await?;
    Ok(result.meta()?.and_then(|m| m.changes).unwrap_or(0) != 0)
}

// Query parameters are fixed registration data, never request-selected routing.
pub(in crate::identity) fn valid_redirect_query(uri: &url::Url, authenticated: bool) -> bool {
    if uri.query().is_none() {
        return true;
    }
    if !authenticated || uri.query().is_none_or(|q| q.is_empty() || q.len() > 1024) {
        return false;
    }
    let mut names = std::collections::HashSet::new();
    let mut count = 0;
    uri.query_pairs().all(|(name, _)| {
        count += 1;
        count <= 16
            && !name.is_empty()
            && names.insert(name.to_string())
            && !matches!(
                name.as_ref(),
                "code" | "state" | "iss" | "error" | "error_description" | "error_uri"
            )
    })
}

pub(in crate::identity) fn clients(
    ctx: &RouteContext<()>,
) -> worker::Result<(Vec<Client>, String)> {
    let raw = ctx.env.var("IDENTITY_WALLET_CLIENTS")?.to_string();
    if raw.len() > 32768 {
        return Err(server_error());
    }
    let clients: Vec<Client> = serde_json::from_str(&raw).map_err(|_| server_error())?;
    let mut ids = std::collections::HashSet::new();
    if clients.is_empty()
        || clients.len() > 32
        || !clients.iter().all(|c| {
            let uri = url::Url::parse(&c.redirect_uri);
            !c.client_id.is_empty()
                && c.client_id.len() <= 256
                && ids.insert(&c.client_id)
                && !c.name.is_empty()
                && c.name.len() <= 160
                && c.redirect_uri.len() <= 2048
                && uri.is_ok_and(|u| {
                    u.scheme() == "https"
                        && u.host_str().is_some()
                        && u.username().is_empty()
                        && u.password().is_none()
                        && valid_redirect_query(&u, haip(ctx))
                        && u.fragment().is_none()
                        && u.as_str() == c.redirect_uri
                })
        })
    {
        return Err(server_error());
    }
    let binding_policy = if haip(ctx) {
        if !crate::dpop_nonce_required(&ctx.env)? {
            return Err(server_error());
        }
        let (policies, trust) = attester_policy(ctx)?;
        if clients.iter().any(|c| {
            c.attesters.as_ref().is_none_or(|a| {
                a.is_empty()
                    || a.len() > 8
                    || a.iter()
                        .any(|issuer| !policies.iter().any(|p| &p.issuer == issuer))
            })
        }) {
            return Err(server_error());
        }
        {
            let (_, key_trust) = key_attestation_policy(ctx)?;
            let encryption_policy = crate::identity::encryption_key(ctx)?
                .map(|key| key.public().metadata().to_string())
                .unwrap_or_default();
            let deployment = ctx
                .env
                .var("IDENTITY_HAIP_POLICY_SHA256")
                .map(|value| value.to_string())
                .unwrap_or_default();
            if !deployment.is_empty()
                && (deployment.len() != 64
                    || !deployment
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
            {
                return Err(server_error());
            }
            let base =
                format!("haip-attestation-v8-code60:{trust}:{key_trust}:{encryption_policy}");
            if deployment.is_empty() {
                base
            } else {
                format!("{base}:deployment:{deployment}")
            }
        }
    } else {
        "public-wallet-v3-par-completion".to_owned()
    };
    let binding_policy = if age_pool_enabled(ctx)? {
        format!(
            "{binding_policy}:haip-age-pool-v1:{}",
            claim_profile(ctx)?.to_json()
        )
    } else {
        binding_policy
    };
    let binding_policy = if age_batch_enabled(ctx)? {
        format!("{binding_policy}:haip-age-batch-v2")
    } else {
        binding_policy
    };
    Ok((clients, hash(&format!("{raw}:{binding_policy}"))))
}
pub(in crate::identity) fn age_pool_enabled(ctx: &RouteContext<()>) -> worker::Result<bool> {
    Ok(haip(ctx)
        && ctx
            .env
            .var("IDENTITY_HAIP_AGE_POOL_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
        && claim_profile(ctx)?.is_age_only())
}
pub(in crate::identity) fn age_batch_enabled(ctx: &RouteContext<()>) -> worker::Result<bool> {
    Ok(age_pool_enabled(ctx)?
        && ctx
            .env
            .var("IDENTITY_HAIP_AGE_BATCH_ENABLED")
            .is_ok_and(|v| v.to_string() == "true"))
}
pub(in crate::identity) fn requested_pool(
    ctx: &RouteContext<()>,
    raw: Option<&str>,
) -> worker::Result<Option<mikaki_identity::age_pool::Budget>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let budget = mikaki_identity::age_pool::Budget::parse(raw).map_err(|_| server_error())?;
    if !age_pool_enabled(ctx)?
        || budget.claims_json != claim_profile(ctx)?.to_json()
        || (budget.mode == mikaki_identity::age_pool::Mode::Batch && !age_batch_enabled(ctx)?)
    {
        return Err(server_error());
    }
    Ok(Some(budget))
}
pub(in crate::identity) fn pool_state(
    ctx: &RouteContext<()>,
    row: &Row,
) -> worker::Result<Option<mikaki_identity::age_pool::State>> {
    let value: Value = serde_json::from_str(&row.holder_json).map_err(|_| server_error())?;
    if value.get("age_pool_version").is_none() {
        return Ok(None);
    }
    let state: mikaki_identity::age_pool::State =
        serde_json::from_value(value).map_err(|_| server_error())?;
    state
        .validate(row.issuance_count)
        .map_err(|_| server_error())?;
    if !age_pool_enabled(ctx)?
        || state.budget.claims_json != claim_profile(ctx)?.to_json()
        || (state.budget.mode == mikaki_identity::age_pool::Mode::Batch && !age_batch_enabled(ctx)?)
    {
        return Err(server_error());
    }
    Ok(Some(state))
}
pub(in crate::identity) fn fresh_pool_holder(
    ctx: &RouteContext<()>,
    row: &Row,
    holder: &PublicJwk,
) -> worker::Result<bool> {
    let thumbprint = holder.thumbprint().map_err(|_| server_error())?;
    if haip(ctx) && row.dpop_jkt.as_deref() == Some(thumbprint.as_str()) {
        return Ok(false);
    }
    let Some(state) = pool_state(ctx, row)? else {
        return Ok(true);
    };
    if (state.budget.mode == mikaki_identity::age_pool::Mode::Sequential
        && state.next(holder).is_err())
        || state.holders.contains(&thumbprint)
    {
        return Ok(false);
    }
    let (registry, _) = clients(ctx)?;
    let attesters = registry
        .iter()
        .find(|c| Some(&c.client_id) == row.client_id.as_ref())
        .and_then(|c| c.attesters.as_ref())
        .ok_or_else(server_error)?;
    // client_binding is the domain-separated hash of (attester, key thumbprint),
    // not the bare thumbprint used for DPoP. Compare each provisioned authority.
    for attester in attesters {
        if row.client_binding.as_deref()
            == Some(&hash(&serde_json::to_string(&(attester, &thumbprint))?))
        {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(in crate::identity) fn client_policy_hash(ctx: &RouteContext<()>) -> worker::Result<String> {
    Ok(clients(ctx)?.1)
}
