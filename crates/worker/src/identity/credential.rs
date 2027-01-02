//! OID4VCI issuer metadata, token/nonce endpoints, and credential minting.
use super::*;

pub async fn metadata(_req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if (issuance_enabled(&ctx) && policy(&ctx).is_err()) || signing(&ctx).is_err() {
        return error(503, "issuer_unavailable");
    }
    let passport_policy = match passport::ready(&ctx.env).await {
        Ok(policy) => policy,
        Err(_) => return error(503, "issuer_unavailable"),
    };
    if credential_trust(
        &ctx,
        mikaki_identity::credential_certificate::Purpose::SdJwt,
    )
    .is_err()
    {
        return error(503, "issuer_unavailable");
    }
    let iss = issuer(&ctx)?;
    let mut metadata = json!({"credential_issuer":iss,"credential_endpoint":format!("{iss}/credential"),"nonce_endpoint":format!("{iss}/nonce"),"credential_configurations_supported":{"linked_document":{"format":"dc+sd-jwt","scope":"linked_document","vct":format!("{iss}/types/linked-document"),"cryptographic_binding_methods_supported":["jwk"],"credential_signing_alg_values_supported":["ES256"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}}}});
    if !issuance_enabled(&ctx) {
        metadata["mikaki_issuance_enabled"] = json!(false);
    }
    if ctx.env.var("IDENTITY_OPERATOR_CARD_KEY_SHA256").is_ok() {
        metadata["mikaki_trust_profile"] = json!("operator-confirmed-card-test");
        metadata["mikaki_issuer_root_chain_verified"] = json!(false);
    }
    let Ok(profile) = claim_profile(&ctx) else {
        return error(503, "issuer_unavailable");
    };
    metadata["credential_configurations_supported"][issuance::CONFIGURATION]["credential_metadata"] =
        json!({"claims":profile.metadata(None)});
    if passport::enabled(&ctx) {
        metadata["credential_configurations_supported"]
            [mikaki_identity::passport::credential::CONFIGURATION] = json!({"format":"dc+sd-jwt","scope":"passport_dg1","vct":mikaki_identity::passport::credential::vct(&iss),"cryptographic_binding_methods_supported":["jwk"],"credential_signing_alg_values_supported":["ES256"],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}});
    }
    if passport::enabled(&ctx) {
        metadata["credential_configurations_supported"]
            [mikaki_identity::passport::credential::CONFIGURATION]["passport_evidence_policy"] =
            serde_json::to_value(passport_policy)?;
        metadata["credential_configurations_supported"]
            [mikaki_identity::passport::credential::CONFIGURATION]["credential_metadata"] = json!({
            "claims": mikaki_identity::passport::credential::FIELDS.iter()
                .map(|field| json!({"path":[field]})).collect::<Vec<_>>()
        });
    }
    if mdoc_certificate(&ctx)?.is_some() {
        metadata["credential_configurations_supported"][mdoc::CONFIGURATION] = json!({"format":"mso_mdoc","doctype":mdoc::DOCTYPE,"scope":mdoc::CONFIGURATION,"cryptographic_binding_methods_supported":["cose_key"],"credential_signing_alg_values_supported":[-7],"proof_types_supported":{"jwt":{"proof_signing_alg_values_supported":["ES256"]}}});
        metadata["credential_configurations_supported"][mdoc::CONFIGURATION]["credential_metadata"] =
            json!({"claims":profile.metadata(Some(mdoc::NAMESPACE))});
    }
    if wallet::haip(&ctx) {
        let Ok((policy, _)) = wallet::key_attestation_policy(&ctx) else {
            return error(503, "issuer_unavailable");
        };
        let mut required = json!({});
        if let Some(values) = policy.key_storage {
            required["key_storage"] = json!(values);
        }
        if let Some(values) = policy.user_authentication {
            required["user_authentication"] = json!(values);
        }
        for configuration in metadata["credential_configurations_supported"]
            .as_object_mut()
            .ok_or_else(server_error)?
            .values_mut()
        {
            configuration["proof_types_supported"]["jwt"]["key_attestations_required"] =
                required.clone();
            configuration["proof_types_supported"]["attestation"] = json!({"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":required});
        }
    }
    match encryption_key(&ctx) {
        Ok(Some(key)) => {
            metadata["credential_request_encryption"] = json!({"jwks":{"keys":[key.public().metadata()]},"enc_values_supported":["A256GCM","A128GCM"],"encryption_required":wallet::haip(&ctx)});
            metadata["credential_response_encryption"] = json!({"alg_values_supported":["ECDH-ES"],"zip_values_supported":["DEF"],"enc_values_supported":["A256GCM","A128GCM"],"encryption_required":wallet::haip(&ctx)});
        }
        Ok(None) => {}
        Err(_) => return error(503, "issuer_unavailable"),
    }
    if age_batch_enabled(&ctx)? {
        metadata["mikaki_age_batch_intake"] =
            json!({"batch_size":mikaki_identity::age_batch::MAX_SIZE});
    }
    if wallet::age_pool_enabled(&ctx)? {
        metadata["mikaki_age_pool"] = json!({"max_size":mikaki_identity::age_batch::MAX_SIZE});
        if wallet::age_batch_enabled(&ctx)? {
            metadata["mikaki_age_batch"] =
                json!({"batch_size":mikaki_identity::age_batch::MAX_SIZE});
        }
    }
    response(metadata)
}
pub async fn oauth_metadata(_req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if wallet::haip_misconfigured(&ctx) {
        return error(503, "issuer_unavailable");
    }
    let iss = issuer(&ctx)?;
    let haip_only = wallet::haip_configured(&ctx);
    let mut grant_types: Vec<Value> = if haip_only {
        Vec::new()
    } else {
        vec![json!(
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        )]
    };
    let mut scopes = vec![json!("linked_document")];
    let mut metadata = if haip_only {
        json!({"issuer":iss,"token_endpoint":format!("{iss}/token"),"jwks_uri":format!("{iss}/jwks"),"grant_types_supported":[],"token_endpoint_auth_methods_supported":["attest_jwt_client_auth"],"pre-authorized_grant_anonymous_access_supported":false,"scopes_supported":[]})
    } else {
        json!({"issuer":iss,"token_endpoint":format!("{iss}/token"),"jwks_uri":format!("{iss}/jwks"),"grant_types_supported":[],"token_endpoint_auth_methods_supported":["none"],"pre-authorized_grant_anonymous_access_supported":true,"scopes_supported":[]})
    };
    if passport::enabled(&ctx) {
        scopes.push(json!(mikaki_identity::passport::credential::CONFIGURATION));
    }
    if wallet::enabled(&ctx) {
        wallet::validate_haip(&ctx)?;
        if wallet::haip(&ctx) {
            metadata["token_endpoint_auth_methods_supported"] = json!(["attest_jwt_client_auth"]);
            metadata["client_attestation_signing_alg_values_supported"] = json!(["ES256"]);
            metadata["client_attestation_pop_signing_alg_values_supported"] = json!(["ES256"]);
            metadata["require_pushed_authorization_requests"] = json!(true);
            grant_types.clear();
            metadata["pre-authorized_grant_anonymous_access_supported"] = json!(false);
        }
        metadata["authorization_endpoint"] = json!(format!("{iss}/authorize"));
        metadata["pushed_authorization_request_endpoint"] = json!(format!("{iss}/par"));
        metadata["dpop_signing_alg_values_supported"] = json!(["ES256"]);
        grant_types.push(json!("authorization_code"));
        metadata["response_types_supported"] = json!(["code"]);
        metadata["code_challenge_methods_supported"] = json!(["S256"]);
        metadata["authorization_response_iss_parameter_supported"] = json!(true);
        if mdoc_certificate(&ctx)?.is_some() {
            scopes.push(json!(mdoc::CONFIGURATION));
        }
    }
    metadata["grant_types_supported"] = Value::Array(grant_types);
    metadata["scopes_supported"] = Value::Array(scopes);
    response(metadata)
}
pub async fn jwks(_req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    let Ok((key, kid)) = signing(&ctx) else {
        return error(503, "issuer_unavailable");
    };
    let mut jwk = serde_json::to_value(PublicJwk::from_key(key.verifying_key()))?;
    jwk["kid"] = json!(kid);
    jwk["alg"] = json!("ES256");
    jwk["use"] = json!("sig");
    response(json!({"keys":[jwk]}))
}
pub async fn type_metadata(_req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    response(
        json!({"vct":format!("{}/types/linked-document",issuer(&ctx)?),"name":"Mikaki linked document attributes","description":"Static issuer-signed document attributes and age predicates linked by account-owner consent. Predicates do not increase assurance. Not a government credential; no liveness or current licence status assertion.","claims":ClaimProfile::all().sd_jwt_type_metadata()}),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRequest {
    grant_type: String,
    #[serde(rename = "pre-authorized_code")]
    code: String,
}
pub async fn token(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    if !limited(&req, &ctx, "token").await? {
        return error(429, "slow_down");
    }
    let Some(body) = form::<Value>(&mut req).await? else {
        return error(400, "invalid_request");
    };
    if body["grant_type"] == "authorization_code" {
        let Ok(body) = serde_json::from_value::<wallet::Token>(body) else {
            return error(400, "invalid_request");
        };
        return wallet::token(&req, &ctx, body).await;
    }
    let Ok(body) = serde_json::from_value::<TokenRequest>(body) else {
        return error(400, "invalid_request");
    };
    if body.grant_type != "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        || !valid_id(&body.code)
    {
        return error(400, "invalid_grant");
    }
    let Ok((_, policy_hash)) = policy(&ctx) else {
        return error(503, "issuer_unavailable");
    };
    if let Some(response) = passport::token_if_present(&ctx, &body.code).await? {
        return Ok(response);
    }
    let access = random()?;
    if wallet::haip(&ctx) {
        return error(400, "unsupported_grant_type");
    }
    let r=ctx.env.d1("DB")?.prepare("UPDATE identity_transaction SET state='token',access_hash=?1,offer_hash=NULL,token_expires_at=unixepoch()+120 WHERE offer_hash=?2 AND state='offered' AND expires_at>unixepoch() AND policy_hash=?3 AND EXISTS(SELECT 1 FROM identity_document d JOIN account_security a ON a.account_id=d.account_id WHERE d.document_id=identity_transaction.tx_id AND d.revoked=0 AND d.valid_until>unixepoch() AND a.active=1 AND a.epoch=d.epoch)")
        .bind(&[js(&hash(&access)),js(&hash(&body.code)),js(&policy_hash)])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(400, "invalid_grant");
    }
    response(
        json!({"access_token":access,"token_type":"Bearer","expires_in":120,"scope":"linked_document"}),
    )
}
pub async fn nonce(req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    if ctx.env.var("IDENTITY_OPERATOR_CARD_KEY_SHA256").is_ok() && policy(&ctx).is_err() {
        return error(503, "issuer_unavailable");
    }
    if !limited(&req, &ctx, "nonce").await? {
        return error(429, "slow_down");
    }
    let nonce = random()?;
    let db = ctx.env.d1("DB")?;
    db.prepare("DELETE FROM identity_nonce WHERE expires_at<=unixepoch()")
        .run()
        .await?;
    let r=db.prepare("INSERT INTO identity_nonce(nonce_hash,expires_at) SELECT ?1,unixepoch()+60 WHERE (SELECT count(*) FROM identity_nonce)<10000").bind(&[js(&hash(&nonce))])?.run().await?;
    if r.meta()?.and_then(|m| m.changes).unwrap_or(0) == 0 {
        return error(429, "slow_down");
    }
    response(json!({"c_nonce":nonce}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proofs {
    pub(super) jwt: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AttestationProofs {
    pub(super) attestation: Vec<String>,
}
#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum CredentialProofs {
    Jwt(Proofs),
    Attestation(AttestationProofs),
    // Preserve the distinction between malformed proof data and the request envelope.
    // Invalid/ambiguous proof objects are never interpreted or used for issuance.
    Invalid(serde::de::IgnoredAny),
}
#[derive(Deserialize)]
pub(super) struct CredentialRequest {
    pub(super) passport_evidence: Option<mikaki_identity::passport::Evidence>,
    pub(super) credential_configuration_id: Option<String>,
    credential_identifier: Option<String>,
    pub(super) proofs: Option<CredentialProofs>,
    pub(super) format: Option<String>,
    pub(super) vct: Option<String>,
    pub(super) doctype: Option<String>,
    pub(super) credential_response_encryption: Option<Value>,
}
pub async fn credential(mut req: Request, ctx: RouteContext<()>) -> worker::Result<Response> {
    if !enabled(&ctx) {
        return error(404, "not_found");
    }
    if !issuance_enabled(&ctx) {
        return error(503, "issuer_unavailable");
    }
    if !limited(&req, &ctx, "credential").await? {
        return error(429, "slow_down");
    }
    let authorization = req.headers().get("authorization")?.unwrap_or_default();
    let (scheme, token) = authorization.split_once(' ').unwrap_or(("", ""));
    let dpop = scheme.eq_ignore_ascii_case("DPoP");
    if wallet::haip(&ctx) && !dpop {
        return error(401, "invalid_token");
    }
    let Some(access) = (dpop || scheme.eq_ignore_ascii_case("Bearer"))
        .then(|| token.to_owned())
        .filter(|s| valid_id(s))
    else {
        return error(401, "invalid_token");
    };
    let encrypted_request = req.headers().get("content-type")?.is_some_and(|v| {
        v.split(';')
            .next()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/jwt"))
    });
    use mikaki_identity::issuance_encryption as envelope;
    let allow_batch = wallet::age_batch_enabled(&ctx)?;
    let mut large_request = false;
    let body = if encrypted_request {
        let Some(key) = encryption_key(&ctx)? else {
            return error(400, "invalid_encryption_parameters");
        };
        let compact = Zeroizing::new(
            read_bounded_body(
                &mut req,
                if allow_batch {
                    envelope::BATCH_REQUEST_WIRE_LIMIT
                } else {
                    32768
                },
            )
            .await?,
        );
        let plain = if allow_batch {
            envelope::decrypt_batch_request(&compact, &key)
        } else {
            envelope::decrypt_request(&compact, &key)
        };
        let Ok(plain) = plain else {
            return error(400, "invalid_encryption_parameters");
        };
        large_request = compact.len() > 32768 || plain.len() > 20480;
        serde_json::from_slice::<CredentialRequest>(&plain).ok()
    } else {
        // Multi-proof HAIP uses encrypted requests; preserve the plaintext limit.
        json_body::<CredentialRequest>(&mut req, 20 * 1024).await?
    };
    let Some(body) = body else {
        return error(400, "invalid_credential_request");
    };
    let response_encryption = if let Some(parameters) = body.credential_response_encryption.as_ref()
    {
        if !encrypted_request {
            return error(400, "invalid_encryption_parameters");
        }
        let Ok(parameters) = serde_json::from_value::<
            mikaki_identity::issuance_encryption::ResponseEncryption,
        >(parameters.clone()) else {
            return error(400, "invalid_encryption_parameters");
        };
        if parameters.validate().is_err() {
            return error(400, "invalid_encryption_parameters");
        }
        Some(parameters)
    } else {
        None
    };
    let configuration = match (
        body.credential_configuration_id.as_deref(),
        body.credential_identifier.as_deref(),
    ) {
        (Some(configuration), None) if !configuration.is_empty() => configuration,
        // This issuer never returns credential_identifiers in its token response.
        (None, Some(identifier)) if !identifier.is_empty() => {
            return error(400, "unknown_credential_identifier");
        }
        _ => return error(400, "invalid_credential_request"),
    };
    if configuration == mikaki_identity::passport::credential::CONFIGURATION {
        return passport::credential(
            &req,
            &ctx,
            &body,
            &access,
            dpop,
            encrypted_request,
            response_encryption,
        )
        .await;
    }
    if wallet::haip_misconfigured(&ctx) {
        return error(503, "issuer_unavailable");
    }
    if body.passport_evidence.is_some() {
        return error(400, "invalid_credential_request");
    }
    if !matches!(configuration, issuance::CONFIGURATION | mdoc::CONFIGURATION) {
        return error(400, "unknown_credential_configuration");
    }
    let (proofs, attestation_proof) = match body.proofs.as_ref() {
        Some(CredentialProofs::Jwt(proofs))
            if proofs.jwt.len() == 1
                || ((age_batch_enabled(&ctx)? || allow_batch)
                    && (2..=mikaki_identity::age_batch::MAX_SIZE).contains(&proofs.jwt.len())) =>
        {
            (&proofs.jwt, false)
        }
        Some(CredentialProofs::Attestation(proofs))
            if wallet::haip(&ctx)
                && (proofs.attestation.len() == 1
                    || (allow_batch
                        && (2..=mikaki_identity::age_batch::MAX_SIZE)
                            .contains(&proofs.attestation.len()))) =>
        {
            (&proofs.attestation, true)
        }
        _ => return error(400, "invalid_proof"),
    };
    let certificate = if configuration == mdoc::CONFIGURATION {
        match mdoc_certificate(&ctx)? {
            Some(cert) => Some(cert),
            None => return error(400, "unknown_credential_configuration"),
        }
    } else {
        None
    };
    let db = ctx.env.d1("DB")?;
    let row=db.prepare(format!("SELECT {COLUMNS} FROM identity_transaction WHERE access_hash=?1 AND state='token' AND token_expires_at>unixepoch()"))
        .bind(&[js(&hash(&access))])?.first::<Row>(None).await?;
    let row = match row {
        Some(row) => Some(row),
        None => wallet::load(&ctx, &access, configuration).await?,
    };
    let Some(row) = row else {
        return error(401, "invalid_token");
    };
    if row.document_id.is_some() {
        if let Some(response) =
            wallet::authorize_credential(&req, &ctx, &row, &access, dpop).await?
        {
            return Ok(response);
        }
    } else if dpop {
        return error(401, "invalid_token");
    }
    if wallet::haip(&ctx)
        && encryption_key(&ctx)?.is_some()
        && (!encrypted_request || response_encryption.is_none())
    {
        return error(400, "invalid_encryption_parameters");
    }
    let (intake_keys, batch) = if row.document_id.is_none() {
        intake_holders(&row.holder_json)?
    } else {
        (Vec::new(), None)
    };
    let pool = match wallet::pool_state(&ctx, &row) {
        Ok(state) => state,
        Err(_) => return error(403, "document_revalidation_required"),
    };
    let wire_batch = pool
        .as_ref()
        .filter(|s| s.budget.mode == mikaki_identity::age_pool::Mode::Batch);
    if let Some(state) = wire_batch {
        if !encrypted_request
            || response_encryption.is_none()
            || if attestation_proof {
                proofs.len() > state.budget.size
            } else {
                proofs.len() != state.budget.size
            }
            || state.validate(0).is_err()
        {
            return error(400, "invalid_age_batch");
        }
    } else if large_request {
        return error(400, "invalid_credential_request");
    }
    if let Some(batch) = &batch {
        if !age_batch_enabled(&ctx)?
            || batch.credential_configuration_id != configuration
            || batch.claims_json != claim_profile(&ctx)?.to_json()
            || proofs.len() != intake_keys.len()
            || attestation_proof
        {
            return error(400, "invalid_age_batch");
        }
    } else if wire_batch.is_none() && proofs.len() != 1 {
        return error(400, "invalid_proof");
    }
    let proof = &proofs[0];
    let iss = issuer(&ctx)?;
    let expected_format = if configuration == mdoc::CONFIGURATION {
        "mso_mdoc"
    } else {
        "dc+sd-jwt"
    };
    if body
        .format
        .as_deref()
        .is_some_and(|format| format != expected_format)
        || body.vct.as_ref().is_some_and(|vct| {
            expected_format != "dc+sd-jwt" || vct != &format!("{}/types/linked-document", iss)
        })
        || body
            .doctype
            .as_deref()
            .is_some_and(|doctype| expected_format != "mso_mdoc" || doctype != mdoc::DOCTYPE)
    {
        return error(400, "invalid_credential_request");
    }
    let Ok(nonce) = issuance::proof_nonce(proof) else {
        return error(400, "invalid_proof");
    };
    let (holders, attestation_deadline) = match verify_credential_proofs(
        &ctx,
        &row,
        VerifyProofsParams {
            proofs,
            iss: &iss,
            nonce: &nonce,
            attestation_proof,
            wire_batch,
            intake_keys,
        },
    ) {
        Ok(CredentialStep::Continue(value)) => value,
        Ok(CredentialStep::Respond(response)) => return Ok(response),
        Err(err) => return Err(err),
    };
    let document: VerifiedDocument =
        serde_json::from_str(&row.document_json).map_err(|_| server_error())?;
    let (key, kid) = signing(&ctx)?;
    let ResolvedValidity {
        policy_hash,
        time,
        validity,
        signing_trust,
    } = match resolve_credential_validity(
        &ctx,
        &db,
        &row,
        &document,
        &key,
        certificate.as_deref(),
        attestation_deadline,
    )
    .await?
    {
        CredentialStep::Continue(value) => value,
        CredentialStep::Respond(response) => return Ok(response),
    };
    if attestation_deadline.is_none()
        && proofs.iter().zip(&holders).any(|(proof, holder)| {
            issuance::verify_proof(proof, holder, &iss, &nonce, time).is_err()
        })
    {
        return error(400, "invalid_proof");
    }
    let present=db.prepare("SELECT nonce_hash FROM identity_nonce WHERE nonce_hash=?1 AND used=0 AND expires_at>unixepoch()")
        .bind(&[js(&hash(&nonce))])?.first::<Value>(None).await?;
    if present.is_none() {
        return error(400, "invalid_nonce");
    }
    let (payload, encrypted_response) = match mint_and_encrypt_credentials(
        &ctx,
        MintCredentialsParams {
            key: &key,
            kid: &kid,
            iss: &iss,
            holders: &holders,
            document: &document,
            validity,
            certificate: certificate.as_deref(),
            signing_trust: signing_trust.as_ref(),
            wire_batch: wire_batch.is_some(),
            response_encryption: response_encryption.as_ref(),
        },
    )? {
        CredentialStep::Continue(value) => value,
        CredentialStep::Respond(response) => return Ok(response),
    };
    // D1 triggers check the live account/document and consume nonce in the SAME atomic statement.
    let committed = if row.document_id.is_some() {
        wallet::commit(&ctx, &row, &access, &nonce, &holders, validity.expires_at()).await?
    } else {
        let result=db.prepare("UPDATE identity_transaction SET state='issued',proof_nonce_hash=?1,access_hash=NULL WHERE tx_id=?2 AND access_hash=?3 AND state='token' AND token_expires_at>unixepoch() AND policy_hash=?4 AND EXISTS(SELECT 1 FROM identity_nonce n WHERE n.nonce_hash=?1 AND n.used=0 AND n.expires_at>unixepoch()) AND EXISTS(SELECT 1 FROM identity_document d JOIN account_security a ON a.account_id=d.account_id WHERE d.document_id=?2 AND d.revoked=0 AND d.valid_until>=?5 AND unixepoch()<?5 AND a.active=1 AND a.epoch=d.epoch) AND holder_json=?6")
        .bind(&[js(&hash(&nonce)),js(&row.tx_id),js(&hash(&access)),js(&policy_hash),JsValue::from_f64(validity.expires_at() as f64),js(&row.holder_json)])?.run().await;
        matches!(result,Ok(r) if r.meta().ok().flatten().and_then(|m|m.changes).unwrap_or(0)>0)
    };
    if !committed {
        return error(409, "issuance_consumed");
    }
    if let Some(ciphertext) = encrypted_response {
        return Ok(Response::builder()
            .with_header("Content-Type", "application/jwt")?
            .with_header("Cache-Control", "no-store")?
            .with_header("Referrer-Policy", "no-referrer")?
            .fixed(ciphertext.into_bytes()));
    }
    response(payload)
}

enum CredentialStep<T> {
    Continue(T),
    Respond(Response),
}

struct ResolvedValidity {
    policy_hash: String,
    time: u64,
    validity: issuance::Validity,
    signing_trust: Option<mikaki_identity::credential_certificate::SigningTrust>,
}

struct VerifyProofsParams<'a> {
    pub(super) proofs: &'a [String],
    iss: &'a str,
    nonce: &'a str,
    attestation_proof: bool,
    wire_batch: Option<&'a mikaki_identity::age_pool::State>,
    intake_keys: Vec<PublicJwk>,
}

struct MintCredentialsParams<'a> {
    key: &'a issuance::IssuerSigningKey,
    kid: &'a str,
    iss: &'a str,
    holders: &'a [PublicJwk],
    document: &'a VerifiedDocument,
    validity: issuance::Validity,
    certificate: Option<&'a [u8]>,
    signing_trust: Option<&'a mikaki_identity::credential_certificate::SigningTrust>,
    wire_batch: bool,
    response_encryption: Option<&'a mikaki_identity::issuance_encryption::ResponseEncryption>,
}

fn verify_credential_proofs(
    ctx: &RouteContext<()>,
    row: &Row,
    params: VerifyProofsParams<'_>,
) -> worker::Result<CredentialStep<(Vec<PublicJwk>, Option<u64>)>> {
    let VerifyProofsParams {
        proofs,
        iss,
        nonce,
        attestation_proof,
        wire_batch,
        intake_keys,
    } = params;
    let mut holders = Vec::with_capacity(proofs.len());
    let mut attestation_deadline = None;
    if let Some(client) = row.client_id.as_deref() {
        let key_policy = if wallet::haip(ctx) {
            Some(wallet::key_attestation_policy(ctx)?.0)
        } else {
            None
        };
        for proof in proofs {
            if issuance::proof_nonce(proof).ok().as_deref() != Some(nonce) {
                return Ok(CredentialStep::Respond(error(400, "invalid_nonce")?));
            }
            let verified = if let Some(policy) = &key_policy {
                if attestation_proof {
                    if let Some(state) = wire_batch {
                        // Count verified keys, not attestation JWTs. Do not let
                        // a later proof expand the remaining approved budget.
                        let remaining = state.budget.size.saturating_sub(holders.len());
                        mikaki_identity::key_attestation::verify_grouped(
                            proof,
                            nonce,
                            policy,
                            remaining,
                            now()?,
                        )
                        .map(|v| (v.holders, Some(v.expires_at)))
                    } else {
                        mikaki_identity::key_attestation::verify(
                            proof,
                            nonce,
                            policy,
                            false,
                            now()?,
                        )
                        .map(|v| (vec![v.holder], Some(v.expires_at)))
                    }
                } else {
                    issuance::verify_attested_wallet_proof(
                        proof,
                        iss,
                        nonce,
                        client,
                        policy,
                        now()?,
                    )
                    .map(|(h, e)| (vec![h], Some(e)))
                }
            } else {
                issuance::verify_wallet_proof(proof, iss, nonce, client, now()?)
                    .map(|h| (vec![h], None))
            };
            let (proof_holders, expiry) = match verified {
                Ok(value) => value,
                Err("invalid_nonce") => {
                    return Ok(CredentialStep::Respond(error(400, "invalid_nonce")?));
                }
                Err(_) => return Ok(CredentialStep::Respond(error(400, "invalid_proof")?)),
            };
            if let Some(expiry) = expiry {
                attestation_deadline = Some(attestation_deadline.unwrap_or(u64::MAX).min(expiry));
            }
            for holder in proof_holders {
                match wallet::fresh_pool_holder(ctx, row, &holder) {
                    Ok(false) => return Ok(CredentialStep::Respond(error(400, "invalid_proof")?)),
                    Err(_) => {
                        return Ok(CredentialStep::Respond(error(
                            403,
                            "document_revalidation_required",
                        )?));
                    }
                    Ok(true) => {}
                }
                holders.push(holder);
            }
        }
    } else {
        if attestation_proof {
            return Ok(CredentialStep::Respond(error(400, "invalid_proof")?));
        }
        holders = intake_keys;
    }
    if wire_batch.is_some_and(|state| state.batch(&holders).is_err()) {
        return Ok(CredentialStep::Respond(error(400, "invalid_proof")?));
    }
    Ok(CredentialStep::Continue((holders, attestation_deadline)))
}

async fn resolve_credential_validity(
    ctx: &RouteContext<()>,
    db: &worker::d1::D1Database,
    row: &Row,
    document: &VerifiedDocument,
    key: &issuance::IssuerSigningKey,
    certificate: Option<&[u8]>,
    attestation_deadline: Option<u64>,
) -> worker::Result<CredentialStep<ResolvedValidity>> {
    let (trust, policy_hash) = policy(ctx)?;
    let time = now()?;
    let trusted_key = trust.iter().find(|k| {
        k.id == document.trusted_key_id
            && k.document_type == document.attributes.document_type
            && k.not_before <= time
            && time < k.not_after
    });
    let Some(trusted_key) = trusted_key.filter(|_| row.policy_hash == policy_hash) else {
        return Ok(CredentialStep::Respond(error(
            403,
            "document_revalidation_required",
        )?));
    };
    #[derive(Deserialize)]
    struct LinkageDeadline {
        valid_until: u64,
    }
    let linkage=db.prepare("SELECT d.valid_until FROM identity_document d JOIN account_security a ON a.account_id=d.account_id WHERE d.document_id=?1 AND d.revoked=0 AND d.valid_until>unixepoch() AND d.policy_hash=?2 AND a.active=1 AND a.epoch=d.epoch")
        .bind(&[js(row.document_id.as_deref().unwrap_or(&row.tx_id)),js(&policy_hash)])?.first::<LinkageDeadline>(None).await?;
    let Some(linkage) = linkage else {
        return Ok(CredentialStep::Respond(error(
            403,
            "document_revalidation_required",
        )?));
    };
    let mut deadline = linkage
        .valid_until
        .min(trusted_key.not_after)
        .min(attestation_deadline.unwrap_or(u64::MAX));
    use mikaki_identity::credential_certificate::{Purpose, verify as verify_chain};
    let purpose = if certificate.is_some() {
        Purpose::Mdoc
    } else {
        Purpose::SdJwt
    };
    let signing_trust = credential_trust(ctx, purpose)?;
    let mut signing_not_before = 0;
    if let Some(trust) = &signing_trust {
        let (chain, end) = verify_chain(
            trust,
            &PublicJwk::from_key(key.verifying_key()),
            purpose,
            time,
        )
        .map_err(|_| server_error())?;
        deadline = deadline.min(end);
        for cert in chain {
            signing_not_before = signing_not_before.max(
                mikaki_identity::credential_certificate::not_before(&cert)
                    .map_err(|_| server_error())?,
            );
        }
    }
    if let Some(cert) = certificate {
        deadline = deadline.min(
            mdoc::certificate_valid_until(cert, &PublicJwk::from_key(key.verifying_key()), time)
                .map_err(|_| server_error())?,
        );
    }
    let Ok(validity) = issuance::Validity::new(document, time, deadline) else {
        return Ok(CredentialStep::Respond(error(
            403,
            "document_revalidation_required",
        )?));
    };
    let validity = if wallet::haip(ctx) {
        let Ok(rounded) = validity.rounded_minutes(signing_not_before) else {
            return Ok(CredentialStep::Respond(error(
                403,
                "document_revalidation_required",
            )?));
        };
        rounded
    } else {
        validity
    };
    Ok(CredentialStep::Continue(ResolvedValidity {
        policy_hash,
        time,
        validity,
        signing_trust,
    }))
}

fn mint_and_encrypt_credentials(
    ctx: &RouteContext<()>,
    params: MintCredentialsParams<'_>,
) -> worker::Result<CredentialStep<(Value, Option<String>)>> {
    use mikaki_identity::issuance_encryption as envelope;

    let Ok(profile) = claim_profile(ctx) else {
        return Ok(CredentialStep::Respond(error(503, "issuer_unavailable")?));
    };
    let count = profile
        .values(params.document, params.validity.evaluated_at())
        .len();
    if count == 0 {
        return Ok(CredentialStep::Respond(error(
            403,
            "document_revalidation_required",
        )?));
    }
    let mut credentials = Vec::with_capacity(params.holders.len());
    for holder in params.holders {
        let mut salts = vec![[0; 16]; count];
        for salt in &mut salts {
            WorkersCryptoRandom.fill(salt).map_err(|_| server_error())?;
        }
        let credential = Zeroizing::new(
            match params.certificate {
                Some(cert) => mdoc::issue_with_profile(
                    params.key,
                    cert,
                    holder,
                    params.document,
                    params.validity,
                    &salts,
                    &profile,
                ),
                None => issuance::issue_sd_jwt(issuance::SdJwtIssueRequest {
                    key: params.key,
                    kid: params.kid,
                    issuer: params.iss,
                    holder,
                    document: params.document,
                    validity: params.validity,
                    salts: &salts,
                    trust: params.signing_trust,
                    profile: Some(&profile),
                }),
            }
            .map_err(|_| server_error())?,
        );
        credentials.push(json!({"credential":&*credential}));
    }
    let payload = json!({"credentials":credentials});
    let plain = Zeroizing::new(serde_json::to_vec(&payload)?);
    if params.wire_batch && plain.len() > envelope::BATCH_RESPONSE_PLAIN_LIMIT {
        return Ok(CredentialStep::Respond(error(400, "invalid_age_batch")?));
    }
    // Prepare authenticated ciphertext before committing nonce/budget consumption.
    let encrypted_response = if let Some(parameters) = params.response_encryption {
        let mut entropy = Zeroizing::new([0u8; 32]);
        let mut iv = [0u8; 12];
        WorkersCryptoRandom
            .fill(&mut *entropy)
            .map_err(|_| server_error())?;
        WorkersCryptoRandom
            .fill(&mut iv)
            .map_err(|_| server_error())?;
        Some(
            (if params.wire_batch {
                envelope::encrypt_batch_response
            } else {
                envelope::encrypt_response
            })(&plain, parameters, *entropy, iv)
            .map_err(|_| server_error())?,
        )
    } else {
        None
    };
    Ok(CredentialStep::Continue((payload, encrypted_response)))
}
