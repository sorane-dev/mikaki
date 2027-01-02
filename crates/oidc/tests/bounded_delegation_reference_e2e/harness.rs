#![cfg(not(target_arch = "wasm32"))]

//! Isolated standard-protocol Reference OP + RS + Workload Agent (RP) E2E tests
//! for ADR 0019 and Issue #352.
//!
//! Exercises the full wire and authority lifecycle without HTTP, D1, or Workers:
//! RFC 9396 RAR -> immutable #352 ConsentRecord -> authoritative DelegationGrant
//! -> RFC 8693 form Token Exchange (+ DPoP) -> RFC 9068 `at+jwt`
//! -> Reference RS DPoP + replay + live AuthZEN guard confirmation + audit log.

pub(crate) use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
pub(crate) use mikaki_auth::delegation::{
    AuthorizationDetail, AuthzenAction, AuthzenEvaluation, AuthzenResource, AuthzenSubject,
    ConsentPresentation, ConsentRecord, ConsentRecordInput, DelegationGrant, Denied, Digest,
    Environment, OwnerSession, OwnerState, TokenExchangeRequest, VerifiedActor, VerifiedActorFacts,
};
pub(crate) use mikaki_oidc::{
    ACCESS_TOKEN_TYPE, DelegatedAccessTokenSigningInput, DelegatedEnforcementAudit,
    DelegationBridgeError, DpopTarget, IssuerPublicKey, JWT_TOKEN_TYPE, P256TokenSigner,
    RAR_TYPE_BOUNDED_DELEGATION, ResourceRequestContext, TOKEN_EXCHANGE_GRANT_TYPE,
    TokenExchangeError, build_delegated_access_token_claims, dpop_thumbprint_to_digest,
    evaluate_verified_delegated_request, parse_token_exchange_form, rar_to_auth_details,
    verify_dpop_bound_resource_request, verify_dpop_proof,
};
pub(crate) use p256::ecdsa::{Signature, SigningKey, signature::Signer};
pub(crate) use sha2::{Digest as _, Sha256};
pub(crate) use std::collections::{BTreeMap, BTreeSet};

pub(crate) const ISSUER: &str = "https://op.example.org";
pub(crate) const ACTOR_ISSUER: &str = "mikaki-op";
pub(crate) const TOKEN_ENDPOINT: &str = "https://op.example.org/token";
pub(crate) const RS_AUDIENCE: &str = "https://rs.example.org/snapshots";
pub(crate) const SNAP_1_URI: &str = "https://rs.example.org/snapshots";
pub(crate) const SNAP_2_URI: &str = "https://rs.example.org/snapshots";
pub(crate) const OTHER_RS_URI: &str = "https://rs.example.org/other";
pub(crate) const BASE_NOW: u64 = 1_767_139_200;
pub(crate) const SUBJECT_TOKEN: &str = "opaque-subject-session-token-for-owner-1";
pub(crate) const ACTOR_TOKEN: &str = "signed-actor-workload-jwt-for-alpha";
pub(crate) const SNAP_1_PLAINTEXT: &str = "CONFIDENTIAL_SNAPSHOT_ONE_PAYLOAD_DO_NOT_LOG";
pub(crate) const SNAP_2_PLAINTEXT: &str = "CONFIDENTIAL_SNAPSHOT_TWO_PAYLOAD_DO_NOT_LOG";

pub(crate) struct TestKey {
    pub(crate) key: SigningKey,
    pub(crate) kid: &'static str,
    pub(crate) x: String,
    pub(crate) y: String,
}

impl TestKey {
    pub(crate) fn new(seed: u8, kid: &'static str) -> Self {
        let mut scalar = [0u8; 32];
        scalar[31] = seed;
        let key = SigningKey::from_slice(&scalar).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let x = B64.encode(point.x().unwrap());
        let y = B64.encode(point.y().unwrap());
        Self { key, kid, x, y }
    }

    pub(crate) fn private_jwk(&self) -> String {
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "kid": self.kid,
            "d": B64.encode(self.key.to_bytes()),
            "x": self.x,
            "y": self.y,
        })
        .to_string()
    }

    pub(crate) fn public_jwk(&self) -> String {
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

    pub(crate) fn dpop_proof(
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
            "jwk": { "kty": "EC", "crv": "P-256", "x": self.x, "y": self.y }
        });
        let mut claims = serde_json::json!({
            "jti": jti,
            "htm": method,
            "htu": uri,
            "iat": iat,
        });
        if let Some(token) = access_token {
            claims["ath"] = serde_json::Value::String(B64.encode(Sha256::digest(token.as_bytes())));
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

#[derive(Clone)]
pub(crate) struct StoredGrantRow {
    pub(crate) json: String,
    pub(crate) revision: u64,
    pub(crate) revoked: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum OpError {
    Wire(TokenExchangeError),
    Bridge(DelegationBridgeError),
    Domain(Denied),
    DpopRejected,
    DpopReplay,
}

pub(crate) struct ReferenceOp {
    pub(crate) signer: P256TokenSigner,
    pub(crate) public_jwk: String,
    pub(crate) owner_epoch: u64,
    pub(crate) owner_active: bool,
    pub(crate) policy_revision: u64,
    pub(crate) consents: BTreeMap<String, String>,
    pub(crate) grants: BTreeMap<String, StoredGrantRow>,
    pub(crate) dpop_replays: BTreeSet<(String, String)>,
    pub(crate) next_jti: u64,
}

impl ReferenceOp {
    pub(crate) fn new(issuer_key: &TestKey) -> Self {
        Self {
            signer: P256TokenSigner::from_private_jwk(&issuer_key.private_jwk()).unwrap(),
            public_jwk: issuer_key.public_jwk(),
            owner_epoch: 1,
            owner_active: true,
            policy_revision: 1,
            consents: BTreeMap::new(),
            grants: BTreeMap::new(),
            dpop_replays: BTreeSet::new(),
            next_jti: 0,
        }
    }

    pub(crate) fn issuer_public_key(&self) -> IssuerPublicKey {
        IssuerPublicKey::from_public_jwk(&self.public_jwk).unwrap()
    }

    pub(crate) fn owner_state(&self, owner_id: &str) -> OwnerState {
        OwnerState::from_authority(owner_id, self.owner_epoch, self.owner_active).unwrap()
    }

    pub(crate) fn environment<'a>(&self, owner: &'a OwnerState, now: u64) -> Environment<'a> {
        Environment {
            owner,
            policy_revision: self.policy_revision,
            now,
        }
    }

    pub(crate) fn record_consent_and_issue_grant(
        &mut self,
        owner_id: &str,
        consent_input: ConsentRecordInput,
        grant_id: &str,
        now: u64,
    ) -> Result<(String, String), Denied> {
        let owner = self.owner_state(owner_id);
        let session = OwnerSession::from_verified_session(owner_id, self.owner_epoch, now + 600)?;
        let env = self.environment(&owner, now);
        let consent = ConsentRecord::record(consent_input, &session, &env)?;
        let grant = DelegationGrant::issue(grant_id, &consent, consent.digest(), &session, &env)?;
        let consent_id = consent.id().to_string();
        self.consents
            .insert(consent_id.clone(), consent.authority_record()?);
        self.grants.insert(
            grant_id.to_string(),
            StoredGrantRow {
                json: grant.authority_record()?,
                revision: grant.revision(),
                revoked: grant.is_revoked(),
            },
        );
        Ok((consent_id, grant_id.to_string()))
    }

    pub(crate) fn load_consent(&self, consent_id: &str) -> Result<ConsentRecord, Denied> {
        let text = self.consents.get(consent_id).ok_or(Denied::InvalidInput)?;
        ConsentRecord::restore_authority_record(text)
    }

    pub(crate) fn load_grant(&self, grant_id: &str) -> Result<DelegationGrant, Denied> {
        let row = self.grants.get(grant_id).ok_or(Denied::InvalidInput)?;
        DelegationGrant::restore_authority_record(&row.json, row.revision, row.revoked)
    }

    pub(crate) fn revoke_grant(&mut self, grant_id: &str) -> Result<u64, Denied> {
        let mut grant = self.load_grant(grant_id)?;
        grant.revoke()?;
        let revision = grant.revision();
        self.grants.insert(
            grant_id.to_string(),
            StoredGrantRow {
                json: grant.authority_record()?,
                revision,
                revoked: grant.is_revoked(),
            },
        );
        Ok(revision)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_token_exchange(
        &mut self,
        form_body: &str,
        dpop_proof: &str,
        owner_id: &str,
        client_id: &str,
        workload_id: &str,
        run_id: &str,
        consent_id: &str,
        grant_id: &str,
        token_ttl: u64,
        now: u64,
    ) -> Result<String, OpError> {
        let parsed = parse_token_exchange_form(form_body).map_err(OpError::Wire)?;
        let dpop = verify_dpop_proof(dpop_proof, "POST", TOKEN_ENDPOINT, DpopTarget::Token, now)
            .map_err(|_| OpError::DpopRejected)?;
        let replay_key = (dpop.thumbprint().to_string(), dpop.jti_hash().to_string());
        if !self.dpop_replays.insert(replay_key) {
            return Err(OpError::DpopReplay);
        }

        let requested_details =
            rar_to_auth_details(&parsed.authorization_details).map_err(OpError::Bridge)?;
        let consent = self.load_consent(consent_id).map_err(OpError::Domain)?;
        let grant = self.load_grant(grant_id).map_err(OpError::Domain)?;
        let proof_key = dpop_thumbprint_to_digest(dpop.thumbprint()).map_err(OpError::Bridge)?;
        let actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: ACTOR_ISSUER,
            issuer_revision: 1,
            client: client_id,
            workload: workload_id,
            run: run_id,
            grant: grant_id,
            proof_key,
            expires_at: now + 600,
        })
        .map_err(OpError::Domain)?;

        let owner = self.owner_state(owner_id);
        let env = self.environment(&owner, now);
        let issued = grant
            .exchange_token(
                &consent,
                &actor,
                &TokenExchangeRequest {
                    requested_details,
                    expires_at: now + token_ttl,
                },
                &env,
            )
            .map_err(OpError::Domain)?;

        self.next_jti += 1;
        let jti = format!("at-jti-{}", self.next_jti);
        let claims = build_delegated_access_token_claims(&issued, ISSUER, &parsed.resource, &jti)
            .map_err(OpError::Bridge)?;
        DelegatedAccessTokenSigningInput::new(self.signer.kid(), &claims)
            .map_err(OpError::Wire)?
            .sign(&self.signer)
            .map_err(OpError::Wire)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum RsError {
    Wire(TokenExchangeError),
    Bridge(DelegationBridgeError),
    Domain(Denied),
    DpopReplay,
    NotFound,
}

pub(crate) struct ReferenceRs {
    pub(crate) issuer_key: IssuerPublicKey,
    pub(crate) audience: String,
    pub(crate) snapshots: BTreeMap<String, String>,
    pub(crate) dpop_replays: BTreeSet<(String, String)>,
    pub(crate) audits: Vec<DelegatedEnforcementAudit>,
}

impl ReferenceRs {
    pub(crate) fn new(issuer_key: IssuerPublicKey) -> Self {
        let mut snapshots = BTreeMap::new();
        snapshots.insert("snap-1".into(), SNAP_1_PLAINTEXT.into());
        snapshots.insert("snap-2".into(), SNAP_2_PLAINTEXT.into());
        Self {
            issuer_key,
            audience: RS_AUDIENCE.into(),
            snapshots,
            dpop_replays: BTreeSet::new(),
            audits: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn serve_snapshot(
        &mut self,
        op: &ReferenceOp,
        method: &str,
        request_uri: &str,
        access_token: &str,
        dpop_proof: &str,
        action: &str,
        identifier: &str,
        consent_id: &str,
        grant_id: &str,
        client_id: &str,
        workload_id: &str,
        run_id: &str,
        now: u64,
    ) -> Result<String, RsError> {
        let (token, dpop) = verify_dpop_bound_resource_request(
            access_token,
            dpop_proof,
            &ResourceRequestContext {
                method,
                request_uri,
                issuer_key: &self.issuer_key,
                expected_issuer: ISSUER,
                expected_audience: &self.audience,
                now,
                skew_seconds: 5,
            },
        )
        .map_err(RsError::Wire)?;

        let replay_key = (dpop.thumbprint().to_string(), dpop.jti_hash().to_string());
        if !self.dpop_replays.insert(replay_key) {
            return Err(RsError::DpopReplay);
        }

        let consent = op.load_consent(consent_id).map_err(RsError::Domain)?;
        let grant = op.load_grant(grant_id).map_err(RsError::Domain)?;
        let proof_key = dpop_thumbprint_to_digest(dpop.thumbprint()).map_err(RsError::Bridge)?;
        let actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: ACTOR_ISSUER,
            issuer_revision: 1,
            client: client_id,
            workload: workload_id,
            run: run_id,
            grant: grant_id,
            proof_key,
            expires_at: now + 600,
        })
        .map_err(RsError::Domain)?;
        let owner = op.owner_state(grant.owner_id());
        let env = op.environment(&owner, now);
        let eval = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run(run_id),
            action: AuthzenAction { name: action },
            resource: AuthzenResource::location(request_uri, Some(identifier), Some("snapshot")),
        };

        let enforced = evaluate_verified_delegated_request(
            &token, &dpop, &grant, &consent, &actor, &eval, &env,
        )
        .map_err(RsError::Bridge)?;

        // Re-read authoritative state right before returning protected bytes.
        let fresh_grant = op.load_grant(grant_id).map_err(RsError::Domain)?;
        let fresh_owner = op.owner_state(fresh_grant.owner_id());
        let fresh_env = op.environment(&fresh_owner, now);
        let fresh_guard = fresh_grant
            .authorize(&consent, &actor, &eval, &fresh_env)
            .map_err(RsError::Domain)?;
        let (decision, audit) = enforced.confirm(fresh_guard).map_err(RsError::Bridge)?;
        assert!(decision.decision);

        let payload = self
            .snapshots
            .get(identifier)
            .cloned()
            .ok_or(RsError::NotFound)?;
        self.audits.push(audit);
        Ok(payload)
    }
}

pub(crate) fn detail(location: &str, actions: &[&str], identifier: &str) -> AuthorizationDetail {
    AuthorizationDetail {
        kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
        locations: vec![location.into()],
        actions: actions.iter().map(|a| (*a).into()).collect(),
        datatypes: vec!["snapshot".into()],
        identifier: Some(identifier.into()),
    }
}

pub(crate) fn rar_json(details: &[AuthorizationDetail]) -> String {
    serde_json::to_string(details).unwrap()
}

pub(crate) fn token_exchange_form(resource: &str, authorization_details_json: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", TOKEN_EXCHANGE_GRANT_TYPE)
        .append_pair("subject_token", SUBJECT_TOKEN)
        .append_pair("subject_token_type", ACCESS_TOKEN_TYPE)
        .append_pair("actor_token", ACTOR_TOKEN)
        .append_pair("actor_token_type", JWT_TOKEN_TYPE)
        .append_pair("requested_token_type", ACCESS_TOKEN_TYPE)
        .append_pair("resource", resource)
        .append_pair("authorization_details", authorization_details_json)
        .finish()
}

pub(crate) fn default_consent_input(now: u64) -> ConsentRecordInput {
    ConsentRecordInput {
        id: "consent-1".into(),
        client_id: "ref-agent-rp".into(),
        workload_id: "workload-alpha".into(),
        presentation: ConsentPresentation {
            presentation_digest: Digest::from_bytes([0xaa; 32]),
            locale: "ja-JP".into(),
            displayed_at: now - 10,
        },
        // Requested both snap-1 (read, list) and snap-2 (read); owner narrows to snap-1 only.
        requested_details: vec![
            detail(SNAP_1_URI, &["read", "list"], "snap-1"),
            detail(SNAP_2_URI, &["read"], "snap-2"),
        ],
        approved_details: vec![detail(SNAP_1_URI, &["read", "list"], "snap-1")],
        expires_at: now + 3_600,
    }
}

pub(crate) fn setup() -> (ReferenceOp, ReferenceRs, TestKey, TestKey, String, String) {
    let issuer_key = TestKey::new(7, "op-k1");
    let agent_key = TestKey::new(9, "agent-k1");
    let mut op = ReferenceOp::new(&issuer_key);
    let rs = ReferenceRs::new(op.issuer_public_key());
    let (consent_id, grant_id) = op
        .record_consent_and_issue_grant(
            "owner-1",
            default_consent_input(BASE_NOW),
            "grant-1",
            BASE_NOW,
        )
        .unwrap();
    (op, rs, issuer_key, agent_key, consent_id, grant_id)
}
