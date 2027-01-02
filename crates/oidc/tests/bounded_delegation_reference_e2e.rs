#![cfg(not(target_arch = "wasm32"))]

//! Isolated standard-protocol Reference OP + RS + Workload Agent (RP) E2E tests
//! for ADR 0019 and Issue #352.
//!
//! Exercises the full wire and authority lifecycle without HTTP, D1, or Workers:
//! RFC 9396 RAR -> immutable #352 ConsentRecord -> authoritative DelegationGrant
//! -> RFC 8693 form Token Exchange (+ DPoP) -> RFC 9068 `at+jwt`
//! -> Reference RS DPoP + replay + live AuthZEN guard confirmation + audit log.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use mikaki_auth::delegation::{
    AuthorizationDetail, AuthzenAction, AuthzenEvaluation, AuthzenResource, AuthzenSubject,
    ConsentPresentation, ConsentRecord, ConsentRecordInput, DelegationGrant, Denied, Digest,
    Environment, OwnerSession, OwnerState, TokenExchangeRequest, VerifiedActor, VerifiedActorFacts,
};
use mikaki_oidc::{
    ACCESS_TOKEN_TYPE, DelegatedAccessTokenSigningInput, DelegatedEnforcementAudit,
    DelegationBridgeError, DpopTarget, IssuerPublicKey, JWT_TOKEN_TYPE, P256TokenSigner,
    RAR_TYPE_BOUNDED_DELEGATION, ResourceRequestContext, TOKEN_EXCHANGE_GRANT_TYPE,
    TokenExchangeError, build_delegated_access_token_claims, dpop_thumbprint_to_digest,
    evaluate_verified_delegated_request, parse_token_exchange_form, rar_to_auth_details,
    verify_dpop_bound_resource_request, verify_dpop_proof,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const ISSUER: &str = "https://op.example.org";
const ACTOR_ISSUER: &str = "mikaki-op";
const TOKEN_ENDPOINT: &str = "https://op.example.org/token";
const RS_AUDIENCE: &str = "https://rs.example.org/snapshots";
const SNAP_1_URI: &str = "https://rs.example.org/snapshots";
const SNAP_2_URI: &str = "https://rs.example.org/snapshots";
const OTHER_RS_URI: &str = "https://rs.example.org/other";
const BASE_NOW: u64 = 1_767_139_200;
const SUBJECT_TOKEN: &str = "opaque-subject-session-token-for-owner-1";
const ACTOR_TOKEN: &str = "signed-actor-workload-jwt-for-alpha";
const SNAP_1_PLAINTEXT: &str = "CONFIDENTIAL_SNAPSHOT_ONE_PAYLOAD_DO_NOT_LOG";
const SNAP_2_PLAINTEXT: &str = "CONFIDENTIAL_SNAPSHOT_TWO_PAYLOAD_DO_NOT_LOG";

struct TestKey {
    key: SigningKey,
    kid: &'static str,
    x: String,
    y: String,
}

impl TestKey {
    fn new(seed: u8, kid: &'static str) -> Self {
        let mut scalar = [0u8; 32];
        scalar[31] = seed;
        let key = SigningKey::from_slice(&scalar).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let x = B64.encode(point.x().unwrap());
        let y = B64.encode(point.y().unwrap());
        Self { key, kid, x, y }
    }

    fn private_jwk(&self) -> String {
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
struct StoredGrantRow {
    json: String,
    revision: u64,
    revoked: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum OpError {
    Wire(TokenExchangeError),
    Bridge(DelegationBridgeError),
    Domain(Denied),
    DpopRejected,
    DpopReplay,
}

struct ReferenceOp {
    signer: P256TokenSigner,
    public_jwk: String,
    owner_epoch: u64,
    owner_active: bool,
    policy_revision: u64,
    consents: BTreeMap<String, String>,
    grants: BTreeMap<String, StoredGrantRow>,
    dpop_replays: BTreeSet<(String, String)>,
    next_jti: u64,
}

impl ReferenceOp {
    fn new(issuer_key: &TestKey) -> Self {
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

    fn issuer_public_key(&self) -> IssuerPublicKey {
        IssuerPublicKey::from_public_jwk(&self.public_jwk).unwrap()
    }

    fn owner_state(&self, owner_id: &str) -> OwnerState {
        OwnerState::from_authority(owner_id, self.owner_epoch, self.owner_active).unwrap()
    }

    fn environment<'a>(&self, owner: &'a OwnerState, now: u64) -> Environment<'a> {
        Environment {
            owner,
            policy_revision: self.policy_revision,
            now,
        }
    }

    fn record_consent_and_issue_grant(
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

    fn load_consent(&self, consent_id: &str) -> Result<ConsentRecord, Denied> {
        let text = self.consents.get(consent_id).ok_or(Denied::InvalidInput)?;
        ConsentRecord::restore_authority_record(text)
    }

    fn load_grant(&self, grant_id: &str) -> Result<DelegationGrant, Denied> {
        let row = self.grants.get(grant_id).ok_or(Denied::InvalidInput)?;
        DelegationGrant::restore_authority_record(&row.json, row.revision, row.revoked)
    }

    fn revoke_grant(&mut self, grant_id: &str) -> Result<u64, Denied> {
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
    fn handle_token_exchange(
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
enum RsError {
    Wire(TokenExchangeError),
    Bridge(DelegationBridgeError),
    Domain(Denied),
    DpopReplay,
    NotFound,
}

struct ReferenceRs {
    issuer_key: IssuerPublicKey,
    audience: String,
    snapshots: BTreeMap<String, String>,
    dpop_replays: BTreeSet<(String, String)>,
    audits: Vec<DelegatedEnforcementAudit>,
}

impl ReferenceRs {
    fn new(issuer_key: IssuerPublicKey) -> Self {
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
    fn serve_snapshot(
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

fn detail(location: &str, actions: &[&str], identifier: &str) -> AuthorizationDetail {
    AuthorizationDetail {
        kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
        locations: vec![location.into()],
        actions: actions.iter().map(|a| (*a).into()).collect(),
        datatypes: vec!["snapshot".into()],
        identifier: Some(identifier.into()),
    }
}

fn rar_json(details: &[AuthorizationDetail]) -> String {
    serde_json::to_string(details).unwrap()
}

fn token_exchange_form(resource: &str, authorization_details_json: &str) -> String {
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

fn default_consent_input(now: u64) -> ConsentRecordInput {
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

fn setup() -> (ReferenceOp, ReferenceRs, TestKey, TestKey, String, String) {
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

#[test]
fn full_standard_protocol_delegation_lifecycle() {
    let (mut op, mut rs, _issuer_key, agent_key, consent_id, grant_id) = setup();

    // Agent narrows approved (read, list on snap-1) to read-only on snap-1.
    let token_form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-jti-1", None);
    let access_token = op
        .handle_token_exchange(
            &token_form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();

    let rs_dpop =
        agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-jti-1", Some(&access_token));
    let body = rs
        .serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &rs_dpop,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap();

    assert_eq!(body, SNAP_1_PLAINTEXT);
    assert_eq!(rs.audits.len(), 1);
    let audit = &rs.audits[0];
    assert!(audit.decision);
    assert_eq!(audit.consent_id, consent_id);
    assert_eq!(audit.grant_id, grant_id);
    assert_eq!(audit.grant_revision, 1);
    assert_eq!(audit.resource, SNAP_1_URI);
    assert_eq!(audit.action, "read");
    assert_eq!(audit.identifier.as_deref(), Some("snap-1"));
    assert_eq!(audit.datatype.as_deref(), Some("snapshot"));
}

#[test]
fn rejects_unknown_rar_and_narrowing_escalation() {
    let (mut op, mut rs, _issuer_key, agent_key, consent_id, grant_id) = setup();

    // Unknown RAR type rejected at form parsing.
    let unknown_type = serde_json::json!([{
        "type": "https://evil.example/rar/unknown",
        "locations": [SNAP_1_URI],
        "actions": ["read"],
        "datatypes": ["snapshot"],
        "identifier": "snap-1"
    }])
    .to_string();
    let dpop_1 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-jti-u1", None);
    assert_eq!(
        op.handle_token_exchange(
            &token_exchange_form(RS_AUDIENCE, &unknown_type),
            &dpop_1,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap_err(),
        OpError::Wire(TokenExchangeError::UnsupportedRarType)
    );

    // Unknown RAR field rejected by strict serde deny_unknown_fields.
    let unknown_field = serde_json::json!([{
        "type": RAR_TYPE_BOUNDED_DELEGATION,
        "locations": [SNAP_1_URI],
        "actions": ["read"],
        "datatypes": ["snapshot"],
        "identifier": "snap-1",
        "extra_privilege": true
    }])
    .to_string();
    let dpop_2 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-jti-u2", None);
    assert_eq!(
        op.handle_token_exchange(
            &token_exchange_form(RS_AUDIENCE, &unknown_field),
            &dpop_2,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap_err(),
        OpError::Wire(TokenExchangeError::InvalidRar)
    );

    // Widening beyond approved consent (requesting snap-2 which owner dropped).
    let dpop_3 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-jti-u3", None);
    assert_eq!(
        op.handle_token_exchange(
            &token_exchange_form(
                RS_AUDIENCE,
                &rar_json(&[detail(SNAP_2_URI, &["read"], "snap-2")])
            ),
            &dpop_3,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap_err(),
        OpError::Domain(Denied::NarrowingViolation)
    );

    // Issue read-only token for snap-1; calling `list` or `snap-2` fails closed at RS.
    let dpop_4 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-jti-ok", None);
    let access_token = op
        .handle_token_exchange(
            &token_exchange_form(
                RS_AUDIENCE,
                &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
            ),
            &dpop_4,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();

    let rs_dpop_list =
        agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-list", Some(&access_token));
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &rs_dpop_list,
            "list",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::TokenScopeDenied)
    );

    let rs_dpop_s2 =
        agent_key.dpop_proof("GET", SNAP_2_URI, BASE_NOW, "rs-s2", Some(&access_token));
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_2_URI,
            &access_token,
            &rs_dpop_s2,
            "read",
            "snap-2",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::TokenScopeDenied)
    );
    assert!(rs.audits.is_empty());
}

#[test]
fn rejects_wire_dpop_key_binding_and_replay_attacks() {
    let (mut op, mut rs, issuer_key, agent_key, consent_id, grant_id) = setup();
    let rogue_key = TestKey::new(13, "rogue-k1");

    let form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-replay-1", None);
    let access_token = op
        .handle_token_exchange(
            &form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();

    // DPoP jti replay at OP /token.
    assert_eq!(
        op.handle_token_exchange(
            &form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap_err(),
        OpError::DpopReplay
    );

    // Wrong audience RS rejects token.
    let mut wrong_aud_rs = ReferenceRs::new(op.issuer_public_key());
    wrong_aud_rs.audience = "https://other-rs.example.org/snapshots".into();
    let dpop_aud = agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-aud", Some(&access_token));
    assert_eq!(
        wrong_aud_rs
            .serve_snapshot(
                &op,
                "GET",
                SNAP_1_URI,
                &access_token,
                &dpop_aud,
                "read",
                "snap-1",
                &consent_id,
                &grant_id,
                "ref-agent-rp",
                "workload-alpha",
                "run-1",
                BASE_NOW,
            )
            .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidClaims)
    );

    // Wrong issuer key rejects signature.
    let other_issuer = TestKey::new(17, issuer_key.kid);
    let mut wrong_iss_rs =
        ReferenceRs::new(IssuerPublicKey::from_public_jwk(&other_issuer.public_jwk()).unwrap());
    let dpop_iss = agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-iss", Some(&access_token));
    assert_eq!(
        wrong_iss_rs
            .serve_snapshot(
                &op,
                "GET",
                SNAP_1_URI,
                &access_token,
                &dpop_iss,
                "read",
                "snap-1",
                &consent_id,
                &grant_id,
                "ref-agent-rp",
                "workload-alpha",
                "run-1",
                BASE_NOW,
            )
            .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidSignature)
    );

    // Tampered token signature.
    let mut tampered = access_token.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let dpop_tampered =
        agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-tamp", Some(&tampered));
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &tampered,
            &dpop_tampered,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidSignature)
    );

    // Wrong DPoP signing key (`cnf.jkt` mismatch).
    let dpop_rogue =
        rogue_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-rogue", Some(&access_token));
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_rogue,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidDpop)
    );

    // Wrong HTTP method (`POST` vs `GET`).
    let dpop_method = agent_key.dpop_proof(
        "POST",
        SNAP_1_URI,
        BASE_NOW,
        "rs-method",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_method,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidDpop)
    );

    // Wrong HTU URI.
    let dpop_uri =
        agent_key.dpop_proof("GET", OTHER_RS_URI, BASE_NOW, "rs-uri", Some(&access_token));
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_uri,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidDpop)
    );

    // Wrong `ath`.
    let dpop_ath = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW,
        "rs-ath",
        Some("wrong-access-token"),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_ath,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::InvalidDpop)
    );

    // Valid RS call succeeds once, then replaying same DPoP `jti` fails.
    let dpop_ok = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW,
        "rs-replay-1",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_ok,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap(),
        SNAP_1_PLAINTEXT
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_ok,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap_err(),
        RsError::DpopReplay
    );
}

#[test]
fn enforces_expiry_owner_epoch_and_policy_revision() {
    let (mut op, mut rs, _issuer_key, agent_key, consent_id, grant_id) = setup();
    let form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-exp-1", None);
    let access_token = op
        .handle_token_exchange(
            &form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            60,
            BASE_NOW,
        )
        .unwrap();

    // Expired `at+jwt`.
    let dpop_exp = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW + 120,
        "rs-exp-1",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_exp,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW + 120,
        )
        .unwrap_err(),
        RsError::Wire(TokenExchangeError::Expired)
    );

    // Owner epoch bump invalidates active token and grant.
    op.owner_epoch = 2;
    let dpop_epoch = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW + 10,
        "rs-epoch",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_epoch,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW + 10,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::Domain(Denied::StaleAuthority))
    );
    op.owner_epoch = 1;

    // Inactive owner denies access.
    op.owner_active = false;
    let dpop_inactive = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW + 10,
        "rs-inactive",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_inactive,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW + 10,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::Domain(Denied::InactiveOwner))
    );
    op.owner_active = true;

    // Policy revision bump invalidates grant.
    op.policy_revision = 2;
    let dpop_policy = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW + 10,
        "rs-policy",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &dpop_policy,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW + 10,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::Domain(Denied::StalePolicy))
    );
    op.policy_revision = 1;

    // Expired grant denies new token exchange even before `at+jwt` check.
    let op_dpop_late = agent_key.dpop_proof(
        "POST",
        TOKEN_ENDPOINT,
        BASE_NOW + 4_000,
        "op-exp-grant",
        None,
    );
    assert_eq!(
        op.handle_token_exchange(
            &form,
            &op_dpop_late,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            60,
            BASE_NOW + 4_000,
        )
        .unwrap_err(),
        OpError::Domain(Denied::Expired)
    );
}

#[test]
fn revocation_denies_new_calls_preserves_consent_and_shows_disclosure_limit() {
    let (mut op, mut rs, _issuer_key, agent_key, consent_id, grant_id) = setup();
    let original_consent_digest = op.load_consent(&consent_id).unwrap().digest();

    let form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop_1 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-rev-1", None);
    let access_token = op
        .handle_token_exchange(
            &form,
            &op_dpop_1,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();

    // Agent receives snapshot copy before revocation.
    let rs_dpop_1 =
        agent_key.dpop_proof("GET", SNAP_1_URI, BASE_NOW, "rs-rev-1", Some(&access_token));
    let agent_local_copy = rs
        .serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &rs_dpop_1,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW,
        )
        .unwrap();
    assert_eq!(agent_local_copy, SNAP_1_PLAINTEXT);

    // Revocation advances grant revision 1 -> 2 and is idempotent on retry.
    assert_eq!(op.revoke_grant(&grant_id).unwrap(), 2);
    assert_eq!(op.revoke_grant(&grant_id).unwrap(), 2);

    // Immutable consent record remains unchanged with identical digest.
    let consent_after = op.load_consent(&consent_id).unwrap();
    assert_eq!(consent_after.digest(), original_consent_digest);

    // Still-unexpired access token is denied at RS after revocation.
    let rs_dpop_2 = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW + 10,
        "rs-rev-2",
        Some(&access_token),
    );
    assert_eq!(
        rs.serve_snapshot(
            &op,
            "GET",
            SNAP_1_URI,
            &access_token,
            &rs_dpop_2,
            "read",
            "snap-1",
            &consent_id,
            &grant_id,
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            BASE_NOW + 10,
        )
        .unwrap_err(),
        RsError::Bridge(DelegationBridgeError::Domain(Denied::Revoked))
    );

    // New token exchange against revoked grant is denied.
    let op_dpop_2 = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW + 10, "op-rev-2", None);
    assert_eq!(
        op.handle_token_exchange(
            &form,
            &op_dpop_2,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW + 10,
        )
        .unwrap_err(),
        OpError::Domain(Denied::Revoked)
    );

    // Already-disclosed copy remains outside revocation recall scope.
    assert_eq!(agent_local_copy, SNAP_1_PLAINTEXT);
    assert_eq!(rs.audits.len(), 1);
}

#[test]
fn concurrent_revocation_toctou_fails_closed_at_confirm() {
    let (mut op, rs, _issuer_key, agent_key, consent_id, grant_id) = setup();
    let form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-toctou-1", None);
    let access_token = op
        .handle_token_exchange(
            &form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();

    // RS verifies request and evaluates guard at rev 1.
    let rs_dpop = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW,
        "rs-toctou-1",
        Some(&access_token),
    );
    let (token, dpop) = verify_dpop_bound_resource_request(
        &access_token,
        &rs_dpop,
        &ResourceRequestContext {
            method: "GET",
            request_uri: SNAP_1_URI,
            issuer_key: &rs.issuer_key,
            expected_issuer: ISSUER,
            expected_audience: RS_AUDIENCE,
            now: BASE_NOW,
            skew_seconds: 5,
        },
    )
    .unwrap();
    let consent = op.load_consent(&consent_id).unwrap();
    let grant_v1 = op.load_grant(&grant_id).unwrap();
    let actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
        issuer: ACTOR_ISSUER,
        issuer_revision: 1,
        client: "ref-agent-rp",
        workload: "workload-alpha",
        run: "run-1",
        grant: &grant_id,
        proof_key: dpop_thumbprint_to_digest(dpop.thumbprint()).unwrap(),
        expires_at: BASE_NOW + 600,
    })
    .unwrap();
    let owner = op.owner_state("owner-1");
    let env = op.environment(&owner, BASE_NOW);
    let eval = AuthzenEvaluation {
        subject: AuthzenSubject::workload_run("run-1"),
        action: AuthzenAction { name: "read" },
        resource: AuthzenResource::location(SNAP_1_URI, Some("snap-1"), Some("snapshot")),
    };
    let enforced = evaluate_verified_delegated_request(
        &token, &dpop, &grant_v1, &consent, &actor, &eval, &env,
    )
    .unwrap();

    // Concurrently revoke grant before final transactional confirmation.
    assert_eq!(op.revoke_grant(&grant_id).unwrap(), 2);
    let fresh_grant = op.load_grant(&grant_id).unwrap();
    assert_eq!(
        fresh_grant
            .authorize(&consent, &actor, &eval, &env)
            .unwrap_err(),
        Denied::Revoked
    );

    // Even if a stale unrevoked record were compared with a different owner epoch, confirm fails closed.
    let bumped_owner = OwnerState::from_authority("owner-1", 2, true).unwrap();
    let grant_same_rev = op.load_grant(&grant_id).unwrap();
    let bumped_env = Environment {
        owner: &bumped_owner,
        policy_revision: 1,
        now: BASE_NOW,
    };
    assert_eq!(
        grant_same_rev
            .authorize(&consent, &actor, &eval, &bumped_env)
            .unwrap_err(),
        Denied::StaleAuthority
    );
    // Simulate a racing fresh guard from a different run/state (e.g. concurrent re-issue/mutation).
    let fresh_actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
        issuer: ACTOR_ISSUER,
        issuer_revision: 1,
        client: "ref-agent-rp",
        workload: "workload-alpha",
        run: "run-concurrent",
        grant: &grant_id,
        proof_key: dpop_thumbprint_to_digest(dpop.thumbprint()).unwrap(),
        expires_at: BASE_NOW + 600,
    })
    .unwrap();
    let unrevoked_copy = DelegationGrant::restore_authority_record(
        &grant_same_rev.authority_record().unwrap(),
        1,
        false,
    )
    .unwrap();
    let raced_eval = AuthzenEvaluation {
        subject: AuthzenSubject::workload_run("run-concurrent"),
        action: AuthzenAction { name: "read" },
        resource: AuthzenResource::location(SNAP_1_URI, Some("snap-1"), Some("snapshot")),
    };
    let raced_guard = unrevoked_copy
        .authorize(&consent, &fresh_actor, &raced_eval, &env)
        .unwrap();
    assert_eq!(
        enforced.confirm(raced_guard).unwrap_err(),
        DelegationBridgeError::Domain(Denied::StaleAuthority)
    );
    assert!(rs.audits.is_empty());
    // Ensure revoke remains durable on the authoritative object.
    assert!(grant_same_rev.is_revoked());
}

#[test]
fn stored_records_and_audit_exclude_bearer_tokens_and_plaintext() {
    let (mut op, mut rs, _issuer_key, agent_key, consent_id, grant_id) = setup();
    let form = token_exchange_form(
        RS_AUDIENCE,
        &rar_json(&[detail(SNAP_1_URI, &["read"], "snap-1")]),
    );
    let op_dpop = agent_key.dpop_proof("POST", TOKEN_ENDPOINT, BASE_NOW, "op-audit-1", None);
    let access_token = op
        .handle_token_exchange(
            &form,
            &op_dpop,
            "owner-1",
            "ref-agent-rp",
            "workload-alpha",
            "run-1",
            &consent_id,
            &grant_id,
            300,
            BASE_NOW,
        )
        .unwrap();
    let rs_dpop = agent_key.dpop_proof(
        "GET",
        SNAP_1_URI,
        BASE_NOW,
        "rs-audit-raw-jti",
        Some(&access_token),
    );
    rs.serve_snapshot(
        &op,
        "GET",
        SNAP_1_URI,
        &access_token,
        &rs_dpop,
        "read",
        "snap-1",
        &consent_id,
        &grant_id,
        "ref-agent-rp",
        "workload-alpha",
        "run-1",
        BASE_NOW,
    )
    .unwrap();

    let consent_json = op.consents.get(&consent_id).unwrap();
    let grant_json = &op.grants.get(&grant_id).unwrap().json;
    let audit_json = serde_json::to_string(&rs.audits[0]).unwrap();

    for stored in [
        consent_json.as_str(),
        grant_json.as_str(),
        audit_json.as_str(),
    ] {
        for forbidden in [
            access_token.as_str(),
            op_dpop.as_str(),
            rs_dpop.as_str(),
            "rs-audit-raw-jti",
            SUBJECT_TOKEN,
            ACTOR_TOKEN,
            SNAP_1_PLAINTEXT,
            SNAP_2_PLAINTEXT,
        ] {
            assert!(
                !stored.contains(forbidden),
                "stored record leaked forbidden value"
            );
        }
    }

    // Tampering with stored ConsentRecord fails integrity verification.
    let tampered = consent_json.replace("ja-JP", "en-US");
    assert_ne!(&tampered, consent_json);
    assert_eq!(
        ConsentRecord::restore_authority_record(&tampered).unwrap_err(),
        Denied::ReviewMismatch
    );
}
