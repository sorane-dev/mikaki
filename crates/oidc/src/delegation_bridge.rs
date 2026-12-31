//! Portable bridge connecting `mikaki_auth::delegation` domain rules with
//! `mikaki_oidc::token_exchange` wire primitives (ADR 0019 / #352).
//!
//! Respects `Worker -> OIDC -> auth -> WebAuthn` layering: no HTTP, D1, Workers,
//! wall-clock time, or randomness lives here.

use crate::dpop::VerifiedDpopProof;
use crate::token_exchange::{
    ActorClaim, ConfirmationClaim, DelegatedAccessTokenClaims, RarAuthorizationDetail,
    TokenExchangeError, VerifiedDelegatedAccessToken,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use mikaki_auth::delegation::{
    AuthorizationDetail, AuthzenDecision, AuthzenEvaluation, CONSENT_SCHEMA_VERSION, ConsentRecord,
    DelegationGrant, Denied, Digest, EnforcementGuard, Environment, IssuedDelegatedToken,
    VerifiedActor,
};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegationBridgeError {
    Domain(Denied),
    Wire(TokenExchangeError),
    ClaimMismatch,
    TokenScopeDenied,
}

impl std::fmt::Display for DelegationBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(err) => write!(f, "Domain({err})"),
            Self::Wire(err) => write!(f, "Wire({err})"),
            Self::ClaimMismatch => write!(f, "ClaimMismatch"),
            Self::TokenScopeDenied => write!(f, "TokenScopeDenied"),
        }
    }
}

impl std::error::Error for DelegationBridgeError {}

impl From<Denied> for DelegationBridgeError {
    fn from(value: Denied) -> Self {
        Self::Domain(value)
    }
}

impl From<TokenExchangeError> for DelegationBridgeError {
    fn from(value: TokenExchangeError) -> Self {
        Self::Wire(value)
    }
}

/// Strictly decodes a canonical 43-character base64url SHA-256 JWK thumbprint.
pub fn dpop_thumbprint_to_digest(jkt_b64url: &str) -> Result<Digest, DelegationBridgeError> {
    if jkt_b64url.len() != 43 {
        return Err(DelegationBridgeError::Wire(
            TokenExchangeError::InvalidClaims,
        ));
    }
    let bytes = B64
        .decode(jkt_b64url)
        .map_err(|_| DelegationBridgeError::Wire(TokenExchangeError::InvalidClaims))?;
    if bytes.len() != 32 || B64.encode(&bytes) != jkt_b64url {
        return Err(DelegationBridgeError::Wire(
            TokenExchangeError::InvalidClaims,
        ));
    }
    let mut array = [0u8; 32];
    array.copy_from_slice(&bytes);
    Ok(Digest::from_bytes(array))
}

/// Encodes a 32-byte digest as a canonical unpadded base64url DPoP thumbprint.
pub fn digest_to_dpop_thumbprint(digest: Digest) -> String {
    B64.encode(digest.as_bytes())
}

/// Converts and validates wire RFC 9396 RAR objects into domain authorization details.
pub fn rar_to_auth_details(
    details: &[RarAuthorizationDetail],
) -> Result<Vec<AuthorizationDetail>, DelegationBridgeError> {
    if details.is_empty() {
        return Err(DelegationBridgeError::Wire(TokenExchangeError::InvalidRar));
    }
    let mut converted = Vec::with_capacity(details.len());
    for detail in details {
        detail.validate()?;
        let auth_detail = AuthorizationDetail {
            kind: detail.kind.clone(),
            locations: detail.locations.clone(),
            actions: detail.actions.clone(),
            datatypes: detail.datatypes.clone(),
            identifier: detail.identifier.clone(),
        };
        auth_detail.validate()?;
        converted.push(auth_detail);
    }
    Ok(converted)
}

/// Converts and validates domain authorization details into wire RFC 9396 RAR objects.
pub fn auth_to_rar_details(
    details: &[AuthorizationDetail],
) -> Result<Vec<RarAuthorizationDetail>, DelegationBridgeError> {
    if details.is_empty() {
        return Err(DelegationBridgeError::Domain(Denied::InvalidInput));
    }
    let mut converted = Vec::with_capacity(details.len());
    for detail in details {
        detail.validate()?;
        let rar_detail = RarAuthorizationDetail {
            kind: detail.kind.clone(),
            locations: detail.locations.clone(),
            actions: detail.actions.clone(),
            datatypes: detail.datatypes.clone(),
            identifier: detail.identifier.clone(),
        };
        rar_detail.validate()?;
        converted.push(rar_detail);
    }
    Ok(converted)
}

/// Builds validated RFC 9068 `at+jwt` claims from an authoritative `IssuedDelegatedToken`.
pub fn build_delegated_access_token_claims(
    issued: &IssuedDelegatedToken,
    issuer: &str,
    audience: &str,
    jti: &str,
) -> Result<DelegatedAccessTokenClaims, DelegationBridgeError> {
    let claims = DelegatedAccessTokenClaims {
        iss: issuer.into(),
        sub: issued.sub().into(),
        aud: audience.into(),
        exp: issued.expires_at(),
        iat: issued.issued_at(),
        jti: jti.into(),
        client_id: issued.client_id().into(),
        act: ActorClaim {
            sub: issued.act_sub().into(),
        },
        cnf: ConfirmationClaim {
            jkt: digest_to_dpop_thumbprint(issued.cnf_jkt()),
        },
        authorization_details: auth_to_rar_details(issued.authorization_details())?,
        mikaki_grant_id: issued.grant_id().into(),
        mikaki_grant_revision: issued.grant_revision(),
        mikaki_consent_digest: issued.consent_digest().to_hex(),
    };
    claims.validate()?;
    Ok(claims)
}

/// Machine-readable enforcement audit record (`#352`).
/// Deliberately excludes personal data, bearer tokens, and raw DPoP `jti` values.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DelegatedEnforcementAudit {
    pub schema_version: u64,
    pub consent_id: String,
    pub consent_digest: String,
    pub grant_id: String,
    pub grant_revision: u64,
    pub token_jti: String,
    pub dpop_jti_hash: String,
    pub owner_id: String,
    pub client_id: String,
    pub workload_id: String,
    pub run_id: String,
    pub resource: String,
    pub action: String,
    pub identifier: Option<String>,
    pub datatype: Option<String>,
    pub evaluated_at: u64,
    pub decision: bool,
}

/// Verified enforcement decision bound to an atomic confirmation guard.
/// Cannot be deserialized from untrusted input.
///
/// ```compile_fail
/// let _: mikaki_oidc::VerifiedDelegatedEnforcement = serde_json::from_str("{}").unwrap();
/// ```
#[must_use = "confirm against live authoritative state before releasing protected data"]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDelegatedEnforcement {
    guard: EnforcementGuard,
    audit: DelegatedEnforcementAudit,
}

impl VerifiedDelegatedEnforcement {
    pub fn guard(&self) -> &EnforcementGuard {
        &self.guard
    }

    pub fn audit(&self) -> &DelegatedEnforcementAudit {
        &self.audit
    }

    pub fn confirm(
        self,
        current: EnforcementGuard,
    ) -> Result<(AuthzenDecision, DelegatedEnforcementAudit), DelegationBridgeError> {
        let decision = self.guard.confirm(current)?;
        Ok((decision, self.audit))
    }
}

/// Evaluates a verified `at+jwt` + RFC 9449 DPoP request against live domain authority.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_verified_delegated_request(
    token: &VerifiedDelegatedAccessToken,
    dpop: &VerifiedDpopProof,
    grant: &DelegationGrant,
    consent: &ConsentRecord,
    actor: &VerifiedActor,
    evaluation: &AuthzenEvaluation<'_>,
    environment: &Environment<'_>,
) -> Result<VerifiedDelegatedEnforcement, DelegationBridgeError> {
    let claims = token.claims();

    // 1. DPoP proof key binding across token `cnf.jkt`, proof thumbprint, and verified actor.
    if dpop.thumbprint() != claims.cnf.jkt
        || dpop_thumbprint_to_digest(&claims.cnf.jkt)? != actor.proof_key()
    {
        return Err(DelegationBridgeError::ClaimMismatch);
    }

    // 2. Exact binding between token claims, immutable consent, live grant, and actor.
    let grant_consent_hex = grant.consent_digest().to_hex();
    let consent_hex = consent.digest().to_hex();
    if claims.sub != grant.owner_id()
        || claims.sub != consent.owner_id()
        || claims.client_id != grant.client_id()
        || claims.client_id != actor.client_id()
        || claims.act.sub != grant.workload_id()
        || claims.act.sub != actor.workload_id()
        || claims.mikaki_grant_id != grant.id()
        || claims.mikaki_grant_id != actor.grant_id()
        || claims.mikaki_consent_digest != grant_consent_hex
        || claims.mikaki_consent_digest != consent_hex
    {
        return Err(DelegationBridgeError::ClaimMismatch);
    }

    // 3. Live grant revocation and revision checks precede token-level scope evaluation.
    if grant.is_revoked() {
        return Err(DelegationBridgeError::Domain(Denied::Revoked));
    }
    if claims.mikaki_grant_revision != grant.revision() {
        return Err(DelegationBridgeError::Domain(Denied::StaleGrant));
    }

    // 4. Token-level narrowed RAR scope must explicitly permit the requested operation.
    let token_details = rar_to_auth_details(&claims.authorization_details)?;
    let token_permits = token_details.iter().any(|detail| {
        detail.permits(
            evaluation.resource.id,
            evaluation.action.name,
            evaluation.resource.identifier,
            evaluation.resource.datatype,
        )
    });
    if !token_permits {
        return Err(DelegationBridgeError::TokenScopeDenied);
    }

    // 5. Live authoritative AuthZEN-shaped evaluation producing the atomic guard.
    let guard = grant.authorize(consent, actor, evaluation, environment)?;

    // 6. Emit minimal audit record without personal data or bearer tokens.
    let audit = DelegatedEnforcementAudit {
        schema_version: CONSENT_SCHEMA_VERSION,
        consent_id: grant.consent_id().into(),
        consent_digest: consent_hex,
        grant_id: grant.id().into(),
        grant_revision: grant.revision(),
        token_jti: claims.jti.clone(),
        dpop_jti_hash: dpop.jti_hash().into(),
        owner_id: grant.owner_id().into(),
        client_id: grant.client_id().into(),
        workload_id: grant.workload_id().into(),
        run_id: actor.run_id().into(),
        resource: evaluation.resource.id.into(),
        action: evaluation.action.name.into(),
        identifier: evaluation.resource.identifier.map(Into::into),
        datatype: evaluation.resource.datatype.map(Into::into),
        evaluated_at: environment.now,
        decision: true,
    };

    Ok(VerifiedDelegatedEnforcement { guard, audit })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::dpop::{DpopTarget, verify_dpop_proof};
    use crate::signing::P256TokenSigner;
    use crate::token_exchange::{
        DelegatedAccessTokenSigningInput, IssuerPublicKey, RAR_TYPE_BOUNDED_DELEGATION,
        verify_delegated_access_token,
    };
    use mikaki_auth::delegation::{
        AuthzenAction, AuthzenResource, AuthzenSubject, ConsentPresentation, ConsentRecordInput,
        OwnerSession, OwnerState, TokenExchangeRequest, VerifiedActorFacts,
    };
    use p256::ecdsa::{Signature, SigningKey, signature::Signer};
    use sha2::{Digest as _, Sha256};

    const ISSUER: &str = "https://op.example.org";
    const ACTOR_ISSUER: &str = "mikaki-op";
    const AUDIENCE: &str = "https://rs.example.org/snapshots";
    const LOC_ONE: &str = "https://rs.example.org/snapshots";
    const LOC_TWO: &str = "https://rs.example.org/archive";
    const NOW: u64 = 1_767_139_200;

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

        fn resource_dpop(&self, access_token: &str, uri: &str, jti: &str) -> String {
            let header = serde_json::json!({
                "alg": "ES256",
                "typ": "dpop+jwt",
                "jwk": { "kty": "EC", "crv": "P-256", "x": self.x, "y": self.y }
            });
            let claims = serde_json::json!({
                "jti": jti,
                "htm": "GET",
                "htu": uri,
                "iat": NOW,
                "ath": B64.encode(Sha256::digest(access_token.as_bytes())),
            });
            let input = format!(
                "{}.{}",
                B64.encode(serde_json::to_vec(&header).unwrap()),
                B64.encode(serde_json::to_vec(&claims).unwrap())
            );
            let sig: Signature = self.key.sign(input.as_bytes());
            format!("{input}.{}", B64.encode(sig.to_bytes()))
        }
    }

    fn detail(location: &str, actions: &[&str], identifier: Option<&str>) -> AuthorizationDetail {
        AuthorizationDetail {
            kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
            locations: vec![location.into()],
            actions: actions.iter().map(|a| (*a).into()).collect(),
            datatypes: vec!["snapshot".into()],
            identifier: identifier.map(Into::into),
        }
    }

    fn setup() -> (
        OwnerState,
        ConsentRecord,
        DelegationGrant,
        VerifiedActor,
        IssuedDelegatedToken,
        TestKey,
        TestKey,
    ) {
        let issuer_key = TestKey::new(7, "op-k1");
        let dpop_key = TestKey::new(9, "agent-k1");
        let owner = OwnerState::from_authority("owner-1", 1, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 1, NOW + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 1,
            now: NOW,
        };
        let consent = ConsentRecord::record(
            ConsentRecordInput {
                id: "consent-1".into(),
                client_id: "ref-agent-client".into(),
                workload_id: "workload-alpha".into(),
                presentation: ConsentPresentation {
                    presentation_digest: Digest::from_bytes([0x42; 32]),
                    locale: "ja-JP".into(),
                    displayed_at: NOW - 5,
                },
                requested_details: vec![
                    detail(LOC_ONE, &["read", "list"], Some("snap-1")),
                    detail(LOC_TWO, &["read"], Some("snap-2")),
                ],
                approved_details: vec![detail(LOC_ONE, &["read", "list"], Some("snap-1"))],
                expires_at: NOW + 3_600,
            },
            &session,
            &env,
        )
        .unwrap();
        let grant =
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &session, &env).unwrap();
        let actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: ACTOR_ISSUER,
            issuer_revision: 1,
            client: "ref-agent-client",
            workload: "workload-alpha",
            run: "run-1",
            grant: "grant-1",
            proof_key: dpop_thumbprint_to_digest(&dpop_key.thumbprint).unwrap(),
            expires_at: NOW + 600,
        })
        .unwrap();
        let issued = grant
            .exchange_token(
                &consent,
                &actor,
                &TokenExchangeRequest {
                    requested_details: vec![detail(LOC_ONE, &["read"], Some("snap-1"))],
                    expires_at: NOW + 300,
                },
                &env,
            )
            .unwrap();
        (owner, consent, grant, actor, issued, issuer_key, dpop_key)
    }

    #[test]
    fn thumbprint_and_rar_conversions_are_canonical_and_fail_closed() {
        let key = TestKey::new(3, "k");
        let digest = dpop_thumbprint_to_digest(&key.thumbprint).unwrap();
        assert_eq!(digest_to_dpop_thumbprint(digest), key.thumbprint);
        assert!(dpop_thumbprint_to_digest("too-short").is_err());
        assert!(dpop_thumbprint_to_digest(&format!("{}=", key.thumbprint)).is_err());
        let mut non_canonical = key.thumbprint.clone();
        non_canonical.pop();
        non_canonical.push('B');
        assert_eq!(
            dpop_thumbprint_to_digest(&non_canonical).unwrap_err(),
            DelegationBridgeError::Wire(TokenExchangeError::InvalidClaims)
        );

        assert_eq!(
            rar_to_auth_details(&[]).unwrap_err(),
            DelegationBridgeError::Wire(TokenExchangeError::InvalidRar)
        );
        assert_eq!(
            auth_to_rar_details(&[]).unwrap_err(),
            DelegationBridgeError::Domain(Denied::InvalidInput)
        );

        let domain = vec![detail(LOC_ONE, &["read"], Some("snap-1"))];
        let wire = auth_to_rar_details(&domain).unwrap();
        assert_eq!(rar_to_auth_details(&wire).unwrap(), domain);

        let bad_wire = vec![RarAuthorizationDetail {
            kind: "https://evil.example/rar".into(),
            locations: vec![LOC_ONE.into()],
            actions: vec!["read".into()],
            datatypes: vec![],
            identifier: None,
        }];
        assert!(rar_to_auth_details(&bad_wire).is_err());
    }

    #[test]
    fn bridge_enforces_token_scope_claims_revocation_stale_and_confirm() {
        let (owner, consent, mut grant, actor, issued, issuer_key, dpop_key) = setup();
        let env = Environment {
            owner: &owner,
            policy_revision: 1,
            now: NOW,
        };
        let claims =
            build_delegated_access_token_claims(&issued, ISSUER, AUDIENCE, "tok-jti-1").unwrap();
        let signer = P256TokenSigner::from_private_jwk(&issuer_key.private_jwk()).unwrap();
        let compact = DelegatedAccessTokenSigningInput::new(issuer_key.kid, &claims)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let pub_key = IssuerPublicKey::from_public_jwk(&issuer_key.public_jwk()).unwrap();
        let token =
            verify_delegated_access_token(&compact, &pub_key, ISSUER, AUDIENCE, NOW, 5).unwrap();
        let dpop = verify_dpop_proof(
            &dpop_key.resource_dpop(&compact, LOC_ONE, "dpop-jti-1"),
            "GET",
            LOC_ONE,
            DpopTarget::Resource {
                access_token: &compact,
                thumbprint: &dpop_key.thumbprint,
            },
            NOW,
        )
        .unwrap();

        let eval_read = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-1"),
            action: AuthzenAction { name: "read" },
            resource: AuthzenResource::location(LOC_ONE, Some("snap-1"), Some("snapshot")),
        };
        let enforced = evaluate_verified_delegated_request(
            &token, &dpop, &grant, &consent, &actor, &eval_read, &env,
        )
        .unwrap();
        let live_guard = grant.authorize(&consent, &actor, &eval_read, &env).unwrap();
        let (decision, audit) = enforced.clone().confirm(live_guard).unwrap();
        assert!(decision.decision);
        assert_eq!(audit.token_jti, "tok-jti-1");
        assert_eq!(audit.dpop_jti_hash, dpop.jti_hash());
        assert_eq!(audit.grant_revision, 1);

        // Action allowed by grant (`list`) but narrowed out of `at+jwt` (`read` only).
        let eval_list = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-1"),
            action: AuthzenAction { name: "list" },
            resource: AuthzenResource::location(LOC_ONE, Some("snap-1"), Some("snapshot")),
        };
        assert_eq!(
            evaluate_verified_delegated_request(
                &token, &dpop, &grant, &consent, &actor, &eval_list, &env
            )
            .unwrap_err(),
            DelegationBridgeError::TokenScopeDenied
        );

        // Mismatched actor proof key.
        let other_key = TestKey::new(11, "other");
        let wrong_actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: ACTOR_ISSUER,
            issuer_revision: 1,
            client: "ref-agent-client",
            workload: "workload-alpha",
            run: "run-1",
            grant: "grant-1",
            proof_key: dpop_thumbprint_to_digest(&other_key.thumbprint).unwrap(),
            expires_at: NOW + 600,
        })
        .unwrap();
        assert_eq!(
            evaluate_verified_delegated_request(
                &token,
                &dpop,
                &grant,
                &consent,
                &wrong_actor,
                &eval_read,
                &env
            )
            .unwrap_err(),
            DelegationBridgeError::ClaimMismatch
        );

        // Stale grant revision when grant is restored at an older or newer unrevoked state.
        let mut stale_claims = claims.clone();
        stale_claims.mikaki_grant_revision = 2;
        let stale_compact = DelegatedAccessTokenSigningInput::new(issuer_key.kid, &stale_claims)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let stale_token =
            verify_delegated_access_token(&stale_compact, &pub_key, ISSUER, AUDIENCE, NOW, 5)
                .unwrap();
        let stale_dpop = verify_dpop_proof(
            &dpop_key.resource_dpop(&stale_compact, LOC_ONE, "dpop-jti-2"),
            "GET",
            LOC_ONE,
            DpopTarget::Resource {
                access_token: &stale_compact,
                thumbprint: &dpop_key.thumbprint,
            },
            NOW,
        )
        .unwrap();
        assert_eq!(
            evaluate_verified_delegated_request(
                &stale_token,
                &stale_dpop,
                &grant,
                &consent,
                &actor,
                &eval_read,
                &env
            )
            .unwrap_err(),
            DelegationBridgeError::Domain(Denied::StaleGrant)
        );

        // Revoked grant rejects before token scope checks.
        grant.revoke().unwrap();
        assert_eq!(
            evaluate_verified_delegated_request(
                &token, &dpop, &grant, &consent, &actor, &eval_list, &env
            )
            .unwrap_err(),
            DelegationBridgeError::Domain(Denied::Revoked)
        );

        // Guard confirm mismatch fails closed.
        let altered_actor = VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: ACTOR_ISSUER,
            issuer_revision: 1,
            client: "ref-agent-client",
            workload: "workload-alpha",
            run: "run-2",
            grant: "grant-1",
            proof_key: dpop_thumbprint_to_digest(&dpop_key.thumbprint).unwrap(),
            expires_at: NOW + 600,
        })
        .unwrap();
        let restored_grant =
            DelegationGrant::restore_authority_record(&grant.authority_record().unwrap(), 1, false)
                .unwrap();
        let eval_read_run2 = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-2"),
            action: AuthzenAction { name: "read" },
            resource: AuthzenResource::location(LOC_ONE, Some("snap-1"), Some("snapshot")),
        };
        let other_guard = restored_grant
            .authorize(&consent, &altered_actor, &eval_read_run2, &env)
            .unwrap();
        assert_eq!(
            enforced.confirm(other_guard).unwrap_err(),
            DelegationBridgeError::Domain(Denied::StaleAuthority)
        );
    }
}
