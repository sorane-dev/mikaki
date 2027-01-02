use super::harness::*;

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
