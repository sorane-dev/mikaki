use super::harness::*;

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
