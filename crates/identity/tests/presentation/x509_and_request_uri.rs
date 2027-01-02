use super::helpers::*;

#[test]
fn x509_hash_authenticates_leaf_and_ignores_iss_without_header_kid() {
    for iss in [
        None,
        Some(json!("unrelated")),
        Some(json!(null)),
        Some(json!({"ignored":"value"})),
    ] {
        let mut c = x509_claims();
        if let Some(iss) = iss {
            c["iss"] = iss;
        }
        let approved = presentation::verify_request(
            &x509_signed(c, reader_chain()),
            &[x509_registry()],
            VCT,
            NOW,
        )
        .unwrap();
        assert_eq!(approved.client_id(), x509_registry().client_id);
        assert_eq!(approved.response_encryption().unwrap().enc, "A256GCM");
        assert_eq!(
            presentation::binding_claims("synthetic~", &approved, NOW).unwrap()["aud"],
            x509_registry().client_id
        );
    }
}
#[test]
fn x509_hash_rejects_root_included_duplicate_untrusted_or_changed_chains() {
    use base64::engine::general_purpose::STANDARD;
    let mut with_root = reader_chain();
    with_root
        .as_array_mut()
        .unwrap()
        .push(json!(STANDARD.encode(reader_certificate("root"))));
    let mut duplicate = reader_chain();
    let repeated = duplicate[1].clone();
    duplicate.as_array_mut().unwrap().push(repeated);
    for chain in [
        with_root,
        duplicate,
        json!([]),
        json!([
            STANDARD.encode(reader_certificate("wrong-eku")),
            STANDARD.encode(reader_certificate("intermediate"))
        ]),
        json!([STANDARD.encode(reader_certificate("root"))]),
    ] {
        assert!(
            presentation::verify_request(
                &x509_signed(x509_claims(), chain),
                &[x509_registry()],
                VCT,
                NOW
            )
            .is_err()
        );
    }
    let mut r = x509_registry();
    r.certificate_trust.as_mut().unwrap().trust_anchors =
        vec![STANDARD.encode(reader_certificate("wrong-root"))];
    assert!(
        presentation::verify_request(&x509_signed(x509_claims(), reader_chain()), &[r], VCT, NOW)
            .is_err()
    );
    let mut r = x509_registry();
    r.jwk = PublicJwk::from_key(SigningKey::from_slice(&[7; 32]).unwrap().verifying_key());
    assert!(
        presentation::verify_request(&x509_signed(x509_claims(), reader_chain()), &[r], VCT, NOW)
            .is_err()
    );
}
#[test]
fn x509_hash_identifier_cannot_downgrade_or_substitute_leaf_or_destination() {
    let mut r = x509_registry();
    r.client_id = format!("x509_hash:{}", "A".repeat(43));
    let mut c = x509_claims();
    c["client_id"] = json!(r.client_id);
    assert_eq!(
        presentation::verify_request(&x509_signed(c, reader_chain()), &[r], VCT, NOW).err(),
        Some("certificate_hash_mismatch")
    );
    for id in [
        "verifier",
        "x509_hash:short",
        "x509_hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "x509_san_dns:verifier.example",
    ] {
        let mut r = x509_registry();
        r.client_id = id.into();
        assert!(r.validate_identifier().is_err());
    }
    let mut r = x509_registry();
    r.profile = presentation::Profile::Oid4vpFinalRequestKeys;
    assert!(r.validate_identifier().is_err());
    let mut r = x509_registry();
    r.certificate_trust = None;
    assert!(r.validate_identifier().is_err());
    let mut c = x509_claims();
    c["response_uri"] = json!("https://other.example/response");
    assert!(
        presentation::verify_request(
            &x509_signed(c, reader_chain()),
            &[x509_registry()],
            VCT,
            NOW
        )
        .is_err()
    );
    let mut c = x509_claims();
    c["response_mode"] = json!("direct_post");
    assert!(
        presentation::verify_request(
            &x509_signed(c, reader_chain()),
            &[x509_registry()],
            VCT,
            NOW
        )
        .is_err()
    );
    assert!(
        presentation::verify_request(&signed(x509_claims()), &[x509_registry()], VCT, NOW).is_err()
    );
}

#[test]
fn matching_x509_hash_does_not_replace_purpose_expiry_status_or_signature_checks() {
    use base64::engine::general_purpose::STANDARD;
    for leaf in [
        "wrong-eku",
        "expired",
        "future",
        "missing-eku",
        "unknown-critical",
        "root",
    ] {
        let mut r = x509_registry();
        r.client_id = format!(
            "x509_hash:{}",
            B64.encode(Sha256::digest(reader_certificate(leaf)))
        );
        let mut c = x509_claims();
        c["client_id"] = json!(r.client_id);
        let chain = json!([
            STANDARD.encode(reader_certificate(leaf)),
            STANDARD.encode(reader_certificate("intermediate"))
        ]);
        assert!(
            presentation::verify_request(&x509_signed(c, chain), &[r], VCT, NOW).is_err(),
            "{leaf}"
        );
    }
    let mut r = x509_registry();
    let crl = |name| {
        STANDARD.encode(
            std::fs::read(format!(
                "{}/tests/fixtures/trust/{name}.crl",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap(),
        )
    };
    r.certificate_trust.as_mut().unwrap().revocation =
        Some(mikaki_identity::certificate::CrlPolicy {
            crls: vec![crl("revoked-leaf"), crl("clean-root")],
            max_age_seconds: 86401,
        });
    assert_eq!(
        presentation::verify_request(
            &x509_signed(x509_claims(), reader_chain()),
            std::slice::from_ref(&r),
            VCT,
            NOW
        )
        .err(),
        Some("certificate_revoked")
    );
    r.certificate_trust
        .as_mut()
        .unwrap()
        .revocation
        .as_mut()
        .unwrap()
        .crls[0] = crl("clean-intermediate");
    let approved =
        presentation::verify_request(&x509_signed(x509_claims(), reader_chain()), &[r], VCT, NOW)
            .unwrap();
    assert_eq!(approved.expires_at(), NOW + 1);
    let wrong_signer = issuance::sign_jwt(
        &SigningKey::from_slice(&[7; 32]).unwrap(),
        json!({"typ":"oauth-authz-req+jwt","alg":"ES256","x5c":reader_chain()}),
        x509_claims(),
    )
    .unwrap();
    assert_eq!(
        presentation::verify_request(&wrong_signer, &[x509_registry()], VCT, NOW).err(),
        Some("invalid_request_signature")
    );
    let mut bad = x509_signed(x509_claims(), reader_chain())
        .split('.')
        .map(str::to_string)
        .collect::<Vec<_>>();
    bad[2] = B64.encode([0; 64]);
    assert_eq!(
        presentation::verify_request(&bad.join("."), &[x509_registry()], VCT, NOW).err(),
        Some("invalid_request")
    );
}

#[test]
fn x509_final_accepts_optional_state_times_and_opaque_nonce_with_local_deadline() {
    let mut c = x509_claims();
    for field in ["iat", "exp", "state"] {
        c.as_object_mut().unwrap().remove(field);
    }
    c["nonce"] = json!("Nonce:opaque/+?0123456789abc");
    c["extension"] = json!({"future":"ignored"});
    let approved = presentation::verify_request(
        &x509_signed(c.clone(), reader_chain()),
        &[x509_registry()],
        VCT,
        NOW,
    )
    .unwrap();
    assert_eq!(approved.expires_at(), NOW + 120);
    assert_eq!(approved.state(), None);
    assert!(approved.authorization_payload("vp").get("state").is_none());
    assert_eq!(
        presentation::binding_claims("synthetic~", &approved, NOW).unwrap()["nonce"],
        c["nonce"]
    );
    c["state"] = json!("opaque state: &=+?日本語");
    c["iat"] = json!(NOW - 5000);
    c["exp"] = json!(NOW + 60);
    let approved = presentation::verify_request(
        &x509_signed(c, reader_chain()),
        &[x509_registry()],
        VCT,
        NOW,
    )
    .unwrap();
    assert_eq!(approved.expires_at(), NOW + 60);
    assert_eq!(
        approved.authorization_payload("vp")["state"],
        "opaque state: &=+?日本語"
    );
    assert!(presentation::binding_claims("synthetic~", &approved, NOW + 60).is_err());
}
#[test]
fn x509_final_optional_fields_do_not_ignore_invalid_values_or_unsupported_features() {
    for (field, value) in [
        ("iat", json!(null)),
        ("iat", json!(NOW + 31)),
        ("exp", json!(NOW)),
        ("exp", json!("future")),
        ("nbf", json!(NOW + 1)),
        ("nonce", json!("short")),
        ("nonce", json!("N".repeat(513))),
        ("nonce", json!("Nonce0123456789\n")),
        ("state", json!(null)),
        ("state", json!("S".repeat(2049))),
        ("state", json!("control\n")),
        ("aud", json!("another-wallet")),
        ("transaction_data", json!(null)),
        ("wallet_nonce", json!("unbound")),
        ("scope", json!("unsupported")),
    ] {
        let mut c = x509_claims();
        c[field] = value;
        assert!(
            presentation::verify_request(
                &x509_signed(c, reader_chain()),
                &[x509_registry()],
                VCT,
                NOW
            )
            .is_err(),
            "{field}"
        );
    }
    let mut c = request_key_claims(6);
    c["nonce"] = json!("N".repeat(26));
    assert!(presentation::verify_request(&signed(c), &[request_key_registry()], VCT, NOW).is_err());
}
#[test]
fn x509_final_negotiates_both_signature_formats_without_algorithm_downgrade() {
    for (format, meta, path, formats) in [
        (
            "dc+sd-jwt",
            json!({"vct_values":[VCT]}),
            json!(["name"]),
            json!({"dc+sd-jwt":{"sd-jwt_alg_values":["ES384","ES256"],"kb-jwt_alg_values":["ES256"]}}),
        ),
        (
            "mso_mdoc",
            json!({"doctype_value":mikaki_identity::mdoc::DOCTYPE}),
            json!([mikaki_identity::mdoc::NAMESPACE, "name"]),
            json!({"mso_mdoc":{"issuerauth_alg_values":[-9],"deviceauth_alg_values":[-7]}}),
        ),
    ] {
        let mut c = x509_claims();
        c["dcql_query"]["credentials"][0]["format"] = json!(format);
        c["dcql_query"]["credentials"][0]["meta"] = meta;
        c["dcql_query"]["credentials"][0]["claims"][0]["path"] = path;
        c["client_metadata"]["vp_formats_supported"] = formats;
        assert!(
            presentation::verify_request(
                &x509_signed(c.clone(), reader_chain()),
                &[x509_registry()],
                VCT,
                NOW
            )
            .is_ok()
        );
        c["client_metadata"]["vp_formats_supported"][format] = json!({});
        assert!(
            presentation::verify_request(
                &x509_signed(c, reader_chain()),
                &[x509_registry()],
                VCT,
                NOW
            )
            .is_ok(),
            "algorithm constraints are optional"
        );
    }
}
#[test]
fn x509_final_rejects_missing_formats_malformed_or_nonmatching_algorithm_constraints() {
    for formats in [
        json!(null),
        json!({}),
        json!({"mso_mdoc":{}}),
        json!({"dc+sd-jwt":null}),
        json!({"dc+sd-jwt":{"sd-jwt_alg_values":[]}}),
        json!({"dc+sd-jwt":{"kb-jwt_alg_values":["ES384"]}}),
        json!({"dc+sd-jwt":{"sd-jwt_alg_values":[-7]}}),
        json!({"dc+sd-jwt":{"kb-jwt_alg_values":null}}),
        json!({"dc+sd-jwt":{"sd-jwt_alg_values":vec!["ES256";17]}}),
    ] {
        let mut c = x509_claims();
        c["client_metadata"]["vp_formats_supported"] = formats;
        assert_eq!(
            presentation::verify_request(
                &x509_signed(c, reader_chain()),
                &[x509_registry()],
                VCT,
                NOW
            )
            .err(),
            Some("vp_formats_not_supported")
        );
    }
    for constraint in [json!([-65537]), json!(["-7"]), json!([]), json!([-35])] {
        let mut c = x509_claims();
        c["dcql_query"]["credentials"][0]["format"] = json!("mso_mdoc");
        c["dcql_query"]["credentials"][0]["meta"] =
            json!({"doctype_value":mikaki_identity::mdoc::DOCTYPE});
        c["dcql_query"]["credentials"][0]["claims"][0]["path"] =
            json!([mikaki_identity::mdoc::NAMESPACE, "name"]);
        c["client_metadata"]["vp_formats_supported"]["mso_mdoc"]["deviceauth_alg_values"] =
            constraint;
        assert!(
            presentation::verify_request(
                &x509_signed(c, reader_chain()),
                &[x509_registry()],
                VCT,
                NOW
            )
            .is_err()
        );
    }
}

#[test]
fn request_uri_post_metadata_contains_only_shared_static_capabilities() {
    use presentation::retrieval::{Method, RequestRetrieval, wallet_metadata};
    let context = RequestRetrieval::new(&x509_registry(), Method::Post, NOW, [9; 32]).unwrap();
    let fields = context.form().unwrap();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[1], ("wallet_nonce".into(), B64.encode([9; 32])));
    let metadata: Value = serde_json::from_str(&fields[0].1).unwrap();
    assert_eq!(metadata, wallet_metadata());
    assert_eq!(
        metadata["client_id_prefixes_supported"],
        json!(["x509_hash"])
    );
    assert_eq!(
        metadata["authorization_encryption_enc_values_supported"],
        json!(["A256GCM"])
    );
    assert_eq!(
        metadata["vp_formats_supported"]["mso_mdoc"]["deviceauth_alg_values"],
        json!([-7])
    );
    for secret in [
        "jwks",
        "credentials",
        "client_id",
        "device_id",
        "trust_anchors",
    ] {
        assert!(metadata.get(secret).is_none());
    }
}
#[test]
fn request_uri_post_verifies_one_use_nonce_without_altering_final_jwe_or_mdoc_binding() {
    use presentation::retrieval::{Method, RequestRetrieval};
    let r = x509_registry();
    let mut context = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
    let mut c = x509_claims();
    c["wallet_nonce"] = json!(context.form().unwrap()[1].1);
    c["exp"] = json!(NOW + 600);
    let approved = context
        .verify(
            &x509_signed(c.clone(), reader_chain()),
            std::slice::from_ref(&r),
            VCT,
            NOW + 119,
        )
        .unwrap();
    assert_eq!(approved.expires_at(), NOW + 120);
    let encrypted = presentation::encryption::encrypt_response(
        "vp",
        &approved,
        NOW + 119,
        p256::SecretKey::from_slice(&[8; 32]).unwrap(),
        [8; 12],
    )
    .unwrap();
    let header: Value =
        serde_json::from_slice(&B64.decode(encrypted.split('.').next().unwrap()).unwrap()).unwrap();
    assert!(header.get("apu").is_none());
    assert_eq!(header["apv"], B64.encode("N".repeat(43)));
    c.as_object_mut().unwrap().remove("wallet_nonce");
    let get = presentation::verify_request(
        &x509_signed(c, reader_chain()),
        std::slice::from_ref(&r),
        VCT,
        NOW,
    )
    .unwrap();
    assert_eq!(
        approved.mdoc_transcript().unwrap(),
        get.mdoc_transcript().unwrap()
    );
    assert_eq!(
        context.verify("invalid", &[r], VCT, NOW).err(),
        Some("request_consumed")
    );
    assert!(context.form().is_err());
}
#[test]
fn request_uri_nonce_absence_substitution_expiry_and_get_downgrade_fail_closed() {
    use presentation::retrieval::{Method, RequestRetrieval};
    for nonce in [
        None,
        Some(json!(null)),
        Some(json!(B64.encode([8; 32]))),
        Some(json!([B64.encode([9; 32])])),
    ] {
        let r = x509_registry();
        let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
        let mut c = x509_claims();
        if let Some(value) = nonce {
            c["wallet_nonce"] = value;
        }
        assert_eq!(
            ctx.verify(
                &x509_signed(c, reader_chain()),
                std::slice::from_ref(&r),
                VCT,
                NOW
            )
            .err(),
            Some("invalid_wallet_nonce")
        );
        assert_eq!(
            ctx.verify("unused", &[r], VCT, NOW).err(),
            Some("request_consumed")
        );
    }
    let r = x509_registry();
    let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
    let mut c = x509_claims();
    c["wallet_nonce"] = json!(B64.encode([9; 32]));
    let signed = x509_signed(c, reader_chain());
    assert_eq!(
        ctx.verify(&signed, std::slice::from_ref(&r), VCT, NOW + 120)
            .err(),
        Some("request_expired")
    );
    assert!(presentation::verify_request(&signed, std::slice::from_ref(&r), VCT, NOW).is_err());
    let mut get = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
    assert!(get.form().unwrap().is_empty());
    assert_eq!(
        get.verify(&signed, &[r], VCT, NOW).err(),
        Some("invalid_wallet_nonce")
    );
    assert!(RequestRetrieval::new(&registry(), Method::Post, NOW, [9; 32]).is_err());
}

// The recipient decrypts errors without access to any credential or holder key.
