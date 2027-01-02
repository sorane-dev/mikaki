use super::helpers::*;

#[test]
fn requests_pin_signature_audience_destination_freshness_and_exact_query() {
    assert!(presentation::verify_request(&signed(claims()), &[registry()], VCT, NOW).is_ok());
    assert!(presentation::verify_request(&signed(claims()), &[], VCT, NOW).is_err());
    let mut wrong = registry();
    wrong.jwk = PublicJwk::from_key(SigningKey::from_slice(&[6; 32]).unwrap().verifying_key());
    assert!(presentation::verify_request(&signed(claims()), &[wrong], VCT, NOW).is_err());
    for (field, value) in [
        ("aud", json!("evil")),
        ("response_uri", json!("https://evil.example/response")),
        ("response_mode", json!("fragment")),
        ("exp", json!(NOW)),
        ("iat", json!(NOW + 31)),
        ("nonce", json!("short")),
        ("iss", json!("other")),
    ] {
        let mut c = claims();
        c[field] = value;
        assert!(
            presentation::verify_request(&signed(c), &[registry()], VCT, NOW).is_err(),
            "{field}"
        );
    }
    for path in [json!(["unknown"]), json!(["address", "formatted"])] {
        let mut c = claims();
        c["dcql_query"]["credentials"][0]["claims"][0]["path"] = path;
        assert!(presentation::verify_request(&signed(c), &[registry()], VCT, NOW).is_err());
    }
    let mut c = claims();
    c["dcql_query"]["credentials"][0]["claims"] = json!([{"path":["name"]},{"path":["name"]}]);
    assert!(presentation::verify_request(&signed(c), &[registry()], VCT, NOW).is_err());
    let mut c = claims();
    c["request_uri"] = json!("https://evil.example");
    assert!(presentation::verify_request(&signed(c), &[registry()], VCT, NOW).is_err());
}
#[test]
fn disclosure_selection_and_key_binding_cover_exact_bytes_nonce_and_verifier() {
    let approved =
        presentation::verify_request(&signed(claims()), &[registry()], VCT, NOW).unwrap();
    let name = B64.encode(serde_json::to_vec(&json!(["salt1", "name", "Fixture"])).unwrap());
    let address = B64
        .encode(serde_json::to_vec(&json!(["salt2","address",{"formatted":"Private"}])).unwrap());
    let credential = format!("issuer.jwt.signature~{address}~{name}~");
    let (selected, values) = presentation::select_disclosures(&credential, &approved).unwrap();
    assert_eq!(selected, format!("issuer.jwt.signature~{name}~"));
    assert_eq!(values, json!({"name":"Fixture"}));
    assert!(
        presentation::select_disclosures(&format!("issuer.jwt.signature~{address}~"), &approved)
            .is_err()
    );
    let holder = SigningKey::from_slice(&[2; 32]).unwrap();
    let vp = presentation::present(&holder, &selected, &approved, NOW).unwrap();
    let kb = vp.rsplit('~').next().unwrap();
    let (input, sig) = kb.rsplit_once('.').unwrap();
    let signature = Signature::from_slice(&B64.decode(sig).unwrap()).unwrap();
    holder
        .verifying_key()
        .verify(input.as_bytes(), &signature)
        .unwrap();
    let payload: Value =
        serde_json::from_slice(&B64.decode(input.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(payload["aud"], "verifier");
    assert_eq!(payload["nonce"], "N".repeat(43));
    assert_eq!(
        payload["sd_hash"],
        B64.encode(Sha256::digest(selected.as_bytes()))
    );
    assert_ne!(
        payload["sd_hash"],
        B64.encode(Sha256::digest(credential.as_bytes()))
    );
    assert!(presentation::present(&holder, &selected, &approved, NOW + 120).is_err());
    assert_eq!(
        presentation::response_body(&vp, &approved),
        json!({"identity":[vp]})
    );
}

#[test]
fn encrypted_response_policy_is_registered_and_plaintext_downgrade_is_rejected() {
    use presentation::encryption::{ResponseEncryption, encrypt_response};
    let mut registered = registry();
    registered.response_encryption = Some(ResponseEncryption {
        kid: "receiver".into(),
        alg: "ECDH-ES".into(),
        enc: "A256GCM".into(),
        jwk: PublicJwk::from_key(SigningKey::from_slice(&[6; 32]).unwrap().verifying_key()),
    });
    assert!(
        presentation::verify_request(&signed(claims()), &[registered.clone()], VCT, NOW).is_err()
    );
    let mut c = claims();
    c["response_mode"] = json!("direct_post.jwt");
    assert!(presentation::verify_request(&signed(c.clone()), &[registry()], VCT, NOW).is_err());
    let approved =
        presentation::verify_request(&signed(c.clone()), &[registered.clone()], VCT, NOW).unwrap();
    assert!(
        encrypt_response(
            "vp",
            &approved,
            NOW + 120,
            p256::SecretKey::from_slice(&[7; 32]).unwrap(),
            [8; 12]
        )
        .is_err()
    );
    c["client_metadata"] =
        json!({"jwks":{"keys":[registered.response_encryption.as_ref().unwrap().jwk]}});
    assert!(presentation::verify_request(&signed(c), &[registered.clone()], VCT, NOW).is_err());
    let mut c = claims();
    c["response_mode"] = json!("direct_post.jwt");
    for (alg, enc, kid) in [
        ("RSA-OAEP", "A256GCM", "receiver"),
        ("ECDH-ES", "A128GCM", "receiver"),
        ("ECDH-ES", "A256GCM", ""),
    ] {
        let mut invalid = registered.clone();
        let e = invalid.response_encryption.as_mut().unwrap();
        e.alg = alg.into();
        e.enc = enc.into();
        e.kid = kid.into();
        assert!(presentation::verify_request(&signed(c.clone()), &[invalid], VCT, NOW).is_err());
    }
    let without = mikaki_identity::mdoc::oid4vp_transcript(
        approved.client_id(),
        approved.nonce(),
        approved.response_uri(),
    )
    .unwrap();
    assert_ne!(without, approved.mdoc_transcript().unwrap());
}

#[test]
fn certificate_required_registration_checks_signed_x5c_without_fallback() {
    use base64::engine::general_purpose::STANDARD;
    use mikaki_identity::certificate::ReaderTrust;
    let cert = |name: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/trust/{name}.der",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let chain = json!([
        STANDARD.encode(cert("leaf")),
        STANDARD.encode(cert("intermediate"))
    ]);
    let mut reg = registry();
    reg.certificate_trust = Some(ReaderTrust {
        trust_anchors: vec![STANDARD.encode(cert("root"))],
        dns_name: Some("verifier.example".into()),
        revocation: None,
    });
    let sign = |x5c: Value| {
        issuance::sign_jwt(
            &verifier(),
            json!({"typ":"oauth-authz-req+jwt","alg":"ES256","kid":"key","x5c":x5c}),
            claims(),
        )
        .unwrap()
    };
    assert!(presentation::verify_request(&sign(chain.clone()), &[reg.clone()], VCT, NOW).is_ok());
    assert!(presentation::verify_request(&signed(claims()), &[reg.clone()], VCT, NOW).is_err());
    for bad in [
        json!(null),
        json!([]),
        json!(["bogus"]),
        json!([
            STANDARD.encode(cert("wrong-eku")),
            STANDARD.encode(cert("intermediate"))
        ]),
    ] {
        assert!(presentation::verify_request(&sign(bad), &[reg.clone()], VCT, NOW).is_err());
    }
    assert!(presentation::verify_request(&sign(chain), &[registry()], VCT, NOW).is_err());
    reg.certificate_trust.as_mut().unwrap().dns_name = Some("evil.example".into());
    assert!(
        presentation::verify_request(
            &sign(json!([
                STANDARD.encode(cert("leaf")),
                STANDARD.encode(cert("intermediate"))
            ])),
            &[reg],
            VCT,
            NOW
        )
        .is_err()
    );
}

#[test]
fn crl_deadline_expires_approved_consent_before_request_expiration() {
    use base64::engine::general_purpose::STANDARD;
    use mikaki_identity::certificate::{CrlPolicy, ReaderTrust};
    let fixture = |name: &str| {
        std::fs::read(format!(
            "{}/tests/fixtures/trust/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    let mut reg = registry();
    reg.certificate_trust = Some(ReaderTrust {
        trust_anchors: vec![STANDARD.encode(fixture("root.der"))],
        dns_name: Some("verifier.example".into()),
        revocation: Some(CrlPolicy {
            crls: vec![
                STANDARD.encode(fixture("clean-intermediate.crl")),
                STANDARD.encode(fixture("clean-root.crl")),
            ],
            max_age_seconds: 86401,
        }),
    });
    let signed = issuance::sign_jwt(&verifier(), json!({"typ":"oauth-authz-req+jwt","alg":"ES256","kid":"key","x5c":[STANDARD.encode(fixture("leaf.der")),STANDARD.encode(fixture("intermediate.der"))]}),claims()).unwrap();
    let approved = presentation::verify_request(&signed, &[reg], VCT, NOW).unwrap();
    assert_eq!(approved.expires_at(), NOW + 1);
    assert!(presentation::binding_claims("synthetic~", &approved, NOW).is_ok());
    assert_eq!(
        presentation::binding_claims("synthetic~", &approved, NOW + 1).err(),
        Some("request_expired")
    );
}

#[test]
fn request_recipient_rotation_binds_approval_and_mdoc_transcript() {
    let mut c = request_key_claims(6);
    let first =
        presentation::verify_request(&signed(c.clone()), &[request_key_registry()], VCT, NOW)
            .unwrap();
    c["client_metadata"] = request_key_claims(7)["client_metadata"].clone();
    let second =
        presentation::verify_request(&signed(c), &[request_key_registry()], VCT, NOW).unwrap();
    assert_ne!(first.request_hash, second.request_hash);
    assert_ne!(
        first.mdoc_transcript().unwrap(),
        second.mdoc_transcript().unwrap()
    );
    assert_ne!(
        first.response_encryption().unwrap().thumbprint().unwrap(),
        second.response_encryption().unwrap().thumbprint().unwrap()
    );
    assert_eq!(first.response_encryption().unwrap().enc, "A256GCM");
    assert_eq!(
        first.response_encryption().unwrap().jwk,
        PublicJwk::from_key(SigningKey::from_slice(&[6; 32]).unwrap().verifying_key())
    );
}
#[test]
fn request_recipient_profile_rejects_downgrade_and_signing_key_reuse() {
    let check = |c: Value, r: VerifierRegistration| {
        presentation::verify_request(&signed(c), &[r], VCT, NOW)
    };
    assert!(check(claims(), request_key_registry()).is_err());
    let mut c = request_key_claims(6);
    c["response_mode"] = json!("direct_post");
    assert!(check(c, request_key_registry()).is_err());
    let mut c = request_key_claims(6);
    c["client_metadata"] = Value::Null;
    assert!(check(c, request_key_registry()).is_err());
    assert!(check(request_key_claims(5), request_key_registry()).is_err());
    assert!(check(request_key_claims(6), registry()).is_err());
    let approved = check(request_key_claims(6), request_key_registry()).unwrap();
    let mut r = request_key_registry();
    r.response_encryption = approved.response_encryption().cloned();
    assert!(check(request_key_claims(6), r).is_err());
}
#[test]
fn request_recipient_selector_rejects_ambiguous_private_and_invalid_keys() {
    let base = request_key_claims(6)["client_metadata"].clone();
    let check = |m: &Value| presentation::encryption::from_client_metadata(m);
    for (field, value) in [
        ("alg", json!("ES256")),
        ("use", json!("sig")),
        ("x", json!("invalid")),
        ("kid", json!("")),
        ("key_ops", json!(["sign"])),
        ("d", json!("private")),
        ("jku", json!("https://evil.example")),
    ] {
        let mut m = base.clone();
        m["jwks"]["keys"][0][field] = value;
        assert!(check(&m).is_err(), "{field}");
    }
    let mut m = base.clone();
    m["encrypted_response_enc_values_supported"] = json!(["A128GCM"]);
    assert!(check(&m).is_err());
    m["encrypted_response_enc_values_supported"] = json!(["A256GCM", "A256GCM"]);
    assert!(check(&m).is_err());
    let key = base["jwks"]["keys"][0].clone();
    let mut m = base.clone();
    m["jwks"]["keys"] = json!([key.clone(), key.clone()]);
    assert!(check(&m).is_err());
    m["jwks"]["keys"][1]["kid"] = json!("distinct");
    assert!(check(&m).is_err());
    m["jwks"]["keys"] = json!(vec![key; 9]);
    assert!(check(&m).is_err());
    let mut m = base.clone();
    m["jwks"]["keys"].as_array_mut().unwrap().insert(
        0,
        json!({"kty":"RSA","kid":"unsupported","alg":"RSA-OAEP","d":"private"}),
    );
    assert!(check(&m).is_err());
    m["jwks"]["keys"][0].as_object_mut().unwrap().remove("d");
    assert_eq!(check(&m).unwrap().kid, "recipient");
    for field in ["kid", "alg"] {
        let mut bad = m.clone();
        bad["jwks"]["keys"][0]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            check(&bad).is_err(),
            "unsupported keys still require {field}"
        );
    }
}
#[test]
fn valid_signature_cannot_authorize_duplicate_recipient_json_members() {
    use p256::ecdsa::signature::Signer;
    let raw = serde_json::to_string(&request_key_claims(6))
        .unwrap()
        .replace(
            "\"kid\":\"recipient\"",
            "\"kid\":\"recipient\",\"kid\":\"substitute\"",
        );
    let header = B64.encode(br#"{"typ":"oauth-authz-req+jwt","alg":"ES256","kid":"key"}"#);
    let input = format!("{header}.{}", B64.encode(raw));
    let sig: Signature = verifier().sign(input.as_bytes());
    let jwt = format!("{input}.{}", B64.encode(sig.to_bytes()));
    assert!(presentation::verify_request(&jwt, &[request_key_registry()], VCT, NOW).is_err());
}
