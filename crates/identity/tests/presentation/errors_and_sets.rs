use super::helpers::*;

#[test]
fn authenticated_errors_are_credential_free_encrypted_bound_and_one_use() {
    use presentation::{
        error_response::Outcome,
        retrieval::{Method, RequestRetrieval},
    };
    for method in [Method::Get, Method::Post] {
        for case in 0..3 {
            let r = x509_registry();
            let mut ctx = RequestRetrieval::new(&r, method, NOW, [9; 32]).unwrap();
            let mut c = x509_claims();
            if method == Method::Post {
                c["wallet_nonce"] = json!(ctx.form().unwrap()[1].1);
            }
            if case == 0 {
                c.as_object_mut().unwrap().remove("nonce");
            }
            if case == 1 {
                c["redirect_uri"] = json!("https://attacker.example/never-contact");
            }
            if case == 2 {
                c["transaction_data"] = json!(["unsupported"]);
                c.as_object_mut().unwrap().remove("state");
            }
            let compact = x509_signed(c, reader_chain());
            let Outcome::Error(error) = ctx
                .evaluate(&compact, std::slice::from_ref(&r), VCT, NOW)
                .unwrap()
            else {
                panic!("approved invalid request")
            };
            assert_eq!(error.response_uri(), r.response_uri);
            let code = if case == 2 {
                "invalid_transaction_data"
            } else {
                "invalid_request"
            };
            assert_eq!(error.code(), code);
            assert_eq!(error.expires_at(), NOW + 120);
            assert_eq!(
                ctx.evaluate(&compact, &[r], VCT, NOW).err(),
                Some("request_consumed")
            );
            assert!(ctx.form().is_err());
            let encrypted = error
                .encrypt(NOW, p256::SecretKey::from_slice(&[8; 32]).unwrap(), [8; 12])
                .unwrap();
            let (header, payload) = decrypt_error(&encrypted);
            assert!(header.get("apu").is_none());
            assert_eq!(
                header.get("apv").cloned(),
                if case == 0 {
                    None
                } else {
                    Some(json!(B64.encode("N".repeat(43))))
                }
            );
            assert_eq!(
                payload,
                if case == 2 {
                    json!({"error":code})
                } else {
                    json!({"error":code,"state":"S".repeat(43)})
                }
            );
        }
    }
}
#[test]
fn error_routing_never_uses_unauthenticated_or_unbound_request_data() {
    use presentation::retrieval::{Method, RequestRetrieval};
    for case in 0..16 {
        let mut r = x509_registry();
        let mut c = x509_claims();
        c.as_object_mut().unwrap().remove("nonce");
        let mut at = NOW;
        match case {
            0 => c["client_id"] = json!("x509_hash:other"),
            1 => c["response_uri"] = json!("https://attacker.example/response"),
            2 => c["aud"] = json!("wrong"),
            3 => c["response_type"] = json!("code"),
            4 => c["response_mode"] = json!("direct_post"),
            5 => c["exp"] = json!(NOW),
            6 => c["nbf"] = json!(NOW + 1),
            7 => c["wallet_nonce"] = json!("unsolicited"),
            8 => c["state"] = json!(null),
            9 => c["client_metadata"]["jwks"]["keys"][0]["d"] = json!("private"),
            10 => {
                c["client_metadata"] = request_key_claims(5)["client_metadata"].clone();
            }
            11 => {
                c.as_object_mut().unwrap().remove("client_metadata");
            }
            12 => r.certificate_trust = None,
            13 => {
                r.jwk =
                    PublicJwk::from_key(SigningKey::from_slice(&[7; 32]).unwrap().verifying_key())
            }
            14 => at = NOW + 120,
            15 => c["nonce"] = json!(null),
            _ => unreachable!(),
        }
        let mut ctx = RequestRetrieval::new(&x509_registry(), Method::Get, NOW, [9; 32]).unwrap();
        assert!(
            ctx.evaluate(&x509_signed(c, reader_chain()), &[r], VCT, at)
                .is_err(),
            "case {case}"
        );
    }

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
        c.as_object_mut().unwrap().remove("nonce");
        let chain = json!([
            STANDARD.encode(reader_certificate(leaf)),
            STANDARD.encode(reader_certificate("intermediate"))
        ]);
        let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
        assert!(
            ctx.evaluate(&x509_signed(c, chain), &[r], VCT, NOW)
                .is_err(),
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
    let mut c = x509_claims();
    c.as_object_mut().unwrap().remove("nonce");
    let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
    assert!(
        ctx.evaluate(&x509_signed(c.clone(), reader_chain()), &[r], VCT, NOW)
            .is_err()
    );
    use p256::ecdsa::signature::Signer;
    let raw = serde_json::to_string(&c).unwrap().replace(
        "\"kid\":\"recipient\"",
        "\"kid\":\"recipient\",\"kid\":\"other\"",
    );
    let header = B64.encode(
        serde_json::to_vec(
            &json!({"typ":"oauth-authz-req+jwt","alg":"ES256","x5c":reader_chain()}),
        )
        .unwrap(),
    );
    let input = format!("{header}.{}", B64.encode(raw));
    let sig: Signature = verifier().sign(input.as_bytes());
    let jwt = format!("{input}.{}", B64.encode(sig.to_bytes()));
    let r = x509_registry();
    let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
    assert!(ctx.evaluate(&jwt, &[r], VCT, NOW).is_err());
    let r = x509_registry();
    let mut c = x509_claims();
    c.as_object_mut().unwrap().remove("nonce");
    let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
    assert!(
        ctx.evaluate(
            &x509_signed(c.clone(), reader_chain()),
            std::slice::from_ref(&r),
            VCT,
            NOW
        )
        .is_err()
    );
    let mut ctx = RequestRetrieval::new(&x509_registry(), Method::Get, NOW, [9; 32]).unwrap();
    let jwt = x509_signed(c.clone(), reader_chain());
    let (input, _) = jwt.rsplit_once('.').unwrap();
    let bad = format!("{input}.{}", B64.encode([0; 64]));
    assert!(
        ctx.evaluate(&bad, std::slice::from_ref(&r), VCT, NOW)
            .is_err()
    );
    let mut ctx = RequestRetrieval::new(&x509_registry(), Method::Get, NOW, [9; 32]).unwrap();
    let mut chain = reader_chain();
    chain[0] = chain[1].clone();
    assert!(
        ctx.evaluate(
            &x509_signed(c.clone(), chain),
            std::slice::from_ref(&r),
            VCT,
            NOW
        )
        .is_err()
    );
    let mut ctx = RequestRetrieval::new(&x509_registry(), Method::Get, NOW, [9; 32]).unwrap();
    let presentation::error_response::Outcome::Error(error) = ctx
        .evaluate(&x509_signed(c, reader_chain()), &[r], VCT, NOW)
        .unwrap()
    else {
        panic!("approved")
    };
    assert_eq!(
        error
            .encrypt(
                NOW + 120,
                p256::SecretKey::from_slice(&[8; 32]).unwrap(),
                [8; 12]
            )
            .err(),
        Some("request_expired")
    );
}

#[test]
fn credential_sets_omit_optional_nonmatching_types_and_never_send_partial_required_results() {
    use presentation::{
        error_response::Outcome,
        retrieval::{Method, RequestRetrieval},
    };
    for format in ["dc+sd-jwt", "mso_mdoc"] {
        for method in [Method::Get, Method::Post] {
            for required in [false, true] {
                let r = x509_registry();
                let mut ctx = RequestRetrieval::new(&r, method, NOW, [9; 32]).unwrap();
                let mut c = set_claims(format, required);
                if method == Method::Post {
                    c["wallet_nonce"] = json!(ctx.form().unwrap()[1].1);
                }
                match ctx
                    .evaluate(&x509_signed(c, reader_chain()), &[r], VCT, NOW)
                    .unwrap()
                {
                    Outcome::Approved(request) => {
                        assert!(!required);
                        assert_eq!(request.query_id(), "identity");
                        assert_eq!(request.format(), format);
                        assert_eq!(
                            presentation::response_body("vp", &request),
                            json!({"identity":["vp"]})
                        );
                        assert_eq!(
                            request.retained_fields,
                            if format == "mso_mdoc" {
                                vec!["name".to_string()]
                            } else {
                                vec![]
                            }
                        );
                    }
                    Outcome::Error(error) => {
                        assert!(required);
                        assert_eq!(error.code(), "access_denied");
                        let (_, payload) = decrypt_error(
                            &error
                                .encrypt(
                                    NOW,
                                    p256::SecretKey::from_slice(&[8; 32]).unwrap(),
                                    [8; 12],
                                )
                                .unwrap(),
                        );
                        assert_eq!(
                            payload,
                            json!({"error":"access_denied","state":"S".repeat(43)})
                        );
                    }
                }
            }
        }
    }
}
#[test]
fn credential_set_alternatives_choose_only_one_satisfying_signed_id() {
    let mut c = set_claims("dc+sd-jwt", true);
    // An unavailable first alternative must not prevent choosing the available one.
    c["dcql_query"]["credential_sets"] =
        json!([{"options":[["missing"],["identity"]]}, {"options":[["identity"]]}]);
    c["dcql_query"]["credentials"][0]["meta"]["vct_values"] = json!(["urn:example:other", VCT]);
    c["dcql_query"]["credentials"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let r = x509_registry();
    let q = presentation::verify_request(
        &x509_signed(c.clone(), reader_chain()),
        std::slice::from_ref(&r),
        VCT,
        NOW,
    )
    .unwrap();
    assert_eq!(q.query_id(), "identity");
    c["dcql_query"]["credentials"][1]["id"] = json!("signed_alternative");
    c["dcql_query"]["credential_sets"] = json!([{"options":[["signed_alternative"]]}]);
    let q = presentation::verify_request(&x509_signed(c, reader_chain()), &[r], VCT, NOW).unwrap();
    assert_eq!(
        presentation::response_body("vp", &q),
        json!({"signed_alternative":["vp"]})
    );
}
#[test]
fn malformed_and_unsupported_sets_cannot_be_reclassified_as_access_denied() {
    use presentation::retrieval::{Method, RequestRetrieval};
    for case in 0..18 {
        let mut c = set_claims("dc+sd-jwt", true);
        match case {
            0 => c["dcql_query"]["credential_sets"][0]["options"] = json!([["unknown_id"]]),
            1 => {
                c["dcql_query"]["credential_sets"][0]["options"] = json!([["identity", "identity"]])
            }
            2 => c["dcql_query"]["credential_sets"][0]["options"] = json!([]),
            3 => c["dcql_query"]["credential_sets"][0]["options"] = json!([[]]),
            4 => c["dcql_query"]["credential_sets"][0]["required"] = json!(null),
            5 => c["dcql_query"]["credential_sets"] = json!(null),
            6 => c["dcql_query"]["credential_sets"] = json!([]),
            7 => c["dcql_query"]["credentials"][1]["id"] = json!("identity"),
            8 => c["dcql_query"]["credentials"][1]["format"] = json!("unknown_format"),
            9 => c["dcql_query"]["credentials"][1]["claims"][0]["path"] = json!([]),
            10 => c["dcql_query"]["credentials"][1]["claims"][0]["values"] = json!([true]),
            11 => c["dcql_query"]["credentials"][1]["claim_sets"] = json!([["claim"]]),
            12 => c["dcql_query"]["credentials"][1]["meta"]["vct_values"] = json!(null),
            13 => c["dcql_query"]["credentials"][1]["meta"]["vct_values"] = json!([]),
            14 => c["scope"] = json!("unsupported"),
            15 => {
                c["dcql_query"]["credential_sets"][0]["options"] = json!(vec![vec!["identity"]; 9])
            }
            16 => {
                c["dcql_query"]["credential_sets"] =
                    json!(vec![json!({"options":[["identity"]]}); 9])
            }
            17 => c["dcql_query"]["credentials"] = json!([]),
            _ => unreachable!(),
        }
        let r = x509_registry();
        let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
        assert!(
            ctx.evaluate(&x509_signed(c, reader_chain()), &[r], VCT, NOW)
                .is_err(),
            "case {case}"
        );
    }
    for case in 0..4 {
        let r = x509_registry();
        let mut c = set_claims("dc+sd-jwt", true);
        let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
        c["wallet_nonce"] = json!(ctx.form().unwrap()[1].1);
        if case == 0 {
            c["client_id"] = json!("x509_hash:other");
        }
        if case == 1 {
            c["wallet_nonce"] = json!("substitution");
        }
        if case == 2 {
            c["response_uri"] = json!("https://attacker.example");
        }
        let jwt = x509_signed(c, reader_chain());
        let jwt = if case == 3 {
            let (input, _) = jwt.rsplit_once('.').unwrap();
            format!("{input}.{}", B64.encode([0; 64]))
        } else {
            jwt
        };
        assert!(
            ctx.evaluate(&jwt, &[r], VCT, NOW).is_err(),
            "unauthenticated denial case {case}"
        );
    }
    // Without sets every query is required; never return a partial presentation.
    let r = x509_registry();
    let mut c = set_claims("dc+sd-jwt", false);
    c["dcql_query"]
        .as_object_mut()
        .unwrap()
        .remove("credential_sets");
    let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
    let presentation::error_response::Outcome::Error(error) = ctx
        .evaluate(&x509_signed(c, reader_chain()), &[r], VCT, NOW)
        .unwrap()
    else {
        panic!("partial approval")
    };
    assert_eq!(error.code(), "access_denied");
    let r = x509_registry();
    let mut c = set_claims("dc+sd-jwt", false);
    c["dcql_query"]["credentials"][1] = c["dcql_query"]["credentials"][0].clone();
    c["dcql_query"]["credentials"][1]["id"] = json!("second");
    c["dcql_query"]["credential_sets"] = json!([{"options":[["identity","second"]]}]);
    let mut ctx = RequestRetrieval::new(&r, Method::Get, NOW, [9; 32]).unwrap();
    let presentation::error_response::Outcome::Approved(request) = ctx
        .evaluate(&x509_signed(c, reader_chain()), &[r], VCT, NOW)
        .unwrap()
    else {
        panic!("rejected complete request")
    };
    assert_eq!(
        presentation::response_body("vp", &request),
        json!({"identity":["vp"],"second":["vp"]})
    );
}
