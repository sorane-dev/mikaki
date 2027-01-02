use super::helpers::*;

#[test]
fn omitted_claims_select_no_attributes_but_preserve_type_holder_and_request_binding() {
    for format in ["dc+sd-jwt", "mso_mdoc"] {
        let mut c = set_claims(format, false);
        c["dcql_query"]["credentials"][0]
            .as_object_mut()
            .unwrap()
            .remove("claims");
        let r = x509_registry();
        let approved = presentation::verify_request(
            &x509_signed(c.clone(), reader_chain()),
            std::slice::from_ref(&r),
            VCT,
            NOW,
        )
        .unwrap();
        assert_eq!(approved.format(), format);
        assert!(approved.fields.is_empty());
        assert!(approved.retained_fields.is_empty());
        if format == "dc+sd-jwt" {
            let disclosure =
                B64.encode(serde_json::to_vec(&json!(["salt", "name", "Private Name"])).unwrap());
            let (selected, values) = presentation::select_disclosures(
                &format!("issuer.jwt.signature~{disclosure}~"),
                &approved,
            )
            .unwrap();
            assert_eq!(selected, "issuer.jwt.signature~");
            assert_eq!(values, json!({}));
            let holder = SigningKey::from_slice(&[2; 32]).unwrap();
            let vp = presentation::present(&holder, &selected, &approved, NOW).unwrap();
            assert_eq!(vp.split('~').count(), 2);
            let kb = vp.rsplit('~').next().unwrap();
            let (input, sig) = kb.rsplit_once('.').unwrap();
            holder
                .verifying_key()
                .verify(
                    input.as_bytes(),
                    &Signature::from_slice(&B64.decode(sig).unwrap()).unwrap(),
                )
                .unwrap();
            let payload: Value =
                serde_json::from_slice(&B64.decode(input.split('.').nth(1).unwrap()).unwrap())
                    .unwrap();
            assert_eq!(
                payload["sd_hash"],
                B64.encode(Sha256::digest(selected.as_bytes()))
            );
            assert_eq!(payload["nonce"], approved.nonce());
            assert_eq!(payload["aud"], approved.client_id());
        }
        for invalid in [json!([]), json!(null), json!({}), json!("all")] {
            let mut bad = c.clone();
            bad["dcql_query"]["credentials"][0]["claims"] = invalid;
            assert!(
                presentation::verify_request(
                    &x509_signed(bad, reader_chain()),
                    std::slice::from_ref(&r),
                    VCT,
                    NOW
                )
                .is_err()
            );
        }
        c["dcql_query"]["credentials"][0]["claim_sets"] = json!([["name"]]);
        assert!(
            presentation::verify_request(&x509_signed(c, reader_chain()), &[r], VCT, NOW).is_err()
        );
    }
}

#[test]
fn multiple_queries_use_only_selected_attribute_union_and_complete_encrypted_map() {
    for format in ["dc+sd-jwt", "mso_mdoc"] {
        let mut c = set_claims(format, false);
        let mut second = c["dcql_query"]["credentials"][0].clone();
        second["id"] = json!("birth");
        second["claims"] = if format == "dc+sd-jwt" {
            json!([{"path":["birthdate"]}])
        } else {
            json!([{"path":[mikaki_identity::mdoc::NAMESPACE,"birthdate"],"intent_to_retain":true}])
        };
        let mut optional = second.clone();
        optional["id"] = json!("optional_address");
        optional["claims"] = if format == "dc+sd-jwt" {
            json!([{"path":["address"]}])
        } else {
            json!([{"path":[mikaki_identity::mdoc::NAMESPACE,"address"],"intent_to_retain":true}])
        };
        let base = c["dcql_query"]["credentials"][0].clone();
        c["dcql_query"]["credentials"] = json!([base, second, optional]);
        c["dcql_query"]["credential_sets"] = json!([{"options":[["identity","birth"]]},{"options":[["birth"]]},{"options":[["optional_address"]],"required":false}]);
        let request = presentation::verify_request(
            &x509_signed(c.clone(), reader_chain()),
            &[x509_registry()],
            VCT,
            NOW,
        )
        .unwrap();
        assert_eq!(
            request.query_ids().collect::<Vec<_>>(),
            vec!["identity", "birth"]
        );
        assert_eq!(request.fields, vec!["name", "birthdate"]);
        assert!(!request.retained_fields.contains(&"address".into()));
        let response = presentation::encryption::encrypt_response(
            "vp",
            &request,
            NOW,
            p256::SecretKey::from_slice(&[8; 32]).unwrap(),
            [8; 12],
        )
        .unwrap();
        let (_, payload) = decrypt_error(&response);
        assert_eq!(
            payload["vp_token"],
            json!({"identity":["vp"],"birth":["vp"]})
        );
        let mut no_sets = c.clone();
        no_sets["dcql_query"]
            .as_object_mut()
            .unwrap()
            .remove("credential_sets");
        let all = presentation::verify_request(
            &x509_signed(no_sets, reader_chain()),
            &[x509_registry()],
            VCT,
            NOW,
        )
        .unwrap();
        assert!(all.fields.contains(&"address".into()));
        assert_eq!(all.query_ids().count(), 3);
        // No aggregate response may silently omit a query to fit the encryption bound.
        assert!(
            presentation::encryption::encrypt_response(
                &"x".repeat(40000),
                &request,
                NOW,
                p256::SecretKey::from_slice(&[8; 32]).unwrap(),
                [8; 12]
            )
            .is_err()
        );
    }
    let mut c = set_claims("dc+sd-jwt", true);
    let mut m = set_claims("mso_mdoc", false)["dcql_query"]["credentials"][0].clone();
    m["id"] = json!("mdoc");
    c["dcql_query"]["credentials"] = json!([c["dcql_query"]["credentials"][0], m]);
    c["dcql_query"]
        .as_object_mut()
        .unwrap()
        .remove("credential_sets");
    assert_eq!(
        presentation::verify_request(
            &x509_signed(c, reader_chain()),
            &[x509_registry()],
            VCT,
            NOW
        )
        .err(),
        Some("mixed_presentation_formats_unsupported")
    );
}

#[test]
fn inventory_retrieval_preserves_authentication_nonce_and_one_use_guards() {
    use presentation::retrieval::{Method, RequestRetrieval};
    for case in 0..5 {
        let r = x509_registry();
        let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
        let mut c = set_claims("dc+sd-jwt", false);
        c["wallet_nonce"] = json!(ctx.form().unwrap()[1].1);
        match case {
            1 => c["wallet_nonce"] = json!("substitution"),
            2 => c["client_id"] = json!("x509_hash:substituted"),
            3 => c["response_uri"] = json!("https://other.example/response"),
            _ => {}
        }
        let mut jwt = x509_signed(c, reader_chain());
        if case == 4 {
            let n = jwt.rfind('.').unwrap() + 1;
            jwt.replace_range(n..n + 1, if &jwt[n..n + 1] == "A" { "B" } else { "A" });
        }
        let result = ctx.verify_inventory(&jwt, std::slice::from_ref(&r), VCT, NOW);
        assert_eq!(result.is_ok(), case == 0);
        assert!(ctx.verify_inventory(&jwt, &[r], VCT, NOW).is_err());
    }
}

#[test]
fn inventory_evaluation_keeps_bound_protocol_errors_and_one_use_authentication() {
    use presentation::retrieval::{InventoryOutcome, Method, RequestRetrieval};
    for case in 0..7 {
        let r = x509_registry();
        let mut ctx = RequestRetrieval::new(&r, Method::Post, NOW, [9; 32]).unwrap();
        let mut c = x509_claims();
        c["wallet_nonce"] = json!(ctx.form().unwrap()[1].1);
        match case {
            0 => {
                let mut second = c["dcql_query"]["credentials"][0].clone();
                second["id"] = json!("mdoc");
                second["format"] = json!("mso_mdoc");
                second["meta"] = json!({"doctype_value":mikaki_identity::mdoc::DOCTYPE});
                second["claims"] = json!([{"path":[mikaki_identity::mdoc::NAMESPACE,"birthdate"]}]);
                c["dcql_query"]["credentials"]
                    .as_array_mut()
                    .unwrap()
                    .push(second);
                c["client_metadata"]["vp_formats_supported"]["mso_mdoc"] =
                    json!({"issuerauth_alg_values":[-7],"deviceauth_alg_values":[-7]});
            }
            1 => {
                c.as_object_mut().unwrap().remove("nonce");
            }
            2 => c["dcql_query"]["credentials"][0]["meta"] = json!({"vct_values":["urn:missing"]}),
            3 => {
                c["transaction_data"] = json!([B64.encode(
                    serde_json::to_vec(&json!({"type":"unknown","credential_ids":["identity"]}))
                        .unwrap()
                )])
            }
            4 => c["client_id"] = json!("x509_hash:substituted"),
            5 => c["wallet_nonce"] = json!("substituted"),
            _ => {}
        }
        let mut jwt = x509_signed(c, reader_chain());
        if case == 6 {
            let n = jwt.rfind('.').unwrap() + 1;
            jwt.replace_range(n..n + 1, if &jwt[n..n + 1] == "A" { "B" } else { "A" });
        }
        let result = ctx.evaluate_inventory(&jwt, std::slice::from_ref(&r), VCT, NOW);
        match (case, result) {
            (0, Ok(InventoryOutcome::Approved(_))) => {}
            (1, Ok(InventoryOutcome::Error(error))) => assert_eq!(error.code(), "invalid_request"),
            (2, Ok(InventoryOutcome::Error(error))) => assert_eq!(error.code(), "access_denied"),
            (3, Ok(InventoryOutcome::Error(error))) => {
                assert_eq!(error.code(), "invalid_transaction_data")
            }
            (4..=6, Err(_)) => {}
            _ => panic!("unexpected inventory evaluation for case {case}"),
        }
        assert!(ctx.evaluate_inventory(&jwt, &[r], VCT, NOW).is_err());
    }
}
#[test]
fn authenticated_inventory_can_compile_the_original_single_receipt_union_without_retrieval_reuse() {
    let mut c = x509_claims();
    let mut second = c["dcql_query"]["credentials"][0].clone();
    second["id"] = json!("birth");
    second["claims"] = json!([{"path":["birthdate"]}]);
    c["dcql_query"]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(second);
    let jwt = x509_signed(c, reader_chain());
    let request = presentation::inventory::verify_request(&jwt, &[x509_registry()], VCT, NOW)
        .unwrap()
        .into_single()
        .unwrap();
    assert_eq!(request.fields, ["name", "birthdate"]);
    assert_eq!(
        request.query_ids().collect::<Vec<_>>(),
        ["identity", "birth"]
    );
    assert_eq!(
        request.request_hash,
        B64.encode(Sha256::digest(jwt.as_bytes()))
    );
    assert!(request.response_encryption().is_some());
}
