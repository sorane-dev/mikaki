use mikaki_identity::{
    card::{CardPreview, DocumentType},
    evidence::{TrustedKey, VerifiedDocument},
    verified_claims::{
        Error, MAX_REQUEST_BYTES, PassportProjection, TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1,
        VerifiedClaimName, VerifiedClaimsRequest, VerifiedIdentitySource, format_rfc3339_utc,
        linked_passport_document_from_projection, validate_link_completion_url,
    },
};
use serde_json::{Value, json};

const NOW: u64 = 1_798_718_400; // 2026-12-31T12:00:00Z
const KEY_ID: &str = "jp-card-test-key-1";

fn trusted_key(document_type: DocumentType) -> TrustedKey {
    TrustedKey {
        id: KEY_ID.into(),
        document_type,
        n: "test-modulus".into(),
        e: "AQAB".into(),
        subject_key_identifier: None,
        not_before: NOW - 86_400,
        not_after: NOW + 86_400 * 30,
    }
}

fn card_doc(
    document_type: DocumentType,
    birth_date: &str,
    expiry: Option<&str>,
) -> VerifiedDocument {
    VerifiedDocument {
        attributes: CardPreview {
            name: "Taro Mikaki".into(),
            address: "1-2-3 Chiyoda, Tokyo".into(),
            birth_date: birth_date.into(),
            gender: "1".into(),
            verification: "issuer_signed_static_data".into(),
            document_type,
            expiry_date: expiry.map(Into::into),
            backend_verifiable: true,
            nationality: None,
        },
        trusted_key_id: KEY_ID.into(),
        verified_at: NOW - 60,
        assurance: "issuer_signed_static_data".into(),
        attributes_source: "input_support_ef".into(),
        checked_data_groups: None,
        evidence_valid_until: None,
    }
}

fn parse(v: Value) -> VerifiedClaimsRequest {
    VerifiedClaimsRequest::parse(&serde_json::to_vec(&v).unwrap()).unwrap()
}

fn request_for(claims: Value) -> Value {
    json!({
        "userinfo": {
            "verified_claims": {
                "verification": {
                    "trust_framework": { "value": TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1 }
                },
                "claims": claims
            }
        }
    })
}

fn all_card_consent() -> Vec<VerifiedClaimName> {
    vec![
        VerifiedClaimName::Name,
        VerifiedClaimName::Address,
        VerifiedClaimName::Birthdate,
        VerifiedClaimName::Gender,
        VerifiedClaimName::DocumentExpiryDate,
        VerifiedClaimName::AgeOver18,
        VerifiedClaimName::AgeOver20,
    ]
}

#[test]
fn my_number_and_driving_license_full_oid4ida_projection() {
    for (doc_type, expected_oid4ida_type) in [
        (DocumentType::MyNumberCard, "idcard"),
        (DocumentType::DrivingLicense, "driving_permit"),
    ] {
        let doc = card_doc(doc_type, "2008-12-31", Some("2030-12-31"));
        let source =
            VerifiedIdentitySource::from_card_document(&doc, &[trusted_key(doc_type)], NOW)
                .unwrap();
        assert_eq!(source.document_type(), doc_type);
        assert_eq!(source.available_claims().len(), 7);

        let req = parse(request_for(json!({
            "name": null,
            "address": null,
            "birthdate": null,
            "gender": null,
            "document_expiry_date": null,
            "age_over_18": null,
            "age_over_20": null,
        })));
        let resp = req.project(&source, &all_card_consent(), NOW).unwrap();
        let userinfo = resp.into_userinfo_object("subject-1");

        assert_eq!(userinfo["sub"], "subject-1");
        assert_eq!(
            userinfo["verified_claims"]["verification"]["trust_framework"],
            TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1
        );
        assert_eq!(
            userinfo["verified_claims"]["verification"]["time"],
            "2026-12-31T11:59:00Z"
        );
        let ev = &userinfo["verified_claims"]["verification"]["evidence"][0];
        assert_eq!(ev["type"], "document");
        assert_eq!(ev["validation_method"]["type"], "crypt");
        assert_eq!(ev["document_details"]["type"], expected_oid4ida_type);
        assert_eq!(ev["document_details"]["date_of_expiry"], "2030-12-31");
        assert_eq!(
            ev["mikaki_assurance"]["method"],
            "passive_authentication_static_data"
        );
        assert_eq!(ev["mikaki_assurance"]["live_possession_verified"], false);
        assert_eq!(ev["mikaki_assurance"]["face_matching_verified"], false);
        assert_eq!(ev["mikaki_assurance"]["government_ekyc"], false);
        assert!(ev["mikaki_assurance"].get("checked_data_groups").is_none());

        assert_eq!(
            userinfo["verified_claims"]["claims"],
            json!({
                "name": "Taro Mikaki",
                "address": { "formatted": "1-2-3 Chiyoda, Tokyo" },
                "birthdate": "2008-12-31",
                "gender": "1",
                "document_expiry_date": "2030-12-31",
                "age_over_18": true,
                "age_over_20": false,
            })
        );
    }
}

#[test]
fn consent_isolation_and_no_partial_claims() {
    let doc = card_doc(DocumentType::MyNumberCard, "2000-01-01", Some("2030-12-31"));
    let source = VerifiedIdentitySource::from_card_document(
        &doc,
        &[trusted_key(DocumentType::MyNumberCard)],
        NOW,
    )
    .unwrap();

    let age18_req = parse(request_for(json!({ "age_over_18": null })));
    assert_eq!(
        age18_req.project(&source, &[VerifiedClaimName::Birthdate], NOW),
        Err(Error::ConsentRequired)
    );
    assert_eq!(
        age18_req.project(&source, &[VerifiedClaimName::AgeOver20], NOW),
        Err(Error::ConsentRequired)
    );

    let birthdate_req = parse(request_for(json!({ "birthdate": null })));
    assert_eq!(
        birthdate_req.project(&source, &[VerifiedClaimName::AgeOver18], NOW),
        Err(Error::ConsentRequired)
    );

    // Multi-claim request missing one consent must fail completely with no partial output.
    let multi_req = parse(request_for(json!({ "name": null, "address": null })));
    assert_eq!(
        multi_req.project(&source, &[VerifiedClaimName::Name], NOW),
        Err(Error::ConsentRequired)
    );
}

#[test]
fn negative_request_parsing_controls() {
    let cases = [
        // Reject id_token claims target.
        json!({ "id_token": { "verified_claims": { "verification": { "trust_framework": null }, "claims": { "name": null } } } }),
        // Reject unknown claim names and ASC syntax.
        request_for(json!({ "unknown_claim": null })),
        request_for(json!({ ":age_over_18": null })),
        // Reject empty claims.
        request_for(json!({})),
        // Reject value constraint on non-boolean/non-age claims.
        request_for(json!({ "birthdate": { "value": true } })),
        request_for(json!({ "name": { "value": true } })),
        request_for(json!({ "address": { "value": false } })),
        // Reject non-boolean essential/value.
        request_for(json!({ "age_over_18": { "essential": "true" } })),
        request_for(json!({ "age_over_18": { "value": "true" } })),
        request_for(json!({ "age_over_18": { "value": null } })),
        // Reject unknown nested fields.
        json!({ "userinfo": { "verified_claims": { "verification": { "trust_framework": null, "extra": 1 }, "claims": { "name": null } } } }),
        json!({ "userinfo": { "verified_claims": { "verification": { "trust_framework": null, "time": { "max_age": 0 } }, "claims": { "name": null } } } }),
        json!({ "userinfo": { "verified_claims": { "verification": { "trust_framework": null, "evidence": [{ "type": { "value": "electronic_record" } }] }, "claims": { "name": null } } } }),
        json!({ "userinfo": { "verified_claims": { "verification": { "trust_framework": null, "evidence": [] }, "claims": { "name": null } } } }),
    ];
    for case in cases {
        assert_eq!(
            VerifiedClaimsRequest::parse(&serde_json::to_vec(&case).unwrap()),
            Err(Error::InvalidRequest),
            "expected InvalidRequest for {case}"
        );
    }

    // Wrong trust framework.
    let bad_tf = json!({
        "userinfo": {
            "verified_claims": {
                "verification": { "trust_framework": { "value": "de_aml" } },
                "claims": { "name": null }
            }
        }
    });
    assert_eq!(
        VerifiedClaimsRequest::parse(&serde_json::to_vec(&bad_tf).unwrap()),
        Err(Error::UnsupportedTrustFramework)
    );

    // values array containing our framework succeeds; without it fails.
    let ok_values = json!({
        "userinfo": {
            "verified_claims": {
                "verification": { "trust_framework": { "values": ["other", TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1] } },
                "claims": { "name": null }
            }
        }
    });
    assert!(VerifiedClaimsRequest::parse(&serde_json::to_vec(&ok_values).unwrap()).is_ok());

    let bad_values = json!({
        "userinfo": {
            "verified_claims": {
                "verification": { "trust_framework": { "values": ["other"] } },
                "claims": { "name": null }
            }
        }
    });
    assert_eq!(
        VerifiedClaimsRequest::parse(&serde_json::to_vec(&bad_values).unwrap()),
        Err(Error::UnsupportedTrustFramework)
    );

    // Oversized request.
    let oversized = vec![b' '; MAX_REQUEST_BYTES + 1];
    assert_eq!(
        VerifiedClaimsRequest::parse(&oversized),
        Err(Error::InvalidRequest)
    );
}

#[test]
fn freshness_expiry_trust_key_and_value_constraint_failures() {
    let doc = card_doc(DocumentType::MyNumberCard, "2008-12-31", Some("2027-01-10"));

    // Expired TrustedKey.
    let mut expired_key = trusted_key(DocumentType::MyNumberCard);
    expired_key.not_after = NOW;
    assert_eq!(
        VerifiedIdentitySource::from_card_document(&doc, &[expired_key], NOW),
        Err(Error::EvidenceExpired)
    );

    // Unmatched TrustedKey ID and mismatched DocumentType.
    let mut wrong_id = trusted_key(DocumentType::MyNumberCard);
    wrong_id.id = "other-key".into();
    assert_eq!(
        VerifiedIdentitySource::from_card_document(&doc, &[wrong_id], NOW),
        Err(Error::InvalidEvidence)
    );
    assert_eq!(
        VerifiedIdentitySource::from_card_document(
            &doc,
            &[trusted_key(DocumentType::DrivingLicense)],
            NOW
        ),
        Err(Error::InvalidEvidence)
    );

    // Future verified_at > now.
    let mut future_doc = card_doc(DocumentType::MyNumberCard, "2008-12-31", Some("2027-01-10"));
    future_doc.verified_at = NOW + 1;
    assert_eq!(
        VerifiedIdentitySource::from_card_document(
            &future_doc,
            &[trusted_key(DocumentType::MyNumberCard)],
            NOW
        ),
        Err(Error::InvalidEvidence)
    );

    // Expired document_expiry_date.
    let expired_doc = card_doc(DocumentType::MyNumberCard, "2008-12-31", Some("2026-12-30"));
    assert_eq!(
        VerifiedIdentitySource::from_card_document(
            &expired_doc,
            &[trusted_key(DocumentType::MyNumberCard)],
            NOW
        ),
        Err(Error::EvidenceExpired)
    );

    // Valid source, then max_age exceeded and evidence_valid_until passed at projection.
    let source = VerifiedIdentitySource::from_card_document(
        &doc,
        &[trusted_key(DocumentType::MyNumberCard)],
        NOW,
    )
    .unwrap();
    let max_age_req = parse(json!({
        "userinfo": {
            "verified_claims": {
                "verification": {
                    "trust_framework": null,
                    "time": { "max_age": 30 }
                },
                "claims": { "name": null }
            }
        }
    }));
    assert_eq!(
        max_age_req.project(&source, &[VerifiedClaimName::Name], NOW),
        Err(Error::EvidenceExpired)
    );

    // Unmatched age_over_20 value constraint (subject is 18 today) fails closed.
    let age20_true = parse(request_for(json!({ "age_over_20": { "value": true } })));
    assert_eq!(
        age20_true.project(&source, &[VerifiedClaimName::AgeOver20], NOW),
        Err(Error::ClaimUnavailable)
    );
    let age20_false = parse(request_for(json!({ "age_over_20": { "value": false } })));
    assert_eq!(
        age20_false
            .project(&source, &[VerifiedClaimName::AgeOver20], NOW)
            .unwrap()
            .verified_claims()["claims"],
        json!({ "age_over_20": false })
    );
}

#[test]
fn output_excludes_sensitive_card_fields_and_formats_rfc3339_boundaries() {
    let doc = card_doc(DocumentType::MyNumberCard, "2000-05-01", Some("2030-05-01"));
    let source = VerifiedIdentitySource::from_card_document(
        &doc,
        &[trusted_key(DocumentType::MyNumberCard)],
        NOW,
    )
    .unwrap();
    let req = parse(request_for(json!({ "name": null, "age_over_18": null })));
    let json_text = req
        .project(
            &source,
            &[VerifiedClaimName::Name, VerifiedClaimName::AgeOver18],
            NOW,
        )
        .unwrap()
        .into_userinfo_object("sub-1")
        .to_string();

    for forbidden in [
        "DF31",
        "df31",
        "personal_number",
        "document_number",
        "photo",
        "signature",
        "address",
        "birthdate",
        "domicile",
        "raw",
        "VAULT_SELF_ASSERTED",
    ] {
        assert!(!json_text.contains(forbidden), "leaked {forbidden}");
    }

    assert_eq!(format_rfc3339_utc(0).unwrap(), "1970-01-01T00:00:00Z");
    assert_eq!(
        format_rfc3339_utc(1_709_251_199).unwrap(),
        "2024-02-29T23:59:59Z"
    );
    assert_eq!(format_rfc3339_utc(NOW).unwrap(), "2026-12-31T12:00:00Z");
}

fn passport_projection(
    birth_date_full: Option<&str>,
    full_name_dg11: Option<&str>,
) -> PassportProjection {
    PassportProjection {
        name_mrz: "MIKAKI TARO".into(),
        issuing_state: "JPN".into(),
        nationality: "JPN".into(),
        birth_date_mrz: "080101".into(),
        expiry_date_mrz: "350101".into(),
        sex_mrz: "M".into(),
        birth_date_full: birth_date_full.map(Into::into),
        full_name_dg11: full_name_dg11.map(Into::into),
    }
}

#[test]
fn linked_passport_dg1_only_projects_mrz_claims_and_rejects_century_inference() {
    let fp = "passport-policy-fp-1";
    let doc = linked_passport_document_from_projection(
        &passport_projection(None, None),
        fp,
        NOW - 30,
        NOW + 3_600,
    )
    .unwrap();
    assert_eq!(doc.attributes.birth_date, "");
    assert_eq!(doc.attributes.address, "");
    assert_eq!(doc.attributes.expiry_date, None);
    assert_eq!(doc.attributes.nationality.as_deref(), Some("JPN"));
    assert_eq!(doc.attributes_source, "passport_dg1");
    assert_eq!(doc.checked_data_groups.as_deref(), Some(&[1][..]));

    let source = VerifiedIdentitySource::from_linked_passport(&doc, fp, NOW + 7_200, NOW).unwrap();
    assert_eq!(source.document_type(), DocumentType::Passport);
    assert_eq!(source.evidence_valid_until(), NOW + 3_600);
    assert_eq!(
        source.available_claims(),
        vec![
            VerifiedClaimName::Name,
            VerifiedClaimName::Gender,
            VerifiedClaimName::Nationality,
        ]
    );

    let req = parse(request_for(json!({
        "name": null,
        "nationality": null,
        "gender": null,
    })));
    let vc = req
        .project(
            &source,
            &[
                VerifiedClaimName::Name,
                VerifiedClaimName::Nationality,
                VerifiedClaimName::Gender,
            ],
            NOW,
        )
        .unwrap()
        .verified_claims()
        .clone();
    assert_eq!(vc["claims"]["name"], "MIKAKI TARO");
    assert_eq!(vc["claims"]["nationality"], "JPN");
    assert_eq!(vc["claims"]["gender"], "M");
    let ev = &vc["verification"]["evidence"][0];
    assert_eq!(ev["document_details"]["type"], "passport");
    assert!(ev["document_details"].get("date_of_expiry").is_none());
    assert_eq!(ev["mikaki_assurance"]["checked_data_groups"], json!([1]));
    assert_eq!(ev["mikaki_assurance"]["live_possession_verified"], false);

    for unavailable in [
        VerifiedClaimName::AgeOver18,
        VerifiedClaimName::AgeOver20,
        VerifiedClaimName::Birthdate,
        VerifiedClaimName::Address,
        VerifiedClaimName::DocumentExpiryDate,
    ] {
        let req = parse(request_for(json!({ unavailable.as_str(): null })));
        assert_eq!(
            req.project(&source, &[unavailable], NOW),
            Err(Error::ClaimUnavailable),
            "expected ClaimUnavailable for {unavailable:?}"
        );
    }
}

#[test]
fn linked_passport_dg1_dg11_prefers_dg11_and_allows_age_predicates() {
    let fp = "passport-policy-fp-2";
    let doc = linked_passport_document_from_projection(
        &passport_projection(Some("2008-01-01"), Some("MIKAKI TARO DG11")),
        fp,
        NOW - 30,
        NOW + 3_600,
    )
    .unwrap();
    assert_eq!(doc.attributes_source, "passport_dg1_dg11");
    assert_eq!(doc.checked_data_groups.as_deref(), Some(&[1, 11][..]));

    let source = VerifiedIdentitySource::from_linked_passport(&doc, fp, NOW + 1_800, NOW).unwrap();
    assert_eq!(source.evidence_valid_until(), NOW + 1_800);

    let req = parse(request_for(json!({
        "name": null,
        "nationality": null,
        "age_over_18": null,
        "age_over_20": null,
        "birthdate": null,
    })));
    let vc = req
        .project(
            &source,
            &[
                VerifiedClaimName::Name,
                VerifiedClaimName::Nationality,
                VerifiedClaimName::AgeOver18,
                VerifiedClaimName::AgeOver20,
                VerifiedClaimName::Birthdate,
            ],
            NOW,
        )
        .unwrap()
        .verified_claims()
        .clone();
    assert_eq!(vc["claims"]["name"], "MIKAKI TARO DG11");
    assert_eq!(vc["claims"]["nationality"], "JPN");
    assert_eq!(vc["claims"]["age_over_18"], true);
    assert_eq!(vc["claims"]["age_over_20"], false);
    assert_eq!(vc["claims"]["birthdate"], "2008-01-01");
    assert_eq!(
        vc["verification"]["evidence"][0]["mikaki_assurance"]["checked_data_groups"],
        json!([1, 11])
    );

    for unavailable in [
        VerifiedClaimName::Address,
        VerifiedClaimName::DocumentExpiryDate,
    ] {
        let req = parse(request_for(json!({ unavailable.as_str(): null })));
        assert_eq!(
            req.project(&source, &[unavailable], NOW),
            Err(Error::ClaimUnavailable)
        );
    }
}

#[test]
fn linked_passport_fails_closed_on_policy_expiry_and_tampering() {
    let fp = "passport-policy-fp-3";
    assert_eq!(
        linked_passport_document_from_projection(
            &passport_projection(Some("2008-02-30"), None),
            fp,
            NOW - 10,
            NOW + 3_600,
        )
        .unwrap_err(),
        Error::InvalidEvidence
    );

    let dg1_doc = linked_passport_document_from_projection(
        &passport_projection(None, None),
        fp,
        NOW - 10,
        NOW + 3_600,
    )
    .unwrap();
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&dg1_doc, "other-fp", NOW + 7_200, NOW),
        Err(Error::InvalidEvidence)
    );
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&dg1_doc, fp, NOW, NOW),
        Err(Error::EvidenceExpired)
    );
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&dg1_doc, fp, NOW + 7_200, NOW + 3_600),
        Err(Error::EvidenceExpired)
    );

    let mut tampered_birth =
        serde_json::from_value::<VerifiedDocument>(serde_json::to_value(&dg1_doc).unwrap())
            .unwrap();
    tampered_birth.attributes.birth_date = "2008-01-01".into();
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&tampered_birth, fp, NOW + 7_200, NOW),
        Err(Error::InvalidEvidence)
    );

    let mut tampered_source =
        serde_json::from_value::<VerifiedDocument>(serde_json::to_value(&dg1_doc).unwrap())
            .unwrap();
    tampered_source.attributes_source = "passport_dg1_dg11".into();
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&tampered_source, fp, NOW + 7_200, NOW),
        Err(Error::InvalidEvidence)
    );

    let mut tampered_address =
        serde_json::from_value::<VerifiedDocument>(serde_json::to_value(&dg1_doc).unwrap())
            .unwrap();
    tampered_address.attributes.address = "Tokyo".into();
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&tampered_address, fp, NOW + 7_200, NOW),
        Err(Error::InvalidEvidence)
    );

    let mut tampered_expiry =
        serde_json::from_value::<VerifiedDocument>(serde_json::to_value(&dg1_doc).unwrap())
            .unwrap();
    tampered_expiry.attributes.expiry_date = Some("2035-01-01".into());
    assert_eq!(
        VerifiedIdentitySource::from_linked_passport(&tampered_expiry, fp, NOW + 7_200, NOW),
        Err(Error::InvalidEvidence)
    );
}

#[test]
fn card_verified_document_json_remains_backwards_compatible() {
    let legacy_json = json!({
        "attributes": {
            "name": "Taro Mikaki",
            "address": "1-2-3 Chiyoda, Tokyo",
            "birth_date": "2008-01-01",
            "gender": "1",
            "verification": "issuer_signed_static_data",
            "document_type": "my_number_card",
            "expiry_date": "2030-12-31",
            "backend_verifiable": true
        },
        "trusted_key_id": KEY_ID,
        "verified_at": NOW - 60,
        "assurance": "issuer_signed_static_data",
        "attributes_source": "input_support_ef"
    });
    let doc: VerifiedDocument = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(doc.attributes.nationality, None);
    assert_eq!(doc.checked_data_groups, None);
    assert_eq!(doc.evidence_valid_until, None);
    let roundtrip = serde_json::to_value(&doc).unwrap();
    assert!(roundtrip["attributes"].get("nationality").is_none());
    assert!(roundtrip.get("checked_data_groups").is_none());
    assert!(roundtrip.get("evidence_valid_until").is_none());
}

#[test]
fn link_completion_url_enforces_https_domain_separation_and_no_query() {
    assert_eq!(
        validate_link_completion_url(
            "https://send.sorane.dev/identity/complete",
            "https://app.mikaki.org"
        ),
        Ok("https://send.sorane.dev/identity/complete".to_owned())
    );

    let too_long = format!("https://send.sorane.dev/{}", "a".repeat(250));
    for invalid in [
        "",
        "http://send.sorane.dev/identity/complete",
        "https://app.mikaki.org/identity/complete",
        "https://APP.MIKAKI.ORG/identity/complete",
        "https://send.sorane.dev/identity/complete?tx=1",
        "https://send.sorane.dev/identity/complete#done",
        "https://user@send.sorane.dev/identity/complete",
        "https://send.sorane.dev:8443/identity/complete",
        "https://send.sorane.dev/",
        "https://send.sorane.dev",
        "https://send.sorane.dev/identity//complete",
        "https://127.0.0.1/identity/complete",
        "https://localhost/identity/complete",
        "https://service.local/identity/complete",
        "https://service.internal/identity/complete",
        "soranesend://complete",
        "https://send.sorane.dev/identity/../complete",
        "https://Send.Sorane.Dev/identity/complete",
        "https://send.sorane.dev/identity/complete ",
        too_long.as_str(),
    ] {
        assert_eq!(
            validate_link_completion_url(invalid, "https://app.mikaki.org"),
            Err(Error::InvalidRequest),
            "expected rejection for {invalid:?}"
        );
    }
}
