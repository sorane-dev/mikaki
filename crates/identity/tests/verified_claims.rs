use mikaki_identity::{
    card::{CardPreview, DocumentType},
    evidence::{TrustedKey, VerifiedDocument},
    verified_claims::{
        Error, MAX_REQUEST_BYTES, TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1, VerifiedClaimName,
        VerifiedClaimsRequest, VerifiedIdentitySource, format_rfc3339_utc,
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
        },
        trusted_key_id: KEY_ID.into(),
        verified_at: NOW - 60,
        assurance: "issuer_signed_static_data".into(),
        attributes_source: "input_support_ef".into(),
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
