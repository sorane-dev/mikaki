use super::*;
use serde_json::json;
const DG1: &[u8] = include_bytes!("fixtures/dg1.bin");
const SOD: &[u8] = include_bytes!("fixtures/rsa-sha256.sod");
const NOW: u64 = 1792627200;

#[test]
fn evidence_roundtrip_retains_only_original_bounded_chip_evidence() {
    let evidence = Evidence::from_bytes(DG1.to_vec(), SOD.to_vec()).unwrap();
    let value = serde_json::to_value(&evidence).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 2);
    let restored: Evidence = serde_json::from_value(value).unwrap();
    assert_eq!(&*restored.dg1, DG1);
    assert_eq!(&*restored.sod, SOD);
    let report = restored.inspect(&Policy::default(), NOW);
    assert_eq!(report.state, State::Consistent);
    assert_eq!(report.issuer_trust, "unknown_issuer");
    assert!(matches!(
        restored.verify(&Policy::default(), NOW),
        Err(VerificationError::UntrustedIssuer)
    ));
}
#[test]
fn evidence_rejects_injected_claims_results_keys_noncanonical_encoding_and_size() {
    let wire = json!({"dg1":B64.encode(DG1),"sod":B64.encode(SOD)});
    for field in [
        "name",
        "birthdate",
        "expiry_date",
        "report",
        "issuer_trust",
        "trusted_roots",
        "holder_key",
        "session_key",
    ] {
        let mut changed = wire.clone();
        changed[field] = json!("caller supplied");
        assert!(
            serde_json::from_value::<Evidence>(changed).is_err(),
            "{field}"
        );
    }
    for changed in [
        json!({"dg1":B64.encode(DG1),"sod":B64.encode(SOD)+"="}),
        json!({"dg1":B64.encode(vec![0;94]),"sod":B64.encode(SOD)}),
        json!({"dg1":B64.encode(DG1),"sod":B64.encode(vec![0;MAX_SOD+1])}),
        json!({"dg1":B64.encode(DG1),"sod":""}),
        json!({"dg1":[1,2],"sod":[3,4]}),
    ] {
        assert!(serde_json::from_value::<Evidence>(changed).is_err());
    }
    assert!(
        serde_json::from_str::<Evidence>(&format!(
            "{{\"dg1\":\"{}\",\"dg1\":\"{}\",\"sod\":\"{}\"}}",
            B64.encode(DG1),
            B64.encode(DG1),
            B64.encode(SOD)
        ))
        .is_err()
    );
    assert!(Evidence::from_bytes(vec![], SOD.to_vec()).is_err());
}
#[test]
fn claims_preserve_signed_mrz_dates_without_inventing_century_or_identifiers() {
    let claims = mrz::claims(DG1).unwrap();
    assert_eq!(claims.name_mrz, "ERIKSSON ANNA MARIA");
    assert_eq!(claims.birth_date_mrz, "690806");
    assert_eq!(claims.expiry_date_mrz, "940623");
    assert_eq!(claims.issuing_state, "UTO");
    let wire = serde_json::to_value(claims).unwrap();
    for field in [
        "birthdate",
        "birth_date",
        "expiry_date",
        "document_number",
        "personal_number",
        "mrz",
        "address",
        "portrait",
        "age_over_18",
    ] {
        assert!(wire.get(field).is_none(), "{field}");
    }
    assert!(!wire.to_string().contains("L898902C"));
}
#[test]
fn mrz_scope_calendar_and_checksums_are_validated_without_bac_access_input() {
    for offset in [0, 1, 4, 5, 30, 49, 58, 62, 70, 90, 92] {
        let mut changed = DG1.to_vec();
        changed[offset] = b'?';
        assert!(mrz::claims(&changed).is_err(), "offset {offset}");
        let e = Evidence::from_bytes(changed, SOD.to_vec()).unwrap();
        assert_eq!(e.inspect(&Policy::default(), NOW).state, State::Invalid);
    }
    for raw in [b"000229".as_slice(), b"040229", b"691231"] {
        assert!(mrz::date(raw));
    }
    for raw in [b"010229".as_slice(), b"690000", b"691332", b"69<<<<"] {
        assert!(!mrz::date(raw));
    }
}
fn report(revocation: &'static str) -> Report {
    Report {
        state: State::Consistent,
        checked_data_groups: vec![1],
        issuer_trust: "csca_verified",
        revocation,
        checked_at: Some(NOW),
        valid_until: Some(NOW + 60),
    }
}
#[test]
fn strict_result_requires_every_check_together_and_cannot_be_built_from_partial_success() {
    let result = authorize(report("good"), Some(mrz::claims(DG1).unwrap()), false, NOW).unwrap();
    assert_eq!(result.claims().birth_date_mrz, "690806");
    assert_eq!(result.evidence_valid_until(), NOW + 60);
    for state in [
        "missing",
        "stale",
        "invalid",
        "unsupported",
        "not_yet_valid",
        "not_checked",
    ] {
        assert!(matches!(
            authorize(report(state), Some(mrz::claims(DG1).unwrap()), false, NOW),
            Err(VerificationError::RevocationUnknown)
        ));
    }
    assert!(matches!(
        authorize(
            report("revoked"),
            Some(mrz::claims(DG1).unwrap()),
            false,
            NOW
        ),
        Err(VerificationError::Revoked)
    ));
    let mut invalid = report("good");
    invalid.checked_data_groups = vec![1, 2];
    assert!(matches!(
        authorize(invalid, Some(mrz::claims(DG1).unwrap()), false, NOW),
        Err(VerificationError::InvalidEvidence)
    ));
    // checked_data_groups must match whether DG11 was supplied.
    assert!(matches!(
        authorize(report("good"), Some(mrz::claims(DG1).unwrap()), true, NOW),
        Err(VerificationError::InvalidEvidence)
    ));
    let mut expired = report("good");
    expired.valid_until = Some(NOW);
    assert!(matches!(
        authorize(expired, Some(mrz::claims(DG1).unwrap()), false, NOW),
        Err(VerificationError::InvalidTime)
    ));
    let mut future = report("good");
    future.checked_at = Some(NOW + 1);
    assert!(matches!(
        authorize(future, Some(mrz::claims(DG1).unwrap()), false, NOW),
        Err(VerificationError::InvalidTime)
    ));
    assert!(matches!(
        authorize(report("good"), None, false, NOW),
        Err(VerificationError::InvalidEvidence)
    ));
}
#[test]
fn dg1_only_verified_result_omits_age_predicate_and_dg11_fields() {
    let result = authorize(report("good"), Some(mrz::claims(DG1).unwrap()), false, NOW).unwrap();
    assert_eq!(result.age_over(18, NOW), None);
    let wire = serde_json::to_value(result.claims()).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 6);
    assert!(wire.get("birth_date_full").is_none());
    assert!(wire.get("full_name_dg11").is_none());
}
fn tlv(tag: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else if value.len() < 256 {
        out.extend_from_slice(&[0x81, value.len() as u8]);
    } else {
        out.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]);
    }
    out.extend_from_slice(value);
    out
}
pub(super) fn sample_dg11() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(&[0x5c], &[0x5f, 0x0e, 0x5f, 0x2b, 0x5f, 0x10]));
    body.extend_from_slice(&tlv(&[0x5f, 0x0e], b"ERIKSSON<<ANNA<MARIA"));
    body.extend_from_slice(&tlv(&[0x5f, 0x2b], b"19690806"));
    body.extend_from_slice(&tlv(&[0x5f, 0x10], b"PERSONAL-SECRET-999"));
    tlv(&[0x6b], &body)
}
#[test]
fn dg11_parser_verifies_calendar_cross_checks_mrz_and_discards_sensitive_tags() {
    let dg1 = mrz::claims(DG1).unwrap();
    let parsed = dg11::parse(&sample_dg11(), &dg1).unwrap();
    assert_eq!(parsed.full_name.as_deref(), Some("ERIKSSON ANNA MARIA"));
    assert_eq!(parsed.birth_date.as_deref(), Some("1969-08-06"));

    // Personal number (0x5F10) is never projected into Dg1Claims or VerifiedDg1.
    let mut dg1_with_dg11 = dg1.clone();
    dg1_with_dg11.birth_date_full = parsed.birth_date.clone();
    dg1_with_dg11.full_name_dg11 = parsed.full_name.clone();
    let mut report_with_dg11 = report("good");
    report_with_dg11.checked_data_groups = vec![1, 11];
    let verified = authorize(report_with_dg11, Some(dg1_with_dg11), true, NOW).unwrap();
    assert_eq!(verified.age_over(18, NOW), Some(true));
    assert_eq!(verified.age_over(20, NOW), Some(true));
    let wire = serde_json::to_value(verified.claims()).unwrap();
    assert!(!wire.to_string().contains("PERSONAL-SECRET-999"));
    assert_eq!(wire["birth_date_full"], "1969-08-06");
    assert_eq!(wire["full_name_dg11"], "ERIKSSON ANNA MARIA");

    // DG11 wire roundtrip serializes 3 fields when present.
    let ev =
        Evidence::from_bytes_with_dg11(DG1.to_vec(), SOD.to_vec(), Some(sample_dg11())).unwrap();
    let ev_json = serde_json::to_value(&ev).unwrap();
    assert_eq!(ev_json.as_object().unwrap().len(), 3);
    let restored: Evidence = serde_json::from_value(ev_json).unwrap();
    assert_eq!(
        restored.dg11.as_deref().map(Vec::as_slice),
        Some(sample_dg11().as_slice())
    );

    // Reject empty, oversized, and non-canonical base64url dg11.
    assert!(Evidence::from_bytes_with_dg11(DG1.to_vec(), SOD.to_vec(), Some(vec![])).is_err());
    assert!(
        Evidence::from_bytes_with_dg11(DG1.to_vec(), SOD.to_vec(), Some(vec![0; MAX_DG11 + 1]))
            .is_err()
    );
    assert!(
        serde_json::from_value::<Evidence>(json!({
            "dg1": B64.encode(DG1),
            "sod": B64.encode(SOD),
            "dg11": format!("{}=", B64.encode(sample_dg11()))
        }))
        .is_err()
    );

    // Mismatched YYMMDD against DG1 MRZ birth date.
    let mut mismatch = Vec::new();
    mismatch.extend_from_slice(&tlv(&[0x5f, 0x2b], b"19700806"));
    assert!(dg11::parse(&tlv(&[0x6b], &mismatch), &dg1).is_err());

    // Impossible/pre-1873 Gregorian dates.
    for bad_date in [
        b"19000229".as_slice(),
        b"18720101",
        b"19691301",
        b"19690006",
    ] {
        let raw = tlv(&[0x6b], &tlv(&[0x5f, 0x2b], bad_date));
        assert!(dg11::parse(&raw, &dg1).is_err());
    }

    // 0x5C tag list mismatch, duplicate tags, trailing bytes, and control chars in 0x5F0E.
    let mut wrong_order = Vec::new();
    wrong_order.extend_from_slice(&tlv(&[0x5c], &[0x5f, 0x2b, 0x5f, 0x0e]));
    wrong_order.extend_from_slice(&tlv(&[0x5f, 0x0e], b"ERIKSSON<<ANNA"));
    wrong_order.extend_from_slice(&tlv(&[0x5f, 0x2b], b"19690806"));
    assert!(dg11::parse(&tlv(&[0x6b], &wrong_order), &dg1).is_err());

    let mut dup = Vec::new();
    dup.extend_from_slice(&tlv(&[0x5f, 0x2b], b"19690806"));
    dup.extend_from_slice(&tlv(&[0x5f, 0x2b], b"19690806"));
    assert!(dg11::parse(&tlv(&[0x6b], &dup), &dg1).is_err());

    let mut trailing = sample_dg11();
    trailing.push(0);
    assert!(dg11::parse(&trailing, &dg1).is_err());

    let control_name = tlv(&[0x6b], &tlv(&[0x5f, 0x0e], b"ANNA\nMARIA"));
    assert!(dg11::parse(&control_name, &dg1).is_err());
}
#[test]
fn framing_rejects_noncanonical_indefinite_and_overflowing_input_without_panics() {
    for bytes in [
        vec![0x77, 0x80],
        vec![0x77, 0x81, 0x7f],
        vec![0x77, 0x82, 0, 128],
        vec![0x77, 0xff],
        vec![0x77, 0x82, 0x21, 0],
    ] {
        assert!(encoding::value(&bytes, &mut 0, &[0x77]).is_err());
    }
    let mut offset = usize::MAX;
    assert!(encoding::value(&[], &mut offset, &[0x77]).is_err());
}

#[test]
fn verified_claims_projects_passport_dg1_and_dg11_without_guessing_centuries() {
    use crate::verified_claims::{
        Error as VcError, TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1, VerifiedClaimName,
        VerifiedClaimsRequest, VerifiedIdentitySource,
    };

    let dg1_only = authorize(report("good"), Some(mrz::claims(DG1).unwrap()), false, NOW).unwrap();
    let src_dg1 = VerifiedIdentitySource::from_passport(&dg1_only, NOW).unwrap();
    assert_eq!(
        src_dg1.available_claims(),
        vec![
            VerifiedClaimName::Name,
            VerifiedClaimName::Gender,
            VerifiedClaimName::Nationality,
        ]
    );

    let req_basic = VerifiedClaimsRequest::parse(
        &serde_json::to_vec(&json!({
            "userinfo": {
                "verified_claims": {
                    "verification": { "trust_framework": { "value": TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1 } },
                    "claims": { "name": null, "nationality": null, "gender": null }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let out = req_basic
        .project(
            &src_dg1,
            &[
                VerifiedClaimName::Name,
                VerifiedClaimName::Nationality,
                VerifiedClaimName::Gender,
            ],
            NOW,
        )
        .unwrap()
        .into_userinfo_object("passport-sub");
    assert_eq!(
        out["verified_claims"]["claims"],
        json!({ "name": "ERIKSSON ANNA MARIA", "nationality": "UTO", "gender": "F" })
    );
    assert_eq!(
        out["verified_claims"]["verification"]["evidence"][0]["document_details"]["type"],
        "passport"
    );
    assert_eq!(
        out["verified_claims"]["verification"]["evidence"][0]["mikaki_assurance"]["checked_data_groups"],
        json!([1])
    );
    assert!(
        !out.to_string().contains("L898902C"),
        "must not leak passport document number"
    );

    // DG1-only must fail closed for birthdate, age predicates, address, and document_expiry_date.
    for claim in [
        "birthdate",
        "age_over_18",
        "age_over_20",
        "address",
        "document_expiry_date",
    ] {
        let parsed_claim = VerifiedClaimName::parse(claim).unwrap();
        let req = VerifiedClaimsRequest::parse(
            &serde_json::to_vec(&json!({
                "userinfo": {
                    "verified_claims": {
                        "verification": { "trust_framework": null },
                        "claims": { claim: null }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            req.project(&src_dg1, &[parsed_claim], NOW),
            Err(VcError::ClaimUnavailable),
            "expected ClaimUnavailable for {claim}"
        );
    }

    // DG1+DG11 adds full name preference and 4-digit birthdate + age predicates.
    let mut claims_dg11 = mrz::claims(DG1).unwrap();
    claims_dg11.full_name_dg11 = Some("ANNA MARIA ERIKSSON".into());
    claims_dg11.birth_date_full = Some("1969-08-06".into());
    let report_dg11 = Report {
        state: State::Consistent,
        checked_data_groups: vec![1, 11],
        issuer_trust: "csca_verified",
        revocation: "good",
        checked_at: Some(NOW),
        valid_until: Some(NOW + 60),
    };
    let dg11 = authorize(report_dg11, Some(claims_dg11), true, NOW).unwrap();
    let src_dg11 = VerifiedIdentitySource::from_passport(&dg11, NOW).unwrap();
    let req_full = VerifiedClaimsRequest::parse(
        &serde_json::to_vec(&json!({
            "userinfo": {
                "verified_claims": {
                    "verification": { "trust_framework": null },
                    "claims": { "name": null, "birthdate": null, "age_over_18": null, "age_over_20": null }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let out_dg11 = req_full
        .project(
            &src_dg11,
            &[
                VerifiedClaimName::Name,
                VerifiedClaimName::Birthdate,
                VerifiedClaimName::AgeOver18,
                VerifiedClaimName::AgeOver20,
            ],
            NOW,
        )
        .unwrap()
        .into_userinfo_object("passport-sub");
    assert_eq!(
        out_dg11["verified_claims"]["claims"],
        json!({
            "name": "ANNA MARIA ERIKSSON",
            "birthdate": "1969-08-06",
            "age_over_18": true,
            "age_over_20": true,
        })
    );
    assert_eq!(
        out_dg11["verified_claims"]["verification"]["evidence"][0]["mikaki_assurance"]["checked_data_groups"],
        json!([1, 11])
    );

    // Still refuses address and document_expiry_date.
    for claim in ["address", "document_expiry_date"] {
        let parsed_claim = VerifiedClaimName::parse(claim).unwrap();
        let req = VerifiedClaimsRequest::parse(
            &serde_json::to_vec(&json!({
                "userinfo": {
                    "verified_claims": {
                        "verification": { "trust_framework": null },
                        "claims": { claim: null }
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            req.project(&src_dg11, &[parsed_claim], NOW),
            Err(VcError::ClaimUnavailable)
        );
    }
}
