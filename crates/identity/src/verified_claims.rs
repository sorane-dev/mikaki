//! Portable OID4IDA 1.0 `verified_claims` minimal profile (ADR 0020 Stage 3).
//!
//! Maps verified static card evidence (`MyNumberCard`, `DrivingLicense`) and
//! CSCA/CRL-verified Japanese passport evidence (`DG1`, optional `DG11`) into a
//! standard UserInfo `verified_claims` object under the honest trust framework
//! `https://mikaki.org/trust-framework/ic-document-pa/v1`.
//!
//! Pure, Wasm-safe, and free of HTTP, D1, wall-clock time, and randomness.
//! This module does not advertise Discovery support or wire `/par`/`/userinfo`.

use crate::{
    card::{CardPreview, DocumentType, valid_date},
    claim_profile,
    evidence::{TrustedKey, VerifiedDocument, date_end},
    passport,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use zeroize::Zeroize;

pub const TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1: &str =
    "https://mikaki.org/trust-framework/ic-document-pa/v1";
pub const MAX_REQUEST_BYTES: usize = 4096;
pub const MAX_CLAIMS: usize = 8;
const MAX_FRAMEWORK_VALUES: usize = 8;
const MAX_AGE_SECONDS: u64 = 315_360_000;
const MAX_RFC3339_UNIX: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    UnsupportedTrustFramework,
    ConsentRequired,
    ClaimUnavailable,
    EvidenceExpired,
    InvalidEvidence,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::InvalidRequest => "invalid_verified_claims_request",
                Self::UnsupportedTrustFramework => "unsupported_trust_framework",
                Self::ConsentRequired => "verified_claims_consent_required",
                Self::ClaimUnavailable => "verified_claim_unavailable",
                Self::EvidenceExpired => "verified_evidence_expired",
                Self::InvalidEvidence => "invalid_verified_evidence",
            }
        )
    }
}

impl std::error::Error for Error {}

/// Normalized V1 claim set for UserInfo `verified_claims` (ADR 0020 Stage 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedClaimName {
    #[serde(rename = "age_over_18")]
    AgeOver18,
    #[serde(rename = "age_over_20")]
    AgeOver20,
    Birthdate,
    Name,
    Address,
    Gender,
    Nationality,
    DocumentExpiryDate,
}

impl VerifiedClaimName {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgeOver18 => "age_over_18",
            Self::AgeOver20 => "age_over_20",
            Self::Birthdate => "birthdate",
            Self::Name => "name",
            Self::Address => "address",
            Self::Gender => "gender",
            Self::Nationality => "nationality",
            Self::DocumentExpiryDate => "document_expiry_date",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "age_over_18" => Some(Self::AgeOver18),
            "age_over_20" => Some(Self::AgeOver20),
            "birthdate" => Some(Self::Birthdate),
            "name" => Some(Self::Name),
            "address" => Some(Self::Address),
            "gender" => Some(Self::Gender),
            "nationality" => Some(Self::Nationality),
            "document_expiry_date" => Some(Self::DocumentExpiryDate),
            _ => None,
        }
    }

    const fn is_age_predicate(self) -> bool {
        matches!(self, Self::AgeOver18 | Self::AgeOver20)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaimsParameter {
    userinfo: RawUserInfo,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUserInfo {
    verified_claims: RawVerifiedClaims,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVerifiedClaims {
    verification: RawVerification,
    claims: BTreeMap<String, Option<RawClaimConstraint>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVerification {
    trust_framework: Value,
    #[serde(default)]
    time: Option<RawTimeConstraint>,
    #[serde(default)]
    evidence: Option<Vec<RawEvidenceConstraint>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTimeConstraint {
    #[serde(default)]
    max_age: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceConstraint {
    #[serde(rename = "type", default)]
    kind: Option<RawEvidenceType>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEvidenceType {
    #[serde(default)]
    value: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFrameworkConstraint {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    values: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClaimConstraint {
    #[serde(default, deserialize_with = "deserialize_non_null_bool")]
    essential: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_non_null_bool")]
    value: Option<bool>,
}

fn deserialize_non_null_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

fn validate_trust_framework(raw: Value) -> Result<(), Error> {
    if raw.is_null() {
        return Ok(());
    }
    let parsed: RawFrameworkConstraint =
        serde_json::from_value(raw).map_err(|_| Error::InvalidRequest)?;
    match (parsed.value, parsed.values) {
        (Some(value), None) => {
            if value == TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1 {
                Ok(())
            } else {
                Err(Error::UnsupportedTrustFramework)
            }
        }
        (None, Some(values)) => {
            if values.is_empty() || values.len() > MAX_FRAMEWORK_VALUES {
                return Err(Error::InvalidRequest);
            }
            if values
                .iter()
                .any(|v| v == TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1)
            {
                Ok(())
            } else {
                Err(Error::UnsupportedTrustFramework)
            }
        }
        _ => Err(Error::InvalidRequest),
    }
}

/// Validated OID4IDA 1.0 UserInfo `verified_claims` request.
/// Deliberately not `Deserialize`: callers must use `VerifiedClaimsRequest::parse`.
///
/// ```compile_fail
/// let _: mikaki_identity::verified_claims::VerifiedClaimsRequest = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaimsRequest {
    claims: Vec<(VerifiedClaimName, Option<bool>)>,
    max_age: Option<u64>,
}

impl VerifiedClaimsRequest {
    /// Strictly parses an OID4IDA 1.0 `claims` JSON parameter targeting UserInfo only.
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        if raw.is_empty() || raw.len() > MAX_REQUEST_BYTES {
            return Err(Error::InvalidRequest);
        }
        let parsed: RawClaimsParameter =
            serde_json::from_slice(raw).map_err(|_| Error::InvalidRequest)?;
        let vc = parsed.userinfo.verified_claims;
        validate_trust_framework(vc.verification.trust_framework)?;

        let max_age = match vc.verification.time {
            None => None,
            Some(time) => match time.max_age {
                None => None,
                Some(age) if (1..=MAX_AGE_SECONDS).contains(&age) => Some(age),
                Some(_) => return Err(Error::InvalidRequest),
            },
        };

        if let Some(evidence) = vc.verification.evidence {
            if evidence.len() != 1 {
                return Err(Error::InvalidRequest);
            }
            if let Some(kind) = &evidence[0].kind
                && kind.value.as_deref() != Some("document")
            {
                return Err(Error::InvalidRequest);
            }
        }

        if vc.claims.is_empty() || vc.claims.len() > MAX_CLAIMS {
            return Err(Error::InvalidRequest);
        }

        let mut claims = Vec::with_capacity(vc.claims.len());
        for (name, constraint) in vc.claims {
            let Some(claim_name) = VerifiedClaimName::parse(&name) else {
                return Err(Error::InvalidRequest);
            };
            let expected_value = match constraint {
                None => None,
                Some(c) => {
                    if c.value.is_some() && !claim_name.is_age_predicate() {
                        return Err(Error::InvalidRequest);
                    }
                    let _ = c.essential;
                    c.value
                }
            };
            claims.push((claim_name, expected_value));
        }

        Ok(Self { claims, max_age })
    }

    pub fn requested_claims(&self) -> Vec<VerifiedClaimName> {
        self.claims.iter().map(|(claim, _)| *claim).collect()
    }

    pub fn requested_claim_names(&self) -> Vec<&'static str> {
        self.claims
            .iter()
            .map(|(claim, _)| claim.as_str())
            .collect()
    }

    pub fn max_age(&self) -> Option<u64> {
        self.max_age
    }

    /// Projects the requested claims from an authoritative source with explicit per-claim consent.
    /// Fails closed on expiry, missing consent, unavailable claim, or unmatched age predicate value.
    pub fn project(
        &self,
        source: &VerifiedIdentitySource,
        consented: &[VerifiedClaimName],
        now: u64,
    ) -> Result<VerifiedClaimsResponse, Error> {
        if source.verified_at == 0 || source.verified_at > now || now >= source.evidence_valid_until
        {
            return Err(Error::EvidenceExpired);
        }
        if let Some(max_age) = self.max_age
            && now.saturating_sub(source.verified_at) > max_age
        {
            return Err(Error::EvidenceExpired);
        }

        for (claim, _) in &self.claims {
            if !consented.contains(claim) {
                return Err(Error::ConsentRequired);
            }
        }

        let mut projected = Map::with_capacity(self.claims.len());
        for (claim, expected_bool) in &self.claims {
            let value = match claim {
                VerifiedClaimName::AgeOver18 | VerifiedClaimName::AgeOver20 => {
                    let threshold = if *claim == VerifiedClaimName::AgeOver18 {
                        18
                    } else {
                        20
                    };
                    let birthdate = source.birthdate.as_deref().ok_or(Error::ClaimUnavailable)?;
                    let satisfied = claim_profile::age_over(birthdate, now, threshold)
                        .ok_or(Error::ClaimUnavailable)?;
                    if let Some(expected) = expected_bool
                        && satisfied != *expected
                    {
                        return Err(Error::ClaimUnavailable);
                    }
                    Value::Bool(satisfied)
                }
                VerifiedClaimName::Birthdate => {
                    let birthdate = source.birthdate.as_deref().ok_or(Error::ClaimUnavailable)?;
                    Value::String(birthdate.to_owned())
                }
                VerifiedClaimName::Name => {
                    let name = source.name.as_deref().ok_or(Error::ClaimUnavailable)?;
                    Value::String(name.to_owned())
                }
                VerifiedClaimName::Address => {
                    let address = source
                        .address_formatted
                        .as_deref()
                        .ok_or(Error::ClaimUnavailable)?;
                    json!({ "formatted": address })
                }
                VerifiedClaimName::Gender => {
                    let gender = source.gender.as_deref().ok_or(Error::ClaimUnavailable)?;
                    Value::String(gender.to_owned())
                }
                VerifiedClaimName::Nationality => {
                    let nationality = source
                        .nationality
                        .as_deref()
                        .ok_or(Error::ClaimUnavailable)?;
                    Value::String(nationality.to_owned())
                }
                VerifiedClaimName::DocumentExpiryDate => {
                    let expiry = source
                        .document_expiry_date
                        .as_deref()
                        .ok_or(Error::ClaimUnavailable)?;
                    Value::String(expiry.to_owned())
                }
            };
            projected.insert(claim.as_str().to_owned(), value);
        }

        let mut document_details = Map::new();
        let doc_type_str = match source.document_type {
            DocumentType::Passport => "passport",
            DocumentType::MyNumberCard => "idcard",
            DocumentType::DrivingLicense => "driving_permit",
        };
        document_details.insert("type".into(), Value::String(doc_type_str.into()));
        if let Some(expiry) = &source.document_expiry_date {
            document_details.insert("date_of_expiry".into(), Value::String(expiry.clone()));
        }

        let mut mikaki_assurance = Map::new();
        mikaki_assurance.insert(
            "method".into(),
            Value::String("passive_authentication_static_data".into()),
        );
        mikaki_assurance.insert(
            "evidence_valid_until".into(),
            Value::String(format_rfc3339_utc(source.evidence_valid_until)?),
        );
        mikaki_assurance.insert("live_possession_verified".into(), Value::Bool(false));
        mikaki_assurance.insert("face_matching_verified".into(), Value::Bool(false));
        mikaki_assurance.insert("government_ekyc".into(), Value::Bool(false));
        if let Some(groups) = &source.checked_data_groups {
            mikaki_assurance.insert("checked_data_groups".into(), json!(groups));
        }

        let verified_claims = json!({
            "verification": {
                "trust_framework": TRUST_FRAMEWORK_IC_DOCUMENT_PA_V1,
                "time": format_rfc3339_utc(source.verified_at)?,
                "evidence": [{
                    "type": "document",
                    "validation_method": { "type": "crypt" },
                    "document_details": Value::Object(document_details),
                    "mikaki_assurance": Value::Object(mikaki_assurance),
                }],
            },
            "claims": Value::Object(projected),
        });

        Ok(VerifiedClaimsResponse { verified_claims })
    }
}

/// Strict wire projection matching `passport::Dg1Claims` stored in pending `link_only` transactions.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassportProjection {
    pub name_mrz: String,
    pub issuing_state: String,
    pub nationality: String,
    pub birth_date_mrz: String,
    pub expiry_date_mrz: String,
    pub sex_mrz: String,
    #[serde(default)]
    pub birth_date_full: Option<String>,
    #[serde(default)]
    pub full_name_dg11: Option<String>,
}

impl Drop for PassportProjection {
    fn drop(&mut self) {
        self.name_mrz.zeroize();
        self.issuing_state.zeroize();
        self.nationality.zeroize();
        self.birth_date_mrz.zeroize();
        self.expiry_date_mrz.zeroize();
        self.sex_mrz.zeroize();
        if let Some(date) = &mut self.birth_date_full {
            date.zeroize();
        }
        if let Some(name) = &mut self.full_name_dg11 {
            name.zeroize();
        }
    }
}

/// Converts a verified passport `link_only` projection into a persisted `VerifiedDocument`.
/// Never infers a century from 2-digit MRZ `birth_date_mrz` or `expiry_date_mrz`.
pub fn linked_passport_document_from_projection(
    projection: &PassportProjection,
    policy_fingerprint: &str,
    verified_at: u64,
    evidence_valid_until: u64,
) -> Result<VerifiedDocument, Error> {
    let valid_code = |code: &str| code.len() == 3 && code.bytes().all(|b| b.is_ascii_uppercase());
    if policy_fingerprint.is_empty()
        || policy_fingerprint.len() > 128
        || verified_at == 0
        || evidence_valid_until <= verified_at
        || !valid_code(&projection.issuing_state)
        || !valid_code(&projection.nationality)
        || projection.name_mrz.trim().is_empty()
    {
        return Err(Error::InvalidEvidence);
    }
    let gender = match projection.sex_mrz.as_str() {
        "M" => "M".to_owned(),
        "F" => "F".to_owned(),
        "<" | "" => String::new(),
        _ => return Err(Error::InvalidEvidence),
    };
    if let Some(ref full_name) = projection.full_name_dg11
        && full_name.trim().is_empty()
    {
        return Err(Error::InvalidEvidence);
    }
    if let Some(ref birth_date) = projection.birth_date_full
        && !valid_date(birth_date)
    {
        return Err(Error::InvalidEvidence);
    }
    let has_dg11 = projection.birth_date_full.is_some() || projection.full_name_dg11.is_some();
    let name = projection
        .full_name_dg11
        .clone()
        .unwrap_or_else(|| projection.name_mrz.clone());
    let birth_date = projection.birth_date_full.clone().unwrap_or_default();

    Ok(VerifiedDocument {
        attributes: CardPreview {
            name,
            address: String::new(),
            birth_date,
            gender,
            verification: "passport_csca_pa".into(),
            document_type: DocumentType::Passport,
            expiry_date: None,
            backend_verifiable: false,
            nationality: Some(projection.nationality.clone()),
        },
        trusted_key_id: policy_fingerprint.to_owned(),
        verified_at,
        assurance: "issuer_signed_static_data".into(),
        attributes_source: if has_dg11 {
            "passport_dg1_dg11"
        } else {
            "passport_dg1"
        }
        .into(),
        checked_data_groups: Some(if has_dg11 { vec![1, 11] } else { vec![1] }),
        evidence_valid_until: Some(evidence_valid_until),
    })
}

/// Normalized authoritative document attributes eligible for OID4IDA 1.0 projection.
/// Deliberately not `Deserialize`: construct only from verified issuer evidence.
///
/// ```compile_fail
/// let _: mikaki_identity::verified_claims::VerifiedIdentitySource = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedIdentitySource {
    document_type: DocumentType,
    verified_at: u64,
    evidence_valid_until: u64,
    name: Option<String>,
    address_formatted: Option<String>,
    birthdate: Option<String>,
    gender: Option<String>,
    nationality: Option<String>,
    document_expiry_date: Option<String>,
    checked_data_groups: Option<Vec<u8>>,
}

impl Drop for VerifiedIdentitySource {
    fn drop(&mut self) {
        for field in [
            &mut self.name,
            &mut self.address_formatted,
            &mut self.birthdate,
            &mut self.gender,
            &mut self.nationality,
            &mut self.document_expiry_date,
        ]
        .into_iter()
        .flatten()
        {
            field.zeroize();
        }
    }
}

impl VerifiedIdentitySource {
    /// Builds a normalized source from a verified My Number Card or Driving License document.
    pub fn from_card_document(
        document: &VerifiedDocument,
        trusted_keys: &[TrustedKey],
        now: u64,
    ) -> Result<Self, Error> {
        let attrs = &document.attributes;
        if document.assurance != "issuer_signed_static_data"
            || document.verified_at == 0
            || document.verified_at > now
            || !matches!(
                attrs.document_type,
                DocumentType::MyNumberCard | DocumentType::DrivingLicense
            )
        {
            return Err(Error::InvalidEvidence);
        }

        let key = trusted_keys
            .iter()
            .find(|k| k.id == document.trusted_key_id && k.document_type == attrs.document_type)
            .ok_or(Error::InvalidEvidence)?;
        if now < key.not_before {
            return Err(Error::InvalidEvidence);
        }
        if now >= key.not_after {
            return Err(Error::EvidenceExpired);
        }

        let mut evidence_valid_until = key.not_after;
        let document_expiry_date = match attrs.expiry_date.as_deref() {
            Some(date) => {
                let end = date_end(date).ok_or(Error::InvalidEvidence)?;
                if end <= now {
                    return Err(Error::EvidenceExpired);
                }
                evidence_valid_until = evidence_valid_until.min(end);
                Some(date.to_owned())
            }
            None => None,
        };

        let birthdate = if attrs.birth_date.is_empty() {
            None
        } else if valid_date(&attrs.birth_date) {
            Some(attrs.birth_date.clone())
        } else {
            return Err(Error::InvalidEvidence);
        };

        let non_empty = |s: &str| (!s.trim().is_empty()).then(|| s.to_owned());

        Ok(Self {
            document_type: attrs.document_type,
            verified_at: document.verified_at,
            evidence_valid_until,
            name: non_empty(&attrs.name),
            address_formatted: non_empty(&attrs.address),
            birthdate,
            gender: non_empty(&attrs.gender),
            nationality: None,
            document_expiry_date,
            checked_data_groups: None,
        })
    }

    /// Builds a normalized source from a CSCA/CRL-verified Japanese passport (`DG1` + optional `DG11`).
    /// Never infers a century from 2-digit MRZ birth or expiry dates.
    pub fn from_passport(passport: &passport::VerifiedDg1, now: u64) -> Result<Self, Error> {
        let report = passport.report();
        if report.issuer_trust != "csca_verified" || report.revocation != "good" {
            return Err(Error::InvalidEvidence);
        }
        let verified_at = report.checked_at.ok_or(Error::InvalidEvidence)?;
        if verified_at == 0 || verified_at > now {
            return Err(Error::InvalidEvidence);
        }
        let evidence_valid_until = passport.evidence_valid_until();
        if evidence_valid_until <= now {
            return Err(Error::EvidenceExpired);
        }

        let claims = passport.claims();
        let name = claims
            .full_name_dg11
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| (!claims.name_mrz.trim().is_empty()).then_some(claims.name_mrz.as_str()))
            .map(str::to_owned);

        let birthdate = claims
            .birth_date_full
            .as_deref()
            .filter(|d| valid_date(d))
            .map(str::to_owned);

        let gender = match claims.sex_mrz.as_str() {
            "M" | "F" => Some(claims.sex_mrz.clone()),
            _ => None,
        };

        let nationality = (claims.nationality.len() == 3
            && claims.nationality.bytes().all(|b| b.is_ascii_uppercase()))
        .then(|| claims.nationality.clone());

        Ok(Self {
            document_type: DocumentType::Passport,
            verified_at,
            evidence_valid_until,
            name,
            address_formatted: None,
            birthdate,
            gender,
            nationality,
            document_expiry_date: None,
            checked_data_groups: Some(report.checked_data_groups.clone()),
        })
    }

    /// Builds a normalized source from a linked Passport `VerifiedDocument` stored in `identity_document`.
    /// Fails closed on policy mismatch, expiry, tampered data groups, or unexpected fields.
    pub fn from_linked_passport(
        document: &VerifiedDocument,
        expected_policy_fingerprint: &str,
        policy_valid_until: u64,
        now: u64,
    ) -> Result<Self, Error> {
        let attrs = &document.attributes;
        if attrs.document_type != DocumentType::Passport
            || document.assurance != "issuer_signed_static_data"
            || attrs.verification != "passport_csca_pa"
            || expected_policy_fingerprint.is_empty()
            || document.trusted_key_id != expected_policy_fingerprint
            || document.verified_at == 0
            || document.verified_at > now
            || !attrs.address.is_empty()
            || attrs.expiry_date.is_some()
        {
            return Err(Error::InvalidEvidence);
        }
        let doc_until = document
            .evidence_valid_until
            .ok_or(Error::InvalidEvidence)?;
        let evidence_valid_until = doc_until.min(policy_valid_until);
        if evidence_valid_until <= now {
            return Err(Error::EvidenceExpired);
        }
        let groups = document
            .checked_data_groups
            .as_ref()
            .ok_or(Error::InvalidEvidence)?;
        let birthdate = match (groups.as_slice(), document.attributes_source.as_str()) {
            ([1], "passport_dg1") => {
                if !attrs.birth_date.is_empty() {
                    return Err(Error::InvalidEvidence);
                }
                None
            }
            ([1, 11], "passport_dg1_dg11") => {
                if attrs.birth_date.is_empty() {
                    None
                } else if valid_date(&attrs.birth_date) {
                    Some(attrs.birth_date.clone())
                } else {
                    return Err(Error::InvalidEvidence);
                }
            }
            _ => return Err(Error::InvalidEvidence),
        };
        let nationality = match attrs.nationality.as_deref() {
            Some(nat) if nat.len() == 3 && nat.bytes().all(|b| b.is_ascii_uppercase()) => {
                Some(nat.to_owned())
            }
            Some(_) => return Err(Error::InvalidEvidence),
            None => None,
        };
        let gender = match attrs.gender.as_str() {
            "M" | "F" => Some(attrs.gender.clone()),
            "" => None,
            _ => return Err(Error::InvalidEvidence),
        };
        let name = (!attrs.name.trim().is_empty()).then(|| attrs.name.clone());

        Ok(Self {
            document_type: DocumentType::Passport,
            verified_at: document.verified_at,
            evidence_valid_until,
            name,
            address_formatted: None,
            birthdate,
            gender,
            nationality,
            document_expiry_date: None,
            checked_data_groups: Some(groups.clone()),
        })
    }

    pub fn document_type(&self) -> DocumentType {
        self.document_type
    }

    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    pub fn evidence_valid_until(&self) -> u64 {
        self.evidence_valid_until
    }

    pub fn available_claims(&self) -> Vec<VerifiedClaimName> {
        let mut out = Vec::new();
        if self.birthdate.is_some() {
            out.push(VerifiedClaimName::AgeOver18);
            out.push(VerifiedClaimName::AgeOver20);
            out.push(VerifiedClaimName::Birthdate);
        }
        if self.name.is_some() {
            out.push(VerifiedClaimName::Name);
        }
        if self.address_formatted.is_some() {
            out.push(VerifiedClaimName::Address);
        }
        if self.gender.is_some() {
            out.push(VerifiedClaimName::Gender);
        }
        if self.nationality.is_some() {
            out.push(VerifiedClaimName::Nationality);
        }
        if self.document_expiry_date.is_some() {
            out.push(VerifiedClaimName::DocumentExpiryDate);
        }
        out
    }
}

/// Projected OID4IDA 1.0 `verified_claims` payload ready for UserInfo delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClaimsResponse {
    verified_claims: Value,
}

impl VerifiedClaimsResponse {
    pub fn verified_claims(&self) -> &Value {
        &self.verified_claims
    }

    pub fn into_userinfo_object(self, sub: &str) -> Value {
        json!({
            "sub": sub,
            "verified_claims": self.verified_claims,
        })
    }
}

/// Formats a Unix epoch timestamp as UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
/// Uses Howard Hinnant's `civil_from_days` algorithm with no platform clock dependency.
pub fn format_rfc3339_utc(unix_seconds: u64) -> Result<String, Error> {
    if unix_seconds > MAX_RFC3339_UNIX {
        return Err(Error::InvalidEvidence);
    }
    let days = (unix_seconds / 86_400) as i64;
    let secs_of_day = unix_seconds % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Validates an allowlisted App Link / Universal Link completion URL for `link_only` browser approvals.
/// Enforces ADR 0018/0020 domain separation (strictly distinct from `issuer_origin`), HTTPS-only,
/// canonical form, non-root path, no credentials/port, and no query/fragment parameters.
pub fn validate_link_completion_url(raw: &str, issuer_origin: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.len() > 256
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(Error::InvalidRequest);
    }
    let parsed = url::Url::parse(raw).map_err(|_| Error::InvalidRequest)?;
    let issuer = url::Url::parse(issuer_origin).map_err(|_| Error::InvalidRequest)?;
    if parsed.scheme() != "https"
        || parsed.as_str() != raw
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidRequest);
    }
    let path = parsed.path();
    if !path.starts_with('/') || path.len() <= 1 || path.contains("//") {
        return Err(Error::InvalidRequest);
    }
    let Some(url::Host::Domain(domain)) = parsed.host() else {
        return Err(Error::InvalidRequest);
    };
    if !domain.contains('.')
        || domain.eq_ignore_ascii_case("localhost")
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
    {
        return Err(Error::InvalidRequest);
    }
    let issuer_host = issuer.host_str().ok_or(Error::InvalidRequest)?;
    if domain.eq_ignore_ascii_case(issuer_host) {
        return Err(Error::InvalidRequest);
    }
    Ok(parsed.into())
}
