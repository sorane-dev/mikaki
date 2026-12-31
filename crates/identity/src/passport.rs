//! Portable verification of signed TD3 DG1 evidence. Does not attest a live chip,
//! holder identity, full birth year, travel validity or presentation authority.
mod authentication;
pub mod credential;
mod dg11;
mod encoding;
mod mrz;
pub use authentication::{Report, State};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize, ser::SerializeStruct};
use zeroize::{Zeroize, Zeroizing};

pub const MAX_SOD: usize = authentication::MAX_SOD;
pub const MAX_DG11: usize = dg11::MAX_DG11;

/// Only original chip evidence. No caller-supplied attributes, success flags,
/// dates with inferred centuries, keys or trust anchors are accepted.
#[derive(Clone, Deserialize)]
#[serde(try_from = "WireEvidence")]
pub struct Evidence {
    dg1: Zeroizing<Vec<u8>>,
    sod: Zeroizing<Vec<u8>>,
    dg11: Option<Zeroizing<Vec<u8>>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEvidence {
    dg1: String,
    sod: String,
    #[serde(default)]
    dg11: Option<String>,
}
impl Drop for WireEvidence {
    fn drop(&mut self) {
        self.dg1.zeroize();
        self.sod.zeroize();
        if let Some(dg11) = &mut self.dg11 {
            dg11.zeroize();
        }
    }
}
impl TryFrom<WireEvidence> for Evidence {
    type Error = &'static str;
    fn try_from(wire: WireEvidence) -> Result<Self, Self::Error> {
        fn decode(value: &str, max: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
            if value.len() > max {
                return Err("invalid_passport_evidence");
            }
            let bytes = Zeroizing::new(B64.decode(value).map_err(|_| "invalid_passport_evidence")?);
            let canonical = Zeroizing::new(B64.encode(&*bytes));
            if canonical.as_str() != value {
                return Err("invalid_passport_evidence");
            }
            Ok(bytes)
        }
        let dg11 = match wire.dg11.as_deref() {
            Some(raw) => Some(decode(raw, 5462)?),
            None => None,
        };
        let evidence = Self {
            dg1: decode(&wire.dg1, 124)?,
            sod: decode(&wire.sod, 10923)?,
            dg11,
        };
        evidence.bounded()?;
        Ok(evidence)
    }
}
impl Serialize for Evidence {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let dg1 = Zeroizing::new(B64.encode(&*self.dg1));
        let sod = Zeroizing::new(B64.encode(&*self.sod));
        let field_count = if self.dg11.is_some() { 3 } else { 2 };
        let mut out = serializer.serialize_struct("PassportEvidence", field_count)?;
        out.serialize_field("dg1", dg1.as_str())?;
        out.serialize_field("sod", sod.as_str())?;
        if let Some(raw_dg11) = &self.dg11 {
            let encoded = Zeroizing::new(B64.encode(&**raw_dg11));
            out.serialize_field("dg11", encoded.as_str())?;
        }
        out.end()
    }
}
impl Evidence {
    pub fn from_bytes(dg1: Vec<u8>, sod: Vec<u8>) -> Result<Self, &'static str> {
        Self::from_bytes_with_dg11(dg1, sod, None)
    }
    pub fn from_bytes_with_dg11(
        dg1: Vec<u8>,
        sod: Vec<u8>,
        dg11: Option<Vec<u8>>,
    ) -> Result<Self, &'static str> {
        let evidence = Self {
            dg1: Zeroizing::new(dg1),
            sod: Zeroizing::new(sod),
            dg11: dg11.map(Zeroizing::new),
        };
        evidence.bounded()?;
        Ok(evidence)
    }
    fn bounded(&self) -> Result<(), &'static str> {
        if self.dg1.len() != 93
            || self.sod.is_empty()
            || self.sod.len() > MAX_SOD
            || self
                .dg11
                .as_deref()
                .is_some_and(|b| b.is_empty() || b.len() > MAX_DG11)
        {
            Err("invalid_passport_evidence")
        } else {
            Ok(())
        }
    }
    /// Diagnostic report only. A report supplied by a client is never evidence.
    pub fn inspect(&self, policy: &Policy, now: u64) -> Report {
        authentication::inspect(
            &self.sod,
            &self.dg1,
            self.dg11.as_deref().map(Vec::as_slice),
            policy,
            now,
        )
    }
    /// Requires signature, pinned country chain and fresh complete CRL together.
    /// The result cannot be deserialized or constructed from a diagnostic report.
    pub fn verify(&self, policy: &Policy, now: u64) -> Result<VerifiedDg1, VerificationError> {
        let report = self.inspect(policy, now);
        let claims = match mrz::claims(&self.dg1) {
            Ok(mut base) => {
                if let Some(raw_dg11) = self.dg11.as_deref() {
                    let parsed = dg11::parse(raw_dg11, &base)
                        .map_err(|_| VerificationError::InvalidEvidence)?;
                    base.birth_date_full = parsed.birth_date.clone();
                    base.full_name_dg11 = parsed.full_name.clone();
                }
                Some(base)
            }
            Err(_) => None,
        };
        authorize(report, claims, self.dg11.is_some(), now)
    }
}

/// Application-owned Japanese anchors are fixed in code. A policy can replace
/// revocation evidence, never enroll a SOD-embedded or caller-provided root.
pub struct Policy {
    crls: Vec<Vec<u8>>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            crls: vec![include_bytes!("passport/trust/jpn-20261201.crl").to_vec()],
        }
    }
}
impl Policy {
    /// Operational readiness without accepting a document or granting identity authority.
    /// Requires current pinned anchors and authenticated complete CRLs.
    pub fn valid_until(&self, now: u64) -> Result<u64, &'static str> {
        authentication::policy_valid_until(&self.crls, now)
    }
    pub fn fingerprint(&self) -> String {
        authentication::policy_fingerprint(&self.crls)
    }
    pub fn from_json(json: &str) -> Result<Self, &'static str> {
        Ok(Self {
            crls: authentication::policy_crls(json)?,
        })
    }
}

/// Exact signed MRZ semantics plus optional SOD-verified DG11 full date/name.
/// `*_mrz` dates remain YYMMDD; no address, document number, personal number,
/// portrait or complete MRZ is projected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dg1Claims {
    pub name_mrz: String,
    pub issuing_state: String,
    pub nationality: String,
    pub birth_date_mrz: String,
    pub expiry_date_mrz: String,
    pub sex_mrz: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub birth_date_full: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_name_dg11: Option<String>,
}
impl Drop for Dg1Claims {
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
/// Issuer-authenticated DG1 (and optional DG11) projection. Deliberately not `Deserialize`:
/// client reports cannot manufacture this result.
///
/// ```compile_fail
/// use mikaki_identity::passport::VerifiedDg1;
/// let forged: VerifiedDg1 = serde_json::from_str("{}").unwrap();
/// ```
pub struct VerifiedDg1 {
    claims: Dg1Claims,
    report: Report,
}
impl VerifiedDg1 {
    pub fn claims(&self) -> &Dg1Claims {
        &self.claims
    }
    pub fn report(&self) -> &Report {
        &self.report
    }
    /// Calendar age predicate derived solely from SOD-verified DG11 full birth date.
    /// Returns `None` when DG11 was absent or did not provide a valid 4-digit year.
    pub fn age_over(&self, threshold: u16, at: u64) -> Option<bool> {
        crate::claim_profile::age_over(self.claims.birth_date_full.as_deref()?, at, threshold)
    }
    /// Upper bound for the evidence's certificate/CRL checks, not passport expiry.
    pub fn evidence_valid_until(&self) -> u64 {
        self.report.valid_until.expect("verified deadline")
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum VerificationError {
    InvalidEvidence,
    UnsupportedEvidence,
    UntrustedIssuer,
    InvalidCertificate,
    RevocationUnknown,
    Revoked,
    InvalidTime,
}
impl std::fmt::Display for VerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::InvalidEvidence => "invalid_passport_evidence",
                Self::UnsupportedEvidence => "unsupported_passport_evidence",
                Self::UntrustedIssuer => "untrusted_passport_issuer",
                Self::InvalidCertificate => "invalid_passport_certificate",
                Self::RevocationUnknown => "passport_revocation_unknown",
                Self::Revoked => "passport_certificate_revoked",
                Self::InvalidTime => "invalid_passport_verification_time",
            }
        )
    }
}
impl std::error::Error for VerificationError {}
fn authorize(
    report: Report,
    claims: Option<Dg1Claims>,
    has_dg11: bool,
    now: u64,
) -> Result<VerifiedDg1, VerificationError> {
    match report.state {
        State::Unsupported => return Err(VerificationError::UnsupportedEvidence),
        State::Consistent => (),
        _ => return Err(VerificationError::InvalidEvidence),
    }
    let expected_groups: &[u8] = if has_dg11 { &[1, 11] } else { &[1] };
    if report.checked_data_groups != expected_groups {
        return Err(VerificationError::InvalidEvidence);
    }
    match report.issuer_trust {
        "csca_verified" => (),
        "unknown_issuer" | "not_configured" => return Err(VerificationError::UntrustedIssuer),
        _ => return Err(VerificationError::InvalidCertificate),
    }
    if report.checked_at != Some(now) || report.valid_until.is_none_or(|end| end <= now) {
        return Err(VerificationError::InvalidTime);
    }
    match report.revocation {
        "good" => (),
        "revoked" => return Err(VerificationError::Revoked),
        _ => return Err(VerificationError::RevocationUnknown),
    }
    Ok(VerifiedDg1 {
        claims: claims.ok_or(VerificationError::InvalidEvidence)?,
        report,
    })
}

#[cfg(test)]
mod tests;
