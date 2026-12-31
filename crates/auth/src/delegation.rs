//! Portable IdP bounded-delegation domain rules (ADR 0019 Phase 4a).
//!
//! Decouples human consent records (`#352`), RFC 9396 RAR authorization details,
//! RFC 8693 / RFC 9449 DPoP-bound token narrowing, and AuthZEN-shaped runtime
//! authorization from any repository or execution-orchestrator backend.
//!
//! `from_authority` / `from_verified_*` constructors are trusted adapter boundaries,
//! not authentication mechanisms. Never deserialize untrusted HTTP claims into them.
//! Storage adapters must repeat every guard atomically against authoritative state.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

pub const RAR_TYPE_BOUNDED_DELEGATION: &str = "https://mikaki.org/rar/bounded-delegation/v1";
pub const CONSENT_SCHEMA_VERSION: u64 = 1;
pub const MAX_GRANT_SECONDS: u64 = 86_400;
pub const MAX_TOKEN_SECONDS: u64 = 3_600;
/// D1's JS binding represents integers as Numbers; never silently round guards.
pub const MAX_STORED_INTEGER: u64 = 9_007_199_254_740_991;

const MAX_DETAILS: usize = 8;
const MAX_LOCATIONS: usize = 8;
const MAX_ACTIONS: usize = 16;
const MAX_DATATYPES: usize = 16;
const MAX_LOCATION_LEN: usize = 256;
const MAX_TOKEN_LEN: usize = 64;
const MAX_LOCALE_LEN: usize = 32;

const AUTHZEN_SUBJECT_KIND: &str = "mikaki-workload-run";
const AUTHZEN_RESOURCE_KIND: &str = "mikaki-location";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    InvalidInput,
    UnsupportedType,
    UnsupportedAction,
    OwnerMismatch,
    InactiveOwner,
    Expired,
    ReviewMismatch,
    BindingMismatch,
    NarrowingViolation,
    StaleGrant,
    StalePolicy,
    StaleAuthority,
    Revoked,
    InvalidTransition,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Denied {}

/// A public digest or key thumbprint, never a private key or bearer credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Digest([u8; 32]);

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse_hex(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl Digest {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn parse_hex(value: &str) -> Result<Self, Denied> {
        if value.len() != 64 || !lower_hex(value) {
            return Err(Denied::InvalidInput);
        }
        let mut bytes = [0; 32];
        for (i, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let digit = |b: u8| {
                if b <= b'9' { b - b'0' } else { b - b'a' + 10 }
            };
            bytes[i] = digit(pair[0]) * 16 + digit(pair[1]);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
struct Id(String);

impl<'de> Deserialize<'de> for Id {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl Id {
    fn parse(value: &str) -> Result<Self, Denied> {
        if value.is_empty()
            || value.len() > 128
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
        {
            return Err(Denied::InvalidInput);
        }
        Ok(Self(value.into()))
    }
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn stored_number(value: u64, zero_allowed: bool) -> Result<(), Denied> {
    if value > MAX_STORED_INTEGER || (!zero_allowed && value == 0) {
        return Err(Denied::InvalidInput);
    }
    Ok(())
}

fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:-".contains(&b))
}

fn valid_locale(value: &str) -> bool {
    (2..=MAX_LOCALE_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_location(value: &str) -> bool {
    if value.len() > MAX_LOCATION_LEN {
        return false;
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.bytes().any(|b| {
            b.is_ascii_whitespace() || b.is_ascii_control() || matches!(b, b'?' | b'#' | b'@')
        })
    {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty()
}

fn deadline(now: u64, expires: u64, maximum: u64) -> Result<(), Denied> {
    stored_number(now, true)?;
    stored_number(expires, false)?;
    if expires <= now || expires - now > maximum {
        return Err(Denied::Expired);
    }
    Ok(())
}

fn unique_valid<F>(values: &[String], min: usize, max: usize, pred: F) -> Result<(), Denied>
where
    F: Fn(&str) -> bool,
{
    if values.len() < min || values.len() > max {
        return Err(Denied::InvalidInput);
    }
    let mut seen = BTreeSet::new();
    for item in values {
        if !pred(item) || !seen.insert(item.as_str()) {
            return Err(Denied::InvalidInput);
        }
    }
    Ok(())
}

/// Explicit length-prefixed, domain-separated SHA-256 encoding.
struct Hash(Sha256);

impl Hash {
    fn new(domain: &str) -> Self {
        let mut hash = Self(Sha256::new());
        hash.bytes(domain.as_bytes());
        hash
    }

    fn bytes(&mut self, value: &[u8]) {
        self.number(value.len() as u64);
        self.0.update(value);
    }

    fn text(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn number(&mut self, value: u64) {
        self.0.update(value.to_be_bytes());
    }

    fn text_list(&mut self, values: &[String]) {
        self.number(values.len() as u64);
        for item in values {
            self.text(item);
        }
    }

    fn detail(&mut self, detail: &AuthorizationDetail) {
        self.text(&detail.kind);
        self.text_list(&detail.locations);
        self.text_list(&detail.actions);
        self.text_list(&detail.datatypes);
        match &detail.identifier {
            Some(id) => {
                self.number(1);
                self.text(id);
            }
            None => self.number(0),
        }
    }

    fn details(&mut self, details: &[AuthorizationDetail]) {
        self.number(details.len() as u64);
        for detail in details {
            self.detail(detail);
        }
    }

    fn finish(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}

/// Current account facts read from the authority, including inactive tombstones.
#[derive(Debug)]
pub struct OwnerState {
    id: Id,
    epoch: u64,
    active: bool,
}

impl OwnerState {
    pub fn from_authority(id: &str, epoch: u64, active: bool) -> Result<Self, Denied> {
        stored_number(epoch, true)?;
        Ok(Self {
            id: Id::parse(id)?,
            epoch,
            active,
        })
    }
}

/// Construct only after the OP has authenticated the human session.
#[derive(Debug)]
pub struct OwnerSession {
    id: Id,
    epoch: u64,
    expires_at: u64,
}

impl OwnerSession {
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn from_verified_session(id: &str, epoch: u64, expires_at: u64) -> Result<Self, Denied> {
        stored_number(epoch, true)?;
        stored_number(expires_at, false)?;
        Ok(Self {
            id: Id::parse(id)?,
            epoch,
            expires_at,
        })
    }

    fn check(&self, environment: &Environment<'_>) -> Result<(), Denied> {
        environment.check_owner(&self.id, self.epoch)?;
        if environment.now >= self.expires_at {
            return Err(Denied::Expired);
        }
        Ok(())
    }
}

/// Authoritative owner state, policy revision, and service clock.
pub struct Environment<'a> {
    pub owner: &'a OwnerState,
    pub policy_revision: u64,
    pub now: u64,
}

impl Environment<'_> {
    fn check_owner(&self, id: &Id, epoch: u64) -> Result<(), Denied> {
        stored_number(self.policy_revision, false)?;
        stored_number(self.now, true)?;
        if &self.owner.id != id {
            return Err(Denied::OwnerMismatch);
        }
        if !self.owner.active {
            return Err(Denied::InactiveOwner);
        }
        if self.owner.epoch != epoch {
            return Err(Denied::StaleAuthority);
        }
        Ok(())
    }
}

/// RFC 9396 Rich Authorization Request object for bounded delegation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationDetail {
    #[serde(rename = "type")]
    pub kind: String,
    pub locations: Vec<String>,
    pub actions: Vec<String>,
    #[serde(default)]
    pub datatypes: Vec<String>,
    #[serde(default)]
    pub identifier: Option<String>,
}

impl AuthorizationDetail {
    pub fn validate(&self) -> Result<(), Denied> {
        if self.kind != RAR_TYPE_BOUNDED_DELEGATION {
            return Err(Denied::UnsupportedType);
        }
        unique_valid(&self.locations, 1, MAX_LOCATIONS, valid_location)?;
        unique_valid(&self.actions, 1, MAX_ACTIONS, valid_token)?;
        unique_valid(&self.datatypes, 0, MAX_DATATYPES, valid_token)?;
        if let Some(identifier) = &self.identifier {
            Id::parse(identifier)?;
        }
        Ok(())
    }

    /// Returns true when `self` stays strictly within or equal to `parent`.
    pub fn is_covered_by(&self, parent: &Self) -> bool {
        if self.kind != parent.kind {
            return false;
        }
        if let Some(parent_id) = &parent.identifier
            && self.identifier.as_deref() != Some(parent_id.as_str())
        {
            return false;
        }
        if !self.locations.iter().all(|l| parent.locations.contains(l)) {
            return false;
        }
        if !self.actions.iter().all(|a| parent.actions.contains(a)) {
            return false;
        }
        if !parent.datatypes.is_empty()
            && (self.datatypes.is_empty()
                || !self.datatypes.iter().all(|d| parent.datatypes.contains(d)))
        {
            return false;
        }
        true
    }

    pub fn permits(
        &self,
        location: &str,
        action: &str,
        identifier: Option<&str>,
        datatype: Option<&str>,
    ) -> bool {
        if !self.locations.iter().any(|l| l == location)
            || !self.actions.iter().any(|a| a == action)
        {
            return false;
        }
        if let Some(allowed_id) = &self.identifier
            && identifier != Some(allowed_id.as_str())
        {
            return false;
        }
        if !self.datatypes.is_empty() {
            let Some(requested_type) = datatype else {
                return false;
            };
            if !self.datatypes.iter().any(|d| d == requested_type) {
                return false;
            }
        }
        true
    }
}

fn validate_details(details: &[AuthorizationDetail]) -> Result<(), Denied> {
    if details.is_empty() || details.len() > MAX_DETAILS {
        return Err(Denied::InvalidInput);
    }
    for detail in details {
        detail.validate()?;
    }
    Ok(())
}

fn details_covered_by(
    children: &[AuthorizationDetail],
    parents: &[AuthorizationDetail],
) -> Result<(), Denied> {
    for child in children {
        if !parents.iter().any(|parent| child.is_covered_by(parent)) {
            return Err(Denied::NarrowingViolation);
        }
    }
    Ok(())
}

/// Reference to the human-visible consent prompt that produced a decision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPresentation {
    pub presentation_digest: Digest,
    pub locale: String,
    pub displayed_at: u64,
}

pub struct ConsentRecordInput {
    pub id: String,
    pub client_id: String,
    pub workload_id: String,
    pub presentation: ConsentPresentation,
    pub requested_details: Vec<AuthorizationDetail>,
    pub approved_details: Vec<AuthorizationDetail>,
    pub expires_at: u64,
}

/// Immutable, machine-readable human consent record (`#352`).
/// Separate from the live mutable grant: revoking a grant never rewrites consent.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ConsentRecord {
    schema_version: u64,
    id: Id,
    owner: Id,
    owner_epoch: u64,
    policy_revision: u64,
    client_id: Id,
    workload_id: Id,
    presentation: ConsentPresentation,
    requested_details: Vec<AuthorizationDetail>,
    approved_details: Vec<AuthorizationDetail>,
    recorded_at: u64,
    expires_at: u64,
    digest: Digest,
}

impl ConsentRecord {
    pub fn record(
        input: ConsentRecordInput,
        session: &OwnerSession,
        environment: &Environment<'_>,
    ) -> Result<Self, Denied> {
        session.check(environment)?;
        stored_number(input.presentation.displayed_at, true)?;
        if input.presentation.displayed_at > environment.now
            || !valid_locale(&input.presentation.locale)
        {
            return Err(Denied::InvalidInput);
        }
        deadline(environment.now, input.expires_at, MAX_GRANT_SECONDS)?;
        validate_details(&input.requested_details)?;
        validate_details(&input.approved_details)?;
        details_covered_by(&input.approved_details, &input.requested_details)?;

        let id = Id::parse(&input.id)?;
        let client_id = Id::parse(&input.client_id)?;
        let workload_id = Id::parse(&input.workload_id)?;
        let digest = Self::compute_digest(
            CONSENT_SCHEMA_VERSION,
            &id,
            &session.id,
            session.epoch,
            environment.policy_revision,
            &client_id,
            &workload_id,
            &input.presentation,
            &input.requested_details,
            &input.approved_details,
            environment.now,
            input.expires_at,
        );
        Ok(Self {
            schema_version: CONSENT_SCHEMA_VERSION,
            id,
            owner: session.id.clone(),
            owner_epoch: session.epoch,
            policy_revision: environment.policy_revision,
            client_id,
            workload_id,
            presentation: input.presentation,
            requested_details: input.requested_details,
            approved_details: input.approved_details,
            recorded_at: environment.now,
            expires_at: input.expires_at,
            digest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_digest(
        schema_version: u64,
        id: &Id,
        owner: &Id,
        owner_epoch: u64,
        policy_revision: u64,
        client_id: &Id,
        workload_id: &Id,
        presentation: &ConsentPresentation,
        requested_details: &[AuthorizationDetail],
        approved_details: &[AuthorizationDetail],
        recorded_at: u64,
        expires_at: u64,
    ) -> Digest {
        let mut hash = Hash::new("mikaki.delegation-consent.v1");
        hash.number(schema_version);
        hash.text(&id.0);
        hash.text(&owner.0);
        hash.number(owner_epoch);
        hash.number(policy_revision);
        hash.text(&client_id.0);
        hash.text(&workload_id.0);
        hash.bytes(&presentation.presentation_digest.0);
        hash.text(&presentation.locale);
        hash.number(presentation.displayed_at);
        hash.details(requested_details);
        hash.details(approved_details);
        hash.number(recorded_at);
        hash.number(expires_at);
        hash.finish()
    }

    pub fn id(&self) -> &str {
        &self.id.0
    }

    pub fn owner_id(&self) -> &str {
        &self.owner.0
    }

    pub fn client_id(&self) -> &str {
        &self.client_id.0
    }

    pub fn workload_id(&self) -> &str {
        &self.workload_id.0
    }

    pub fn approved_details(&self) -> &[AuthorizationDetail] {
        &self.approved_details
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn digest(&self) -> Digest {
        self.digest
    }

    pub fn authority_record(&self) -> Result<String, Denied> {
        serde_json::to_string(self).map_err(|_| Denied::InvalidInput)
    }

    pub fn restore_authority_record(text: &str) -> Result<Self, Denied> {
        let raw: StoredConsentRecord =
            serde_json::from_str(text).map_err(|_| Denied::InvalidInput)?;
        if raw.schema_version != CONSENT_SCHEMA_VERSION {
            return Err(Denied::InvalidInput);
        }
        stored_number(raw.owner_epoch, true)?;
        stored_number(raw.policy_revision, false)?;
        stored_number(raw.recorded_at, true)?;
        stored_number(raw.expires_at, false)?;
        stored_number(raw.presentation.displayed_at, true)?;
        if raw.presentation.displayed_at > raw.recorded_at
            || !valid_locale(&raw.presentation.locale)
        {
            return Err(Denied::InvalidInput);
        }
        deadline(raw.recorded_at, raw.expires_at, MAX_GRANT_SECONDS)?;
        validate_details(&raw.requested_details)?;
        validate_details(&raw.approved_details)?;
        details_covered_by(&raw.approved_details, &raw.requested_details)?;
        let expected = Self::compute_digest(
            raw.schema_version,
            &raw.id,
            &raw.owner,
            raw.owner_epoch,
            raw.policy_revision,
            &raw.client_id,
            &raw.workload_id,
            &raw.presentation,
            &raw.requested_details,
            &raw.approved_details,
            raw.recorded_at,
            raw.expires_at,
        );
        if raw.digest != expected {
            return Err(Denied::ReviewMismatch);
        }
        Ok(Self {
            schema_version: raw.schema_version,
            id: raw.id,
            owner: raw.owner,
            owner_epoch: raw.owner_epoch,
            policy_revision: raw.policy_revision,
            client_id: raw.client_id,
            workload_id: raw.workload_id,
            presentation: raw.presentation,
            requested_details: raw.requested_details,
            approved_details: raw.approved_details,
            recorded_at: raw.recorded_at,
            expires_at: raw.expires_at,
            digest: raw.digest,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredConsentRecord {
    schema_version: u64,
    id: Id,
    owner: Id,
    owner_epoch: u64,
    policy_revision: u64,
    client_id: Id,
    workload_id: Id,
    presentation: ConsentPresentation,
    requested_details: Vec<AuthorizationDetail>,
    approved_details: Vec<AuthorizationDetail>,
    recorded_at: u64,
    expires_at: u64,
    digest: Digest,
}

/// Verified requester and proof-key facts produced by an authentication adapter.
pub struct VerifiedActorFacts<'a> {
    pub issuer: &'a str,
    pub issuer_revision: u64,
    pub client: &'a str,
    pub workload: &'a str,
    pub run: &'a str,
    pub grant: &'a str,
    pub proof_key: Digest,
    pub expires_at: u64,
}

/// Trusted actor identity and DPoP proof key binding. No `Deserialize`.
#[derive(Debug)]
pub struct VerifiedActor {
    issuer: Id,
    issuer_revision: u64,
    client: Id,
    workload: Id,
    run: Id,
    grant: Id,
    proof_key: Digest,
    expires_at: u64,
}

impl VerifiedActor {
    pub fn from_verified_request(facts: VerifiedActorFacts<'_>) -> Result<Self, Denied> {
        stored_number(facts.issuer_revision, false)?;
        stored_number(facts.expires_at, false)?;
        Ok(Self {
            issuer: Id::parse(facts.issuer)?,
            issuer_revision: facts.issuer_revision,
            client: Id::parse(facts.client)?,
            workload: Id::parse(facts.workload)?,
            run: Id::parse(facts.run)?,
            grant: Id::parse(facts.grant)?,
            proof_key: facts.proof_key,
            expires_at: facts.expires_at,
        })
    }

    pub fn run_id(&self) -> &str {
        &self.run.0
    }

    pub fn client_id(&self) -> &str {
        &self.client.0
    }

    pub fn workload_id(&self) -> &str {
        &self.workload.0
    }

    pub fn grant_id(&self) -> &str {
        &self.grant.0
    }

    pub fn proof_key(&self) -> Digest {
        self.proof_key
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Authoritative mutable delegation grant derived from an immutable `ConsentRecord`.
#[derive(Debug, Serialize)]
pub struct DelegationGrant {
    id: Id,
    #[serde(skip)]
    revision: u64,
    owner: Id,
    owner_epoch: u64,
    policy_revision: u64,
    client_id: Id,
    workload_id: Id,
    consent_id: Id,
    consent_digest: Digest,
    approved_details: Vec<AuthorizationDetail>,
    expires_at: u64,
    #[serde(skip)]
    revoked: bool,
}

impl DelegationGrant {
    pub fn issue(
        id: &str,
        consent: &ConsentRecord,
        reviewed_digest: Digest,
        session: &OwnerSession,
        environment: &Environment<'_>,
    ) -> Result<Self, Denied> {
        session.check(environment)?;
        if session.id != consent.owner {
            return Err(Denied::OwnerMismatch);
        }
        if session.epoch != consent.owner_epoch {
            return Err(Denied::StaleAuthority);
        }
        if environment.policy_revision != consent.policy_revision {
            return Err(Denied::StalePolicy);
        }
        if reviewed_digest != consent.digest {
            return Err(Denied::ReviewMismatch);
        }
        if environment.now >= consent.expires_at {
            return Err(Denied::Expired);
        }
        Ok(Self {
            id: Id::parse(id)?,
            revision: 1,
            owner: consent.owner.clone(),
            owner_epoch: consent.owner_epoch,
            policy_revision: consent.policy_revision,
            client_id: consent.client_id.clone(),
            workload_id: consent.workload_id.clone(),
            consent_id: consent.id.clone(),
            consent_digest: consent.digest,
            approved_details: consent.approved_details.clone(),
            expires_at: consent.expires_at,
            revoked: false,
        })
    }

    pub fn id(&self) -> &str {
        &self.id.0
    }

    pub fn owner_id(&self) -> &str {
        &self.owner.0
    }

    pub fn client_id(&self) -> &str {
        &self.client_id.0
    }

    pub fn workload_id(&self) -> &str {
        &self.workload_id.0
    }

    pub fn consent_id(&self) -> &str {
        &self.consent_id.0
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked
    }

    pub fn consent_digest(&self) -> Digest {
        self.consent_digest
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn revoke(&mut self) -> Result<(), Denied> {
        if !self.revoked {
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or(Denied::InvalidTransition)?;
            self.revoked = true;
        }
        Ok(())
    }

    pub fn authority_record(&self) -> Result<String, Denied> {
        serde_json::to_string(self).map_err(|_| Denied::InvalidInput)
    }

    pub fn restore_authority_record(
        text: &str,
        revision: u64,
        revoked: bool,
    ) -> Result<Self, Denied> {
        let raw: StoredDelegationGrant =
            serde_json::from_str(text).map_err(|_| Denied::InvalidInput)?;
        stored_number(revision, false)?;
        if (!revoked && revision != 1) || (revoked && revision < 2) {
            return Err(Denied::InvalidTransition);
        }
        stored_number(raw.owner_epoch, true)?;
        stored_number(raw.policy_revision, false)?;
        stored_number(raw.expires_at, false)?;
        validate_details(&raw.approved_details)?;
        Ok(Self {
            id: raw.id,
            revision,
            owner: raw.owner,
            owner_epoch: raw.owner_epoch,
            policy_revision: raw.policy_revision,
            client_id: raw.client_id,
            workload_id: raw.workload_id,
            consent_id: raw.consent_id,
            consent_digest: raw.consent_digest,
            approved_details: raw.approved_details,
            expires_at: raw.expires_at,
            revoked,
        })
    }

    fn check_live(
        &self,
        consent: &ConsentRecord,
        actor: &VerifiedActor,
        environment: &Environment<'_>,
    ) -> Result<(), Denied> {
        environment.check_owner(&self.owner, self.owner_epoch)?;
        if environment.policy_revision != self.policy_revision {
            return Err(Denied::StalePolicy);
        }
        if self.revoked {
            return Err(Denied::Revoked);
        }
        if environment.now >= self.expires_at || environment.now >= consent.expires_at {
            return Err(Denied::Expired);
        }
        if self.consent_id != consent.id
            || self.consent_digest != consent.digest
            || self.owner != consent.owner
            || self.owner_epoch != consent.owner_epoch
            || self.policy_revision != consent.policy_revision
            || self.client_id != consent.client_id
            || self.workload_id != consent.workload_id
        {
            return Err(Denied::BindingMismatch);
        }
        if actor.grant != self.id
            || actor.client != self.client_id
            || actor.workload != self.workload_id
        {
            return Err(Denied::BindingMismatch);
        }
        if environment.now >= actor.expires_at {
            return Err(Denied::Expired);
        }
        Ok(())
    }

    /// RFC 8693 token exchange narrowed against the live grant and bound to the DPoP key.
    pub fn exchange_token(
        &self,
        consent: &ConsentRecord,
        actor: &VerifiedActor,
        request: &TokenExchangeRequest,
        environment: &Environment<'_>,
    ) -> Result<IssuedDelegatedToken, Denied> {
        self.check_live(consent, actor, environment)?;
        validate_details(&request.requested_details)?;
        details_covered_by(&request.requested_details, &self.approved_details)?;
        deadline(environment.now, request.expires_at, MAX_TOKEN_SECONDS)?;
        let cap = self
            .expires_at
            .min(actor.expires_at)
            .min(consent.expires_at);
        if request.expires_at > cap {
            return Err(Denied::Expired);
        }
        Ok(IssuedDelegatedToken {
            sub: self.owner.clone(),
            act_sub: actor.workload.clone(),
            run: actor.run.clone(),
            client: actor.client.clone(),
            issuer: actor.issuer.clone(),
            issuer_revision: actor.issuer_revision,
            grant_id: self.id.clone(),
            grant_revision: self.revision,
            consent_digest: self.consent_digest,
            cnf_jkt: actor.proof_key,
            authorization_details: request.requested_details.clone(),
            issued_at: environment.now,
            expires_at: request.expires_at,
        })
    }

    /// AuthZEN-shaped runtime evaluation producing an exact transactional guard.
    pub fn authorize(
        &self,
        consent: &ConsentRecord,
        actor: &VerifiedActor,
        evaluation: &AuthzenEvaluation<'_>,
        environment: &Environment<'_>,
    ) -> Result<EnforcementGuard, Denied> {
        self.check_live(consent, actor, environment)?;
        if evaluation.subject.kind != AUTHZEN_SUBJECT_KIND
            || evaluation.subject.id != actor.run.0
            || evaluation.resource.kind != AUTHZEN_RESOURCE_KIND
        {
            return Err(Denied::BindingMismatch);
        }
        if !valid_location(evaluation.resource.id) || !valid_token(evaluation.action.name) {
            return Err(Denied::InvalidInput);
        }
        let permitted = self.approved_details.iter().any(|detail| {
            detail.permits(
                evaluation.resource.id,
                evaluation.action.name,
                evaluation.resource.identifier,
                evaluation.resource.datatype,
            )
        });
        if !permitted {
            return Err(Denied::UnsupportedAction);
        }
        Ok(EnforcementGuard {
            owner: self.owner.clone(),
            owner_epoch: self.owner_epoch,
            policy_revision: environment.policy_revision,
            grant_id: self.id.clone(),
            grant_revision: self.revision,
            consent_digest: self.consent_digest,
            client: actor.client.clone(),
            workload: actor.workload.clone(),
            run: actor.run.clone(),
            proof_key: actor.proof_key,
            effective_expires_at: self
                .expires_at
                .min(actor.expires_at)
                .min(consent.expires_at),
            decision: true,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDelegationGrant {
    id: Id,
    owner: Id,
    owner_epoch: u64,
    policy_revision: u64,
    client_id: Id,
    workload_id: Id,
    consent_id: Id,
    consent_digest: Digest,
    approved_details: Vec<AuthorizationDetail>,
    expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenExchangeRequest {
    pub requested_details: Vec<AuthorizationDetail>,
    pub expires_at: u64,
}

/// Narrowed, DPoP-bound token claim set (`act.sub`, `cnf.jkt`). No `Deserialize`.
#[must_use = "sign and issue only after committing the corresponding audit record"]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IssuedDelegatedToken {
    sub: Id,
    act_sub: Id,
    run: Id,
    client: Id,
    issuer: Id,
    issuer_revision: u64,
    grant_id: Id,
    grant_revision: u64,
    consent_digest: Digest,
    cnf_jkt: Digest,
    authorization_details: Vec<AuthorizationDetail>,
    issued_at: u64,
    expires_at: u64,
}

impl IssuedDelegatedToken {
    pub fn sub(&self) -> &str {
        &self.sub.0
    }

    pub fn act_sub(&self) -> &str {
        &self.act_sub.0
    }

    pub fn run_id(&self) -> &str {
        &self.run.0
    }

    pub fn client_id(&self) -> &str {
        &self.client.0
    }

    pub fn consent_digest(&self) -> Digest {
        self.consent_digest
    }

    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    pub fn grant_id(&self) -> &str {
        &self.grant_id.0
    }

    pub fn grant_revision(&self) -> u64 {
        self.grant_revision
    }

    pub fn cnf_jkt(&self) -> Digest {
        self.cnf_jkt
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn authorization_details(&self) -> &[AuthorizationDetail] {
        &self.authorization_details
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuthzenSubject<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: &'a str,
}

impl<'a> AuthzenSubject<'a> {
    pub fn workload_run(run_id: &'a str) -> Self {
        Self {
            kind: AUTHZEN_SUBJECT_KIND,
            id: run_id,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuthzenAction<'a> {
    pub name: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuthzenResource<'a> {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identifier: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub datatype: Option<&'a str>,
}

impl<'a> AuthzenResource<'a> {
    pub fn location(uri: &'a str, identifier: Option<&'a str>, datatype: Option<&'a str>) -> Self {
        Self {
            kind: AUTHZEN_RESOURCE_KIND,
            id: uri,
            identifier,
            datatype,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuthzenEvaluation<'a> {
    pub subject: AuthzenSubject<'a>,
    pub action: AuthzenAction<'a>,
    pub resource: AuthzenResource<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct AuthzenDecision {
    pub decision: bool,
}

/// Exact authoritative read set to confirm atomically before executing an operation.
#[must_use = "confirm this read set against current primary state before enforcing access"]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EnforcementGuard {
    owner: Id,
    owner_epoch: u64,
    policy_revision: u64,
    grant_id: Id,
    grant_revision: u64,
    consent_digest: Digest,
    client: Id,
    workload: Id,
    run: Id,
    proof_key: Digest,
    effective_expires_at: u64,
    decision: bool,
}

impl EnforcementGuard {
    pub fn confirm(self, current: Self) -> Result<AuthzenDecision, Denied> {
        if self != current {
            return Err(Denied::StaleAuthority);
        }
        Ok(AuthzenDecision {
            decision: self.decision,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> Digest {
        Digest::from_bytes([byte; 32])
    }

    fn base_detail() -> AuthorizationDetail {
        AuthorizationDetail {
            kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
            locations: vec![
                "https://rs.example.org/items".into(),
                "https://rs.example.org/archive".into(),
            ],
            actions: vec!["read".into(), "list".into()],
            datatypes: vec!["profile".into(), "receipt".into()],
            identifier: None,
        }
    }

    fn consent_input(now: u64) -> ConsentRecordInput {
        ConsentRecordInput {
            id: "consent-1".into(),
            client_id: "ref-client".into(),
            workload_id: "agent-alpha".into(),
            presentation: ConsentPresentation {
                presentation_digest: digest(0x11),
                locale: "ja-JP".into(),
                displayed_at: now.saturating_sub(5),
            },
            requested_details: vec![base_detail()],
            approved_details: vec![AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/items".into()],
                actions: vec!["read".into(), "list".into()],
                datatypes: vec!["profile".into()],
                identifier: Some("item-42".into()),
            }],
            expires_at: now + 3_600,
        }
    }

    fn actor(now: u64, grant: &str, key: Digest) -> VerifiedActor {
        VerifiedActor::from_verified_request(VerifiedActorFacts {
            issuer: "mikaki-op",
            issuer_revision: 1,
            client: "ref-client",
            workload: "agent-alpha",
            run: "run-1",
            grant,
            proof_key: key,
            expires_at: now + 1_800,
        })
        .unwrap()
    }

    #[test]
    fn full_lifecycle_narrows_and_revokes_cleanly() {
        let now = 1_700_000_000;
        let owner = OwnerState::from_authority("owner-1", 3, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 3, now + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 7,
            now,
        };

        let consent = ConsentRecord::record(consent_input(now), &session, &env).unwrap();
        let mut grant =
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &session, &env).unwrap();
        let act = actor(now, "grant-1", digest(0xaa));

        let exchange = TokenExchangeRequest {
            requested_details: vec![AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/items".into()],
                actions: vec!["read".into()],
                datatypes: vec!["profile".into()],
                identifier: Some("item-42".into()),
            }],
            expires_at: now + 300,
        };
        let token = grant
            .exchange_token(&consent, &act, &exchange, &env)
            .unwrap();
        assert_eq!(token.sub(), "owner-1");
        assert_eq!(token.act_sub(), "agent-alpha");
        assert_eq!(token.run_id(), "run-1");
        assert_eq!(token.grant_id(), "grant-1");
        assert_eq!(token.grant_revision(), 1);
        assert_eq!(token.cnf_jkt(), digest(0xaa));
        assert_eq!(token.expires_at(), now + 300);

        let eval = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-1"),
            action: AuthzenAction { name: "read" },
            resource: AuthzenResource::location(
                "https://rs.example.org/items",
                Some("item-42"),
                Some("profile"),
            ),
        };
        let guard = grant.authorize(&consent, &act, &eval, &env).unwrap();
        let current = grant.authorize(&consent, &act, &eval, &env).unwrap();
        assert!(guard.confirm(current).unwrap().decision);

        grant.revoke().unwrap();
        assert!(grant.is_revoked());
        assert_eq!(grant.revision(), 2);
        // Revoking is idempotent.
        grant.revoke().unwrap();
        assert_eq!(grant.revision(), 2);
        // Consent record remains unchanged after revocation.
        assert_eq!(consent.id(), "consent-1");
        assert_eq!(
            grant.exchange_token(&consent, &act, &exchange, &env),
            Err(Denied::Revoked)
        );
        assert_eq!(
            grant.authorize(&consent, &act, &eval, &env),
            Err(Denied::Revoked)
        );
    }

    #[test]
    fn rejects_unknown_rar_types_fields_and_invalid_locations() {
        let now = 1_700_000_000;
        let owner = OwnerState::from_authority("owner-1", 1, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 1, now + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 1,
            now,
        };

        let mut bad_type = consent_input(now);
        bad_type.requested_details[0].kind = "https://other.example/rar".into();
        assert_eq!(
            ConsentRecord::record(bad_type, &session, &env),
            Err(Denied::UnsupportedType)
        );

        let unknown_field = r#"{"type":"https://mikaki.org/rar/bounded-delegation/v1","locations":["https://rs.example.org/items"],"actions":["read"],"extra":true}"#;
        assert!(serde_json::from_str::<AuthorizationDetail>(unknown_field).is_err());

        for bad_uri in [
            "http://rs.example.org/items",
            "https://rs.example.org/items?foo=bar",
            "https://rs.example.org/items#frag",
            "https://user@rs.example.org/items",
            "https:///no-host",
        ] {
            let mut input = consent_input(now);
            input.requested_details[0].locations = vec![bad_uri.into()];
            assert_eq!(
                ConsentRecord::record(input, &session, &env),
                Err(Denied::InvalidInput),
                "expected rejection for {bad_uri}"
            );
        }

        let mut duplicate = consent_input(now);
        duplicate.requested_details[0].locations = vec![
            "https://rs.example.org/items".into(),
            "https://rs.example.org/items".into(),
        ];
        assert_eq!(
            ConsentRecord::record(duplicate, &session, &env),
            Err(Denied::InvalidInput)
        );
    }

    #[test]
    fn enforces_narrowing_on_consent_exchange_and_runtime() {
        let now = 1_700_000_000;
        let owner = OwnerState::from_authority("owner-1", 1, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 1, now + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 1,
            now,
        };

        let mut widen_action = consent_input(now);
        widen_action.approved_details[0].actions = vec!["write".into()];
        assert_eq!(
            ConsentRecord::record(widen_action, &session, &env),
            Err(Denied::NarrowingViolation)
        );

        let consent = ConsentRecord::record(consent_input(now), &session, &env).unwrap();
        let grant =
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &session, &env).unwrap();
        let act = actor(now, "grant-1", digest(0xaa));

        for req_detail in [
            AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/archive".into()],
                actions: vec!["read".into()],
                datatypes: vec!["profile".into()],
                identifier: Some("item-42".into()),
            },
            AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/items".into()],
                actions: vec!["read".into()],
                datatypes: vec!["receipt".into()],
                identifier: Some("item-42".into()),
            },
            AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/items".into()],
                actions: vec!["read".into()],
                datatypes: vec!["profile".into()],
                identifier: Some("item-99".into()),
            },
            AuthorizationDetail {
                kind: RAR_TYPE_BOUNDED_DELEGATION.into(),
                locations: vec!["https://rs.example.org/items".into()],
                actions: vec!["read".into()],
                datatypes: vec![],
                identifier: Some("item-42".into()),
            },
        ] {
            let req = TokenExchangeRequest {
                requested_details: vec![req_detail],
                expires_at: now + 300,
            };
            assert_eq!(
                grant.exchange_token(&consent, &act, &req, &env),
                Err(Denied::NarrowingViolation)
            );
        }

        // Wrong identifier at runtime must fail.
        let wrong_id = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-1"),
            action: AuthzenAction { name: "read" },
            resource: AuthzenResource::location(
                "https://rs.example.org/items",
                Some("item-99"),
                Some("profile"),
            ),
        };
        assert_eq!(
            grant.authorize(&consent, &act, &wrong_id, &env),
            Err(Denied::UnsupportedAction)
        );
    }

    #[test]
    fn enforces_expiry_and_authority_drift() {
        let now = 1_700_000_000;
        let owner = OwnerState::from_authority("owner-1", 1, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 1, now + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 1,
            now,
        };

        let consent = ConsentRecord::record(consent_input(now), &session, &env).unwrap();
        assert_eq!(
            DelegationGrant::issue("grant-1", &consent, digest(0xff), &session, &env).unwrap_err(),
            Denied::ReviewMismatch
        );

        let other_session = OwnerSession::from_verified_session("owner-2", 1, now + 600).unwrap();
        assert_eq!(
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &other_session, &env)
                .unwrap_err(),
            Denied::OwnerMismatch
        );

        let grant =
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &session, &env).unwrap();
        let act = actor(now, "grant-1", digest(0xaa));
        let req = TokenExchangeRequest {
            requested_details: consent.approved_details().to_vec(),
            expires_at: now + MAX_TOKEN_SECONDS + 1,
        };
        assert_eq!(
            grant.exchange_token(&consent, &act, &req, &env),
            Err(Denied::Expired)
        );

        let req_exceeds_actor = TokenExchangeRequest {
            requested_details: consent.approved_details().to_vec(),
            expires_at: act.expires_at() + 1,
        };
        assert_eq!(
            grant.exchange_token(&consent, &act, &req_exceeds_actor, &env),
            Err(Denied::Expired)
        );

        let stale_owner = OwnerState::from_authority("owner-1", 2, true).unwrap();
        let stale_env = Environment {
            owner: &stale_owner,
            policy_revision: 1,
            now,
        };
        let ok_req = TokenExchangeRequest {
            requested_details: consent.approved_details().to_vec(),
            expires_at: now + 300,
        };
        assert_eq!(
            grant.exchange_token(&consent, &act, &ok_req, &stale_env),
            Err(Denied::StaleAuthority)
        );

        let inactive_owner = OwnerState::from_authority("owner-1", 1, false).unwrap();
        let inactive_env = Environment {
            owner: &inactive_owner,
            policy_revision: 1,
            now,
        };
        assert_eq!(
            grant.exchange_token(&consent, &act, &ok_req, &inactive_env),
            Err(Denied::InactiveOwner)
        );

        let policy_env = Environment {
            owner: &owner,
            policy_revision: 2,
            now,
        };
        assert_eq!(
            grant.exchange_token(&consent, &act, &ok_req, &policy_env),
            Err(Denied::StalePolicy)
        );

        let wrong_actor = actor(now, "grant-other", digest(0xaa));
        assert_eq!(
            grant.exchange_token(&consent, &wrong_actor, &ok_req, &env),
            Err(Denied::BindingMismatch)
        );

        let eval = AuthzenEvaluation {
            subject: AuthzenSubject::workload_run("run-1"),
            action: AuthzenAction { name: "read" },
            resource: AuthzenResource::location(
                "https://rs.example.org/items",
                Some("item-42"),
                Some("profile"),
            ),
        };
        let guard = grant.authorize(&consent, &act, &eval, &env).unwrap();
        let rotated_key_actor = actor(now, "grant-1", digest(0xbb));
        let rotated_guard = grant
            .authorize(&consent, &rotated_key_actor, &eval, &env)
            .unwrap();
        assert_eq!(guard.confirm(rotated_guard), Err(Denied::StaleAuthority));
    }

    #[test]
    fn authority_record_round_trips_and_rejects_tampering() {
        let now = 1_700_000_000;
        let owner = OwnerState::from_authority("owner-1", 1, true).unwrap();
        let session = OwnerSession::from_verified_session("owner-1", 1, now + 600).unwrap();
        let env = Environment {
            owner: &owner,
            policy_revision: 4,
            now,
        };

        let consent = ConsentRecord::record(consent_input(now), &session, &env).unwrap();
        let consent_json = consent.authority_record().unwrap();
        let restored_consent = ConsentRecord::restore_authority_record(&consent_json).unwrap();
        assert_eq!(restored_consent, consent);

        let tampered_consent = consent_json.replace("item-42", "item-99");
        assert_eq!(
            ConsentRecord::restore_authority_record(&tampered_consent),
            Err(Denied::ReviewMismatch)
        );

        let mut grant =
            DelegationGrant::issue("grant-1", &consent, consent.digest(), &session, &env).unwrap();
        let grant_json = grant.authority_record().unwrap();
        let restored_grant =
            DelegationGrant::restore_authority_record(&grant_json, 1, false).unwrap();
        assert_eq!(restored_grant.id(), grant.id());
        assert_eq!(restored_grant.consent_digest(), consent.digest());
        assert_eq!(
            DelegationGrant::restore_authority_record(&grant_json, 1, true).unwrap_err(),
            Denied::InvalidTransition
        );
        assert_eq!(
            DelegationGrant::restore_authority_record(&grant_json, 2, false).unwrap_err(),
            Denied::InvalidTransition
        );

        grant.revoke().unwrap();
        let revoked_grant =
            DelegationGrant::restore_authority_record(&grant_json, 2, true).unwrap();
        assert!(revoked_grant.is_revoked());
        assert_eq!(revoked_grant.revision(), 2);
    }
}
