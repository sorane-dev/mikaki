//! Minimal OP-owned work authority and wrapping-key types retained until ADR 0019 Phase 4c.
//!
//! Full repository-work orchestration modules were retired in Phase 4b-2;
//! portable bounded delegation lives in [`crate::delegation`].

mod credentials;
mod records;
mod sources;
#[cfg(test)]
mod tests;

pub use credentials::WrappingKey;
pub use sources::{RegisteredSource, SourceCode, SourceFile, SourceInput};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// D1's JS binding represents integers as Numbers; never silently round guards.
pub const MAX_STORED_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denied {
    InvalidInput,
    UnsupportedAction,
    OwnerMismatch,
    InactiveOwner,
    Expired,
    ReviewMismatch,
    BindingMismatch,
    StaleRequest,
    StalePolicy,
    StaleTarget,
    StaleAuthority,
    Revoked,
    InvalidTransition,
    Conflict,
    CapacityExceeded,
}

/// A public digest / key thumbprint, never a private key or access credential.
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

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Denied {}

fn stored_number(value: u64, zero_allowed: bool) -> Result<(), Denied> {
    if value > MAX_STORED_INTEGER || (!zero_allowed && value == 0) {
        return Err(Denied::InvalidInput);
    }
    Ok(())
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

fn git_oid(value: &str) -> Result<String, Denied> {
    if !matches!(value.len(), 40 | 64) || !lower_hex(value) {
        return Err(Denied::InvalidInput);
    }
    Ok(value.into())
}

/// Explicit field encoding: each UTF-8/byte field has a u64 big-endian length;
/// integers are u64 big-endian. Call sites fix field order and a domain tag.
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
    fn number(&mut self, value: u64) {
        self.0.update(value.to_be_bytes());
    }
    fn finish(self) -> Digest {
        Digest(self.0.finalize().into())
    }
}
