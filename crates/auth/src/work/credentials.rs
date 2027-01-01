//! Minimal operator wrapping-key parser and fingerprint retained until ADR 0019 Phase 4c.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

pub struct WrappingKey {
    version: u64,
    bytes: Zeroizing<[u8; 32]>,
}

fn decode_secret(value: &str) -> Result<Zeroizing<Vec<u8>>, Denied> {
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|_| Denied::InvalidInput)?,
    );
    let canonical = Zeroizing::new(URL_SAFE_NO_PAD.encode(&*bytes));
    if canonical.as_str() != value {
        return Err(Denied::InvalidInput);
    }
    Ok(bytes)
}
impl WrappingKey {
    pub fn from_service_secret(version: u64, secret: &str) -> Result<Self, Denied> {
        stored_number(version, false)?;
        let bytes = decode_secret(secret)?;
        if bytes.len() != 32 {
            return Err(Denied::InvalidInput);
        }
        let mut raw = Zeroizing::new([0; 32]);
        raw.copy_from_slice(&bytes);
        Ok(Self {
            version,
            bytes: raw,
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn fingerprint(&self) -> Digest {
        let mut h = Hash::new("mikaki.work-credential-key.v1");
        h.bytes(&*self.bytes);
        h.finish()
    }
}
