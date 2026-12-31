//! Versioned trusted-storage codecs. No domain type implements Deserialize.
//! Decoding checks structure/digests, never authenticates a principal or supplies
//! current permission. The primary-store adapter supplies current mutable state.
use super::*;
use serde::de::DeserializeOwned;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<T> {
    version: u32,
    kind: String,
    data: T,
}

pub(super) fn encode<T: Serialize>(kind: &str, data: &T) -> Result<String, Denied> {
    let text = serde_json::to_string(&Record {
        version: 1,
        kind: kind.into(),
        data,
    })
    .map_err(|_| Denied::InvalidInput)?;
    if text.len() > 32768 {
        return Err(Denied::InvalidInput);
    }
    Ok(text)
}

pub(super) fn decode<T: DeserializeOwned>(kind: &str, text: &str) -> Result<T, Denied> {
    if text.len() > 32768 {
        return Err(Denied::InvalidInput);
    }
    let record: Record<T> = serde_json::from_str(text).map_err(|_| Denied::InvalidInput)?;
    if record.version != 1 || record.kind != kind {
        return Err(Denied::InvalidInput);
    }
    Ok(record.data)
}
