//! Minimal OP-owned D1 checkpoint and credential-key authority retained until Phase 4c.
mod checkpoint;
mod credentials;

use mikaki_auth::work::{Denied, Digest, MAX_STORED_INTEGER, WrappingKey};
use serde::Deserialize;
use wasm_bindgen::{JsCast, JsValue};
use worker::{D1Database, D1PreparedStatement};

pub use checkpoint::AuthorityCheckpoint;
pub use credentials::{CredentialKeyStatus, credential_key};

#[derive(Debug)]
pub enum StoreError {
    Denied(Denied),
    Storage(worker::Error),
}
pub type Result<T> = std::result::Result<T, StoreError>;

impl From<Denied> for StoreError {
    fn from(value: Denied) -> Self {
        Self::Denied(value)
    }
}
impl From<worker::Error> for StoreError {
    fn from(value: worker::Error) -> Self {
        Self::Storage(value)
    }
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied(reason) => write!(f, "work_denied:{reason}"),
            Self::Storage(_) => f.write_str("work_storage_unavailable"),
        }
    }
}
impl std::error::Error for StoreError {}

/// Request-scoped capability. Direct D1Database queries use the primary.
pub struct WorkStore {
    db: D1Database,
    checkpoint: Option<worker::Fetcher>,
}

impl WorkStore {
    fn statement(&self, sql: &str, values: &[JsValue]) -> Result<D1PreparedStatement> {
        Ok(self.db.prepare(sql).bind(values)?)
    }

    async fn first<T: serde::de::DeserializeOwned>(
        &self,
        sql: &str,
        values: &[JsValue],
    ) -> Result<T> {
        self.statement(sql, values)?
            .first::<T>(None)
            .await?
            .ok_or(StoreError::Denied(Denied::BindingMismatch))
    }
}

fn owner_id_shape(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
}

fn text(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn number(value: u64) -> Result<JsValue> {
    if value > MAX_STORED_INTEGER {
        return Err(Denied::InvalidInput.into());
    }
    Ok(JsValue::from_f64(value as f64))
}

fn opaque() -> Result<String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let value =
        js_sys::Reflect::get(&js_sys::global(), &text("crypto")).map_err(worker::Error::from)?;
    let crypto = value
        .dyn_into::<web_sys::Crypto>()
        .map_err(worker::Error::from)?;
    let mut bytes = [0; 32];
    crypto
        .get_random_values_with_u8_array(&mut bytes)
        .map_err(worker::Error::from)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
