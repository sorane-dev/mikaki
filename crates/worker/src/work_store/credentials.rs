//! Operator-provisioned wrapping-key inspection/initialization retained for Phase 4c.
use super::*;
use zeroize::Zeroizing;

/// Operator-provisioned secret bindings and an external key-version floor.
pub fn credential_key(env: &worker::Env, version: u64) -> Result<WrappingKey> {
    let floor = env
        .var("WORK_CREDENTIAL_KEY_FLOOR")
        .map_err(|_| Denied::StaleAuthority)?
        .to_string()
        .parse::<u64>()
        .map_err(|_| Denied::InvalidInput)?;
    if floor == 0 || version < floor || version > MAX_STORED_INTEGER {
        return Err(Denied::StaleAuthority.into());
    }
    let secret = Zeroizing::new(
        env.secret(&format!("WORK_CREDENTIAL_KEY_V{version}"))
            .map_err(|_| Denied::StaleAuthority)?
            .to_string(),
    );
    Ok(WrappingKey::from_service_secret(version, &secret)?)
}

#[derive(Deserialize, serde::Serialize)]
pub struct CredentialKeyStatus {
    version: u64,
    fingerprint: String,
    state: String,
}

impl WorkStore {
    pub async fn credential_key_status(&self, version: u64) -> Result<Option<CredentialKeyStatus>> {
        self.current_authority_checkpoint().await?;
        let status = self
            .statement(
                "SELECT version,fingerprint,state FROM work_credential_key WHERE version=?1",
                &[number(version)?],
            )?
            .first::<CredentialKeyStatus>(None)
            .await?;
        self.current_authority_checkpoint().await?;
        Ok(status)
    }

    pub async fn initialize_credential_key(&self, key: &WrappingKey) -> Result<()> {
        self.current_authority_checkpoint().await?;
        if self.check_key(key, true).await.is_ok() {
            return Ok(());
        }
        let guard = opaque()?;
        let result = self
            .checkpoint_batch(vec![
                self.statement(
                    "INSERT INTO work_credential_key(version,fingerprint,state) SELECT ?1,?2,'active' WHERE NOT EXISTS(SELECT 1 FROM work_credential_key)",
                    &[number(key.version())?, text(&key.fingerprint().to_hex())],
                )?,
                self.statement(include_str!("../../sql/work/guard.sql"), &[text(&guard)])?,
                self.statement(
                    "INSERT INTO work_credential_key_audit VALUES(?1,?2,'active',unixepoch())",
                    &[text(&opaque()?), number(key.version())?],
                )?,
                self.statement("DELETE FROM work_transition_guard WHERE guard_id=?1", &[text(&guard)])?,
            ])
            .await;
        if self.check_key(key, true).await.is_ok() {
            self.current_authority_checkpoint().await?;
            return Ok(());
        }
        result?;
        Err(Denied::Conflict.into())
    }

    async fn check_key(&self, key: &WrappingKey, active: bool) -> Result<()> {
        let row: CredentialKeyStatus = self
            .first(
                "SELECT version,fingerprint,state FROM work_credential_key WHERE version=?1",
                &[number(key.version())?],
            )
            .await?;
        if row.fingerprint != key.fingerprint().to_hex()
            || row.state == "retired"
            || (active && row.state != "active")
        {
            return Err(Denied::StaleAuthority.into());
        }
        Ok(())
    }
}
