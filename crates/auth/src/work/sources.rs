//! Registered source metadata is an operator/verified-Git capability, never an
//! owner upload. Owner/access/head authority stays in the OP's primary store.
use super::*;
use serde_json::{Value, json};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
    pub source_id: String,
    pub source_revision: u64,
    pub role: String,
    pub label: String,
    pub repo_name: String,
    pub commit: String,
    pub tree: String,
    pub files: Vec<SourceFile>,
    pub code: Option<SourceCode>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFile {
    pub path: String,
    pub blob: String,
    pub mode: String,
    pub bytes: u64,
    pub sha256: Digest,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCode {
    pub commits: u64,
    pub history_digest: Digest,
    pub objects: u64,
    pub object_bytes: u64,
    pub head_files: u64,
}
#[derive(Debug, Serialize)]
pub struct RegisteredSource {
    data: SourceInput,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    data: SourceInput,
}

fn sha1(value: &str) -> Result<(), Denied> {
    if git_oid(value)?.len() != 40 {
        return Err(Denied::InvalidInput);
    }
    Ok(())
}

fn path(value: &str) -> Result<(), Denied> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(|c| c.is_control() || c == '\\')
        || value.split('/').any(|p| {
            p.is_empty() || p == "." || p == ".." || p.to_ascii_lowercase().starts_with(".git")
        })
    {
        return Err(Denied::InvalidInput);
    }
    Ok(())
}

impl RegisteredSource {
    pub fn from_verified_git(data: SourceInput) -> Result<Self, Denied> {
        data.validate()?;
        let source = Self { data };
        source.authority_record()?;
        Ok(source)
    }
    pub fn restore_authority_record(body: &str) -> Result<Self, Denied> {
        let stored: Stored = records::decode("source", body)?;
        stored.data.validate()?;
        Ok(Self { data: stored.data })
    }
    pub fn authority_record(&self) -> Result<String, Denied> {
        records::encode("source", self)
    }
    pub fn id(&self) -> &str {
        &self.data.source_id
    }
    pub fn revision(&self) -> u64 {
        self.data.source_revision
    }
    pub fn role(&self) -> &str {
        &self.data.role
    }
    pub fn metadata(&self) -> Value {
        json!({"source_id":self.id(),"source_revision":self.revision(),"role":self.data.role,
            "label":self.data.label,"commit":self.data.commit,"tree":self.data.tree,"files":self.data.files,"code":self.data.code})
    }
}
impl SourceInput {
    fn validate(&self) -> Result<(), Denied> {
        Id::parse(&self.source_id)?;
        stored_number(self.source_revision, false)?;
        if !matches!(self.role.as_str(), "code" | "personal" | "project")
            || self.label.is_empty()
            || self.label.len() > 160
            || self.label.chars().any(char::is_control)
            || self.repo_name.is_empty()
            || self.repo_name.len() > 64
            || !self
                .repo_name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
            || !self.repo_name.as_bytes()[0].is_ascii_alphanumeric()
            || self.files.len() > 64
            || !self.files.windows(2).all(|w| w[0].path < w[1].path)
        {
            return Err(Denied::InvalidInput);
        }
        sha1(&self.commit)?;
        sha1(&self.tree)?;
        for f in &self.files {
            path(&f.path)?;
            sha1(&f.blob)?;
            if f.bytes > 16384 || !matches!(f.mode.as_str(), "100644" | "100755") {
                return Err(Denied::InvalidInput);
            }
        }
        match (&self.code, self.role.as_str()) {
            (Some(c), "code")
                if self.files.is_empty()
                    && c.commits > 0
                    && c.commits <= 4096
                    && c.objects >= c.commits
                    && c.objects <= 65536
                    && c.object_bytes <= 67108864
                    && c.head_files <= 8192 =>
            {
                Ok(())
            }
            (None, "personal" | "project") if !self.files.is_empty() => Ok(()),
            _ => Err(Denied::InvalidInput),
        }
    }
}
