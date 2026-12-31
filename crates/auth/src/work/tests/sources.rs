use super::*;
use serde_json::{Value, json};

fn source() -> Value {
    json!({
        "source_id": "personal",
        "source_revision": 1,
        "role": "personal",
        "label": "Personal context",
        "repo_name": "personal-repo",
        "commit": "a".repeat(40),
        "tree": "b".repeat(40),
        "files": [{
            "path": "writing.md",
            "blob": "c".repeat(40),
            "mode": "100644",
            "bytes": 22,
            "sha256": Digest::from_bytes(Sha256::digest("結論から書く。\n".as_bytes()).into())
        }],
        "code": null
    })
}

fn registered(v: Value) -> Result<RegisteredSource, Denied> {
    RegisteredSource::from_verified_git(serde_json::from_value(v).unwrap())
}

#[test]
fn source_receipt_is_closed_bounded_metadata_without_owner_or_plaintext() {
    let s = registered(source()).unwrap();
    let body = s.authority_record().unwrap();
    assert!(!body.contains("結論から"));
    assert!(!body.contains("owner"));
    assert_eq!(
        RegisteredSource::restore_authority_record(&body)
            .unwrap()
            .authority_record()
            .unwrap(),
        body
    );
    for bad_path in ["../wallet", ".git/config", "a//b", "a\\b", ""] {
        let mut v = source();
        v["files"][0]["path"] = json!(bad_path);
        denied(registered(v), Denied::InvalidInput);
    }
    let mut v = source();
    v["files"][0]["mode"] = json!("120000");
    denied(registered(v), Denied::InvalidInput);
    let mut v = source();
    v["files"][0]["bytes"] = json!(16385);
    denied(registered(v), Denied::InvalidInput);
    let mut v = source();
    v["role"] = json!("code");
    denied(registered(v), Denied::InvalidInput);
    let mut v = source();
    v["owner"] = json!("foreign");
    assert!(serde_json::from_value::<SourceInput>(v).is_err());
}

#[test]
fn code_source_requires_empty_files_and_bounded_code_counts() {
    let mut v = source();
    v["role"] = json!("code");
    v["files"] = json!([]);
    v["code"] = json!({
        "commits": 2,
        "history_digest": "d".repeat(64),
        "objects": 6,
        "object_bytes": 500,
        "head_files": 1
    });
    let s = registered(v.clone()).unwrap();
    assert_eq!(s.role(), "code");
    assert_eq!(s.id(), "personal");
    assert_eq!(s.revision(), 1);
    assert_eq!(s.metadata()["source_id"], "personal");

    v["code"]["commits"] = json!(0);
    denied(registered(v), Denied::InvalidInput);
}
