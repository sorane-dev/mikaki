use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

mod sources;

fn denied<T>(result: Result<T, Denied>, expected: Denied) {
    assert_eq!(result.err(), Some(expected));
}

#[test]
fn wrapping_key_validates_version_encoding_and_length() {
    let valid_secret = URL_SAFE_NO_PAD.encode([7u8; 32]);
    let key = WrappingKey::from_service_secret(1, &valid_secret).unwrap();
    assert_eq!(key.version(), 1);
    let same = WrappingKey::from_service_secret(1, &valid_secret).unwrap();
    assert_eq!(key.fingerprint(), same.fingerprint());

    let other_secret = URL_SAFE_NO_PAD.encode([8u8; 32]);
    let other = WrappingKey::from_service_secret(1, &other_secret).unwrap();
    assert_ne!(key.fingerprint(), other.fingerprint());

    // Zero version and overflow above JS safe integer are rejected.
    denied(
        WrappingKey::from_service_secret(0, &valid_secret),
        Denied::InvalidInput,
    );
    denied(
        WrappingKey::from_service_secret(MAX_STORED_INTEGER + 1, &valid_secret),
        Denied::InvalidInput,
    );
    // Non-32-byte key and padded/non-canonical base64url are rejected.
    denied(
        WrappingKey::from_service_secret(1, &URL_SAFE_NO_PAD.encode([7u8; 31])),
        Denied::InvalidInput,
    );
    denied(
        WrappingKey::from_service_secret(1, &format!("{valid_secret}=")),
        Denied::InvalidInput,
    );
}

#[test]
fn digest_accepts_only_canonical_lower_hex() {
    let hex = "0a".repeat(32);
    let digest = Digest::parse_hex(&hex).unwrap();
    assert_eq!(digest.to_hex(), hex);
    denied(Digest::parse_hex(&hex.to_uppercase()), Denied::InvalidInput);
    denied(Digest::parse_hex(&"0a".repeat(31)), Denied::InvalidInput);
}

#[test]
fn record_codec_rejects_wrong_version_kind_or_oversized_payload() {
    let encoded = records::encode("source", &serde_json::json!({"ok": true})).unwrap();
    let decoded: serde_json::Value = records::decode("source", &encoded).unwrap();
    assert_eq!(decoded["ok"], true);
    denied(
        records::decode::<serde_json::Value>("other", &encoded),
        Denied::InvalidInput,
    );
    denied(
        records::decode::<serde_json::Value>(
            "source",
            r#"{"version":2,"kind":"source","data":{}}"#,
        ),
        Denied::InvalidInput,
    );
    denied(
        records::decode::<serde_json::Value>("source", &"x".repeat(32769)),
        Denied::InvalidInput,
    );
}
