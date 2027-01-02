pub(crate) use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
pub(crate) use mikaki_identity::{
    issuance::{self, PublicJwk},
    presentation::{self, VerifierRegistration},
};
pub(crate) use p256::ecdsa::{Signature, SigningKey, signature::Verifier};
pub(crate) use serde_json::{Value, json};
pub(crate) use sha2::{Digest, Sha256};

pub(crate) const NOW: u64 = 1790812800;
pub(crate) const VCT: &str = "https://issuer.example/identity/issuer/types/linked-document";
pub(crate) fn verifier() -> SigningKey {
    SigningKey::from_slice(&[5; 32]).unwrap()
}
pub(crate) fn registry() -> VerifierRegistration {
    VerifierRegistration {
        client_id: "verifier".into(),
        name: "Fixture verifier".into(),
        response_uri: "https://verifier.example/response".into(),
        kid: "key".into(),
        jwk: PublicJwk::from_key(verifier().verifying_key()),
        certificate_trust: None,
        response_encryption: None,
        profile: mikaki_identity::presentation::Profile::Oid4vpFinal,
    }
}
pub(crate) fn claims() -> Value {
    json!({"iss":"verifier","aud":"https://self-issued.me/v2","client_id":"verifier","response_type":"vp_token","response_mode":"direct_post","response_uri":"https://verifier.example/response","nonce":"N".repeat(43),"state":"S".repeat(43),"iat":NOW,"exp":NOW+120,"dcql_query":{"credentials":[{"id":"identity","format":"dc+sd-jwt","meta":{"vct_values":[VCT]},"claims":[{"path":["name"]}]}]}})
}
pub(crate) fn signed(c: Value) -> String {
    issuance::sign_jwt(
        &verifier(),
        json!({"typ":"oauth-authz-req+jwt","alg":"ES256","kid":"key"}),
        c,
    )
    .unwrap()
}

pub(crate) fn request_key_claims(byte: u8) -> Value {
    let jwk = PublicJwk::from_key(SigningKey::from_slice(&[byte; 32]).unwrap().verifying_key());
    let mut c = claims();
    c["response_mode"] = json!("direct_post.jwt");
    let mut key = serde_json::to_value(jwk).unwrap();
    key["kid"] = json!("recipient");
    key["alg"] = json!("ECDH-ES");
    key["use"] = json!("enc");
    c["client_metadata"] = json!({"jwks":{"keys":[key]},"encrypted_response_enc_values_supported":["A128GCM","A256GCM"]});
    c
}
pub(crate) fn request_key_registry() -> VerifierRegistration {
    let mut r = registry();
    r.profile = presentation::Profile::Oid4vpFinalRequestKeys;
    r
}

pub(crate) fn reader_certificate(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/trust/{name}.der",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}
pub(crate) fn x509_registry() -> VerifierRegistration {
    use base64::engine::general_purpose::STANDARD;
    let mut r = request_key_registry();
    r.profile = presentation::Profile::Oid4vpFinalX509Hash;
    r.client_id = format!(
        "x509_hash:{}",
        B64.encode(Sha256::digest(reader_certificate("leaf")))
    );
    r.certificate_trust = Some(mikaki_identity::certificate::ReaderTrust {
        trust_anchors: vec![STANDARD.encode(reader_certificate("root"))],
        dns_name: None,
        revocation: None,
    });
    r
}
pub(crate) fn x509_claims() -> Value {
    let mut c = request_key_claims(6);
    c["client_id"] = json!(x509_registry().client_id);
    c.as_object_mut().unwrap().remove("iss");
    c["client_metadata"]["vp_formats_supported"] = json!({"dc+sd-jwt":{"sd-jwt_alg_values":["ES256"],"kb-jwt_alg_values":["ES256"]},"mso_mdoc":{"issuerauth_alg_values":[-9],"deviceauth_alg_values":[-9]}});
    c
}
pub(crate) fn x509_signed(c: Value, chain: Value) -> String {
    issuance::sign_jwt(
        &verifier(),
        json!({"typ":"oauth-authz-req+jwt","alg":"ES256","x5c":chain}),
        c,
    )
    .unwrap()
}
pub(crate) fn reader_chain() -> Value {
    use base64::engine::general_purpose::STANDARD;
    json!([
        STANDARD.encode(reader_certificate("leaf")),
        STANDARD.encode(reader_certificate("intermediate"))
    ])
}

pub(crate) fn decrypt_error(compact: &str) -> (Value, Value) {
    use aes_gcm::{
        Aes256Gcm, KeyInit, Nonce,
        aead::{Aead, Payload},
    };
    let parts: Vec<_> = compact.split('.').collect();
    assert_eq!(parts.len(), 5);
    assert_eq!(parts[1], "");
    let header: Value = serde_json::from_slice(&B64.decode(parts[0]).unwrap()).unwrap();
    let epk: PublicJwk = serde_json::from_value(header["epk"].clone()).unwrap();
    let secret = p256::SecretKey::from_slice(&[6; 32]).unwrap();
    let public = epk.verifying_key().unwrap();
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let mut kdf = Sha256::new();
    kdf.update(1u32.to_be_bytes());
    kdf.update(shared.raw_secret_bytes());
    let apu = header
        .get("apu")
        .map(|v| B64.decode(v.as_str().unwrap()).unwrap())
        .unwrap_or_default();
    let apv = header
        .get("apv")
        .map(|v| B64.decode(v.as_str().unwrap()).unwrap())
        .unwrap_or_default();
    for bytes in [b"A256GCM".as_slice(), apu.as_slice(), apv.as_slice()] {
        kdf.update((bytes.len() as u32).to_be_bytes());
        kdf.update(bytes);
    }
    kdf.update(256u32.to_be_bytes());
    let key = kdf.finalize();
    let mut ciphertext = B64.decode(parts[3]).unwrap();
    ciphertext.extend(B64.decode(parts[4]).unwrap());
    let iv: [u8; 12] = B64.decode(parts[2]).unwrap().try_into().unwrap();
    let plaintext = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &ciphertext,
                aad: parts[0].as_bytes(),
            },
        )
        .unwrap();
    (header, serde_json::from_slice(&plaintext).unwrap())
}

pub(crate) fn set_claims(format: &str, required: bool) -> Value {
    let mut c = x509_claims();
    if format == "mso_mdoc" {
        c["dcql_query"]["credentials"][0]["format"] = json!(format);
        c["dcql_query"]["credentials"][0]["meta"] =
            json!({"doctype_value":mikaki_identity::mdoc::DOCTYPE});
        c["dcql_query"]["credentials"][0]["claims"] =
            json!([{"path":[mikaki_identity::mdoc::NAMESPACE,"name"],"intent_to_retain":true}]);
    }
    let mut fake = c["dcql_query"]["credentials"][0].clone();
    fake["id"] = json!("missing");
    fake["meta"] = if format == "mso_mdoc" {
        json!({"doctype_value":"org.example.unavailable"})
    } else {
        json!({"vct_values":["urn:example:unavailable"]})
    };
    fake["claims"] = if format == "mso_mdoc" {
        json!([{"path":["org.example.unavailable","unknown"]}])
    } else {
        json!([{"path":["unknown"]}])
    };
    c["dcql_query"]["credentials"]
        .as_array_mut()
        .unwrap()
        .push(fake);
    c["dcql_query"]["credential_sets"] =
        json!([{"options":[["identity"]]}, {"options":[["missing"]],"required":required}]);
    c
}
