use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

use crate::error::{CreduentError, Result};
use crate::types::KeyPair;

type HmacSha256 = Hmac<Sha256>;

/// Compares two strings by UTF-16 code units as specified by RFC 8785 (JCS).
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Recursively canonicalizes a `serde_json::Value` according to RFC 8785 (JCS).
pub fn canonicalize_jcs(value: &Value) -> Result<String> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            Ok(serde_json::to_string(value)?)
        }
        Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(canonicalize_jcs(item)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| cmp_utf16(ka, kb));
            let mut parts = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let key_json = serde_json::to_string(k)?;
                let val_json = canonicalize_jcs(v)?;
                parts.push(format!("{key_json}:{val_json}"));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

/// Generates a new Ed25519 keypair in `ed25519:<base64>` format.
pub fn generate_keys() -> KeyPair {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    KeyPair {
        private_key: format!("ed25519:{}", B64.encode(signing_key.to_bytes())),
        public_key: format!("ed25519:{}", B64.encode(verifying_key.to_bytes())),
    }
}

/// Parses an `ed25519:<base64>` public key into a `VerifyingKey`.
pub fn parse_public_key(public_key: &str) -> Result<VerifyingKey> {
    let encoded = public_key
        .strip_prefix("ed25519:")
        .ok_or_else(|| CreduentError::InvalidKey("expected 'ed25519:' prefix".into()))?;
    let raw = B64
        .decode(encoded)
        .map_err(|e| CreduentError::InvalidKey(format!("invalid base64: {e}")))?;

    // Support both raw 32-byte Ed25519 keys and 44-byte SPKI DER keys.
    let key_bytes: [u8; 32] = match raw.len() {
        32 => raw.try_into().expect("length checked"),
        44 if raw.starts_with(&[
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ]) =>
        {
            raw[12..44].try_into().expect("length checked")
        }
        other => {
            return Err(CreduentError::InvalidKey(format!(
                "expected 32-byte raw or 44-byte SPKI Ed25519 key, got {other} bytes"
            )))
        }
    };

    VerifyingKey::from_bytes(&key_bytes)
        .map_err(|e| CreduentError::InvalidKey(format!("invalid Ed25519 point: {e}")))
}

/// Parses an `ed25519:<base64>` private key (32-byte seed or 48-byte PKCS#8 DER).
pub fn parse_private_key(private_key: &str) -> Result<SigningKey> {
    let encoded = private_key
        .strip_prefix("ed25519:")
        .ok_or_else(|| CreduentError::InvalidKey("expected 'ed25519:' prefix".into()))?;
    let raw = B64
        .decode(encoded)
        .map_err(|e| CreduentError::InvalidKey(format!("invalid base64: {e}")))?;

    let seed: [u8; 32] = match raw.len() {
        32 => raw.try_into().expect("length checked"),
        48 if raw.starts_with(&[
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ]) =>
        {
            raw[16..48].try_into().expect("length checked")
        }
        other => {
            return Err(CreduentError::InvalidKey(format!(
                "expected 32-byte seed or 48-byte PKCS#8 Ed25519 key, got {other} bytes"
            )))
        }
    };

    Ok(SigningKey::from_bytes(&seed))
}

/// Signs a JSON document object after removing any existing `signature` field and applying RFC 8785 JCS.
pub fn sign_document(document: &Value, private_key: &str) -> Result<Value> {
    let mut obj: Map<String, Value> = document
        .as_object()
        .ok_or_else(|| CreduentError::InvalidSchema("document must be a JSON object".into()))?
        .clone();
    obj.remove("signature");

    let canonical = canonicalize_jcs(&Value::Object(obj.clone()))?;
    let signing_key = parse_private_key(private_key)?;
    let sig: Signature = signing_key.sign(canonical.as_bytes());
    obj.insert(
        "signature".to_string(),
        Value::String(B64.encode(sig.to_bytes())),
    );
    Ok(Value::Object(obj))
}

/// Verifies an `ed25519:<base64>` (or raw base64) signature over a canonicalized JSON payload (stripping `signature`).
#[must_use = "ignoring signature verification result may allow forged payloads"]
pub fn verify_signature(payload: &Value, signature_str: &str, public_key: &str) -> bool {
    let sig_b64 = signature_str
        .strip_prefix("ed25519:")
        .unwrap_or(signature_str);
    let Ok(sig_raw) = B64.decode(sig_b64) else {
        return false;
    };
    let Ok(sig_bytes): std::result::Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let signature = Signature::from_bytes(&sig_bytes);

    let Ok(verifying_key) = parse_public_key(public_key) else {
        return false;
    };

    let Some(mut obj) = payload.as_object().cloned() else {
        return false;
    };
    obj.remove("signature");

    let Ok(canonical) = canonicalize_jcs(&Value::Object(obj)) else {
        return false;
    };

    verifying_key
        .verify(canonical.as_bytes(), &signature)
        .is_ok()
}

/// Computes `sha256:<64-lowercase-hex>` commitment over the next Ed25519 public key (`next_key_hash`).
pub fn compute_next_key_hash(next_public_key: &str) -> Result<String> {
    let _ = parse_public_key(next_public_key)?;
    let digest = Sha256::digest(next_public_key.as_bytes());
    Ok(format!("sha256:{}", hex_lower(&digest)))
}

/// Computes `sha256:<64-lowercase-hex>` over RFC 8785 JCS-canonicalized tool definitions (`tool_schema_hash`).
pub fn compute_tool_schema_hash(tools: &Value) -> Result<String> {
    let canonical = canonicalize_jcs(tools)?;
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(format!("sha256:{}", hex_lower(&digest)))
}

/// Verifies an HMAC-SHA256 webhook signature (`sha256=<hex>` or `<hex>`) in constant time.
#[must_use = "ignoring webhook signature verification result may allow forged webhooks"]
pub fn verify_webhook_signature(
    payload_bytes: &[u8],
    signature_header: &str,
    secret: &str,
) -> bool {
    let expected_hex = signature_header
        .strip_prefix("sha256=")
        .unwrap_or(signature_header);
    let Ok(expected_bytes) = decode_hex(expected_hex) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(payload_bytes);
    mac.verify_slice(&expected_bytes).is_ok()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(s: &str) -> std::result::Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16).ok_or(())?;
        let lo = (chunk[1] as char).to_digit(16).ok_or(())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}
