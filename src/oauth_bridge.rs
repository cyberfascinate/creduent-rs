use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, Verifier};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

use crate::crypto::{parse_private_key, parse_public_key};
use crate::error::Result;

pub const RFC8693_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const CREDUENT_CDT_TOKEN_TYPE: &str = "urn:creduent:params:oauth:token-type:cdt";
pub const CREDUENT_CONSENT_GRANT_TYPE: &str = "urn:creduent:params:oauth:token-type:consent-grant";
pub const OAUTH_ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseJwtResult {
    pub valid: bool,
    pub claims: Option<Value>,
    pub subject: Option<String>,
    pub scopes: Vec<String>,
    pub actor_chain: Vec<String>,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

fn generate_jti() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("urn:uuid:{}", B64_URL.encode(bytes))
}

/// Build a nested RFC 8693 Section 4.1 `act` claim from an ordered actor chain.
pub fn build_actor_claim(actor_chain: &[&str]) -> Option<Value> {
    let cleaned: Vec<&str> = actor_chain
        .iter()
        .copied()
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let mut node = json!({ "sub": cleaned[cleaned.len() - 1] });
    for actor in cleaned[..cleaned.len() - 1].iter().rev() {
        node = json!({ "sub": actor, "act": node });
    }
    Some(node)
}

fn flatten_actor_claim(act: Option<&Value>) -> Vec<String> {
    let mut chain = Vec::new();
    let mut cur = act;
    while let Some(Value::Object(map)) = cur {
        if let Some(Value::String(sub)) = map.get("sub") {
            chain.push(sub.clone());
            cur = map.get("act");
        } else {
            break;
        }
    }
    chain
}

/// Construct an RFC 8693 OAuth 2.0 Token Exchange form payload.
pub fn build_token_exchange_request(
    subject_token: &str,
    subject_token_type: Option<&str>,
    requested_token_type: Option<&str>,
    actor_token: Option<&str>,
    resource: Option<&str>,
    audience: Option<&str>,
    scope: Option<&str>,
) -> HashMap<String, String> {
    let mut payload = HashMap::new();
    payload.insert("grant_type".into(), RFC8693_GRANT_TYPE.into());
    payload.insert("subject_token".into(), subject_token.into());
    payload.insert(
        "subject_token_type".into(),
        subject_token_type.unwrap_or(CREDUENT_CDT_TOKEN_TYPE).into(),
    );
    payload.insert(
        "requested_token_type".into(),
        requested_token_type
            .unwrap_or(OAUTH_ACCESS_TOKEN_TYPE)
            .into(),
    );
    if let Some(a) = actor_token {
        payload.insert("actor_token".into(), a.into());
        payload.insert("actor_token_type".into(), CREDUENT_CDT_TOKEN_TYPE.into());
    }
    if let Some(r) = resource {
        payload.insert("resource".into(), r.into());
    }
    if let Some(aud) = audience {
        payload.insert("audience".into(), aud.into());
    }
    if let Some(sc) = scope {
        payload.insert("scope".into(), sc.into());
    }
    payload
}

/// Issue an RFC 8693 EdDSA (Ed25519) enterprise JWT with optional nested `act` claims.
#[allow(clippy::too_many_arguments)]
pub fn issue_enterprise_jwt(
    issuer: &str,
    subject: &str,
    audience: &str,
    scopes: &[&str],
    private_key: &str,
    kid: Option<&str>,
    actor_chain: &[&str],
    ttl_seconds: i64,
    now: Option<i64>,
) -> Result<String> {
    let issued_at = now.unwrap_or_else(|| Utc::now().timestamp());
    let expires_at = issued_at + ttl_seconds.max(1);

    let mut header = json!({ "alg": "EdDSA", "typ": "JWT" });
    if let Some(k) = kid {
        header["kid"] = json!(k);
    }

    let mut claims = json!({
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "scope": scopes.join(" "),
        "iat": issued_at,
        "exp": expires_at,
        "jti": generate_jti(),
    });
    if let Some(act) = build_actor_claim(actor_chain) {
        claims["act"] = act;
    }

    let header_b64 = B64_URL.encode(serde_json::to_vec(&header)?);
    let claims_b64 = B64_URL.encode(serde_json::to_vec(&claims)?);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signing_key = parse_private_key(private_key)?;
    let sig = signing_key.sign(signing_input.as_bytes());
    let sig_b64 = B64_URL.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Verify an RFC 8693 EdDSA enterprise JWT and extract subject, scopes, and `act` chain.
pub fn verify_enterprise_jwt(
    token: &str,
    public_key: &str,
    audience: Option<&str>,
    issuer: Option<&str>,
    now: Option<i64>,
) -> EnterpriseJwtResult {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Malformed JWT.".into()),
            error_code: Some("JWT_MALFORMED".into()),
        };
    }

    let (Ok(hdr_bytes), Ok(clm_bytes), Ok(sig_bytes)) = (
        B64_URL.decode(parts[0]),
        B64_URL.decode(parts[1]),
        B64_URL.decode(parts[2]),
    ) else {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Failed to decode JWT segments.".into()),
            error_code: Some("JWT_MALFORMED".into()),
        };
    };

    let (Ok(header), Ok(claims)) = (
        serde_json::from_slice::<Value>(&hdr_bytes),
        serde_json::from_slice::<Value>(&clm_bytes),
    ) else {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Invalid JSON in JWT.".into()),
            error_code: Some("JWT_MALFORMED".into()),
        };
    };

    if header.get("alg").and_then(Value::as_str) != Some("EdDSA") {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Unsupported JWT alg; expected EdDSA.".into()),
            error_code: Some("JWT_MALFORMED".into()),
        };
    }

    let Ok(vk) = parse_public_key(public_key) else {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Invalid Ed25519 public key.".into()),
            error_code: Some("JWT_SIGNATURE_INVALID".into()),
        };
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("Invalid JWT signature bytes.".into()),
            error_code: Some("JWT_SIGNATURE_INVALID".into()),
        };
    };

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    if vk.verify(signing_input.as_bytes(), &sig).is_err() {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("JWT EdDSA signature invalid.".into()),
            error_code: Some("JWT_SIGNATURE_INVALID".into()),
        };
    }

    let now_ts = now.unwrap_or_else(|| Utc::now().timestamp());
    let Some(exp) = claims.get("exp").and_then(Value::as_i64) else {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("JWT missing exp claim.".into()),
            error_code: Some("JWT_EXPIRED".into()),
        };
    };
    if now_ts > exp {
        return EnterpriseJwtResult {
            valid: false,
            claims: None,
            subject: None,
            scopes: Vec::new(),
            actor_chain: Vec::new(),
            error: Some("JWT expired.".into()),
            error_code: Some("JWT_EXPIRED".into()),
        };
    }

    if let Some(expected_iss) = issuer {
        if claims.get("iss").and_then(Value::as_str) != Some(expected_iss) {
            return EnterpriseJwtResult {
                valid: false,
                claims: None,
                subject: None,
                scopes: Vec::new(),
                actor_chain: Vec::new(),
                error: Some("JWT issuer mismatch.".into()),
                error_code: Some("JWT_ISSUER_MISMATCH".into()),
            };
        }
    }

    if let Some(expected_aud) = audience {
        let aud_ok = match claims.get("aud") {
            Some(Value::String(s)) => s == expected_aud,
            Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
            _ => false,
        };
        if !aud_ok {
            return EnterpriseJwtResult {
                valid: false,
                claims: None,
                subject: None,
                scopes: Vec::new(),
                actor_chain: Vec::new(),
                error: Some("JWT audience mismatch.".into()),
                error_code: Some("JWT_AUDIENCE_MISMATCH".into()),
            };
        }
    }

    let scopes = claims
        .get("scope")
        .and_then(Value::as_str)
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect();
    let actor_chain = flatten_actor_claim(claims.get("act"));
    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_string);

    EnterpriseJwtResult {
        valid: true,
        claims: Some(claims),
        subject,
        scopes,
        actor_chain,
        error: None,
        error_code: None,
    }
}

/// Project a Creduent agent identity into an OAuth Client ID Metadata Document (CIMD).
pub fn export_cimd_metadata(
    creduent_uri: &str,
    client_id: &str,
    client_name: &str,
    public_key: &str,
    redirect_uris: &[&str],
    scopes: &[&str],
) -> Result<Value> {
    let vk = parse_public_key(public_key)?;
    let x_b64 = B64_URL.encode(vk.as_bytes());
    let client_uri = Url::parse(client_id)
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|_| client_id.to_string());

    Ok(json!({
        "client_id": client_id,
        "client_name": client_name,
        "client_uri": client_uri,
        "creduent_uri": creduent_uri,
        "redirect_uris": redirect_uris,
        "grant_types": ["authorization_code", RFC8693_GRANT_TYPE],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "scope": scopes.join(" "),
        "jwks": {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": creduent_uri,
                    "x": x_b64,
                }
            ]
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keys;

    #[test]
    fn issue_verify_enterprise_jwt_and_export_cimd() {
        let kp = generate_keys();
        let jwt = issue_enterprise_jwt(
            "https://creduent.idevsec.com",
            "mailto:alice@acme.com",
            "https://api.enterprise.internal",
            &["invoice.read", "audit.log"],
            &kp.private_key,
            Some("creduent://acme.com/bridge"),
            &[
                "creduent://acme.com/orchestrator",
                "creduent://acme.com/subagent",
            ],
            300,
            None,
        )
        .expect("jwt issued");

        let res = verify_enterprise_jwt(
            &jwt,
            &kp.public_key,
            Some("https://api.enterprise.internal"),
            Some("https://creduent.idevsec.com"),
            None,
        );
        assert!(res.valid, "expected valid JWT, got {:?}", res.error);
        assert_eq!(res.subject.as_deref(), Some("mailto:alice@acme.com"));
        assert_eq!(res.scopes, vec!["invoice.read", "audit.log"]);
        assert_eq!(
            res.actor_chain,
            vec![
                "creduent://acme.com/orchestrator",
                "creduent://acme.com/subagent"
            ]
        );

        let cimd = export_cimd_metadata(
            "creduent://acme.com/orchestrator",
            "https://acme.com/.well-known/creduent-oauth.json",
            "Acme Orchestrator",
            &kp.public_key,
            &["https://acme.com/oauth/callback"],
            &["invoice.read"],
        )
        .expect("cimd exported");
        assert_eq!(cimd["jwks"]["keys"][0]["kty"], "OKP");
        assert_eq!(cimd["jwks"]["keys"][0]["crv"], "Ed25519");
    }
}
