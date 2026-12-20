use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL},
    Engine as _,
};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, Verifier};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use url::Url;

use crate::crypto::{parse_private_key, parse_public_key};
use crate::error::{CreduentError, Result};

/// Result of RFC 9421 / CREDUENT-015 HTTP message signature verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSignatureResult {
    pub valid: bool,
    pub keyid: Option<String>,
    pub covered_components: Vec<String>,
    pub created: Option<i64>,
    pub expires: Option<i64>,
    pub nonce: Option<String>,
    pub tag: Option<String>,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

/// Optional parameters for `sign_http_request`.
#[derive(Debug, Clone, Default)]
pub struct SignHttpRequestOptions<'a> {
    pub headers: Option<&'a HashMap<String, String>>,
    pub body: Option<&'a [u8]>,
    pub additional_components: &'a [&'a str],
    pub label: Option<&'a str>,
    pub created: Option<i64>,
    pub expires_in_seconds: Option<i64>,
    pub nonce: Option<&'a str>,
    pub tag: Option<&'a str>,
}

/// Optional parameters for `verify_http_request`.
#[derive(Debug, Clone, Default)]
pub struct VerifyHttpRequestOptions<'a> {
    pub body: Option<&'a [u8]>,
    pub trusted_public_keys: Option<&'a HashMap<String, String>>,
    pub max_age_seconds: Option<i64>,
    pub max_clock_skew_seconds: Option<i64>,
    pub label: Option<&'a str>,
    pub now: Option<i64>,
}

/// Compute an RFC 9530 SHA-256 `Content-Digest` header value.
pub fn compute_content_digest(body: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body);
    let digest = hasher.finalize();
    format!("sha-256=:{}:", B64.encode(digest))
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    B64_URL.encode(bytes)
}

fn resolve_component(
    component: &str,
    method: &str,
    url: &str,
    lower_headers: &HashMap<String, String>,
) -> Option<String> {
    match component {
        "@method" => Some(method.to_uppercase()),
        "@target-uri" => Some(url.to_string()),
        "@authority" | "@path" | "@scheme" | "@query" => {
            let parsed = Url::parse(url).ok()?;
            match component {
                "@authority" => {
                    let host = parsed.host_str()?.to_lowercase();
                    match parsed.port() {
                        Some(p) => Some(format!("{host}:{p}")),
                        None => Some(host),
                    }
                }
                "@path" => {
                    let p = parsed.path();
                    Some(if p.is_empty() {
                        "/".to_string()
                    } else {
                        p.to_string()
                    })
                }
                "@scheme" => Some(parsed.scheme().to_lowercase()),
                "@query" => match parsed.query() {
                    Some(q) => Some(format!("?{q}")),
                    None => Some("?".to_string()),
                },
                _ => None,
            }
        }
        c if c.starts_with('@') => None,
        c => lower_headers
            .get(&c.to_lowercase())
            .map(|v| v.split_whitespace().collect::<Vec<_>>().join(" ")),
    }
}

fn build_signature_base(
    components: &[String],
    sig_params_value: &str,
    method: &str,
    url: &str,
    lower_headers: &HashMap<String, String>,
) -> std::result::Result<String, String> {
    let mut lines = Vec::with_capacity(components.len() + 1);
    for comp in components {
        let val = resolve_component(comp, method, url, lower_headers)
            .ok_or_else(|| format!("Missing covered component '{comp}'"))?;
        lines.push(format!("\"{comp}\": {val}"));
    }
    lines.push(format!("\"@signature-params\": {sig_params_value}"));
    Ok(lines.join("\n"))
}

/// Sign an HTTP request per RFC 9421 / CREDUENT-015 using Ed25519.
pub fn sign_http_request(
    method: &str,
    url: &str,
    private_key: &str,
    keyid: &str,
    options: SignHttpRequestOptions<'_>,
) -> Result<HashMap<String, String>> {
    if keyid.trim().is_empty() {
        return Err(CreduentError::InvalidSchema(
            "keyid must be a non-empty creduent:// or DID string".into(),
        ));
    }

    let mut lower_headers: HashMap<String, String> = HashMap::new();
    if let Some(hdrs) = options.headers {
        for (k, v) in hdrs {
            lower_headers.insert(k.to_lowercase(), v.clone());
        }
    }

    let mut components: Vec<String> = vec!["@method".into(), "@target-uri".into()];
    let mut emitted: HashMap<String, String> = HashMap::new();

    if let Some(body) = options.body {
        if !body.is_empty() {
            let digest_val = compute_content_digest(body);
            emitted.insert("Content-Digest".into(), digest_val.clone());
            lower_headers.insert("content-digest".into(), digest_val);
            components.push("content-digest".into());
        }
    }

    for extra in options.additional_components {
        let c = extra.trim().to_lowercase();
        if !c.is_empty() && !components.contains(&c) {
            components.push(c);
        }
    }

    let created_ts = options.created.unwrap_or_else(|| Utc::now().timestamp());
    let expires_ts = options.expires_in_seconds.map(|ttl| created_ts + ttl);
    let nonce_val = options
        .nonce
        .map(|s| s.to_string())
        .unwrap_or_else(generate_nonce);
    let tag_val = options.tag.unwrap_or("creduent-agent-http");
    let label = options.label.unwrap_or("sig1");

    let comp_str = components
        .iter()
        .map(|c| format!("\"{c}\""))
        .collect::<Vec<_>>()
        .join(" ");

    let mut param_parts = vec![format!("created={created_ts}")];
    if let Some(exp) = expires_ts {
        param_parts.push(format!("expires={exp}"));
    }
    param_parts.push(format!("keyid=\"{keyid}\""));
    param_parts.push("alg=\"ed25519\"".to_string());
    if !nonce_val.is_empty() {
        param_parts.push(format!("nonce=\"{nonce_val}\""));
    }
    if !tag_val.is_empty() {
        param_parts.push(format!("tag=\"{tag_val}\""));
    }

    let sig_params_value = format!("({comp_str});{}", param_parts.join(";"));
    let sig_base =
        build_signature_base(&components, &sig_params_value, method, url, &lower_headers)
            .map_err(CreduentError::InvalidSchema)?;

    let signing_key = parse_private_key(private_key)?;
    let sig = signing_key.sign(sig_base.as_bytes());
    let sig_b64 = B64.encode(sig.to_bytes());

    emitted.insert(
        "Signature-Input".into(),
        format!("{label}={sig_params_value}"),
    );
    emitted.insert("Signature".into(), format!("{label}=:{sig_b64}:"));
    Ok(emitted)
}

type ParsedSigInput = (String, Vec<String>, String, HashMap<String, String>);

fn parse_sig_input(header_val: &str, target_label: Option<&str>) -> Option<ParsedSigInput> {
    for entry in header_val.split(',') {
        let entry = entry.trim();
        let Some((lbl, rest)) = entry.split_once('=') else {
            continue;
        };
        let lbl = lbl.trim();
        if let Some(t) = target_label {
            if lbl != t {
                continue;
            }
        }
        if !rest.starts_with('(') {
            continue;
        }
        let Some(close_idx) = rest.find(')') else {
            continue;
        };
        let inner_comps = &rest[1..close_idx];
        let raw_params = &rest[close_idx + 1..];
        let sig_params_value = rest.to_string();

        let mut components = Vec::new();
        let mut in_q = false;
        let mut cur = String::new();
        for ch in inner_comps.chars() {
            if ch == '"' {
                if in_q {
                    components.push(std::mem::take(&mut cur));
                    in_q = false;
                } else {
                    in_q = true;
                }
            } else if in_q {
                cur.push(ch);
            }
        }

        let mut params = HashMap::new();
        for part in raw_params.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((k, v)) = part.split_once('=') {
                let k = k.trim().to_lowercase();
                let mut v = v.trim();
                if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                    v = &v[1..v.len() - 1];
                }
                params.insert(k, v.to_string());
            }
        }

        return Some((lbl.to_string(), components, sig_params_value, params));
    }
    None
}

fn extract_signature(header_val: &str, label: &str) -> Option<Vec<u8>> {
    for entry in header_val.split(',') {
        let entry = entry.trim();
        let Some((lbl, rest)) = entry.split_once('=') else {
            continue;
        };
        if lbl.trim() != label {
            continue;
        }
        let rest = rest.trim();
        if rest.starts_with(':') && rest.ends_with(':') && rest.len() >= 2 {
            let b64 = &rest[1..rest.len() - 1];
            return B64.decode(b64).ok();
        }
    }
    None
}

fn fail_result(
    code: &str,
    message: impl Into<String>,
    keyid: Option<String>,
    components: Vec<String>,
) -> HttpSignatureResult {
    HttpSignatureResult {
        valid: false,
        keyid,
        covered_components: components,
        created: None,
        expires: None,
        nonce: None,
        tag: None,
        error: Some(message.into()),
        error_code: Some(code.to_string()),
    }
}

/// Verify an RFC 9421 / CREDUENT-015 signed HTTP request.
pub fn verify_http_request(
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
    seen_nonces: Option<&mut HashSet<(String, String)>>,
    options: VerifyHttpRequestOptions<'_>,
) -> HttpSignatureResult {
    let lower_headers: HashMap<String, String> = headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect();

    let (Some(sig_input_hdr), Some(sig_hdr)) = (
        lower_headers.get("signature-input"),
        lower_headers.get("signature"),
    ) else {
        return fail_result(
            "HTTP_SIG_MISSING",
            "Missing Signature or Signature-Input header.",
            None,
            Vec::new(),
        );
    };

    let Some((lbl, components, sig_params_value, params)) =
        parse_sig_input(sig_input_hdr, options.label)
    else {
        return fail_result(
            "HTTP_SIG_MALFORMED",
            "Malformed Signature-Input header.",
            None,
            Vec::new(),
        );
    };

    let Some(sig_bytes) = extract_signature(sig_hdr, &lbl) else {
        return fail_result(
            "HTTP_SIG_MALFORMED",
            format!("Missing or malformed Signature for label '{lbl}'."),
            None,
            components,
        );
    };

    let alg = params.get("alg").map(String::as_str);
    let keyid = params.get("keyid").cloned();
    let created_raw = params.get("created");
    let expires_raw = params.get("expires");
    let nonce_val = params.get("nonce").cloned();
    let tag_val = params.get("tag").cloned();

    if alg != Some("ed25519") || keyid.is_none() || created_raw.is_none() {
        return fail_result(
            "HTTP_SIG_MALFORMED",
            "Signature-Input requires alg=\"ed25519\", keyid, and created.",
            keyid,
            components,
        );
    }
    let keyid_str = keyid.clone().unwrap();

    let Ok(created_ts) = created_raw.unwrap().parse::<i64>() else {
        return fail_result(
            "HTTP_SIG_MALFORMED",
            "Invalid integer created timestamp.",
            keyid,
            components,
        );
    };
    let expires_ts = match expires_raw {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return fail_result(
                    "HTTP_SIG_MALFORMED",
                    "Invalid integer expires timestamp.",
                    keyid,
                    components,
                );
            }
        },
        None => None,
    };

    let now_ts = options.now.unwrap_or_else(|| Utc::now().timestamp());
    let max_age = options.max_age_seconds.unwrap_or(300);
    let max_skew = options.max_clock_skew_seconds.unwrap_or(60);

    if created_ts > now_ts + max_skew || now_ts - created_ts > max_age {
        return HttpSignatureResult {
            valid: false,
            keyid,
            covered_components: components,
            created: Some(created_ts),
            expires: expires_ts,
            nonce: nonce_val,
            tag: tag_val,
            error: Some("Signature created timestamp outside allowed window.".into()),
            error_code: Some("HTTP_SIG_EXPIRED".into()),
        };
    }

    if let Some(exp) = expires_ts {
        if now_ts > exp {
            return HttpSignatureResult {
                valid: false,
                keyid,
                covered_components: components,
                created: Some(created_ts),
                expires: expires_ts,
                nonce: nonce_val,
                tag: tag_val,
                error: Some("Signature has expired.".into()),
                error_code: Some("HTTP_SIG_EXPIRED".into()),
            };
        }
    }

    if let (Some(seen), Some(ref n)) = (seen_nonces.as_deref(), &nonce_val) {
        if seen.contains(&(keyid_str.clone(), n.clone())) {
            return HttpSignatureResult {
                valid: false,
                keyid,
                covered_components: components,
                created: Some(created_ts),
                expires: expires_ts,
                nonce: nonce_val,
                tag: tag_val,
                error: Some("Replayed HTTP signature nonce detected.".into()),
                error_code: Some("HTTP_SIG_REPLAY".into()),
            };
        }
    }

    let body_bytes = options.body.unwrap_or(&[]);
    if components.iter().any(|c| c == "content-digest")
        || (lower_headers.contains_key("content-digest") && !body_bytes.is_empty())
    {
        let actual = lower_headers
            .get("content-digest")
            .map(String::as_str)
            .unwrap_or("");
        let expected = compute_content_digest(body_bytes);
        if actual != expected {
            return HttpSignatureResult {
                valid: false,
                keyid,
                covered_components: components,
                created: Some(created_ts),
                expires: expires_ts,
                nonce: nonce_val,
                tag: tag_val,
                error: Some("Content-Digest does not match request body.".into()),
                error_code: Some("HTTP_SIG_DIGEST_MISMATCH".into()),
            };
        }
    }

    let Some(pub_str) = options.trusted_public_keys.and_then(|m| m.get(&keyid_str)) else {
        return HttpSignatureResult {
            valid: false,
            keyid,
            covered_components: components,
            created: Some(created_ts),
            expires: expires_ts,
            nonce: nonce_val,
            tag: tag_val,
            error: Some(format!("Public key not found for keyid '{keyid_str}'.")),
            error_code: Some("HTTP_SIG_KEY_NOT_FOUND".into()),
        };
    };

    let sig_base =
        match build_signature_base(&components, &sig_params_value, method, url, &lower_headers) {
            Ok(b) => b,
            Err(e) => {
                return HttpSignatureResult {
                    valid: false,
                    keyid,
                    covered_components: components,
                    created: Some(created_ts),
                    expires: expires_ts,
                    nonce: nonce_val,
                    tag: tag_val,
                    error: Some(e),
                    error_code: Some("HTTP_SIG_MALFORMED".into()),
                };
            }
        };

    let Ok(vk) = parse_public_key(pub_str) else {
        return HttpSignatureResult {
            valid: false,
            keyid,
            covered_components: components,
            created: Some(created_ts),
            expires: expires_ts,
            nonce: nonce_val,
            tag: tag_val,
            error: Some("Invalid Ed25519 public key.".into()),
            error_code: Some("HTTP_SIG_INVALID".into()),
        };
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return HttpSignatureResult {
            valid: false,
            keyid,
            covered_components: components,
            created: Some(created_ts),
            expires: expires_ts,
            nonce: nonce_val,
            tag: tag_val,
            error: Some("Invalid Ed25519 signature encoding.".into()),
            error_code: Some("HTTP_SIG_INVALID".into()),
        };
    };

    if vk.verify(sig_base.as_bytes(), &sig).is_err() {
        return HttpSignatureResult {
            valid: false,
            keyid,
            covered_components: components,
            created: Some(created_ts),
            expires: expires_ts,
            nonce: nonce_val,
            tag: tag_val,
            error: Some("HTTP Message Signature Ed25519 verification failed.".into()),
            error_code: Some("HTTP_SIG_INVALID".into()),
        };
    }

    if let (Some(seen), Some(ref n)) = (seen_nonces, &nonce_val) {
        seen.insert((keyid_str, n.clone()));
    }

    HttpSignatureResult {
        valid: true,
        keyid,
        covered_components: components,
        created: Some(created_ts),
        expires: expires_ts,
        nonce: nonce_val,
        tag: tag_val,
        error: None,
        error_code: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_keys;

    #[test]
    fn sign_and_verify_http_post_with_replay_protection() {
        let kp = generate_keys();
        let body = br#"{"tool":"invoice.read","id":42}"#;
        let url = "https://mcp.acme.com/v1/tools";
        let keyid = "creduent://acme.com/orchestrator";

        let signed_headers = sign_http_request(
            "POST",
            url,
            &kp.private_key,
            keyid,
            SignHttpRequestOptions {
                body: Some(body),
                ..Default::default()
            },
        )
        .expect("signing succeeds");

        assert!(signed_headers.contains_key("Content-Digest"));
        assert!(signed_headers
            .get("Signature-Input")
            .unwrap()
            .contains("keyid=\"creduent://acme.com/orchestrator\""));

        let mut trusted = HashMap::new();
        trusted.insert(keyid.to_string(), kp.public_key.clone());
        let mut seen = HashSet::new();

        let ok = verify_http_request(
            "POST",
            url,
            &signed_headers,
            Some(&mut seen),
            VerifyHttpRequestOptions {
                body: Some(body),
                trusted_public_keys: Some(&trusted),
                ..Default::default()
            },
        );
        assert!(ok.valid, "expected valid, got {:?}", ok.error);
        assert_eq!(
            ok.covered_components,
            vec!["@method", "@target-uri", "content-digest"]
        );

        let replay = verify_http_request(
            "POST",
            url,
            &signed_headers,
            Some(&mut seen),
            VerifyHttpRequestOptions {
                body: Some(body),
                trusted_public_keys: Some(&trusted),
                ..Default::default()
            },
        );
        assert!(!replay.valid);
        assert_eq!(replay.error_code.as_deref(), Some("HTTP_SIG_REPLAY"));

        let tampered = verify_http_request(
            "POST",
            url,
            &signed_headers,
            None,
            VerifyHttpRequestOptions {
                body: Some(br#"{"tool":"admin.delete"}"#),
                trusted_public_keys: Some(&trusted),
                ..Default::default()
            },
        );
        assert!(!tampered.valid);
        assert_eq!(
            tampered.error_code.as_deref(),
            Some("HTTP_SIG_DIGEST_MISMATCH")
        );
    }
}
