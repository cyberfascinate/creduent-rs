# Security Policy

We take the security of this SDK and the cryptographic integrity of the Creduent Protocol seriously.

---

## Supported Versions

Only the latest release of Creduent Rust SDK is actively supported with security patches and enhancements.

| Version | Supported |
| ------- | --------- |
| 2.x     | Yes       |
| < 2.0.0 | No        |

---

## Security Guarantees & Verification Integrity

Creduent Rust SDK implements strict safety and cryptographic validation measures:
* **Decentralized Verification:** Validates Ed25519 signatures locally. No third-party network resolution is trusted for cryptographic verification.
* **Secure Dependency Practices:** Uses audited Rust cryptography crates (`ed25519-dalek`, `sha2`, `hmac`) and enforces fail-closed `expires_at`, SSRF IP filtering, redirect blocking, and cross-namespace spoofing checks.

---

## Reporting a Vulnerability

If you discover a security vulnerability within the Creduent Rust SDK (e.g., signature bypasses, JCS serialization bugs, or key parsing vulnerabilities), please report it responsibly:

1. Do NOT open a public GitHub issue detailing the vulnerability.
2. Email your findings and a proof-of-concept (PoC) directly to the maintainers at `security@idevsec.com`.
3. Allow the maintainers time to analyze, reproduce, and release a patch before disclosing details publicly.

