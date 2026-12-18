# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.9.0] - 2026-12-18

### Added
- **Two-Tier Delegation Grants & Two-Issuer Authority (`CREDUENT-007` §12)**: Added `ConsentGrant`, `TwoTierDelegationResult`, `issue_consent_grant()`, `evaluate_effective_authority()`, and `verify_two_tier_delegation()` in `src/delegation.rs`.
- **In-Process Policy Enforcement (`CREDUENT-014`)**: Added `AgentPolicyObject`, `PolicyRule`, `PolicyContext`, `PolicyDecision`, `PolicyEffect`, and `evaluate_policy()` in `src/policy.rs`.
- **Wire-Level HTTP Message Signatures (`CREDUENT-015`)**: Added `sign_http_request()`, `verify_http_request()`, `compute_content_digest()`, and `HttpSignatureResult` in `src/http_signatures.rs`.
- **RFC 8693 OAuth 2.0 Token Exchange & CIMD (`CREDUENT-016`)**: Added `build_token_exchange_request()`, `issue_enterprise_jwt()`, `verify_enterprise_jwt()`, and `export_cimd_metadata()` in `src/oauth_bridge.rs`.

## [2.8.0] - 2026-12-08

### Added
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Added `src/discovery.rs` (`project_least_disclosure` offline/WASM helper, `discover_agents` under `http`, `LeastDisclosureAgent`, `DiscoverAgentsRequest`, `CapabilityDiscoveryResult`).
- **Ephemeral Subagent Pointers (`CREDUENT-013`)**: Added `src/ephemeral.rs` (`create_ephemeral_pointer`, `verify_ephemeral_pointer`, `resolve_ephemeral_pointer` under `http`, `EphemeralPointerRequest`, `EphemeralVerifyRequest`, `EphemeralVerifyResult`, `MAX_EPHEMERAL_TTL_SECONDS`) with `CREDUENT-007` CDT binding and DNSSEC enforcement.
- **Interoperable Agent Metadata Exporter**: Added `src/facts.rs` (`export_agent_facts`, `AgentFactsFormat`) projecting to NANDA `AgentFacts`, OASF, and W3C VC v2.0 (`tests/sdk_tests.rs`).

## [2.7.0] - 2026-12-08

### Added
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Added `src/federation.rs` (`verify_federated_attestation`, `sign_third_party_attestation`, `verify_third_party_attestation`, `FederatedVerifyRequest`, `FederatedVerifyResult`, `ThirdPartyAttestationRequest`, `VerifyThirdPartyRequest`, `ThirdPartyVerifyResult`, `DEFAULT_ROOT_REGISTRY_ID`, and `fetch_registry_metadata` under `http`) for 2-hop Root -> Node -> Agent verification, Explicit Allowlist fallback, and third-party endorsements, with integration tests in `tests/sdk_tests.rs`.
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Added zero-dependency `src/statuslist.rs` (`encode_status_list`, `check_status_list`, `StatusListCheckRequest`, `StatusListResult`) with pure-Rust RFC 1952/1951 gzip decompression for constant-time $O(1)$ edge verification (`test_status_list_o1_check`).
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Added `src/vc.rs` (`export_verifiable_credential`, `verify_verifiable_credential`, `VcVerifyResult`, `W3C_VC_V2_CONTEXT`) with `eddsa-jcs-2022` proof support (`test_w3c_vc_v2_export_and_verify`).

## [2.6.0] - 2026-12-07

### Added
- **Code-Execution Sandbox Guard (`src/sandbox.rs`)**: Added `evaluate_sandbox_call`, `SandboxCallRequest`, and `SandboxCallResult` to unify host-side `verify_document`, optional `verify_delegation_chain`, `assert_safe_target_url` SSRF IP-pinning, `evaluate_admission` gating, and host-signed `PoP` header minting for sandboxed code execution (V8 isolates, containers, WASM).
- **Runnable Sandbox Example (`examples/sandbox_guard.rs`)**: Demonstrates host-side enforcement allowing `read_only` search calls with PoP headers and requiring steward approval for `irreversible` calls.
- **WASM Target Support (`wasm32-unknown-unknown`)**: Added `getrandom` `js` feature configuration for `wasm32` targets in `Cargo.toml`.

## [2.5.0] - 2026-12-06

### Added
- **Initial `creduent` Rust SDK (`v2.5.0`)**: Full parity with `@idevsec/creduent@2.5.0` and `creduent==2.5.0`.
- **Core Cryptography & RFC 8785 JCS (`src/crypto.rs`)**: `generate_keys`, `sign_document`, `verify_signature`, `canonicalize_jcs`, `compute_next_key_hash`, `compute_tool_schema_hash`, and `verify_webhook_signature`.
- **Verification & Hardening (`src/verify.rs`)**: `verify_document` (v1.0/v1.1 and v2.0), `verify_key_rotation`, `verify_tool_schema_pin`, `protocol` hints (`mcp`, `a2a`, `openapi`, `grpc`, `ws`), fail-closed `keys[].expires_at`, `assert_safe_target_url` SSRF guard, and cross-namespace spoofing detection.
- **Deterministic Admission Gate (`src/admission.rs`)**: `evaluate_admission` and `ProvenanceGuard` (`ReversibilityClass`) returning `Allow`, `RequireApproval`, or `Deny`.
- **DID, Delegation & IBRL (`src/did.rs`, `src/delegation.rs`, `src/ibrl.rs`)**: `agent_to_did`, `did_to_agent`, `agent_to_did_document`, `sign_delegation`, `verify_delegation_chain`, `sign_pop_header`, `verify_pop_header`, and `IdentityRateLimiter`.
- **Optional Async HTTP Client (`src/client.rs`, `http` feature)**: `resolve_and_verify`, `resolve_agent`, and `verify_agent` with redirect blocking.
- **Rust AI-Agent & MCP Integrations (`src/integrations/`)**: Adapters for `rig`, `rmcp`, `langchain_rust`, `autoagents`, and `tower`.
- **CI & Supply-Chain Workflows**: Added `.github/workflows/ci.yml`, `.github/workflows/dco.yml`, and `.github/workflows/release.yml`.

