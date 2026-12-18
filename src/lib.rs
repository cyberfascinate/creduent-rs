//! Official Rust SDK for the Creduent Open Protocol (`v2.8.0`).
//!
//! Provides Ed25519 + RFC 8785 JCS signing and verification, `next_key_hash` pre-rotation,
//! `tool_schema_hash` pinning, deterministic admission gating (`evaluate_admission`),
//! W3C DID mapping (`did:creduent`, `did:web`), CDT delegation & PoP (`CREDUENT-007`),
//! IBRL (`CREDUENT-008`), and lightweight Rust AI-agent framework adapters.
//!
//! # Quickstart
//!
//! ```rust
//! use creduent::{
//!     compute_tool_schema_hash, evaluate_admission, generate_keys, sign_document,
//!     verify_document, AdmissionDecision, AdmissionRequest,
//! };
//! use serde_json::json;
//!
//! let kp = generate_keys();
//! let tools = json!([{"name": "search_docs", "params": {"q": "string"}}]);
//! let tsh = compute_tool_schema_hash(&tools).unwrap();
//!
//! let doc = sign_document(
//!     &json!({
//!         "version": "1.0",
//!         "agent_id": "creduent://example.com/bot",
//!         "owner": "https://example.com",
//!         "public_key": kp.public_key,
//!         "endpoint": "https://example.com/mcp",
//!         "capabilities": ["search"],
//!         "protocol": "mcp",
//!         "tool_schema_hash": tsh
//!     }),
//!     &kp.private_key,
//! )
//! .unwrap();
//!
//! let res = verify_document(&doc, Some("creduent://example.com/bot"));
//! assert!(res.valid);
//!
//! let adm = evaluate_admission(&AdmissionRequest {
//!     agent: &doc,
//!     tool_name: "search_docs",
//!     reversibility_class: Some("read_only"),
//!     observed_tools: Some(&tools),
//!     is_registry_bound: true,
//!     require_dnssec: false,
//!     has_steward_approval: false,
//!     delegation_valid: None,
//! });
//! assert_eq!(adm.decision, AdmissionDecision::Allow);
//! ```

pub mod admission;
#[cfg(feature = "http")]
pub mod client;
pub mod crypto;
pub mod delegation;
pub mod did;
pub mod discovery;
pub mod ephemeral;
pub mod error;
pub mod facts;
pub mod federation;
pub mod http_signatures;
pub mod ibrl;
pub mod integrations;
pub mod oauth_bridge;
pub mod policy;
pub mod sandbox;
pub mod statuslist;
pub mod types;
pub mod vc;
pub mod verify;

pub use admission::{
    evaluate_admission, AdmissionDecision, AdmissionRequest, AdmissionResult, ReversibilityClass,
};
#[cfg(feature = "http")]
pub use client::{resolve_agent, resolve_and_verify, verify_agent, DEFAULT_REGISTRY_URL};
pub use crypto::{
    canonicalize_jcs, compute_next_key_hash, compute_tool_schema_hash, generate_keys,
    sign_document, verify_signature, verify_webhook_signature,
};
pub use delegation::{
    evaluate_effective_authority, issue_consent_grant, sign_delegation, sign_pop_header,
    verify_delegation_chain, verify_pop_header, verify_two_tier_delegation, ConsentGrant,
    DelegationToken, TwoTierDelegationResult, MAX_CDT_CHAIN_DEPTH,
};
pub use did::{agent_to_did, agent_to_did_document, did_to_agent};
#[cfg(feature = "http")]
pub use discovery::discover_agents;
pub use discovery::{
    project_least_disclosure, CapabilityDiscoveryResult, DiscoverAgentsRequest,
    LeastDisclosureAgent,
};
#[cfg(feature = "http")]
pub use ephemeral::resolve_ephemeral_pointer;
pub use ephemeral::{
    create_ephemeral_pointer, verify_ephemeral_pointer, EphemeralPointerRequest,
    EphemeralVerifyRequest, EphemeralVerifyResult, MAX_EPHEMERAL_TTL_SECONDS,
};
pub use error::{CreduentError, Result};
pub use facts::{export_agent_facts, AgentFactsFormat};
pub use http_signatures::{
    compute_content_digest, sign_http_request, verify_http_request, HttpSignatureResult,
    SignHttpRequestOptions, VerifyHttpRequestOptions,
};
pub use policy::{
    evaluate_policy, AgentPolicyObject, PolicyContext, PolicyDecision, PolicyEffect, PolicyRule,
};
pub use oauth_bridge::{
    build_actor_claim, build_token_exchange_request, export_cimd_metadata, issue_enterprise_jwt,
    verify_enterprise_jwt, EnterpriseJwtResult, CREDUENT_CDT_TOKEN_TYPE,
    CREDUENT_CONSENT_GRANT_TYPE, OAUTH_ACCESS_TOKEN_TYPE, RFC8693_GRANT_TYPE,
};
#[cfg(feature = "http")]
pub use federation::fetch_registry_metadata;
pub use federation::{
    sign_third_party_attestation, verify_federated_attestation, verify_third_party_attestation,
    FederatedVerifyRequest, FederatedVerifyResult, ThirdPartyAttestationRequest,
    ThirdPartyVerifyResult, VerifyThirdPartyRequest, DEFAULT_ROOT_REGISTRY_ID,
};
pub use ibrl::{IdentityRateLimiter, RateLimitDecision};
pub use sandbox::{evaluate_sandbox_call, SandboxCallRequest, SandboxCallResult};
pub use statuslist::{
    check_status_list, encode_status_list, StatusListCheckRequest, StatusListResult,
};
pub use types::{
    AgentIdentity, AgentKey, AgentPolicy, AgentProtocol, AttestationRecord, KeyPair, KeyStatus,
    VerifyResult,
};
pub use vc::{
    export_verifiable_credential, verify_verifiable_credential, VcVerifyResult, W3C_VC_V2_CONTEXT,
};
pub use verify::{
    assert_safe_target_url, is_blocked_ip, resolve_target_urls, verify_document,
    verify_key_rotation, verify_tool_schema_pin,
};
