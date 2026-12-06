use creduent::{
    compute_next_key_hash, evaluate_admission, generate_keys, sign_document, verify_document,
    verify_key_rotation, AdmissionDecision, AdmissionRequest,
};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key1 = generate_keys();
    let key2 = generate_keys();
    let next_hash = compute_next_key_hash(&key2.public_key)?;

    let doc1 = sign_document(
        &json!({
            "version": "2.0",
            "identity": {
                "agent_id": "creduent://example.com/agent",
                "owner": "https://example.com",
                "endpoint": "https://example.com/mcp",
                "next_key_hash": next_hash,
                "keys": [{
                    "id": "key-1",
                    "type": "ed25519",
                    "public_key": key1.public_key,
                    "status": "active"
                }]
            },
            "policy": {
                "capabilities": ["search", "delete_records"]
            },
            "protocol": "mcp"
        }),
        &key1.private_key,
    )?;

    let verified = verify_document(&doc1, Some("creduent://example.com/agent"));
    println!("Verified: {} ({})", verified.valid, verified.agent_id);

    let admission = evaluate_admission(&AdmissionRequest {
        agent: &doc1,
        tool_name: "delete_records",
        reversibility_class: Some("irreversible"),
        observed_tools: None,
        is_registry_bound: true,
        require_dnssec: false,
        has_steward_approval: false,
        delegation_valid: None,
    });
    assert_eq!(admission.decision, AdmissionDecision::RequireApproval);
    println!(
        "Admission decision: {:?} ({})",
        admission.decision, admission.reason
    );

    let doc2 = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://example.com/agent",
            "owner": "https://example.com",
            "public_key": key2.public_key,
            "endpoint": "https://example.com/mcp",
            "capabilities": ["search", "delete_records"]
        }),
        &key2.private_key,
    )?;
    verify_key_rotation(&doc1, &doc2)?;
    println!("Key rotation continuity verified.");
    Ok(())
}
