use creduent::{compute_next_key_hash, compute_tool_schema_hash, generate_keys, sign_document};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let k1 = generate_keys();
    let k2 = generate_keys();
    let tools = json!([{"name": "search_docs", "params": {"q": "string"}}]);

    let doc = sign_document(
        &json!({
            "version": "1.0",
            "agent_id": "creduent://interop.example/rust-agent",
            "owner": "https://interop.example",
            "public_key": k1.public_key,
            "endpoint": "https://interop.example/mcp",
            "capabilities": ["search"],
            "next_key_hash": compute_next_key_hash(&k2.public_key)?,
            "tool_schema_hash": compute_tool_schema_hash(&tools)?,
            "protocol": "mcp"
        }),
        &k1.private_key,
    )?;

    println!("{}", serde_json::to_string(&doc)?);
    Ok(())
}
