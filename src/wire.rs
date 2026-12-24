use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

// Private WebSocket application close codes; no new MCP tools.
pub const CLOSE_REVOKED: u16 = 4001;
pub const CLOSE_SHUTDOWN: u16 = 4002;
pub const CLOSE_DUPLICATE: u16 = 4003;
pub fn secret() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}
pub fn digest(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}
pub fn challenge(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(digest(s))
}
// Device self-revocation is separate from owner administration and MCP.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRevoke {
    pub device_id: Uuid,
    pub request_id: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfRevokeReceipt {
    pub device_id: Uuid,
    pub request_id: Uuid,
    pub revoked: bool,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: Uuid,
    pub tool: String,
    pub args: Value,
    // Relay-only provenance, never read from tool arguments. Old relays
    // omit this field and cannot grant review-only commands.
    #[serde(default, skip_serializing_if = "is_false")]
    pub review_once: bool,
}
fn is_false(value: &bool) -> bool {
    !*value
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Reply {
    pub id: Uuid,
    pub result: Value,
}
pub fn ok(text: impl Into<String>) -> Value {
    serde_json::json!({"content":[{"type":"text","text":text.into()}]})
}
pub fn fail(text: impl Into<String>) -> Value {
    serde_json::json!({"content":[{"type":"text","text":text.into()}],"isError":true})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_job_without_review_marker_is_not_reviewed() {
        let id = Uuid::new_v4();
        let old = serde_json::json!({"id":id,"tool":"start_process","args":{"review_once":true}});
        let job: Job = serde_json::from_value(old).unwrap();
        assert!(!job.review_once);
    }
}
