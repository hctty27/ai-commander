use crate::wire::fail;
use crate::device_binding::BindingStamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize)]
pub struct RecordedCall {
    pub id: Uuid,
    pub device: Uuid,
    pub tool: String,
    pub created: u64,
    pub status: String,
    pub deferred: bool,
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) binding_stamp: Option<BindingStamp>,
}
impl RecordedCall {
    pub fn new(id: Uuid, device: Uuid, tool: String) -> Self {
        Self {
            id,
            device,
            tool,
            created: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            status: "pending".into(),
            deferred: false,
            result: None,
            binding_stamp: None,
        }
    }
    pub fn terminal(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed" | "interrupted")
    }
    pub fn interrupt(&mut self) {
        if !self.terminal() {
            self.status = "interrupted".into();
            self.result = Some(fail(
                "execution outcome is uncertain after interruption; do not retry automatically",
            ));
        }
    }
    pub fn overview(&self) -> Value {
        json!({"call_id":self.id,"device_id":self.device,"tool_name":self.tool,"status":self.status,"created_at":self.created})
    }
    pub fn as_tool_result(&self) -> Value {
        json!({"content":[{"type":"text","text":format!("Remote call {}: {}",self.id,self.status)}],"structuredContent":{"call_id":self.id,"device_id":self.device,"status":self.status,"result":self.result}})
    }
}
