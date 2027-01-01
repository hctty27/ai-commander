//! Negotiated, generation-bound Cloud drain handoff. This capability requests
//! only an idle reconnect; it grants no tool, update or filesystem authority.
use crate::{runtime_family::FamilyStamp, wire::FullRuntimeStamp};
use serde::{Deserialize, Serialize};

pub const IDLE_HANDOFF_HEADER: &str = "x-aic-idle-handoff";
pub const IDLE_HANDOFF_VERSION: &str = "1";
pub const IDLE_HANDOFF_MAX_FRAME: usize = 8192;

// Additive capability. Old peers still negotiate and use idle handoff v1.
// A standby socket is bound to one draining source generation and has no
// native execution authority until the original full-runtime handshake and
// fenced route claim complete.
pub const STANDBY_HANDOFF_HEADER: &str = "x-aic-standby-handoff";
pub const STANDBY_HANDOFF_VERSION: &str = "1";
pub const STANDBY_SOURCE_HEADER: &str = "x-aic-standby-source";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum StandbyFrame {
    #[serde(rename = "standby_ready_v1")]
    Ready {
        source_generation: uuid::Uuid,
        target_node: uuid::Uuid,
    },
}

pub fn parse_standby_frame(raw: &[u8]) -> Result<StandbyFrame, &'static str> {
    if raw.len() > IDLE_HANDOFF_MAX_FRAME {
        return Err("standby frame exceeds bound");
    }
    let frame: StandbyFrame = serde_json::from_slice(raw).map_err(|_| "invalid standby frame")?;
    match &frame {
        StandbyFrame::Ready {
            source_generation,
            target_node,
        } if !source_generation.is_nil() && !target_node.is_nil() => Ok(frame),
        _ => Err("invalid standby identity"),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffBinding {
    pub stamp: FamilyStamp,
    pub sequence: u64,
}
impl HandoffBinding {
    pub fn new(stamp: &FullRuntimeStamp, sequence: u64) -> Self {
        Self {
            stamp: FamilyStamp::from_stamp(stamp),
            sequence,
        }
    }
    pub fn matches(&self, stamp: &FullRuntimeStamp, expected: u64) -> bool {
        expected != 0 && self.sequence == expected && self.stamp.matches(stamp)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffOutcome {
    Busy,
    IdleClosed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum HandoffFrame {
    #[serde(rename = "idle_handoff_request_v1")]
    Request { binding: HandoffBinding },
    #[serde(rename = "idle_handoff_reply_v1")]
    Reply {
        binding: HandoffBinding,
        outcome: HandoffOutcome,
    },
}
// Official peers emit the type tag first. Fast-path ordinary tool messages
// without re-parsing their JSON or allocating a second object.
pub fn is_handoff_frame(raw: &[u8]) -> bool {
    raw.starts_with(b"{\"type\":\"idle_handoff_")
}
pub fn parse_handoff_frame(raw: &[u8]) -> Result<HandoffFrame, &'static str> {
    if raw.len() > IDLE_HANDOFF_MAX_FRAME {
        return Err("idle handoff frame exceeds bound");
    }
    let frame: HandoffFrame =
        serde_json::from_slice(raw).map_err(|_| "invalid idle handoff frame")?;
    let binding = match &frame {
        HandoffFrame::Request { binding } | HandoffFrame::Reply { binding, .. } => binding,
    };
    if !binding.stamp.valid() || binding.sequence == 0 {
        return Err("invalid idle handoff binding");
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AccessGrant, AccessMode};
    use uuid::Uuid;

    #[test]
    fn standby_has_no_execution_payload_and_requires_exact_identity() {
        let source_generation = Uuid::new_v4();
        let target_node = Uuid::new_v4();
        let frame = StandbyFrame::Ready {
            source_generation,
            target_node,
        };
        assert_eq!(
            parse_standby_frame(&serde_json::to_vec(&frame).unwrap()),
            Ok(frame)
        );
        assert!(
            parse_standby_frame(
                &serde_json::to_vec(&StandbyFrame::Ready {
                    source_generation: Uuid::nil(),
                    target_node
                })
                .unwrap()
            )
            .is_err()
        );
        assert!(parse_standby_frame(b"{\"type\":\"standby_ready_v1\",\"job\":{}}").is_err());
        assert!(parse_standby_frame(&vec![0; IDLE_HANDOFF_MAX_FRAME + 1]).is_err());
    }

    #[test]
    fn exact_binding_and_bounded_wire() {
        let binding = HandoffBinding {
            stamp: FamilyStamp {
                device_id: Uuid::new_v4(),
                session_generation: Uuid::new_v4(),
                access_grant: AccessGrant::new(
                    AccessMode::FullCurrentAccountV1,
                    Uuid::new_v4(),
                    1,
                    "a".repeat(64),
                )
                .unwrap(),
            },
            sequence: 1,
        };
        let request = HandoffFrame::Request {
            binding: binding.clone(),
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        assert!(is_handoff_frame(&encoded));
        assert!(!is_handoff_frame(b"{\"type\":\"runtime_family_job_v1\"}"));
        assert_eq!(parse_handoff_frame(&encoded), Ok(request));
        let reply = HandoffFrame::Reply {
            binding,
            outcome: HandoffOutcome::Busy,
        };
        assert_eq!(
            parse_handoff_frame(&serde_json::to_vec(&reply).unwrap()),
            Ok(reply.clone())
        );
        let mut value = serde_json::to_value(reply).unwrap();
        value["binding"]["sequence"] = serde_json::json!(0);
        assert!(parse_handoff_frame(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(parse_handoff_frame(&vec![0; IDLE_HANDOFF_MAX_FRAME + 1]).is_err());
    }
}
