//! Nonactivating full-account runtime wire vocabulary and transcript checks.
//!
//! This module does not enroll, authenticate, grant access, create a kernel,
//! start a connection, or dispatch tools. A structurally valid transcript is
//! not a trusted grant or a native kernel readiness proof. Production callers
//! must separately establish the authenticated relay/client and actual local
//! account/kernel before the future runtime protocol can become routable.
use super::{AccessGrant, AccessMode, canonical_device_secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use uuid::Uuid;

// Same singleton handshake header as dormant verification; distinct version.
// The dormant protocol and legacy ready/Job wire remain unchanged.
pub const FULL_RUNTIME_HANDSHAKE_VERSION: &str = "full_grant_runtime_v1";
pub const FULL_RUNTIME_HANDSHAKE_MAX_FRAME: usize = 8192;
pub const FULL_RUNTIME_HANDSHAKE_TIMEOUT_SECS: u64 = 5;
pub const FULL_RUNTIME_MAX_FRAME: usize = 2 * 1024 * 1024;
/// The staged v1 native kernel must actually support every one of these
/// tools before Ready. No caller-selected capability expansion.
pub const FULL_RUNTIME_CAPABILITIES_V1: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "get_file_info",
    "list_directory",
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
    "start_process",
    "read_process_output",
    "interact_with_process",
    "list_sessions",
    "list_processes",
    "force_terminate",
    "kill_process",
    "start_search",
    "get_more_search_results",
    "list_searches",
    "stop_search",
    "get_config",
    "set_config_value",
    "get_recent_tool_calls",
    "get_usage_stats",
];
const MAX_RECENT_JOB_IDS: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FullRuntimeContract {
    #[serde(rename = "os_user_native_v1")]
    OsUserNativeV1,
    #[serde(rename = "linux_root_native_v1")]
    LinuxRootNativeV1,
    #[serde(rename = "android_accessibility_v1")]
    AndroidAccessibilityV1,
}
impl FullRuntimeContract {
    pub fn for_access_mode(mode: AccessMode) -> Self {
        match mode {
            AccessMode::FullCurrentAccountV1 => Self::OsUserNativeV1,
            AccessMode::FullLinuxRootV1 => Self::LinuxRootNativeV1,
            AccessMode::AndroidAccessibilityV1 => Self::AndroidAccessibilityV1,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::OsUserNativeV1 => "os_user_native_v1",
            Self::LinuxRootNativeV1 => "linux_root_native_v1",
            Self::AndroidAccessibilityV1 => "android_accessibility_v1",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FullRuntimeFrame {
    #[serde(rename = "full_runtime_hello_v1")]
    Hello {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
    },
    #[serde(rename = "full_runtime_challenge_v1")]
    Challenge {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
        server_nonce: String,
        session_generation: Uuid,
    },
    #[serde(rename = "full_runtime_ready_v1")]
    Ready {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
        server_nonce: String,
        session_generation: Uuid,
    },
    #[serde(rename = "full_runtime_activated_v1")]
    Activated {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
        server_nonce: String,
        session_generation: Uuid,
    },
    #[serde(rename = "full_runtime_confirm_active_v1")]
    ConfirmActive {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
        server_nonce: String,
        session_generation: Uuid,
    },
    #[serde(rename = "full_runtime_ready_ack_v1")]
    ReadyAck {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        execution_contract: FullRuntimeContract,
        server_nonce: String,
        session_generation: Uuid,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullRuntimeStamp {
    device_id: Uuid,
    access_grant: AccessGrant,
    session_generation: Uuid,
}

impl FullRuntimeStamp {
    pub fn device_id(&self) -> Uuid {
        self.device_id
    }
    pub fn access_grant(&self) -> &AccessGrant {
        &self.access_grant
    }
    pub fn session_generation(&self) -> Uuid {
        self.session_generation
    }

    pub fn matches_job(&self, job: &FullRuntimeJob) -> bool {
        !job.id.is_nil()
            && !job.tool.is_empty()
            && job.args.is_object()
            && job.device_id == self.device_id
            && job.access_grant == self.access_grant
            && job.session_generation == self.session_generation
    }

    pub fn matches_reply(&self, expected_id: Uuid, reply: &FullRuntimeReply) -> bool {
        !expected_id.is_nil()
            && reply.id == expected_id
            && reply.result.is_object()
            && reply.device_id == self.device_id
            && reply.access_grant == self.access_grant
            && reply.session_generation == self.session_generation
    }
}

// This is intentionally a different frame from legacy Job/Reply. A full
// account command still obeys the native default blocked-command rules;
// there is no legacy review_once or caller-supplied review authority.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullRuntimeJob {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub session_generation: Uuid,
    pub id: Uuid,
    pub tool: String,
    pub args: Value,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullRuntimeReply {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub session_generation: Uuid,
    pub id: Uuid,
    pub result: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FullRuntimePhase {
    Hello,
    Challenge,
    Ready,
    Activated,
    ConfirmActive,
    ReadyAck,
    Aborted,
}

struct FrameFields<'a> {
    device_id: Uuid,
    access_grant: &'a AccessGrant,
    client_nonce: &'a str,
    execution_contract: FullRuntimeContract,
    server_nonce: Option<&'a str>,
    session_generation: Option<Uuid>,
    phase: FullRuntimePhase,
}

impl FullRuntimeFrame {
    fn fields(&self) -> FrameFields<'_> {
        match self {
            Self::Hello {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: None,
                session_generation: None,
                phase: FullRuntimePhase::Hello,
            },
            Self::Challenge {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
                server_nonce,
                session_generation,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: Some(server_nonce),
                session_generation: Some(*session_generation),
                phase: FullRuntimePhase::Challenge,
            },
            Self::Ready {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
                server_nonce,
                session_generation,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: Some(server_nonce),
                session_generation: Some(*session_generation),
                phase: FullRuntimePhase::Ready,
            },
            Self::Activated {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
                server_nonce,
                session_generation,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: Some(server_nonce),
                session_generation: Some(*session_generation),
                phase: FullRuntimePhase::Activated,
            },
            Self::ConfirmActive {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
                server_nonce,
                session_generation,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: Some(server_nonce),
                session_generation: Some(*session_generation),
                phase: FullRuntimePhase::ConfirmActive,
            },
            Self::ReadyAck {
                device_id,
                access_grant,
                client_nonce,
                execution_contract,
                server_nonce,
                session_generation,
            } => FrameFields {
                device_id: *device_id,
                access_grant,
                client_nonce,
                execution_contract: *execution_contract,
                server_nonce: Some(server_nonce),
                session_generation: Some(*session_generation),
                phase: FullRuntimePhase::ReadyAck,
            },
        }
    }

    pub fn valid(&self) -> bool {
        let f = self.fields();
        !f.device_id.is_nil()
            && f.execution_contract == FullRuntimeContract::for_access_mode(f.access_grant.mode())
            && canonical_device_secret(f.client_nonce)
            && match (f.server_nonce, f.session_generation) {
                (None, None) => f.phase == FullRuntimePhase::Hello,
                (Some(server), Some(generation)) => {
                    canonical_device_secret(server)
                        && server != f.client_nonce
                        && !generation.is_nil()
                        && f.phase != FullRuntimePhase::Hello
                }
                _ => false,
            }
    }
}

// A transcript checker records exact ordered frames, not authentication or
// readiness. The actual native kernel must be available BEFORE Ready; this
// checker has no mechanism to create one or initiate a connection. The
// future authenticated session owns the checker and aborts it on disconnect,
// timeout, grant invalidation or local consent/kernel failure.
pub struct FullRuntimeTranscript {
    device_id: Uuid,
    access_grant: AccessGrant,
    client_nonce: String,
    execution_contract: FullRuntimeContract,
    server_nonce: Option<String>,
    session_generation: Option<Uuid>,
    phase: FullRuntimePhase,
    recent_ids: HashSet<Uuid>,
    recent_order: VecDeque<Uuid>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FullRuntimeWireError {
    InvalidFrame,
    WrongPhaseOrBinding,
    NotReady,
    InvalidJob,
    DuplicateJob,
}

impl FullRuntimeTranscript {
    pub fn begin(hello: &FullRuntimeFrame) -> Result<Self, FullRuntimeWireError> {
        if !hello.valid() {
            return Err(FullRuntimeWireError::InvalidFrame);
        }
        let f = hello.fields();
        if f.phase != FullRuntimePhase::Hello {
            return Err(FullRuntimeWireError::WrongPhaseOrBinding);
        }
        Ok(Self {
            device_id: f.device_id,
            access_grant: f.access_grant.clone(),
            client_nonce: f.client_nonce.to_owned(),
            execution_contract: f.execution_contract,
            server_nonce: None,
            session_generation: None,
            phase: FullRuntimePhase::Hello,
            recent_ids: HashSet::new(),
            recent_order: VecDeque::new(),
        })
    }

    pub fn phase(&self) -> FullRuntimePhase {
        self.phase
    }

    pub fn observe(&mut self, frame: &FullRuntimeFrame) -> Result<(), FullRuntimeWireError> {
        let result = self.observe_inner(frame);
        if result.is_err() {
            self.abort();
        }
        result
    }

    fn observe_inner(&mut self, frame: &FullRuntimeFrame) -> Result<(), FullRuntimeWireError> {
        if !frame.valid() {
            return Err(FullRuntimeWireError::InvalidFrame);
        }
        let f = frame.fields();
        let expected = match self.phase {
            FullRuntimePhase::Hello => FullRuntimePhase::Challenge,
            FullRuntimePhase::Challenge => FullRuntimePhase::Ready,
            FullRuntimePhase::Ready => FullRuntimePhase::Activated,
            FullRuntimePhase::Activated => FullRuntimePhase::ConfirmActive,
            FullRuntimePhase::ConfirmActive => FullRuntimePhase::ReadyAck,
            _ => return Err(FullRuntimeWireError::WrongPhaseOrBinding),
        };
        if f.phase != expected
            || f.device_id != self.device_id
            || f.access_grant != &self.access_grant
            || f.client_nonce != self.client_nonce
            || f.execution_contract != self.execution_contract
        {
            return Err(FullRuntimeWireError::WrongPhaseOrBinding);
        }
        if expected == FullRuntimePhase::Challenge {
            self.server_nonce = f.server_nonce.map(ToOwned::to_owned);
            self.session_generation = f.session_generation;
        } else if f.server_nonce != self.server_nonce.as_deref()
            || f.session_generation != self.session_generation
        {
            return Err(FullRuntimeWireError::WrongPhaseOrBinding);
        }
        self.phase = expected;
        Ok(())
    }

    // Structural stamp of the authenticated challenge phase only. A caller
    // still needs the actual TLS/bearer transcript and local native consent;
    // this value is not an authorization or a kernel readiness proof.
    pub fn challenge_stamp(&self) -> Option<FullRuntimeStamp> {
        if self.phase != FullRuntimePhase::Challenge {
            return None;
        }
        Some(FullRuntimeStamp {
            device_id: self.device_id,
            access_grant: self.access_grant.clone(),
            session_generation: self.session_generation?,
        })
    }

    // Matching wire stamp only, not a validated kernel or grant. Callers
    // must not use these values as proof of current OAuth authorization.
    pub fn completed_stamp(&self) -> Option<FullRuntimeStamp> {
        if self.phase != FullRuntimePhase::ReadyAck {
            return None;
        }
        Some(FullRuntimeStamp {
            device_id: self.device_id,
            access_grant: self.access_grant.clone(),
            session_generation: self.session_generation?,
        })
    }

    // Bounded recent-ID check, matching the legacy native agent's 8192
    // retained IDs. Old connection generations never match a new stamp.
    // The relay's authoritative journal separately prevents replay.
    // Structural acceptance here is NOT permission to execute a tool.
    pub fn check_job(&mut self, job: &FullRuntimeJob) -> Result<(), FullRuntimeWireError> {
        let Some(stamp) = self.completed_stamp() else {
            return Err(FullRuntimeWireError::NotReady);
        };
        if !stamp.matches_job(job) {
            self.abort();
            return Err(FullRuntimeWireError::InvalidJob);
        }
        if !self.recent_ids.insert(job.id) {
            return Err(FullRuntimeWireError::DuplicateJob);
        }
        self.recent_order.push_back(job.id);
        if self.recent_order.len() > MAX_RECENT_JOB_IDS {
            if let Some(expired) = self.recent_order.pop_front() {
                self.recent_ids.remove(&expired);
            }
        }
        Ok(())
    }

    pub fn abort(&mut self) {
        self.phase = FullRuntimePhase::Aborted;
        self.server_nonce = None;
        self.session_generation = None;
        self.recent_ids.clear();
        self.recent_order.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AccessMode, secret};
    use serde_json::json;

    fn fixture() -> Vec<FullRuntimeFrame> {
        let device_id = Uuid::new_v4();
        let grant = AccessGrant::new(
            AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            9,
            "a".repeat(64),
        )
        .unwrap();
        let client = secret();
        let server = secret();
        let generation = Uuid::new_v4();
        [
            "hello",
            "challenge",
            "ready",
            "activated",
            "confirm_active",
            "ready_ack",
        ]
        .iter()
        .map(|phase| {
            let mut value = json!({
                "type": format!("full_runtime_{phase}_v1"),
                "device_id": device_id, "access_grant": grant,
                "client_nonce": client, "execution_contract": "os_user_native_v1",
            });
            if *phase != "hello" {
                value["server_nonce"] = json!(server);
                value["session_generation"] = json!(generation);
            }
            let frame: FullRuntimeFrame = serde_json::from_value(value).unwrap();
            assert!(frame.valid());
            frame
        })
        .collect()
    }

    fn full_transcript(frames: &[FullRuntimeFrame]) -> FullRuntimeTranscript {
        let mut transcript = FullRuntimeTranscript::begin(&frames[0]).unwrap();
        for frame in &frames[1..] {
            assert!(transcript.completed_stamp().is_none());
            transcript.observe(frame).unwrap();
        }
        transcript
    }

    fn job(stamp: &FullRuntimeStamp) -> FullRuntimeJob {
        FullRuntimeJob {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            id: Uuid::new_v4(),
            tool: "read_file".into(),
            args: json!({"path":"synthetic.txt"}),
        }
    }

    #[test]
    fn runtime_schema_is_strict_and_distinct_from_dormant() {
        for frame in fixture() {
            let v = serde_json::to_value(&frame).unwrap();
            assert_eq!(
                serde_json::from_value::<FullRuntimeFrame>(v.clone()).unwrap(),
                frame
            );
            for key in [
                "device_id",
                "access_grant",
                "client_nonce",
                "execution_contract",
            ] {
                let mut missing = v.clone();
                missing.as_object_mut().unwrap().remove(key);
                assert!(serde_json::from_value::<FullRuntimeFrame>(missing).is_err());
            }
            let mut extra = v.clone();
            extra["review_once"] = json!(true);
            assert!(serde_json::from_value::<FullRuntimeFrame>(extra).is_err());
            let mut unknown = v.clone();
            unknown["execution_contract"] = json!("legacy");
            assert!(serde_json::from_value::<FullRuntimeFrame>(unknown).is_err());
            let mut invalid = v.clone();
            invalid["device_id"] = json!(Uuid::nil());
            assert!(
                !serde_json::from_value::<FullRuntimeFrame>(invalid)
                    .unwrap()
                    .valid()
            );
            let mut short_nonce = v.clone();
            short_nonce["client_nonce"] = json!("short");
            assert!(
                !serde_json::from_value::<FullRuntimeFrame>(short_nonce)
                    .unwrap()
                    .valid()
            );
            if v.get("server_nonce").is_some() {
                let mut equal = v.clone();
                equal["server_nonce"] = v["client_nonce"].clone();
                assert!(
                    !serde_json::from_value::<FullRuntimeFrame>(equal)
                        .unwrap()
                        .valid()
                );
                let mut nil = v.clone();
                nil["session_generation"] = json!(Uuid::nil());
                assert!(
                    !serde_json::from_value::<FullRuntimeFrame>(nil)
                        .unwrap()
                        .valid()
                );
            }
        }
        assert!(
            serde_json::from_value::<FullRuntimeFrame>(
                json!({"status":"ready","device_id":Uuid::new_v4()})
            )
            .is_err()
        );
        let mut dormant = serde_json::to_value(&fixture()[0]).unwrap();
        dormant["type"] = json!("full_grant_hello_v1");
        assert!(serde_json::from_value::<FullRuntimeFrame>(dormant).is_err());
    }

    #[test]
    fn linux_root_runtime_contract_and_stamp_never_cross_modes() {
        let ordinary = fixture();
        let root: Vec<FullRuntimeFrame> = ordinary
            .iter()
            .map(|frame| {
                let mut v = serde_json::to_value(frame).unwrap();
                v["access_grant"]["mode"] = json!("full_linux_root_v1");
                let mismatch: FullRuntimeFrame = serde_json::from_value(v.clone()).unwrap();
                assert!(!mismatch.valid());
                v["execution_contract"] = json!("linux_root_native_v1");
                let frame: FullRuntimeFrame = serde_json::from_value(v).unwrap();
                assert!(frame.valid());
                frame
            })
            .collect();
        let mut root_session = full_transcript(&root);
        let ordinary_stamp = full_transcript(&ordinary).completed_stamp().unwrap();
        assert_eq!(
            root_session.check_job(&job(&ordinary_stamp)),
            Err(FullRuntimeWireError::InvalidJob)
        );
        let mut ordinary_session = full_transcript(&ordinary);
        let root_stamp = full_transcript(&root).completed_stamp().unwrap();
        assert_eq!(
            ordinary_session.check_job(&job(&root_stamp)),
            Err(FullRuntimeWireError::InvalidJob)
        );
    }

    #[test]
    fn android_contract_is_distinct_from_desktop_contract() {
        let desktop = fixture();
        let android: Vec<FullRuntimeFrame> = desktop
            .iter()
            .map(|frame| {
                let mut v = serde_json::to_value(frame).unwrap();
                v["access_grant"]["mode"] = json!("android_accessibility_v1");
                let mismatch: FullRuntimeFrame = serde_json::from_value(v.clone()).unwrap();
                assert!(!mismatch.valid());
                v["execution_contract"] = json!("android_accessibility_v1");
                let correct: FullRuntimeFrame = serde_json::from_value(v).unwrap();
                assert!(correct.valid());
                correct
            })
            .collect();
        assert_eq!(
            FullRuntimeContract::for_access_mode(AccessMode::AndroidAccessibilityV1),
            FullRuntimeContract::AndroidAccessibilityV1
        );
        let stamp = full_transcript(&desktop).completed_stamp().unwrap();
        assert_eq!(
            full_transcript(&android).check_job(&job(&stamp)),
            Err(FullRuntimeWireError::InvalidJob)
        );
    }

    #[test]
    fn transcript_requires_every_phase_and_exact_fresh_binding() {
        let frames = fixture();
        assert!(FullRuntimeTranscript::begin(&frames[1]).is_err());
        for stop in 1..frames.len() {
            let mut transcript = full_transcript(&frames[..stop]);
            assert!(transcript.completed_stamp().is_none());
            transcript.abort();
            assert_eq!(transcript.phase(), FullRuntimePhase::Aborted);
            assert!(transcript.observe(&frames[stop]).is_err());
        }
        // Skip, duplicate, malformed or stale frame permanently aborts.
        for (prefix, next) in [(1, 2), (2, 1), (3, 4), (4, 3), (5, 5)] {
            let mut transcript = full_transcript(&frames[..prefix]);
            let candidate = if (prefix, next) == (5, 5) {
                &frames[4]
            } else {
                &frames[next]
            };
            assert!(transcript.observe(candidate).is_err());
            assert_eq!(transcript.phase(), FullRuntimePhase::Aborted);
        }
        for i in 1..frames.len() {
            for key in [
                "device_id",
                "access_grant",
                "client_nonce",
                "server_nonce",
                "session_generation",
            ] {
                // The server chooses nonce/generation in the challenge;
                // only subsequent phases must match its exact values.
                if i == 1 && matches!(key, "server_nonce" | "session_generation") {
                    continue;
                }
                let mut v = serde_json::to_value(&frames[i]).unwrap();
                match key {
                    "device_id" | "session_generation" => v[key] = json!(Uuid::new_v4()),
                    "client_nonce" | "server_nonce" => v[key] = json!(secret()),
                    "access_grant" => v[key]["epoch"] = json!(10),
                    _ => unreachable!(),
                }
                let wrong: FullRuntimeFrame = serde_json::from_value(v).unwrap();
                assert!(wrong.valid());
                let mut transcript = full_transcript(&frames[..i]);
                assert!(transcript.observe(&wrong).is_err());
                assert_eq!(transcript.phase(), FullRuntimePhase::Aborted);
            }
        }
        let mut transcript = full_transcript(&frames);
        assert_eq!(transcript.phase(), FullRuntimePhase::ReadyAck);
        assert!(transcript.completed_stamp().is_some());
        assert!(transcript.observe(&frames[5]).is_err());
        assert!(transcript.completed_stamp().is_none());
    }

    #[test]
    fn jobs_and_replies_require_exact_ready_session_and_recent_id() {
        let frames = fixture();
        let mut transcript = full_transcript(&frames);
        let stamp = transcript.completed_stamp().unwrap();
        let sample = job(&stamp);
        for prefix in 1..frames.len() {
            let mut pending = full_transcript(&frames[..prefix]);
            assert_eq!(
                pending.check_job(&sample),
                Err(FullRuntimeWireError::NotReady)
            );
        }
        let mut encoded = serde_json::to_value(&sample).unwrap();
        encoded["review_once"] = json!(true);
        assert!(serde_json::from_value::<FullRuntimeJob>(encoded).is_err());
        assert!(
            serde_json::from_value::<FullRuntimeJob>(
                json!({"id":sample.id,"tool":"read_file","args":{}})
            )
            .is_err()
        );
        transcript.check_job(&sample).unwrap();
        assert_eq!(
            transcript.check_job(&sample),
            Err(FullRuntimeWireError::DuplicateJob)
        );
        let mut reply = FullRuntimeReply {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            id: sample.id,
            result: json!({"content":[{"type":"text","text":"synthetic"}]}),
        };
        assert!(stamp.matches_reply(sample.id, &reply));
        reply.id = Uuid::new_v4();
        assert!(!stamp.matches_reply(sample.id, &reply));
        reply.id = sample.id;
        reply.session_generation = Uuid::new_v4();
        assert!(!stamp.matches_reply(sample.id, &reply));
        let mut next = full_transcript(&fixture());
        assert_eq!(
            next.check_job(&sample),
            Err(FullRuntimeWireError::InvalidJob)
        );
        assert_eq!(next.phase(), FullRuntimePhase::Aborted);
        transcript.abort();
        assert_eq!(
            transcript.check_job(&sample),
            Err(FullRuntimeWireError::NotReady)
        );
    }
}
