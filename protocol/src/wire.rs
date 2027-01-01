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
// Dormant versioned pairing vocabulary. No endpoint, credential, handshake,
// Job or tool currently consumes these types; legacy wire remains unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AccessMode {
    #[serde(rename = "full_current_account_v1")]
    FullCurrentAccountV1,
    #[serde(rename = "full_linux_root_v1")]
    FullLinuxRootV1,
    #[serde(rename = "android_accessibility_v1")]
    AndroidAccessibilityV1,
}
impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullCurrentAccountV1 => "full_current_account_v1",
            Self::FullLinuxRootV1 => "full_linux_root_v1",
            Self::AndroidAccessibilityV1 => "android_accessibility_v1",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AccessGrantFields")]
pub struct AccessGrant {
    mode: AccessMode,
    grant_id: Uuid,
    epoch: u64,
    client_id_digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessGrantFields {
    mode: AccessMode,
    grant_id: Uuid,
    epoch: u64,
    client_id_digest: String,
}

impl TryFrom<AccessGrantFields> for AccessGrant {
    type Error = &'static str;

    fn try_from(fields: AccessGrantFields) -> Result<Self, Self::Error> {
        Self::new(
            fields.mode,
            fields.grant_id,
            fields.epoch,
            fields.client_id_digest,
        )
    }
}

impl AccessGrant {
    pub fn new(
        mode: AccessMode,
        grant_id: Uuid,
        epoch: u64,
        client_id_digest: String,
    ) -> Result<Self, &'static str> {
        if grant_id.is_nil() || epoch == 0 {
            return Err("full-account grant requires a non-nil ID and positive epoch");
        }
        if client_id_digest.len() != 64
            || !client_id_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("full-account grant requires a lowercase SHA-256 client digest");
        }
        Ok(Self {
            mode,
            grant_id,
            epoch,
            client_id_digest,
        })
    }

    pub fn mode(&self) -> AccessMode {
        self.mode
    }

    pub fn grant_id(&self) -> Uuid {
        self.grant_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn client_id_digest(&self) -> &str {
        &self.client_id_digest
    }
}

// Exact full-mode pairing requests and replies. Legacy endpoints omit
// requested_access and use their existing structs; never infer full mode.
#[derive(Serialize)]
pub struct FullPairStartRequest<'a> {
    pub name: &'a str,
    pub code_challenge: &'a str,
    pub requested_access: AccessMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullPairStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub expires_in: u64,
    pub interval: u64,
    pub requested_access: AccessMode,
}

#[path = "wire_secret.rs"]
mod device_secret;
pub use device_secret::canonical_device_secret;

impl FullPairStartResponse {
    pub fn valid(&self) -> bool {
        self.valid_for(AccessMode::FullCurrentAccountV1)
    }

    pub fn valid_for(&self, expected: AccessMode) -> bool {
        self.requested_access == expected
            && self.expires_in == 300
            && self.interval == 2
            && canonical_device_secret(&self.device_code)
            && self.user_code.len() == 12
            && self
                .user_code
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    }
}

#[derive(Serialize)]
pub struct FullPairPollRequest<'a> {
    pub device_code: &'a str,
    pub code_verifier: &'a str,
    pub requested_access: AccessMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullPairPollResponse {
    pub device_id: Uuid,
    pub device_token: String,
    pub access_grant: AccessGrant,
}

impl FullPairPollResponse {
    pub fn valid(&self) -> bool {
        self.valid_for(AccessMode::FullCurrentAccountV1)
    }

    pub fn valid_for(&self, expected: AccessMode) -> bool {
        !self.device_id.is_nil()
            && canonical_device_secret(&self.device_token)
            && self.access_grant.mode() == expected
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairPendingError {
    pub error: String,
}

// Dormant WSS negotiation is separate from the legacy ready/Job protocol.
pub const FULL_GRANT_HANDSHAKE_HEADER: &str = "x-aic-handshake";
pub const FULL_GRANT_HANDSHAKE_VERSION: &str = "full_grant_handshake_v1";
pub const FULL_GRANT_MAX_FRAME: usize = 8192;
pub const FULL_GRANT_TIMEOUT_SECS: u64 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum FullGrantStatus {
    #[serde(rename = "pending_activation")]
    PendingActivation,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum FullGrantFrame {
    #[serde(rename = "full_grant_hello_v1")]
    Hello {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
    },
    #[serde(rename = "full_grant_challenge_v1")]
    Challenge {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        server_nonce: String,
    },
    #[serde(rename = "full_grant_confirm_v1")]
    Confirm {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        server_nonce: String,
    },
    #[serde(rename = "full_grant_verified_v1")]
    Verified {
        device_id: Uuid,
        access_grant: AccessGrant,
        client_nonce: String,
        server_nonce: String,
        status: FullGrantStatus,
    },
}

impl FullGrantFrame {
    pub fn valid(&self) -> bool {
        match self {
            Self::Hello {
                device_id,
                client_nonce,
                ..
            } => !device_id.is_nil() && canonical_device_secret(client_nonce),
            Self::Challenge {
                device_id,
                client_nonce,
                server_nonce,
                ..
            }
            | Self::Confirm {
                device_id,
                client_nonce,
                server_nonce,
                ..
            }
            | Self::Verified {
                device_id,
                client_nonce,
                server_nonce,
                ..
            } => {
                !device_id.is_nil()
                    && canonical_device_secret(client_nonce)
                    && canonical_device_secret(server_nonce)
                    && client_nonce != server_nonce
            }
        }
    }
}

#[path = "wire_full_runtime.rs"]
mod full_runtime;
pub use full_runtime::*;

#[path = "wire_file_transfer.rs"]
mod file_transfer;
pub use file_transfer::*;

// Authenticated device-owned status is advisory and never mutates state.
// The fresh request ID binds the response to this particular request.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatusRequest {
    pub device_id: Uuid,
    pub request_id: Uuid,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatusReceipt {
    pub device_id: Uuid,
    pub request_id: Uuid,
    pub revoked: bool,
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
    fn dormant_handshake_is_strict_and_bound() {
        let device_id = Uuid::new_v4();
        let access_grant = AccessGrant::new(
            AccessMode::FullCurrentAccountV1,
            Uuid::new_v4(),
            7,
            "a".repeat(64),
        )
        .unwrap();
        let client_nonce = secret();
        let server_nonce = secret();
        let frames = [
            FullGrantFrame::Hello {
                device_id,
                access_grant: access_grant.clone(),
                client_nonce: client_nonce.clone(),
            },
            FullGrantFrame::Challenge {
                device_id,
                access_grant: access_grant.clone(),
                client_nonce: client_nonce.clone(),
                server_nonce: server_nonce.clone(),
            },
            FullGrantFrame::Confirm {
                device_id,
                access_grant: access_grant.clone(),
                client_nonce: client_nonce.clone(),
                server_nonce: server_nonce.clone(),
            },
            FullGrantFrame::Verified {
                device_id,
                access_grant,
                client_nonce: client_nonce.clone(),
                server_nonce,
                status: FullGrantStatus::PendingActivation,
            },
        ];
        for frame in &frames {
            assert!(frame.valid());
            let value = serde_json::to_value(frame).unwrap();
            assert_eq!(
                serde_json::from_value::<FullGrantFrame>(value.clone()).unwrap(),
                *frame
            );
            let mut extra = value.clone();
            extra["unexpected"] = serde_json::json!(true);
            assert!(serde_json::from_value::<FullGrantFrame>(extra).is_err());
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove("client_nonce");
            assert!(serde_json::from_value::<FullGrantFrame>(missing).is_err());
            for (key, bad) in [
                ("device_id", serde_json::json!(Uuid::nil())),
                ("client_nonce", serde_json::json!("invalid")),
            ] {
                let mut invalid = value.clone();
                invalid[key] = bad;
                assert!(
                    !serde_json::from_value::<FullGrantFrame>(invalid)
                        .unwrap()
                        .valid()
                );
            }
            if value.get("server_nonce").is_some() {
                let mut invalid = value;
                invalid["server_nonce"] = serde_json::json!(client_nonce);
                assert!(
                    !serde_json::from_value::<FullGrantFrame>(invalid)
                        .unwrap()
                        .valid()
                );
            }
        }
        assert!(
            serde_json::from_value::<FullGrantFrame>(
                serde_json::json!({"status":"ready","device_id":device_id})
            )
            .is_err()
        );
    }

    #[test]
    fn full_pair_replies_require_explicit_mode_and_exact_shape() {
        let start = serde_json::json!({
            "device_code":secret(), "user_code":"012345ABCDEF", "expires_in":300,
            "interval":2, "requested_access":"full_current_account_v1"
        });
        assert!(
            serde_json::from_value::<FullPairStartResponse>(start.clone())
                .unwrap()
                .valid()
        );
        let mut legacy = start.clone();
        legacy.as_object_mut().unwrap().remove("requested_access");
        assert!(serde_json::from_value::<FullPairStartResponse>(legacy).is_err());
        let mut extra = start.clone();
        extra["client_id"] = serde_json::json!("untrusted");
        assert!(serde_json::from_value::<FullPairStartResponse>(extra).is_err());
        for (key, value) in [
            ("expires_in", serde_json::json!(301)),
            ("interval", serde_json::json!(0)),
            ("user_code", serde_json::json!("012345abcdef")),
            ("device_code", serde_json::json!("A".repeat(42))),
        ] {
            let mut invalid = start.clone();
            invalid[key] = value;
            assert!(
                !serde_json::from_value::<FullPairStartResponse>(invalid)
                    .unwrap()
                    .valid()
            );
        }
        let poll = serde_json::json!({
            "device_id":Uuid::new_v4(), "device_token":secret(),
            "access_grant":{"mode":"full_current_account_v1","grant_id":Uuid::new_v4(),
            "epoch":1,"client_id_digest":"a".repeat(64)}
        });
        assert!(
            serde_json::from_value::<FullPairPollResponse>(poll.clone())
                .unwrap()
                .valid()
        );
        let mut no_grant = poll.clone();
        no_grant.as_object_mut().unwrap().remove("access_grant");
        assert!(serde_json::from_value::<FullPairPollResponse>(no_grant).is_err());
        let mut invalid = poll;
        invalid["device_id"] = serde_json::json!(Uuid::nil());
        assert!(
            !serde_json::from_value::<FullPairPollResponse>(invalid)
                .unwrap()
                .valid()
        );
    }

    #[test]
    fn linux_root_pair_replies_require_explicit_expected_mode() {
        let start: FullPairStartResponse = serde_json::from_value(serde_json::json!({
            "device_code":secret(), "user_code":"012345ABCDEF", "expires_in":300,
            "interval":2, "requested_access":"full_linux_root_v1"
        }))
        .unwrap();
        assert!(start.valid_for(AccessMode::FullLinuxRootV1));
        assert!(!start.valid());
        let poll: FullPairPollResponse = serde_json::from_value(serde_json::json!({
            "device_id":Uuid::new_v4(), "device_token":secret(),
            "access_grant":{"mode":"full_linux_root_v1","grant_id":Uuid::new_v4(),
            "epoch":1,"client_id_digest":"a".repeat(64)}
        }))
        .unwrap();
        assert!(poll.valid_for(AccessMode::FullLinuxRootV1));
        assert!(!poll.valid());
    }

    #[test]
    fn dormant_full_account_grant_is_strict_but_not_authority() {
        let id = Uuid::new_v4();
        let value = serde_json::json!({
            "mode":"full_current_account_v1",
            "grant_id":id,
            "epoch":1,
            "client_id_digest":"a".repeat(64)
        });
        let parsed: AccessGrant = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
        assert_eq!(parsed.mode(), AccessMode::FullCurrentAccountV1);
        assert_eq!(parsed.grant_id(), id);
        assert_eq!(parsed.epoch(), 1);
        assert_eq!(parsed.client_id_digest(), "a".repeat(64));
        for (key, invalid) in [
            ("mode", serde_json::json!("restricted")),
            ("grant_id", serde_json::json!(Uuid::nil())),
            ("epoch", serde_json::json!(0)),
            ("client_id_digest", serde_json::json!("A".repeat(64))),
            ("client_id_digest", serde_json::json!("a".repeat(63))),
            ("client_id_digest", serde_json::json!("g".repeat(64))),
            ("client_id_digest", Value::Null),
        ] {
            let mut bad = value.clone();
            bad[key] = invalid;
            assert!(serde_json::from_value::<AccessGrant>(bad).is_err());
        }
        let mut extra = value.clone();
        extra["owner"] = serde_json::json!("forged");
        assert!(serde_json::from_value::<AccessGrant>(extra).is_err());
        for key in ["mode", "grant_id", "epoch", "client_id_digest"] {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<AccessGrant>(missing).is_err());
        }
    }

    #[test]
    fn legacy_job_without_review_marker_is_not_reviewed() {
        let id = Uuid::new_v4();
        let old = serde_json::json!({"id":id,"tool":"start_process","args":{"review_once":true}});
        let job: Job = serde_json::from_value(old).unwrap();
        assert!(!job.review_once);
    }
}

/// Published package tags are advisory labels, not device authentication.
/// Explicit v-prefixed SemVer only; an ordinary untagged build reports nothing.
pub fn valid_release_version(raw: &str) -> bool {
    if raw.len() > 64 || !raw.is_ascii() {
        return false;
    }
    let Some(version) = raw.strip_prefix('v') else {
        return false;
    };
    fn number(s: &str) -> bool {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'))
    }
    fn identifiers(s: &str, prerelease: bool) -> bool {
        s.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (!prerelease || !part.bytes().all(|b| b.is_ascii_digit()) || number(part))
        })
    }
    let (without_build, build) = version
        .split_once('+')
        .map_or((version, None), |(a, b)| (a, Some(b)));
    if build.is_some_and(|s| !identifiers(s, false)) {
        return false;
    }
    let (core, pre) = without_build
        .split_once('-')
        .map_or((without_build, None), |(a, b)| (a, Some(b)));
    let mut parts = core.split('.');
    (0..3).all(|_| parts.next().is_some_and(number))
        && parts.next().is_none()
        && pre.is_none_or(|s| identifiers(s, true))
}

#[cfg(test)]
mod release_version_tests {
    use super::valid_release_version;

    #[test]
    fn only_bounded_explicit_semver_tags_are_accepted() {
        for version in [
            "v0.1.0-preview.1",
            "v0.1.0-preview.10",
            "v1.0.0",
            "v1.2.3-rc.0+build.001",
            "v999999999999999999999999.2.3",
        ] {
            assert!(valid_release_version(version), "{version}");
        }
        for version in [
            "",
            "0.1.0",
            "v01.1.0",
            "v0.1",
            "v0.1.0-preview.01",
            "v0.1.0-",
            "v0.1.0+",
            "v0.1.0+one+two",
            "v0.1.0-中文",
            "v0.1.0-preview..2",
            "v0.1.0<script>",
            "v0.1.0\n",
        ] {
            assert!(!valid_release_version(version), "{version}");
        }
        assert!(!valid_release_version(&format!(
            "v1.2.3-{}",
            "x".repeat(64)
        )));
    }
}
