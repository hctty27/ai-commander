//! Isolated signed-release and update-control vocabulary.
//!
//! This feature does not install code, create consent, accept a relay, grant
//! permission, fetch a URL, advertise capability, or change any existing wire.
//! A caller must independently prove current local consent/OS identity,
//! owner-account authorization, live selected-client lease, and held staging
//! file identity. The public publisher key must be pinned in the actual
//! installed product, never obtained from the relay or a manifest.
use crate::wire::{AccessGrant, FullRuntimeStamp};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io::Read,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub const UPDATE_HEADER: &str = "x-aic-update-protocol";
pub const UPDATE_VERSION: &str = "signed_update_v1";
/// Optional explicit busy rejection; old peers continue receiving Rejected.
pub const UPDATE_BUSY_HEADER: &str = "x-aic-official-update-busy";
pub const UPDATE_BUSY_VERSION: &str = "official_update_busy_v1";
// Trusted release identity is selected at build time, never by a remote peer.
pub const OFFICIAL_ORIGIN: &str = match option_env!("AIC_RELEASE_ORIGIN") {
    Some(value) => checked_origin(value),
    None => "https://ai-commander.hcsi.cc",
};
const fn checked_origin(value: &str) -> &str {
    let bytes = value.as_bytes();
    assert!(bytes.len() > 8 && bytes.len() <= 261);
    let scheme = b"https://";
    let mut i = 0;
    while i < scheme.len() {
        assert!(bytes[i] == scheme[i], "release origin must be HTTPS");
        i += 1;
    }
    while i < bytes.len() {
        assert!(
            matches!(bytes[i], b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b':'),
            "invalid release origin"
        );
        i += 1;
    }
    value
}
pub const PUBLISHER_PUBLIC_KEY: [u8; 32] = match option_env!("AIC_RELEASE_PUBLIC_KEY_HEX") {
    Some(value) => decode_key(value),
    None => [
        10, 28, 90, 121, 167, 52, 235, 117, 97, 228, 167, 163, 59, 234, 69, 145, 158, 42, 169, 45,
        205, 130, 241, 235, 45, 56, 23, 18, 243, 220, 62, 161,
    ],
};
const fn decode_key(value: &str) -> [u8; 32] {
    const fn nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("release public key must be lowercase hex"),
        }
    }
    let bytes = value.as_bytes();
    assert!(bytes.len() == 64, "release public key must be 32 bytes");
    let mut result = [0; 32];
    let mut i = 0;
    while i < 32 {
        result[i] = (nibble(bytes[i * 2]) << 4) | nibble(bytes[i * 2 + 1]);
        i += 1;
    }
    result
}
pub const MAX_SIGNED_MANIFEST: usize = 32 * 1024;
pub const MAX_MANIFEST_PAYLOAD: usize = 16 * 1024;
pub const MAX_UPDATE_FRAME: usize = 8192;
pub const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_INTENT_SECONDS: u64 = 120;
const MAX_MANIFEST_VALIDITY: u64 = 90 * 24 * 60 * 60;
const MAX_SESSION_REQUESTS: usize = 64;
const SIGNING_DOMAIN: &[u8] = b"AI-COMMANDER/official-release-manifest/v1\0";

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StableVersion([u32; 3]);

impl TryFrom<String> for StableVersion {
    type Error = &'static str;

    fn try_from(raw: String) -> Result<Self> {
        if raw.len() > 33 {
            return Err("invalid stable version");
        }
        let mut parts = raw
            .strip_prefix('v')
            .ok_or("invalid stable version")?
            .split('.');
        let mut numbers = [0; 3];
        for number in &mut numbers {
            let part = parts.next().ok_or("invalid stable version")?;
            if part.is_empty()
                || part.len() > 10
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("invalid stable version");
            }
            *number = part.parse().map_err(|_| "invalid stable version")?;
        }
        if parts.next().is_some() || numbers == [0, 0, 0] {
            return Err("invalid stable version");
        }
        Ok(Self(numbers))
    }
}
impl From<StableVersion> for String {
    fn from(value: StableVersion) -> Self {
        format!("v{}.{}.{}", value.0[0], value.0[1], value.0[2])
    }
}
impl StableVersion {
    pub fn parse(raw: &str) -> Result<Self> {
        raw.to_owned().try_into()
    }
    pub fn canonical(self) -> String {
        self.into()
    }
}

fn canonical_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleasePlatform {
    Linux,
    Windows,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseArch {
    X86_64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePin {
    size: u64,
    sha256: String,
}
impl FilePin {
    fn valid(&self) -> bool {
        self.size > 0 && self.size <= MAX_ARCHIVE_BYTES && canonical_hex(&self.sha256)
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
    /// Content check only. Does not validate a filesystem path, archive
    /// structure, metadata, ownership or identity of an opened file.
    pub fn verify_reader(&self, mut input: impl Read) -> Result<()> {
        if !self.valid() {
            return Err("invalid released file pin");
        }
        let mut remaining = self.size;
        let mut digest = Sha256::new();
        let mut buf = [0; 8192];
        while remaining > 0 {
            let bound = remaining.min(buf.len() as u64) as usize;
            let n = input
                .read(&mut buf[..bound])
                .map_err(|_| "released file read failed")?;
            if n == 0 {
                return Err("released file length mismatch");
            }
            remaining -= n as u64;
            digest.update(&buf[..n]);
        }
        if input
            .read(&mut buf[..1])
            .map_err(|_| "released file read failed")?
            != 0
        {
            return Err("released file length mismatch");
        }
        if format!("{:x}", digest.finalize()) != self.sha256 {
            return Err("released file digest mismatch");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPin {
    platform: ReleasePlatform,
    arch: ReleaseArch,
    archive: FilePin,
    agent: FilePin,
    tray: Option<FilePin>,
    boot_helper: Option<FilePin>,
}
impl ArtifactPin {
    fn valid(&self) -> bool {
        self.archive.valid()
            && self.agent.valid()
            && match self.platform {
                ReleasePlatform::Linux => self.tray.is_none() && self.boot_helper.is_none(),
                ReleasePlatform::Windows => {
                    self.tray.as_ref().is_some_and(FilePin::valid)
                        && self.boot_helper.as_ref().is_some_and(FilePin::valid)
                }
            }
    }
    pub fn platform(&self) -> ReleasePlatform {
        self.platform
    }
    pub fn archive(&self) -> &FilePin {
        &self.archive
    }
    pub fn agent(&self) -> &FilePin {
        &self.agent
    }
    pub fn tray(&self) -> Option<&FilePin> {
        self.tray.as_ref()
    }
    pub fn boot_helper(&self) -> Option<&FilePin> {
        self.boot_helper.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseManifest {
    manifest_version: u32,
    publisher_key_id: String,
    version: StableVersion,
    sequence: u64,
    published_at: u64,
    expires_at: u64,
    artifacts: Vec<ArtifactPin>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedManifest {
    payload: String,
    signature: String,
}

/// Constructed only after verification of the exact bounded payload bytes
/// with a separately supplied installed/pinned Ed25519 public key.
#[derive(Clone, Debug)]
pub struct VerifiedRelease {
    manifest: ReleaseManifest,
    manifest_sha256: String,
}
impl VerifiedRelease {
    pub fn version(&self) -> StableVersion {
        self.manifest.version
    }
    pub fn sequence(&self) -> u64 {
        self.manifest.sequence
    }
    pub fn expires_at(&self) -> u64 {
        self.manifest.expires_at
    }
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
    pub fn artifact(&self, platform: ReleasePlatform) -> Option<&ArtifactPin> {
        self.manifest
            .artifacts
            .iter()
            .find(|pin| pin.platform == platform)
    }
    /// Fixed future release endpoint. This is not a URL supplied by the
    /// relay or signed payload. No package route is enabled by this module.
    pub fn artifact_path(&self, platform: ReleasePlatform) -> Option<String> {
        self.artifact(platform)?;
        let version = self.version().canonical();
        let suffix = match platform {
            ReleasePlatform::Linux => "linux-x86_64-agent.tar.gz",
            ReleasePlatform::Windows => "windows-x64-agent.zip",
        };
        Some(format!(
            "/install/{version}/packages/ai-commander-{version}-{suffix}"
        ))
    }
}

fn canonical_b64(raw: &str, max: usize) -> Result<Vec<u8>> {
    if raw.len() > (max * 4).div_ceil(3) {
        return Err("oversized signed release field");
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| "invalid signed release field")?;
    if bytes.len() > max || URL_SAFE_NO_PAD.encode(&bytes) != raw {
        return Err("noncanonical signed release field");
    }
    Ok(bytes)
}
/// Verify a detached release-channel index signature with a separately
/// pinned publisher key. Its domain is distinct from the release manifest.
pub fn verify_release_channel_index(
    index: &[u8],
    signature: &[u8],
    pinned_public_key: &[u8; 32],
) -> Result<()> {
    if index.len() > 512 * 1024 || signature.len() != 64 {
        return Err("invalid release channel index bounds");
    }
    let mut message = b"AI-COMMANDER/release-channel-index/v1\0".to_vec();
    message.extend_from_slice(index);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pinned_public_key)
        .verify(&message, signature)
        .map_err(|_| "invalid release channel index signature")
}

fn signing_message(payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + payload.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(payload);
    message
}

/// Verify with a key supplied independently of issuer/relay metadata.
/// The production integration must use an embedded, reviewed publisher key;
/// no production publisher key or signer is included in this feature.
pub fn verify_release(
    envelope: &[u8],
    pinned_public_key: &[u8; 32],
    now_unix: u64,
    installed: StableVersion,
    minimum_accepted_sequence: u64,
) -> Result<VerifiedRelease> {
    if envelope.len() > MAX_SIGNED_MANIFEST {
        return Err("oversized signed release manifest");
    }
    let envelope: SignedManifest =
        serde_json::from_slice(envelope).map_err(|_| "invalid signed release envelope")?;
    let payload = canonical_b64(&envelope.payload, MAX_MANIFEST_PAYLOAD)?;
    let signature = canonical_b64(&envelope.signature, 64)?;
    if signature.len() != 64 {
        return Err("invalid release signature");
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pinned_public_key)
        .verify(&signing_message(&payload), &signature)
        .map_err(|_| "invalid release signature")?;
    // Parse only authenticated exact bytes. Serde deny_unknown_fields and
    // exact types also reject duplicate known fields.
    let manifest: ReleaseManifest =
        serde_json::from_slice(&payload).map_err(|_| "invalid signed release payload")?;
    let mut platforms = HashSet::new();
    if manifest.manifest_version != 1
        || manifest.publisher_key_id != hash(pinned_public_key)
        || manifest.version <= installed
        || manifest.sequence <= minimum_accepted_sequence
        || manifest.published_at == 0
        || manifest.published_at > now_unix
        || manifest.expires_at <= now_unix
        || manifest.expires_at.saturating_sub(manifest.published_at) > MAX_MANIFEST_VALIDITY
        || manifest.artifacts.is_empty()
        || manifest.artifacts.len() > 2
        || !manifest
            .artifacts
            .iter()
            .all(|pin| pin.valid() && platforms.insert(pin.platform))
    {
        return Err("invalid, stale or ineligible signed release");
    }
    Ok(VerifiedRelease {
        manifest,
        manifest_sha256: hash(&payload),
    })
}

/// Proof of exact archive content, not proof of filesystem identity or
/// successful extraction. Caller must retain and revalidate the actual
/// opened staging file and independently check every actionable member.
#[derive(Debug)]
pub struct VerifiedArchive {
    manifest_sha256: String,
    archive_sha256: String,
    platform: ReleasePlatform,
}
pub fn verify_archive(
    release: &VerifiedRelease,
    platform: ReleasePlatform,
    input: impl Read,
) -> Result<VerifiedArchive> {
    let pin = release.artifact(platform).ok_or("platform not released")?;
    pin.archive.verify_reader(input)?;
    Ok(VerifiedArchive {
        manifest_sha256: release.manifest_sha256.clone(),
        archive_sha256: pin.archive.sha256.clone(),
        platform,
    })
}

/// Existing full-runtime grant/stamp is echoed unchanged. No remote path,
/// command, arguments, account email, arbitrary URL or credentials.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateIntent {
    pub device_id: Uuid,
    pub access_grant: AccessGrant,
    pub session_generation: Uuid,
    pub request_id: Uuid,
    pub version: StableVersion,
    pub sequence: u64,
    pub manifest_sha256: String,
    pub platform: ReleasePlatform,
    pub deadline_unix: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateOutcome {
    Installed,
    Rejected,
    Busy,
    Failed,
    Interrupted,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum UpdateFrame {
    #[serde(rename = "official_update_prepare_v1")]
    Prepare { intent: UpdateIntent },
    #[serde(rename = "official_update_prepared_v1")]
    Prepared {
        intent: UpdateIntent,
        archive_sha256: String,
    },
    #[serde(rename = "official_update_commit_v1")]
    Commit {
        intent: UpdateIntent,
        archive_sha256: String,
    },
    #[serde(rename = "official_update_final_v1")]
    Final {
        intent: UpdateIntent,
        outcome: UpdateOutcome,
    },
}
pub fn parse_update_frame(input: &[u8]) -> Result<UpdateFrame> {
    if input.len() > MAX_UPDATE_FRAME {
        return Err("oversized update frame");
    }
    serde_json::from_slice(input).map_err(|_| "invalid update frame")
}

#[derive(Debug)]
struct Pending {
    intent: UpdateIntent,
    deadline: Instant,
    archive_sha256: Option<String>,
    release_expires_at: Option<u64>,
}
/// Pure transcript state for one already-authenticated live generation.
/// No public constructor is a proof of owner authorization or local consent.
/// Caller must recheck both plus selected-client lease before every stage.
pub struct UpdateSession {
    stamp: FullRuntimeStamp,
    platform: ReleasePlatform,
    installed: StableVersion,
    sequence_floor: u64,
    pending: Option<Pending>,
    seen: HashSet<Uuid>,
    committed: bool,
}
/// One-shot commit marker. It authorizes no filesystem operation by itself.
pub struct CommitPermit {
    intent: UpdateIntent,
    archive_sha256: String,
}
impl CommitPermit {
    pub fn intent(&self) -> &UpdateIntent {
        &self.intent
    }
    pub fn archive_sha256(&self) -> &str {
        &self.archive_sha256
    }
}
impl UpdateSession {
    pub fn new(
        stamp: FullRuntimeStamp,
        platform: ReleasePlatform,
        installed: StableVersion,
        sequence_floor: u64,
    ) -> Self {
        Self {
            stamp,
            platform,
            installed,
            sequence_floor,
            pending: None,
            seen: HashSet::new(),
            committed: false,
        }
    }
    fn matches(&self, intent: &UpdateIntent) -> bool {
        intent.device_id == self.stamp.device_id()
            && &intent.access_grant == self.stamp.access_grant()
            && intent.session_generation == self.stamp.session_generation()
            && !intent.request_id.is_nil()
            && intent.platform == self.platform
            && intent.version > self.installed
            && intent.sequence > self.sequence_floor
            && canonical_hex(&intent.manifest_sha256)
    }
    fn live(pending: &Pending, now: u64, monotonic: Instant) -> bool {
        now < pending.intent.deadline_unix && monotonic < pending.deadline
    }
    pub fn begin(&mut self, frame: &UpdateFrame, now: u64, monotonic: Instant) -> Result<()> {
        let UpdateFrame::Prepare { intent } = frame else {
            return Err("unexpected update frame");
        };
        if self.committed
            || self.pending.is_some()
            || self.seen.len() >= MAX_SESSION_REQUESTS
            || self.seen.contains(&intent.request_id)
            || !self.matches(intent)
            || intent.deadline_unix <= now
            || intent.deadline_unix - now > MAX_INTENT_SECONDS
        {
            return Err("invalid, stale or replayed update intent");
        }
        let deadline = monotonic
            .checked_add(Duration::from_secs(intent.deadline_unix - now))
            .ok_or("invalid update deadline")?;
        self.seen.insert(intent.request_id);
        self.pending = Some(Pending {
            intent: intent.clone(),
            deadline,
            archive_sha256: None,
            release_expires_at: None,
        });
        Ok(())
    }
    pub fn prepared(
        &mut self,
        release: &VerifiedRelease,
        archive: VerifiedArchive,
        now: u64,
        monotonic: Instant,
    ) -> Result<UpdateFrame> {
        // A malformed preparation consumes this intent; caller must not
        // retry it, and must safely discard any uncommitted staging.
        let pending = self.pending.take().ok_or("no pending update intent")?;
        if pending.archive_sha256.is_some()
            || !Self::live(&pending, now, monotonic)
            || release.expires_at() <= now
            || release.version() != pending.intent.version
            || release.sequence() != pending.intent.sequence
            || release.manifest_sha256() != pending.intent.manifest_sha256
            || archive.manifest_sha256 != pending.intent.manifest_sha256
            || archive.platform != pending.intent.platform
            || release
                .artifact(archive.platform)
                .is_none_or(|pin| pin.archive.sha256 != archive.archive_sha256)
        {
            return Err("staged release does not match current intent");
        }
        let frame = UpdateFrame::Prepared {
            intent: pending.intent.clone(),
            archive_sha256: archive.archive_sha256.clone(),
        };
        self.pending = Some(Pending {
            archive_sha256: Some(archive.archive_sha256),
            release_expires_at: Some(release.expires_at()),
            ..pending
        });
        Ok(frame)
    }
    pub fn commit(
        &mut self,
        frame: &UpdateFrame,
        now: u64,
        monotonic: Instant,
    ) -> Result<CommitPermit> {
        // Caller revalidates local consent, current lease and exact staged
        // handle immediately before this operation. Failed commit consumes
        // the pending intent; no fallback, replay or implicit retry.
        let pending = self.pending.take().ok_or("no pending update intent")?;
        let UpdateFrame::Commit {
            intent,
            archive_sha256,
        } = frame
        else {
            return Err("unexpected update frame");
        };
        if self.committed
            || !Self::live(&pending, now, monotonic)
            || &pending.intent != intent
            || pending
                .release_expires_at
                .is_none_or(|expires| expires <= now)
            || pending.archive_sha256.as_ref() != Some(archive_sha256)
        {
            return Err("invalid or stale update commit");
        }
        self.committed = true;
        Ok(CommitPermit {
            intent: intent.clone(),
            archive_sha256: archive_sha256.clone(),
        })
    }
    /// Disconnect, revoke, local stop or cancellation must call this before
    /// any uncommitted replacement. Seen IDs are retained for this generation.
    pub fn cancel_uncommitted(&mut self) {
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{AccessMode, FullRuntimeFrame, FullRuntimeTranscript};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::{Value, json};

    // Synthetic deterministic test-only key; no real publisher key or
    // online release is created by this fixture.
    const TEST_SEED: [u8; 32] = [7; 32];
    const NOW: u64 = 10_000;
    const ARCHIVE: &[u8] = b"synthetic exact package bytes";
    const AGENT: &[u8] = b"synthetic agent";

    fn key(seed: [u8; 32]) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
    }
    fn public(key: &Ed25519KeyPair) -> [u8; 32] {
        key.public_key().as_ref().try_into().unwrap()
    }
    fn pin(bytes: &[u8]) -> Value {
        json!({"size":bytes.len(),"sha256":hash(bytes)})
    }
    fn document(key: &Ed25519KeyPair) -> Value {
        json!({
            "manifest_version":1,
            "publisher_key_id":hash(&public(key)),
            "version":"v0.3.1",
            "sequence":11,
            "published_at":NOW-1,
            "expires_at":NOW+100,
            "artifacts":[
                {"platform":"linux","arch":"x86_64","archive":pin(ARCHIVE),"agent":pin(AGENT),"tray":null,"boot_helper":null},
                {"platform":"windows","arch":"x86_64","archive":pin(ARCHIVE),"agent":pin(AGENT),"tray":pin(b"tray"),"boot_helper":pin(b"helper")}
            ]
        })
    }
    fn signed(key: &Ed25519KeyPair, payload: &[u8]) -> Vec<u8> {
        let signature = key.sign(&signing_message(payload));
        serde_json::to_vec(&json!({
            "payload":URL_SAFE_NO_PAD.encode(payload),
            "signature":URL_SAFE_NO_PAD.encode(signature.as_ref()),
        }))
        .unwrap()
    }
    fn verify(key: &Ed25519KeyPair, value: &Value) -> Result<VerifiedRelease> {
        verify_release(
            &signed(key, &serde_json::to_vec(value).unwrap()),
            &public(key),
            NOW,
            StableVersion::parse("v0.3.0").unwrap(),
            10,
        )
    }
    fn stamp(mode: AccessMode) -> FullRuntimeStamp {
        let device = Uuid::new_v4();
        let generation = Uuid::new_v4();
        let grant = AccessGrant::new(mode, Uuid::new_v4(), 1, "a".repeat(64)).unwrap();
        let contract = crate::wire::FullRuntimeContract::for_access_mode(mode);
        let nonce = URL_SAFE_NO_PAD.encode([1u8; 32]);
        let server_nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
        let hello: FullRuntimeFrame = serde_json::from_value(json!({
            "type":"full_runtime_hello_v1","device_id":device,"access_grant":grant,
            "client_nonce":nonce,"execution_contract":contract
        }))
        .unwrap();
        let mut transcript = FullRuntimeTranscript::begin(&hello).unwrap();
        for kind in [
            "full_runtime_challenge_v1",
            "full_runtime_ready_v1",
            "full_runtime_activated_v1",
            "full_runtime_confirm_active_v1",
            "full_runtime_ready_ack_v1",
        ] {
            let frame = serde_json::from_value(json!({
                "type":kind,"device_id":device,"access_grant":grant,
                "client_nonce":nonce,"execution_contract":contract,
                "server_nonce":server_nonce,"session_generation":generation
            }))
            .unwrap();
            transcript.observe(&frame).unwrap();
        }
        transcript.completed_stamp().unwrap()
    }
    fn intent(stamp: &FullRuntimeStamp, release: &VerifiedRelease) -> UpdateIntent {
        UpdateIntent {
            device_id: stamp.device_id(),
            access_grant: stamp.access_grant().clone(),
            session_generation: stamp.session_generation(),
            request_id: Uuid::new_v4(),
            version: release.version(),
            sequence: release.sequence(),
            manifest_sha256: release.manifest_sha256().to_owned(),
            platform: ReleasePlatform::Linux,
            deadline_unix: NOW + 60,
        }
    }
    fn session(stamp: FullRuntimeStamp) -> UpdateSession {
        UpdateSession::new(
            stamp,
            ReleasePlatform::Linux,
            StableVersion::parse("v0.3.0").unwrap(),
            10,
        )
    }

    #[test]
    fn stable_release_versions_and_fixed_paths() {
        for bad in [
            "",
            "0.3.0",
            "V0.3.0",
            "v0.0.0",
            "v00.3.0",
            "v0.3.0-beta",
            "v0.3.0+1",
            "v0.3.0/evil",
            "v0.3.0 ",
            "v0.3",
            "v0.3.0.1",
            "v4294967296.3.0",
        ] {
            assert!(StableVersion::parse(bad).is_err(), "{bad}");
        }
        assert!(
            StableVersion::parse("v1.0.0").unwrap() > StableVersion::parse("v0.99.99").unwrap()
        );
        let k = key(TEST_SEED);
        let verified = verify(&k, &document(&k)).unwrap();
        assert_eq!(verified.version().canonical(), "v0.3.1");
        assert_eq!(
            verified.artifact_path(ReleasePlatform::Linux).as_deref(),
            Some("/install/v0.3.1/packages/ai-commander-v0.3.1-linux-x86_64-agent.tar.gz")
        );
        assert_eq!(
            verified.artifact_path(ReleasePlatform::Windows).as_deref(),
            Some("/install/v0.3.1/packages/ai-commander-v0.3.1-windows-x64-agent.zip")
        );
        let windows = verified.artifact(ReleasePlatform::Windows).unwrap();
        assert!(windows.tray().is_some() && windows.boot_helper().is_some());
        assert!(
            verified
                .artifact(ReleasePlatform::Linux)
                .unwrap()
                .agent()
                .verify_reader(AGENT)
                .is_ok()
        );
    }
    #[test]
    fn signature_tamper_wrong_key_and_strict_authenticated_schema() {
        let k = key(TEST_SEED);
        let value = document(&k);
        let encoded = signed(&k, &serde_json::to_vec(&value).unwrap());
        let other = key([8; 32]);
        let installed = StableVersion::parse("v0.3.0").unwrap();
        assert!(verify_release(&encoded, &public(&other), NOW, installed, 10).is_err());
        let mut envelope: Value = serde_json::from_slice(&encoded).unwrap();
        envelope["payload"] = json!(URL_SAFE_NO_PAD.encode(b"tampered"));
        assert!(
            verify_release(
                &serde_json::to_vec(&envelope).unwrap(),
                &public(&k),
                NOW,
                installed,
                10
            )
            .is_err()
        );
        envelope = serde_json::from_slice(&encoded).unwrap();
        envelope["signature"] = json!("A".repeat(86));
        assert!(
            verify_release(
                &serde_json::to_vec(&envelope).unwrap(),
                &public(&k),
                NOW,
                installed,
                10
            )
            .is_err()
        );
        let mut duplicate = serde_json::to_string(&value).unwrap();
        duplicate.insert_str(1, "\"manifest_version\":1,");
        assert!(
            verify_release(
                &signed(&k, duplicate.as_bytes()),
                &public(&k),
                NOW,
                installed,
                10
            )
            .is_err()
        );
        for (field, bad) in [
            ("version", json!("v0.3.0")),
            ("version", json!("v0.2.9")),
            ("sequence", json!(10)),
            ("expires_at", json!(NOW)),
            ("published_at", json!(NOW + 1)),
            ("expires_at", json!(NOW + MAX_MANIFEST_VALIDITY + 1)),
            ("manifest_version", json!(2)),
            ("publisher_key_id", json!("f".repeat(64))),
            ("url", json!("https://foreign.invalid")),
        ] {
            let mut wrong = value.clone();
            wrong[field] = bad;
            assert!(verify(&k, &wrong).is_err(), "{field}");
        }
        for (field, bad) in [
            ("arch", json!("aarch64")),
            ("platform", json!("macos")),
            (
                "archive",
                json!({"size":MAX_ARCHIVE_BYTES+1,"sha256":"a".repeat(64)}),
            ),
            ("agent", json!({"size":0,"sha256":"a".repeat(64)})),
            ("agent", json!({"size":1,"sha256":"A".repeat(64)})),
            ("url", json!("https://foreign.invalid")),
            ("tray", pin(b"unexpected linux tray")),
        ] {
            let mut wrong = value.clone();
            wrong["artifacts"][0][field] = bad;
            assert!(verify(&k, &wrong).is_err(), "{field}");
        }
        let mut wrong = value.clone();
        wrong["artifacts"][1]["platform"] = json!("linux");
        wrong["artifacts"][1]["tray"] = Value::Null;
        wrong["artifacts"][1]["boot_helper"] = Value::Null;
        assert!(verify(&k, &wrong).is_err());
        let mut wrong = value.clone();
        wrong["artifacts"][1]["tray"] = Value::Null;
        assert!(verify(&k, &wrong).is_err());
        assert!(
            verify_release(
                &vec![0; MAX_SIGNED_MANIFEST + 1],
                &public(&k),
                NOW,
                installed,
                10
            )
            .is_err()
        );
    }
    #[test]
    fn archive_and_member_content_exact_bounded() {
        let k = key(TEST_SEED);
        let release = verify(&k, &document(&k)).unwrap();
        assert!(verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).is_ok());
        assert!(
            verify_archive(
                &release,
                ReleasePlatform::Linux,
                &ARCHIVE[..ARCHIVE.len() - 1]
            )
            .is_err()
        );
        let mut extra = ARCHIVE.to_vec();
        extra.push(0);
        assert!(verify_archive(&release, ReleasePlatform::Linux, extra.as_slice()).is_err());
        let mut corrupt = ARCHIVE.to_vec();
        corrupt[0] ^= 1;
        assert!(verify_archive(&release, ReleasePlatform::Linux, corrupt.as_slice()).is_err());
        let mut linux_only = document(&k);
        linux_only["artifacts"].as_array_mut().unwrap().pop();
        let release = verify(&k, &linux_only).unwrap();
        assert!(verify_archive(&release, ReleasePlatform::Windows, ARCHIVE).is_err());
        assert!(release.artifact_path(ReleasePlatform::Windows).is_none());
    }
    #[test]
    fn exact_runtime_binding_prepared_commit_once() {
        let k = key(TEST_SEED);
        let release = verify(&k, &document(&k)).unwrap();
        for mode in [
            AccessMode::FullCurrentAccountV1,
            AccessMode::FullLinuxRootV1,
        ] {
            let stamp = stamp(mode);
            let intent = intent(&stamp, &release);
            let prepare = UpdateFrame::Prepare {
                intent: intent.clone(),
            };
            let mut state = session(stamp);
            let time = Instant::now();
            state.begin(&prepare, NOW, time).unwrap();
            assert!(state.begin(&prepare, NOW, time).is_err());
            let prepared = state
                .prepared(
                    &release,
                    verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).unwrap(),
                    NOW + 1,
                    time + Duration::from_secs(1),
                )
                .unwrap();
            let UpdateFrame::Prepared {
                intent: echo,
                archive_sha256,
            } = prepared
            else {
                panic!()
            };
            assert_eq!(echo, intent);
            let commit = UpdateFrame::Commit {
                intent: intent.clone(),
                archive_sha256: archive_sha256.clone(),
            };
            let permit = state
                .commit(&commit, NOW + 2, time + Duration::from_secs(2))
                .unwrap();
            assert_eq!(permit.intent(), &intent);
            assert_eq!(permit.archive_sha256(), archive_sha256);
            assert!(state.commit(&commit, NOW + 2, time).is_err());
            assert!(state.begin(&prepare, NOW + 2, time).is_err());
        }
    }
    #[test]
    fn wrong_grant_generation_manifest_deadline_and_replay_fail_closed() {
        let k = key(TEST_SEED);
        let release = verify(&k, &document(&k)).unwrap();
        let stamp = stamp(AccessMode::FullCurrentAccountV1);
        let original = intent(&stamp, &release);
        let time = Instant::now();
        for change in 0..8 {
            let mut wrong = original.clone();
            match change {
                0 => wrong.device_id = Uuid::new_v4(),
                1 => wrong.session_generation = Uuid::new_v4(),
                2 => {
                    wrong.access_grant = AccessGrant::new(
                        AccessMode::FullCurrentAccountV1,
                        Uuid::new_v4(),
                        2,
                        "a".repeat(64),
                    )
                    .unwrap()
                }
                3 => wrong.platform = ReleasePlatform::Windows,
                4 => wrong.version = StableVersion::parse("v0.3.0").unwrap(),
                5 => wrong.deadline_unix = NOW + MAX_INTENT_SECONDS + 1,
                6 => wrong.sequence = 10,
                _ => wrong.request_id = Uuid::nil(),
            }
            assert!(
                session(stamp.clone())
                    .begin(&UpdateFrame::Prepare { intent: wrong }, NOW, time)
                    .is_err()
            );
        }
        let prepare = UpdateFrame::Prepare {
            intent: original.clone(),
        };
        let commit = UpdateFrame::Commit {
            intent: original.clone(),
            archive_sha256: hash(ARCHIVE),
        };
        let mut state = session(stamp.clone());
        state.begin(&prepare, NOW, time).unwrap();
        assert!(state.commit(&commit, NOW, time).is_err());
        assert!(state.begin(&prepare, NOW, time).is_err());
        let mut state = session(stamp.clone());
        state.begin(&prepare, NOW, time).unwrap();
        state.cancel_uncommitted();
        assert!(state.commit(&commit, NOW, time).is_err());
        assert!(state.begin(&prepare, NOW, time).is_err());
        let mut state = session(stamp.clone());
        state.begin(&prepare, NOW, time).unwrap();
        state
            .prepared(
                &release,
                verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).unwrap(),
                NOW,
                time,
            )
            .unwrap();
        assert!(
            state
                .commit(&commit, NOW, time + Duration::from_secs(61))
                .is_err()
        );
        let mut state = session(stamp.clone());
        let mut mismatched = original.clone();
        mismatched.manifest_sha256 = "f".repeat(64);
        state
            .begin(&UpdateFrame::Prepare { intent: mismatched }, NOW, time)
            .unwrap();
        assert!(
            state
                .prepared(
                    &release,
                    verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).unwrap(),
                    NOW,
                    time
                )
                .is_err()
        );
        let mut state = session(stamp.clone());
        state.begin(&prepare, NOW, time).unwrap();
        state
            .prepared(
                &release,
                verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).unwrap(),
                NOW,
                time,
            )
            .unwrap();
        let bad = UpdateFrame::Commit {
            intent: original.clone(),
            archive_sha256: "f".repeat(64),
        };
        assert!(state.commit(&bad, NOW, time).is_err());
        assert!(state.commit(&commit, NOW, time).is_err());
        let mut state = session(stamp.clone());
        let mut later = original.clone();
        later.deadline_unix = NOW + 120;
        state
            .begin(
                &UpdateFrame::Prepare {
                    intent: later.clone(),
                },
                NOW,
                time,
            )
            .unwrap();
        state
            .prepared(
                &release,
                verify_archive(&release, ReleasePlatform::Linux, ARCHIVE).unwrap(),
                NOW,
                time,
            )
            .unwrap();
        assert!(
            state
                .commit(
                    &UpdateFrame::Commit {
                        intent: later,
                        archive_sha256: hash(ARCHIVE)
                    },
                    NOW + 101,
                    time + Duration::from_secs(101)
                )
                .is_err()
        );
        let mut state = session(stamp);
        for _ in 0..MAX_SESSION_REQUESTS {
            let mut request = original.clone();
            request.request_id = Uuid::new_v4();
            state
                .begin(&UpdateFrame::Prepare { intent: request }, NOW, time)
                .unwrap();
            state.cancel_uncommitted();
        }
        assert!(state.begin(&prepare, NOW, time).is_err());
    }
    #[test]
    fn wire_strict_distinct_no_command_or_url() {
        let k = key(TEST_SEED);
        let release = verify(&k, &document(&k)).unwrap();
        let stamp = stamp(AccessMode::FullCurrentAccountV1);
        let i = intent(&stamp, &release);
        let frame = UpdateFrame::Prepare { intent: i };
        let raw = serde_json::to_vec(&frame).unwrap();
        assert_eq!(parse_update_frame(&raw).unwrap(), frame);
        let mut value = serde_json::to_value(&frame).unwrap();
        value["intent"]["url"] = json!("https://foreign.invalid");
        assert!(parse_update_frame(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut value = serde_json::to_value(&frame).unwrap();
        value["command"] = json!("arbitrary");
        assert!(parse_update_frame(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(parse_update_frame(&vec![0; MAX_UPDATE_FRAME + 1]).is_err());
    }
}

#[cfg(test)]
mod busy_outcome_tests {
    use super::*;
    #[test]
    fn busy_outcome_is_additive_to_legacy_v1() {
        assert_eq!(
            serde_json::to_string(&UpdateOutcome::Busy).unwrap(),
            "\"busy\""
        );
        assert_eq!(
            serde_json::to_string(&UpdateOutcome::Rejected).unwrap(),
            "\"rejected\""
        );
    }
}
