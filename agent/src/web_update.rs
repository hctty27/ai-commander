//! Separate, opt-in transport for official signed updates. The local
//! platform supplies the consent verifier and the installer handoff.
//! Neither is selected by the relay. The default build advertises nothing.
#[path = "update_archive.rs"]
mod update_archive;
use super::{OsUserPairRecord, ValidatedOsUserLaunch};
use ai_commander_protocol::official_update::{
    CommitPermit, MAX_SIGNED_MANIFEST, OFFICIAL_ORIGIN, ReleasePlatform, StableVersion,
    UpdateFrame, UpdateSession, VerifiedRelease, verify_archive, verify_release,
};
use anyhow::{Context, Result, ensure};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(super) struct Policy {
    key: [u8; 32],
    // Highest accepted release sequence from local, durable state.
    sequence_floor: fn(&ValidatedOsUserLaunch, &OsUserPairRecord) -> Option<u64>,
    // The OS-specific installer receives only verified components and
    // must own the restart transaction before returning.
    handoff: fn(
        &ValidatedOsUserLaunch,
        &OsUserPairRecord,
        CommitPermit,
        VerifiedRelease,
        update_archive::Package,
    ) -> Result<()>,
}

// Production Ed25519 publisher public key (SHA-256 key ID:
// 4a08f93ef35adf60789b86663920bd0c76bd3def4f3adf747353eb3c93d13bef).
const PUBLISHER_PUBLIC_KEY: [u8; 32] = [
    10, 28, 90, 121, 167, 52, 235, 117, 97, 228, 167, 163, 59, 234, 69, 145, 158, 42, 169, 45, 205,
    130, 241, 235, 45, 56, 23, 18, 243, 220, 62, 161,
];

const POLICY: Option<Policy> = Some(Policy {
    key: PUBLISHER_PUBLIC_KEY,
    sequence_floor: durable_sequence_floor,
    handoff: stage_verified_handoff,
});

fn durable_sequence_floor(local: &ValidatedOsUserLaunch, _pair: &OsUserPairRecord) -> Option<u64> {
    crate::auto_update::read_sequence_floor(local.protected_paths().first()?)
}

fn stage_verified_handoff(
    local: &ValidatedOsUserLaunch,
    pair: &OsUserPairRecord,
    permit: CommitPermit,
    release: VerifiedRelease,
    components: update_archive::Package,
) -> Result<()> {
    let prefix = local
        .protected_paths()
        .first()
        .context("missing installation prefix")?;
    ensure!(
        permit.intent().device_id == pair.device_id(),
        "update permit device mismatch"
    );
    let platform = match std::env::consts::OS {
        "linux" => ReleasePlatform::Linux,
        "windows" => ReleasePlatform::Windows,
        _ => anyhow::bail!("unsupported platform for auto-update"),
    };
    let artifact = release
        .artifact(platform)
        .context("missing platform artifact")?;
    let version = release.version().canonical();
    let request_id = permit.intent().request_id.to_string();
    crate::auto_update::stage_update(
        prefix,
        crate::auto_update::StagedPayload {
            agent: &components.agent,
            tray: components.tray.as_deref(),
            boot_helper: components.boot_helper.as_deref(),
            new_sha256: artifact.agent().sha256(),
            new_version: &version,
            new_sequence: release.sequence(),
            request_id: &request_id,
        },
    )?;
    Ok(())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

async fn fetch(path: &str, limit: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(55))
        .build()?;
    let mut response = client
        .get(format!("{OFFICIAL_ORIGIN}{path}"))
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "release resource unavailable"
    );
    ensure!(
        response.content_length().is_none_or(|n| n <= limit as u64),
        "oversized release resource"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= limit - bytes.len(),
            "oversized release resource"
        );
        bytes.try_reserve(chunk.len())?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) struct Channel {
    policy: Policy,
    platform: ReleasePlatform,
    installed: StableVersion,
    floor: u64,
    pending: Option<(UpdateSession, VerifiedRelease, update_archive::Package)>,
}

impl Channel {
    pub(super) fn authorized(
        local: &ValidatedOsUserLaunch,
        pair: &OsUserPairRecord,
    ) -> Option<Self> {
        let policy = POLICY?;
        if std::env::consts::ARCH != "x86_64" || local.relay_origin() != OFFICIAL_ORIGIN {
            return None;
        }
        let platform = match std::env::consts::OS {
            "linux" => ReleasePlatform::Linux,
            "windows" => ReleasePlatform::Windows,
            _ => return None,
        };
        let installed = StableVersion::parse(option_env!("AIC_RELEASE_VERSION")?).ok()?;
        if !pair.web_updates_allowed(local.protected_paths().first()?) {
            return None;
        }
        let floor = (policy.sequence_floor)(local, pair)?;
        Some(Self {
            policy,
            platform,
            installed,
            floor,
            pending: None,
        })
    }

    pub(super) fn check(
        &self,
        local: &ValidatedOsUserLaunch,
        pair: &OsUserPairRecord,
    ) -> Result<()> {
        local.validate_current()?;
        pair.validate_local_binding(local.receipt())?;
        ensure!(
            local
                .protected_paths()
                .first()
                .is_some_and(|prefix| pair.web_updates_allowed(prefix))
                && (self.policy.sequence_floor)(local, pair) == Some(self.floor),
            "update consent changed"
        );
        Ok(())
    }

    pub(super) async fn prepare(
        &mut self,
        stamp: &crate::wire::FullRuntimeStamp,
        frame: &UpdateFrame,
    ) -> Result<UpdateFrame> {
        ensure!(self.pending.is_none(), "update already pending");
        let mut session =
            UpdateSession::new(stamp.clone(), self.platform, self.installed, self.floor);
        session
            .begin(frame, now()?, Instant::now())
            .map_err(anyhow::Error::msg)?;
        let envelope = fetch("/install/official-release.json", MAX_SIGNED_MANIFEST).await?;
        let release = verify_release(
            &envelope,
            &self.policy.key,
            now()?,
            self.installed,
            self.floor,
        )
        .map_err(anyhow::Error::msg)?;
        let UpdateFrame::Prepare { intent } = frame else {
            anyhow::bail!("expected prepare");
        };
        ensure!(
            release.manifest_sha256() == intent.manifest_sha256
                && release.sequence() == intent.sequence
                && release.version() == intent.version,
            "unexpected signed release"
        );
        let path = release
            .artifact_path(self.platform)
            .context("platform not released")?;
        let size = release
            .artifact(self.platform)
            .context("missing archive")?
            .archive()
            .size();
        let archive = fetch(&path, usize::try_from(size)?).await?;
        let verified = verify_archive(&release, self.platform, archive.as_slice())
            .map_err(anyhow::Error::msg)?;
        let components = update_archive::inspect(
            release
                .artifact(self.platform)
                .context("missing platform")?,
            &archive,
        )?;
        let prepared = session
            .prepared(&release, verified, now()?, Instant::now())
            .map_err(anyhow::Error::msg)?;
        self.pending = Some((session, release, components));
        Ok(prepared)
    }

    pub(super) fn commit(
        mut self,
        local: &ValidatedOsUserLaunch,
        pair: &OsUserPairRecord,
        frame: &UpdateFrame,
    ) -> Result<()> {
        let (mut session, release, components) =
            self.pending.take().context("missing prepared update")?;
        self.check(local, pair)?;
        // Consume the same privately held bytes. Never re-open a caller path.
        let permit = session
            .commit(frame, now()?, Instant::now())
            .map_err(anyhow::Error::msg)?;
        (self.policy.handoff)(local, pair, permit, release, components)
    }

    pub(super) fn pending(&self) -> bool {
        self.pending.is_some()
    }
}
