use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize, Deserialize, Eq, PartialEq)]
pub struct Credential {
    pub relay: String,
    pub device_id: Uuid,
    pub device_token: String,
}

// This receipt is deliberately separate from legacy Credential and Store.
// It is a dormant, owner-paired record, never an authorization or WSS grant.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsUserPairRecord {
    version: u32,
    local_receipt: crate::local_policy::os_user::OsUserReceiptV3,
    device_id: Uuid,
    device_token: String,
    access_grant: crate::wire::AccessGrant,
}

impl OsUserPairRecord {
    pub fn from_approved_poll(
        local_receipt: &crate::local_policy::os_user::OsUserReceiptV3,
        response: crate::wire::FullPairPollResponse,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            response.valid_for(local_receipt.wire_access_mode()),
            "invalid full-account pairing response"
        );
        Ok(Self {
            version: 1,
            local_receipt: local_receipt.clone(),
            device_id: response.device_id,
            device_token: response.device_token,
            access_grant: response.access_grant,
        })
    }

    pub fn validate_local_binding(
        &self,
        receipt: &crate::local_policy::os_user::OsUserReceiptV3,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.version == 1
                && self.local_receipt == *receipt
                && !self.device_id.is_nil()
                && crate::wire::canonical_device_secret(&self.device_token)
                && self.access_grant.mode() == receipt.wire_access_mode(),
            "invalid dormant OS-user pairing receipt"
        );
        Ok(())
    }

    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    pub fn device_token(&self) -> &str {
        &self.device_token
    }

    pub fn access_grant(&self) -> &crate::wire::AccessGrant {
        &self.access_grant
    }

    pub fn private_bytes(
        &self,
        receipt: &crate::local_policy::os_user::OsUserReceiptV3,
    ) -> anyhow::Result<Vec<u8>> {
        self.validate_local_binding(receipt)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        anyhow::ensure!(
            bytes.len() <= 8192,
            "OS-user pairing receipt exceeds size bound"
        );
        Ok(bytes)
    }
}

pub const WEB_UPDATE_CONSENT_FILE: &str = "web-update-consent";
pub const WEB_UPDATE_CONSENT_LIMIT: u64 = 68;

impl OsUserPairRecord {
    // Bind the local decision to the entire credential and OS grant. The
    // executable hash is intentionally excluded so an upgrade keeps consent.
    pub fn web_update_decision(&self, enabled: bool) -> anyhow::Result<Vec<u8>> {
        use sha2::{Digest, Sha256};
        if !enabled {
            return Ok(b"off\n".to_vec());
        }
        let digest = Sha256::new()
            .chain_update(b"ai-commander/web-update-consent/v1\0")
            .chain_update(self.private_bytes(&self.local_receipt)?)
            .finalize();
        Ok(format!("v1 {digest:x}\n").into_bytes())
    }

    #[cfg(any(target_os = "linux", windows))]
    pub fn web_updates_allowed(&self, prefix: &std::path::Path) -> bool {
        let Ok(expected) = self.web_update_decision(true) else {
            return false;
        };
        read_web_update_consent(prefix).is_ok_and(|bytes| bytes == expected)
    }
}

// Called only under the validated installation guard. Never follow a link
// or wait on a pipe in the Agent receive loop.
#[cfg(target_os = "linux")]
fn read_web_update_consent(prefix: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(prefix.join(WEB_UPDATE_CONSENT_FILE))?;
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && m.len() == WEB_UPDATE_CONSENT_LIMIT,
        "invalid private web update permission"
    );
    let mut bytes = Vec::new();
    file.take(WEB_UPDATE_CONSENT_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(windows)]
fn read_web_update_consent(prefix: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    WindowsInstallPrefix::open_existing(prefix)?.read_web_update_consent()
}

#[cfg(unix)]
#[path = "agent_state_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "agent_state_windows.rs"]
mod platform;

pub use platform::Store;
#[cfg(windows)]
pub use platform::current_os_user_subject;
#[cfg(windows)]
pub(crate) use platform::{WindowsCaseRename, WindowsTextOrigin};

#[cfg(windows)]
pub use platform::{
    BoundInstalledExecutable, InstallRecord, InstalledExecutable, MappedArtifact,
    WindowsInstallPrefix,
};
