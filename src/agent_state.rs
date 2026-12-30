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
    // Private native receipt binding. Never returned to the Cloud or written
    // to logs. Re-pairing, changed OS subject, or changed grant invalidates it.
    pub(crate) fn shared_space_pairing_commitment(&self) -> anyhow::Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        Ok(Sha256::new()
            .chain_update(b"ai-commander/shared-space-consent/v1\0")
            .chain_update(self.private_bytes(&self.local_receipt)?)
            .finalize()
            .into())
    }

    // Bind an explicit opt-in record to the entire credential and OS grant.
    // The executable hash is intentionally excluded so an upgrade keeps it.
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

    // Absent consent file defaults to enabled for official signed updates.
    // Any existing record must match the current pairing's opt-in digest;
    // "off\n", stale pairing digests, empty/corrupt files, or invalid
    // permissions fail closed.
    #[cfg(any(target_os = "linux", windows))]
    pub fn web_updates_allowed(&self, prefix: &std::path::Path) -> bool {
        let Ok(expected) = self.web_update_decision(true) else {
            return false;
        };
        match read_web_update_consent(prefix) {
            Ok(None) => true,
            Ok(Some(bytes)) => bytes == expected,
            Err(_) => false,
        }
    }
}

// Called only under the validated installation guard. Never follow a link
// or wait on a pipe in the Agent receive loop.
#[cfg(target_os = "linux")]
fn read_web_update_consent(prefix: &std::path::Path) -> anyhow::Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(prefix.join(WEB_UPDATE_CONSENT_FILE))
    {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.nlink() == 1
            && m.mode() & 0o7777 == 0o600
            && m.len() <= WEB_UPDATE_CONSENT_LIMIT,
        "invalid private web update permission"
    );
    let mut bytes = Vec::new();
    file.take(WEB_UPDATE_CONSENT_LIMIT + 1)
        .read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(windows)]
fn read_web_update_consent(prefix: &std::path::Path) -> anyhow::Result<Option<Vec<u8>>> {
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn sample_pair(device_id: Uuid, token_byte: u8) -> OsUserPairRecord {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let uid = unsafe { libc::geteuid() };
        let token = URL_SAFE_NO_PAD.encode([token_byte; 32]);
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "local_receipt": {
                "access_mode": "os-user",
                "consent_version": 1,
                "consent_subject": format!("uid:{uid}"),
                "cwd": "/tmp",
                "relay_origin": "https://ai-commander.hcsi.cc"
            },
            "device_id": device_id,
            "device_token": token,
            "access_grant": {
                "mode": "full_current_account_v1",
                "grant_id": Uuid::new_v4(),
                "epoch": 1,
                "client_id_digest": "a".repeat(64)
            }
        }))
        .expect("valid sample pair")
    }

    fn write_private(path: &std::path::Path, bytes: &[u8]) {
        std::fs::write(path, bytes).expect("write consent");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }

    #[test]
    fn web_updates_default_on_and_fail_closed() {
        let dir = std::env::temp_dir().join(format!("aic-consent-test-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).expect("create temp dir");
        let path = dir.join(WEB_UPDATE_CONSENT_FILE);
        let pair = sample_pair(Uuid::new_v4(), 1);
        let other = sample_pair(Uuid::new_v4(), 2);

        // Absent file defaults to enabled.
        assert!(pair.web_updates_allowed(&dir));

        // Explicit opt-out disables.
        write_private(&path, &pair.web_update_decision(false).unwrap());
        assert!(!pair.web_updates_allowed(&dir));

        // Empty file fails closed.
        write_private(&path, b"");
        assert!(!pair.web_updates_allowed(&dir));

        // Matching opt-in enables; stale/other pairing digest fails closed.
        let allow = pair.web_update_decision(true).unwrap();
        write_private(&path, &allow);
        assert!(pair.web_updates_allowed(&dir));
        assert!(!other.web_updates_allowed(&dir));

        // Trailing byte / oversized / bad mode / hardlink / symlink fail closed.
        let mut corrupt = allow.clone();
        corrupt.push(b'x');
        write_private(&path, &corrupt);
        assert!(!pair.web_updates_allowed(&dir));

        write_private(&path, &allow);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!pair.web_updates_allowed(&dir));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let alias = dir.join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(!pair.web_updates_allowed(&dir));
        std::fs::remove_file(&alias).unwrap();

        std::fs::rename(&path, &alias).unwrap();
        symlink(&alias, &path).unwrap();
        assert!(!pair.web_updates_allowed(&dir));

        std::fs::remove_dir_all(&dir).expect("cleanup temp dir");
    }
}
