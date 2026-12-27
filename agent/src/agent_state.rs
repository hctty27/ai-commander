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
