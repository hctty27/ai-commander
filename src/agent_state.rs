use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Serialize, Deserialize, Eq, PartialEq)]
pub struct Credential {
    pub relay: String,
    pub device_id: Uuid,
    pub device_token: String,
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
