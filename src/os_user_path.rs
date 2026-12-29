//! Shared held-capability path result for the dormant OS-account executor.
//! No caller-facing access mode is activated by this module.
use cap_std::fs::Dir;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
#[path = "os_user_path_unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "os_user_path_windows.rs"]
mod platform;
#[cfg(windows)]
pub(crate) use platform::WindowsOsUserTextOrigin;
pub(crate) use platform::{OsUserPathContext, TransferTemp};

/// Only constructed after a transfer destination's occupied leaf has been
/// established by the existing held resolver and revalidation. Distinct from
/// unrelated OS AlreadyExists (for example a staging-name collision).
#[derive(Debug)]
pub(crate) struct VerifiedTransferDestinationExists;
impl std::fmt::Display for VerifiedTransferDestinationExists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("verified transfer destination exists")
    }
}
impl std::error::Error for VerifiedTransferDestinationExists {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OsUserPathIntent {
    /// Follow existing target links subject to ordinary OS permissions and
    /// direct protected-state identity checks.
    Target,
    /// Resolve its parent, preserve final directory entry (e.g. native move).
    Entry,
    /// Read-only traversal: do not follow the final reparse/link entry,
    /// but an ordinary ancestor of protected state may still be searched.
    TraversalEntry,
}

pub(crate) struct ResolvedOsUserPath {
    /// Expanded absolute requested path used for client-visible display.
    pub(crate) requested: PathBuf,
    /// Canonical effective target/entry.
    pub(crate) effective: PathBuf,
    /// Canonical existing directory represented by the held capability.
    pub(crate) parent_path: PathBuf,
    pub(crate) parent: Dir,
    /// Validated relative leaf/tail. No filesystem prefix or parent traversal.
    pub(crate) relative: PathBuf,
    /// Platform native pins/expected identities kept alive through I/O.
    pub(crate) guard: platform::PathGuard,
}
