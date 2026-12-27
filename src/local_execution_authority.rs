//! Local process-lifetime authorization, distinct from remote pairing grants.
//! Construct only from explicit local launcher configuration and real OS
//! identity. No cloud origin, token, device ID, OAuth or wire stamp.
use crate::local_policy::os_user::OsUserSubject;
use crate::os_user_identity::{actual_home, actual_subject};
use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalAccessMode {
    OrdinaryAccount,
    /// Explicit actual Linux UID/GID0 consent only. Never changes account.
    LinuxRoot,
}
impl LocalAccessMode {
    pub(crate) fn linux_root(self) -> bool {
        self == Self::LinuxRoot
    }
}

fn local_current_subject(mode: LocalAccessMode) -> Result<OsUserSubject> {
    #[cfg(target_os = "linux")]
    ensure!(
        unsafe { libc::getuid() == libc::geteuid() && libc::getgid() == libc::getegid() },
        "local MCP requires the actual current account, not a changed effective identity"
    );
    actual_subject(mode.linux_root())
}

fn canonical_existing(path: &Path) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let real = path.canonicalize()?;
            ensure!(
                real.is_dir() || real.is_file(),
                "invalid local control path"
            );
            Ok(Some(real))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn control_candidates(home: &Path, exe: &Path) -> Result<Vec<PathBuf>> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "linux")]
    candidates.push(home.join(".local/share/ai-commander"));
    #[cfg(windows)]
    {
        candidates.push(home.join("AppData").join("Local").join("ai-commander"));
        // An explicitly configured/redirection hint adds protection only;
        // it cannot determine the local OS identity or expand authority.
        if let Some(value) = std::env::var_os("LOCALAPPDATA") {
            let candidate = PathBuf::from(value);
            if candidate.is_absolute() {
                candidates.push(candidate.join("ai-commander"));
            }
        }
    }
    let parent = exe.parent().context("missing local executable parent")?;
    // A recognizable custom installed prefix protects all of its state
    // without reading any credential/configuration contents.
    if exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| matches!(n, "agent" | "agent.exe"))
    {
        let mut installed = false;
        for name in ["launch.json", "os-user-pair.json", ".upgrade.json"] {
            match fs::symlink_metadata(parent.join(name)) {
                Ok(_) => installed = true,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(error) => return Err(error.into()),
            }
        }
        if installed {
            candidates.push(parent.to_owned());
        }
    }
    candidates.sort();
    candidates.dedup();
    Ok(candidates)
}

fn protected_inventory(home: &Path, exe: &Path) -> Result<Vec<PathBuf>> {
    let mut protected = vec![exe.to_owned()];
    for candidate in control_candidates(home, exe)? {
        if let Some(path) = canonical_existing(&candidate)? {
            ensure!(path.parent().is_some(), "invalid protected filesystem root");
            protected.push(path);
        }
    }
    protected.sort();
    protected.dedup();
    Ok(protected)
}

/// Actual local consent is never serialized into a remote launch/credential.
/// The owner of the locally configured MCP subprocess grants only this
/// process lifetime; no UI/login/network and no automatic privilege change.
#[derive(Clone)]
pub(crate) struct LocalExecutionAuthority {
    mode: LocalAccessMode,
    subject: OsUserSubject,
    cwd: PathBuf,
    home: PathBuf,
    executable: PathBuf,
    protected: Vec<PathBuf>,
}
impl LocalExecutionAuthority {
    pub(crate) fn from_confirmed_launcher(
        mode: LocalAccessMode,
        requested_cwd: Option<&Path>,
    ) -> Result<Self> {
        let subject = local_current_subject(mode)?;
        let home = actual_home(mode.linux_root())?;
        let cwd = match requested_cwd {
            Some(path) => {
                ensure!(
                    path.is_absolute(),
                    "explicit local MCP cwd must be absolute"
                );
                path.canonicalize()?
            }
            None => {
                let current = std::env::current_dir()?.canonicalize()?;
                if current.parent().is_none() {
                    home.clone()
                } else {
                    current
                }
            }
        };
        ensure!(
            cwd.is_dir() && cwd.parent().is_some(),
            "local MCP cwd must be an existing non-root directory"
        );
        let executable = std::env::current_exe()?.canonicalize()?;
        ensure!(
            executable.is_file(),
            "local executable identity unavailable"
        );
        let protected = protected_inventory(&home, &executable)?;
        ensure!(
            !protected.iter().any(|p| cwd.starts_with(p)),
            "local MCP cwd is an installation/control path"
        );
        let authority = Self {
            mode,
            subject,
            cwd,
            home,
            executable,
            protected,
        };
        authority.validate_current()?;
        Ok(authority)
    }
    pub(crate) fn validate_current(&self) -> Result<()> {
        ensure!(
            local_current_subject(self.mode)? == self.subject
                && actual_home(self.mode.linux_root())? == self.home,
            "local OS account or home changed; restart the locally authorized session"
        );
        ensure!(
            self.cwd.canonicalize()? == self.cwd && self.cwd.is_dir(),
            "local MCP cwd changed"
        );
        ensure!(
            std::env::current_exe()?.canonicalize()? == self.executable
                && self.executable.is_file(),
            "local executable changed"
        );
        ensure!(
            protected_inventory(&self.home, &self.executable)? == self.protected,
            "local installation/control paths changed; restart the locally authorized session"
        );
        Ok(())
    }
    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }
    pub(crate) fn home(&self) -> &Path {
        &self.home
    }
    pub(crate) fn protected_paths(&self) -> &[PathBuf] {
        &self.protected
    }
    pub(crate) fn linux_root(&self) -> bool {
        self.mode.linux_root()
    }
}
