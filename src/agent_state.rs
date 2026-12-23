use crate::device_config::Preferences;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
use uuid::Uuid;
#[derive(Serialize, Deserialize)]
pub struct Credential {
    pub relay: String,
    pub device_id: Uuid,
    pub device_token: String,
}
pub struct Store {
    dir: PathBuf,
    _lock: File,
}
fn private(m: &fs::Metadata, dir: bool) -> Result<()> {
    ensure!(
        m.uid() == unsafe { libc::geteuid() }
            && m.permissions().mode() & 0o077 == 0
            && if dir { m.is_dir() } else { m.is_file() },
        "agent state must be private and owned by this user"
    );
    Ok(())
}
impl Store {
    pub fn history_file(&self) -> PathBuf {
        self.dir.join("tool-history.jsonl")
    }

    /// State contains credentials and must not be inside the MCP file capability.
    /// Validate the intended location before creating it, not just afterwards.
    pub fn open_for_root(p: &Path, root: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        let intended = if p.exists() {
            p.canonicalize()?
        } else {
            let parent = p
                .parent()
                .filter(|v| !v.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            parent
                .canonicalize()?
                .join(p.file_name().context("missing state directory name")?)
        };
        ensure!(
            !intended.starts_with(&root) && !root.starts_with(&intended),
            "device state and authorized file root must not overlap"
        );
        let store = Self::open(p)?;
        store.validate_root(&root)?;
        Ok(store)
    }
    pub(crate) fn validate_root(&self, root: &Path) -> Result<()> {
        ensure!(
            !self.dir.starts_with(root) && !root.starts_with(&self.dir),
            "device state and authorized file root must not overlap"
        );
        Ok(())
    }
    pub(crate) fn load_preferences(&self) -> Result<Option<Preferences>> {
        let path = self.dir.join("preferences.json");
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        private(&file.metadata()?, false)?;
        let mut bytes = vec![];
        file.take(4097).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4096, "device preferences exceed size limit");
        let prefs: Preferences =
            serde_json::from_slice(&bytes).context("invalid device preference file")?;
        prefs.validate()?;
        Ok(Some(prefs))
    }
    pub(crate) fn save_preferences(&self, prefs: &Preferences) -> Result<()> {
        prefs.validate()?;
        // Reject a replaced public or non-regular target rather than silently
        // rewriting it. The private state dir is locked for this process.
        let destination = self.dir.join("preferences.json");
        match fs::symlink_metadata(&destination) {
            Ok(m) => private(&m, false)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        };
        let temp = self
            .dir
            .join(format!(".preferences-{}.tmp", Uuid::new_v4()));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temp)?;
            file.write_all(&serde_json::to_vec_pretty(prefs)?)?;
            file.sync_all()?;
            fs::rename(&temp, &destination)?;
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }
    pub fn open(p: &Path) -> Result<Self> {
        if !p.exists() {
            fs::DirBuilder::new().mode(0o700).create(p)?;
        }
        private(&fs::symlink_metadata(p)?, true)?;
        let dir = p.canonicalize()?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("lock"))?;
        private(&lock.metadata()?, false)?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "another process uses this device state"
        );
        Ok(Self { dir, _lock: lock })
    }
    pub fn load(&self, relay: &str) -> Result<Option<Credential>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.dir.join("credential.json"))
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        private(&file.metadata()?, false)?;
        let mut buf = vec![];
        file.take(8192).read_to_end(&mut buf)?;
        let c: Credential = serde_json::from_slice(&buf).context("invalid stored credential")?;
        ensure!(
            c.relay == relay,
            "credential bound to another relay; separate state directory needed"
        );
        Ok(Some(c))
    }
    pub fn save(&self, c: &Credential) -> Result<()> {
        let p = self.dir.join(format!(".credential-{}.tmp", Uuid::new_v4()));
        let d = self.dir.join("credential.json");
        let r = (|| -> Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)?;
            f.write_all(&serde_json::to_vec(c)?)?;
            f.sync_all()?;
            fs::rename(&p, &d)?;
            File::open(&self.dir)?.sync_all()?;
            Ok(())
        })();
        if r.is_err() {
            let _ = fs::remove_file(p);
        }
        r
    }
}
