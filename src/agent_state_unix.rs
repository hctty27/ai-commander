use super::Credential;
use crate::device_config::Preferences;
use anyhow::{Context, Result, ensure};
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
    /// Multi-root startup only. Compare actual capability identities with
    /// no-follow directory walks, and the protected state lock with its
    /// still-open native file. The ordinary legacy path remains unchanged.
    pub(crate) fn validate_policy_caps(
        &self,
        roots: &[(&Path, &cap_std::fs::Dir)],
        executable_parent: &Path,
    ) -> Result<()> {
        use std::{
            ffi::CString,
            os::{fd::FromRawFd, unix::ffi::OsStrExt},
            path::Component,
        };
        type Identity = (u64, u64);
        fn id(file: &File) -> Result<Identity> {
            let m = file.metadata()?;
            Ok((m.dev(), m.ino()))
        }
        fn open_at(parent: &File, name: &std::ffi::OsStr, directory: bool) -> Result<File> {
            let name = CString::new(name.as_bytes())?;
            let flags = libc::O_RDONLY
                | libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | if directory {
                    libc::O_DIRECTORY
                } else {
                    libc::O_NONBLOCK
                };
            let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(unsafe { File::from_raw_fd(fd) })
        }
        struct Chain {
            handles: Vec<File>,
            ids: Vec<Identity>,
        }
        fn walk(path: &Path) -> Result<Chain> {
            ensure!(
                path.is_absolute() && path.canonicalize()? == path,
                "policy directory changed"
            );
            let root = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open("/")?;
            let mut chain = Chain {
                ids: vec![id(&root)?],
                handles: vec![root],
            };
            for part in path.components() {
                match part {
                    Component::RootDir => {}
                    Component::Normal(name) => {
                        let child = open_at(chain.handles.last().unwrap(), name, true)?;
                        chain.ids.push(id(&child)?);
                        chain.handles.push(child);
                    }
                    _ => anyhow::bail!("invalid policy directory component"),
                }
            }
            Ok(chain)
        }
        fn cap_id(cap: &cap_std::fs::Dir) -> Result<Identity> {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            if unsafe { libc::fstat(cap.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let stat = unsafe { stat.assume_init() };
            ensure!(
                stat.st_mode & libc::S_IFMT == libc::S_IFDIR,
                "capability is not a directory"
            );
            Ok((stat.st_dev as u64, stat.st_ino as u64))
        }
        fn overlaps(a: &Chain, b: &Chain) -> bool {
            a.ids.contains(b.ids.last().unwrap()) || b.ids.contains(a.ids.last().unwrap())
        }
        let state = walk(&self.dir)?;
        let state_dir = state.handles.last().unwrap();
        private(&state_dir.metadata()?, true)?;
        let lock = open_at(state_dir, std::ffi::OsStr::new("lock"), false)?;
        private(&lock.metadata()?, false)?;
        ensure!(
            lock.metadata()?.nlink() == 1 && id(&lock)? == id(&self._lock)?,
            "device state directory identity changed"
        );
        let executable = walk(&executable_parent.canonicalize()?)?;
        let mut authorized = Vec::new();
        for (root, cap) in roots {
            self.validate_root(root)?;
            let chain = walk(root)?;
            ensure!(
                Some(&cap_id(cap)?) == chain.ids.last(),
                "authorized root capability identity changed"
            );
            ensure!(
                !overlaps(&chain, &state) && !overlaps(&chain, &executable),
                "policy root overlaps protected directory identity"
            );
            ensure!(
                !authorized.iter().any(|other| overlaps(&chain, other)),
                "policy root identities overlap"
            );
            authorized.push(chain);
        }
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
    fn credential_file(&self, relay: &str) -> Result<Option<(Credential, fs::Metadata)>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.dir.join("credential.json"))
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let metadata = file.metadata()?;
        private(&metadata, false)?;
        ensure!(
            metadata.nlink() == 1,
            "credential file must not be hard-linked"
        );
        let mut buf = vec![];
        file.take(8193).read_to_end(&mut buf)?;
        ensure!(buf.len() <= 8192, "stored credential exceeds size limit");
        let c: Credential = serde_json::from_slice(&buf).context("invalid stored credential")?;
        ensure!(
            c.relay == relay,
            "credential bound to another relay; separate state directory needed"
        );
        ensure!(
            c.device_token.len() == 43
                && c.device_token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "invalid stored device credential"
        );
        Ok(Some((c, metadata)))
    }
    pub fn load(&self, relay: &str) -> Result<Option<Credential>> {
        Ok(self.credential_file(relay)?.map(|(c, _)| c))
    }
    /// Called only after the matching revocation receipt. Refuse to remove a
    /// substituted credential, even if the server revoked the earlier one.
    /// The private directory and exclusive state lock exclude other agents;
    /// they are not a defence against arbitrary same-user OS changes.
    pub fn remove_confirmed(&self, expected: &Credential) -> Result<()> {
        let Some((current, metadata)) = self.credential_file(&expected.relay)? else {
            anyhow::bail!("confirmed revocation but local credential no longer present");
        };
        ensure!(
            &current == expected,
            "confirmed revocation but local credential changed"
        );
        let dir = File::open(&self.dir)?;
        private(&dir.metadata()?, true)?;
        let path = self.dir.join("credential.json");
        let now = fs::symlink_metadata(&path)?;
        private(&now, false)?;
        ensure!(
            now.dev() == metadata.dev() && now.ino() == metadata.ino() && now.nlink() == 1,
            "confirmed revocation but credential path changed"
        );
        // Neither this operation nor a retry follows symlinks or removes any
        // other state. Directory sync makes successful removal durable.
        fs::remove_file(path)?;
        dir.sync_all()
            .context("server revoked device; local credential removal sync failed")?;
        Ok(())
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
