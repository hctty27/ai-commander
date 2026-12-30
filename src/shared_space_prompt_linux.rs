use super::{PrivateFiles, Record};
use crate::linux_idle_control::Owner;
use anyhow::{Result, ensure};
use std::{
    ffi::CString,
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::MetadataExt,
    },
    path::Path,
};
use uuid::Uuid;

pub(super) struct Files {
    owner: Owner,
}
impl Files {
    pub(super) fn open(prefix: &Path) -> Result<Self> {
        Ok(Self {
            owner: Owner::open(prefix)?,
        })
    }

    fn read_held(&self, record: Record) -> Result<Option<File>> {
        self.owner.revalidate()?;
        let name = CString::new(record.name())?;
        let raw = unsafe {
            libc::openat(
                self.owner.dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error.into());
        }
        let file = unsafe { File::from_raw_fd(raw) };
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.uid() == self.owner.uid
                && m.nlink() == 1
                && m.mode() & 0o7777 == 0o600
                && m.len() <= record.limit() as u64,
            "invalid private shared-space state"
        );
        Ok(Some(file))
    }
}

impl PrivateFiles for Files {
    fn transaction<T>(&self, operation: impl FnOnce() -> Result<T>) -> Result<T> {
        self.owner.revalidate()?;
        // Open a fresh file description of the held private directory.
        // flock on the existing shared descriptor (or dup) would not
        // serialize concurrent calls within the same process.
        let raw = unsafe {
            libc::openat(
                self.owner.dir.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let guard = unsafe { File::from_raw_fd(raw) };
        let actual = guard.metadata()?;
        let expected = self.owner.dir.metadata()?;
        ensure!(
            (actual.dev(), actual.ino()) == (expected.dev(), expected.ino()),
            "shared-space mailbox lock directory changed"
        );
        let started = std::time::Instant::now();
        loop {
            if unsafe { libc::flock(raw, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
                || started.elapsed() >= std::time::Duration::from_secs(1)
            {
                return Err(error.into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.owner.revalidate()?;
        operation()
        // Closing guard releases flock even on error or process exit.
    }

    fn read(&self, record: Record) -> Result<Option<Vec<u8>>> {
        let Some(file) = self.read_held(record)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(record.limit() as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= record.limit(),
            "private shared-space state changed size"
        );
        self.owner.revalidate()?;
        Ok(Some(bytes))
    }

    fn write(&self, record: Record, bytes: &[u8]) -> Result<()> {
        ensure!(
            bytes.len() <= record.limit(),
            "shared-space native record too large"
        );
        let old = self.read_held(record)?;
        let target = CString::new(record.name())?;
        let temp = CString::new(format!(".share-{}.tmp", Uuid::new_v4()))?;
        let dir = self.owner.dir.as_raw_fd();
        let raw = unsafe {
            libc::openat(
                dir,
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let result = (|| -> Result<()> {
            let mut file = unsafe { File::from_raw_fd(raw) };
            ensure!(
                unsafe { libc::fchmod(raw, 0o600) } == 0,
                "private shared-space file chmod failed"
            );
            let m = file.metadata()?;
            ensure!(
                m.is_file()
                    && m.uid() == self.owner.uid
                    && m.nlink() == 1
                    && m.mode() & 0o7777 == 0o600,
                "private shared-space stage refused"
            );
            file.write_all(bytes)?;
            file.sync_all()?;
            let now = self.read_held(record)?;
            let identity = |f: &File| -> Result<(u64, u64)> {
                let m = f.metadata()?;
                Ok((m.dev(), m.ino()))
            };
            ensure!(
                old.as_ref().map(identity).transpose()?
                    == now.as_ref().map(identity).transpose()?,
                "shared-space state destination changed"
            );
            self.owner.revalidate()?;
            // Replacing a name in the held directory never opens the target
            // for writing. Symlinks and hardlinks cannot change their target.
            ensure!(
                unsafe { libc::renameat(dir, temp.as_ptr(), dir, target.as_ptr()) } == 0,
                "private shared-space publication failed"
            );
            self.owner.dir.sync_all()?;
            ensure!(
                self.read(record)?.as_deref() == Some(bytes),
                "private shared-space publication not verified"
            );
            Ok(())
        })();
        if result.is_err() {
            unsafe {
                libc::unlinkat(dir, temp.as_ptr(), 0);
            }
        }
        result
    }
}
