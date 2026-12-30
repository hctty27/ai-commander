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

const MAILBOX_LOCK: &std::ffi::CStr = c".shared-space-mailbox.lock";

pub(super) struct Files {
    owner: Owner,
}
impl Files {
    pub(super) fn open(prefix: &Path) -> Result<Self> {
        Ok(Self {
            owner: Owner::open(prefix)?,
        })
    }

    fn open_mailbox_lock(&self) -> Result<File> {
        self.owner.revalidate()?;
        let dir = self.owner.dir.as_raw_fd();
        let flags = libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let raw = unsafe {
            libc::openat(
                dir,
                MAILBOX_LOCK.as_ptr(),
                flags | libc::O_CREAT | libc::O_EXCL,
                0o600,
            )
        };
        let guard = if raw >= 0 {
            let file = unsafe { File::from_raw_fd(raw) };
            // Only the exclusively created inode may have its mode changed.
            if unsafe { libc::fchmod(raw, 0o600) } != 0 {
                return Err(io::Error::last_os_error().into());
            }
            file
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
            let raw = unsafe { libc::openat(dir, MAILBOX_LOCK.as_ptr(), flags) };
            if raw < 0 {
                return Err(io::Error::last_os_error().into());
            }
            unsafe { File::from_raw_fd(raw) }
        };
        self.verify_mailbox_lock(&guard)?;
        Ok(guard)
    }

    fn existing_mailbox_lock(&self) -> Result<Option<File>> {
        self.owner.revalidate()?;
        let raw = unsafe {
            libc::openat(
                self.owner.dir.as_raw_fd(),
                MAILBOX_LOCK.as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(error.into());
        }
        let guard = unsafe { File::from_raw_fd(raw) };
        self.verify_mailbox_lock(&guard)?;
        Ok(Some(guard))
    }

    fn with_mailbox_lock<T>(
        &self,
        guard: File,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let raw = guard.as_raw_fd();
        let started = std::time::Instant::now();
        loop {
            if unsafe { libc::flock(raw, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) || started.elapsed() >= std::time::Duration::from_secs(1)
            {
                return Err(error.into());
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self.verify_mailbox_lock(&guard)?;
        let result = operation();
        self.verify_mailbox_lock(&guard)?;
        result
    }

    fn verify_mailbox_lock(&self, guard: &File) -> Result<()> {
        self.owner.revalidate()?;
        let raw = unsafe {
            libc::openat(
                self.owner.dir.as_raw_fd(),
                MAILBOX_LOCK.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let named = unsafe { File::from_raw_fd(raw) };
        let actual = guard.metadata()?;
        let expected = named.metadata()?;
        for m in [&actual, &expected] {
            ensure!(
                m.is_file()
                    && m.uid() == self.owner.uid
                    && m.nlink() == 1
                    && m.mode() & 0o7777 == 0o600
                    && m.len() == 0,
                "invalid private shared-space mailbox lock"
            );
        }
        ensure!(
            (actual.dev(), actual.ino()) == (expected.dev(), expected.ino()),
            "shared-space mailbox lock identity changed"
        );
        Ok(())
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
        // The installed runtime holds its own flock on the prefix directory.
        // Mailbox operations must not contend with that lifetime lock. Each
        // transaction instead uses a fresh descriptor of one private lock
        // file, which cooperating operations never replace or remove.
        self.with_mailbox_lock(self.open_mailbox_lock()?, operation)
    }

    fn read_transaction<T>(&self, operation: impl Fn() -> Result<T>) -> Result<T> {
        if let Some(guard) = self.existing_mailbox_lock()? {
            return self.with_mailbox_lock(guard, operation);
        }
        // First contact with an unshared installation is read-only. If a
        // cooperating writer creates the lock during this snapshot, redo the
        // read under that exact lock; never remove or replace the lock inode.
        let value = operation()?;
        if let Some(guard) = self.existing_mailbox_lock()? {
            return self.with_mailbox_lock(guard, operation);
        }
        Ok(value)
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
