//! Windows-only, foreground install/uninstall primitives. State ACL remains
//! non-executable. Executables have a separate exact private owner DACL.
//! The mapped-name binding is a checked held-name/identity protocol, not
//! an authoritative image-section file-ID API.
use super::*;
use anyhow::{Context, ensure};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const EXECUTABLE_ACCESS: u32 = 0x0013_01bf; // FR|FW|FX|DELETE, owner only.
const BINARY: &str = "agent.exe";
const CONFIG: &str = "launch.json";
const STATE: &str = "state";
const JOURNAL: &str = ".upgrade.json";
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MAX_CONFIG: usize = 2 * 1024 * 1024;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn K32GetMappedFileNameW(
        process: Handle,
        address: *const c_void,
        path: *mut u16,
        capacity: u32,
    ) -> u32;
}

fn image_name() -> Result<OsString> {
    let module = unsafe { GetModuleHandleW(ptr::null()) };
    check(!module.is_null(), "current mapped executable unavailable")?;
    let mut buf = vec![0u16; 32768];
    let n = unsafe {
        K32GetMappedFileNameW(
            GetCurrentProcess(),
            module.cast_const(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    } as usize;
    check(n > 0 && n < buf.len(), "mapped executable name unavailable")?;
    Ok(OsString::from_wide(&buf[..n]))
}

fn executable_descriptor(sid: &str) -> Result<LocalAllocation> {
    let text = wide(OsStr::new(&format!("O:{sid}D:P(A;;FRFWFXSD;;;{sid})")));
    let mut sd = ptr::null_mut();
    win(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            text.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    })?;
    Ok(LocalAllocation(sd))
}

fn regular_single_file(h: &OwnedHandle) -> Result<()> {
    let m = info(h)?;
    check(
        m.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && m.links == 1,
        "installation artifact must be a single-link regular disk file",
    )
}

fn private_executable(h: &OwnedHandle, sid: &str) -> Result<()> {
    regular_single_file(h)?;
    verify_acl_mask(h, sid, EXECUTABLE_ACCESS)
}

fn open_executable(
    parent: &OwnedHandle,
    name: &str,
    sid: &str,
    access: u32,
    share: u32,
) -> Result<OwnedHandle> {
    let h = relative_raw(
        parent,
        OsStr::new(name),
        access | READ_CONTROL,
        share,
        false,
        None,
    )?;
    private_executable(&h, sid)?;
    Ok(h)
}

fn hash_copy(source: &OwnedHandle, destination: Option<&OwnedHandle>) -> anyhow::Result<String> {
    regular_single_file(source)?;
    let m = info(source)?;
    let size = ((m.size_high as u64) << 32) | m.size_low as u64;
    ensure!(
        size > 0 && size <= MAX_BINARY,
        "artifact is not a bounded regular file"
    );
    win(unsafe { SetFilePointerEx(source.raw(), 0, ptr::null_mut(), 0) })?;
    let mut total = 0u64;
    let mut digest = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let mut n = 0u32;
        win(unsafe {
            ReadFile(
                source.raw(),
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut n,
                ptr::null_mut(),
            )
        })?;
        if n == 0 {
            break;
        }
        total += u64::from(n);
        ensure!(total <= MAX_BINARY, "artifact exceeds size bound");
        digest.update(&buf[..n as usize]);
        if let Some(dest) = destination {
            let mut written = 0u32;
            win(unsafe {
                WriteFile(
                    dest.raw(),
                    buf.as_ptr().cast(),
                    n,
                    &mut written,
                    ptr::null_mut(),
                )
            })?;
            ensure!(written == n, "short executable write");
        }
    }
    ensure!(total == size, "artifact changed during read");
    if let Some(dest) = destination {
        win(unsafe { FlushFileBuffers(dest.raw()) })?;
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Verified held source from the current mapped image. Cached current_exe is
/// used only for the candidate drive, not the executable's actual identity.
pub struct MappedArtifact {
    _chain: DirectoryChain,
    file: OwnedHandle,
    mapped: OsString,
}

impl MappedArtifact {
    pub fn open() -> anyhow::Result<Self> {
        let candidate = std::env::current_exe()?;
        let (drive, _) = local_path(&candidate)?;
        let mut chain = local_drive(drive)?;
        let root_name = final_path(chain.last(), 2)?;
        let mut root: Vec<u16> = root_name.encode_wide().collect();
        while root.last() == Some(&(b'\\' as u16)) {
            root.pop();
        }
        let mapped = image_name()?;
        let units: Vec<u16> = mapped.encode_wide().collect();
        ensure!(
            units.starts_with(&root) && units.get(root.len()) == Some(&(b'\\' as u16)),
            "mapped executable is outside verified native drive"
        );
        let mut parts: Vec<OsString> = units[root.len() + 1..]
            .split(|n| *n == b'\\' as u16)
            .map(OsString::from_wide)
            .collect();
        let name = parts.pop().context("missing mapped executable filename")?;
        for part in parts {
            let h = relative_raw(
                chain.last(),
                &part,
                GENERIC_READ | FILE_TRAVERSE,
                SHARE_READ | SHARE_WRITE,
                true,
                None,
            )?;
            plain_directory(&h)?;
            chain.push(h)?;
        }
        let file = relative_raw(chain.last(), &name, GENERIC_READ, SHARE_READ, false, None)?;
        regular_single_file(&file)?;
        ensure!(
            identity(&file)?.volume == chain.ids[0].volume,
            "mapped source volume changed"
        );
        let source = Self {
            _chain: chain,
            file,
            mapped,
        };
        source.verify_binding()?;
        Ok(source)
    }

    fn verify_binding(&self) -> anyhow::Result<()> {
        ensure!(
            self.mapped == final_path(&self.file, 2)? && self.mapped == image_name()?,
            "mapped executable path changed while acquiring held artifact"
        );
        regular_single_file(&self.file)?;
        Ok(())
    }

    pub fn digest(&self) -> anyhow::Result<String> {
        self.verify_binding()?;
        let digest = hash_copy(&self.file, None)?;
        self.verify_binding()?;
        Ok(digest)
    }

    fn copy_to(&self, target: &OwnedHandle, expected: &str) -> anyhow::Result<()> {
        self.verify_binding()?;
        ensure!(
            hash_copy(&self.file, Some(target))? == expected,
            "artifact changed before copy"
        );
        self.verify_binding()?;
        Ok(())
    }
}

pub struct WindowsInstallPrefix {
    chain: DirectoryChain,
    authorized: Option<DirectoryChain>,
    root: Option<PathBuf>,
    prefix: PathBuf,
    sid: String,
}

fn authorized_chain(path: &Path) -> anyhow::Result<DirectoryChain> {
    let (drive, names) = local_path(path)?;
    ensure!(
        !names.is_empty(),
        "authorized root must be a dedicated directory"
    );
    Ok(walk(drive, &names)?)
}

fn prefix_chain(
    path: &Path,
    sid: &str,
    root: Option<&DirectoryChain>,
    create: bool,
) -> anyhow::Result<DirectoryChain> {
    let (drive, mut names) = local_path(path)?;
    let name = names
        .pop()
        .context("installation prefix needs a final directory")?;
    let mut chain = walk(drive, &names)?;
    if let Some(root) = root {
        ensure!(
            !chain.ids.starts_with(&root.ids),
            "installation directory and authorized root must not overlap"
        );
    }
    let sd = if create {
        Some(descriptor(sid, true, true)?)
    } else {
        None
    };
    let h = relative_raw(
        chain.last(),
        name,
        GENERIC_READ | GENERIC_WRITE | FILE_TRAVERSE | READ_CONTROL,
        SHARE_READ | SHARE_WRITE,
        true,
        sd.as_ref(),
    )?;
    private(&h, sid, true, false)?;
    chain.push(h)?;
    if let Some(root) = root {
        ensure!(
            !overlap(&chain.ids, &root.ids),
            "installation directory and authorized root must not overlap"
        );
    }
    Ok(chain)
}

impl WindowsInstallPrefix {
    /// Exclusively create a new private prefix, never reuse an existing one.
    pub fn create(prefix: &Path, root: &Path) -> anyhow::Result<Self> {
        let sid = current_user_sid()?;
        let authorized = authorized_chain(root)?;
        let chain = prefix_chain(prefix, &sid, Some(&authorized), true).context(
            "installation prefix must not already exist and must be disjoint from authorized root",
        )?;
        let prefix = PathBuf::from(final_path(chain.last(), 0)?);
        let root = PathBuf::from(final_path(authorized.last(), 0)?);
        Ok(Self {
            chain,
            authorized: Some(authorized),
            root: Some(root),
            prefix,
            sid,
        })
    }

    pub fn open_existing(prefix: &Path) -> anyhow::Result<Self> {
        let sid = current_user_sid()?;
        let chain = prefix_chain(prefix, &sid, None, false)?;
        let prefix = PathBuf::from(final_path(chain.last(), 0)?);
        Ok(Self {
            chain,
            authorized: None,
            root: None,
            prefix,
            sid,
        })
    }

    /// Bind the stored or explicitly supplied authorized root, before state
    /// lock, executable publication or deletion.
    pub fn bind_root(&mut self, root: &Path) -> anyhow::Result<()> {
        let authorized = authorized_chain(root)?;
        ensure!(
            !overlap(&self.chain.ids, &authorized.ids),
            "installation directory and authorized root must not overlap"
        );
        self.root = Some(PathBuf::from(final_path(authorized.last(), 0)?));
        self.authorized = Some(authorized);
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.prefix
    }

    pub fn root(&self) -> anyhow::Result<&Path> {
        self.root
            .as_deref()
            .context("installation authorized root is not bound")
    }

    fn parent(&self) -> &OwnedHandle {
        self.chain.last()
    }

    pub fn lock_state(&self, create: bool) -> anyhow::Result<Arc<Store>> {
        let root = self.root()?;
        let sd = if create {
            Some(descriptor(&self.sid, true, true)?)
        } else {
            None
        };
        let directory = relative_raw(
            self.parent(),
            OsStr::new(STATE),
            GENERIC_READ | GENERIC_WRITE | FILE_TRAVERSE | READ_CONTROL,
            SHARE_READ | SHARE_WRITE,
            true,
            sd.as_ref(),
        )?;
        private(&directory, &self.sid, true, false)?;
        let expected = identity(&directory)?;
        let store = Store::open_for_root(&self.prefix.join(STATE), root)?;
        ensure!(
            identity(store.parent())? == expected,
            "installation state directory identity changed"
        );
        Ok(Arc::new(store))
    }

    pub fn read_launch(&self) -> anyhow::Result<Vec<u8>> {
        let file = relative_file(
            self.parent(),
            CONFIG,
            &self.sid,
            GENERIC_READ,
            SHARE_READ,
            false,
        )
        .context("missing or unsafe local launch configuration")?;
        Ok(read_bytes(&file, MAX_CONFIG)?)
    }

    fn absent(&self, name: &str) -> anyhow::Result<bool> {
        match relative_raw(
            self.parent(),
            OsStr::new(name),
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
            None,
        ) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e.into()),
        }
    }

    pub fn ensure_idle(&self) -> anyhow::Result<()> {
        ensure!(
            self.absent(JOURNAL)?,
            "interrupted upgrade: Windows upgrade recovery is not supported in this stage; no lifecycle mutation performed"
        );
        Ok(())
    }

    pub fn binary_absent(&self) -> anyhow::Result<bool> {
        self.absent(BINARY)
    }

    fn publish(
        &self,
        name: &str,
        executable: bool,
        write: impl FnOnce(&OwnedHandle) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        ensure!(
            self.absent(name)?,
            "installation destination already exists"
        );
        let temp_name = format!(".install-{}.tmp", uuid::Uuid::new_v4());
        let sd = if executable {
            executable_descriptor(&self.sid)?
        } else {
            descriptor(&self.sid, false, true)?
        };
        let temp = relative_raw(
            self.parent(),
            OsStr::new(&temp_name),
            GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS | READ_CONTROL,
            SHARE_READ,
            false,
            Some(&sd),
        )?;
        let verified = if executable {
            private_executable(&temp, &self.sid)
        } else {
            private(&temp, &self.sid, false, true)
        };
        if let Err(e) = verified {
            let _ = dispose(&temp);
            return Err(e.into());
        }
        let result = (|| -> anyhow::Result<()> {
            write(&temp)?;
            let id = identity(&temp)?;
            let named = if executable {
                open_executable(
                    self.parent(),
                    &temp_name,
                    &self.sid,
                    GENERIC_READ,
                    SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                )?
            } else {
                relative_file(
                    self.parent(),
                    &temp_name,
                    &self.sid,
                    GENERIC_READ,
                    SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                    false,
                )?
            };
            ensure!(
                identity(&named)? == id && identity(self.parent())?.volume == id.volume,
                "installation temporary identity or volume changed"
            );
            drop(named);
            // No replace flag: concurrent appearance of the final file must fail.
            rename_relative(&temp, name, false)
                .context("destination already exists or cannot be published")?;
            Ok(())
        })();
        if result.is_err() {
            let _ = dispose(&temp);
        }
        result
    }

    pub fn publish_launch(&self, bytes: &[u8]) -> anyhow::Result<()> {
        ensure!(bytes.len() <= MAX_CONFIG, "launch configuration too large");
        self.publish(CONFIG, false, |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, MAX_CONFIG)? == bytes,
                "launch configuration copy changed"
            );
            Ok(())
        })
    }

    pub fn publish_binary(&self, source: &MappedArtifact, digest: &str) -> anyhow::Result<()> {
        self.publish(BINARY, true, |temp| {
            source.copy_to(temp, digest)?;
            ensure!(
                hash_copy(temp, None)? == digest,
                "executable copy checksum mismatch"
            );
            Ok(())
        })
    }

    /// Stopped, external artifact invocation only. Never delete through a
    /// later name lookup or remove launch/state files.
    pub fn uninstall_binary(&self, digest: &str) -> anyhow::Result<bool> {
        let file = match open_executable(
            self.parent(),
            BINARY,
            &self.sid,
            GENERIC_READ | DELETE_ACCESS,
            SHARE_READ,
        ) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        ensure!(
            image_name()? != final_path(&file, 2)?,
            "cannot uninstall the running installed executable; stop device and invoke a separate artifact"
        );
        ensure!(
            hash_copy(&file, None)? == digest,
            "installed executable checksum mismatch"
        );
        dispose(&file).context(
            "verified executable cannot be removed; stop all installed executable processes",
        )?;
        drop(file);
        ensure!(
            self.absent(BINARY)?,
            "verified executable removal is not yet visible"
        );
        // NTFS visibility checked; directory metadata power-loss durability
        // is not established by this operation.
        Ok(true)
    }
}
