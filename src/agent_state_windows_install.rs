//! Windows-only, foreground install/upgrade/uninstall primitives. State ACL remains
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
const OS_USER_PAIR: &str = "os-user-pair.json";
const OS_USER_PAIR_LOCK: &str = ".os-user-pair.lock";
const TRAY: &str = "agent-tray.exe";
const UPDATE_BOOT_HELPER: &str = "windows-os-user-boot-task.ps1";
const TRAY_JOURNAL: &str = ".tray-upgrade.json";
const TRAY_STATUS: &str = "tray-status.txt";
const MAX_BINARY: u64 = 512 * 1024 * 1024;
const MAX_CONFIG: usize = 2 * 1024 * 1024;

// The v0.3.0–v0.3.2 web updater could restore exact old bytes through a
// temporary file with the Windows token/default or inherited DACL. This exception
// is for a stopped, explicitly confirmed, exact-release CAS repair only.
// No other lifecycle operation accepts loosely protected metadata.
const LEGACY_WRITE_DAC: u32 = 0x0004_0000;
const LEGACY_PROTECTED_DACL: u32 = 0x8000_0000;
const LEGACY_INHERITED_ACE: u8 = 0x10;
const LEGACY_LOGON_READ_EXECUTE: u32 = 0x0012_00a9;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityDescriptorDacl(
        descriptor: *const c_void,
        present: *mut i32,
        dacl: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn SetSecurityInfo(
        handle: Handle,
        object_type: u32,
        information: u32,
        owner: *const c_void,
        group: *const c_void,
        dacl: *const c_void,
        sacl: *const c_void,
    ) -> u32;
}

// Returns whether the ACL actually needs tightening. A correctly protected
// file does not need a rewrite. On an unprotected file accept only the
// default/inherited profile pattern: this owner, optionally SYSTEM, optionally
// a logon SID with read/execute but no write or security rights.
fn legacy_upgrade_acl(h: &OwnedHandle, sid: &str, executable: bool) -> Result<bool> {
    regular_single_file(h)?;
    let want = if executable {
        EXECUTABLE_ACCESS
    } else {
        OWNER_FILE_ACCESS
    };
    if verify_acl_mask(h, sid, want).is_ok() {
        return Ok(false);
    }
    let mut owner = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _alloc = LocalAllocation(sd);
    check(
        !sd.is_null() && !dacl.is_null(),
        "legacy migration requires a present DACL",
    )?;
    check(
        !owner.is_null() && sid_string(owner)? == sid,
        "legacy migration requires the exact current owner",
    )?;
    let mut control = 0;
    let mut revision = 0;
    win(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) })?;
    check(
        control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) == SE_DACL_PRESENT,
        "legacy migration accepts only the known unprotected default/profile DACL",
    )?;
    let mut size = AclSizeInformation::default();
    win(unsafe {
        GetAclInformation(
            dacl,
            (&mut size as *mut AclSizeInformation).cast(),
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    })?;
    check(
        (1..=3).contains(&size.ace_count),
        "unexpected legacy ACL entry count",
    )?;
    let (mut owner_seen, mut system_seen, mut logon_seen) = (false, false, false);
    for index in 0..size.ace_count {
        let mut raw = ptr::null_mut();
        win(unsafe { GetAce(dacl, index, &mut raw) })?;
        check(!raw.is_null(), "invalid legacy ACE")?;
        let ace = unsafe { &*raw.cast::<AccessAllowedAce>() };
        check(
            ace.ace_type == ACCESS_ALLOWED_ACE_TYPE
                && matches!(ace.ace_flags, 0 | LEGACY_INHERITED_ACE)
                && ace.ace_size as usize >= std::mem::size_of::<AccessAllowedAce>(),
            "legacy ACL must contain only ordinary allow ACEs",
        )?;
        let principal = sid_string(ptr::addr_of!(ace.sid_start).cast())?;
        if principal == sid {
            check(
                !owner_seen && ace.mask == OWNER_DIRECTORY_ACCESS,
                "unexpected legacy owner grant",
            )?;
            owner_seen = true;
        } else if principal == "S-1-5-18" {
            check(
                !system_seen && ace.mask == OWNER_DIRECTORY_ACCESS,
                "unexpected legacy SYSTEM grant",
            )?;
            system_seen = true;
        } else {
            let logon = principal.strip_prefix("S-1-5-5-").is_some_and(|tail| {
                let Some((hi, lo)) = tail.split_once('-') else {
                    return false;
                };
                hi.parse::<u32>().is_ok() && lo.parse::<u32>().is_ok()
            });
            check(
                !logon_seen && logon && ace.mask == LEGACY_LOGON_READ_EXECUTE,
                "unknown principal or writable non-owner legacy grant",
            )?;
            logon_seen = true;
        }
    }
    check(owner_seen, "missing exact legacy owner grant")?;
    Ok(true)
}

fn tighten_legacy_upgrade_acl(h: &OwnedHandle, sid: &str, executable: bool) -> Result<()> {
    if !legacy_upgrade_acl(h, sid, executable)? {
        return Ok(());
    }
    let sd = if executable {
        executable_descriptor(sid)?
    } else {
        descriptor(sid, false, true)?
    };
    let mut present = 0;
    let mut defaulted = 0;
    let mut dacl = ptr::null_mut();
    win(unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) })?;
    check(present != 0 && !dacl.is_null(), "missing replacement DACL")?;
    let rc = unsafe {
        SetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | LEGACY_PROTECTED_DACL,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    verify_acl_mask(
        h,
        sid,
        if executable {
            EXECUTABLE_ACCESS
        } else {
            OWNER_FILE_ACCESS
        },
    )
}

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

// v0.2.1 copied the tray into its private prefix before the native tray
// publisher existed. Accept only its exact pinned digest, regular identity
// and current owner; new artifacts always use the native protected DACL.
fn owned_tray(h: &OwnedHandle, sid: &str) -> Result<()> {
    regular_single_file(h)?;
    let mut owner = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            h.raw(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _allocation = LocalAllocation(sd);
    check(
        !owner.is_null() && sid_string(owner)? == sid,
        "wrong tray artifact owner",
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrayUpgradeJournal {
    old_sha256: Option<String>,
    old_identity: Option<String>,
    new_sha256: String,
    launch_sha256: String,
    pair_fingerprint: String,
}

fn tray_identity(h: &OwnedHandle) -> anyhow::Result<String> {
    let id = identity(h)?;
    let mut digest = Sha256::new();
    digest.update(id.volume.to_le_bytes());
    digest.update(id.identifier);
    Ok(format!("{:x}", digest.finalize()))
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

/// An actual private record held with no-write/no-delete sharing. A journal
/// record also has DELETE access for identity-bound completion.
pub struct InstallRecord {
    name: &'static str,
    file: OwnedHandle,
    id: FileIdInfo,
    bytes: Vec<u8>,
}
impl InstallRecord {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct InstalledExecutable {
    file: OwnedHandle,
    id: FileIdInfo,
    digest: String,
}
impl InstalledExecutable {
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Keeps the verified executing installed file open through the foreground
/// device lifetime. No-write/no-delete sharing blocks path substitution.
#[must_use = "retain the installed executable guard through the device lifecycle"]
pub struct BoundInstalledExecutable {
    _file: OwnedHandle,
}

/// Exclusive synchronous NTFS byte-range lock on a separately opened,
/// exact private launch record. The one-byte range lies beyond the bounded
/// launch contents; acquisition does not alter bytes, size, ACL or mtime.
/// Closing this owned handle releases the lock, including process exit.
#[must_use = "keep the pairing lock through receipt publication or runtime"]
pub struct DormantPairLock {
    launch: InstallRecord,
    prefix_id: FileIdInfo,
}

pub struct WindowsInstallPrefix {
    chain: DirectoryChain,
    authorized: Option<DirectoryChain>,
    // A dormant receipt holds cwd identity, never an authorized root.
    _working_anchor: Option<DirectoryChain>,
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
            _working_anchor: None,
            root: Some(root),
            prefix,
            sid,
        })
    }

    /// Resolve a local non-reparse working anchor using the same native
    /// directory-chain walk as the restricted installer.
    pub fn dormant_anchor_path(cwd: &Path) -> anyhow::Result<PathBuf> {
        let anchor = authorized_chain(cwd)?;
        Ok(PathBuf::from(final_path(anchor.last(), 0)?))
    }

    /// Fresh dormant installation only. Confirm the actual SID and native
    /// no-reparse working-directory identity before creating a private
    /// prefix. The anchor may contain the prefix; it is not a capability
    /// root, and this object cannot open a Store via lock_state.
    pub fn create_dormant(
        prefix: &Path,
        cwd: &Path,
        relay_origin: &str,
        receipt: &crate::local_policy::os_user::OsUserReceiptV3,
    ) -> anyhow::Result<Self> {
        use crate::local_policy::os_user::{LegacyScope, OsUserSubject};
        let sid = current_user_sid()?;
        let working_anchor = authorized_chain(cwd)?;
        let canonical = PathBuf::from(final_path(working_anchor.last(), 0)?);
        ensure!(canonical == cwd, "OS-user working directory changed");
        receipt.validate_launch(
            3,
            &OsUserSubject::windows_sid(&sid)?,
            &canonical,
            relay_origin,
            LegacyScope::default(),
        )?;
        let chain = prefix_chain(prefix, &sid, None, true)
            .context("installation prefix must not already exist")?;
        let prefix = PathBuf::from(final_path(chain.last(), 0)?);
        Ok(Self {
            chain,
            authorized: None,
            _working_anchor: Some(working_anchor),
            root: None,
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
            _working_anchor: None,
            root: None,
            prefix,
            sid,
        })
    }

    /// Bind the stored or explicitly supplied authorized root, before state
    /// lock, executable publication or deletion.
    pub fn bind_root(&mut self, root: &Path) -> anyhow::Result<()> {
        ensure!(
            self._working_anchor.is_none(),
            "dormant installation has no authorized root"
        );
        let authorized = authorized_chain(root)?;
        ensure!(
            !overlap(&self.chain.ids, &authorized.ids),
            "installation directory and authorized root must not overlap"
        );
        self.root = Some(PathBuf::from(final_path(authorized.last(), 0)?));
        self.authorized = Some(authorized);
        Ok(())
    }

    /// Open-existing prefix receives a local-only working anchor, not a root
    /// capability. Revalidate actual SID and held native directory identity.
    pub fn bind_dormant_anchor(
        &mut self,
        cwd: &Path,
        relay_origin: &str,
        receipt: &crate::local_policy::os_user::OsUserReceiptV3,
    ) -> anyhow::Result<()> {
        use crate::local_policy::os_user::{LegacyScope, OsUserSubject};
        ensure!(
            self.root.is_none() && self.authorized.is_none() && self._working_anchor.is_none(),
            "installation must not already contain a root capability"
        );
        ensure!(
            current_user_sid()? == self.sid,
            "local consent subject changed"
        );
        let anchor = authorized_chain(cwd)?;
        let canonical = PathBuf::from(final_path(anchor.last(), 0)?);
        ensure!(canonical == cwd, "OS-user working directory changed");
        receipt.validate_launch(
            3,
            &OsUserSubject::windows_sid(&self.sid)?,
            &canonical,
            relay_origin,
            LegacyScope::default(),
        )?;
        self._working_anchor = Some(anchor);
        Ok(())
    }

    pub fn lock_dormant_pair(
        &self,
        verify: bool,
        held_launch: &InstallRecord,
    ) -> anyhow::Result<DormantPairLock> {
        self.lock_dormant_operation(verify, held_launch, false)
    }

    /// Uses the exact existing v3 runtime byte-range lock. An upgrade
    /// alone may inspect an interrupted journal, never start the runtime.
    pub fn lock_dormant_upgrade(
        &self,
        held_launch: &InstallRecord,
    ) -> anyhow::Result<DormantPairLock> {
        self.lock_dormant_operation(true, held_launch, true)
    }

    fn lock_dormant_operation(
        &self,
        verify: bool,
        held_launch: &InstallRecord,
        upgrade: bool,
    ) -> anyhow::Result<DormantPairLock> {
        if upgrade {
            self.ensure_dormant_upgrade_state()?;
        } else {
            self.ensure_dormant_pair_state(verify)?;
        }
        ensure!(
            held_launch.name == CONFIG,
            "dormant lock requires the held launch record"
        );
        private(&held_launch.file, &self.sid, false, true)?;
        ensure!(
            identity(&held_launch.file)? == held_launch.id,
            "held launch identity changed"
        );
        // Open the same exact named record, not a new file or a path alias.
        // record() already enforces no-follow, private owner ACL, a bounded
        // regular file and SHARE_READ (no write/delete) on a synchronous
        // NT handle. The original record remains held by the caller.
        let launch = self.launch_record()?;
        ensure!(
            launch.id == held_launch.id && launch.bytes == held_launch.bytes,
            "dormant launch changed before lock"
        );
        let mut range = Overlapped {
            offset: MAX_CONFIG as u32 + 1,
            ..Overlapped::default()
        };
        win(unsafe {
            LockFileEx(
                launch.file.raw(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut range,
            )
        })
        .context("another process is pairing this dormant installation")?;
        // This guard owns the locked handle. Any subsequent validation
        // failure drops it without creating/removing an on-disk artifact.
        let guard = DormantPairLock {
            launch,
            prefix_id: identity(self.parent())?,
        };
        if upgrade {
            self.ensure_dormant_upgrade_state()?;
        } else {
            self.ensure_dormant_pair_state(verify)?;
        }
        let named = self.launch_record()?;
        ensure!(
            named.id == guard.launch.id && named.bytes == guard.launch.bytes,
            "dormant launch changed after lock"
        );
        Ok(guard)
    }

    pub fn ensure_fresh_dormant_pair(&self) -> anyhow::Result<()> {
        self.ensure_dormant_pair_state(false)
    }

    pub fn ensure_dormant_pair_state(&self, verify: bool) -> anyhow::Result<()> {
        ensure!(
            self._working_anchor.is_some() && self.root.is_none() && self.authorized.is_none(),
            "dormant pairing requires a verified local working anchor"
        );
        // Never ignore an old-style named lock (including delete-pending,
        // inaccessible or reparse entries). New and old executable
        // generations cannot silently bypass one another's coordination.
        ensure!(
            self.absent(OS_USER_PAIR_LOCK)
                .context("old dormant pairing lock cannot be verified absent")?,
            "old dormant pairing lock exists; operation refused"
        );
        for name in [STATE, JOURNAL] {
            ensure!(
                self.absent(name)?,
                "fresh dormant pairing requires no existing pair record, state, or upgrade"
            );
        }
        ensure!(
            self.absent(OS_USER_PAIR)? != verify,
            "fresh dormant pairing requires no existing pair record, state, or upgrade"
        );
        Ok(())
    }

    fn ensure_dormant_upgrade_state(&self) -> anyhow::Result<()> {
        ensure!(
            self._working_anchor.is_some() && self.root.is_none() && self.authorized.is_none(),
            "OS-user upgrade requires a verified local working anchor"
        );
        ensure!(
            self.absent(OS_USER_PAIR_LOCK)
                .context("old dormant pairing lock cannot be verified absent")?,
            "old dormant pairing lock exists; operation refused"
        );
        ensure!(self.absent(STATE)?, "OS-user upgrade refuses legacy state");
        ensure!(
            !self.absent(OS_USER_PAIR)?,
            "OS-user upgrade requires an existing paired receipt"
        );
        Ok(())
    }

    /// A private existing pair record can be held during an upgrade journal.
    /// Other lifecycle operations still refuse any journal.
    pub fn dormant_upgrade_pair_record(&self) -> anyhow::Result<InstallRecord> {
        self.ensure_dormant_upgrade_state()?;
        self.record(OS_USER_PAIR, 8192, false)?
            .context("missing private dormant pairing record")
    }

    /// Bind both exact held receipt bytes and native NTFS volume/file ID to
    /// a recovery journal. No bearer bytes or file ID are printed.
    pub fn dormant_upgrade_pair_fingerprint(&self, held: &InstallRecord) -> anyhow::Result<String> {
        self.ensure_dormant_upgrade_state()?;
        ensure!(
            held.name == OS_USER_PAIR,
            "upgrade requires the exact held pairing receipt"
        );
        private(&held.file, &self.sid, false, true)?;
        ensure!(
            identity(&held.file)? == held.id,
            "held pairing receipt identity changed"
        );
        let named = self.dormant_upgrade_pair_record()?;
        ensure!(
            named.id == held.id && named.bytes == held.bytes,
            "pairing receipt changed during OS-user upgrade"
        );
        let mut digest = Sha256::new();
        digest.update(held.id.volume.to_le_bytes());
        digest.update(held.id.identifier);
        digest.update(&held.bytes);
        Ok(format!("{:x}", digest.finalize()))
    }

    /// Read-only exact presence check; safe while an existing runtime holds
    /// its launch range lock. Never grants access or creates a record.
    pub fn dormant_pair_present(&self) -> anyhow::Result<bool> {
        let present = !self.absent(OS_USER_PAIR)?;
        self.ensure_dormant_pair_state(present)?;
        Ok(present)
    }

    pub fn dormant_pair_logout_record(&self) -> anyhow::Result<InstallRecord> {
        self.ensure_dormant_pair_state(true)?;
        self.record(OS_USER_PAIR, 8192, true)?
            .context("missing private dormant pairing record")
    }

    fn check_pair_operation_lock(&self, lock: &DormantPairLock) -> anyhow::Result<()> {
        ensure!(
            identity(self.parent())? == lock.prefix_id,
            "dormant pairing lock mismatch"
        );
        let named = self.launch_record()?;
        ensure!(
            named.id == lock.launch.id && named.bytes == lock.launch.bytes,
            "dormant locked launch changed"
        );
        Ok(())
    }

    /// The caller holds the exact stopped launch lock and a verified server
    /// revocation receipt. Rename only the held private credential to a
    /// unique same-prefix backup, without replacement or changing its ACL.
    pub fn archive_revoked_dormant_pair(
        &self,
        lock: &DormantPairLock,
        held: InstallRecord,
    ) -> anyhow::Result<()> {
        self.ensure_dormant_pair_state(true)?;
        self.check_pair_operation_lock(lock)?;
        ensure!(
            held.name == OS_USER_PAIR && identity(&held.file)? == held.id,
            "held revoked pairing identity changed"
        );
        let named = relative_file(
            self.parent(),
            OS_USER_PAIR,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        ensure!(
            identity(&named)? == held.id && read_bytes(&named, 8192)? == held.bytes,
            "revoked pairing receipt changed before local archive"
        );
        drop(named);
        let backup = format!(".revoked-pair-{}.bak", uuid::Uuid::new_v4());
        rename_relative(&held.file, &backup, false)
            .context("verified revoked credential could not be archived")?;
        let moved = relative_file(
            self.parent(),
            &backup,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        ensure!(
            identity(&moved)? == held.id && read_bytes(&moved, 8192)? == held.bytes,
            "revoked credential archive verification failed"
        );
        drop(moved);
        drop(held);
        self.ensure_fresh_dormant_pair()?;
        Ok(())
    }

    /// Only called after exact remote revoked status and a new owner-approved
    /// pairing. Old receipt remains unchanged if negotiation fails or is
    /// cancelled. Native atomic replacement is limited to this fixed leaf.
    pub fn replace_revoked_dormant_pair(
        &self,
        lock: &DormantPairLock,
        held: InstallRecord,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        self.ensure_dormant_pair_state(true)?;
        self.check_pair_operation_lock(lock)?;
        self.recheck_dormant_pair(&held)?;
        ensure!(
            held.name == OS_USER_PAIR && identity(&held.file)? == held.id && bytes.len() <= 8192,
            "invalid replacement pairing receipt"
        );
        let id = self.stage(OS_USER_PAIR, false, Some(held.file), |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, 8192)? == bytes,
                "pairing receipt copy changed"
            );
            Ok(())
        })?;
        let final_record = self.dormant_pair_record()?;
        ensure!(
            final_record.id == id && final_record.bytes == bytes,
            "replacement pairing receipt identity changed"
        );
        Ok(())
    }

    pub fn dormant_pair_record(&self) -> anyhow::Result<InstallRecord> {
        self.ensure_dormant_pair_state(true)?;
        self.record(OS_USER_PAIR, 8192, false)?
            .context("missing private dormant pairing record")
    }

    pub fn recheck_dormant_pair(&self, held: &InstallRecord) -> anyhow::Result<()> {
        let named = self.dormant_pair_record()?;
        ensure!(
            named.id == held.id && named.bytes == held.bytes,
            "dormant pairing record changed during negotiation"
        );
        Ok(())
    }

    pub fn publish_dormant_pair(&self, lock: &DormantPairLock, bytes: &[u8]) -> anyhow::Result<()> {
        self.ensure_fresh_dormant_pair()?;
        ensure!(
            identity(self.parent())? == lock.prefix_id,
            "dormant pairing lock mismatch"
        );
        let named = self.launch_record()?;
        ensure!(
            named.id == lock.launch.id && named.bytes == lock.launch.bytes,
            "dormant locked launch changed before publication"
        );
        ensure!(
            bytes.len() <= 8192,
            "OS-user pairing receipt exceeds size bound"
        );
        self.publish(OS_USER_PAIR, false, |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, 8192)? == bytes,
                "pairing receipt copy changed"
            );
            Ok(())
        })
    }

    pub fn path(&self) -> &Path {
        &self.prefix
    }

    pub fn owner_sid(&self) -> &str {
        &self.sid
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
            "interrupted upgrade: retry upgrade with the same verified artifact before other lifecycle operations"
        );
        Ok(())
    }

    pub fn binary_absent(&self) -> anyhow::Result<bool> {
        self.absent(BINARY)
    }

    fn stage(
        &self,
        name: &str,
        executable: bool,
        mut old: Option<OwnedHandle>,
        write: impl FnOnce(&OwnedHandle) -> anyhow::Result<()>,
    ) -> anyhow::Result<FileIdInfo> {
        // A pre-v0.3.3 updater could leave an obsolete agent backup with
        // the token/default ACL. Only before a new transaction exists may
        // its exact name be replaced by freshly verified private bytes.
        // Never tighten, execute, or restore that obsolete file.
        let stale_backup = name == "agent.exe.bak" && self.absent("update-journal.json")?;
        let expected = if let Some(old) = &old {
            if stale_backup {
                legacy_upgrade_acl(old, &self.sid, true)?;
            } else if matches!(name, TRAY | UPDATE_BOOT_HELPER) {
                owned_tray(old, &self.sid)?;
            } else if executable {
                private_executable(old, &self.sid)?;
            } else {
                private(old, &self.sid, false, true)?;
            }
            Some(identity(old)?)
        } else {
            ensure!(
                self.absent(name)?,
                "installation destination already exists"
            );
            None
        };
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
        let result = (|| -> anyhow::Result<FileIdInfo> {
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
            if let Some(expected) = expected {
                // Reopen the exact destination while the original verified
                // no-write/no-delete handle is still held. Basic native rename
                // requires closing these destination handles before replacement.
                let named_old = if stale_backup {
                    ensure!(
                        self.absent("update-journal.json")?,
                        "stale backup replacement refuses a pending update"
                    );
                    let h = relative_raw(
                        self.parent(),
                        OsStr::new(name),
                        GENERIC_READ | READ_CONTROL,
                        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                        false,
                        None,
                    )?;
                    legacy_upgrade_acl(&h, &self.sid, true)?;
                    h
                } else if matches!(name, TRAY | UPDATE_BOOT_HELPER) {
                    let h = relative_raw(
                        self.parent(),
                        OsStr::new(name),
                        GENERIC_READ | READ_CONTROL,
                        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                        false,
                        None,
                    )?;
                    owned_tray(&h, &self.sid)?;
                    h
                } else if executable {
                    open_executable(
                        self.parent(),
                        name,
                        &self.sid,
                        GENERIC_READ,
                        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                    )?
                } else {
                    relative_file(
                        self.parent(),
                        name,
                        &self.sid,
                        GENERIC_READ,
                        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                        false,
                    )?
                };
                ensure!(
                    identity(&named_old)? == expected && expected.volume == id.volume,
                    "installation destination identity or volume changed"
                );
                drop(named_old);
                drop(old.take());
            }
            // Without an expected old file, never overwrite a concurrently
            // appearing destination. Existing replacement uses no force flags.
            rename_relative(&temp, name, expected.is_some())
                .context("verified installation destination cannot be published")?;
            Ok(id)
        })();
        if result.is_err() {
            let _ = dispose(&temp);
        }
        result
    }

    fn publish(
        &self,
        name: &str,
        executable: bool,
        write: impl FnOnce(&OwnedHandle) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        self.stage(name, executable, None, write).map(|_| ())
    }

    /// Publish only exact self-update artifacts using the same native owner-only
    /// DACL and relative identity checks as the normal installer. The updater
    /// independently verifies all signed and rollback digests before calling.
    pub(crate) fn publish_update_bytes(&self, name: &str, bytes: &[u8]) -> anyhow::Result<()> {
        let executable = match name {
            "agent.exe" | "agent.exe.bak" | "agent.exe.new" | "agent-tray.exe"
            | "agent-tray.exe.bak" | "agent-tray.exe.new" => true,
            "launch.json"
            | "launch.json.bak"
            | "update-journal.json"
            | "update-state.json"
            | "update-result.json"
            | "windows-os-user-boot-task.ps1"
            | "windows-os-user-boot-task.ps1.bak"
            | "windows-os-user-boot-task.ps1.new" => false,
            _ => anyhow::bail!("unexpected self-update artifact"),
        };
        ensure!(
            bytes.len() as u64 <= MAX_BINARY,
            "update artifact exceeds size bound"
        );
        let old = match relative_raw(
            self.parent(),
            OsStr::new(name),
            GENERIC_READ | READ_CONTROL,
            SHARE_READ,
            false,
            None,
        ) {
            Ok(h) => Some(h),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        self.stage(name, executable, old, |temp| {
            write_bytes(temp, bytes)?;
            let expected = format!("{:x}", Sha256::digest(bytes));
            ensure!(
                hash_copy(temp, None)? == expected,
                "update artifact copy changed"
            );
            Ok(())
        })?;
        Ok(())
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

    fn record(
        &self,
        name: &'static str,
        limit: usize,
        delete: bool,
    ) -> anyhow::Result<Option<InstallRecord>> {
        let access = GENERIC_READ | if delete { DELETE_ACCESS } else { 0 };
        let file = match relative_file(self.parent(), name, &self.sid, access, SHARE_READ, false) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let id = identity(&file)?;
        let bytes = read_bytes(&file, limit)?;
        Ok(Some(InstallRecord {
            name,
            file,
            id,
            bytes,
        }))
    }

    /// The opt-in stopped legacy repair holds the exact current file without
    /// sharing write/delete. It is never called by the normal runtime.
    pub fn legacy_upgrade_launch_record(&self) -> anyhow::Result<InstallRecord> {
        let file = relative_raw(
            self.parent(),
            OsStr::new(CONFIG),
            GENERIC_READ | READ_CONTROL | LEGACY_WRITE_DAC,
            SHARE_READ,
            false,
            None,
        )?;
        legacy_upgrade_acl(&file, &self.sid, false)?;
        let id = identity(&file)?;
        let bytes = read_bytes(&file, MAX_CONFIG)?;
        Ok(InstallRecord {
            name: CONFIG,
            file,
            id,
            bytes,
        })
    }

    /// Invoked only after the caller validates the exact canonical receipt
    /// and private paired credential, plus both digests from the installer.
    /// No bytes, owner, prefix, credentials or startup entries are changed.
    pub fn tighten_legacy_upgrade_acls(
        &self,
        launch: &InstallRecord,
        pair: &InstallRecord,
        expected_image: &str,
        expected_tray: Option<&str>,
    ) -> anyhow::Result<()> {
        self.ensure_dormant_upgrade_state()?;
        self.ensure_idle()?;
        ensure!(
            self.absent(TRAY_JOURNAL)? && self.absent("update-journal.json")?,
            "legacy ACL repair refuses a pending update journal"
        );
        ensure!(
            launch.name == CONFIG && identity(&launch.file)? == launch.id,
            "legacy launch identity changed"
        );
        let mut range = Overlapped {
            offset: MAX_CONFIG as u32 + 1,
            ..Overlapped::default()
        };
        win(unsafe {
            LockFileEx(
                launch.file.raw(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut range,
            )
        })
        .context("legacy ACL repair requires a stopped device")?;
        // The caller drops this held launch handle after repair, releasing the
        // exact runtime lock. A concurrent owner may not swap/write these
        // held files; no path-based ACL setters are used.
        let fingerprint = self.dormant_upgrade_pair_fingerprint(pair)?;
        let binary = relative_raw(
            self.parent(),
            OsStr::new(BINARY),
            GENERIC_READ | READ_CONTROL | LEGACY_WRITE_DAC,
            SHARE_READ,
            false,
            None,
        )?;
        let launch_needs_repair = legacy_upgrade_acl(&launch.file, &self.sid, false)?;
        let binary_needs_repair = legacy_upgrade_acl(&binary, &self.sid, true)?;
        let tray = if let Some(expected) = expected_tray {
            let tray = relative_raw(
                self.parent(),
                OsStr::new(TRAY),
                GENERIC_READ | READ_CONTROL | LEGACY_WRITE_DAC,
                SHARE_READ,
                false,
                None,
            )?;
            let needs_repair = legacy_upgrade_acl(&tray, &self.sid, true)?;
            ensure!(
                hash_copy(&tray, None)? == expected,
                "legacy tray differs from the confirmed artifact"
            );
            let id = identity(&tray)?;
            Some((tray, needs_repair, id, expected))
        } else {
            ensure!(
                self.absent(TRAY)?,
                "legacy tray exists but no exact digest was confirmed"
            );
            None
        };
        let binary_id = identity(&binary)?;
        ensure!(
            image_name()? != final_path(&binary, 2)? && hash_copy(&binary, None)? == expected_image,
            "legacy executable differs from the confirmed stopped artifact"
        );
        ensure!(
            read_bytes(&launch.file, MAX_CONFIG)? == launch.bytes,
            "legacy launch changed while held"
        );
        ensure!(
            self.dormant_upgrade_pair_fingerprint(pair)? == fingerprint,
            "legacy pairing changed before ACL repair"
        );
        self.ensure_idle()?;
        ensure!(
            self.absent(TRAY_JOURNAL)? && self.absent("update-journal.json")?,
            "legacy ACL repair refuses a pending update journal"
        );
        // All validation precedes the first write. A failure while tightening
        // the second file leaves only a safer ACL on the first; no content
        // or authority is altered and the exact repair remains retryable.
        if binary_needs_repair {
            tighten_legacy_upgrade_acl(&binary, &self.sid, true)?;
        }
        if let Some((tray, true, _, _)) = &tray {
            tighten_legacy_upgrade_acl(tray, &self.sid, true)?;
        }
        if launch_needs_repair {
            tighten_legacy_upgrade_acl(&launch.file, &self.sid, false)?;
        }
        if let Some((tray, _, id, expected)) = &tray {
            private_executable(tray, &self.sid)?;
            ensure!(
                identity(tray)? == *id && hash_copy(tray, None)? == *expected,
                "legacy tray identity or bytes changed"
            );
        }
        private_executable(&binary, &self.sid)?;
        private(&launch.file, &self.sid, false, true)?;
        ensure!(
            identity(&binary)? == binary_id
                && hash_copy(&binary, None)? == expected_image
                && identity(&launch.file)? == launch.id
                && read_bytes(&launch.file, MAX_CONFIG)? == launch.bytes
                && self.dormant_upgrade_pair_fingerprint(pair)? == fingerprint,
            "legacy ACL repair changed verified file or pairing identity"
        );
        Ok(())
    }

    pub fn launch_record(&self) -> anyhow::Result<InstallRecord> {
        self.record(CONFIG, MAX_CONFIG, false)?
            .context("missing private launch configuration")
    }

    /// Bounded local UI diagnostic only. Owner-private, held-prefix relative,
    /// no credential, path, command, or raw error may be supplied.
    pub fn write_tray_status(&self, stage: u8, state: u8) -> anyhow::Result<()> {
        fn marker(stage: u8, state: u8) -> anyhow::Result<Vec<u8>> {
            ensure!(
                (10..=19).contains(&stage) && state <= 5,
                "invalid tray status phase"
            );
            Ok(format!("AIC_TRAY_STATUS_V1\nstage={stage:02}\nstate={state}\n").into_bytes())
        }
        let bytes = marker(stage, state)?;
        let old = self.record(TRAY_STATUS, 64, true)?;
        if let Some(old) = &old {
            let text =
                std::str::from_utf8(&old.bytes).context("unrecognized existing tray status")?;
            let mut lines = text.lines();
            ensure!(
                lines.next() == Some("AIC_TRAY_STATUS_V1"),
                "unrecognized existing tray status"
            );
            let old_stage: u8 = lines
                .next()
                .and_then(|v| v.strip_prefix("stage="))
                .context("invalid existing tray phase")?
                .parse()?;
            let old_state: u8 = lines
                .next()
                .and_then(|v| v.strip_prefix("state="))
                .context("invalid existing tray state")?
                .parse()?;
            ensure!(
                marker(old_stage, old_state)? == old.bytes,
                "unrecognized existing tray status"
            );
            if old.bytes == bytes {
                return Ok(());
            }
        }
        self.stage(TRAY_STATUS, false, old.map(|record| record.file), |temp| {
            write_bytes(temp, &bytes)?;
            ensure!(read_bytes(temp, 64)? == bytes, "tray status copy changed");
            Ok(())
        })?;
        Ok(())
    }

    /// Local UI preference only, independent of launch and credential.
    /// The same private held-file validation used for installation records
    /// rejects links, wrong ownership/ACL and unknown/malformed values.
    pub fn read_installer_locale(&self) -> anyhow::Result<Option<&'static str>> {
        let Some(record) = self.record("tray-locale.txt", 3, true)? else {
            return Ok(None);
        };
        Ok(Some(match record.bytes() {
            b"zh\n" => "zh",
            b"en\n" => "en",
            _ => anyhow::bail!("invalid local installer locale"),
        }))
    }

    fn shared_space_record_limit(name: &str) -> anyhow::Result<usize> {
        match name {
            "shared-space-pending.json" | "shared-space-decision.json" => Ok(16 * 1024),
            "shared-space-receipts.json" | "shared-space-withdrawals.json" => Ok(8 * 1024 * 1024),
            _ => anyhow::bail!("invalid shared-space record name"),
        }
    }

    /// Owner-private byte-range lock, held on a fixed relative file that
    /// cannot be renamed/deleted by another cooperating mailbox operation.
    pub(crate) fn with_shared_space_mailbox_lock<T>(
        &self,
        operation: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        const NAME: &str = ".shared-space-mailbox.lock";
        let access = GENERIC_READ | GENERIC_WRITE;
        let share = SHARE_READ | SHARE_WRITE;
        let handle = match maybe_file(self.parent(), NAME, &self.sid, access, share)? {
            Some(handle) => handle,
            None => match relative_file(self.parent(), NAME, &self.sid, access, share, true) {
                Ok(handle) => handle,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    relative_file(self.parent(), NAME, &self.sid, access, share, false)?
                }
                Err(error) => return Err(error.into()),
            },
        };
        Self::held_shared_space_mailbox_lock(handle, operation)
    }

    fn held_shared_space_mailbox_lock<T>(
        handle: OwnedHandle,
        operation: impl FnOnce() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        let started = std::time::Instant::now();
        loop {
            match lock(&handle) {
                Ok(()) => break,
                Err(error)
                    if matches!(error.raw_os_error(), Some(32 | 33))
                        && started.elapsed() < std::time::Duration::from_secs(1) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error.into()),
            }
        }
        ensure!(
            read_bytes(&handle, 0)?.is_empty(),
            "invalid shared-space mailbox lock"
        );
        let result = operation();
        ensure!(
            read_bytes(&handle, 0)?.is_empty(),
            "invalid shared-space mailbox lock"
        );
        result
        // Closing handle releases the byte-range lock.
    }

    /// Take an existing private mailbox lock if present; a fresh installation
    /// must not acquire a persistent record just to advertise a capability.
    pub(crate) fn read_shared_space_mailbox<T>(
        &self,
        operation: impl Fn() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        const NAME: &str = ".shared-space-mailbox.lock";
        let access = GENERIC_READ | GENERIC_WRITE;
        let share = SHARE_READ | SHARE_WRITE;
        let existing = || maybe_file(self.parent(), NAME, &self.sid, access, share);
        if let Some(handle) = existing()? {
            return Self::held_shared_space_mailbox_lock(handle, operation);
        }
        let value = operation()?;
        if let Some(handle) = existing()? {
            return Self::held_shared_space_mailbox_lock(handle, operation);
        }
        Ok(value)
    }

    pub(crate) fn read_shared_space_record(
        &self,
        name: &'static str,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let limit = Self::shared_space_record_limit(name)?;
        Ok(self.record(name, limit, false)?.map(|r| r.bytes().to_vec()))
    }

    pub(crate) fn write_shared_space_record(
        &self,
        name: &'static str,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        let limit = Self::shared_space_record_limit(name)?;
        ensure!(
            bytes.len() <= limit,
            "shared-space record exceeds size bound"
        );
        let old = self.record(name, limit, true)?;
        self.stage(name, false, old.map(|r| r.file), |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, limit)? == bytes,
                "shared-space staged bytes changed"
            );
            Ok(())
        })?;
        ensure!(
            self.read_shared_space_record(name)?.as_deref() == Some(bytes),
            "shared-space record not saved"
        );
        Ok(())
    }

    pub fn read_web_update_consent(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let record = self.record(crate::agent_state::WEB_UPDATE_CONSENT_FILE, 68, false)?;
        Ok(record.map(|r| r.bytes().to_vec()))
    }

    pub fn write_web_update_consent(&self, bytes: &[u8]) -> anyhow::Result<()> {
        let name = crate::agent_state::WEB_UPDATE_CONSENT_FILE;
        let old = self.record(name, 68, true)?;
        if old.as_ref().is_some_and(|r| r.bytes() == bytes) {
            return Ok(());
        }
        self.stage(name, false, old.map(|r| r.file), |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, 68)? == bytes,
                "web update permission copy changed"
            );
            Ok(())
        })?;
        ensure!(
            self.read_web_update_consent()?.as_deref() == Some(bytes),
            "web update permission not saved"
        );
        Ok(())
    }

    pub fn write_installer_locale(&self, locale: &str) -> anyhow::Result<()> {
        let bytes: &[u8] = match locale {
            "zh" => b"zh\n",
            "en" => b"en\n",
            _ => anyhow::bail!("unsupported local installer locale"),
        };
        let old = self.record("tray-locale.txt", 3, true)?;
        if let Some(record) = &old {
            ensure!(
                matches!(record.bytes(), b"zh\n" | b"en\n"),
                "invalid existing local installer locale"
            );
            if record.bytes() == bytes {
                return Ok(());
            }
        }
        self.stage(
            "tray-locale.txt",
            false,
            old.map(|record| record.file),
            |temp| {
                write_bytes(temp, bytes)?;
                ensure!(
                    read_bytes(temp, 3)? == bytes,
                    "local installer locale copy changed"
                );
                Ok(())
            },
        )?;
        Ok(())
    }

    fn tray_record(&self) -> anyhow::Result<Option<OwnedHandle>> {
        match relative_raw(
            self.parent(),
            OsStr::new(TRAY),
            GENERIC_READ | READ_CONTROL,
            SHARE_READ,
            false,
            None,
        ) {
            Ok(h) => {
                owned_tray(&h, &self.sid)?;
                Ok(Some(h))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Stopped, locally authorized, fixed-leaf tray publication. Caller
    /// retains the native launch lock and the held exact installed image,
    /// launch and pair receipts through this operation.
    pub fn upgrade_tray(
        &self,
        source_path: &Path,
        expected: Option<&str>,
        target: &str,
        lock: &DormantPairLock,
        launch: &InstallRecord,
        pair: &InstallRecord,
    ) -> anyhow::Result<()> {
        ensure!(
            identity(self.parent())? == lock.prefix_id
                && launch.id == lock.launch.id
                && launch.bytes == lock.launch.bytes,
            "wrong tray upgrade launch lock"
        );
        self.ensure_dormant_pair_state(true)?;
        let pair_fingerprint = self.dormant_upgrade_pair_fingerprint(pair)?;
        let launch_sha256 = format!("{:x}", Sha256::digest(&launch.bytes));
        let (drive, mut names) = local_path(source_path)?;
        let leaf = names.pop().context("missing tray source leaf")?;
        let chain = walk(drive, &names)?;
        ensure!(
            !chain.ids.starts_with(&self.chain.ids),
            "tray source must be outside installation"
        );
        let source = relative_raw(
            chain.last(),
            leaf,
            GENERIC_READ | READ_CONTROL,
            SHARE_READ,
            false,
            None,
        )?;
        owned_tray(&source, &self.sid)?;
        ensure!(
            hash_copy(&source, None)? == target,
            "tray source checksum mismatch"
        );
        let old = self.tray_record()?;
        let observed = old.as_ref().map(|h| hash_copy(h, None)).transpose()?;
        ensure!(
            observed.as_deref() == expected,
            "installed tray changed since confirmation"
        );
        let old_identity = old.as_ref().map(tray_identity).transpose()?;
        let (journal, held) = if let Some(held) = self.record(TRAY_JOURNAL, 4096, true)? {
            let journal: TrayUpgradeJournal = serde_json::from_slice(held.bytes())?;
            let valid_digest = |s: &str| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            };
            ensure!(
                serde_json::to_vec(&journal)? == held.bytes()
                    && journal.old_sha256.as_deref().is_none_or(valid_digest)
                    && journal.old_identity.as_deref().is_none_or(valid_digest)
                    && journal.new_sha256 == target
                    && journal.launch_sha256 == launch_sha256
                    && journal.pair_fingerprint == pair_fingerprint
                    && journal.old_sha256.is_some() == journal.old_identity.is_some()
                    && journal.old_sha256.as_deref() != Some(target),
                "interrupted tray upgrade requires same artifact and receipts"
            );
            (journal, held)
        } else {
            if observed.as_deref() == Some(target) {
                private_executable(old.as_ref().context("missing tray")?, &self.sid)?;
                return Ok(());
            }
            let journal = TrayUpgradeJournal {
                old_sha256: observed.clone(),
                old_identity: old_identity.clone(),
                new_sha256: target.to_owned(),
                launch_sha256,
                pair_fingerprint: pair_fingerprint.clone(),
            };
            let bytes = serde_json::to_vec(&journal)?;
            let id = self.stage(TRAY_JOURNAL, false, None, |temp| {
                write_bytes(temp, &bytes)?;
                ensure!(
                    read_bytes(temp, 4096)? == bytes,
                    "tray journal copy changed"
                );
                Ok(())
            })?;
            let held = self
                .record(TRAY_JOURNAL, 4096, true)?
                .context("missing tray journal")?;
            ensure!(
                held.id == id && held.bytes == bytes,
                "tray journal publication changed"
            );
            (journal, held)
        };
        let final_id = if observed.as_deref() == Some(target) {
            let h = old.as_ref().context("missing upgraded tray")?;
            private_executable(h, &self.sid)?;
            identity(h)?
        } else {
            ensure!(
                journal.old_sha256 == observed && journal.old_identity == old_identity,
                "unexpected installed tray during recovery"
            );
            self.stage(TRAY, true, old, |temp| {
                ensure!(
                    hash_copy(&source, Some(temp))? == target && hash_copy(temp, None)? == target,
                    "tray copy checksum mismatch"
                );
                Ok(())
            })?
        };
        let final_file = self.tray_record()?.context("missing upgraded tray")?;
        private_executable(&final_file, &self.sid)?;
        ensure!(
            identity(&final_file)? == final_id
                && hash_copy(&final_file, None)? == target
                && self.dormant_upgrade_pair_fingerprint(pair)? == pair_fingerprint,
            "final tray or pairing receipt changed"
        );
        let named = relative_file(
            self.parent(),
            TRAY_JOURNAL,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        ensure!(
            identity(&named)? == held.id && identity(&held.file)? == held.id,
            "tray journal identity changed"
        );
        drop(named);
        dispose(&held.file)?;
        drop(held);
        ensure!(
            self.absent(TRAY_JOURNAL)?,
            "tray journal removal not visible"
        );
        Ok(())
    }

    pub fn journal_record(&self) -> anyhow::Result<Option<InstallRecord>> {
        self.record(JOURNAL, MAX_CONFIG + 1024, true)
    }

    pub fn publish_journal(&self, bytes: &[u8]) -> anyhow::Result<InstallRecord> {
        ensure!(
            bytes.len() <= MAX_CONFIG + 1024,
            "upgrade journal exceeds size bound"
        );
        let id = self.stage(JOURNAL, false, None, |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, MAX_CONFIG + 1024)? == bytes,
                "upgrade journal copy changed"
            );
            Ok(())
        })?;
        let journal = self
            .journal_record()?
            .context("published upgrade journal missing")?;
        ensure!(
            journal.id == id && journal.bytes == bytes,
            "published upgrade journal identity changed"
        );
        Ok(journal)
    }

    pub fn installed_executable(&self) -> anyhow::Result<InstalledExecutable> {
        let file = open_executable(self.parent(), BINARY, &self.sid, GENERIC_READ, SHARE_READ)?;
        ensure!(
            image_name()? != final_path(&file, 2)?,
            "cannot upgrade the running installed executable; stop device and invoke a separate artifact"
        );
        let id = identity(&file)?;
        let digest = hash_copy(&file, None)?;
        Ok(InstalledExecutable { file, id, digest })
    }

    /// Verify the artifact for a print-only definition without treating
    /// an invocation from the installed executable as an active device.
    pub fn verify_service_executable(
        &self,
        digest: &str,
    ) -> anyhow::Result<BoundInstalledExecutable> {
        let file = open_executable(self.parent(), BINARY, &self.sid, GENERIC_READ, SHARE_READ)?;
        let id = identity(&file)?;
        ensure!(
            hash_copy(&file, None)? == digest,
            "installed executable checksum mismatch"
        );
        private_executable(&file, &self.sid)?;
        let named = open_executable(
            self.parent(),
            BINARY,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        )?;
        ensure!(
            identity(&named)? == id && identity(&file)? == id,
            "installed executable identity changed while verifying"
        );
        drop(named);
        Ok(BoundInstalledExecutable { _file: file })
    }

    pub fn bind_running_executable(
        &self,
        digest: &str,
    ) -> anyhow::Result<BoundInstalledExecutable> {
        let before = image_name()?;
        let file = open_executable(self.parent(), BINARY, &self.sid, GENERIC_READ, SHARE_READ)?;
        let held_name = final_path(&file, 2)?;
        ensure!(
            before == held_name && image_name()? == held_name,
            "remote must be invoked using the actual installed executable"
        );
        let id = identity(&file)?;
        ensure!(
            hash_copy(&file, None)? == digest,
            "installed executable checksum mismatch"
        );
        // Repeat the actual mapped-name and native file identity checks with
        // the no-write/no-delete handle retained. The name is not treated as
        // an authoritative kernel image-section identity on its own.
        private_executable(&file, &self.sid)?;
        let named = open_executable(
            self.parent(),
            BINARY,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        )?;
        ensure!(
            identity(&named)? == id
                && identity(&file)? == id
                && final_path(&file, 2)? == held_name
                && image_name()? == held_name,
            "installed executable identity changed while verifying"
        );
        drop(named);
        Ok(BoundInstalledExecutable { _file: file })
    }

    /// Recheck the exact native mapped name and held no-write/no-delete
    /// executable identity before each runtime admission. The initial
    /// bind_running_executable performed the full artifact hash.
    pub fn recheck_bound_executable(&self, held: &BoundInstalledExecutable) -> anyhow::Result<()> {
        let file = &held._file;
        private_executable(file, &self.sid)?;
        let path = final_path(file, 2)?;
        let named = open_executable(
            self.parent(),
            BINARY,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        )?;
        ensure!(
            image_name()? == path
                && final_path(file, 2)? == path
                && identity(&named)? == identity(file)?,
            "installed executable identity changed during runtime"
        );
        Ok(())
    }

    pub fn replace_binary(
        &self,
        old: InstalledExecutable,
        source: &MappedArtifact,
        digest: &str,
    ) -> anyhow::Result<()> {
        ensure!(
            identity(&old.file)? == old.id,
            "verified executable identity changed"
        );
        let id = self.stage(BINARY, true, Some(old.file), |temp| {
            source.copy_to(temp, digest)?;
            ensure!(
                hash_copy(temp, None)? == digest,
                "executable copy checksum mismatch"
            );
            Ok(())
        })?;
        let installed = self.installed_executable()?;
        ensure!(
            installed.id == id && installed.digest == digest,
            "published upgraded executable identity or checksum changed"
        );
        Ok(())
    }

    pub fn replace_launch(&self, old: InstallRecord, bytes: &[u8]) -> anyhow::Result<()> {
        ensure!(
            old.name == CONFIG && identity(&old.file)? == old.id,
            "verified launch configuration identity changed"
        );
        ensure!(bytes.len() <= MAX_CONFIG, "launch configuration too large");
        let id = self.stage(CONFIG, false, Some(old.file), |temp| {
            write_bytes(temp, bytes)?;
            ensure!(
                read_bytes(temp, MAX_CONFIG)? == bytes,
                "launch configuration copy changed"
            );
            Ok(())
        })?;
        let config = self.launch_record()?;
        ensure!(
            config.id == id && config.bytes == bytes,
            "published launch configuration identity changed"
        );
        Ok(())
    }

    pub fn finish_journal(&self, receipt: InstallRecord) -> anyhow::Result<()> {
        ensure!(
            receipt.name == JOURNAL && identity(&receipt.file)? == receipt.id,
            "upgrade journal identity changed"
        );
        let named = relative_file(
            self.parent(),
            JOURNAL,
            &self.sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        ensure!(
            identity(&named)? == receipt.id,
            "upgrade journal name identity changed"
        );
        drop(named);
        dispose(&receipt.file)?;
        drop(receipt);
        ensure!(
            self.absent(JOURNAL)?,
            "upgrade journal removal not yet visible"
        );
        // File contents were flushed and atomic rename/disposition visibility
        // verified. No power-loss metadata durability is claimed.
        Ok(())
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

#[cfg(test)]
mod stale_web_backup_tests {
    use super::*;

    fn legacy_backup(prefix: &WindowsInstallPrefix, full_owner: bool) {
        let sd = descriptor(&prefix.sid, full_owner, false).unwrap();
        let file = relative_raw(
            prefix.parent(),
            OsStr::new("agent.exe.bak"),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            SHARE_READ,
            false,
            Some(&sd),
        )
        .unwrap();
        write_bytes(&file, b"obsolete backup").unwrap();
        assert!(private_executable(&file, &prefix.sid).is_err());
        assert_eq!(
            legacy_upgrade_acl(&file, &prefix.sid, true).is_ok(),
            full_owner
        );
    }

    #[test]
    fn obsolete_backup_replaced_only_before_transaction_and_with_known_acl() {
        let path = std::env::temp_dir().join(format!("aic-stale-backup-{}", uuid::Uuid::new_v4()));
        let root = path.with_extension("working");
        std::fs::create_dir(&root).unwrap();
        {
            let prefix = WindowsInstallPrefix::create(&path, &root).unwrap();
            legacy_backup(&prefix, true);
            prefix
                .publish_update_bytes("agent.exe.bak", b"verified current image")
                .unwrap();
            let file = open_executable(
                prefix.parent(),
                "agent.exe.bak",
                &prefix.sid,
                GENERIC_READ,
                SHARE_READ,
            )
            .unwrap();
            assert_eq!(read_bytes(&file, 128).unwrap(), b"verified current image");
            drop(file);
            std::fs::remove_file(path.join("agent.exe.bak")).unwrap();
            legacy_backup(&prefix, true);
            prefix
                .publish_update_bytes("update-journal.json", b"pending")
                .unwrap();
            assert!(
                prefix
                    .publish_update_bytes("agent.exe.bak", b"replacement")
                    .is_err()
            );
            assert_eq!(
                std::fs::read(path.join("agent.exe.bak")).unwrap(),
                b"obsolete backup"
            );
            std::fs::remove_file(path.join("update-journal.json")).unwrap();
            std::fs::remove_file(path.join("agent.exe.bak")).unwrap();
            legacy_backup(&prefix, false);
            assert!(
                prefix
                    .publish_update_bytes("agent.exe.bak", b"replacement")
                    .is_err()
            );
            assert_eq!(
                std::fs::read(path.join("agent.exe.bak")).unwrap(),
                b"obsolete backup"
            );
        }
        std::fs::remove_dir_all(&path).unwrap();
        std::fs::remove_dir(&root).unwrap();
    }
}
