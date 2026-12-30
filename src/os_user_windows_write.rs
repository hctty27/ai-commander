//! Full-current-account Windows EXISTING ordinary-file write only.
//! Never changes security descriptors or replaces a path. The original
//! bounded bytes are kept in memory for synchronous error rollback. This is
//! not crash-atomic, and rollback does not restore timestamps (power loss /
//! process death / rollback I/O failure may
//! leave a partial file); callers must not claim the legacy staged guarantee.
use super::{
    ByHandleInfo, DIRECTORY, FileId, GetFileInformationByHandle, OsUserPathContext,
    OsUserPathIntent, Pin, READONLY, REPARSE, ResolvedOsUserPath, SHARE_READ, file_id,
};
use crate::os_user_path::TextWriteFailure;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::c_void,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::io::{AsRawHandle, RawHandle},
    ptr,
};

const FILE_READ_DATA: u32 = 1;
const FILE_WRITE_DATA: u32 = 2;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 1;
const GROUP_SECURITY_INFORMATION: u32 = 2;
const DACL_SECURITY_INFORMATION: u32 = 4;
const SE_DACL_PRESENT: u16 = 4;
const SE_SELF_RELATIVE: u16 = 0x8000;
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
const MAX_SD_BYTES: usize = 65_535;
const MAX_TEXT_BYTES: usize = 10 * 1024 * 1024;
const ORDINARY_ATTRIBUTES: u32 = 0x20 | 0x80; // archive or normal only

#[repr(C)]
#[derive(Default)]
struct AclSizeInformation {
    ace_count: u32,
    bytes_in_use: u32,
    bytes_free: u32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(
        handle: RawHandle,
        object_type: u32,
        flags: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn IsValidSecurityDescriptor(sd: *const c_void) -> i32;
    fn IsValidSid(sid: *const c_void) -> i32;
    fn GetLengthSid(sid: *const c_void) -> u32;
    fn IsValidAcl(acl: *const c_void) -> i32;
    fn GetAclInformation(acl: *const c_void, info: *mut c_void, len: u32, class: u32) -> i32;
    fn GetSecurityDescriptorControl(
        sd: *const c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}
struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0) };
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct SecuritySnapshot {
    owner: Vec<u8>,
    group: Vec<u8>,
    dacl: Vec<u8>,
    control: u16,
    revision: u32,
}
fn snapshot_sid(sid: *const c_void) -> Result<Vec<u8>> {
    ensure!(
        !sid.is_null() && unsafe { IsValidSid(sid) } != 0,
        "complete valid source SID required"
    );
    let len = unsafe { GetLengthSid(sid) } as usize;
    ensure!(len > 0 && len <= MAX_SD_BYTES, "invalid source SID length");
    // GetSecurityInfo owns the complete descriptor until the enclosing snapshot ends.
    Ok(unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), len) }.to_vec())
}
fn security_snapshot(file: &File) -> Result<SecuritySnapshot> {
    let mut owner = ptr::null_mut();
    let mut group = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _allocation = LocalAllocation(sd);
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc as i32).into());
    }
    ensure!(
        !sd.is_null()
            && !dacl.is_null()
            && unsafe { IsValidSecurityDescriptor(sd) } != 0
            && unsafe { IsValidAcl(dacl) } != 0,
        "complete source owner/group/DACL descriptor required"
    );
    let mut control = 0u16;
    let mut revision = 0u32;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(control & SE_DACL_PRESENT != 0, "source DACL not present");
    let mut info = AclSizeInformation::default();
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut AclSizeInformation).cast(),
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    let len = info.bytes_in_use as usize;
    ensure!(
        len >= 8 && len <= MAX_SD_BYTES,
        "source DACL size out of bounds"
    );
    Ok(SecuritySnapshot {
        owner: snapshot_sid(owner)?,
        group: snapshot_sid(group)?,
        dacl: unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), len) }.to_vec(),
        control: control & !SE_SELF_RELATIVE,
        revision,
    })
}
fn ordinary(pin: &Pin) -> Result<(u32, FileId)> {
    let mut info = ByHandleInfo::default();
    if unsafe { GetFileInformationByHandle(pin.file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!(
        info.attributes & (DIRECTORY | REPARSE | READONLY) == 0
            && info.attributes & !ORDINARY_ATTRIBUTES == 0
            && info.links == 1,
        "OS-user existing text requires ordinary writable single-link file"
    );
    Ok((info.attributes, file_id(pin.file.as_raw_handle())?))
}
fn read_bounded(file: &mut File, limit: usize) -> Result<Vec<u8>> {
    let len = file.metadata()?.len();
    ensure!(len <= limit as u64, "existing text file exceeds bound");
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::with_capacity(len as usize + 1);
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit && bytes.len() as u64 == len,
        "existing text changed or exceeds bound"
    );
    Ok(bytes)
}
fn shared_prefix(before: &[u8], after: &[u8]) -> usize {
    let len = before.len().min(after.len());
    let (before, after) = (&before[..len], &after[..len]);
    let blocks = before
        .chunks(4096)
        .zip(after.chunks(4096))
        .take_while(|(a, b)| a == b)
        .map(|(a, _)| a.len())
        .sum::<usize>();
    blocks
        + before[blocks..]
            .iter()
            .zip(&after[blocks..])
            .take_while(|(a, b)| a == b)
            .count()
}

#[test]
fn windows_write_common_prefix_includes_partial_block() {
    let before = vec![b'x'; 8193];
    let mut after = before.clone();
    after.push(b'!');
    assert_eq!(shared_prefix(&before, &after), before.len());
    assert_eq!(shared_prefix(&after, &before), before.len());
    after[8192] = b'y';
    assert_eq!(shared_prefix(&before, &after), 8192);
    assert_eq!(shared_prefix(b"", b"x"), 0);
}

fn write_exact(
    file: &mut File,
    bytes: &[u8],
    unchanged: usize,
    truncate: bool,
    after_write: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Never truncate before all intended replacement bytes are written.
    let profile_t0=std::time::Instant::now();
    file.seek(SeekFrom::Start(unchanged as u64))?;
    file.write_all(&bytes[unchanged..])?;
    after_write()?;
    let profile_write=profile_t0.elapsed().as_micros();
    let profile_t1=std::time::Instant::now();
    // An append/extension writes the new EOF itself; avoid a redundant
    // SetEndOfFile and metadata flush. Recovery always sets exact length.
    if truncate {
        file.set_len(bytes.len() as u64)?;
    }
    let profile_truncate=profile_t1.elapsed().as_micros();
    let profile_t2=std::time::Instant::now();
    file.sync_all()?;
    eprintln!("AIC_WRITE_PROFILE native write={} truncate={} flush={}",profile_write,profile_truncate,profile_t2.elapsed().as_micros());
    Ok(())
}

pub(crate) struct WindowsOsUserTextOrigin<'a> {
    context: &'a OsUserPathContext,
    target: &'a ResolvedOsUserPath,
    pin: Pin,
    attrs: u32,
    id: FileId,
    security: SecuritySnapshot,
    original: Vec<u8>,
}

impl OsUserPathContext {
    pub(crate) fn open_existing_text<'a>(
        &'a self,
        target: &'a ResolvedOsUserPath,
        limit: usize,
    ) -> Result<WindowsOsUserTextOrigin<'a>> {
        ensure!(
            limit <= MAX_TEXT_BYTES,
            "OS-user ordinary text limit exceeds bound"
        );
        ensure!(
            matches!(target.guard.intent, OsUserPathIntent::Target),
            "existing write requires target resolution"
        );
        let profile_t0=std::time::Instant::now();
        self.revalidate(target)?;
        let profile_first=profile_t0.elapsed().as_micros();
        let profile_t1=std::time::Instant::now();
        let expected = target
            .guard
            .expected_leaf
            .context("existing text target missing")?;
        // Existing actual ACL must grant only the rights needed. No DELETE,
        // WRITE_OWNER, WRITE_DAC, or generic-write permission is requested.
        // Read sharing only excludes concurrent ordinary writers/renames.
        let mut pin = Pin::open_with_share(
            &target.effective,
            FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            SHARE_READ,
        )?;
        let (attrs, id) = ordinary(&pin)?;
        ensure!(id == expected, "existing text target identity changed");
        let security = security_snapshot(&pin.file)?;
        let original = read_bounded(&mut pin.file, limit)?;
        let profile_open=profile_t1.elapsed().as_micros();
        let profile_t2=std::time::Instant::now();
        self.revalidate(target)?;
        ensure!(
            ordinary(&pin)? == (attrs, id) && security_snapshot(&pin.file)? == security,
            "existing text descriptor or identity changed"
        );
        eprintln!("AIC_WRITE_PROFILE open validate={} native_read={} final_validate={}",profile_first,profile_open,profile_t2.elapsed().as_micros());
        Ok(WindowsOsUserTextOrigin {
            context: self,
            target,
            pin,
            attrs,
            id,
            security,
            original,
        })
    }
    pub(crate) fn write_existing(
        &self,
        target: &ResolvedOsUserPath,
        expected: &[u8],
        replacement: &[u8],
        limit: usize,
    ) -> Result<()> {
        let origin = self.open_existing_text(target, limit)?;
        ensure!(
            origin.original == expected,
            "existing text bytes changed before write"
        );
        origin.publish(replacement, limit)
    }
}
impl WindowsOsUserTextOrigin<'_> {
    pub(crate) fn sample(&self, limit: usize) -> Result<Vec<u8>> {
        Ok(self.original[..self.original.len().min(limit)].to_vec())
    }
    pub(crate) fn bytes(&self, limit: usize) -> Result<Vec<u8>> {
        ensure!(self.original.len() <= limit, "text exceeds bound");
        Ok(self.original.clone())
    }
    pub(crate) fn text(&self, limit: usize) -> Result<String> {
        Ok(String::from_utf8(self.bytes(limit)?)?)
    }
    pub(crate) fn len(&self) -> u64 {
        self.original.len() as u64
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.original.is_empty()
    }
    fn check_identity_descriptor(&self) -> Result<()> {
        self.context.revalidate_write(self.target)?;
        ensure!(
            ordinary(&self.pin)?.1 == self.id
                && security_snapshot(&self.pin.file)? == self.security,
            "held text owner/group/DACL or identity changed"
        );
        Ok(())
    }
    fn verify_content(&mut self, bytes: &[u8], limit: usize) -> Result<()> {
        ensure!(
            read_bounded(&mut self.pin.file, limit)? == bytes,
            "held text readback mismatch"
        );
        // Recheck descriptor first, then the exact original path and identity.
        // Unlike creation, this is the same retained native file: its
        // original guard includes the complete parent/leaf proof.
        ensure!(
            ordinary(&self.pin)?.1 == self.id
                && security_snapshot(&self.pin.file)? == self.security,
            "held text owner/group/DACL or identity changed"
        );
        self.verify_existing_postcondition()
    }
    fn verify_existing_postcondition(&self) -> Result<()> {
        // Preserve the full protected-identity snapshot at the write boundary.
        self.context.revalidate_parent(self.target)?;
        #[cfg(test)]
        if crate::os_user_path::FAIL_WRITE_POSTCHECKS.get() != 0 {
            crate::os_user_path::FAIL_WRITE_POSTCHECKS
                .set(crate::os_user_path::FAIL_WRITE_POSTCHECKS.get() - 1);
            anyhow::bail!("injected final write check failure");
        }
        self.context.revalidate_write(self.target)?;
        ensure!(
            self.target
                .parent
                .metadata(&self.target.relative)?
                .is_file(),
            "write postcondition failed"
        );
        Ok(())
    }
    pub(crate) fn publish(self, bytes: &[u8], limit: usize) -> Result<()> {
        self.publish_checked(bytes, limit, || Ok(()))
    }
    fn publish_checked(
        mut self,
        bytes: &[u8],
        limit: usize,
        after_write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        ensure!(
            limit <= MAX_TEXT_BYTES && bytes.len() <= limit && self.original.len() <= limit,
            "text exceeds write bound"
        );
        let profile_t0=std::time::Instant::now();
        if self.target.guard.is_direct_read() {
            self.context.revalidate_parent(self.target)?;
        }
        let profile_parent=profile_t0.elapsed().as_micros();
        let profile_t1=std::time::Instant::now();
        self.check_identity_descriptor()?;
        ensure!(
            ordinary(&self.pin)?.0 == self.attrs,
            "held ordinary file attributes changed before write"
        );
        let profile_security=profile_t1.elapsed().as_micros();
        let profile_t2=std::time::Instant::now();
        ensure!(
            read_bounded(&mut self.pin.file, limit)? == self.original,
            "existing text bytes changed before mutation"
        );
        if bytes == self.original {
            return self.verify_existing_postcondition();
        }
        // Only skip bytes verified on the exclusive writer; recovery always restores the full snapshot.
        let unchanged = shared_prefix(&self.original, bytes);
        let truncate = bytes.len() < self.original.len();
        let profile_copy=profile_t2.elapsed().as_micros();
        let operation=if unchanged==self.original.len() && bytes.len()>self.original.len() {"append"} else if bytes.len()<self.original.len()/10 {"rewrite"} else {"edit"};
        let profile_t3=std::time::Instant::now();
        let result = write_exact(&mut self.pin.file, bytes, unchanged, truncate, after_write);
        let profile_io=profile_t3.elapsed().as_micros();
        let profile_t4=std::time::Instant::now();
        let result=result.and_then(|_| self.verify_content(bytes, limit));
        eprintln!("AIC_WRITE_PROFILE publish kind={} parent={} security={} snapshot_prefix={} io={} post={}",operation,profile_parent,profile_security,profile_copy,profile_io,profile_t4.elapsed().as_micros());
        if let Err(primary) = result {
            // A synchronous failure may have changed some data. Restore
            // exact original bytes on the SAME still-held file. Never
            // chmod/chown/replace/rename a path as a rollback.
            let original = std::mem::take(&mut self.original);
            let rollback = write_exact(&mut self.pin.file, &original, 0, true, || Ok(()))
                .and_then(|_| self.verify_content(&original, limit));
            return Err(match rollback {
                Ok(()) => primary.context(TextWriteFailure::RolledBack),
                Err(rollback) => primary
                    .context(format!("original-byte rollback could not be verified ({rollback:#}); original error"))
                    .context(TextWriteFailure::Indeterminate),
            });
        }
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn publish_injected_for_probe(self, bytes: &[u8], limit: usize) -> Result<()> {
        self.publish_checked(bytes, limit, || {
            anyhow::bail!("synthetic failure after write before final length")
        })
    }
}
