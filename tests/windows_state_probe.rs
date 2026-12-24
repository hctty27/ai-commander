// Standalone Windows state primitive probe. Synthetic fixtures only; not linked
// into the agent. Build on native Windows using rustc --edition=2024.
#![cfg(windows)]
use std::{
    ffi::{OsStr, c_void},
    fs, io,
    os::windows::{ffi::OsStrExt, fs::symlink_file},
    path::{Path, PathBuf},
    process::Command,
    ptr,
    time::{SystemTime, UNIX_EPOCH},
};

type Handle = *mut c_void;
type Result<T> = io::Result<T>;
const INVALID: Handle = -1isize as Handle;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const ERROR_LOCK_VIOLATION: i32 = 33;
const READ_CONTROL: u32 = 0x0002_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SHARE_READ: u32 = 1;
const SHARE_WRITE: u32 = 2;
const SHARE_DELETE: u32 = 4;
const CREATE_NEW: u32 = 1;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_TYPE_DISK: u32 = 1;
const FILE_ID_INFO_CLASS: u32 = 18;
const SE_FILE_OBJECT: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 4;
const SE_DACL_PRESENT: u16 = 0x0004;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const LOCKFILE_FAIL_IMMEDIATELY: u32 = 1;
const LOCKFILE_EXCLUSIVE_LOCK: u32 = 2;
// SDDL FR|FW|SD (file generic read/write + DELETE; no execute).
const OWNER_FILE_ACCESS: u32 = 0x0013_019f;
const OWNER_DIRECTORY_ACCESS: u32 = 0x001f_01ff;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}
#[repr(C)]
#[derive(Default)]
struct FileTime {
    low: u32,
    high: u32,
}
#[repr(C)]
#[derive(Default)]
struct ByHandleFileInformation {
    attributes: u32,
    creation: FileTime,
    access: FileTime,
    write: FileTime,
    volume: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}
#[repr(C)]
#[derive(Debug, Default, PartialEq, Eq)]
struct FileIdInfo {
    volume: u64,
    identifier: [u8; 16],
}
#[repr(C)]
#[derive(Default)]
struct AclSizeInformation {
    ace_count: u32,
    bytes_in_use: u32,
    bytes_free: u32,
}
#[repr(C)]
struct AccessAllowedAce {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
    mask: u32,
    sid_start: u32,
}
#[repr(C)]
#[derive(Default)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        attributes: *mut SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CreateDirectoryW(path: *const u16, attributes: *mut SecurityAttributes) -> i32;
    fn GetFileType(handle: Handle) -> u32;
    fn GetFileInformationByHandle(handle: Handle, info: *mut ByHandleFileInformation) -> i32;
    fn GetFileInformationByHandleEx(handle: Handle, kind: u32, info: *mut c_void, size: u32)
    -> i32;
    fn WriteFile(
        handle: Handle,
        data: *const c_void,
        count: u32,
        written: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
    fn FlushFileBuffers(handle: Handle) -> i32;
    fn LockFileEx(
        handle: Handle,
        flags: u32,
        reserved: u32,
        count_low: u32,
        count_high: u32,
        overlapped: *mut Overlapped,
    ) -> i32;
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        kind: u32,
        buffer: *mut c_void,
        length: u32,
        needed: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *const c_void, string: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        length: *mut u32,
    ) -> i32;
    fn GetSecurityInfo(
        handle: Handle,
        object_type: u32,
        information: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetSecurityDescriptorControl(
        descriptor: *const c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetAclInformation(
        acl: *const c_void,
        information: *mut c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn GetAce(acl: *const c_void, index: u32, ace: *mut *mut c_void) -> i32;
}
fn bad(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn check(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(bad(message)) }
}
fn win(ok: i32) -> Result<()> {
    if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
fn wide(value: &OsStr) -> Vec<u16> {
    let mut s: Vec<_> = value.encode_wide().collect();
    assert!(!s.contains(&0));
    s.push(0);
    s
}
struct OwnedHandle(Handle);
impl OwnedHandle {
    fn new(h: Handle) -> Result<Self> {
        if h == INVALID || h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(h))
        }
    }
}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
fn sid_string(sid: *const c_void) -> Result<String> {
    check(!sid.is_null(), "null SID")?;
    let mut raw = ptr::null_mut();
    win(unsafe { ConvertSidToStringSidW(sid, &mut raw) })?;
    let _alloc = LocalAllocation(raw.cast());
    let mut n = 0;
    while n < 256 && unsafe { *raw.add(n) } != 0 {
        n += 1;
    }
    check(n < 256, "SID string length")?;
    String::from_utf16(unsafe { std::slice::from_raw_parts(raw, n) })
        .map_err(|_| bad("invalid SID text"))
}
fn current_user_sid() -> Result<String> {
    let mut token = ptr::null_mut();
    win(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let token = OwnedHandle::new(token)?;
    let mut needed = 0;
    let first =
        unsafe { GetTokenInformation(token.0, TOKEN_USER_CLASS, ptr::null_mut(), 0, &mut needed) };
    check(
        first == 0
            && io::Error::last_os_error().raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER)
            && (std::mem::size_of::<usize>()..=4096).contains(&(needed as usize)),
        "token user size",
    )?;
    // TOKEN_USER begins with SID_AND_ATTRIBUTES.Sid; align backing storage
    // for a native pointer and keep it alive during SID conversion.
    let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
    win(unsafe {
        GetTokenInformation(
            token.0,
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    })?;
    let sid = unsafe { *buffer.as_ptr().cast::<*const c_void>() };
    sid_string(sid)
}
fn descriptor(sid: &str, directory: bool, protected: bool) -> Result<LocalAllocation> {
    // Only the calling token's user. No SYSTEM/Administrators/Everyone grants.
    // In the negative test, omit P (protected), not add a grant.
    let rights = if directory { "FA" } else { "FRFWSD" };
    let protect = if protected { "P" } else { "" };
    let sddl = wide(OsStr::new(&format!(
        "O:{sid}D:{protect}(A;;{rights};;;{sid})"
    )));
    let mut sd = ptr::null_mut();
    win(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    })?;
    Ok(LocalAllocation(sd))
}
fn attributes(sd: &LocalAllocation) -> SecurityAttributes {
    SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: sd.0,
        inherit: 0,
    }
}
fn create_directory(p: &Path, sid: &str) -> Result<()> {
    let sd = descriptor(sid, true, true)?;
    let mut sa = attributes(&sd);
    win(unsafe { CreateDirectoryW(wide(p.as_os_str()).as_ptr(), &mut sa) })
}
fn create_file(p: &Path, sid: &str, protected: bool) -> Result<OwnedHandle> {
    let sd = descriptor(sid, false, protected)?;
    let mut sa = attributes(&sd);
    OwnedHandle::new(unsafe {
        CreateFileW(
            wide(p.as_os_str()).as_ptr(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            &mut sa,
            CREATE_NEW,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    })
}
fn open(p: &Path, access: u32, share: u32, directory: bool) -> Result<OwnedHandle> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if directory {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
    OwnedHandle::new(unsafe {
        CreateFileW(
            wide(p.as_os_str()).as_ptr(),
            access,
            share,
            ptr::null_mut(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    })
}
fn info(h: &OwnedHandle) -> Result<ByHandleFileInformation> {
    check(
        unsafe { GetFileType(h.0) } == FILE_TYPE_DISK,
        "not a disk object",
    )?;
    let mut i = ByHandleFileInformation::default();
    win(unsafe { GetFileInformationByHandle(h.0, &mut i) })?;
    Ok(i)
}
fn identity(h: &OwnedHandle) -> Result<FileIdInfo> {
    let mut id = FileIdInfo::default();
    win(unsafe {
        GetFileInformationByHandleEx(
            h.0,
            FILE_ID_INFO_CLASS,
            (&mut id as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    })?;
    check(id.identifier != [0; 16], "empty file identifier")?;
    Ok(id)
}
fn verify_acl(h: &OwnedHandle, sid: &str, directory: bool) -> Result<()> {
    let mut owner = ptr::null_mut();
    let mut dacl = ptr::null_mut();
    let mut sd = ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            h.0,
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
    check(!dacl.is_null() && !sd.is_null(), "missing private DACL")?;
    check(sid_string(owner)? == sid, "wrong state owner")?;
    let mut control = 0;
    let mut revision = 0;
    win(unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) })?;
    check(
        control & (SE_DACL_PRESENT | SE_DACL_PROTECTED) == (SE_DACL_PRESENT | SE_DACL_PROTECTED),
        "state DACL must be present and protected",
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
    check(size.ace_count == 1, "state DACL is not owner-only")?;
    let mut raw_ace = ptr::null_mut();
    win(unsafe { GetAce(dacl, 0, &mut raw_ace) })?;
    check(!raw_ace.is_null(), "no owner ACE")?;
    let ace = unsafe { &*raw_ace.cast::<AccessAllowedAce>() };
    check(
        ace.ace_type == ACCESS_ALLOWED_ACE_TYPE
            && ace.ace_flags == 0
            && ace.ace_size as usize >= std::mem::size_of::<AccessAllowedAce>(),
        "invalid owner ACE",
    )?;
    check(
        sid_string(ptr::addr_of!(ace.sid_start).cast())? == sid,
        "non-owner access ACE",
    )?;
    let expected = if directory {
        OWNER_DIRECTORY_ACCESS
    } else {
        OWNER_FILE_ACCESS
    };
    check(ace.mask == expected, "unexpected owner access mask")?;
    Ok(())
}
fn private(h: &OwnedHandle, sid: &str, directory: bool, single_link: bool) -> Result<()> {
    let i = info(h)?;
    check(
        i.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "state reparse point refused",
    )?;
    check(
        (i.attributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory,
        "state object type mismatch",
    )?;
    if single_link {
        check(i.links == 1, "state credential hard link refused")?;
    }
    verify_acl(h, sid, directory)
}
fn write_marker(h: &OwnedHandle) -> Result<()> {
    let marker = b"synthetic fixture; not a credential";
    let mut written = 0;
    win(unsafe {
        WriteFile(
            h.0,
            marker.as_ptr().cast(),
            marker.len() as u32,
            &mut written,
            ptr::null_mut(),
        )
    })?;
    check(written as usize == marker.len(), "short write")?;
    win(unsafe { FlushFileBuffers(h.0) })
}
fn lock(h: &OwnedHandle) -> Result<()> {
    let mut ol = Overlapped::default();
    win(unsafe {
        LockFileEx(
            h.0,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut ol,
        )
    })
}
fn open_lock(p: &Path) -> Result<OwnedHandle> {
    open(
        p,
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
        SHARE_READ | SHARE_WRITE,
        false,
    )
}
fn child_check(p: &Path, expect_blocked: bool) -> Result<()> {
    let tmp = PathBuf::from(
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| bad("requires isolated runner temp"))?,
    );
    // This test helper accepts only our synthetic runner lock fixture.
    check(
        p.starts_with(&tmp)
            && p.file_name() == Some(OsStr::new("lock"))
            && p.parent()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str)
                .is_some_and(|n| n.starts_with("aic-state-probe-")),
        "not a synthetic fixture path",
    )?;
    let sid = current_user_sid()?;
    let h = open_lock(p)?;
    private(&h, &sid, false, true)?;
    let got = lock(&h);
    if expect_blocked {
        check(
            got.err().and_then(|e| e.raw_os_error()) == Some(ERROR_LOCK_VIOLATION),
            "second process lock was not denied",
        )
    } else {
        got
    }
}
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        // fs::remove_dir_all does not follow directory symlinks on Windows.
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn pass(label: &str) {
    println!("PASS {label}");
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).and_then(|a| a.to_str()) == Some("--lock-check") {
        check(args.len() == 4, "invalid synthetic lock check")?;
        let mode = args[3].to_str().ok_or_else(|| bad("invalid lock mode"))?;
        check(mode == "blocked" || mode == "free", "invalid lock mode")?;
        return child_check(Path::new(&args[2]), mode == "blocked");
    }
    check(args.len() == 1, "unexpected probe arguments")?;
    let tmp = PathBuf::from(
        std::env::var_os("RUNNER_TEMP").ok_or_else(|| bad("requires isolated runner temp"))?,
    );
    check(tmp.is_absolute(), "nonabsolute runner temp")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = tmp.join(format!("aic-state-probe-{}-{nonce}", std::process::id()));
    let sid = current_user_sid()?;
    create_directory(&root, &sid)?;
    let _cleanup = Cleanup(root.clone());
    {
        // Metadata-only handles do not necessarily participate in Win32
        // sharing checks. Hold directory list/read access, not only attributes.
        let directory = open(
            &root,
            GENERIC_READ | READ_CONTROL,
            SHARE_READ | SHARE_WRITE,
            true,
        )?;
        private(&directory, &sid, true, false)?;
        let dir_id = identity(&directory)?;
        pass(
            "atomically created private state directory has actual token user owner and protected owner-only DACL",
        );
        let moved = root.with_extension("moved");
        if fs::rename(&root, &moved).is_ok() {
            // Even on unexpected behavior, clean up only the synthetic fixture.
            fs::rename(&moved, &root)?;
            return Err(bad("held directory allowed rename"));
        }
        check(
            identity(&directory)? == dir_id && root.is_dir(),
            "state directory identity changed",
        )?;
        pass("held directory handle denies deletion sharing/rename");
        let p = root.join("marker.json");
        let file = create_file(&p, &sid, true)?;
        private(&file, &sid, false, true)?;
        write_marker(&file)?;
        pass(
            "atomically created file has exact owner-only read/write/delete ACL and no execute grant",
        );
        check(
            verify_acl(&file, "S-1-0-0", false).is_err(),
            "incorrect owner accepted",
        )?;
        pass("incorrect expected owner rejected without modifying ownership");
        check(
            create_file(&p, &sid, true).is_err(),
            "CREATE_NEW overwrote existing file",
        )?;
        pass("CREATE_NEW refuses an existing state file");
        let insecure_p = root.join("unprotected.json");
        let insecure = create_file(&insecure_p, &sid, false)?;
        check(
            verify_acl(&insecure, &sid, false).is_err(),
            "unprotected DACL accepted",
        )?;
        drop(insecure);
        pass("unprotected owner-only DACL refused without granting other principals");
        let other = open(
            &p,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        let original_id = identity(&file)?;
        check(
            identity(&other)? == original_id,
            "different IDs for same file",
        )?;
        pass("volume plus native 128-bit identifier stable across handles");
        let hard = root.join("hardlink.json");
        fs::hard_link(&p, &hard)?;
        let alias = open(
            &hard,
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        check(
            identity(&alias)? == original_id && info(&alias)?.links == 2,
            "hardlink identity mismatch",
        )?;
        check(
            private(&file, &sid, false, true).is_err()
                && private(&alias, &sid, false, true).is_err(),
            "hardlinked credential accepted",
        )?;
        drop(alias);
        fs::remove_file(&hard)?;
        private(&file, &sid, false, true)?;
        pass("hardlink aliases share identity and both are rejected while link count exceeds one");
        let old = root.join("old-marker.json");
        fs::rename(&p, &old)?;
        let replacement = create_file(&p, &sid, true)?;
        private(&replacement, &sid, false, true)?;
        check(
            identity(&replacement)? != original_id && identity(&other)? == original_id,
            "substituted state path not detected",
        )?;
        pass(
            "private replacement detected by native file identity even though owner and ACL match",
        );
        drop(replacement);
        drop(other);
        drop(file);
        let link = root.join("symlink.json");
        symlink_file(&old, &link)?;
        let link_h = open(
            &link,
            FILE_READ_ATTRIBUTES,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        check(
            info(&link_h)?.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                && private(&link_h, &sid, false, true).is_err(),
            "file symlink was followed or accepted",
        )?;
        drop(link_h);
        check(
            fs::read(&old)? == b"synthetic fixture; not a credential",
            "link target changed",
        )?;
        fs::remove_file(&link)?;
        pass("native no-follow file handle detects and rejects final symlink, target untouched");
        let target = root.join("directory-target");
        create_directory(&target, &sid)?;
        let junction = root.join("junction");
        let result = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()?;
        check(
            result.status.success(),
            "could not create synthetic directory junction",
        )?;
        let j = open(
            &junction,
            FILE_READ_ATTRIBUTES,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            true,
        )?;
        check(
            info(&j)?.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                && private(&j, &sid, true, false).is_err(),
            "directory junction followed or accepted",
        )?;
        drop(j);
        fs::remove_dir(&junction)?;
        check(target.is_dir(), "junction target changed")?;
        pass("native no-follow directory handle detects and rejects junction, target untouched");
        let lock_path = root.join("lock");
        drop(create_file(&lock_path, &sid, true)?);
        let held = open_lock(&lock_path)?;
        private(&held, &sid, false, true)?;
        lock(&held)?;
        let renamed_lock = root.join("renamed-lock");
        check(
            fs::rename(&lock_path, &renamed_lock).is_err(),
            "locked file rename allowed",
        )?;
        pass("lock file remains private and no-delete-sharing denies substitution");
        let exe = std::env::current_exe()?;
        let blocked = Command::new(&exe)
            .arg("--lock-check")
            .arg(&lock_path)
            .arg("blocked")
            .status()?;
        check(blocked.success(), "cross-process blocked-lock probe failed")?;
        pass("second process receives ERROR_LOCK_VIOLATION, nonblocking exclusive LockFileEx");
        drop(held);
        let free = Command::new(&exe)
            .arg("--lock-check")
            .arg(&lock_path)
            .arg("free")
            .status()?;
        check(free.success(), "cross-process lock release probe failed")?;
        pass("closing the first process handle allows a second process to take exclusive lock");
    }
    fs::remove_dir_all(&root)?;
    check(!root.exists(), "synthetic fixture cleanup failed")?;
    pass("all synthetic state removed");
    Ok(())
}
