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
        next_gate(&root, &directory, &sid)?;
    }
    fs::remove_dir_all(&root)?;
    check(!root.exists(), "synthetic fixture cleanup failed")?;
    pass("all synthetic state removed");
    Ok(())
}

// Next state gate: capability-relative, one-component operations. These call
// the documented user-mode NtCreateFile RootDirectory directly, and open
// final reparse points rather than following them. Never parse nested names
// in a single syscall, and never rely on the ambiguous OBJ_DONT_REPARSE flag.
const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_TRAVERSE: u32 = 0x20;
const SYNCHRONIZE: u32 = 0x0010_0000;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const NT_FILE_OPEN: u32 = 1;
const NT_FILE_CREATE: u32 = 2;
const NT_FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const NT_FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const NT_FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
const NT_FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const NT_FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const FILE_DISPOSITION_INFO_CLASS: u32 = 4;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}
#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: Handle,
    object_name: *mut UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_qos: *mut c_void,
}
#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}
#[repr(C)]
struct RenameInfo {
    replace_or_flags: u32,
    root_directory: Handle,
    file_name_length: u32,
    file_name: [u16; 1],
}
#[repr(C)]
struct DispositionInfo {
    delete_file: i32,
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateFile(
        file: *mut Handle,
        desired_access: u32,
        attributes: *mut ObjectAttributes,
        io_status: *mut IoStatusBlock,
        allocation_size: *mut i64,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        ea_buffer: *mut c_void,
        ea_length: u32,
    ) -> i32;
    fn NtSetInformationFile(
        file: Handle,
        io_status: *mut IoStatusBlock,
        information: *const c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetFileInformationByHandle(handle: Handle, kind: u32, info: *const c_void, size: u32)
    -> i32;
    fn SetFilePointerEx(handle: Handle, distance: i64, position: *mut i64, move_method: u32)
    -> i32;
    fn ReadFile(
        handle: Handle,
        data: *mut c_void,
        count: u32,
        read: *mut u32,
        overlapped: *mut Overlapped,
    ) -> i32;
}
fn component(name: &OsStr) -> Result<Vec<u16>> {
    let value: Vec<_> = name.encode_wide().collect();
    check(
        !value.is_empty()
            && value.len() <= 255
            && !value
                .iter()
                .any(|v| *v < 32 || matches!(*v, 34 | 42 | 47 | 58 | 60 | 62 | 63 | 92 | 124)),
        "not a simple relative state component",
    )?;
    check(
        value
            .last()
            .is_some_and(|v| *v != b'.' as u16 && *v != b' ' as u16),
        "ambiguous trailing dot or space",
    )?;
    // DOS device aliases are not accepted as state names, even when the NT
    // relative namespace could treat one as a literal file.
    let upper = String::from_utf16(&value)
        .map_err(|_| bad("invalid UTF-16 component"))?
        .to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("").trim_end_matches(' ');
    check(
        !matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            && !((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.chars().count() == 4
                && stem
                    .chars()
                    .last()
                    .is_some_and(|c| matches!(c, '1'..='9' | '¹' | '²' | '³'))),
        "reserved state component",
    )?;
    Ok(value)
}
fn relative_raw(
    parent: &OwnedHandle,
    name: &OsStr,
    access: u32,
    share: u32,
    directory: bool,
    create: Option<&LocalAllocation>,
) -> Result<OwnedHandle> {
    let mut storage = component(name)?;
    let mut string = UnicodeString {
        length: (storage.len() * 2) as u16,
        maximum_length: (storage.len() * 2) as u16,
        buffer: storage.as_mut_ptr(),
    };
    let mut oa = ObjectAttributes {
        length: std::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: parent.0,
        object_name: &mut string,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: create.map_or(ptr::null_mut(), |sd| sd.0),
        security_qos: ptr::null_mut(),
    };
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let mut handle = ptr::null_mut();
    let options = NT_FILE_SYNCHRONOUS_IO_NONALERT
        | NT_FILE_OPEN_REPARSE_POINT
        | if directory {
            NT_FILE_DIRECTORY_FILE
        } else {
            NT_FILE_NON_DIRECTORY_FILE
        };
    let rc = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &mut oa,
            &mut status,
            ptr::null_mut(),
            0,
            share,
            if create.is_some() {
                NT_FILE_CREATE
            } else {
                NT_FILE_OPEN
            },
            options,
            ptr::null_mut(),
            0,
        )
    };
    if rc < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(rc) } as i32,
        ));
    }
    OwnedHandle::new(handle)
}
fn relative_directory(
    parent: &OwnedHandle,
    name: &str,
    sid: &str,
    create: bool,
) -> Result<OwnedHandle> {
    let sd = if create {
        Some(descriptor(sid, true, true)?)
    } else {
        None
    };
    let h = relative_raw(
        parent,
        OsStr::new(name),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | FILE_TRAVERSE,
        SHARE_READ | SHARE_WRITE,
        true,
        sd.as_ref(),
    )?;
    private(&h, sid, true, false)?;
    Ok(h)
}
fn chain(root: &OwnedHandle, names: &[&str], sid: &str) -> Result<Vec<OwnedHandle>> {
    let mut held = Vec::new();
    for name in names {
        let parent = held.last().unwrap_or(root);
        let h = relative_directory(parent, name, sid, false)?;
        held.push(h);
    }
    Ok(held)
}
fn identities(chain: &[OwnedHandle]) -> Result<Vec<FileIdInfo>> {
    chain.iter().map(identity).collect()
}
fn overlapping(a: &[FileIdInfo], b: &[FileIdInfo]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn relative_file(
    parent: &OwnedHandle,
    name: &str,
    sid: &str,
    access: u32,
    share: u32,
    create: bool,
) -> Result<OwnedHandle> {
    let sd = if create {
        Some(descriptor(sid, false, true)?)
    } else {
        None
    };
    let h = relative_raw(
        parent,
        OsStr::new(name),
        access | READ_CONTROL,
        share,
        false,
        sd.as_ref(),
    )?;
    private(&h, sid, false, true)?;
    Ok(h)
}
fn read_bytes(h: &OwnedHandle) -> Result<Vec<u8>> {
    let i = info(h)?;
    let size = ((i.size_high as u64) << 32) | i.size_low as u64;
    check(size <= 4096, "synthetic state exceeds probe bound")?;
    win(unsafe { SetFilePointerEx(h.0, 0, ptr::null_mut(), 0) })?;
    let mut bytes = vec![0u8; size as usize];
    if bytes.is_empty() {
        return Ok(bytes);
    }
    let mut read = 0;
    win(unsafe {
        ReadFile(
            h.0,
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            &mut read,
            ptr::null_mut(),
        )
    })?;
    check(read as usize == bytes.len(), "short synthetic state read")?;
    Ok(bytes)
}
fn write_bytes(h: &OwnedHandle, marker: &[u8]) -> Result<()> {
    check(marker.len() <= 4096, "synthetic state exceeds probe bound")?;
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
    check(
        written as usize == marker.len(),
        "short synthetic state write",
    )?;
    win(unsafe { FlushFileBuffers(h.0) })
}
fn new_private_file(
    parent: &OwnedHandle,
    name: &str,
    sid: &str,
    bytes: &[u8],
) -> Result<OwnedHandle> {
    let f = relative_file(
        parent,
        name,
        sid,
        GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS,
        SHARE_READ,
        true,
    )?;
    write_bytes(&f, bytes)?;
    Ok(f)
}
fn read_relative(parent: &OwnedHandle, name: &str, sid: &str) -> Result<Vec<u8>> {
    let h = relative_file(
        parent,
        name,
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    read_bytes(&h)
}
fn same_volume(parent: &FileIdInfo, a: &FileIdInfo, b: &FileIdInfo) -> Result<()> {
    check(
        parent.volume == a.volume && a.volume == b.volume,
        "cross-volume replacement refused",
    )
}
fn rename_relative(source: &OwnedHandle, name: &str) -> Result<()> {
    let name = component(OsStr::new(name))?;
    let offset = std::mem::offset_of!(RenameInfo, file_name);
    let len = std::mem::size_of::<RenameInfo>() + name.len() * 2;
    // Use aligned storage; FILE_RENAME_INFO has a variable-length UTF-16 tail.
    let mut buf = vec![0usize; len.div_ceil(std::mem::size_of::<usize>())];
    let p = buf.as_mut_ptr().cast::<RenameInfo>();
    unsafe {
        ptr::addr_of_mut!((*p).replace_or_flags).write(1); // ReplaceIfExists only; no force/POSIX flags.
        // NT FileRenameInformation with a single new name and null RootDirectory
        // renames within the source directory. The verified source handle and
        // its held parent anchor establish the directory; no full path is used.
        ptr::addr_of_mut!((*p).root_directory).write(ptr::null_mut());
        ptr::addr_of_mut!((*p).file_name_length).write((name.len() * 2) as u32);
        ptr::copy_nonoverlapping(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(),
            name.len(),
        );
    }
    let mut io_status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let status = unsafe {
        NtSetInformationFile(
            source.0,
            &mut io_status,
            buf.as_ptr().cast(),
            len as u32,
            NT_FILE_RENAME_INFORMATION_CLASS,
        )
    };
    if status < 0 {
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ))
    } else {
        Ok(())
    }
}
fn replace_checked(
    parent: &OwnedHandle,
    temporary: &OwnedHandle,
    temp_id: &FileIdInfo,
    temp_name: &str,
    target: &str,
    expected_id: &FileIdInfo,
    sid: &str,
) -> Result<()> {
    private(temporary, sid, false, true)?;
    check(
        identity(temporary)? == *temp_id,
        "temporary identity changed",
    )?;
    // Prove the held temporary is still the exact child of the intended
    // directory. No-delete sharing on the held temp prevents moving it.
    let named_temp = relative_file(
        parent,
        temp_name,
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    check(
        identity(&named_temp)? == *temp_id,
        "temporary not under intended directory",
    )?;
    drop(named_temp);
    let destination = relative_file(
        parent,
        target,
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    let now = identity(&destination)?;
    check(now == *expected_id, "replacement target identity changed")?;
    same_volume(&identity(parent)?, temp_id, &now)?;
    // Basic FileRenameInformation may require the target handle to be closed. The
    // private directory/lock excludes other agents; arbitrary same-user
    // changes between this last check and the rename remain outside proof.
    drop(destination);
    rename_relative(temporary, target)
}
struct Receipt<'a> {
    relay: &'a str,
    device: &'a str,
    confirmed: bool,
}
const SYNTHETIC_RELAY: &str = "synthetic-test-relay";
const SYNTHETIC_DEVICE: &str = "synthetic-test-device";
fn delete_confirmed(
    parent: &OwnedHandle,
    name: &str,
    expected_id: &FileIdInfo,
    expected_bytes: &[u8],
    receipt: &Receipt<'_>,
    sid: &str,
) -> Result<()> {
    check(
        receipt.confirmed && receipt.relay == SYNTHETIC_RELAY && receipt.device == SYNTHETIC_DEVICE,
        "synthetic receipt does not match",
    )?;
    // Hold the actual file being verified, denying write and rename/delete sharing.
    // SetFileInformationByHandle marks that same object, not a later path.
    let file = relative_file(
        parent,
        name,
        sid,
        GENERIC_READ | DELETE_ACCESS,
        SHARE_READ,
        false,
    )?;
    check(
        identity(&file)? == *expected_id && read_bytes(&file)? == expected_bytes,
        "receipt target identity or content changed",
    )?;
    let info = DispositionInfo { delete_file: 1 };
    win(unsafe {
        SetFileInformationByHandle(
            file.0,
            FILE_DISPOSITION_INFO_CLASS,
            (&info as *const DispositionInfo).cast(),
            std::mem::size_of::<DispositionInfo>() as u32,
        )
    })?;
    drop(file);
    Ok(())
}
fn missing_relative(parent: &OwnedHandle, name: &str) -> bool {
    relative_raw(
        parent,
        OsStr::new(name),
        FILE_READ_ATTRIBUTES,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
        None,
    )
    .err()
    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}
fn next_gate(root: &Path, directory: &OwnedHandle, sid: &str) -> Result<()> {
    // The preceding proof's original root handle remains held without delete
    // sharing. Open an owner-readable/writable/traversable capability handle
    // and verify it still identifies exactly that root before relative calls.
    let anchor = open(
        root,
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | FILE_TRAVERSE,
        SHARE_READ | SHARE_WRITE,
        true,
    )?;
    private(&anchor, sid, true, false)?;
    check(
        identity(&anchor)? == identity(directory)?,
        "trusted root identity changed",
    )?;
    let gate = relative_directory(&anchor, "next-gate", sid, true)?;
    let gate_path = root.join("next-gate");
    let allowed = relative_directory(&gate, "Allowed", sid, true)?;
    let nested = relative_directory(&allowed, "Nested", sid, true)?;
    let state = relative_directory(&gate, "State", sid, true)?;
    check(
        identity(&gate)?.volume == identity(&allowed)?.volume
            && identity(&gate)?.volume == identity(&nested)?.volume
            && identity(&gate)?.volume == identity(&state)?.volume,
        "unexpected volume boundary",
    )?;
    pass(
        "native relative directory creation under held root preserves private owner ACL and same volume",
    );
    for invalid in [
        "",
        ".",
        "..",
        "Allowed\\Nested",
        "../marker",
        "C:\\outside",
        "file:stream",
        "tail.",
        "tail ",
        "NUL",
        "COM1.txt",
    ] {
        check(
            component(OsStr::new(invalid)).is_err(),
            "ambiguous state path component accepted",
        )?;
    }
    pass(
        "single-component relative names refuse traversal, separators, ADS, ambiguous dots/spaces and DOS aliases",
    );
    let a = chain(&gate, &["Allowed"], sid)?;
    let alias = chain(&gate, &["ALLOWED"], sid)?;
    let n = chain(&gate, &["Allowed", "Nested"], sid)?;
    let s = chain(&gate, &["State"], sid)?;
    let (a_ids, alias_ids, n_ids, s_ids) = (
        identities(&a)?,
        identities(&alias)?,
        identities(&n)?,
        identities(&s)?,
    );
    check(
        a_ids == alias_ids
            && overlapping(&a_ids, &alias_ids)
            && overlapping(&a_ids, &n_ids)
            && overlapping(&n_ids, &a_ids)
            && !overlapping(&a_ids, &s_ids),
        "native alias/ancestor overlap mismatch",
    )?;
    pass(
        "native directory identity chains detect case aliases and overlap in both directions, disjoint sibling allowed",
    );
    let junction = gate_path.join("Alias");
    let target = gate_path.join("Allowed");
    let mk = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&target)
        .output()?;
    check(
        mk.status.success(),
        "could not create private ancestor junction",
    )?;
    // Direct final component and ancestor path must both fail before touching
    // the junction target, even though the target is a valid private directory.
    check(
        relative_directory(&gate, "Alias", sid, false).is_err()
            && chain(&gate, &["Alias", "Nested"], sid).is_err(),
        "ancestor junction followed",
    )?;
    fs::remove_dir(&junction)?;
    check(
        identity(&allowed)? == a_ids[0],
        "junction target identity changed",
    )?;
    pass(
        "relative component walk refuses final and intermediate junction aliases, target untouched",
    );
    let moved = gate_path.join("Allowed-before");
    let original = gate_path.join("Allowed");
    if fs::rename(&original, &moved).is_ok() {
        fs::rename(&moved, &original)?;
        return Err(bad("held ancestor rename unexpectedly succeeded"));
    }
    check(
        identity(&allowed)? == a_ids[0] && identity(&nested)? == n_ids[1],
        "held ancestor changed",
    )?;
    pass("held ancestor list handles deny rename substitution while nested capability is active");
    drop(a);
    drop(alias);
    drop(n);
    drop(nested);
    drop(allowed);
    fs::rename(&original, &moved)?;
    let replaced = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&original)
        .arg(gate_path.join("State"))
        .output()?;
    check(
        replaced.status.success(),
        "could not simulate ancestor replacement",
    )?;
    check(
        chain(&gate, &["Allowed"], sid).is_err()
            && chain(&gate, &["Allowed", "Nested"], sid).is_err(),
        "substituted ancestor reparse followed",
    )?;
    fs::remove_dir(&original)?;
    fs::rename(&moved, &original)?;
    let repaired = chain(&gate, &["Allowed", "Nested"], sid)?;
    check(
        identities(&repaired)? == n_ids,
        "original ancestor identity not retained",
    )?;
    drop(repaired);
    pass(
        "after releasing handles, swapped ancestor junction is refused; restored original identity resolves",
    );

    let old_bytes = b"old synthetic state record";
    let new_bytes = b"new synthetic state record, flushed before rename";
    let original = new_private_file(&state, "state.json", sid, old_bytes)?;
    let old_id = identity(&original)?;
    drop(original);
    let temp = new_private_file(&state, ".state-new.tmp", sid, new_bytes)?;
    let temp_id = identity(&temp)?;
    check(
        same_volume(&identity(&state)?, &temp_id, &old_id).is_ok() && temp_id != old_id,
        "same-directory temp identity/volume mismatch",
    )?;
    check(
        relative_file(
            &state,
            ".state-new.tmp",
            sid,
            GENERIC_READ | GENERIC_WRITE,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            true,
        )
        .is_err(),
        "exclusive temp creation allowed overwrite",
    )?;
    check(
        read_relative(&state, ".state-new.tmp", sid)? == new_bytes
            && read_relative(&state, "state.json", sid)? == old_bytes,
        "private temp write changed destination",
    )?;
    pass(
        "private exclusive temp creation and FlushFileBuffers retain old destination and complete separate same-volume temp",
    );
    check(
        relative_raw(
            &state,
            OsStr::new(".state-new.tmp"),
            GENERIC_WRITE | READ_CONTROL,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
            None,
        )
        .is_err(),
        "another writer opened held private temporary file",
    )?;
    if fs::rename(
        gate_path.join("State").join(".state-new.tmp"),
        gate_path.join("State").join("renamed-temp"),
    )
    .is_ok()
    {
        return Err(bad(
            "held private temporary file permitted name substitution",
        ));
    }
    check(
        read_relative(&state, ".state-new.tmp", sid)? == new_bytes,
        "held temporary bytes altered",
    )?;
    pass("private flushed temp handle denies competing write and delete sharing until commit");
    let mut impossible_volume = FileIdInfo {
        volume: old_id.volume ^ 1,
        identifier: old_id.identifier,
    };
    check(
        same_volume(&identity(&state)?, &temp_id, &impossible_volume).is_err(),
        "mismatched volume accepted",
    )?;
    impossible_volume.volume = old_id.volume;
    impossible_volume.identifier[0] ^= 1;
    check(
        replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state.json",
            &impossible_volume,
            sid,
        )
        .is_err()
            && read_relative(&state, "state.json", sid)? == old_bytes,
        "unexpected destination identity not refused",
    )?;
    pass(
        "mismatched recorded volume and target identity refuse replacement before mutation (synthetic mismatch)",
    );
    let blocker = relative_file(
        &state,
        "state.json",
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE,
        false,
    )?;
    check(
        replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state.json",
            &old_id,
            sid,
        ).is_err(),
        "replacement bypassed destination no-delete share",
    )?;
    check(
        read_bytes(&blocker)? == old_bytes
            && read_relative(&state, "state.json", sid)? == old_bytes
            && read_relative(&state, ".state-new.tmp", sid)? == new_bytes,
        "failed replacement altered old or temp bytes",
    )?;
    drop(blocker);
    pass("native same-volume rename fails closed when an existing target denies delete-sharing");
    // A hard-linked destination cannot be overwritten through checked state.
    fs::hard_link(
        gate_path.join("State").join("state.json"),
        gate_path.join("State").join("state.alias"),
    )?;
    check(
        replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state.json",
            &old_id,
            sid,
        ).is_err(),
        "hardlinked target accepted",
    )?;
    fs::remove_file(gate_path.join("State").join("state.alias"))?;
    pass("hard-linked destination refused before atomic rename");
    let symlink = gate_path.join("State").join("state-link.json");
    symlink_file(gate_path.join("State").join("state.json"), &symlink)?;
    check(
        replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state-link.json",
            &old_id,
            sid,
        ).is_err()
            && read_relative(&state, "state.json", sid)? == old_bytes,
        "symlink target overwritten or followed",
    )?;
    fs::remove_file(&symlink)?;
    pass("reparse destination refused before atomic rename, sentinel target unchanged");
    // A distinct synthetic owner-only file without DACL protection is not a
    // valid replacement destination, even if its recorded identity matches.
    let sd = descriptor(sid, false, false)?;
    let unprotected = relative_raw(
        &state,
        OsStr::new("unprotected-target.json"),
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL | DELETE_ACCESS,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
        Some(&sd),
    )?;
    write_bytes(&unprotected, old_bytes)?;
    let unprotected_id = identity(&unprotected)?;
    check(
        replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "unprotected-target.json",
            &unprotected_id,
            sid,
        )
        .is_err()
            && read_bytes(&unprotected)? == old_bytes,
        "unprotected destination replaced",
    )?;
    drop(unprotected);
    pass("matching-identity destination with unprotected ACL refused before rename");
    // Observe the native behavior with an existing read handle that permits
    // delete sharing. Basic rename may still refuse on a particular filesystem;
    // never retry with force/POSIX flags. If refused, the old and temp stay whole.
    let observer = relative_file(
        &state,
        "state.json",
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    check(
        read_bytes(&observer)? == old_bytes,
        "reader did not see old complete record",
    )?;
    match replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state.json",
            &old_id,
            sid,
        ) {
        Ok(()) => {
            check(
                read_bytes(&observer)? == old_bytes
                    && read_relative(&state, "state.json", sid)? == new_bytes,
                "reader visibility changed or partial data",
            )?;
            drop(observer);
            pass(
                "delete-sharing reader retains old complete bytes while new opens see new complete bytes",
            );
        }
        Err(_) => {
            check(
                read_bytes(&observer)? == old_bytes
                    && read_relative(&state, "state.json", sid)? == old_bytes
                    && read_relative(&state, ".state-new.tmp", sid)? == new_bytes,
                "failed reader-sharing rename was not atomic",
            )?;
            drop(observer);
            replace_checked(
            &state,
            &temp,
            &temp_id,
            ".state-new.tmp",
            "state.json",
            &old_id,
            sid,
        )?;
            pass(
                "basic rename refused existing reader safely; succeeds after close without force flags",
            );
        }
    }
    let new = relative_file(
        &state,
        "state.json",
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    check(
        identity(&new)? == temp_id
            && read_bytes(&new)? == new_bytes
            && missing_relative(&state, ".state-new.tmp"),
        "renamed state lost private file identity or complete data",
    )?;
    // relative_file already validated exact owner/protected DACL on the new handle.
    drop(new);
    drop(temp);
    pass(
        "same-directory native handle-relative replacement preserves temp identity, exact ACL and complete flushed bytes, removes temp name",
    );

    let payload = b"synthetic revocation marker";
    let f = new_private_file(&state, "receipt.json", sid, payload)?;
    let receipt_id = identity(&f)?;
    drop(f);
    let wrong = Receipt {
        relay: "different-synthetic-relay",
        device: SYNTHETIC_DEVICE,
        confirmed: true,
    };
    let valid = Receipt {
        relay: SYNTHETIC_RELAY,
        device: SYNTHETIC_DEVICE,
        confirmed: true,
    };
    check(
        delete_confirmed(&state, "receipt.json", &receipt_id, payload, &wrong, sid).is_err()
            && read_relative(&state, "receipt.json", sid)? == payload,
        "mismatched synthetic receipt deleted state",
    )?;
    for invalid in [
        Receipt {
            relay: SYNTHETIC_RELAY,
            device: "different-synthetic-device",
            confirmed: true,
        },
        Receipt {
            relay: SYNTHETIC_RELAY,
            device: SYNTHETIC_DEVICE,
            confirmed: false,
        },
    ] {
        check(
            delete_confirmed(&state, "receipt.json", &receipt_id, payload, &invalid, sid).is_err()
                && read_relative(&state, "receipt.json", sid)? == payload,
            "unmatched or unconfirmed synthetic receipt deleted state",
        )?;
    }
    pass(
        "nonmatching relay/device or missing synthetic confirmation refuses deletion before mutation",
    );
    let receipt_path = gate_path.join("State").join("receipt.json");
    let receipt_old = gate_path.join("State").join("receipt-old.json");
    fs::rename(&receipt_path, &receipt_old)?;
    let replacement = new_private_file(&state, "receipt.json", sid, payload)?;
    let replacement_id = identity(&replacement)?;
    drop(replacement);
    check(
        replacement_id != receipt_id
            && delete_confirmed(&state, "receipt.json", &receipt_id, payload, &valid, sid).is_err()
            && read_relative(&state, "receipt.json", sid)? == payload
            && read_relative(&state, "receipt-old.json", sid)? == payload,
        "replacement with identical bytes deleted",
    )?;
    pass(
        "matching receipt cannot delete a substituted private file even when its bytes and ACL match",
    );
    check(
        delete_confirmed(
            &state,
            "receipt.json",
            &replacement_id,
            b"different synthetic payload",
            &valid,
            sid,
        )
        .is_err()
            && read_relative(&state, "receipt.json", sid)? == payload,
        "mismatched expected content deleted state",
    )?;
    pass("receipt with matching identity but mismatched saved content refuses deletion");
    let blocker = relative_file(
        &state,
        "receipt.json",
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE,
        false,
    )?;
    check(
        delete_confirmed(
            &state,
            "receipt.json",
            &replacement_id,
            payload,
            &valid,
            sid,
        )
        .is_err()
            && read_bytes(&blocker)? == payload,
        "receipt bypassed target no-delete sharing",
    )?;
    drop(blocker);
    pass("synthetic receipt cannot bypass a live handle denying delete sharing");
    let writer = relative_file(
        &state,
        "receipt.json",
        sid,
        GENERIC_READ | GENERIC_WRITE,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        false,
    )?;
    check(
        delete_confirmed(
            &state,
            "receipt.json",
            &replacement_id,
            payload,
            &valid,
            sid,
        )
        .is_err(),
        "matching receipt opened deletion while a writer was active",
    )?;
    drop(writer);
    check(
        read_relative(&state, "receipt.json", sid)? == payload,
        "blocked receipt delete altered saved bytes",
    )?;
    pass("receipt deletion also refuses an existing write handle, preserving verified content");
    let receipt_alias = gate_path.join("State").join("receipt.alias");
    fs::hard_link(&receipt_path, &receipt_alias)?;
    check(
        delete_confirmed(
            &state,
            "receipt.json",
            &replacement_id,
            payload,
            &valid,
            sid,
        )
        .is_err()
            && read_relative(&state, "receipt-old.json", sid)? == payload,
        "receipt accepted hard-linked file",
    )?;
    fs::remove_file(&receipt_alias)?;
    pass("matching receipt still refuses hard-linked credential");
    delete_confirmed(
        &state,
        "receipt.json",
        &replacement_id,
        payload,
        &valid,
        sid,
    )?;
    check(
        missing_relative(&state, "receipt.json")
            && read_relative(&state, "receipt-old.json", sid)? == payload,
        "handle-bound delete did not remove exactly matched object",
    )?;
    pass(
        "native disposition on verified held DELETE handle removes only matching synthetic receipt object",
    );
    Ok(())
}
