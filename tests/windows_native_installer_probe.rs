// Standalone native Windows installer primitive probe. Synthetic fixtures only.
#![cfg(windows)]
use std::{
    ffi::{OsStr, OsString, c_void},
    fs,
    io::{self, BufRead, Write},
    process::{Child, Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
    os::windows::ffi::{OsStrExt, OsStringExt},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::PathBuf,
    path::{Component, Path, Prefix},
    ptr,
};

type Handle = *mut c_void;
type Result<T> = io::Result<T>;
const INVALID: Handle = -1isize as Handle;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const READ_CONTROL: u32 = 0x0002_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SHARE_READ: u32 = 1;
const SHARE_WRITE: u32 = 2;
const SHARE_DELETE: u32 = 4;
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
const OWNER_EXECUTABLE_ACCESS: u32 = 0x0013_01bf;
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
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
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
    fn GetDriveTypeW(path: *const u16) -> u32;
    fn GetFinalPathNameByHandleW(handle: Handle, path: *mut u16, length: u32, flags: u32) -> u32;
    fn QueryDosDeviceW(name: *const u16, target: *mut u16, capacity: u32) -> u32;
    fn GetVolumeInformationByHandleW(
        handle: Handle,
        name: *mut u16,
        name_size: u32,
        serial: *mut u32,
        max_component: *mut u32,
        flags: *mut u32,
        fs_name: *mut u16,
        fs_name_size: u32,
    ) -> i32;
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
struct OwnedHandle(std::os::windows::io::OwnedHandle);
impl OwnedHandle {
    fn new(h: Handle) -> Result<Self> {
        if h == INVALID || h.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(unsafe {
                std::os::windows::io::OwnedHandle::from_raw_handle(h)
            }))
        }
    }
}
impl OwnedHandle {
    fn raw(&self) -> Handle {
        self.0.as_raw_handle()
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
    let first = unsafe {
        GetTokenInformation(
            token.raw(),
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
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
            token.raw(),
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
        unsafe { GetFileType(h.raw()) } == FILE_TYPE_DISK,
        "not a disk object",
    )?;
    let mut i = ByHandleFileInformation::default();
    win(unsafe { GetFileInformationByHandle(h.raw(), &mut i) })?;
    Ok(i)
}
fn identity(h: &OwnedHandle) -> Result<FileIdInfo> {
    let mut id = FileIdInfo::default();
    win(unsafe {
        GetFileInformationByHandleEx(
            h.raw(),
            FILE_ID_INFO_CLASS,
            (&mut id as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    })?;
    check(id.identifier != [0; 16], "empty file identifier")?;
    Ok(id)
}
fn verify_acl(h: &OwnedHandle, sid: &str, directory: bool, executable: bool) -> Result<()> {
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
    } else if executable {
        OWNER_EXECUTABLE_ACCESS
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
    verify_acl(h, sid, directory, false)
}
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
        root_directory: parent.raw(),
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
fn read_bytes(h: &OwnedHandle, limit: usize) -> Result<Vec<u8>> {
    let i = info(h)?;
    let size = ((i.size_high as u64) << 32) | i.size_low as u64;
    check(size <= limit as u64, "state exceeds size limit")?;
    win(unsafe { SetFilePointerEx(h.raw(), 0, ptr::null_mut(), 0) })?;
    let mut bytes = vec![0u8; size as usize];
    if bytes.is_empty() {
        return Ok(bytes);
    }
    let mut read = 0;
    win(unsafe {
        ReadFile(
            h.raw(),
            bytes.as_mut_ptr().cast(),
            bytes.len() as u32,
            &mut read,
            ptr::null_mut(),
        )
    })?;
    check(read as usize == bytes.len(), "short state read")?;
    Ok(bytes)
}
fn write_bytes(h: &OwnedHandle, marker: &[u8]) -> Result<()> {
    check(
        marker.len() <= u32::MAX as usize,
        "state exceeds write limit",
    )?;
    let mut written = 0;
    win(unsafe {
        WriteFile(
            h.raw(),
            marker.as_ptr().cast(),
            marker.len() as u32,
            &mut written,
            ptr::null_mut(),
        )
    })?;
    check(written as usize == marker.len(), "short state write")?;
    win(unsafe { FlushFileBuffers(h.raw()) })
}
fn rename_relative(source: &OwnedHandle, name: &str, replace: bool) -> Result<()> {
    let name = component(OsStr::new(name))?;
    let offset = std::mem::offset_of!(RenameInfo, file_name);
    let len = std::mem::size_of::<RenameInfo>() + name.len() * 2;
    // Use aligned storage; FILE_RENAME_INFO has a variable-length UTF-16 tail.
    let mut buf = vec![0usize; len.div_ceil(std::mem::size_of::<usize>())];
    let p = buf.as_mut_ptr().cast::<RenameInfo>();
    unsafe {
        ptr::addr_of_mut!((*p).replace_or_flags).write(u32::from(replace)); // No force/POSIX flags.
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
            source.raw(),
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
fn lock(h: &OwnedHandle) -> Result<()> {
    let mut ol = Overlapped::default();
    win(unsafe {
        LockFileEx(
            h.raw(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut ol,
        )
    })
}

const DRIVE_FIXED: u32 = 3;
struct DirectoryChain {
    handles: Vec<OwnedHandle>,
    ids: Vec<FileIdInfo>,
}
impl DirectoryChain {
    fn last(&self) -> &OwnedHandle {
        self.handles.last().expect("drive root retained")
    }
    fn push(&mut self, h: OwnedHandle) -> Result<()> {
        let id = identity(&h)?;
        check(
            id.volume == self.ids[0].volume,
            "state path crosses a volume",
        )?;
        self.handles.push(h);
        self.ids.push(id);
        Ok(())
    }
}

fn local_path(path: &Path) -> Result<(u8, Vec<&OsStr>)> {
    let mut parts = path.components();
    let drive = match parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d.to_ascii_uppercase(),
            _ => return Err(bad("Windows state requires an absolute local drive path")),
        },
        _ => return Err(bad("Windows state requires an absolute local drive path")),
    };
    check(
        drive.is_ascii_uppercase() && parts.next() == Some(Component::RootDir),
        "Windows state requires an absolute local drive path",
    )?;
    let mut names = Vec::new();
    for p in parts {
        let Component::Normal(name) = p else {
            return Err(bad("ambiguous Windows state path"));
        };
        component(name)?;
        names.push(name);
    }
    Ok((drive, names))
}

fn local_drive(drive: u8) -> Result<DirectoryChain> {
    let drive_name = format!("{}:", char::from(drive));
    let root_name = format!("{drive_name}\\");
    let root = Path::new(&root_name);
    check(
        unsafe { GetDriveTypeW(wide(root.as_os_str()).as_ptr()) } == DRIVE_FIXED,
        "Windows state requires a fixed local drive",
    )?;
    // Reject DOS device substitutions and redirected/remote drive letters.
    let mut mapping = vec![0u16; 4096];
    let count = unsafe {
        QueryDosDeviceW(
            wide(OsStr::new(&drive_name)).as_ptr(),
            mapping.as_mut_ptr(),
            mapping.len() as u32,
        )
    };
    check(count != 0, "cannot verify local drive mapping")?;
    let end = mapping
        .iter()
        .position(|n| *n == 0)
        .ok_or_else(|| bad("invalid drive mapping"))?;
    let target = String::from_utf16(&mapping[..end]).map_err(|_| bad("invalid drive mapping"))?;
    check(
        target
            .strip_prefix(r"\Device\HarddiskVolume")
            .is_some_and(|tail| !tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit())),
        "substituted or redirected drive refused",
    )?;
    let handle = open(
        root,
        GENERIC_READ | FILE_TRAVERSE,
        SHARE_READ | SHARE_WRITE,
        true,
    )?;
    plain_directory(&handle)?;
    let native_path = final_path(&handle, 2)?;
    check(
        native_path == OsStr::new(&format!("{target}\\")) || native_path == OsStr::new(&target),
        "opened root does not match verified native drive mapping",
    )?;
    let mut fs_name = [0u16; 32];
    win(unsafe {
        GetVolumeInformationByHandleW(
            handle.raw(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    })?;
    let fs_end = fs_name
        .iter()
        .position(|n| *n == 0)
        .ok_or_else(|| bad("invalid filesystem name"))?;
    check(
        String::from_utf16_lossy(&fs_name[..fs_end]) == "NTFS",
        "Windows state currently supports local NTFS only",
    )?;
    let id = identity(&handle)?;
    Ok(DirectoryChain {
        handles: vec![handle],
        ids: vec![id],
    })
}

fn final_path(h: &OwnedHandle, flags: u32) -> Result<OsString> {
    let mut path = vec![0u16; 32768];
    let n =
        unsafe { GetFinalPathNameByHandleW(h.raw(), path.as_mut_ptr(), path.len() as u32, flags) };
    check(
        n > 0 && (n as usize) < path.len(),
        "cannot verify held directory path",
    )?;
    Ok(OsString::from_wide(&path[..n as usize]))
}
fn plain_directory(h: &OwnedHandle) -> Result<()> {
    let i = info(h)?;
    check(
        i.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
            && i.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "state ancestor must be a non-reparse disk directory",
    )
}
fn walk(drive: u8, names: &[&OsStr]) -> Result<DirectoryChain> {
    let mut chain = local_drive(drive)?;
    for name in names {
        let h = relative_raw(
            chain.last(),
            name,
            GENERIC_READ | FILE_TRAVERSE,
            SHARE_READ | SHARE_WRITE,
            true,
            None,
        )?;
        plain_directory(&h)?;
        chain.push(h)?;
    }
    Ok(chain)
}
fn overlap(a: &[FileIdInfo], b: &[FileIdInfo]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn checked_private_dir(
    path: &Path,
    sid: &str,
    root: Option<&DirectoryChain>,
) -> Result<DirectoryChain> {
    let (drive, mut names) = local_path(path)?;
    let final_name = names
        .pop()
        .ok_or_else(|| bad("state cannot be a drive root"))?;
    let mut chain = walk(drive, &names)?;
    if let Some(root) = root {
        check(
            !chain.ids.starts_with(&root.ids),
            "device state and authorized file root must not overlap",
        )?;
    }
    let access = GENERIC_READ | GENERIC_WRITE | FILE_TRAVERSE | READ_CONTROL;
    let held = match relative_raw(
        chain.last(),
        final_name,
        access,
        SHARE_READ | SHARE_WRITE,
        true,
        None,
    ) {
        Ok(h) => h,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let sd = descriptor(sid, true, true)?;
            relative_raw(
                chain.last(),
                final_name,
                access,
                SHARE_READ | SHARE_WRITE,
                true,
                Some(&sd),
            )?
        }
        Err(e) => return Err(e),
    };
    private(&held, sid, true, false)?;
    chain.push(held)?;
    if let Some(root) = root {
        check(
            !overlap(&chain.ids, &root.ids),
            "device state and authorized file root must not overlap",
        )?;
    }
    Ok(chain)
}

fn maybe_file(
    parent: &OwnedHandle,
    name: &str,
    sid: &str,
    access: u32,
    share: u32,
) -> Result<Option<OwnedHandle>> {
    match relative_file(parent, name, sid, access, share, false) {
        Ok(h) => Ok(Some(h)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn state_lock(parent: &OwnedHandle, sid: &str) -> Result<OwnedHandle> {
    let access = GENERIC_READ | GENERIC_WRITE;
    let share = SHARE_READ | SHARE_WRITE;
    let h = match maybe_file(parent, "lock", sid, access, share)? {
        Some(h) => h,
        None => match relative_file(parent, "lock", sid, access, share, true) {
            Ok(h) => h,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                relative_file(parent, "lock", sid, access, share, false)?
            }
            Err(e) => return Err(e),
        },
    };
    lock(&h).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("another process uses this device state: {e}"),
        )
    })?;
    Ok(h)
}

fn dispose(file: &OwnedHandle) -> Result<()> {
    let data = DispositionInfo { delete_file: 1 };
    win(unsafe {
        SetFileInformationByHandle(
            file.raw(),
            FILE_DISPOSITION_INFO_CLASS,
            (&data as *const DispositionInfo).cast(),
            std::mem::size_of::<DispositionInfo>() as u32,
        )
    })
}


#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetModuleFileNameW(module: Handle, path: *mut u16, capacity: u32) -> u32;
    fn K32GetMappedFileNameW(process: Handle, address: *const c_void, path: *mut u16, capacity: u32) -> u32;
    fn QueryFullProcessImageNameW(process: Handle, flags: u32, path: *mut u16, capacity: *mut u32) -> i32;
}
fn descriptor_exec(sid: &str) -> Result<LocalAllocation> {
    let text = wide(OsStr::new(&format!("O:{sid}D:P(A;;FRFWFXSD;;;{sid})")));
    let mut sd = ptr::null_mut();
    win(unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), 1, &mut sd, ptr::null_mut()) })?;
    Ok(LocalAllocation(sd))
}
fn private_exec(h: &OwnedHandle, sid: &str) -> Result<()> {
    let i = info(h)?;
    check(i.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0 && i.links == 1,
        "executable must be a private single-link non-reparse regular disk file")?;
    verify_acl(h, sid, false, true)
}
fn new_exec(parent: &OwnedHandle, name: &str, sid: &str, bytes: &[u8]) -> Result<OwnedHandle> {
    check(bytes.len() <= 32 * 1024 * 1024, "synthetic executable size bound")?;
    let sd = descriptor_exec(sid)?;
    let h = relative_raw(parent, OsStr::new(name), GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS | READ_CONTROL,
        SHARE_READ, false, Some(&sd))?;
    private_exec(&h, sid)?;
    write_bytes(&h, bytes)?;
    Ok(h)
}
fn open_exec(parent: &OwnedHandle, name: &str, sid: &str, access: u32, share: u32) -> Result<OwnedHandle> {
    let h = relative_raw(parent, OsStr::new(name), access | READ_CONTROL, share, false, None)?;
    private_exec(&h, sid)?;
    Ok(h)
}
fn bytes_exec(parent: &OwnedHandle, name: &str, sid: &str) -> Result<Vec<u8>> {
    let h = open_exec(parent, name, sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
    read_bytes(&h, 32 * 1024 * 1024)
}
fn pass(message: &str) { println!("PASS {message}"); }

fn image_names() -> Result<String> {
    let mut buf = vec![0u16; 32768];
    let module = unsafe { GetModuleHandleW(ptr::null()) };
    check(!module.is_null(), "current image module unavailable")?;
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let module_name = if n > 0 && n < buf.len() { String::from_utf16_lossy(&buf[..n]) }
        else { format!("ERROR({:?})", io::Error::last_os_error().raw_os_error()) };
    let n = unsafe { K32GetMappedFileNameW(GetCurrentProcess(), module.cast_const(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let mapped = if n > 0 && n < buf.len() { String::from_utf16_lossy(&buf[..n]) }
        else { format!("ERROR({:?})", io::Error::last_os_error().raw_os_error()) };
    let mut capacity = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(GetCurrentProcess(), 1, buf.as_mut_ptr(), &mut capacity) };
    let native = if ok != 0 && (capacity as usize) < buf.len() { String::from_utf16_lossy(&buf[..capacity as usize]) }
        else { format!("ERROR({:?})", io::Error::last_os_error().raw_os_error()) };
    Ok(format!("module={module_name}|mapped={mapped}|process={native}"))
}

fn mapped_name() -> Result<OsString> {
    let module = unsafe { GetModuleHandleW(ptr::null()) };
    check(!module.is_null(), "missing current image module")?;
    let mut buf = vec![0u16; 32768];
    let n = unsafe { K32GetMappedFileNameW(GetCurrentProcess(), module.cast_const(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    check(n > 0 && n < buf.len(), "mapped image name unavailable")?;
    Ok(OsString::from_wide(&buf[..n]))
}

fn bind_installed(parent: &OwnedHandle, sid: &str) -> Result<OwnedHandle> {
    // Caller provides the already anchored private installed prefix and exact
    // expected binary name. No pathname from current_exe identifies the image.
    let before = mapped_name()?;
    let file = open_exec(parent, "agent.exe", sid, GENERIC_READ, SHARE_READ)?;
    let held_name = final_path(&file, 2)?;
    check(before == held_name && mapped_name()? == held_name,
        "mapped executable is not the held installed file")?;
    Ok(file)
}

fn bind_source(candidate_drive_path: &Path) -> Result<(DirectoryChain, OwnedHandle)> {
    // The cached Win32 executable name is used ONLY to obtain a candidate local
    // drive. The actual file components come from the mapped image NT name.
    let (drive, _) = local_path(candidate_drive_path)?;
    let mut chain = local_drive(drive)?;
    let root_name = final_path(chain.last(), 2)?;
    let mut root: Vec<u16> = root_name.encode_wide().collect();
    while root.last() == Some(&(b'\\' as u16)) { root.pop(); }
    let before = mapped_name()?;
    let mapped: Vec<u16> = before.encode_wide().collect();
    check(mapped.starts_with(&root) && mapped.get(root.len()) == Some(&(b'\\' as u16)),
        "mapped image is outside verified native drive")?;
    let mut parts: Vec<OsString> = mapped[root.len()+1..]
        .split(|c| *c == b'\\' as u16).map(OsString::from_wide).collect();
    let final_name = parts.pop().ok_or_else(|| bad("missing mapped image filename"))?;
    for part in parts {
        let h = relative_raw(chain.last(), &part, GENERIC_READ | FILE_TRAVERSE,
            SHARE_READ | SHARE_WRITE, true, None)?;
        plain_directory(&h)?;
        chain.push(h)?;
    }
    let source = relative_raw(chain.last(), &final_name, GENERIC_READ,
        SHARE_READ, false, None)?;
    let m = info(&source)?;
    check(m.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0 && m.links == 1,
        "mapped source is not a single-link regular local file")?;
    check(identity(&source)?.volume == chain.ids[0].volume, "mapped source volume changed")?;
    let held_name = final_path(&source, 2)?;
    check(before == held_name && mapped_name()? == held_name,
        "mapped source path changed before acquiring held no-write/no-delete handle")?;
    Ok((chain, source))
}

fn id_text(id: &FileIdInfo) -> String {
    let mut text = format!("{:016x}:", id.volume);
    for byte in id.identifier { text.push_str(&format!("{byte:02x}")); }
    text
}

fn child_image() -> Result<()> {
    let own = std::env::current_exe()?;
    check(own.file_name() == Some(OsStr::new("agent.exe")) && own.parent().and_then(Path::file_name)
        .and_then(OsStr::to_str).is_some_and(|n| n.starts_with("aic-native-install-")),
        "child must be the synthetic private executable fixture")?;
    let sid = current_user_sid()?;
    let prefix = own.parent().ok_or_else(|| bad("synthetic prefix unavailable"))?;
    let chain = checked_private_dir(prefix, &sid, None)?;
    let mut installed: Option<OwnedHandle> = None;
    let mut held_source: Option<(DirectoryChain, OwnedHandle)> = None;
    println!("IMAGE {}", image_names()?);
    io::stdout().flush()?;
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        match line?.as_str() {
            "inspect" => println!("IMAGE {}", image_names()?),
            "bind-installed" => match bind_installed(chain.last(), &sid) {
                Ok(h) => {
                    println!("BIND INSTALLED {}", id_text(&identity(&h)?));
                    installed = Some(h);
                }
                Err(e) => println!("BIND REFUSED {}", e.kind() == io::ErrorKind::PermissionDenied),
            },
            "release-installed" => { installed = None; println!("BIND RELEASED"); }
            "bind-source" => match bind_source(&own) {
                Ok((chain, h)) => {
                    println!("BIND SOURCE {}", id_text(&identity(&h)?));
                    held_source = Some((chain, h));
                }
                Err(e) => println!("BIND REFUSED {}", e.kind() == io::ErrorKind::PermissionDenied),
            },
            "release-source" => { held_source = None; println!("BIND RELEASED"); }
            "quit" => {
                drop(installed);
                drop(held_source);
                return Ok(());
            }
            _ => return Err(bad("unexpected synthetic child command")),
        }
        io::stdout().flush()?;
    }
    drop(installed);
    drop(held_source);
    Ok(())
}
struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); }
}
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn read_line(reader: &mut impl BufRead) -> Result<String> {
    let mut line = String::new();
    check(reader.read_line(&mut line)? > 0 && line.starts_with("IMAGE "), "synthetic image child unavailable")?;
    Ok(line.trim_end().to_owned())
}
fn child_binding(reader: &mut impl BufRead, input: &mut impl Write, cmd: &str, expected: &str) -> Result<()> {
    writeln!(input, "{cmd}")?;
    input.flush()?;
    let mut line = String::new();
    check(reader.read_line(&mut line)? > 0 && line.trim_end() == expected, "native image binding result mismatch")
}
fn publish_checked(parent: &OwnedHandle, temp: &OwnedHandle, temp_name: &str, destination: &str,
                   expected: Option<FileIdInfo>, sid: &str) -> Result<()> {
    private_exec(temp, sid)?;
    let source_id = identity(temp)?;
    let named = open_exec(parent, temp_name, sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
    check(identity(&named)? == source_id, "temporary executable identity changed")?;
    drop(named);
    let old = match open_exec(parent, destination, sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE) {
        Ok(h) => Some(h),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let got = old.as_ref().map(identity).transpose()?;
    check(got == expected && identity(parent)?.volume == source_id.volume &&
        got.is_none_or(|v| v.volume == source_id.volume),
        "executable destination identity or volume changed")?;
    drop(old);
    rename_relative(temp, destination, expected.is_some())
}
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--image-child") {
        return child_image();
    }
    check(std::env::args_os().len() == 1, "no external paths accepted")?;
    let runner = PathBuf::from(std::env::var_os("RUNNER_TEMP").ok_or_else(|| bad("requires isolated native runner"))?);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| bad("clock"))?.as_nanos();
    let prefix = runner.join(format!("aic-native-install-{}-{nonce}", std::process::id()));
    let _cleanup = Cleanup(prefix.clone());
    let sid = current_user_sid()?;
    let chain = checked_private_dir(&prefix, &sid, None)?;
    let parent = chain.last();
    let self_path = std::env::current_exe()?;
    check(self_path.starts_with(&runner), "fixture executable must be compiled inside runner temp")?;
    let source = fs::read(self_path)?;
    check(!source.is_empty() && source.len() <= 32 * 1024 * 1024, "synthetic executable size")?;
    let image = new_exec(parent, "agent.exe", &sid, &source)?;
    let image_id = identity(&image)?;
    check(read_bytes(&image, source.len())? == source, "private executable copy differs")?;
    let config = relative_file(parent, "launch.json", &sid, GENERIC_READ | GENERIC_WRITE, SHARE_READ, true)?;
    write_bytes(&config, b"synthetic config")?;
    check(private_exec(&config, &sid).is_err() && private(&image, &sid, false, true).is_err(),
        "state and executable ACL policy must be distinct")?;
    drop(config);
    drop(image);
    pass("separate exact protected owner-only executable ACL includes execute; launch/state ACL remains non-executable");

    let child = Command::new(prefix.join("agent.exe")).arg("--image-child")
        .current_dir(&prefix).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut child = ChildGuard(child);
    let mut input = child.0.stdin.take().ok_or_else(|| bad("child input unavailable"))?;
    let output = child.0.stdout.take().ok_or_else(|| bad("child output unavailable"))?;
    let mut output = io::BufReader::new(output);
    let before = read_line(&mut output)?;
    check(!before.contains("ERROR("), "initial current image name query failed")?;
    println!("OBSERVATION before {before}");
    pass("actual private executable started successfully under same local owner");
    let agent_path = prefix.join("agent.exe");
    let moved = prefix.join("agent-old.exe");
    child_binding(&mut output, &mut input, "bind-installed", &format!("BIND INSTALLED {}", id_text(&image_id)))?;
    check(fs::rename(&agent_path, &moved).is_err() &&
        open_exec(parent, "agent.exe", &sid, GENERIC_WRITE | GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE).is_err(),
        "held verified executing-name file permitted rename/write sharing")?;
    pass("child's mapped name matched held installed file with original native ID; actual no-write/no-delete share blocked rename and write");
    child_binding(&mut output, &mut input, "release-installed", "BIND RELEASED")?;
    let renamed = match fs::rename(&agent_path, &moved) {
        Ok(()) => {
            let old = open_exec(parent, "agent-old.exe", &sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            check(identity(&old)? == image_id && read_bytes(&old, source.len())? == source,
                  "renamed image identity/content changed")?;
            drop(old);
            let substitute = new_exec(parent, "agent.exe", &sid, b"not the running executable; synthetic substitution")?;
            check(identity(&substitute)? != image_id, "substitute reused live image identity")?;
            drop(substitute);
            println!("OBSERVATION active image rename succeeded; original pathname now names different synthetic file ID");
            pass("active image rename and path substitution observed; pathname alone is not running executable identity");
            true
        }
        Err(e) => {
            println!("OBSERVATION active image rename refused: {:?}", e.raw_os_error());
            let still = open_exec(parent, "agent.exe", &sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            check(identity(&still)? == image_id && read_bytes(&still, source.len())? == source,
                  "failed rename changed active executable")?;
            pass("active image rename refused without changing original identity or bytes");
            false
        }
    };
    check(renamed, "expected active image rename was not reproduced; substitution gate not proven")?;
    child_binding(&mut output, &mut input, "bind-installed", "BIND REFUSED true")?;
    pass("same-name private executable with different file ID refused by actual mapped-name versus held installed file check");
    child_binding(&mut output, &mut input, "bind-source", &format!("BIND SOURCE {}", id_text(&image_id)))?;
    let moved_again = prefix.join("agent-old-second.exe");
    check(fs::rename(&moved, &moved_again).is_err(), "held mapped source permitted rename during verified read")?;
    check(open_exec(parent, "agent-old.exe", &sid, GENERIC_WRITE | GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE).is_err(),
        "held mapped source permitted concurrent write")?;
    pass("actual mapped-name source reacquired renamed executing file original ID via native local drive and held no-write/no-delete handle");
    child_binding(&mut output, &mut input, "release-source", "BIND RELEASED")?;
    let active_name = if renamed { "agent-old.exe" } else { "agent.exe" };
    let active_temp = new_exec(parent, ".active-new.tmp", &sid, b"synthetic attempted active-image replacement")?;
    let active_temp_id = identity(&active_temp)?;
    match publish_checked(parent, &active_temp, ".active-new.tmp", active_name, Some(image_id), &sid) {
        Ok(()) => {
            drop(active_temp);
            let current = open_exec(parent, active_name, &sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
            check(identity(&current)? == active_temp_id && read_bytes(&current, 1024)? == b"synthetic attempted active-image replacement",
                "active replacement result identity/content mismatch")?;
            println!("OBSERVATION basic native replacement of active image succeeded; cannot use sharing as stopped-process proof");
            pass("synthetic active-image replacement permitted by filesystem; require explicit stopped lifecycle lock");
        }
        Err(e) => {
            println!("OBSERVATION basic native replacement of active image refused: {:?}", e.raw_os_error());
            check(bytes_exec(parent, active_name, &sid)? == source, "failed active replacement changed old image");
            dispose(&active_temp)?;
            drop(active_temp);
            pass("basic active-image replacement refused without modifying old bytes; exact temp removed");
        }
    }
    writeln!(input, "inspect")?;
    input.flush()?;
    let after = read_line(&mut output)?;
    println!("OBSERVATION after {after}");
    // The name APIs are observations only, not a proven unforgeable handle to
    // the process image. Compare exact output rather than infer identity.
    println!("OBSERVATION name queries changed={}", before != after);
    writeln!(input, "quit")?;
    input.flush()?;
    check(child.0.wait()?.success(), "synthetic image child failed")?;
    pass("owned synthetic child exited cleanly after active-image test");

    let installed = "stopped.exe";
    let old = new_exec(parent, installed, &sid, &source)?;
    let image_id = identity(&old)?;
    check(read_bytes(&old, source.len())? == source, "stopped synthetic executable content changed")?;
    drop(old);
    let temp = new_exec(parent, ".install-new.tmp", &sid, b"synthetic new executable bytes")?;
    let temp_id = identity(&temp)?;
    check(publish_checked(parent, &temp, ".install-new.tmp", installed, None, &sid).is_err()
        && bytes_exec(parent, installed, &sid)? == source, "exclusive install overwrote existing executable")?;
    pass("exclusive publication refuses existing executable without modifying bytes");
    let mut wrong = image_id;
    wrong.identifier[0] ^= 1;
    check(publish_checked(parent, &temp, ".install-new.tmp", installed, Some(wrong), &sid).is_err()
        && bytes_exec(parent, installed, &sid)? == source, "mismatched executable identity accepted")?;
    pass("replacement refuses incorrect executable identity, retains old bytes");
    let blocker = open_exec(parent, installed, &sid, GENERIC_READ, SHARE_READ | SHARE_WRITE)?;
    check(publish_checked(parent, &temp, ".install-new.tmp", installed, Some(image_id), &sid).is_err()
        && read_bytes(&blocker, source.len())? == source, "replacement bypassed existing no-delete-share handle")?;
    drop(blocker);
    pass("replacement respects live no-delete-share handle and preserves old bytes");
    publish_checked(parent, &temp, ".install-new.tmp", installed, Some(image_id), &sid)?;
    drop(temp);
    let new = open_exec(parent, installed, &sid, GENERIC_READ, SHARE_READ | SHARE_WRITE | SHARE_DELETE)?;
    check(identity(&new)? == temp_id && read_bytes(&new, 1024)? == b"synthetic new executable bytes" &&
        !prefix.join(".install-new.tmp").exists(), "native stopped executable replacement failed")?;
    drop(new);
    pass("stopped executable atomic replacement retains private execute ACL, exact new ID and complete flushed bytes");

    let journal = relative_file(parent, ".upgrade.json", &sid, GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS, SHARE_READ, true)?;
    write_bytes(&journal, b"synthetic ordered upgrade receipt")?;
    let journal_id = identity(&journal)?;
    drop(journal);
    let receipt = relative_file(parent, ".upgrade.json", &sid, GENERIC_READ | DELETE_ACCESS, SHARE_READ, false)?;
    check(identity(&receipt)? == journal_id && read_bytes(&receipt, 1024)? == b"synthetic ordered upgrade receipt",
        "upgrade receipt identity/content changed")?;
    dispose(&receipt)?;
    drop(receipt);
    check(!prefix.join(".upgrade.json").exists() && prefix.join("launch.json").exists() &&
        prefix.join(installed).exists(), "receipt deletion affected other installer files")?;
    pass("verified held private nonexecutable receipt deletes only its exact file; launch/executable retained");
    drop(chain);
    fs::remove_dir_all(&prefix)?;
    pass("all owned synthetic installer fixtures removed");
    Ok(())
}
