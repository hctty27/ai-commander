//! Native local-drive state handles. No network paths, reparse traversal,
//! external security grants, force-rename flags or unanchored cleanup.
use std::{
    ffi::{OsStr, OsString, c_void},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::PathBuf,
    path::{Component, Path, Prefix},
    ptr,
    sync::Mutex,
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
fn verify_acl(h: &OwnedHandle, sid: &str, directory: bool) -> Result<()> {
    verify_acl_mask(
        h,
        sid,
        if directory {
            OWNER_DIRECTORY_ACCESS
        } else {
            OWNER_FILE_ACCESS
        },
    )
}
fn verify_acl_mask(h: &OwnedHandle, sid: &str, expected: u32) -> Result<()> {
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

fn atomic_write(parent: &OwnedHandle, name: &str, sid: &str, bytes: &[u8]) -> Result<FileIdInfo> {
    let dest = maybe_file(
        parent,
        name,
        sid,
        GENERIC_READ,
        SHARE_READ | SHARE_WRITE | SHARE_DELETE,
    )?;
    let expected = dest.as_ref().map(identity).transpose()?;
    drop(dest);
    let temp_name = format!(".state-{}.tmp", uuid::Uuid::new_v4());
    let temp = relative_file(
        parent,
        &temp_name,
        sid,
        GENERIC_READ | GENERIC_WRITE | DELETE_ACCESS,
        SHARE_READ,
        true,
    )?;
    let result = (|| {
        write_bytes(&temp, bytes)?;
        let id = identity(&temp)?;
        private(&temp, sid, false, true)?;
        let named = relative_file(
            parent,
            &temp_name,
            sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
        )?;
        check(identity(&named)? == id, "temporary file identity changed")?;
        drop(named);
        check(
            identity(parent)?.volume == id.volume,
            "cross-volume state replacement refused",
        )?;
        let latest = maybe_file(
            parent,
            name,
            sid,
            GENERIC_READ,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
        )?;
        let now = latest.as_ref().map(identity).transpose()?;
        check(
            now == expected && now.is_none_or(|v| v.volume == id.volume),
            "state destination identity changed",
        )?;
        drop(latest);
        // If the target was absent, do not replace a newly appeared file.
        // Basic rename of an existing private destination is proven in native Windows;
        // arbitrary changes by the same owner between check and rename remain outside the lock guarantee.
        rename_relative(&temp, name, expected.is_some())?;
        Ok(id)
    })();
    if result.is_err() {
        // Delete that exact held temporary, not a potentially substituted path.
        let _ = dispose(&temp);
    }
    result
}

use super::Credential;
use crate::device_config::Preferences;
use anyhow::{Context, ensure};

pub struct Store {
    dir: PathBuf,
    // All ancestors held, without delete sharing, for Store's lifetime.
    chain: DirectoryChain,
    _authorized: Option<DirectoryChain>,
    sid: String,
    _lock: OwnedHandle,
    // The actual logout caller loads the credential before requesting revocation.
    // Keep its identity, not a duplicate of the secret bytes.
    loaded: Mutex<Option<FileIdInfo>>,
}

impl Store {
    pub fn history_file(&self) -> PathBuf {
        // Display/diagnostic path only; history I/O uses the held state chain.
        self.dir.join("tool-history.jsonl")
    }

    pub fn open_for_root(path: &Path, root: &Path) -> anyhow::Result<Self> {
        let (drive, names) = local_path(root)?;
        let authorized = walk(drive, &names)?;
        Self::open_internal(path, Some(authorized))
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Self::open_internal(path, None)
    }

    fn open_internal(path: &Path, authorized: Option<DirectoryChain>) -> anyhow::Result<Self> {
        let sid = current_user_sid()?;
        let chain = checked_private_dir(path, &sid, authorized.as_ref())?;
        let dir = PathBuf::from(final_path(chain.last(), 0)?);
        let lock = state_lock(chain.last(), &sid)?;
        Ok(Self {
            dir,
            chain,
            _authorized: authorized,
            sid,
            _lock: lock,
            loaded: Mutex::new(None),
        })
    }

    pub(crate) fn validate_root(&self, root: &Path) -> anyhow::Result<()> {
        let (drive, names) = local_path(root)?;
        let chain = walk(drive, &names)?;
        ensure!(
            !overlap(&self.chain.ids, &chain.ids),
            "device state and authorized file root must not overlap"
        );
        Ok(())
    }

    fn parent(&self) -> &OwnedHandle {
        self.chain.last()
    }

    fn snapshot(&self, name: &str, limit: usize) -> anyhow::Result<Option<(Vec<u8>, FileIdInfo)>> {
        let Some(file) = maybe_file(self.parent(), name, &self.sid, GENERIC_READ, SHARE_READ)?
        else {
            return Ok(None);
        };
        Ok(Some((read_bytes(&file, limit)?, identity(&file)?)))
    }

    pub(crate) fn read_history_bytes(&self) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self
            .snapshot("tool-history.jsonl", 12 * 1024 * 1024)?
            .map(|(bytes, _)| bytes))
    }

    pub(crate) fn write_history_bytes(&self, bytes: &[u8]) -> anyhow::Result<()> {
        ensure!(
            bytes.len() <= 12 * 1024 * 1024,
            "tool history exceeds size limit"
        );
        atomic_write(self.parent(), "tool-history.jsonl", &self.sid, bytes)?;
        Ok(())
    }

    pub(crate) fn load_preferences(&self) -> anyhow::Result<Option<Preferences>> {
        let Some((bytes, _)) = self.snapshot("preferences.json", 4096)? else {
            return Ok(None);
        };
        let prefs: Preferences =
            serde_json::from_slice(&bytes).context("invalid device preference file")?;
        prefs.validate()?;
        Ok(Some(prefs))
    }

    pub(crate) fn save_preferences(&self, prefs: &Preferences) -> anyhow::Result<()> {
        prefs.validate()?;
        let bytes = serde_json::to_vec_pretty(prefs)?;
        ensure!(bytes.len() <= 4096, "device preferences exceed size limit");
        atomic_write(self.parent(), "preferences.json", &self.sid, &bytes)?;
        Ok(())
    }

    fn decode_credential(bytes: &[u8], relay: &str) -> anyhow::Result<Credential> {
        let c: Credential = serde_json::from_slice(bytes).context("invalid stored credential")?;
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
        Ok(c)
    }

    pub fn load(&self, relay: &str) -> anyhow::Result<Option<Credential>> {
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
        *loaded = None;
        let Some((bytes, id)) = self.snapshot("credential.json", 8192)? else {
            return Ok(None);
        };
        let c = Self::decode_credential(&bytes, relay)?;
        *loaded = Some(id);
        Ok(Some(c))
    }

    pub fn save(&self, c: &Credential) -> anyhow::Result<()> {
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
        let bytes = serde_json::to_vec(c)?;
        ensure!(bytes.len() <= 8192, "stored credential exceeds size limit");
        *loaded = Some(atomic_write(
            self.parent(),
            "credential.json",
            &self.sid,
            &bytes,
        )?);
        Ok(())
    }

    /// Only called after the matching relay revocation receipt. Native deletion
    /// is on the actual verified handle, not a later name resolution.
    pub fn remove_confirmed(&self, expected: &Credential) -> anyhow::Result<()> {
        let mut loaded = self
            .loaded
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
        let expected_id = (*loaded).context("no verified local credential identity")?;
        let file = relative_file(
            self.parent(),
            "credential.json",
            &self.sid,
            GENERIC_READ | DELETE_ACCESS,
            SHARE_READ,
            false,
        )?;
        ensure!(
            identity(&file)? == expected_id,
            "confirmed revocation but credential path changed"
        );
        let current = Self::decode_credential(&read_bytes(&file, 8192)?, &expected.relay)?;
        ensure!(
            &current == expected,
            "confirmed revocation but local credential changed"
        );
        dispose(&file)?;
        drop(file);
        *loaded = None;
        ensure!(
            maybe_file(
                self.parent(),
                "credential.json",
                &self.sid,
                GENERIC_READ,
                SHARE_READ
            )?
            .is_none(),
            "server revoked device; local credential removal is not yet visible"
        );
        // A successful native disposition and close prove object removal, not
        // power-loss durability of NTFS directory metadata.
        Ok(())
    }
}

#[path = "agent_state_windows_install.rs"]
mod installation;
pub use installation::{
    BoundInstalledExecutable, InstallRecord, InstalledExecutable, MappedArtifact,
    WindowsInstallPrefix,
};

#[path = "agent_state_windows_text.rs"]
mod text;
pub(crate) use text::WindowsTextOrigin;


// Test-only prerequisite for a possible future Windows move implementation.
// It intentionally calls no product move path and does not implement retry.
#[cfg(test)]
mod cross_parent_rename_proof {
    use super::*;

    const GROUP_SECURITY_INFORMATION: u32 = 2;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor: *const c_void,
            revision: u32,
            information: u32,
            string: *mut *mut u16,
            length: *mut u32,
        ) -> i32;
    }

    fn sddl(h: &OwnedHandle) -> Result<String> {
        let information =
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut owner = ptr::null_mut();
        let mut group = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                information,
                &mut owner,
                &mut group,
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _descriptor = LocalAllocation(sd);
        let mut text = ptr::null_mut();
        let mut len = 0;
        win(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                information,
                &mut text,
                &mut len,
            )
        })?;
        let _allocation = LocalAllocation(text.cast());
        check(!text.is_null() && len > 0 && len < 32768, "invalid fixture ACL")?;
        let words = unsafe { std::slice::from_raw_parts(text, len as usize) };
        let end = words.iter().position(|c| *c == 0).unwrap_or(words.len());
        String::from_utf16(&words[..end]).map_err(|_| bad("invalid fixture ACL text"))
    }

    fn member(
        parent: &OwnedHandle,
        name: &str,
        directory: bool,
        deleting: bool,
    ) -> Result<OwnedHandle> {
        let h = relative_raw(
            parent,
            OsStr::new(name),
            GENERIC_READ | READ_CONTROL | if deleting { DELETE_ACCESS } else { 0 },
            SHARE_READ | SHARE_WRITE | if deleting { 0 } else { SHARE_DELETE },
            directory,
            None,
        )?;
        let i = info(&h)?;
        check(
            i.attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0
                && (i.attributes & FILE_ATTRIBUTE_DIRECTORY != 0) == directory
                && (directory || i.links == 1),
            "only ordinary synthetic objects",
        )?;
        check(
            identity(parent)?.volume == identity(&h)?.volume,
            "same local volume required",
        )?;
        Ok(h)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Snapshot {
        id: FileIdInfo,
        security: String,
        data: Vec<u8>,
    }

    fn snapshot(h: &OwnedHandle, directory: bool) -> Result<Snapshot> {
        Ok(Snapshot {
            id: identity(h)?,
            security: sddl(h)?,
            data: if directory {
                Vec::new()
            } else {
                read_bytes(h, 4096)?
            },
        })
    }

    fn absent(parent: &OwnedHandle, name: &str, directory: bool) {
        let error = member(parent, name, directory, false).err().expect("entry exists");
        assert_eq!(error.kind(), io::ErrorKind::NotFound, "{error}");
    }

    // FILE_RENAME_INFORMATION class 10: held source, held destination parent,
    // single validated leaf name, ReplaceIfExists=false. No path reopening.
    fn cross_parent_no_replace(
        source: &OwnedHandle,
        target_parent: &OwnedHandle,
        name: &str,
    ) -> Result<()> {
        let name = component(OsStr::new(name))?;
        plain_directory(target_parent)?;
        check(
            identity(source)?.volume == identity(target_parent)?.volume,
            "cross-volume fixture rename refused",
        )?;
        let offset = std::mem::offset_of!(RenameInfo, file_name);
        let len = std::mem::size_of::<RenameInfo>() + name.len() * 2;
        let mut buf = vec![0usize; len.div_ceil(std::mem::size_of::<usize>())];
        let p = buf.as_mut_ptr().cast::<RenameInfo>();
        unsafe {
            ptr::addr_of_mut!((*p).replace_or_flags).write(0);
            ptr::addr_of_mut!((*p).root_directory).write(target_parent.raw());
            ptr::addr_of_mut!((*p).file_name_length).write((name.len() * 2) as u32);
            ptr::copy_nonoverlapping(
                name.as_ptr(),
                buf.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(),
                name.len(),
            );
        }
        let mut status_block = IoStatusBlock {
            status_or_pointer: 0,
            information: 0,
        };
        let status = unsafe {
            NtSetInformationFile(
                source.raw(),
                &mut status_block,
                buf.as_ptr().cast(),
                len as u32,
                NT_FILE_RENAME_INFORMATION_CLASS,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ))
        }
    }

    #[test]
    #[ignore = "requires disposable native Windows standard-account fixture"]
    fn native_cross_parent_no_replace_proof() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let root = PathBuf::from(std::env::var_os("AIC_MOVE_HANDLE_PROBE_ROOT").unwrap());
        assert_eq!(root.file_name(), Some(OsStr::new("Root")));
        assert!(
            root.parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("aic-move-handle-")
        );
        let source_path = root.join("Source");
        let dest_path = root.join("Target");
        std::fs::create_dir(&source_path).unwrap();
        std::fs::create_dir(&dest_path).unwrap();
        for (name, body) in [
            ("file.txt", b"ordinary fixture" as &[u8]),
            ("race-file.txt", b"race source"),
            ("no-delete.txt", b"no DELETE access"),
        ] {
            std::fs::write(source_path.join(name), body).unwrap();
        }
        for name in ["folder", "race-folder"] {
            let d = source_path.join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("child.txt"), format!("{name} child")).unwrap();
        }
        let (drive, names) = local_path(&root).unwrap();
        let auth = walk(drive, &names).unwrap();
        // Microsoft documents traverse/read-attributes on RootDirectory to
        // avoid a sharing conflict during the kernel's relative target open.
        // Open both children of the already held, verified authorized root;
        // no intermediate or final reparse lookup is permitted.
        const FILE_READ_ATTRIBUTES: u32 = 0x80;
        let open_parent = |name: &str| {
            let parent = relative_raw(
                auth.last(),
                OsStr::new(name),
                FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                SHARE_READ | SHARE_WRITE,
                true,
                None,
            )
            .unwrap();
            plain_directory(&parent).unwrap();
            assert_eq!(
                identity(&parent).unwrap().volume,
                identity(auth.last()).unwrap().volume
            );
            parent
        };
        let from = open_parent("Source");
        let to = open_parent("Target");
        assert_ne!(identity(&from).unwrap(), identity(&to).unwrap());

        // Actual parent handles do not share delete, so a racing retarget is
        // refused rather than redirecting a later operation to another parent.
        assert!(std::fs::rename(&dest_path, root.join("retargeted-parent")).is_err());
        assert!(std::fs::rename(&source_path, root.join("retargeted-source")).is_err());
        assert!(source_path.is_dir() && dest_path.is_dir());
        println!("PASS actual source and target parent handles pin names");

        let file = member(&from, "file.txt", false, true).unwrap();
        let original = snapshot(&file, false).unwrap();
        assert!(std::fs::rename(source_path.join("file.txt"), source_path.join("retargeted.txt")).is_err());
        absent(&to, "moved.txt", false);
        assert!(cross_parent_no_replace(&file, &to, "..\\outside.txt").is_err());
        cross_parent_no_replace(&file, &to, "moved.txt").unwrap();
        assert_eq!(snapshot(&file, false).unwrap(), original);
        absent(&from, "file.txt", false);
        let moved = member(&to, "moved.txt", false, false).unwrap();
        assert_eq!(snapshot(&moved, false).unwrap(), original);
        drop(moved);
        drop(file);
        println!("PASS actual cross-parent file move uses held source and held target, exact file ID/DACL/bytes");

        let dir = member(&from, "folder", true, true).unwrap();
        let original = snapshot(&dir, true).unwrap();
        let child_before = snapshot(&member(&dir, "child.txt", false, false).unwrap(), false).unwrap();
        absent(&to, "moved-folder", true);
        cross_parent_no_replace(&dir, &to, "moved-folder").unwrap();
        absent(&from, "folder", true);
        let moved = member(&to, "moved-folder", true, false).unwrap();
        assert_eq!(snapshot(&dir, true).unwrap(), original);
        assert_eq!(snapshot(&moved, true).unwrap(), original);
        assert_eq!(
            snapshot(&member(&moved, "child.txt", false, false).unwrap(), false).unwrap(),
            child_before
        );
        drop(moved);
        drop(dir);
        println!("PASS actual cross-parent nonempty directory move preserves directory and child ID/DACL/bytes");

        // Deterministic interleaving: actual destination creation by an
        // independent thread AFTER observing absence and while source/parents
        // are held. Kernel no-replace, not an extra precheck, must refuse.
        let file = member(&from, "race-file.txt", false, true).unwrap();
        let original = snapshot(&file, false).unwrap();
        absent(&to, "raced.txt", false);
        let race_path = dest_path.join("raced.txt");
        std::thread::spawn(move || std::fs::write(race_path, b"independent racing destination").unwrap())
            .join()
            .unwrap();
        let target = member(&to, "raced.txt", false, false).unwrap();
        let racing = snapshot(&target, false).unwrap();
        drop(target);
        let err = cross_parent_no_replace(&file, &to, "raced.txt").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        assert_eq!(snapshot(&file, false).unwrap(), original);
        assert_eq!(
            snapshot(&member(&from, "race-file.txt", false, false).unwrap(), false).unwrap(),
            original
        );
        assert_eq!(
            snapshot(&member(&to, "raced.txt", false, false).unwrap(), false).unwrap(),
            racing
        );
        println!("PASS actual interleaved destination file preserved by atomic no-replace: {err}");
        drop(file);

        let dir = member(&from, "race-folder", true, true).unwrap();
        let original = snapshot(&dir, true).unwrap();
        let child = snapshot(&member(&dir, "child.txt", false, false).unwrap(), false).unwrap();
        absent(&to, "raced-folder", true);
        let race_path = dest_path.join("raced-folder");
        std::thread::spawn(move || {
            std::fs::create_dir(&race_path).unwrap();
            std::fs::write(race_path.join("child.txt"), b"independent racing child").unwrap();
        })
        .join()
        .unwrap();
        let target = member(&to, "raced-folder", true, false).unwrap();
        let racing = snapshot(&target, true).unwrap();
        let racing_child = snapshot(&member(&target, "child.txt", false, false).unwrap(), false).unwrap();
        drop(target);
        let error = cross_parent_no_replace(&dir, &to, "raced-folder").unwrap_err();
        assert_eq!(snapshot(&dir, true).unwrap(), original);
        let source = member(&from, "race-folder", true, false).unwrap();
        assert_eq!(snapshot(&source, true).unwrap(), original);
        assert_eq!(snapshot(&member(&source, "child.txt", false, false).unwrap(), false).unwrap(), child);
        let target = member(&to, "raced-folder", true, false).unwrap();
        assert_eq!(snapshot(&target, true).unwrap(), racing);
        assert_eq!(snapshot(&member(&target, "child.txt", false, false).unwrap(), false).unwrap(), racing_child);
        drop(source);
        drop(target);
        drop(dir);
        println!("PASS actual interleaved destination directory and child retained: {error}");

        let no_delete = member(&from, "no-delete.txt", false, false).unwrap();
        let before = snapshot(&no_delete, false).unwrap();
        absent(&to, "must-not-appear.txt", false);
        let denied = cross_parent_no_replace(&no_delete, &to, "must-not-appear.txt").unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied, "{denied}");
        assert_eq!(snapshot(&no_delete, false).unwrap(), before);
        absent(&to, "must-not-appear.txt", false);
        println!("PASS actual source handle without DELETE permission cannot rename: {denied}");
    }

    // The read-only identity pin must share DELETE so a second handle can
    // obtain DELETE access after an unrelated reader releases its deny-delete
    // lock. This does not pin the name: compare identities after acquisition,
    // then let the final no-share-delete handle pin the name.
    fn acquire_same_source(
        parent: &OwnedHandle,
        name: &str,
        pin: &OwnedHandle,
        budget: std::time::Duration,
    ) -> Result<OwnedHandle> {
        let expected = identity(pin)?;
        let expected_path = PathBuf::from(final_path(parent, 0)?).join(name);
        let deadline = std::time::Instant::now() + budget;
        loop {
            match member(parent, name, false, true) {
                Ok(h) => {
                    check(identity(&h)? == expected, "initial source identity changed")?;
                    check(PathBuf::from(final_path(&h, 0)?) == expected_path, "source name changed")?;
                    let named = member(parent, name, false, false)?;
                    check(identity(&named)? == expected, "anchored source name changed")?;
                    return Ok(h);
                }
                Err(e) if e.raw_os_error() == Some(32) => {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(e);
                    }
                    std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[test]
    #[ignore = "requires disposable native Windows standard-account fixture"]
    fn native_share_lock_identity_pin_proof() {
        use std::time::{Duration, Instant};
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let root = PathBuf::from(std::env::var_os("AIC_MOVE_HANDLE_PROBE_ROOT").unwrap());
        assert_eq!(root.file_name(), Some(OsStr::new("Root")));
        assert!(root.parent().unwrap().file_name().unwrap().to_string_lossy().starts_with("aic-move-handle-"));
        let source_path = root.join("Source");
        let target_path = root.join("Target");
        std::fs::create_dir(&source_path).unwrap();
        std::fs::create_dir(&target_path).unwrap();
        for name in ["release.txt", "persistent.txt", "replaced.txt", "renamed.txt", "denied.txt"] {
            std::fs::write(source_path.join(name), format!("original {name}")).unwrap();
        }
        let (drive, names) = local_path(&root).unwrap();
        let auth = walk(drive, &names).unwrap();
        let open_parent = |name: &str| {
            let h = relative_raw(auth.last(), OsStr::new(name), FILE_TRAVERSE | 0x80,
                SHARE_READ | SHARE_WRITE, true, None).unwrap();
            plain_directory(&h).unwrap();
            assert_eq!(identity(&h).unwrap().volume, identity(auth.last()).unwrap().volume);
            h
        };
        let from = open_parent("Source");
        let to = open_parent("Target");
        assert!(std::fs::rename(&source_path, root.join("other-source")).is_err());
        assert!(std::fs::rename(&target_path, root.join("other-target")).is_err());
        let lock = |name: &str| relative_raw(&from, OsStr::new(name), GENERIC_READ,
            SHARE_READ, false, None).unwrap();
        let pin_while_locked = |name: &str| {
            let reader = lock(name);
            let pin = member(&from, name, false, false).unwrap();
            let before = snapshot(&pin, false).unwrap();
            let e = member(&from, name, false, true).err().expect("reader must deny DELETE");
            assert_eq!(e.raw_os_error(), Some(32), "{e}");
            (reader, pin, before)
        };

        let (reader, pin, before) = pin_while_locked("release.txt");
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            drop(reader);
        });
        let started = Instant::now();
        let source = acquire_same_source(&from, "release.txt", &pin, Duration::from_millis(600)).unwrap();
        let elapsed = started.elapsed();
        release.join().unwrap();
        assert!(elapsed >= Duration::from_millis(100) && elapsed < Duration::from_millis(900), "{elapsed:?}");
        assert_eq!(snapshot(&source, false).unwrap(), before);
        assert!(std::fs::rename(source_path.join("release.txt"), source_path.join("retarget.txt")).is_err());
        absent(&to, "moved.txt", false);
        cross_parent_no_replace(&source, &to, "moved.txt").unwrap();
        absent(&from, "release.txt", false);
        assert_eq!(snapshot(&member(&to, "moved.txt", false, false).unwrap(), false).unwrap(), before);
        println!("PASS lock-compatible identity pin, bounded acquisition after release {elapsed:?}, exact source identity/ACL/bytes and final name pinned");
        drop(source);
        drop(pin);

        let (reader, pin, before) = pin_while_locked("persistent.txt");
        let started = Instant::now();
        let e = acquire_same_source(&from, "persistent.txt", &pin, Duration::from_millis(160)).err().expect("persistent lock must fail");
        let elapsed = started.elapsed();
        assert_eq!(e.raw_os_error(), Some(32), "{e}");
        assert!(elapsed >= Duration::from_millis(140) && elapsed < Duration::from_millis(700), "{elapsed:?}");
        assert_eq!(snapshot(&pin, false).unwrap(), before);
        absent(&to, "persistent-target.txt", false);
        drop(reader);
        assert_eq!(snapshot(&member(&from, "persistent.txt", false, false).unwrap(), false).unwrap(), before);
        println!("PASS persistent sharing lock bounded refusal {elapsed:?}, source intact");

        // Actual source rename and replacement while the original read-only
        // pin remains open. The later DELETE handle must not authorize the
        // new object, even though it has the exact same leaf.
        let (reader, pin, before) = pin_while_locked("replaced.txt");
        drop(reader);
        std::fs::rename(source_path.join("replaced.txt"), source_path.join("original-away.txt")).unwrap();
        std::fs::write(source_path.join("replaced.txt"), b"distinct replacement").unwrap();
        let replacement = snapshot(&member(&from, "replaced.txt", false, false).unwrap(), false).unwrap();
        assert_ne!(replacement.id, before.id);
        let e = acquire_same_source(&from, "replaced.txt", &pin, Duration::from_millis(600)).err().expect("replacement must refuse");
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert_eq!(e.to_string(), "initial source identity changed");
        assert_eq!(snapshot(&pin, false).unwrap(), before);
        assert_eq!(snapshot(&member(&from, "original-away.txt", false, false).unwrap(), false).unwrap(), before);
        assert_eq!(snapshot(&member(&from, "replaced.txt", false, false).unwrap(), false).unwrap(), replacement);
        absent(&to, "replacement-target.txt", false);
        println!("PASS actual source rename+replacement while pinned refused, both identities/ACL/bytes intact");

        let (reader, pin, before) = pin_while_locked("renamed.txt");
        drop(reader);
        std::fs::rename(source_path.join("renamed.txt"), source_path.join("renamed-away.txt")).unwrap();
        let e = acquire_same_source(&from, "renamed.txt", &pin, Duration::from_millis(600)).err().expect("missing original name must refuse");
        assert_eq!(e.kind(), io::ErrorKind::NotFound, "{e}");
        assert_eq!(snapshot(&pin, false).unwrap(), before);
        absent(&from, "renamed.txt", false);
        assert_eq!(snapshot(&member(&from, "renamed-away.txt", false, false).unwrap(), false).unwrap(), before);
        absent(&to, "rename-target.txt", false);
        println!("PASS actual source renamed away, missing anchored leaf refuses");

        // A genuine access denial, not merely a missing DELETE flag.
        // Standard owner applies temporary deny ACEs to only this test's
        // parent and file; RAII removes those ACEs even on assertion unwind.
        let sid = current_user_sid().unwrap();
        let icacls = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32").join("icacls.exe");
        struct RestoreDeny { icacls: PathBuf, path: PathBuf, sid: String }
        impl Drop for RestoreDeny {
            fn drop(&mut self) {
                let s = std::process::Command::new(&self.icacls).arg(&self.path).arg("/remove:d").arg(format!("*{}", self.sid)).output();
                if !std::thread::panicking() { assert!(s.unwrap().status.success(), "restore synthetic deny ACE"); }
            }
        }
        let deny = |path: PathBuf, right: &str| {
            let result = std::process::Command::new(&icacls).arg(&path).arg("/deny").arg(format!("*{sid}:({right})")).output().unwrap();
            assert!(result.status.success(), "synthetic ACL deny setup: {:?}", result);
            RestoreDeny { icacls: icacls.clone(), path, sid: sid.clone() }
        };
        let parent_guard = deny(source_path.clone(), "DC");
        let file_guard = deny(source_path.join("denied.txt"), "DE");
        let pin = member(&from, "denied.txt", false, false).unwrap();
        let before = snapshot(&pin, false).unwrap();
        let e = acquire_same_source(&from, "denied.txt", &pin, Duration::from_millis(600)).err().expect("ACL deny must refuse");
        assert_eq!(e.raw_os_error(), Some(5), "{e}");
        assert_eq!(snapshot(&pin, false).unwrap(), before);
        absent(&to, "denied-target.txt", false);
        println!("PASS genuine ACL DELETE and DELETE_CHILD denial, source identity/ACL/bytes intact");
        drop(pin);
        drop(file_guard);
        drop(parent_guard);
    }

}
