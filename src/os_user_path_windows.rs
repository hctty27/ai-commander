//! Non-activating Windows OS-user path kernel. The caller must still authorize
//! the actual operation and use checked read / atomic mutation handles. This
//! module never grants a root capability or opens the protected Store.
use super::{OsUserPathIntent, ResolvedOsUserPath};
use anyhow::{Context, Result, bail, ensure};
use cap_std::{ambient_authority, fs::Dir};
use std::{
    collections::HashSet,
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, RawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    sync::{Arc, Mutex, OnceLock, mpsc},
};

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const DELETE_ACCESS: u32 = 0x0001_0000;
const READONLY: u32 = 1;
const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
const SHARE_READ: u32 = 1;
const SHARE_WRITE: u32 = 2;
const SHARE_DELETE: u32 = 4;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
const FILE_ID_INFO_CLASS: u32 = 18;
const FILE_TYPE_DISK: u32 = 1;
const DRIVE_FIXED: u32 = 3;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_LINKS: usize = 40;
const MAX_PROTECTED_IDS: usize = 16_384;

#[path = "os_user_windows_write.rs"]
mod existing_write;
pub(crate) use existing_write::WindowsOsUserTextOrigin;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Hash)]
struct FileId {
    volume: u64,
    identifier: [u8; 16],
}

#[repr(C)]
struct IoStatusBlock {
    status_or_pointer: usize,
    information: usize,
}
#[repr(C)]
struct RenameInfo {
    replace_or_flags: u32,
    root_directory: RawHandle,
    file_name_length: u32,
    file_name: [u16; 1],
}
#[repr(C)]
#[derive(Default)]
struct ByHandleInfo {
    attributes: u32,
    creation: [u32; 2],
    access: [u32; 2],
    write: [u32; 2],
    volume: u32,
    size_high: u32,
    size_low: u32,
    links: u32,
    index_high: u32,
    index_low: u32,
}
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationFile(
        handle: RawHandle,
        status: *mut IoStatusBlock,
        info: *const c_void,
        length: u32,
        class: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        handle: RawHandle,
        kind: u32,
        info: *mut c_void,
        size: u32,
    ) -> i32;
    fn GetFileType(handle: RawHandle) -> u32;
    fn GetFileInformationByHandle(handle: RawHandle, info: *mut ByHandleInfo) -> i32;
    fn GetDriveTypeW(root: *const u16) -> u32;
    fn CompareStringOrdinal(
        a: *const u16,
        a_len: i32,
        b: *const u16,
        b_len: i32,
        ignore_case: i32,
    ) -> i32;
}

fn file_id(handle: RawHandle) -> Result<FileId> {
    // The opened handle must be a regular disk object, not a pipe/device.
    ensure!(
        unsafe { GetFileType(handle) } == FILE_TYPE_DISK,
        "OS-user path requires disk object"
    );
    let mut id = FileId::default();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FILE_ID_INFO_CLASS,
            (&mut id as *mut FileId).cast(),
            std::mem::size_of::<FileId>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(id)
}

fn handle_attributes(file: &File) -> io::Result<u32> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo};
    let mut tag = FILE_ATTRIBUTE_TAG_INFO::default();
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo as u32,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of_val(&tag) as u32,
        )
    };
    if ok == 0 {
        return Ok(file.metadata()?.file_attributes());
    }
    Ok(tag.FileAttributes)
}

// Reuse a bounded number of threads, never a previous invocation's authorization or results.
fn check_async<T: Send + 'static>(
    lane: usize,
    check: impl FnOnce() -> Result<T> + Send + 'static,
) -> mpsc::Receiver<Result<T>> {
    type Work = Box<dyn FnOnce() + Send>;
    static WORKERS: OnceLock<Vec<mpsc::SyncSender<Work>>> = OnceLock::new();
    let workers = WORKERS.get_or_init(|| {
        (0..10)
            .filter_map(|_| {
                let (tx, rx) = mpsc::sync_channel::<Work>(1);
                std::thread::Builder::new()
                    .name("path-check".into())
                    .spawn(move || {
                        while let Ok(work) = rx.recv() {
                            work();
                        }
                    })
                    .ok()
                    .map(|_| tx)
            })
            .collect()
    });
    let (tx, rx) = mpsc::channel();
    let work: Work = Box::new(move || {
        let _ = tx.send(check());
    });
    if let Some(worker) = workers.get(lane) {
        if let Err(mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job)) =
            worker.try_send(work)
        {
            job();
        }
    } else {
        work();
    }
    rx
}

#[test]
fn windows_check_workers_drain_on_failure_and_isolate_requests() {
    let (tx, rx) = mpsc::channel();
    let failure = check_async(0, || bail!("synthetic identity mismatch"));
    let success = check_async(1, move || {
        tx.send(7)?;
        Ok(())
    });
    assert!(finish_checks([failure, success]).is_err());
    assert_eq!(rx.try_recv().unwrap(), 7);
    let results: Vec<_> = (0..32).map(|i| check_async(0, move || Ok(i))).collect();
    for (i, result) in results.into_iter().enumerate() {
        assert_eq!(result.recv().unwrap().unwrap(), i);
    }
}

fn finish_checks<const N: usize>(checks: [mpsc::Receiver<Result<()>>; N]) -> Result<()> {
    let mut result = Ok(());
    for check in checks {
        result = result.and(check.recv().context("pin worker stopped").and_then(|v| v));
    }
    result
}

type DirectoryIds = std::collections::HashMap<std::ffi::OsString, [u8; 16]>;

struct ListingSnapshot {
    ids: Option<DirectoryIds>,
    nt_parent: Option<PathBuf>,
}

// Read exact names and full 128-bit IDs from the pinned directory, never a wildcard path.
fn directory_ids(parent: &Pin, wanted: &[std::ffi::OsString]) -> Option<DirectoryIds> {
    use std::{mem::offset_of, os::windows::ffi::OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_EXTD_DIR_INFO as Entry, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo,
    };
    let mut buf = vec![0u64; 8192];
    let mut class = FileIdExtdDirectoryRestartInfo;
    let mut found = DirectoryIds::new();
    let mut count = 0;
    loop {
        buf.fill(0);
        let ok = unsafe {
            GetFileInformationByHandleEx(
                parent.file.as_raw_handle(),
                class as u32,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(buf.as_slice()) as u32,
            )
        };
        if ok == 0 {
            return (io::Error::last_os_error().raw_os_error() == Some(18)).then_some(found);
        }
        class = FileIdExtdDirectoryInfo;
        let mut data = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<u8>(),
                std::mem::size_of_val(buf.as_slice()),
            )
        };
        loop {
            count += 1;
            if count > crate::file_view::MAX_COUNT + 2 {
                return None;
            }
            let field = |at| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
            let next = field(offset_of!(Entry, NextEntryOffset))? as usize;
            let len = field(offset_of!(Entry, FileNameLength))? as usize;
            let start = offset_of!(Entry, FileName);
            if len == 0 || len > 510 || len % 2 != 0 || (next != 0 && next < start + len) {
                return None;
            }
            let attrs = field(offset_of!(Entry, FileAttributes))?;
            if attrs & (REPARSE | DIRECTORY) == 0 {
                let wide: Vec<_> = data
                    .get(start..start + len)?
                    .chunks_exact(2)
                    .map(|v| u16::from_le_bytes([v[0], v[1]]))
                    .collect();
                let name = std::ffi::OsString::from_wide(&wide);
                if wanted.binary_search(&name).is_ok() {
                    let at = offset_of!(Entry, FileId);
                    let id = data.get(at..at + 16)?.try_into().ok()?;
                    if found.insert(name, id).is_some() {
                        return None;
                    }
                }
            }
            if next == 0 {
                break;
            }
            data = data.get(next..)?;
        }
    }
}

struct Pin {
    path: PathBuf,
    file: File,
    id: FileId,
    attributes: u32,
}

#[test]
fn windows_relative_listing_binds_exact_parent_and_leaf() -> Result<()> {
    let base = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&base)?;
    let root = base.canonicalize()?;
    let leaf = std::ffi::OsStr::new("Δ旧.txt");
    let other = root.join("other");
    fs::create_dir(&other)?;
    fs::write(root.join(leaf), "a")?;
    fs::write(other.join(leaf), "b")?;
    {
        let parent = Pin::directory(&root)?;
        let child = parent.open_child(leaf, FILE_READ_ATTRIBUTES)?;
        assert_eq!(child.id, Pin::open(&root.join(leaf), true)?.id);
        assert_ne!(child.id, Pin::open(&other.join(leaf), true)?.id);
        let nt = parent.nt_path()?;
        child.check_child_name(Some(&nt), leaf)?;
        assert!(
            child
                .check_child_name(Some(&nt.join("other")), leaf)
                .is_err()
        );
        assert!(
            child
                .check_child_name(Some(&nt), std::ffi::OsStr::new("δ旧.txt"))
                .is_err()
        );
        for invalid in ["..", "other\\file", "x:meta", "NUL", "a."] {
            assert!(
                parent
                    .open_child(std::ffi::OsStr::new(invalid), FILE_READ_ATTRIBUTES)
                    .is_err()
            );
        }
    }
    fs::remove_dir_all(base)?;
    Ok(())
}

#[test]
fn windows_batch_pin_reopens_current_name_without_following_reparse_points() -> Result<()> {
    let base = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir(&base)?;
    let root = base.canonicalize()?;
    let path = root.join("批读-Δ.txt");
    fs::write(&path, "first")?;
    let first = Pin::reopen(&path, ControlScan::BatchRead)?;
    assert_eq!(first.id, Pin::open(&path, false)?.id);
    fs::rename(&path, root.join("former"))?;
    assert!(Pin::reopen(&path, ControlScan::BatchRead).is_err());
    fs::write(&path, "second")?;
    assert!(first.check_named(ControlScan::BatchRead).is_err());
    let current = Pin::reopen(&path, ControlScan::BatchRead)?;
    assert_eq!(current.id, Pin::open(&path, false)?.id);
    assert_ne!(current.id, first.id);
    let dir = root.join("target");
    let link = root.join("junction");
    fs::create_dir(&dir)?;
    let out = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(base.join("junction"))
        .arg(base.join("target"))
        .output()?;
    assert!(out.status.success());
    let alias = Pin::reopen(&link, ControlScan::BatchRead)?;
    assert_ne!(alias.attributes & REPARSE, 0);
    assert_eq!(alias.id, Pin::open(&link, false)?.id);
    assert_ne!(alias.id, Pin::open(&dir, false)?.id);
    drop((first, current, alias));
    fs::remove_dir(&link)?;
    fs::remove_dir_all(&base)?;
    Ok(())
}

impl Pin {
    fn open(path: &Path, no_delete: bool) -> Result<Self> {
        Self::open_access(path, no_delete, FILE_READ_ATTRIBUTES)
    }

    fn open_access(path: &Path, no_delete: bool, access: u32) -> Result<Self> {
        let share = SHARE_READ | SHARE_WRITE | if no_delete { 0 } else { SHARE_DELETE };
        Self::open_with_share(path, access, share)
    }

    fn open_with_share(path: &Path, access: u32, share: u32) -> Result<Self> {
        let file = OpenOptions::new()
            .access_mode(access)
            .share_mode(share)
            .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
            .open(path)?;
        Self::from_file(path.to_owned(), file)
    }

    fn from_file(path: PathBuf, file: File) -> Result<Self> {
        let attributes = handle_attributes(&file)?;
        let id = file_id(file.as_raw_handle())?;
        Ok(Self {
            path,
            file,
            id,
            attributes,
        })
    }

    fn open_child(&self, name: &std::ffi::OsStr, access: u32) -> Result<Self> {
        normal_component(name.to_str().context("invalid listing name")?)?;
        let mut wide: Vec<_> = name.encode_wide().collect();
        ensure!(wide.len() <= 255, "oversized listing name");
        let file = Self::open_native(Some(self), &mut wide, access)?;
        Self::from_file(self.path.join(name), file)
    }

    fn reopen(path: &Path, scan: ControlScan) -> Result<Self> {
        if !matches!(scan, ControlScan::BatchRead)
            || !path.is_absolute()
            || !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimDisk(_)))
        {
            return Self::open(path, false);
        }
        // Only an already canonical local \\?\X:\... pin maps directly to NT \??\X:\... .
        let mut wide: Vec<_> = path.as_os_str().encode_wide().collect();
        ensure!(
            path.as_os_str().as_encoded_bytes().starts_with(br"\\?\") && !wide.contains(&0),
            "invalid canonical pin path"
        );
        wide[1] = b'?' as u16;
        let file = Self::open_native(None, &mut wide, FILE_READ_ATTRIBUTES)?;
        Self::from_file(path.to_owned(), file)
    }

    fn open_native(parent: Option<&Self>, wide: &mut [u16], access: u32) -> Result<File> {
        use windows_sys::{
            Wdk::{
                Foundation::OBJECT_ATTRIBUTES,
                Storage::FileSystem::{
                    FILE_OPEN_FOR_BACKUP_INTENT, FILE_OPEN_REPARSE_POINT,
                    FILE_SYNCHRONOUS_IO_NONALERT, NtOpenFile,
                },
            },
            Win32::{
                Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING},
                Storage::FileSystem::SYNCHRONIZE,
                System::IO::IO_STATUS_BLOCK,
            },
        };
        ensure!(wide.len() <= 32_767, "oversized native name");
        let len = (wide.len() * 2) as u16;
        let name = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: wide.as_mut_ptr(),
        };
        // Relative children must remain pinned; a fresh absolute check must allow replacement.
        let (root, flags, share, extra) = match parent {
            Some(dir) => (dir.file.as_raw_handle(), 0, SHARE_READ | SHARE_WRITE, 0),
            None => (
                std::ptr::null_mut(),
                OBJ_CASE_INSENSITIVE,
                SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                FILE_OPEN_FOR_BACKUP_INTENT,
            ),
        };
        let attrs = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: root,
            Attributes: flags,
            ObjectName: &name,
            ..Default::default()
        };
        let mut status = IO_STATUS_BLOCK::default();
        let mut raw = std::ptr::null_mut();
        let rc = unsafe {
            NtOpenFile(
                &mut raw,
                access | SYNCHRONIZE,
                &attrs,
                &mut status,
                share,
                FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | extra,
            )
        };
        if rc < 0 {
            return Err(
                io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(rc) } as i32).into(),
            );
        }
        Ok(unsafe { File::from_raw_handle(raw) })
    }

    fn nt_path(&self) -> Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::Storage::FileSystem::{GetFinalPathNameByHandleW, VOLUME_NAME_NT};
        let mut buf = vec![0; self.path.as_os_str().len() + 256];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                self.file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                VOLUME_NAME_NT,
            )
        } as usize;
        ensure!(n != 0 && n < buf.len(), "normalized NT name unavailable");
        Ok(std::ffi::OsString::from_wide(&buf[..n]).into())
    }

    fn check_child_name(&self, nt_parent: Option<&Path>, name: &std::ffi::OsStr) -> Result<()> {
        if let Some(parent) = nt_parent {
            ensure!(
                self.nt_path()?.as_os_str() == parent.join(name).as_os_str(),
                "held listing path changed"
            );
            Ok(())
        } else {
            self.check_final_name()
        }
    }

    fn directory(path: &Path) -> Result<Self> {
        let pin = Self::open(path, true)?;
        ensure!(
            pin.attributes & DIRECTORY != 0 && pin.attributes & REPARSE == 0,
            "canonical OS-user ancestor must be an ordinary pinned directory"
        );
        Ok(pin)
    }

    fn check_final_name(&self) -> Result<()> {
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let expected = self.path.as_os_str().encode_wide();
        let mut buf = vec![0; expected.clone().count() + 1];
        let n = unsafe {
            GetFinalPathNameByHandleW(
                self.file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                0,
            )
        } as usize;
        ensure!(
            n != 0 && n < buf.len() && expected.eq(buf[..n].iter().copied()),
            "held read path changed"
        );
        Ok(())
    }

    fn single_link(&self) -> Result<bool> {
        let mut info = ByHandleInfo::default();
        if unsafe { GetFileInformationByHandle(self.file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(info.links == 1 && info.attributes & (DIRECTORY | REPARSE) == 0)
    }

    fn recheck(&self) -> Result<()> {
        self.check_named(ControlScan::Single)
    }

    fn check_named(&self, scan: ControlScan) -> Result<()> {
        ensure!(
            file_id(self.file.as_raw_handle())? == self.id,
            "OS-user held identity changed"
        );
        let named = Self::reopen(&self.path, scan)?;
        ensure!(
            named.id == self.id && named.attributes & REPARSE == self.attributes & REPARSE,
            "OS-user named identity changed"
        );
        Ok(())
    }
}

fn ordinal_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if a == b {
        return true;
    }
    let a: Vec<_> = a.encode_wide().collect();
    let b: Vec<_> = b.encode_wide().collect();
    let (Ok(an), Ok(bn)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    unsafe { CompareStringOrdinal(a.as_ptr(), an, b.as_ptr(), bn, 1) == 2 }
}

fn contains(parent: &Path, child: &Path) -> bool {
    let mut child = child.components();
    parent.components().all(|component| {
        child
            .next()
            .is_some_and(|next| ordinal_eq(component.as_os_str(), next.as_os_str()))
    })
}

fn drive(path: &Path) -> Result<u8> {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => Ok(drive.to_ascii_uppercase()),
            _ => bail!("UNC, device and non-DOS OS-user paths are not verified"),
        },
        _ => bail!("OS-user path needs a DOS drive"),
    }
}

fn fixed(path: &Path) -> Result<()> {
    let drive = drive(path)?;
    let root = [drive as u16, b':' as u16, b'\\' as u16, 0];
    ensure!(
        unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_FIXED,
        "only verified fixed local DOS drives are supported"
    );
    Ok(())
}

fn dos(path: &Path) -> Result<PathBuf> {
    let text = path
        .to_str()
        .context("OS-user path requires UTF-8 spelling")?;
    let out = PathBuf::from(text.strip_prefix("\\\\?\\").unwrap_or(text));
    ensure!(out.is_absolute(), "absolute ordinary DOS path required");
    drive(&out)?;
    Ok(out)
}

fn normal_component(component: &str) -> Result<()> {
    ensure!(
        !component.is_empty()
            && !component.ends_with([' ', '.'])
            && !component.chars().any(|x| {
                x.is_control() || matches!(x, ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\\' | '/')
            }),
        "ambiguous DOS path component refused"
    );
    let base = component
        .split('.')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    ensure!(
        !matches!(
            base.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ),
        "DOS device alias refused"
    );
    let numbered = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(
                n,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        });
    ensure!(!numbered, "DOS device alias refused");
    Ok(())
}

fn validate_components(path: &Path) -> Result<()> {
    ensure!(
        path.components().count() <= MAX_PATH_COMPONENTS,
        "OS-user path component bound exceeded"
    );
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                normal_component(name.to_str().context("non-UTF8 DOS name")?)?
            }
            Component::Prefix(prefix) => ensure!(
                matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)),
                "UNC/device path refused"
            ),
            Component::RootDir | Component::CurDir | Component::ParentDir => {}
        }
    }
    Ok(())
}

fn requested(cwd: &Path, home: &Path, input: &Path) -> Result<PathBuf> {
    let raw = input.to_str().context("OS-user request requires UTF-8")?;
    ensure!(
        !raw.is_empty() && !raw.contains('\0') && raw.len() <= 32_767,
        "invalid OS-user request"
    );
    let expanded = if raw == "~" {
        dos(home)?
    } else if let Some(tail) = raw.strip_prefix("~/") {
        // Original expands tilde slash only; tilde backslash stays literal.
        let tail = Path::new(tail);
        ensure!(
            !tail.has_root() && !matches!(tail.components().next(), Some(Component::Prefix(_))),
            "ambiguous tilde expansion refused"
        );
        dos(home)?.join(tail)
    } else {
        PathBuf::from(raw)
    };
    validate_components(&expanded)?;
    let anchor = dos(cwd)?;
    let mut components = expanded.components();
    let absolute = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(d) if !expanded.is_absolute() => {
                ensure!(
                    d.to_ascii_uppercase() == drive(&anchor)?,
                    "other-drive relative path not verified"
                );
                anchor.join(components.as_path())
            }
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => dos(&expanded)?,
            _ => bail!("unsupported UNC/device path"),
        },
        Some(Component::RootDir) => {
            let root = PathBuf::from(format!("{}:\\", drive(&anchor)? as char));
            root.join(components.as_path())
        }
        _ => anchor.join(expanded),
    };
    ensure!(
        absolute.is_absolute(),
        "OS-user resolution must not use process cwd"
    );
    let absolute = std::path::absolute(absolute)?;
    validate_components(&absolute)?;
    fixed(&absolute)?;
    Ok(absolute)
}

// Follow normal existing junction/symlink targets, and recurse only through
// missing names. A non-ENOENT OS error is not a missing path.
fn target_path(path: &Path, depth: usize, links: usize) -> Result<PathBuf> {
    ensure!(
        depth <= MAX_PATH_COMPONENTS && links <= MAX_LINKS,
        "OS-user path/link resolution bound exceeded"
    );
    match fs::canonicalize(path) {
        Ok(found) => {
            fixed(&found)?;
            validate_components(&found)?;
            Ok(found)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            let leaf = path.file_name().context("missing ordinary path leaf")?;
            let resolved_parent = target_path(parent, depth + 1, links)?;
            let candidate = resolved_parent.join(leaf);
            match fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_attributes() & REPARSE != 0 => {
                    let link = fs::read_link(&candidate)?;
                    let link = if link.is_absolute() {
                        dos(&link)?
                    } else {
                        ensure!(
                            !matches!(link.components().next(), Some(Component::Prefix(_))),
                            "drive-relative reparse target not verified"
                        );
                        dos(&resolved_parent)?.join(link)
                    };
                    ensure!(
                        link.is_absolute(),
                        "reparse resolution cannot use process cwd"
                    );
                    validate_components(&link)?;
                    target_path(&std::path::absolute(link)?, depth + 1, links + 1)
                }
                Ok(_) => Ok(candidate),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(candidate),
                Err(error) => Err(error.into()),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn recheck_chain(pins: &[Pin], scan: ControlScan) -> Result<()> {
    let (last, ancestors) = pins.split_last().context("missing pinned directory")?;
    for pin in ancestors {
        ensure!(
            file_id(pin.file.as_raw_handle())? == pin.id
                && handle_attributes(&pin.file)? & (DIRECTORY | REPARSE) == DIRECTORY,
            "held read ancestor changed"
        );
    }
    last.check_named(scan)
}

fn pin_chain(directory: &Path) -> Result<Vec<Pin>> {
    pin_chain_with_prefix(directory, &[])
}

fn pin_chain_with_prefix(directory: &Path, prefix: &[Pin]) -> Result<Vec<Pin>> {
    let mut ancestors: Vec<_> = directory.ancestors().collect();
    ancestors.reverse();
    let mut pins = Vec::with_capacity(ancestors.len());
    for ancestor in ancestors {
        if ancestor.as_os_str().is_empty() || !ancestor.is_absolute() {
            continue;
        }
        if let Some(pin) = prefix.get(pins.len()).filter(|pin| pin.path == ancestor) {
            pins.push(Pin {
                path: pin.path.clone(),
                file: pin.file.try_clone()?,
                id: pin.id,
                attributes: pin.attributes,
            });
        } else {
            pins.push(Pin::directory(ancestor)?);
        }
    }
    ensure!(
        pins.last().is_some_and(|pin| pin.path == directory),
        "missing held OS-user parent"
    );
    Ok(pins)
}

// No path-based rename, no replacement/copy/POSIX/force fallback. The
// source is the already checked held DELETE handle; the target is one
// ordinary relative leaf under the held directory capability.
fn rename_no_replace(source: &Pin, target_parent: &Dir, leaf: &Path) -> Result<()> {
    let mut components = leaf.components();
    let Some(Component::Normal(name)) = components.next() else {
        bail!("ordinary move leaf required");
    };
    ensure!(
        components.next().is_none(),
        "ordinary move requires one leaf"
    );
    normal_component(name.to_str().context("move leaf UTF-8")?)?;
    let wide: Vec<u16> = name.encode_wide().collect();
    let offset = std::mem::offset_of!(RenameInfo, file_name);
    let len = std::mem::size_of::<RenameInfo>() + wide.len() * 2;
    let mut buf = vec![0usize; len.div_ceil(std::mem::size_of::<usize>())];
    let p = buf.as_mut_ptr().cast::<RenameInfo>();
    unsafe {
        std::ptr::addr_of_mut!((*p).replace_or_flags).write(0);
        std::ptr::addr_of_mut!((*p).root_directory).write(target_parent.as_raw_handle());
        std::ptr::addr_of_mut!((*p).file_name_length).write((wide.len() * 2) as u32);
        std::ptr::copy_nonoverlapping(
            wide.as_ptr(),
            buf.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(),
            wide.len(),
        );
    }
    let mut status = IoStatusBlock {
        status_or_pointer: 0,
        information: 0,
    };
    let rc = unsafe {
        NtSetInformationFile(
            source.file.as_raw_handle(),
            &mut status,
            buf.as_ptr().cast(),
            len as u32,
            FILE_RENAME_INFORMATION_CLASS,
        )
    };
    if rc < 0 {
        return Err(
            io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(rc) } as i32).into(),
        );
    }
    Ok(())
}

// Private, same-directory binary staging on exact held native file handle.
// No rename-by-name or replacement fallback; cancellation disposes same handle.
#[repr(C)]
struct TransferSecurityAttributes {
    len: u32,
    descriptor: *mut c_void,
    inherit: i32,
}
#[repr(C)]
struct TransferDispositionInfo {
    delete_file: i32,
}
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
}
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        path: *const u16,
        access: u32,
        share: u32,
        attributes: *mut TransferSecurityAttributes,
        creation: u32,
        flags: u32,
        template: RawHandle,
    ) -> RawHandle;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn SetFileInformationByHandle(
        handle: RawHandle,
        class: u32,
        info: *const c_void,
        length: u32,
    ) -> i32;
}
struct TransferDescriptor(*mut c_void);
impl Drop for TransferDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
pub(crate) struct TransferTemp {
    pub(crate) file: File,
    id: FileId,
    published: bool,
    disposed: bool,
}
fn transfer_single(file: &File) -> Result<()> {
    let mut info = ByHandleInfo::default();
    ensure!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0,
        "transfer file metadata unavailable"
    );
    ensure!(
        info.links == 1 && info.attributes & (DIRECTORY | REPARSE) == 0,
        "transfer requires regular single-link file"
    );
    Ok(())
}
impl TransferTemp {
    pub(crate) fn cancel(&mut self) -> Result<()> {
        if self.published || self.disposed {
            return Ok(());
        }
        ensure!(
            file_id(self.file.as_raw_handle())? == self.id,
            "transfer staging identity changed"
        );
        let data = TransferDispositionInfo { delete_file: 1 };
        if unsafe {
            SetFileInformationByHandle(
                self.file.as_raw_handle(),
                4,
                (&data as *const TransferDispositionInfo).cast(),
                std::mem::size_of::<TransferDispositionInfo>() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        self.disposed = true;
        Ok(())
    }
}
impl Drop for TransferTemp {
    fn drop(&mut self) {
        let _ = self.cancel();
    }
}
/// Only constructed after a transfer destination's occupied leaf has been
/// established by the existing held resolver and revalidation. Distinct from
/// unrelated OS AlreadyExists (for example a staging-name collision).
#[derive(Debug)]
pub(crate) struct VerifiedTransferDestinationExists;
impl std::fmt::Display for VerifiedTransferDestinationExists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("verified transfer destination exists")
    }
}
impl std::error::Error for VerifiedTransferDestinationExists {}

impl OsUserPathContext {
    pub(crate) fn open_transfer_source(&self, resolved: &ResolvedOsUserPath) -> Result<File> {
        self.revalidate(resolved)?;
        // The native resolver and revalidation observed an absent entry/tail.
        // Keep all preceding identity/permission checks; no text inference.
        if resolved.guard.expected_leaf.is_none() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "transfer source missing").into());
        }
        ensure!(
            resolved.relative.components().count() == 1,
            "transfer requires regular file leaf"
        );
        let pin = Pin::open_with_share(
            &resolved.effective,
            0x8000_0000 | FILE_READ_ATTRIBUTES,
            SHARE_READ,
        )?;
        self.verify_transfer_source(resolved, &pin.file)?;
        Ok(pin.file)
    }
    pub(crate) fn verify_transfer_source(
        &self,
        resolved: &ResolvedOsUserPath,
        file: &File,
    ) -> Result<()> {
        self.revalidate(resolved)?;
        transfer_single(file)?;
        let expected = resolved
            .guard
            .expected_leaf
            .context("transfer source missing")?;
        ensure!(
            file_id(file.as_raw_handle())? == expected,
            "transfer source identity changed"
        );
        Ok(())
    }
    pub(crate) fn create_transfer_temp(
        &self,
        resolved: &ResolvedOsUserPath,
    ) -> Result<TransferTemp> {
        self.revalidate(resolved)?;
        // A multi-component absent tail means its parent was not found.
        // Do not create directories or classify existing/refused entries as missing.
        if resolved.guard.expected_leaf.is_none() && resolved.relative.components().count() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "transfer destination parent missing",
            )
            .into());
        }
        if resolved.relative.components().count() == 1 && resolved.guard.expected_leaf.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                VerifiedTransferDestinationExists,
            )
            .into());
        }
        ensure!(
            resolved.relative.components().count() == 1 && resolved.guard.expected_leaf.is_none(),
            "transfer destination must be one unoccupied leaf"
        );
        let subject = crate::os_user_identity::actual_subject(false)?;
        let sid = subject
            .as_str()
            .strip_prefix("sid:")
            .context("current owner SID required")?;
        let text: Vec<u16> = format!("O:{sid}D:P(A;;FRFWSD;;;{sid})")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut sd = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let descriptor = TransferDescriptor(sd);
        let mut attrs = TransferSecurityAttributes {
            len: std::mem::size_of::<TransferSecurityAttributes>() as u32,
            descriptor: descriptor.0,
            inherit: 0,
        };
        let path = resolved.parent_path.join(format!(
            ".aic-transfer-{}.partial",
            uuid::Uuid::new_v4().simple()
        ));
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        // GENERIC_READ | GENERIC_WRITE | DELETE, CREATE_NEW, actual token private DACL.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0xC000_0000 | DELETE_ACCESS,
                SHARE_READ,
                &mut attrs,
                1,
                0x80 | OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if raw.is_null() || raw as isize == -1 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_handle(raw) };
        let id = match file_id(file.as_raw_handle()) {
            Ok(id) => id,
            Err(error) => {
                let data = TransferDispositionInfo { delete_file: 1 };
                unsafe {
                    SetFileInformationByHandle(
                        file.as_raw_handle(),
                        4,
                        (&data as *const TransferDispositionInfo).cast(),
                        std::mem::size_of::<TransferDispositionInfo>() as u32,
                    );
                }
                return Err(error);
            }
        };
        let temp = TransferTemp {
            file,
            id,
            published: false,
            disposed: false,
        };
        transfer_single(&temp.file)?;
        self.revalidate(resolved)?;
        Ok(temp)
    }
    pub(crate) fn publish_transfer_temp(
        &self,
        resolved: &ResolvedOsUserPath,
        temp: &mut TransferTemp,
    ) -> Result<()> {
        self.revalidate(resolved)?;
        transfer_single(&temp.file)?;
        ensure!(
            !temp.published && !temp.disposed && file_id(temp.file.as_raw_handle())? == temp.id,
            "transfer staging identity changed"
        );
        let pin = Pin {
            path: PathBuf::new(),
            file: temp.file.try_clone()?,
            id: temp.id,
            attributes: 0,
        };
        rename_no_replace(&pin, &resolved.parent, &resolved.relative)?;
        temp.published = true;
        Ok(())
    }
}

// This is a change-notification handle, not a file HANDLE. It must be
// closed with FindCloseChangeNotification, including on failed snapshots.
struct TreeWatch {
    handle: usize,
    root: usize,
}

impl TreeWatch {
    fn arm(root: usize, path: &Path, required: bool) -> Result<Option<Self>> {
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE},
            Storage::FileSystem::{
                FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_DIR_NAME,
                FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_SECURITY,
                FindFirstChangeNotificationW,
            },
        };
        let path: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_ATTRIBUTES
            | FILE_NOTIFY_CHANGE_SECURITY;
        let h = unsafe { FindFirstChangeNotificationW(path.as_ptr(), 1, filter) };
        if h == INVALID_HANDLE_VALUE {
            let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if !required && matches!(code, ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) {
                return Ok(None);
            }
            bail!("control watch arm failed (root={root}, stage=arm, code={code})");
        }
        Ok(Some(Self {
            handle: h as usize,
            root,
        }))
    }

    fn poll(&self) -> u32 {
        #[cfg(test)]
        if let Some(status) = super::WATCH_RESULTS.with_borrow_mut(|q| q.pop_front()) {
            unsafe { windows_sys::Win32::Foundation::SetLastError(6) };
            return status;
        }
        unsafe {
            windows_sys::Win32::System::Threading::WaitForSingleObject(self.handle as RawHandle, 0)
        }
    }

    fn changed(watches: &[Self], stage: &str) -> Result<Option<usize>> {
        use windows_sys::Win32::Foundation::{
            GetLastError, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        let mut changed = None;
        for watch in watches {
            let root = watch.root;
            match watch.poll() {
                WAIT_TIMEOUT => {}
                WAIT_OBJECT_0 => changed = Some(root),
                WAIT_FAILED => {
                    let code = unsafe { GetLastError() };
                    bail!("control watch wait failed (root={root}, stage={stage}, code={code})");
                }
                status => bail!(
                    "unexpected control watch status (root={root}, stage={stage}, status={status})"
                ),
            }
        }
        Ok(changed)
    }
}

impl Drop for TreeWatch {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Storage::FileSystem::FindCloseChangeNotification(
                self.handle as RawHandle,
            );
        }
    }
}

#[test]
fn windows_control_snapshot_arm_error_redacts_path() {
    let absent = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let error = TreeWatch::arm(7, &absent, false)
        .err()
        .expect("absent root");
    let message = error.to_string();
    let code = message
        .strip_prefix("control watch arm failed (root=7, stage=arm, code=")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap();
    assert_ne!(code.parse::<u32>().unwrap(), 0);
}

#[derive(Clone, Copy)]
enum ControlScan {
    Single,
    AllowRebuild,
    BatchRead,
}

struct Protected {
    path: PathBuf,
    pins: Arc<[Pin]>,
    directory: bool,
}

pub(crate) struct PathGuard {
    read_pin: Option<Arc<Pin>>,
    parent_pins: Arc<[Pin]>,
    expected_leaf: Option<FileId>,
    intent: OsUserPathIntent,
}

pub(crate) struct OsUserPathContext {
    cwd: PathBuf,
    home: PathBuf,
    cwd_pins: Arc<[Pin]>,
    home_pins: Arc<[Pin]>,
    protected: Vec<Protected>,
    startup_paths: Vec<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    seen_protected_ids: Arc<Mutex<HashSet<FileId>>>,
    read_watches: Mutex<Option<Vec<TreeWatch>>>,
}

// Bound to one read invocation. A batch retains at most one parent chain;
// every operand still needs its own named, no-follow, no-delete handle.
pub(crate) struct ReadListingId(FileId);

pub(crate) struct ReadScope<'a> {
    ctx: &'a OsUserPathContext,
    parent: Option<(Arc<[Pin]>, Dir)>,
}

impl ReadScope<'_> {
    // Only an exact sibling can use the read handle itself to prove canonical spelling.
    fn sibling(&self, requested: &Path) -> Option<Pin> {
        let parent = self.parent.as_ref()?.0.last()?;
        let path = parent.path.join(requested.file_name()?);
        if dos(&path).ok()?.as_os_str() != requested.as_os_str()
            || !self.ctx.is_disjoint_from_protected(&path)
        {
            return None;
        }
        self.ctx.check_allowed(&path).ok()?;
        let pin = parent
            .open_child(
                requested.file_name()?,
                windows_sys::Win32::Foundation::GENERIC_READ,
            )
            .ok()?;
        if pin.attributes & REPARSE != 0 {
            return None;
        }
        pin.check_final_name().ok()?;
        Some(pin)
    }

    pub(crate) fn resolve(&mut self, path: &Path) -> Result<ResolvedOsUserPath> {
        let requested = requested(&self.ctx.cwd, &self.ctx.home, path)?;
        let sibling = self.sibling(&requested);
        let effective = match &sibling {
            Some(pin) => pin.path.clone(),
            None => target_path(&requested, 0, 0)?,
        };
        self.ctx.check_allowed(&effective)?;
        if effective.file_name().is_some()
            && dos(&effective)? == requested
            && self.ctx.is_disjoint_from_protected(&effective)
            && let Some(pin) = sibling.or_else(|| {
                Pin::open_access(
                    &effective,
                    true,
                    windows_sys::Win32::Foundation::GENERIC_READ,
                )
                .ok()
            })
            && pin.attributes & REPARSE == 0
            && (pin.attributes & DIRECTORY != 0 || pin.single_link()?)
        {
            let parent_path = effective.parent().context("missing read parent")?;
            if self
                .parent
                .as_ref()
                .and_then(|(pins, _)| pins.last())
                .is_none_or(|p| p.path != parent_path)
            {
                let pins = pin_chain_with_prefix(parent_path, &self.ctx.cwd_pins)?;
                let dir = Dir::open_ambient_dir(parent_path, ambient_authority())?;
                self.parent = Some((pins.into(), dir));
            }
            let (pins, dir) = self.parent.as_ref().context("missing read parent")?;
            self.ctx.check_read_ids(&pin, pins)?;
            return Ok(ResolvedOsUserPath {
                requested,
                parent_path: parent_path.to_owned(),
                relative: PathBuf::from(effective.file_name().context("missing read leaf")?),
                effective,
                parent: dir.try_clone()?,
                guard: PathGuard {
                    parent_pins: pins.clone(),
                    expected_leaf: Some(pin.id),
                    intent: OsUserPathIntent::Target,
                    read_pin: Some(Arc::new(pin)),
                },
            });
        }
        self.ctx.resolve(path, OsUserPathIntent::Target)
    }
}

impl PathGuard {
    pub(crate) fn is_direct_read(&self) -> bool {
        self.read_pin.is_some()
    }

    pub(crate) fn read_file(&self) -> Result<Option<cap_std::fs::File>> {
        match &self.read_pin {
            Some(pin) if pin.attributes & DIRECTORY == 0 => {
                Ok(Some(cap_std::fs::File::from_std(pin.file.try_clone()?)))
            }
            _ => Ok(None),
        }
    }
}

fn existing_id(path: &Path) -> Result<Option<FileId>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(Pin::open(path, false)?.id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn snapshot_tree(
    path: &Path,
    ids: &mut HashSet<FileId>,
    visits: &mut usize,
    depth: usize,
) -> Result<()> {
    *visits += 1;
    ensure!(
        depth <= MAX_PATH_COMPONENTS
            && *visits <= MAX_PROTECTED_IDS
            && ids.len() < MAX_PROTECTED_IDS,
        "protected identity snapshot exceeds bound"
    );
    let pin = Pin::open(path, false).with_context(|| {
        if path
            .file_name()
            .is_some_and(|name| name == std::ffi::OsStr::new(".os-user-pair.lock"))
        {
            "protected local operation-lock identity could not be opened"
        } else {
            "protected control-tree identity entry could not be opened"
        }
    })?;
    ensure!(
        pin.attributes & REPARSE == 0,
        "unexpected reparse object in protected control tree"
    );
    ids.insert(pin.id);
    if pin.attributes & DIRECTORY != 0 {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            snapshot_tree(&entry.path(), ids, visits, depth + 1)?;
        }
    }
    Ok(())
}

impl OsUserPathContext {
    pub(crate) fn new(cwd: &Path, home: &Path, protected: &[PathBuf]) -> Result<Self> {
        let cwd = fs::canonicalize(cwd)?;
        let home = fs::canonicalize(home)?;
        fixed(&cwd)?;
        fixed(&home)?;
        let cwd_pins = pin_chain(&cwd)?;
        let home_pins = pin_chain(&home)?;
        ensure!(
            !protected.is_empty(),
            "OS-user private control paths are required"
        );
        let mut controls = Vec::new();
        let mut ids = HashSet::new();
        let mut visits = 0;
        for path in protected {
            let path = fs::canonicalize(path)?;
            fixed(&path)?;
            let pin = Pin::open(&path, false)?;
            ensure!(
                pin.attributes & REPARSE == 0,
                "protected path must be ordinary"
            );
            let directory = pin.attributes & DIRECTORY != 0;
            let parent = if directory {
                path.as_path()
            } else {
                path.parent().context("protected path parent")?
            };
            let pins = pin_chain(parent)?;
            snapshot_tree(&path, &mut ids, &mut visits, 0)?;
            controls.push(Protected {
                path,
                pins: pins.into(),
                directory,
            });
        }
        let startup_paths = crate::agent_self_protection::startup_paths(&home, protected);
        Ok(Self {
            cwd,
            home,
            startup_paths,
            cwd_pins: cwd_pins.into(),
            home_pins: home_pins.into(),
            protected: controls,
            allowed_roots: Vec::new(),
            seen_protected_ids: Arc::new(Mutex::new(ids)),
            read_watches: Mutex::new(None),
        })
    }

    /// Optional narrowing allowlist (used by local stdio `--allow-dir`).
    /// Never widens authority beyond the current OS account or protected paths.
    pub(crate) fn with_allowed_roots(mut self, roots: &[PathBuf]) -> Result<Self> {
        let mut normalized = Vec::with_capacity(roots.len());
        for root in roots {
            let real = fs::canonicalize(root)?;
            fixed(&real)?;
            validate_components(&real)?;
            let pin = Pin::open(&real, false)?;
            ensure!(
                pin.attributes & REPARSE == 0 && pin.attributes & DIRECTORY != 0,
                "--allow-dir must be an existing ordinary directory"
            );
            for control in &self.protected {
                ensure!(
                    !contains(&control.path, &real),
                    "--allow-dir cannot point inside a protected control path"
                );
            }
            normalized.push(real);
        }
        normalized.sort();
        normalized.dedup();
        self.allowed_roots = normalized;
        Ok(self)
    }

    pub(crate) fn allowed_roots(&self) -> &[PathBuf] {
        &self.allowed_roots
    }

    pub(crate) fn check_allowed(&self, path: &Path) -> Result<()> {
        if self.allowed_roots.is_empty() {
            return Ok(());
        }
        ensure!(
            self.allowed_roots.iter().any(|root| contains(root, path)),
            "path outside configured --allow-dir directories"
        );
        Ok(())
    }

    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    /// True only when `dir_effective` is neither inside any protected control
    /// path nor an ancestor of one. Used by read-only search traversal to avoid
    /// repeating full ancestor/control-tree snapshots on verified single-link
    /// ordinary files inside a pinned directory handle.
    pub(crate) fn is_disjoint_from_protected(&self, dir_effective: &Path) -> bool {
        self.protected.iter().all(|control| {
            !contains(&control.path, dir_effective) && !contains(dir_effective, &control.path)
        })
    }

    fn protected_ids(&self) -> Result<HashSet<FileId>> {
        let mut seen = self
            .seen_protected_ids
            .lock()
            .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
        let mut now = HashSet::new();
        let mut visits = 0;
        for control in &self.protected {
            // Lanes 7..10 never take the identity mutex held by the caller.
            let checks = [7, 8, 9].map(|lane| {
                let pins = control.pins.clone();
                check_async(lane, move || {
                    pins.iter()
                        .skip(lane - 7)
                        .step_by(4)
                        .try_for_each(Pin::recheck)
                })
            });
            let local = control
                .pins
                .iter()
                .skip(3)
                .step_by(4)
                .try_for_each(Pin::recheck);
            finish_checks(checks)?;
            local?;
            // Directory roots are pinned. Explicit file controls may be
            // atomically replaced by the device itself: retain old IDs and
            // add current IDs without holding a no-delete file handle.
            if !control.directory && !control.path.exists() {
                bail!("protected control file disappeared");
            }
            snapshot_tree(&control.path, &mut now, &mut visits, 0)?;
        }
        seen.extend(now);
        ensure!(
            seen.len() <= MAX_PROTECTED_IDS,
            "protected identity history exceeds bound"
        );
        Ok(seen.clone())
    }

    fn refresh_read_controls(&self, scan: ControlScan) -> Result<()> {
        let mut watches = self
            .read_watches
            .lock()
            .map_err(|_| anyhow::anyhow!("control watch lock poisoned"))?;
        // Explicit protected files can be atomically replaced without a
        // directory watch signal. Recheck their current identity and every
        // protected root even when all subtree notifications are quiet.
        {
            let mut ids = self
                .seen_protected_ids
                .lock()
                .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
            for control in &self.protected {
                recheck_chain(&control.pins, scan)?;
                if !control.directory {
                    let pin = Pin::reopen(&control.path, scan)?;
                    ensure!(
                        pin.attributes & (DIRECTORY | REPARSE) == 0,
                        "protected file changed type"
                    );
                    ids.insert(pin.id);
                }
            }
            ensure!(
                ids.len() <= MAX_PROTECTED_IDS,
                "protected identity history exceeds bound"
            );
        }
        let mut require_watch = watches.is_some();
        if let Some(cached) = watches.take()
            && TreeWatch::changed(&cached, "cache")?.is_none()
        {
            *watches = Some(cached);
            return Ok(());
        }
        let mut attempts = 0;
        loop {
            attempts += 1;
            let mut armed = Vec::new();
            let mut complete = true;
            for (root, control) in self
                .protected
                .iter()
                .enumerate()
                .filter(|(_, c)| c.directory)
            {
                match TreeWatch::arm(root, &control.path, require_watch)? {
                    Some(watch) => armed.push(watch),
                    // Unsupported volumes require an uncached full scan, never a downgrade after a signal.
                    None => complete = false,
                }
            }
            // Keep IDs observed even in a discarded scan: a protected file can move out.
            self.protected_ids()?;
            let Some(root) = TreeWatch::changed(&armed, "scan")? else {
                if complete {
                    *watches = Some(armed);
                }
                return Ok(());
            };
            ensure!(
                complete
                    && attempts == 1
                    && matches!(scan, ControlScan::AllowRebuild | ControlScan::BatchRead),
                "control tree changed during snapshot (root={root}, stage=scan, attempts={attempts})"
            );
            require_watch = true;
        }
    }

    pub(crate) fn begin_read(&self) -> Result<ReadScope<'_>> {
        self.check_allowed(&self.cwd)?;
        // Independent pinned chains require the same fresh identity checks.
        // Use the existing bounded workers rather than serialize cwd/home
        // before checking controls. Drain both workers even on failure.
        let cwd_pins = self.cwd_pins.clone();
        let home_pins = self.home_pins.clone();
        let cwd = check_async(0, move || {
            recheck_chain(&cwd_pins, ControlScan::AllowRebuild)
        });
        let home = check_async(1, move || {
            recheck_chain(&home_pins, ControlScan::AllowRebuild)
        });
        let controls = self
            .protected
            .iter()
            .try_for_each(|control| recheck_chain(&control.pins, ControlScan::AllowRebuild));
        finish_checks([cwd, home])?;
        controls?;
        self.refresh_read_controls(ControlScan::AllowRebuild)?;
        let ids = self
            .seen_protected_ids
            .lock()
            .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
        ensure!(
            self.cwd_pins.iter().all(|p| !ids.contains(&p.id)),
            "protected cwd identity refused"
        );
        Ok(ReadScope {
            ctx: self,
            parent: None,
        })
    }

    fn check_read_ids(&self, pin: &Pin, pins: &[Pin]) -> Result<()> {
        let seen = self
            .seen_protected_ids
            .lock()
            .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
        ensure!(
            !seen.contains(&pin.id) && pins.iter().all(|p| !seen.contains(&p.id)),
            "protected read identity refused"
        );
        Ok(())
    }

    // Only direct single-link files under an already pinned, disjoint directory
    // use this path. Aliases, directories and hard links need full resolution.
    fn ordinary_child(
        parent: &Pin,
        seen: &Mutex<HashSet<FileId>>,
        directory: Option<&ListingSnapshot>,
        name: &std::ffi::OsStr,
    ) -> Result<Option<ReadListingId>> {
        if parent.attributes & DIRECTORY == 0
            || name.to_str().is_none_or(|s| normal_component(s).is_err())
        {
            return Ok(None);
        }
        let path = parent.path.join(name);
        if path.components().count() > MAX_PATH_COMPONENTS || path.as_os_str().len() > 32_767 {
            return Ok(None);
        }
        let expected = match directory.and_then(|d| d.ids.as_ref()) {
            Some(ids) => match ids.get(name) {
                Some(id) => Some(id),
                None => return Ok(None),
            },
            None => None,
        };
        // The already canonical, no-delete parent pins the exact directory.
        // Native relative open is exact-case and does not follow the leaf.
        let Ok(pin) = parent.open_child(name, FILE_READ_ATTRIBUTES) else {
            return Ok(None);
        };
        if !pin.single_link()?
            || seen
                .lock()
                .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?
                .contains(&pin.id)
        {
            return Ok(None);
        }
        ensure!(
            pin.id.volume == parent.id.volume
                && expected.is_none_or(|id| pin.id.identifier == *id)
                && file_id(pin.file.as_raw_handle())? == pin.id
                && pin.single_link()?,
            "directory entry identity changed"
        );
        pin.check_child_name(directory.and_then(|d| d.nt_parent.as_deref()), name)?;
        Ok(Some(ReadListingId(pin.id)))
    }

    pub(crate) fn ordinary_children(
        &self,
        current: &ResolvedOsUserPath,
        names: &[std::ffi::OsString],
    ) -> Result<Vec<Option<ReadListingId>>> {
        let Some(parent) = &current.guard.read_pin else {
            return Ok(names.iter().map(|_| None).collect());
        };
        // Streaming pages are not sorted and must not rescan the directory per page.
        let ids = (current.guard.intent == OsUserPathIntent::Target
            && names.len() >= 32
            && names.is_sorted())
        .then(|| directory_ids(parent, names))
        .flatten();
        // Both ordinary listings and unsorted streaming pages use the same
        // exact pinned-directory open; no rescanning per page.
        parent.check_final_name()?;
        let directory = Some(Arc::new(ListingSnapshot {
            ids,
            nt_parent: parent.nt_path().ok(),
        }));
        let mut parts = names.chunks(names.len().div_ceil(8).max(16));
        let first = parts.next().unwrap_or_default();
        let checks: Vec<_> = parts
            .enumerate()
            .map(|(lane, names)| {
                let names = names.to_vec();
                let parent = parent.clone();
                let seen = self.seen_protected_ids.clone();
                let directory = directory.clone();
                check_async(lane, move || {
                    names
                        .iter()
                        .map(|name| {
                            Self::ordinary_child(&parent, &seen, directory.as_deref(), name)
                        })
                        .collect::<Result<Vec<_>>>()
                })
            })
            .collect();
        let mut ids: Result<Vec<_>> = first
            .iter()
            .map(|name| {
                Self::ordinary_child(parent, &self.seen_protected_ids, directory.as_deref(), name)
            })
            .collect();
        for check in checks {
            let part = check
                .recv()
                .context("listing worker stopped")
                .and_then(|v| v);
            ids = ids.and_then(|mut out| {
                out.extend(part?);
                Ok(out)
            });
        }
        parent.check_final_name()?;
        ids
    }

    pub(crate) fn validate_list_ids(&self, listed: &[ReadListingId]) -> Result<()> {
        // The listing retains IDs, not no-delete handles for every child.
        self.refresh_read_controls(ControlScan::Single)?;
        let seen = self
            .seen_protected_ids
            .lock()
            .map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
        ensure!(
            listed.iter().all(|id| !seen.contains(&id.0)),
            "listed file became protected during read"
        );
        Ok(())
    }

    pub(crate) fn resolve(
        &self,
        path: &Path,
        intent: OsUserPathIntent,
    ) -> Result<ResolvedOsUserPath> {
        let home = self.home_pins.clone();
        let home = check_async(1, move || home.iter().try_for_each(Pin::recheck));
        let cwd = self.cwd_pins.iter().try_for_each(Pin::recheck);
        finish_checks([home])?;
        cwd?;
        let requested = requested(&self.cwd, &self.home, path)?;
        let effective = match intent {
            OsUserPathIntent::Target => target_path(&requested, 0, 0)?,
            OsUserPathIntent::Entry | OsUserPathIntent::TraversalEntry => {
                match (requested.parent(), requested.file_name()) {
                    (Some(parent), Some(leaf)) => target_path(parent, 0, 0)?.join(leaf),
                    _ => bail!("OS-user entry operation cannot target a drive root"),
                }
            }
        };
        fixed(&effective)?;
        validate_components(&effective)?;
        self.check_allowed(&effective)?;
        let protected_ids = self.protected_ids()?;
        use crate::agent_self_protection::within;
        for startup in &self.startup_paths {
            ensure!(
                !within(startup, &requested)
                    && !within(startup, &effective)
                    && (!matches!(intent, OsUserPathIntent::Entry) || !within(&effective, startup)),
                "protected AI Commander startup path"
            );
        }
        for control in &self.protected {
            ensure!(
                !contains(&control.path, &effective),
                "protected OS-user control path refused"
            );
            if matches!(intent, OsUserPathIntent::Entry) {
                ensure!(
                    !contains(&effective, &control.path),
                    "entry ancestor contains protected control state"
                );
            }
        }
        if matches!(intent, OsUserPathIntent::Target) {
            match fs::symlink_metadata(&effective) {
                Ok(meta) => ensure!(
                    meta.file_attributes() & REPARSE == 0,
                    "canonical target became a reparse point"
                ),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        let expected_leaf = existing_id(&effective)?;
        if let Some(id) = expected_leaf {
            ensure!(
                !protected_ids.contains(&id),
                "protected control identity refused"
            );
        }
        // For a final reparse entry the parent is canonical, but a link to a
        // protected control must still be denied even if moving the link
        // rather than its target. No reparse entry operation is activated here.
        if matches!(
            intent,
            OsUserPathIntent::Entry | OsUserPathIntent::TraversalEntry
        ) {
            if let Ok(meta) = fs::symlink_metadata(&effective) {
                if meta.file_attributes() & REPARSE != 0 {
                    let target = target_path(&effective, 0, 0)?;
                    self.check_allowed(&target)?;
                    for control in &self.protected {
                        ensure!(
                            !contains(&control.path, &target)
                                && (!matches!(intent, OsUserPathIntent::Entry)
                                    || !contains(&target, &control.path)),
                            "protected control alias refused"
                        );
                    }
                    if let Some(id) = existing_id(&target)? {
                        ensure!(
                            !protected_ids.contains(&id),
                            "protected alias identity refused"
                        );
                    }
                }
            }
        }
        let mut parent = if effective.file_name().is_none() {
            effective.as_path()
        } else {
            effective.parent().context("missing effective parent")?
        };
        while !parent.is_dir() {
            match fs::symlink_metadata(parent) {
                Ok(_) => bail!("OS-user parent is not an ordinary directory"),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    parent = parent.parent().context("no existing OS-user ancestor")?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        let parent_path = parent.to_owned();
        let suffix = effective.strip_prefix(&parent_path)?;
        let relative = if suffix.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            suffix.to_owned()
        };
        ensure!(
            !relative.components().any(|part| matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )),
            "unsafe parent-relative path"
        );
        let parent_pins = pin_chain_with_prefix(&parent_path, &self.cwd_pins)?;
        for pin in &parent_pins {
            ensure!(
                !protected_ids.contains(&pin.id),
                "protected ancestor identity refused"
            );
        }
        let parent = Dir::open_ambient_dir(&parent_path, ambient_authority())?;
        ensure!(
            file_id(parent.as_raw_handle())?
                == parent_pins.last().context("missing parent pin")?.id,
            "OS-user parent capability identity changed"
        );
        for pin in &parent_pins {
            pin.recheck()?;
        }
        ensure!(
            existing_id(&effective)? == expected_leaf,
            "OS-user leaf changed during resolution"
        );
        Ok(ResolvedOsUserPath {
            requested,
            effective,
            parent_path,
            parent,
            relative,
            guard: PathGuard {
                read_pin: None,
                parent_pins: parent_pins.into(),
                expected_leaf,
                intent,
            },
        })
    }

    pub(crate) fn pin_traversal(&self, entry: &mut ResolvedOsUserPath) -> Result<()> {
        ensure!(
            entry.guard.intent == OsUserPathIntent::TraversalEntry,
            "expected traversal entry"
        );
        if dos(&entry.effective)? == entry.requested
            && self.is_disjoint_from_protected(&entry.effective)
        {
            let Ok(pin) = Pin::open(&entry.effective, true) else {
                return Ok(());
            };
            ensure!(
                Some(pin.id) == entry.guard.expected_leaf,
                "traversal identity changed"
            );
            ensure!(
                pin.attributes & REPARSE == 0,
                "streaming listing skips reparse entries"
            );
            // Noncanonical casing and short names still require full traversal revalidation.
            if (pin.attributes & DIRECTORY != 0 || pin.single_link()?)
                && fs::canonicalize(&entry.effective)? == entry.effective
            {
                pin.check_final_name()?;
                entry.guard.read_pin = Some(Arc::new(pin));
            }
        }
        Ok(())
    }

    /// Read-only traversal must skip every final reparse point (including
    /// directory junctions). Inspect a native no-follow handle and compare its
    /// FileID to the exact retained guard; no ambient path fallback.
    pub(crate) fn is_reparse_entry(&self, resolved: &ResolvedOsUserPath) -> Result<bool> {
        self.revalidate(resolved)?;
        let expected = resolved
            .guard
            .expected_leaf
            .context("search entry missing")?;
        let pin = Pin::open(&resolved.effective, false)?;
        ensure!(pin.id == expected, "search entry identity changed");
        let reparse = pin.attributes & REPARSE != 0;
        self.revalidate(resolved)?;
        Ok(reparse)
    }

    /// Move an ordinary file or directory by its DELETE handle, relative to
    /// the held destination parent. Never copy across volumes or replace.
    pub(crate) fn move_existing_entry(
        &self,
        source: &ResolvedOsUserPath,
        target: &ResolvedOsUserPath,
    ) -> Result<()> {
        ensure!(
            matches!(source.guard.intent, OsUserPathIntent::Entry)
                && matches!(target.guard.intent, OsUserPathIntent::Entry),
            "move requires entry-mode paths"
        );
        self.revalidate(source)?;
        self.revalidate(target)?;
        let expected = source.guard.expected_leaf.context("move source missing")?;
        ensure!(
            target.guard.expected_leaf.is_none(),
            "move destination exists; no overwrite"
        );
        ensure!(
            source.relative.components().count() == 1 && target.relative.components().count() == 1,
            "move requires existing ordinary parent and a single leaf"
        );
        let source_parent = file_id(source.parent.as_raw_handle())?;
        let target_parent = file_id(target.parent.as_raw_handle())?;
        ensure!(
            source_parent.volume == target_parent.volume && expected.volume == target_parent.volume,
            "cross-volume move not verified"
        );
        let pin = Pin::open_access(
            &source.effective,
            true,
            DELETE_ACCESS | FILE_READ_ATTRIBUTES,
        )?;
        ensure!(
            pin.id == expected && pin.attributes & (REPARSE | READONLY) == 0,
            "move requires exact ordinary writable file or directory"
        );
        if pin.attributes & DIRECTORY != 0 {
            pin.check_final_name()?;
            ensure!(
                !contains(&source.effective, &target.effective)
                    && !self
                        .allowed_roots
                        .iter()
                        .any(|root| contains(&source.effective, root)),
                "cannot move a directory into itself or relocate an allowed root"
            );
        } else {
            ensure!(
                pin.single_link()?,
                "move source hardlink identity ambiguous"
            );
        }
        self.revalidate(source)?;
        self.revalidate(target)?;
        ensure!(
            file_id(pin.file.as_raw_handle())? == expected,
            "held move source identity changed"
        );
        rename_no_replace(&pin, &target.parent, &target.relative)?;
        ensure!(
            file_id(pin.file.as_raw_handle())? == expected,
            "held moved identity changed"
        );
        self.revalidate_parent(source)?;
        self.revalidate_parent(target)?;
        let post = self.resolve(&target.requested, OsUserPathIntent::Entry)?;
        ensure!(
            self.same_existing_entry(source, &post)?,
            "moved target identity differs"
        );
        ensure!(
            existing_id(&source.effective)?.is_none(),
            "move source name unexpectedly retained"
        );
        Ok(())
    }

    /// Compare cached identities of two successfully resolved existing entries.
    /// The caller must independently retain/revalidate both guards and resolve
    /// the post-operation entry; equality is not an atomic mutation guarantee.
    pub(crate) fn same_existing_entry(
        &self,
        before: &ResolvedOsUserPath,
        after: &ResolvedOsUserPath,
    ) -> Result<bool> {
        Ok(before.guard.expected_leaf.is_some()
            && before.guard.expected_leaf == after.guard.expected_leaf)
    }

    /// Recheck the held parent identity after an intentional atomic
    /// mutation. The expected old leaf ID does not survive replacement.
    pub(crate) fn revalidate_parent(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        self.check_allowed(&resolved.effective)?;
        let check_all = |lane, pins: Arc<[Pin]>| {
            check_async(lane, move || pins.iter().try_for_each(Pin::recheck))
        };
        let cwd = check_all(0, self.cwd_pins.clone());
        let home = check_all(1, self.home_pins.clone());
        let parents = check_all(2, resolved.guard.parent_pins.clone());
        let protected = self.protected_ids();
        finish_checks([cwd, home, parents])?;
        let protected = protected?;
        for pin in resolved.guard.parent_pins.iter() {
            ensure!(
                !protected.contains(&pin.id),
                "protected parent identity refused"
            );
        }
        ensure!(
            file_id(resolved.parent.as_raw_handle())?
                == resolved
                    .guard
                    .parent_pins
                    .last()
                    .context("missing held parent")?
                    .id,
            "OS-user parent handle changed"
        );
        Ok(())
    }

    /// Recheck before operation; read dispatch must discard data if after-read
    /// recheck fails. A mutation must instead bind its actual opened target
    /// and use the existing atomic kernel; path pre/post alone cannot undo I/O.
    pub(crate) fn revalidate(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        self.revalidate_with_scan(resolved, ControlScan::AllowRebuild)
    }

    pub(crate) fn revalidate_batch(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        self.revalidate_with_scan(resolved, ControlScan::BatchRead)
    }

    pub(super) fn revalidate_write(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        self.revalidate_with_scan(resolved, ControlScan::Single)
    }

    fn revalidate_with_scan(&self, resolved: &ResolvedOsUserPath, scan: ControlScan) -> Result<()> {
        if let Some(pin) = &resolved.guard.read_pin {
            let pins = &resolved.guard.parent_pins;
            let parent = pins.last().context("missing read parent")?;
            ensure!(
                file_id(resolved.parent.as_raw_handle())? == parent.id,
                "read parent changed"
            );
            self.check_allowed(&resolved.effective)?;
            let check =
                |lane, pins: Arc<[Pin]>| check_async(lane, move || recheck_chain(&pins, scan));
            let cwd = check(0, self.cwd_pins.clone());
            let home = check(1, self.home_pins.clone());
            let parent_chain = check(2, pins.clone());
            let leaf = pin.clone();
            let identity = check_async(3, move || leaf.check_named(scan));
            let controls = self.refresh_read_controls(scan);
            finish_checks([cwd, home, parent_chain, identity])?;
            controls?;
            ensure!(
                pin.attributes & DIRECTORY != 0 || pin.single_link()?,
                "read link changed"
            );
            pin.check_final_name()?;
            return self.check_read_ids(pin, pins);
        }
        // resolve already rechecks cwd, home, protected IDs and every named
        // ancestor. Compare the retained handles against that same snapshot.
        let current = self.resolve(&resolved.requested, resolved.guard.intent)?;
        let held = &resolved.guard.parent_pins;
        let named = &current.guard.parent_pins;
        ensure!(held.len() == named.len(), "OS-user parent chain changed");
        for (before, after) in held.iter().zip(named.iter()) {
            ensure!(
                before.path == after.path
                    && before.id == after.id
                    && file_id(before.file.as_raw_handle())? == after.id,
                "OS-user ancestor identity changed"
            );
        }
        ensure!(
            current.effective == resolved.effective
                && current.parent_path == resolved.parent_path
                && current.relative == resolved.relative
                && current.guard.expected_leaf == resolved.guard.expected_leaf
                && file_id(current.parent.as_raw_handle())?
                    == file_id(resolved.parent.as_raw_handle())?,
            "OS-user target identity changed"
        );
        Ok(())
    }
}
