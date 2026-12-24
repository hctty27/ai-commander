//! Native ordinary-file rename on Windows, with bounded sharing retry.
//! The authorized cap is the first source observation. All native handles
//! are opened on verified, pinned local NTFS parents; only an identical
//! physical source can be published and the kernel never replaces a target.
use super::*;
use cap_std::fs::{Dir, MetadataExt, OpenOptions, OpenOptionsExt};
use std::time::{Duration, Instant};

const READ_ATTRIBUTES: u32 = 0x80;
const SHARE_ALL: u32 = SHARE_READ | SHARE_WRITE | SHARE_DELETE;
const SHARING_VIOLATION: i32 = 32;
const WAIT_BUDGET: Duration = Duration::from_secs(5);

#[cfg(test)]
std::thread_local! {
    static PROBE_STAGE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("not entered") };
}
#[cfg(test)]
pub(crate) fn move_probe_stage(stage: &'static str) {
    PROBE_STAGE.with(|place| place.set(stage));
}
macro_rules! stage {
    ($stage:expr) => {
        #[cfg(test)]
        move_probe_stage($stage);
    }
}

fn raw_info(handle: Handle) -> Result<ByHandleFileInformation> {
    check(unsafe { GetFileType(handle) } == FILE_TYPE_DISK, "move requires disk object")?;
    let mut value = ByHandleFileInformation::default();
    win(unsafe { GetFileInformationByHandle(handle, &mut value) })?;
    Ok(value)
}

fn raw_id(handle: Handle) -> Result<FileIdInfo> {
    let mut value = FileIdInfo::default();
    win(unsafe {
        GetFileInformationByHandleEx(
            handle, FILE_ID_INFO_CLASS, (&mut value as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    })?;
    check(value.identifier != [0; 16], "empty move object identifier")?;
    Ok(value)
}

fn raw_path(handle: Handle) -> Result<PathBuf> {
    let mut words = vec![0u16; 32768];
    let n = unsafe { GetFinalPathNameByHandleW(handle, words.as_mut_ptr(), words.len() as u32, 0) };
    check(n > 0 && (n as usize) < words.len(), "cannot verify held move object path")?;
    Ok(PathBuf::from(OsString::from_wide(&words[..n as usize])))
}

fn filesystem(handle: Handle) -> Result<String> {
    let mut words = [0u16; 32];
    win(unsafe {
        GetVolumeInformationByHandleW(
            handle, ptr::null_mut(), 0, ptr::null_mut(), ptr::null_mut(),
            ptr::null_mut(), words.as_mut_ptr(), words.len() as u32,
        )
    })?;
    let end = words.iter().position(|n| *n == 0).ok_or_else(|| bad("invalid filesystem name"))?;
    String::from_utf16(&words[..end]).map_err(|_| bad("invalid filesystem name"))
}

// This is only dispatch eligibility, not a path authorization check. Literal
// ordinary names use the new implementation. Legacy spellings keep the old
// capability operation and never enter the retry path.
fn ordinary_names(path: &Path) -> Option<Vec<&OsStr>> {
    let raw = path.to_str()?;
    if raw.is_empty() { return None; }
    for part in raw.split(['\\', '/']) {
        if part.is_empty() || part == "." || part == ".." { return None; }
        component(OsStr::new(part)).ok()?;
        if part.split('.').next()?.trim_end_matches(' ').eq_ignore_ascii_case("CLOCK$") {
            return None;
        }
    }
    let names: Vec<_> = path.components().map(|p| {
        if let Component::Normal(n) = p { Some(n) } else { None }
    }).collect::<Option<Vec<_>>>()?;
    if names.is_empty() { None } else { Some(names) }
}

fn structurally_ordinary(root: &Dir, names: &[&OsStr], source: bool) -> Result<bool> {
    let mut prefix = PathBuf::new();
    for (i, name) in names.iter().enumerate() {
        let leaf = i + 1 == names.len();
        if leaf && !source { break; }
        prefix.push(name);
        stage!("cap symlink_metadata prefix/leaf");
        let m = root.symlink_metadata(&prefix)?;
        if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(false); // existing legacy one-shot, no native retry
        }
        if leaf && source {
            return Ok(m.is_file());
        }
        check(m.is_dir(), "move parent is not a directory")?;
    }
    Ok(true)
}

fn parent_chain(root: &OwnedHandle, names: &[&OsStr]) -> Result<Vec<OwnedHandle>> {
    let mut handles = Vec::new();
    for name in names {
        let parent = handles.last().unwrap_or(root);
        let h = relative_raw(parent, name, FILE_TRAVERSE | READ_ATTRIBUTES, SHARE_READ | SHARE_WRITE, true, None)?;
        plain_directory(&h)?;
        check(identity(&h)?.volume == identity(root)?.volume, "move parent volume changed")?;
        handles.push(h);
    }
    Ok(handles)
}

fn single_file(h: &OwnedHandle) -> Result<()> {
    let i = info(h)?;
    check(i.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && i.links == 1, "move requires same ordinary singly-linked file")
}

fn acquire(parent: &OwnedHandle, name: &OsStr, expected: FileIdInfo, path: &Path) -> Result<OwnedHandle> {
    let deadline = Instant::now() + WAIT_BUDGET;
    let mut attempt = 0u64;
    loop {
        match relative_raw(parent, name, DELETE_ACCESS | READ_ATTRIBUTES,
                           SHARE_READ | SHARE_WRITE, false, None) {
            Ok(h) => {
                single_file(&h)?;
                check(identity(&h)? == expected, "initial move source identity changed")?;
                check(raw_path(h.raw())? == path, "initial move source name changed")?;
                return Ok(h);
            }
            Err(error) if error.raw_os_error() == Some(SHARING_VIOLATION) => {
                attempt = attempt.saturating_add(1);
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() { return Err(error); }
                std::thread::sleep(remaining.min(Duration::from_millis((10 * attempt.min(10)).min(100))));
                if Instant::now() >= deadline { return Err(error); }
            }
            Err(error) => return Err(error),
        }
    }
}

fn rename_no_replace(source: &OwnedHandle, target: &OwnedHandle, name: &OsStr) -> Result<()> {
    let name = component(name)?;
    plain_directory(target)?;
    check(identity(source)?.volume == identity(target)?.volume, "cross-volume native move refused")?;
    let offset = std::mem::offset_of!(RenameInfo, file_name);
    let len = std::mem::size_of::<RenameInfo>() + name.len() * 2;
    let mut storage = vec![0usize; len.div_ceil(std::mem::size_of::<usize>())];
    let p = storage.as_mut_ptr().cast::<RenameInfo>();
    unsafe {
        ptr::addr_of_mut!((*p).replace_or_flags).write(0);
        ptr::addr_of_mut!((*p).root_directory).write(target.raw());
        ptr::addr_of_mut!((*p).file_name_length).write((name.len() * 2) as u32);
        ptr::copy_nonoverlapping(name.as_ptr(), storage.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>(), name.len());
    }
    let mut iosb = IoStatusBlock { status_or_pointer: 0, information: 0 };
    let status = unsafe {
        NtSetInformationFile(source.raw(), &mut iosb, storage.as_ptr().cast(), len as u32, NT_FILE_RENAME_INFORMATION_CLASS)
    };
    if status == 0 { Ok(()) }
    else { Err(io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MovePhase { SourcePinned, BeforePublish }

fn move_impl(
    root: &Path, cap: &Dir, source: &Path, target: &Path,
    mut phase: impl FnMut(MovePhase),
) -> Result<bool> {
    stage!("ordinary lexical dispatch");
    let (Some(from), Some(to)) = (ordinary_names(source), ordinary_names(target)) else { return Ok(false); };
    // Explicit structural exclusions only. No error returned by an
    // authorization, identity, ACL, or native operation becomes fallback.
    let mut root_parts = root.components();
    let drive = match root_parts.next() {
        Some(Component::Prefix(p)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d.to_ascii_uppercase(),
            _ => return Ok(false),
        },
        _ => return Ok(false),
    };
    let drive_root = format!("{}:\\", char::from(drive));
    stage!("drive classification");
    let kind = unsafe { GetDriveTypeW(wide(OsStr::new(&drive_root)).as_ptr()) };
    if matches!(kind, 2 | 4 | 5 | 6) { return Ok(false); }
    check(kind == DRIVE_FIXED, "cannot verify move drive type")?;
    stage!("cap root filesystem");
    if filesystem(cap.as_raw_handle())? != "NTFS" { return Ok(false); }
    if !structurally_ordinary(cap, &from, true)? || !structurally_ordinary(cap, &to, false)? {
        return Ok(false);
    }

    // Obtain an actual capability-derived, metadata-only identity BEFORE
    // native dispatch. The only structural fallback after this successful
    // inspection is an identified existing multiple-link file. Keep the
    // handle for singly-linked sources through the publication.
    let mut options = OpenOptions::new();
    options.access_mode(READ_ATTRIBUTES).share_mode(SHARE_ALL).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    stage!("cap metadata-only open");
    let cap_file = cap.open_with(source, &options)?;
    stage!("cap raw information");
    let cap_meta = raw_info(cap_file.as_raw_handle())?;
    check(cap_meta.attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0
        && cap_meta.links != 0, "move source type changed during classification")?;
    if cap_meta.links > 1 { return Ok(false); }
    stage!("cap raw identity");
    let expected = raw_id(cap_file.as_raw_handle())?;
    stage!("cap raw path");
    let expected_path = raw_path(cap_file.as_raw_handle())?;

    stage!("native root path/walk");
    let (drive, components) = local_path(root)?;
    let chain = walk(drive, &components)?;
    let held_root = chain.last();
    stage!("native root capability identity");
    check(identity(held_root)? == raw_id(cap.as_raw_handle())?, "authorized move root identity changed")?;
    stage!("native anchored source parents");
    let source_parents = parent_chain(held_root, &from[..from.len() - 1])?;
    stage!("native anchored target parents");
    let target_parents = parent_chain(held_root, &to[..to.len() - 1])?;
    let source_parent = source_parents.last().unwrap_or(held_root);
    let target_parent = target_parents.last().unwrap_or(held_root);
    let source_name = *from.last().unwrap();
    let target_name = *to.last().unwrap();
    stage!("native metadata-only source pin open");
    let pin = relative_raw(source_parent, source_name, READ_ATTRIBUTES, SHARE_ALL, false, None)?;
    stage!("native source pin type/identity/path");
    single_file(&pin)?;
    check(identity(&pin)? == expected && expected.volume == identity(held_root)?.volume,
        "capability and anchored source identity differ")?;
    let actual_path = raw_path(pin.raw())?;
    check(actual_path == expected_path && actual_path.parent() == Some(raw_path(source_parent.raw())?.as_path()),
        "capability and anchored source name differ")?;

    phase(MovePhase::SourcePinned);
    stage!("native bounded DELETE acquisition");
    let deleting = acquire(source_parent, source_name, expected, &actual_path)?;
    // No-share-delete pins the final name. Check actual named identity again,
    // not caller-entered letter case; ordinary NTFS case behavior is kept.
    stage!("native final named identity recheck");
    let named = relative_raw(source_parent, source_name, READ_ATTRIBUTES, SHARE_ALL, false, None)?;
    single_file(&named)?;
    check(identity(&named)? == expected && raw_path(named.raw())? == actual_path,
        "anchored move name changed")?;
    drop(named);
    phase(MovePhase::BeforePublish);
    stage!("native final source check");
    single_file(&pin)?;
    single_file(&deleting)?;
    check(raw_info(cap_file.as_raw_handle())?.links == 1
        && identity(&deleting)? == expected && raw_path(deleting.raw())? == actual_path,
        "source identity or link count changed before publication")?;
    // Publish exactly once; no retry and no legacy fallback on any error.
    stage!("native no-replace publication");
    rename_no_replace(&deleting, target_parent, target_name)?;
    stage!("native publication succeeded");
    Ok(true)
}

pub(crate) fn move_regular_if_eligible(
    root: &Path, cap: &Dir, source: &Path, target: &Path,
) -> anyhow::Result<bool> {
    Ok(move_impl(root, cap, source, target, |_| {})?)
}
#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_snapshot(path: &Path) -> (FileIdInfo, Vec<u8>, String) {
        let h = open(path, GENERIC_READ | READ_CONTROL, SHARE_ALL, false).unwrap();
        let mut owner = ptr::null_mut();
        let mut group = ptr::null_mut();
        let mut dacl = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let mask = OWNER_SECURITY_INFORMATION | 2 | DACL_SECURITY_INFORMATION;
        assert_eq!(unsafe {
            GetSecurityInfo(h.raw(), SE_FILE_OBJECT, mask, &mut owner, &mut group, &mut dacl, ptr::null_mut(), &mut sd)
        }, 0);
        let _sd = LocalAllocation(sd);
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor: *const c_void, revision: u32, information: u32,
                string: *mut *mut u16, length: *mut u32,
            ) -> i32;
        }
        let mut text = ptr::null_mut();
        let mut len = 0;
        win(unsafe { ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, mask, &mut text, &mut len) }).unwrap();
        let _text = LocalAllocation(text.cast());
        let words = unsafe { std::slice::from_raw_parts(text, len as usize) };
        let end = words.iter().position(|c| *c == 0).unwrap_or(words.len());
        (identity(&h).unwrap(), read_bytes(&h, 4096).unwrap(), String::from_utf16(&words[..end]).unwrap())
    }

    #[test]
    #[ignore = "requires disposable standard-account .NET sharing fixture"]
    fn native_root_level_sharing_stage_probe() {
        use crate::tools::Executor;
        use serde_json::json;
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        let root = PathBuf::from(std::env::var_os("AIC_MOVE_HANDLE_PROBE_ROOT").unwrap());
        assert_eq!(root.file_name(), Some(OsStr::new("Allowed")));
        assert!(root.parent().unwrap().file_name().unwrap().to_string_lossy().starts_with("aic-move-handle-"));
        let source = root.join("native-locked.txt");
        let destination = root.join("native-locked-new.txt");
        let before = fixture_snapshot(&source);
        assert!(!destination.exists());
        let executor = Executor::new(&root).unwrap().with_write(true);
        // Parent normal standard-account PowerShell process already opened
        // the exact source with .NET FileShare.Read. Signal just before the
        // same real Executor call used by foreground WSS, release after 500ms.
        std::fs::write(root.parent().unwrap().join("native-lock-start"), b"start").unwrap();
        let started = Instant::now();
        let reply = executor.invoke("move_file", &json!({
            "source":"native-locked.txt","destination":"native-locked-new.txt"
        }));
        let elapsed = started.elapsed();
        let stage = PROBE_STAGE.with(|s| s.get());
        println!("OBSERVATION root-level real Executor stage={stage}; elapsed_ms={:.3}; reply={reply}", elapsed.as_secs_f64()*1000.);
        if reply["isError"].as_bool().unwrap_or(false) {
            assert_eq!(fixture_snapshot(&source), before);
            assert!(!destination.exists());
            assert!(reply["content"][0]["text"].as_str().unwrap().contains("os error 32"), "unexpected failure: {reply}");
            assert_ne!(stage, "not entered");
            println!("PASS actual locked source identity/ACL/bytes retained, absent destination; first failed stage={stage}");
        } else {
            assert!(!source.exists());
            assert_eq!(fixture_snapshot(&destination), before);
            println!("OBSERVATION direct root-level .NET lock recovered rather than reproducing WSS; no failed-stage conclusion");
        }
    }
}
