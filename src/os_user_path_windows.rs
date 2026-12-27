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
        io::{AsRawHandle, RawHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    sync::Mutex,
};

const FILE_READ_ATTRIBUTES: u32 = 0x80;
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

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Hash)]
struct FileId {
    volume: u64,
    identifier: [u8; 16],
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

struct Pin {
    path: PathBuf,
    file: File,
    id: FileId,
    attributes: u32,
}

impl Pin {
    fn open(path: &Path, no_delete: bool) -> Result<Self> {
        let share = SHARE_READ | SHARE_WRITE | if no_delete { 0 } else { SHARE_DELETE };
        let file = OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(share)
            .custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT)
            .open(path)?;
        let attributes = file.metadata()?.file_attributes();
        let id = file_id(file.as_raw_handle())?;
        Ok(Self {
            path: path.to_owned(),
            file,
            id,
            attributes,
        })
    }

    fn directory(path: &Path) -> Result<Self> {
        let pin = Self::open(path, true)?;
        ensure!(
            pin.attributes & DIRECTORY != 0 && pin.attributes & REPARSE == 0,
            "canonical OS-user ancestor must be an ordinary pinned directory"
        );
        Ok(pin)
    }

    fn recheck(&self) -> Result<()> {
        ensure!(
            file_id(self.file.as_raw_handle())? == self.id,
            "OS-user held identity changed"
        );
        let named = Self::open(&self.path, false)?;
        ensure!(
            named.id == self.id && named.attributes & REPARSE == self.attributes & REPARSE,
            "OS-user named identity changed"
        );
        Ok(())
    }
}

fn ordinal_eq(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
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
    let text = path.to_str().context("OS-user path requires UTF-8 spelling")?;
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
    let base = component.split('.').next().unwrap_or("").to_ascii_uppercase();
    ensure!(
        !matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"),
        "DOS device alias refused"
    );
    let numbered = base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|n| matches!(n, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"));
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
            Component::Normal(name) => normal_component(name.to_str().context("non-UTF8 DOS name")?)?,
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
    ensure!(!raw.is_empty() && !raw.contains('\0') && raw.len() <= 32_767, "invalid OS-user request");
    let expanded = if raw == "~" {
        dos(home)?
    } else if let Some(tail) = raw.strip_prefix("~/") {
        // Original expands tilde slash only; tilde backslash stays literal.
        let tail = Path::new(tail);
        ensure!(!tail.has_root() && !matches!(tail.components().next(), Some(Component::Prefix(_))), "ambiguous tilde expansion refused");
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
                ensure!(d.to_ascii_uppercase() == drive(&anchor)?, "other-drive relative path not verified");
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
    ensure!(absolute.is_absolute(), "OS-user resolution must not use process cwd");
    let absolute = std::path::absolute(absolute)?;
    validate_components(&absolute)?;
    fixed(&absolute)?;
    Ok(absolute)
}

// Follow normal existing junction/symlink targets, and recurse only through
// missing names. A non-ENOENT OS error is not a missing path.
fn target_path(path: &Path, depth: usize, links: usize) -> Result<PathBuf> {
    ensure!(depth <= MAX_PATH_COMPONENTS && links <= MAX_LINKS, "OS-user path/link resolution bound exceeded");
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
                        ensure!(!matches!(link.components().next(), Some(Component::Prefix(_))), "drive-relative reparse target not verified");
                        dos(&resolved_parent)?.join(link)
                    };
                    ensure!(link.is_absolute(), "reparse resolution cannot use process cwd");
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

fn pin_chain(directory: &Path) -> Result<Vec<Pin>> {
    let mut ancestors: Vec<_> = directory.ancestors().collect();
    ancestors.reverse();
    let mut pins = Vec::with_capacity(ancestors.len());
    for ancestor in ancestors {
        if ancestor.as_os_str().is_empty() || !ancestor.is_absolute() {
            continue;
        }
        pins.push(Pin::directory(ancestor)?);
    }
    ensure!(pins.last().is_some_and(|pin| pin.path == directory), "missing held OS-user parent");
    Ok(pins)
}

struct Protected {
    path: PathBuf,
    pins: Vec<Pin>,
    directory: bool,
}

pub(crate) struct PathGuard {
    parent_pins: Vec<Pin>,
    expected_leaf: Option<FileId>,
    intent: OsUserPathIntent,
}

pub(crate) struct OsUserPathContext {
    cwd: PathBuf,
    home: PathBuf,
    cwd_pins: Vec<Pin>,
    home_pins: Vec<Pin>,
    protected: Vec<Protected>,
    seen_protected_ids: Mutex<HashSet<FileId>>,
}

fn existing_id(path: &Path) -> Result<Option<FileId>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(Some(Pin::open(path, false)?.id)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn snapshot_tree(path: &Path, ids: &mut HashSet<FileId>, visits: &mut usize, depth: usize) -> Result<()> {
    *visits += 1;
    ensure!(depth <= MAX_PATH_COMPONENTS && *visits <= MAX_PROTECTED_IDS && ids.len() < MAX_PROTECTED_IDS, "protected identity snapshot exceeds bound");
    let pin = Pin::open(path, false)?;
    ensure!(pin.attributes & REPARSE == 0, "unexpected reparse object in protected control tree");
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
        ensure!(!protected.is_empty(), "OS-user private control paths are required");
        let mut controls = Vec::new();
        let mut ids = HashSet::new();
        let mut visits = 0;
        for path in protected {
            let path = fs::canonicalize(path)?;
            fixed(&path)?;
            let pin = Pin::open(&path, false)?;
            ensure!(pin.attributes & REPARSE == 0, "protected path must be ordinary");
            let directory = pin.attributes & DIRECTORY != 0;
            let parent = if directory { path.as_path() } else { path.parent().context("protected path parent")? };
            let pins = pin_chain(parent)?;
            snapshot_tree(&path, &mut ids, &mut visits, 0)?;
            controls.push(Protected { path, pins, directory });
        }
        Ok(Self {
            cwd,
            home,
            cwd_pins,
            home_pins,
            protected: controls,
            seen_protected_ids: Mutex::new(ids),
        })
    }

    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub(crate) fn home(&self) -> &Path {
        &self.home
    }

    fn protected_ids(&self) -> Result<HashSet<FileId>> {
        let mut seen = self.seen_protected_ids.lock().map_err(|_| anyhow::anyhow!("protected identity lock poisoned"))?;
        let mut now = HashSet::new();
        let mut visits = 0;
        for control in &self.protected {
            for pin in &control.pins {
                pin.recheck()?;
            }
            // Directory roots are pinned. Explicit file controls may be
            // atomically replaced by the device itself: retain old IDs and
            // add current IDs without holding a no-delete file handle.
            if !control.directory && !control.path.exists() {
                bail!("protected control file disappeared");
            }
            snapshot_tree(&control.path, &mut now, &mut visits, 0)?;
        }
        seen.extend(now);
        ensure!(seen.len() <= MAX_PROTECTED_IDS, "protected identity history exceeds bound");
        Ok(seen.clone())
    }

    pub(crate) fn resolve(&self, path: &Path, intent: OsUserPathIntent) -> Result<ResolvedOsUserPath> {
        for pin in self.cwd_pins.iter().chain(&self.home_pins) {
            pin.recheck()?;
        }
        let requested = requested(&self.cwd, &self.home, path)?;
        let effective = match intent {
            OsUserPathIntent::Target => target_path(&requested, 0, 0)?,
            OsUserPathIntent::Entry => {
                match (requested.parent(), requested.file_name()) {
                    (Some(parent), Some(leaf)) => target_path(parent, 0, 0)?.join(leaf),
                    _ => bail!("OS-user entry operation cannot target a drive root"),
                }
            }
        };
        fixed(&effective)?;
        validate_components(&effective)?;
        let protected_ids = self.protected_ids()?;
        for control in &self.protected {
            ensure!(!contains(&control.path, &effective), "protected OS-user control path refused");
            if matches!(intent, OsUserPathIntent::Entry) {
                ensure!(!contains(&effective, &control.path), "entry ancestor contains protected control state");
            }
        }
        if matches!(intent, OsUserPathIntent::Target) {
            match fs::symlink_metadata(&effective) {
                Ok(meta) => ensure!(meta.file_attributes() & REPARSE == 0, "canonical target became a reparse point"),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {},
                Err(error) => return Err(error.into()),
            }
        }
        let expected_leaf = existing_id(&effective)?;
        if let Some(id) = expected_leaf {
            ensure!(!protected_ids.contains(&id), "protected control identity refused");
        }
        // For a final reparse entry the parent is canonical, but a link to a
        // protected control must still be denied even if moving the link
        // rather than its target. No reparse entry operation is activated here.
        if matches!(intent, OsUserPathIntent::Entry) {
            if let Ok(meta) = fs::symlink_metadata(&effective) {
                if meta.file_attributes() & REPARSE != 0 {
                    let target = target_path(&effective, 0, 0)?;
                    for control in &self.protected {
                        ensure!(!contains(&control.path, &target) && !contains(&target, &control.path), "protected control alias refused");
                    }
                    if let Some(id) = existing_id(&target)? {
                        ensure!(!protected_ids.contains(&id), "protected alias identity refused");
                    }
                }
            }
        }
        let mut parent = if effective.file_name().is_none() { effective.as_path() } else { effective.parent().context("missing effective parent")? };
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
        let relative = if suffix.as_os_str().is_empty() { PathBuf::from(".") } else { suffix.to_owned() };
        ensure!(!relative.components().any(|part| matches!(part, Component::ParentDir | Component::RootDir | Component::Prefix(_))), "unsafe parent-relative path");
        let parent_pins = pin_chain(&parent_path)?;
        for pin in &parent_pins {
            ensure!(!protected_ids.contains(&pin.id), "protected ancestor identity refused");
        }
        let parent = Dir::open_ambient_dir(&parent_path, ambient_authority())?;
        ensure!(file_id(parent.as_raw_handle())? == parent_pins.last().context("missing parent pin")?.id, "OS-user parent capability identity changed");
        for pin in &parent_pins {
            pin.recheck()?;
        }
        ensure!(existing_id(&effective)? == expected_leaf, "OS-user leaf changed during resolution");
        Ok(ResolvedOsUserPath {
            requested,
            effective,
            parent_path,
            parent,
            relative,
            guard: PathGuard { parent_pins, expected_leaf, intent },
        })
    }

    /// Recheck before operation; read dispatch must discard data if after-read
    /// recheck fails. A mutation must instead bind its actual opened target
    /// and use the existing atomic kernel; path pre/post alone cannot undo I/O.
    pub(crate) fn revalidate(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        for pin in &resolved.guard.parent_pins {
            pin.recheck()?;
        }
        ensure!(file_id(resolved.parent.as_raw_handle())? == resolved.guard.parent_pins.last().context("missing held parent")?.id, "OS-user parent handle changed");
        let current = self.resolve(&resolved.requested, resolved.guard.intent)?;
        ensure!(
            current.effective == resolved.effective
                && current.parent_path == resolved.parent_path
                && current.relative == resolved.relative
                && current.guard.expected_leaf == resolved.guard.expected_leaf
                && file_id(current.parent.as_raw_handle())? == file_id(resolved.parent.as_raw_handle())?,
            "OS-user target identity changed"
        );
        Ok(())
    }
}
