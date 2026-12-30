//! Linux-only dormant native path context. No remote or tool dispatch.
use super::{OsUserPathIntent, ResolvedOsUserPath};
use anyhow::{Context, Result, bail, ensure};
use cap_std::fs::Dir;
use std::{
    collections::HashSet,
    ffi::{CString, OsStr, OsString},
    fs::{self, File},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
    },
    path::{Component, Path, PathBuf},
};
type Identity = (u64, u64);
fn identity(file: &File) -> Result<Identity> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}
fn open_at(parent: &File, name: &OsStr) -> io::Result<File> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL path component"))?;
    // O_PATH preserves execute-only directory traversal without granting file
    // access and obtains the symlink entry itself rather than following it.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
use std::io;
fn read_held_link(file: &File) -> Result<PathBuf> {
    let empty = CString::new("")?;
    let mut bytes = vec![0u8; 65536];
    let n = unsafe {
        libc::readlinkat(
            file.as_raw_fd(),
            empty.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error().into());
    }
    ensure!((n as usize) < bytes.len(), "symlink target too long");
    bytes.truncate(n as usize);
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}
fn normalized(path: &Path) -> Result<PathBuf> {
    ensure!(path.is_absolute(), "absolute path required");
    let mut p = PathBuf::from("/");
    for c in path.components() {
        match c {
            Component::RootDir => p = PathBuf::from("/"),
            Component::CurDir => (),
            Component::ParentDir => {
                p.pop();
            }
            Component::Normal(x) => {
                ensure!(!x.as_bytes().contains(&0), "NUL path");
                p.push(x);
            }
            Component::Prefix(_) => bail!("unsupported Linux path prefix"),
        }
    }
    Ok(p)
}
// One metadata observation per newly opened descriptor supplies both its
// immutable identity and its type for this traversal. Named chains are still
// reopened on every validation; no authorization or directory state is cached.
fn chain(root: &File, path: &Path) -> Result<(Vec<File>, Vec<Identity>)> {
    let mut files = vec![root.try_clone()?];
    let root_meta = root.metadata()?;
    let mut identities = vec![(root_meta.dev(), root_meta.ino())];
    let mut current_is_dir = root_meta.is_dir();
    for c in path.components() {
        match c {
            Component::RootDir => (),
            Component::Normal(n) => {
                let current = files.last().unwrap();
                ensure!(current_is_dir, "path ancestor is not a directory");
                let f = open_at(current, n)?;
                let meta = f.metadata()?;
                ensure!(
                    !meta.file_type().is_symlink(),
                    "canonical path identity changed"
                );
                current_is_dir = meta.is_dir();
                identities.push((meta.dev(), meta.ino()));
                files.push(f);
            }
            _ => bail!("noncanonical path component"),
        }
    }
    Ok((files, identities))
}
fn ids(files: &[File]) -> Result<Vec<Identity>> {
    files.iter().map(identity).collect()
}
struct Protected {
    path: PathBuf,
    // Holding the descriptors prevents an inode from being silently reused
    // as a different object while the context remains alive.
    _chain: Vec<File>,
    ids: Vec<Identity>,
}
pub(crate) struct PathGuard {
    handles: Vec<File>,
    leaf: Option<File>,
    missing: bool,
    entry: bool,
}
pub(crate) struct OsUserPathContext {
    root: File,
    cwd: PathBuf,
    home: PathBuf,
    // Retained descriptors keep these immutable inode identities alive; the
    // current named paths are freshly traversed and checked each time.
    _cwd_chain: Vec<File>,
    _home_chain: Vec<File>,
    cwd_ids: Vec<Identity>,
    home_ids: Vec<Identity>,
    protected: Vec<Protected>,
    startup_paths: Vec<PathBuf>,
    allowed_roots: Vec<PathBuf>,
    uid: libc::uid_t,
    gid: libc::gid_t,
    root_profile: bool,
}
impl OsUserPathContext {
    pub(crate) fn new(cwd: &Path, home: &Path, protected: &[PathBuf]) -> Result<Self> {
        Self::new_profile(cwd, home, protected, false)
    }

    // Called only by the typed verified native kernel after validating its
    // local v4 consent and exact root grant. Never route ordinary v3 here.
    pub(crate) fn new_linux_root(cwd: &Path, home: &Path, protected: &[PathBuf]) -> Result<Self> {
        crate::local_policy::os_user::OsUserSubject::linux_root_current()?;
        Self::new_profile(cwd, home, protected, true)
    }

    fn new_profile(
        cwd: &Path,
        home: &Path,
        protected: &[PathBuf],
        root_profile: bool,
    ) -> Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        if root_profile {
            crate::local_policy::os_user::OsUserSubject::linux_root_current()?;
        } else {
            ensure!(uid != 0 && gid != 0, "ordinary OS account required");
        }
        ensure!(
            cwd.is_absolute() && home.is_absolute(),
            "absolute cwd/home required"
        );
        let cwd = fs::canonicalize(cwd)?;
        let home = fs::canonicalize(home)?;
        ensure!(
            cwd.is_dir() && home.is_dir(),
            "cwd/home must be existing directories"
        );
        // Explicit OS-account context owns an ambient root handle internally;
        // this is not a legacy allowedDirectories grant or remote activation.
        let slash = CString::new("/")?;
        let fd = unsafe {
            libc::open(
                slash.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let root = unsafe { File::from_raw_fd(fd) };
        let (cwd_chain, cwd_ids) = chain(&root, &cwd)?;
        let (home_chain, home_ids) = chain(&root, &home)?;
        let mut held = Vec::new();
        ensure!(
            !protected.is_empty(),
            "protected installation/control identities required"
        );
        for candidate in protected {
            let path = fs::canonicalize(candidate)?;
            ensure!(path != Path::new("/"), "invalid protected root");
            let (files, identities) = chain(&root, &path)?;
            let m = files.last().unwrap().metadata()?;
            ensure!(
                m.is_dir() || m.is_file(),
                "protected object must be ordinary"
            );
            held.push(Protected {
                path,
                _chain: files,
                ids: identities,
            });
        }
        let startup_paths = crate::agent_self_protection::startup_paths(&home, protected);
        let ctx = Self {
            root,
            startup_paths,
            cwd,
            home,
            _cwd_chain: cwd_chain,
            _home_chain: home_chain,
            cwd_ids,
            home_ids,
            protected: held,
            allowed_roots: Vec::new(),
            uid,
            gid,
            root_profile,
        };
        ctx.revalidate_context()?;
        ctx.protect_path(&ctx.cwd, false)?;
        ctx.protect_path(&ctx.home, false)?;
        Ok(ctx)
    }

    /// Optional narrowing allowlist (used by local stdio `--allow-dir`).
    /// Never widens authority beyond the current OS account or protected paths.
    pub(crate) fn with_allowed_roots(mut self, roots: &[PathBuf]) -> Result<Self> {
        let mut normalized = Vec::with_capacity(roots.len());
        for root in roots {
            let real = fs::canonicalize(root)?;
            ensure!(
                real.is_dir() && real != Path::new("/"),
                "--allow-dir must be an existing non-root directory"
            );
            self.protect_path(&real, false)?;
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
            self.allowed_roots.iter().any(|root| path.starts_with(root)),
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
    /// repeating full ancestor checks on verified single-link ordinary files
    /// inside a pinned directory handle.
    pub(crate) fn is_disjoint_from_protected(&self, dir_effective: &Path) -> bool {
        self.protected.iter().all(|control| {
            !dir_effective.starts_with(&control.path) && !control.path.starts_with(dir_effective)
        })
    }
    fn revalidate_context(&self) -> Result<()> {
        if self.root_profile {
            crate::local_policy::os_user::OsUserSubject::linux_root_current()?;
        }
        ensure!(
            unsafe { libc::geteuid() } == self.uid && unsafe { libc::getegid() } == self.gid,
            "OS-user identity changed"
        );
        ensure!(
            chain(&self.root, &self.cwd)?.1 == self.cwd_ids,
            "cwd identity changed"
        );
        ensure!(
            chain(&self.root, &self.home)?.1 == self.home_ids,
            "home identity changed"
        );
        for x in &self.protected {
            ensure!(
                chain(&self.root, &x.path)?.1 == x.ids,
                "protected identity changed"
            );
        }
        Ok(())
    }
    fn protect_path(&self, path: &Path, entry: bool) -> Result<()> {
        for startup in &self.startup_paths {
            ensure!(
                !path.starts_with(startup) && (!entry || !startup.starts_with(path)),
                "protected AI Commander startup path"
            );
        }
        for x in &self.protected {
            ensure!(
                !path.starts_with(&x.path),
                "protected installation/control path"
            );
            if entry {
                ensure!(
                    !x.path.starts_with(path),
                    "entry contains protected installation/control path"
                );
            }
        }
        Ok(())
    }
    fn protected_children(&self) -> Result<HashSet<Identity>> {
        // Control trees are small, owner-controlled and normally contain only
        // the agent and state files. Pin all current child identities without
        // following symlinks; do not guess if this bounded scan cannot complete.
        fn scan(
            file: &File,
            depth: usize,
            out: &mut HashSet<Identity>,
            count: &mut usize,
        ) -> Result<()> {
            ensure!(
                depth <= 32 && *count < 4096,
                "protected identity inventory exceeds bounds"
            );
            *count += 1;
            let meta = file.metadata()?;
            out.insert((meta.dev(), meta.ino()));
            if meta.is_dir() {
                let dir = Dir::from_std_file(file.try_clone()?);
                for entry in dir.entries()? {
                    let name = entry?.file_name();
                    let child = open_at(file, &name)?;
                    scan(&child, depth + 1, out, count)?;
                }
            }
            Ok(())
        }
        let mut result = HashSet::new();
        let mut count = 0usize;
        for x in &self.protected {
            scan(
                x._chain.last().context("missing protected handle")?,
                0,
                &mut result,
                &mut count,
            )?;
        }
        Ok(result)
    }
    fn protect_id(&self, id: Identity, entry: bool, children: &HashSet<Identity>) -> Result<()> {
        ensure!(
            !children.contains(&id),
            "protected installation/control child identity"
        );
        for x in &self.protected {
            ensure!(
                Some(&id) != x.ids.last(),
                "protected installation/control identity"
            );
            if entry {
                ensure!(
                    !x.ids.contains(&id),
                    "entry contains protected installation/control identity"
                );
            }
        }
        Ok(())
    }
    fn requested(&self, path: &Path) -> Result<PathBuf> {
        let bytes = path.as_os_str().as_bytes();
        ensure!(
            !bytes.is_empty() && !bytes.contains(&0),
            "empty or NUL path"
        );
        if bytes == b"~" {
            return Ok(self.home.clone());
        }
        if let Some(mut tail) = bytes.strip_prefix(b"~/") {
            while let Some(rest) = tail.strip_prefix(b"/") {
                tail = rest;
            }
            return Ok(self.home.join(OsStr::from_bytes(tail)));
        }
        Ok(self.cwd.join(path))
    }
    pub(crate) fn resolve(
        &self,
        path: &Path,
        intent: OsUserPathIntent,
    ) -> Result<ResolvedOsUserPath> {
        self.revalidate_context()?;
        let children = self.protected_children()?;
        let requested = self.requested(path)?;
        let mut target = normalized(&requested)?;
        let entry = matches!(intent, OsUserPathIntent::Entry);
        let nofollow_leaf = matches!(
            intent,
            OsUserPathIntent::Entry | OsUserPathIntent::TraversalEntry
        );
        let mut links = 0usize;
        loop {
            self.protect_path(&target, entry)?;
            let names: Vec<OsString> = target
                .components()
                .filter_map(|c| match c {
                    Component::Normal(x) => Some(x.to_owned()),
                    _ => None,
                })
                .collect();
            let mut handles = vec![self.root.try_clone()?];
            let mut parent_path = PathBuf::from("/");
            let mut restart = None;
            let mut result = None;
            if names.is_empty() {
                ensure!(!entry, "root directory is not a rename entry");
                result = Some((parent_path.clone(), PathBuf::from("."), None, false));
            }
            for (index, name) in names.iter().enumerate() {
                let current = handles.last().unwrap();
                let last = index + 1 == names.len();
                ensure!(
                    current.metadata()?.is_dir(),
                    "path ancestor is not a directory"
                );
                match open_at(current, name) {
                    Ok(child) => {
                        let m = child.metadata()?;
                        self.protect_id((m.dev(), m.ino()), entry && last, &children)?;
                        if m.file_type().is_symlink() && !(nofollow_leaf && last) {
                            links += 1;
                            ensure!(links <= 40, "too many symbolic links");
                            let link = read_held_link(&child)?;
                            let mut combined = parent_path.join(link);
                            for rest in &names[index + 1..] {
                                combined.push(rest);
                            }
                            restart = Some(normalized(&combined)?);
                            break;
                        }
                        if last {
                            ensure!(
                                m.is_file()
                                    || m.is_dir()
                                    || (nofollow_leaf && m.file_type().is_symlink()),
                                "not an ordinary file, directory, or rename link entry"
                            );
                            result = Some((
                                parent_path.clone(),
                                PathBuf::from(name),
                                Some(child),
                                false,
                            ));
                            break;
                        }
                        ensure!(m.is_dir(), "path ancestor is not a directory");
                        parent_path.push(name);
                        handles.push(child);
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        let mut remaining = PathBuf::new();
                        for n in &names[index..] {
                            remaining.push(n);
                        }
                        result = Some((parent_path.clone(), remaining, None, true));
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(next) = restart {
                target = next;
                continue;
            }
            self.check_allowed(&target)?;
            let (parent_path, relative, leaf, missing) = result.context("unresolved path")?;
            // Confirm the held parent identity chain and currently named leaf
            // before handing off. Existing operation kernels must still pin
            // any mutation source/target and avoid following replacement
            // symlinks. This is not a same-UID process sandbox.
            ensure!(
                ids(&handles)? == chain(&self.root, &parent_path)?.1,
                "resolved parent identity changed"
            );
            if let Some(f) = leaf.as_ref() {
                let final_name = relative.file_name().context("missing leaf")?;
                let named = open_at(handles.last().unwrap(), final_name)?;
                ensure!(
                    identity(f)? == identity(&named)?,
                    "resolved entry identity changed"
                );
            }
            self.revalidate_context()?;
            let parent = Dir::from_std_file(
                handles
                    .last()
                    .context("missing held ancestor")?
                    .try_clone()?,
            );
            let resolved = ResolvedOsUserPath {
                requested,
                effective: target,
                parent_path,
                parent,
                relative,
                guard: PathGuard {
                    handles,
                    leaf,
                    missing,
                    entry,
                },
            };
            self.revalidate(&resolved)?;
            return Ok(resolved);
        }
    }
    fn checked_parent(&self, resolved: &ResolvedOsUserPath) -> Result<HashSet<Identity>> {
        self.revalidate_context()?;
        self.check_allowed(&resolved.effective)?;
        self.protect_path(&resolved.effective, resolved.guard.entry)?;
        let children = self.protected_children()?;
        let (_named_parent, named_ids) = chain(&self.root, &resolved.parent_path)?;
        let held_ids = ids(&resolved.guard.handles)?;
        ensure!(named_ids == held_ids, "resolved parent identity changed");
        // Dir exposes the same fd identity as the retained no-follow handle.
        let actual = unsafe { libc::fcntl(resolved.parent.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if actual < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let actual = unsafe { File::from_raw_fd(actual) };
        ensure!(
            Some(identity(&actual)?) == held_ids.last().copied(),
            "parent capability identity changed"
        );
        for id in held_ids {
            self.protect_id(id, false, &children)?;
        }
        Ok(children)
    }
    /// Post-mutation callers cannot revalidate an intentionally moved or
    /// replaced leaf. Keep context, ancestor and held parent identity checks.
    pub(crate) fn revalidate_parent(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        self.checked_parent(resolved).map(|_| ())
    }
    /// The old entry may have moved; compare the original pinned inode to
    /// the newly resolved destination entry. This does not prove source absence
    /// or replace the atomic mutation kernel's source/destination checks.
    pub(crate) fn same_existing_entry(
        &self,
        old: &ResolvedOsUserPath,
        new: &ResolvedOsUserPath,
    ) -> Result<bool> {
        ensure!(
            old.guard.entry && new.guard.entry,
            "entry identity requires Entry intent"
        );
        self.revalidate_parent(old)?;
        self.revalidate(new)?;
        let old_leaf = old
            .guard
            .leaf
            .as_ref()
            .context("old entry was not present")?;
        let new_leaf = new
            .guard
            .leaf
            .as_ref()
            .context("new entry is not present")?;
        Ok(identity(old_leaf)? == identity(new_leaf)?)
    }
    pub(crate) fn revalidate(&self, resolved: &ResolvedOsUserPath) -> Result<()> {
        let children = self.checked_parent(resolved)?;
        let held = resolved
            .guard
            .handles
            .last()
            .context("missing held ancestor")?;
        if let Some(f) = resolved.guard.leaf.as_ref() {
            let name = resolved.relative.file_name().context("missing leaf")?;
            let named = open_at(held, name)?;
            let named_id = identity(&named)?;
            ensure!(identity(f)? == named_id, "resolved entry identity changed");
            self.protect_id(named_id, resolved.guard.entry, &children)?;
        } else if resolved.guard.missing {
            let first = match resolved.relative.components().next() {
                Some(Component::Normal(n)) => n,
                _ => bail!("missing relative path component"),
            };
            match open_at(held, first) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Ok(_) => bail!("previously missing path appeared"),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

/// Anonymous private regular file in exact held destination parent.
/// No named partial to replace or leave after process death.
pub(crate) struct TransferTemp {
    pub(crate) file: File,
}
impl TransferTemp {
    pub(crate) fn cancel(&mut self) -> Result<()> {
        Ok(())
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
    /// Open a read stream from the exact ordinary file resolved by the
    /// retained O_PATH guard. A transient replacement of the directory
    /// entry must not supply bytes even when the original name is restored
    /// before the final path revalidation.
    pub(crate) fn open_regular_read(
        &self,
        resolved: &ResolvedOsUserPath,
    ) -> Result<cap_std::fs::File> {
        self.revalidate(resolved)?;
        let file = self.open_regular_read_between_validations(resolved)?;
        self.revalidate(resolved)?;
        Ok(file)
    }
    /// Leaf identity pin for the held one-shot decoder. The caller must
    /// revalidate the same ResolvedOsUserPath immediately before decoding and
    /// after decoding before emitting any result. Streaming callers use the
    /// full checked open_regular_read wrapper above.
    pub(crate) fn open_regular_read_between_validations(
        &self,
        resolved: &ResolvedOsUserPath,
    ) -> Result<cap_std::fs::File> {
        ensure!(
            !resolved.guard.entry && resolved.relative.components().count() == 1,
            "read requires one resolved regular file leaf"
        );
        let expected = resolved
            .guard
            .leaf
            .as_ref()
            .context("read source missing")?;
        let expected_meta = expected.metadata()?;
        ensure!(expected_meta.is_file(), "not an ordinary file");
        let parent = resolved
            .guard
            .handles
            .last()
            .context("missing held ancestor")?;
        let name = CString::new(resolved.relative.as_os_str().as_bytes())?;
        // Follow no final link: resolve already followed permitted links and
        // bound their effective ordinary target. Nonblocking avoids hanging
        // on a replaced FIFO. Check identity before reading any user bytes.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let opened_meta = file.metadata()?;
        ensure!(
            opened_meta.is_file()
                && (opened_meta.dev(), opened_meta.ino())
                    == (expected_meta.dev(), expected_meta.ino()),
            "resolved regular read identity changed"
        );
        Ok(cap_std::fs::File::from_std(file))
    }
    pub(crate) fn open_transfer_source(&self, resolved: &ResolvedOsUserPath) -> Result<File> {
        self.revalidate(resolved)?;
        // The native resolver and revalidation observed an absent entry/tail.
        // Keep all preceding identity/permission checks; no text inference.
        if resolved.guard.missing {
            return Err(io::Error::new(io::ErrorKind::NotFound, "transfer source missing").into());
        }
        ensure!(
            resolved.relative.components().count() == 1,
            "transfer requires one regular file leaf"
        );
        let expected = resolved
            .guard
            .leaf
            .as_ref()
            .context("transfer source missing")?;
        let expected_meta = expected.metadata()?;
        ensure!(
            expected_meta.is_file() && expected_meta.nlink() == 1,
            "transfer source must be regular single-link file"
        );
        // Upgrade retained O_PATH descriptor, not mutable filename.
        let name = CString::new(format!("/proc/self/fd/{}", expected.as_raw_fd()))?;
        let fd = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        self.verify_transfer_source(resolved, &file)?;
        Ok(file)
    }
    pub(crate) fn verify_transfer_source(
        &self,
        resolved: &ResolvedOsUserPath,
        file: &File,
    ) -> Result<()> {
        self.revalidate(resolved)?;
        let expected = resolved
            .guard
            .leaf
            .as_ref()
            .context("transfer source missing")?;
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && identity(file)? == identity(expected)?,
            "transfer source identity or link count changed"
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
        if resolved.guard.missing && resolved.relative.components().count() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "transfer destination parent missing",
            )
            .into());
        }
        if resolved.relative.components().count() == 1
            && !resolved.guard.missing
            && resolved.guard.leaf.is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                VerifiedTransferDestinationExists,
            )
            .into());
        }
        ensure!(
            resolved.relative.components().count() == 1 && resolved.guard.missing,
            "transfer destination must be one unoccupied leaf"
        );
        let name = CString::new(".")?;
        let fd = unsafe {
            libc::openat(
                resolved.parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.nlink() == 0
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o0777 == 0o600,
            "private anonymous transfer staging required"
        );
        self.revalidate(resolved)?;
        Ok(TransferTemp { file })
    }
    pub(crate) fn publish_transfer_temp(
        &self,
        resolved: &ResolvedOsUserPath,
        temp: &mut TransferTemp,
    ) -> Result<()> {
        self.revalidate(resolved)?;
        let before = temp.file.metadata()?;
        ensure!(
            before.is_file()
                && before.nlink() == 0
                && before.uid() == unsafe { libc::geteuid() }
                && before.mode() & 0o0777 == 0o600,
            "transfer staging identity invalid"
        );
        let leaf = CString::new(resolved.relative.as_os_str().as_bytes())?;
        // Exact held inode; linkat never replaces.
        let procfd = CString::new(format!("/proc/self/fd/{}", temp.file.as_raw_fd()))?;
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                procfd.as_ptr(),
                resolved.parent.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod root_profile_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn native_chain_reopens_named_context_and_control_identities() -> Result<()> {
        use std::os::unix::fs::symlink;
        ensure!(unsafe { libc::geteuid() } != 0, "ordinary account required");
        let dir = std::env::temp_dir().join(format!("aic-chain-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let dir = dir.canonicalize()?;
        let cwd = dir.join("cwd");
        let home = dir.join("home");
        let control = dir.join("control");
        let work = dir.join("work");
        for path in [&cwd, &home, &control, &work] {
            fs::create_dir(path)?;
        }
        let candidate = work.join("candidate.txt");
        fs::write(&candidate, b"ordinary")?;
        let ctx = OsUserPathContext::new(&cwd, &home, &[control.clone()])?;
        let resolved = ctx.resolve(&candidate, OsUserPathIntent::Target)?;
        ctx.revalidate(&resolved)?;
        for path in [&cwd, &home, &control] {
            let retained = path.with_extension("retained");
            fs::rename(path, &retained)?;
            fs::create_dir(path)?;
            assert!(
                ctx.revalidate(&resolved).is_err(),
                "replacement directory accepted"
            );
            fs::remove_dir(path)?;
            symlink(&retained, path)?;
            assert!(
                ctx.revalidate(&resolved).is_err(),
                "replacement symlink accepted"
            );
            fs::remove_file(path)?;
            fs::rename(&retained, path)?;
            ctx.revalidate(&resolved)?;
        }
        // The protected inventory is current, not cached from construction or
        // the previous successful validation. This hardlink makes the exact
        // previously ordinary inode protected.
        let protected_alias = control.join("new-control");
        fs::hard_link(&candidate, &protected_alias)?;
        assert!(
            ctx.revalidate(&resolved).is_err(),
            "fresh control inode alias accepted"
        );
        fs::remove_file(protected_alias)?;
        ctx.revalidate(&resolved)?;
        Ok(())
    }

    #[test]
    #[ignore = "disposable root fixture only; never run on a real user host"]
    fn actual_linux_root_held_path_profile() -> Result<()> {
        ensure!(
            std::env::var_os("AIC_TEST_DISPOSABLE_ROOT").is_some(),
            "disposable root fixture required"
        );
        crate::local_policy::os_user::OsUserSubject::linux_root_current()?;
        let dir = std::env::temp_dir().join(format!("aic-root-profile-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir)?;
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let dir = dir.canonicalize()?;
        let cwd = dir.join("cwd");
        let home = dir.join("home");
        let private = dir.join("private");
        let sibling = dir.join("sibling");
        for p in [&cwd, &home, &private, &sibling] {
            fs::create_dir(p)?;
        }
        let file = sibling.join("root-only.txt");
        fs::write(&file, b"synthetic root-only")?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000))?;
        let control = private.join("synthetic-control");
        fs::write(&control, b"control fixture")?;
        let alias = sibling.join("control-alias");
        fs::hard_link(&control, &alias)?;
        assert!(OsUserPathContext::new(&cwd, &home, &[private.clone()]).is_err());
        let ctx = OsUserPathContext::new_linux_root(&cwd, &home, &[private.clone()])?;
        let resolved = ctx.resolve(&file, OsUserPathIntent::Target)?;
        ctx.revalidate(&resolved)?;
        assert_eq!(
            resolved.parent.read(&resolved.relative)?,
            b"synthetic root-only"
        );
        assert!(ctx.resolve(&control, OsUserPathIntent::Target).is_err());
        assert!(ctx.resolve(&alias, OsUserPathIntent::Target).is_err());
        Ok(())
    }
}
