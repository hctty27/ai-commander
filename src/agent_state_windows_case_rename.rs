//! Case-only rename of a single, ordinary, held NTFS directory entry.
//! No replacement, temporary names, new permissions, or path-based publishing.
use super::*;
use cap_std::fs::Dir;

const FILE_CASE_SENSITIVE_INFO_CLASS: u32 = 23;
const ORDINARY_ATTRIBUTES: u32 = 0x20 | 0x80;

fn root_identity(cap: &Dir) -> Result<FileIdInfo> {
    let mut id = FileIdInfo::default();
    win(unsafe {
        GetFileInformationByHandleEx(
            cap.as_raw_handle(),
            FILE_ID_INFO_CLASS,
            (&mut id as *mut FileIdInfo).cast(),
            std::mem::size_of::<FileIdInfo>() as u32,
        )
    })?;
    check(id.identifier != [0; 16], "empty authorized root identity")?;
    Ok(id)
}

// Reject alternate spellings before Windows component normalization can
// erase their distinction. Only exact ordinary relative or local DOS paths
// (optionally the already-canonical verbatim root spelling) are eligible.
fn checked_names<'a>(root: &Path, caller: &str, relative: &'a Path) -> Result<Vec<&'a OsStr>> {
    check(caller.len() <= 4096, "case rename path exceeds bound")?;
    let mut names = Vec::new();
    let mut normalized = Vec::new();
    for part in relative.components() {
        let Component::Normal(name) = part else {
            return Err(bad("ambiguous case rename component"));
        };
        component(name)?;
        let value = name
            .to_str()
            .ok_or_else(|| bad("case rename requires UTF-8 path"))?;
        check(
            !value.contains('~')
                && !value
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .eq_ignore_ascii_case("CLOCK$"),
            "ambiguous DOS alias in case rename",
        )?;
        names.push(name);
        normalized.push(value);
    }
    check(
        !names.is_empty() && names.len() <= 64,
        "case rename requires ordinary file path",
    )?;
    let rel = normalized.join("/");
    let absolute = Path::new(caller).is_absolute();
    let caller = caller.replace('\\', "/");
    let matches = if absolute {
        let base = root
            .to_str()
            .ok_or_else(|| bad("case rename root requires UTF-8"))?
            .replace('\\', "/");
        let base = base.trim_end_matches('/');
        let exact = format!("{base}/{rel}");
        caller == exact
            || base
                .strip_prefix("//?/")
                .is_some_and(|dos| caller == format!("{dos}/{rel}"))
    } else {
        caller == rel
    };
    check(matches, "ambiguous case rename path spelling")?;
    Ok(names)
}

fn insensitive(parent: &OwnedHandle) -> Result<()> {
    let mut flags = u32::MAX;
    win(unsafe {
        GetFileInformationByHandleEx(
            parent.raw(),
            FILE_CASE_SENSITIVE_INFO_CLASS,
            (&mut flags as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    })?;
    check(flags == 0, "case-sensitive or unknown directory refused")
}

fn ordinary(h: &OwnedHandle) -> Result<()> {
    let facts = info(h)?;
    check(
        facts.links == 1 && facts.attributes & !ORDINARY_ATTRIBUTES == 0,
        "case rename requires singly linked ordinary writable regular file",
    )
}

fn exact_leaf(parent: &OwnedHandle, from: &str, to: &str) -> Result<()> {
    // Enumerate through a duplicate of the held no-share-delete directory
    // capability, not an ambient path. A distinct case-sensitive spelling or
    // short alias is never accepted just because both lookups share a file ID.
    let dir = Dir::from_std_file(std::fs::File::from(parent.0.try_clone()?));
    let mut count = 0usize;
    for (index, entry) in dir.entries()?.enumerate() {
        check(
            index < 100_000,
            "case rename directory enumeration bound exceeded",
        )?;
        let name = entry?.file_name();
        if let Some(name) = name.to_str() {
            if name.eq_ignore_ascii_case(from) {
                check(
                    name == from && name != to,
                    "ambiguous case rename directory entry",
                )?;
                count += 1;
                check(count == 1, "multiple case rename entries")?;
            }
        }
    }
    check(count == 1, "exact source leaf not found in held directory")
}

pub(crate) struct WindowsCaseRename {
    chain: DirectoryChain,
    source: OwnedHandle,
    source_id: FileIdInfo,
    from: String,
    to: String,
}

impl WindowsCaseRename {
    pub(crate) fn prepare(
        root: &Path,
        root_cap: &Dir,
        from_raw: &str,
        to_raw: &str,
        from: &Path,
        to: &Path,
    ) -> Result<Self> {
        let mut from_names = checked_names(root, from_raw, from)?;
        let mut to_names = checked_names(root, to_raw, to)?;
        let from = from_names.pop().expect("nonempty checked names");
        let to = to_names.pop().expect("nonempty checked names");
        let from = from.to_str().ok_or_else(|| bad("invalid rename leaf"))?;
        let to = to.to_str().ok_or_else(|| bad("invalid rename leaf"))?;
        check(
            from_names == to_names
                && from.is_ascii()
                && to.is_ascii()
                && from != to
                && from.eq_ignore_ascii_case(to),
            "case rename requires same parent and distinct ASCII case-only leaf",
        )?;

        let (drive, root_names) = local_path(root)?;
        let mut chain = walk(drive, &root_names)?;
        check(
            identity(chain.last())? == root_identity(root_cap)?,
            "case rename authorized root identity changed",
        )?;
        for name in from_names {
            let directory = relative_raw(
                chain.last(),
                name,
                GENERIC_READ | FILE_TRAVERSE,
                SHARE_READ | SHARE_WRITE,
                true,
                None,
            )?;
            plain_directory(&directory)?;
            chain.push(directory)?;
        }
        let parent = chain.last();
        insensitive(parent)?;
        let source = relative_raw(
            parent,
            OsStr::new(from),
            GENERIC_READ | DELETE_ACCESS,
            SHARE_READ,
            false,
            None,
        )?;
        ordinary(&source)?;
        let source_id = identity(&source)?;
        check(
            source_id.volume == identity(parent)?.volume,
            "case rename source volume mismatch",
        )?;
        exact_leaf(parent, from, to)?;
        let alias = relative_raw(
            parent,
            OsStr::new(to),
            READ_CONTROL,
            SHARE_READ | SHARE_WRITE | SHARE_DELETE,
            false,
            None,
        )?;
        ordinary(&alias)?;
        check(
            identity(&alias)? == source_id,
            "case rename target identity differs",
        )?;
        drop(alias);
        Ok(Self {
            chain,
            source,
            source_id,
            from: from.to_owned(),
            to: to.to_owned(),
        })
    }

    pub(crate) fn commit(self) -> Result<()> {
        let parent = self.chain.last();
        // The ordinary source cannot be removed/replaced while pinned, and
        // the held ancestor chain cannot be moved. The checked directory is
        // nonempty and case-insensitive; even a distinct raced destination
        // must not be overwritten by the native no-replace primitive.
        insensitive(parent)?;
        ordinary(&self.source)?;
        check(
            identity(&self.source)? == self.source_id,
            "case rename held source changed",
        )?;
        exact_leaf(parent, &self.from, &self.to)?;
        rename_relative(&self.source, &self.to, false)?;
        // No fallback, no rollback-by-path. If observation fails after a
        // successful kernel rename, return the actual error to the caller.
        exact_leaf(parent, &self.to, &self.from)?;
        ordinary(&self.source)?;
        check(
            identity(&self.source)? == self.source_id,
            "case rename held identity changed after rename",
        )
    }
}

#[cfg(test)]
mod diagnostic {
    use super::*;
    use cap_std::ambient_authority;

    fn observed<T>(phase: &str, result: Result<T>) -> Result<T> {
        match &result {
            Ok(_) => println!("CASE PREPARE {phase}: OK"),
            Err(err) => println!(
                "CASE PREPARE {phase}: ERR kind={:?} os={:?} detail={err}",
                err.kind(),
                err.raw_os_error()
            ),
        }
        result
    }

    #[test]
    #[ignore = "requires disposable standard-user Windows case fixture"]
    fn native_case_rename_prepare_diagnostic() {
        assert!(std::env::var_os("GITHUB_ACTIONS").is_some());
        let root = PathBuf::from(
            std::env::var_os("AIC_CASE_RENAME_PROOF_ROOT").expect("synthetic CI root"),
        )
        .canonicalize()
        .unwrap();
        assert_eq!(
            current_user_sid().unwrap(),
            std::env::var("AIC_CASE_RENAME_PROOF_SID").unwrap()
        );
        let cap = Dir::open_ambient_dir(&root, ambient_authority()).unwrap();
        let from = Path::new("case/Readme.txt");
        let to = Path::new("case/README.txt");
        let destination = cap.symlink_metadata(to).unwrap();
        println!(
            "CASE CALLER destination metadata is_file={} is_symlink={}",
            destination.is_file(),
            destination.file_type().is_symlink()
        );
        // The product preparation method is called with the same arguments
        // and canonical root as Executor. Neither diagnostic ever commits.
        let prepared = observed(
            "actual product prepare",
            WindowsCaseRename::prepare(
                &root,
                &cap,
                from.to_str().unwrap(),
                to.to_str().unwrap(),
                from,
                to,
            ),
        );
        // Drop any success guard before the independent phase trace.
        let expected_error = prepared
            .as_ref()
            .err()
            .map(|err| (err.kind(), err.raw_os_error(), err.to_string()));
        drop(prepared);

        let traced = (|| -> Result<()> {
            let mut from_names = observed(
                "source checked names",
                checked_names(&root, from.to_str().unwrap(), from),
            )?;
            let mut to_names = observed(
                "destination checked names",
                checked_names(&root, to.to_str().unwrap(), to),
            )?;
            let from_leaf = from_names.pop().unwrap().to_str().unwrap();
            let to_leaf = to_names.pop().unwrap().to_str().unwrap();
            observed(
                "same parent/ASCII case-only selection",
                check(
                    from_names == to_names
                        && from_leaf.is_ascii()
                        && to_leaf.is_ascii()
                        && from_leaf != to_leaf
                        && from_leaf.eq_ignore_ascii_case(to_leaf),
                    "case rename requires same parent and distinct ASCII case-only leaf",
                ),
            )?;
            let (drive, root_names) = observed("local path", local_path(&root))?;
            let mut chain = observed("native root walk", walk(drive, &root_names))?;
            let id = observed("native held root identity", identity(chain.last()))?;
            let cap_id = observed("authorized capability identity", root_identity(&cap))?;
            observed(
                "root identity equality",
                check(id == cap_id, "case rename authorized root identity changed"),
            )?;
            for name in from_names {
                let h = observed(
                    "native parent directory open",
                    relative_raw(
                        chain.last(),
                        name,
                        GENERIC_READ | FILE_TRAVERSE,
                        SHARE_READ | SHARE_WRITE,
                        true,
                        None,
                    ),
                )?;
                observed("parent plain-directory check", plain_directory(&h))?;
                observed("parent volume/hold", chain.push(h))?;
            }
            let parent = chain.last();
            observed("directory case sensitivity", insensitive(parent))?;
            let source = observed(
                "source native DELETE/share pin",
                relative_raw(
                    parent,
                    OsStr::new(from_leaf),
                    GENERIC_READ | DELETE_ACCESS,
                    SHARE_READ,
                    false,
                    None,
                ),
            )?;
            let meta = observed("source metadata", info(&source))?;
            println!(
                "CASE SOURCE attributes=0x{:08x} links={}",
                meta.attributes, meta.links
            );
            observed("source ordinary/single-link check", ordinary(&source))?;
            let source_id = observed("source handle identity", identity(&source))?;
            let parent_id = observed("parent handle identity", identity(parent))?;
            observed(
                "source volume equality",
                check(
                    source_id.volume == parent_id.volume,
                    "case rename source volume mismatch",
                ),
            )?;
            observed(
                "held directory exact leaf enumeration",
                exact_leaf(parent, from_leaf, to_leaf),
            )?;
            let alias = observed(
                "destination alternative spelling native open",
                relative_raw(
                    parent,
                    OsStr::new(to_leaf),
                    READ_CONTROL,
                    SHARE_READ | SHARE_WRITE | SHARE_DELETE,
                    false,
                    None,
                ),
            )?;
            observed("destination ordinary/single-link check", ordinary(&alias))?;
            observed(
                "destination/source identity equality",
                check(
                    identity(&alias)? == source_id,
                    "case rename target identity differs",
                ),
            )?;
            Ok(())
        })();
        let traced_error = traced
            .as_ref()
            .err()
            .map(|err| (err.kind(), err.raw_os_error(), err.to_string()));
        assert_eq!(
            traced_error, expected_error,
            "independent phase trace must reproduce actual preparation"
        );
        println!(
            "PASS actual product preparation and independent phase trace agree; no rename invoked"
        );
    }
}
