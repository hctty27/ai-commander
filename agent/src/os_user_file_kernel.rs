//! Dormant OS-account file executor. Not registered with any remote dispatch.
//! Each operation retains its actual native path guard throughout I/O.
use super::*;
use crate::os_user_path::{OsUserPathContext, OsUserPathIntent, ResolvedOsUserPath};

#[path = "os_user_kernel.rs"]
mod checked_kernel;
pub(crate) use checked_kernel::{CheckedNativeCall, LocalOsUserKernel, OsUserKernel};

impl Executor {
    // Private, only called by a checked local kernel/proof. This is not
    // a legacy root grant: the view contains exactly one resolved binding.
    fn held_os_user_view(&self, resolved: &ResolvedOsUserPath, input: &str) -> Result<Self> {
        ensure!(
            !resolved.relative.as_os_str().is_empty()
                && !resolved.relative.components().any(|part| matches!(
                    part,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )),
            "invalid held relative leaf"
        );
        Ok(Self {
            root: resolved.parent_path.clone(),
            dir: resolved.parent.try_clone()?,
            allow_write: true,
            config: Arc::clone(&self.config),
            processes: Arc::clone(&self.processes),
            searches: Arc::clone(&self.searches),
            policy: None,
            additional_roots: Vec::new(),
            secondary_scope: false,
            policy_persistent: false,
            bound_os_user_path: Some(BoundOsUserPath {
                input: input.to_owned(),
                relative: resolved.relative.clone(),
                display: resolved.requested.clone(),
            }),
        })
    }

    // A guarded search owns its context and root lease across the worker.
    // Call only from the same validated kernel generation as file tools.
    fn invoke_held_os_user_search(
        &self,
        ctx: Arc<OsUserPathContext>,
        name: &str,
        args: &Value,
    ) -> Value {
        (|| -> Result<Value> {
            ensure!(
                self.bound_os_user_path.is_none() && self.root == ctx.cwd(),
                "OS-account search context cwd changed"
            );
            ensure!(SEARCH_TOOLS.contains(&name), "not a search operation");
            let resolved = if name == "start_search" {
                let input = args["path"].as_str().context("missing search path")?;
                let root = ctx.resolve(Path::new(input), OsUserPathIntent::Target)?;
                ctx.revalidate(&root)?;
                Some(root)
            } else {
                None
            };
            Ok(self.searches.invoke_held(name, args, ctx, resolved))
        })()
        .unwrap_or_else(|e| fail(format!("{e:#}")))
    }

    // Dormant: intentionally no public/remote call site. The synthetic
    // proof validates the local receipt before calling this method.
    fn invoke_held_os_user_file(&self, ctx: &OsUserPathContext, name: &str, args: &Value) -> Value {
        self.held_os_user_file(ctx, name, args)
            .unwrap_or_else(|e| fail(format!("{e:#}")))
    }

    fn held_os_user_file(
        &self,
        ctx: &OsUserPathContext,
        name: &str,
        args: &Value,
    ) -> Result<Value> {
        ensure!(
            self.bound_os_user_path.is_none(),
            "nested held view not allowed"
        );
        ensure!(self.root == ctx.cwd(), "OS-account context cwd changed");
        if name == "read_multiple_files" {
            return self.read_multi_with(args, |path, read_args, allow_shrink| {
                // A batch never obtains a common broad parent capability.
                // Resolve and retain each individual operand through its
                // read, then discard unsafe/unverifiable results.
                let resolved = ctx.resolve(Path::new(path), OsUserPathIntent::Target)?;
                ctx.revalidate(&resolved)?;
                let view = self.held_os_user_view(&resolved, path)?;
                let result = held_read_local_typed(ctx, &resolved, &view, read_args, allow_shrink)?;
                ctx.revalidate(&resolved)?;
                Ok(result)
            });
        }
        if name == "move_file" {
            return self.held_os_user_move(ctx, args);
        }
        let field = match name {
            "read_file" | "get_file_info" | "list_directory" | "write_file"
            | "create_directory" => "path",
            "edit_block" => "file_path",
            _ => bail!("file operation is not admitted by the dormant OS-account kernel"),
        };
        let input = args[field].as_str().context("missing bound path")?;
        ensure!(
            !(name == "read_file" && args["isUrl"].as_bool() == Some(true)),
            "URL read is not a local held path"
        );
        let resolved = ctx.resolve(Path::new(input), OsUserPathIntent::Target)?;
        ctx.revalidate(&resolved)?;
        let view = self.held_os_user_view(&resolved, input)?;
        let p = &resolved.relative;
        let result = match name {
            "read_file" => {
                let allow_shrink = known_excel_shrink_arguments(
                    args,
                    &[
                        "path", "isUrl", "offset", "length", "sheet", "range", "options", "origin",
                    ],
                );
                let (value, _, prior, example) =
                    held_read_local_typed(ctx, &resolved, &view, args, allow_shrink)?;
                let mut selected = select_excel_single(value, prior);
                if let Some(example) = example {
                    apply_sheet_examples(&mut selected, &[(0, example)], false);
                }
                selected
            }
            "get_file_info" => ok(file_view::info(&view.dir, p)?),
            "list_directory" => {
                let depth = match args.get("depth") {
                    None => 2,
                    Some(value) => value
                        .as_u64()
                        .context("depth must be a non-negative integer")?,
                };
                let mut result = ok(held_list(ctx, &resolved, depth)?);
                if read_origin(args)? {
                    result["structuredContent"] = view.ui_metadata(p, true, false);
                }
                result
            }
            "write_file" | "edit_block" => {
                let ext = file_view::extension(p);
                // Multi-path PDF/document/image operations require their own
                // held-capability operand integration, never a broad fallback.
                ensure!(
                    !documents::is_special(&ext)
                        && file_view::image_mime(&ext, false).is_none()
                        && !matches!(
                            ext.as_str(),
                            "docx"
                                | "xlsx"
                                | "pdf"
                                | "png"
                                | "jpg"
                                | "jpeg"
                                | "gif"
                                | "bmp"
                                | "webp"
                        ),
                    "structured writes not yet admitted by the held OS-account kernel"
                );
                // Existing atomic replacement must not turn a writable parent
                // into permission to overwrite a read-only file. Check actual
                // OS file write access without altering bytes or truncation.
                #[cfg(not(windows))]
                let answer = {
                    match view.dir.symlink_metadata(p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not an ordinary file"
                            );
                            let mut opts = OpenOptions::new();
                            opts.write(true);
                            #[cfg(unix)]
                            {
                                use cap_std::fs::OpenOptionsExt;
                                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                            }
                            let opened = view.dir.open_with(p, &opts)?;
                            ensure!(opened.metadata()?.is_file(), "write target changed");
                            ctx.revalidate(&resolved)?;
                            drop(opened);
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound && name == "write_file" => {
                        }
                        Err(e) => return Err(e.into()),
                    }
                    ctx.revalidate(&resolved)?;
                    view.execute(name, args)?
                };
                #[cfg(windows)]
                let answer = match view.dir.symlink_metadata(p) {
                    Ok(m) => {
                        ensure!(
                            m.is_file() && !m.file_type().is_symlink(),
                            "not an ordinary file"
                        );
                        // Existing file must be writable by the actual OS
                        // token; preserve owner/group/DACL and inode rather
                        // than replacing another owner's file. Native held
                        // origin validates identity, exact snapshot and ACL.
                        let origin = ctx.open_existing_text(&resolved, MAX_BYTES as usize)?;
                        let result = view.write_tool_inner(name, args, Some(origin))?;
                        view.write_tool_response(name, args, result)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound && name == "write_file" => {
                        view.execute(name, args)?
                    }
                    Err(e) => return Err(e.into()),
                };
                ctx.revalidate_parent(&resolved)?;
                let after = ctx.resolve(Path::new(input), OsUserPathIntent::Target)?;
                ensure!(
                    after.effective == resolved.effective
                        && after.parent.metadata(&after.relative)?.is_file(),
                    "write postcondition failed"
                );
                ctx.revalidate(&after)?;
                let mut result = ok(answer);
                if name == "edit_block" && args["origin"].as_str() == Some("ui") {
                    result["structuredContent"] = view.ui_metadata(p, false, false);
                }
                return Ok(result);
            }
            "create_directory" => {
                ctx.revalidate(&resolved)?;
                let answer = view.execute(name, args)?;
                ctx.revalidate_parent(&resolved)?;
                let after = ctx.resolve(Path::new(input), OsUserPathIntent::Target)?;
                ensure!(
                    after.effective == resolved.effective
                        && after.parent.metadata(&after.relative)?.is_dir(),
                    "directory creation postcondition failed"
                );
                ctx.revalidate(&after)?;
                return Ok(ok(answer));
            }
            _ => unreachable!(),
        };
        // Discard any read output if a held path/protected identity changed.
        ctx.revalidate(&resolved)?;
        Ok(result)
    }
    fn held_os_user_move(&self, ctx: &OsUserPathContext, args: &Value) -> Result<Value> {
        let from = args["source"].as_str().context("missing source")?;
        let to = args["destination"]
            .as_str()
            .context("missing destination")?;
        let source = ctx.resolve(Path::new(from), OsUserPathIntent::Entry)?;
        let target = ctx.resolve(Path::new(to), OsUserPathIntent::Entry)?;
        ensure!(
            source.relative.components().count() == 1
                && target.relative.components().count() == 1
                && source.relative.file_name().is_some()
                && target.relative.file_name().is_some(),
            "move requires two existing held parent directories and ordinary leaves"
        );
        ctx.revalidate(&source)?;
        ctx.revalidate(&target)?;
        let metadata = source.parent.symlink_metadata(&source.relative)?;
        ensure!(
            !metadata.file_type().is_symlink() && (metadata.is_file() || metadata.is_dir()),
            "move requires ordinary file/directory entry"
        );
        match target.parent.symlink_metadata(&target.relative) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => bail!("destination exists; held move does not overwrite"),
            Err(e) => return Err(e.into()),
        }
        ctx.revalidate(&source)?;
        ctx.revalidate(&target)?;
        #[cfg(target_os = "linux")]
        {
            use std::{
                ffi::CString,
                os::{fd::AsRawFd, unix::ffi::OsStrExt},
            };
            let a = CString::new(source.relative.as_os_str().as_bytes())?;
            let b = CString::new(target.relative.as_os_str().as_bytes())?;
            // No check-then-overwrite fallback. A race that creates the
            // target must produce EEXIST, never silently replace it.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    source.parent.as_raw_fd(),
                    a.as_ptr(),
                    target.parent.as_raw_fd(),
                    b.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(windows)]
        ctx.move_existing_entry(&source, &target)?;
        ctx.revalidate_parent(&source)?;
        ctx.revalidate_parent(&target)?;
        let old = ctx.resolve(Path::new(from), OsUserPathIntent::Entry)?;
        ensure!(
            old.effective == source.effective
                && old
                    .parent
                    .symlink_metadata(&old.relative)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "source still exists or changed after move"
        );
        let after = ctx.resolve(Path::new(to), OsUserPathIntent::Entry)?;
        ensure!(
            after.effective == target.effective && ctx.same_existing_entry(&source, &after)?,
            "moved entry identity changed"
        );
        ctx.revalidate(&after)?;
        Ok(ok(format!("Successfully moved {from} to {to}")))
    }
}

// The regular file decoder and document/image caps are shared with the
// legacy executor. Only directory enumeration differs: every child
// receives its own native guard, so no recursive protected-data bypass.
fn held_read_local_typed(
    ctx: &OsUserPathContext,
    resolved: &ResolvedOsUserPath,
    view: &Executor,
    args: &Value,
    allow_shrink: bool,
) -> Result<(
    Value,
    String,
    Option<Value>,
    Option<crate::excel_read::SheetExample>,
)> {
    let p = &resolved.relative;
    if !resolved.parent.metadata(p)?.is_dir() {
        return view.read_local_typed(args, allow_shrink);
    }
    if let Some(value) = args.get("isUrl") {
        ensure!(value.is_boolean(), "isUrl must be boolean");
    }
    if let Some(value) = args.get("offset") {
        ensure!(value.is_number(), "offset must be integer");
    }
    if let Some(value) = args.get("length") {
        ensure!(value.is_number(), "length must be a non-negative integer");
    }
    let ui = read_origin(args)?;
    let listing = held_list(ctx, resolved, 2)?;
    let mut result = ok(if ui {
        listing
    } else {
        format!(
            "This is a directory, not a file. Use the list_directory tool instead of read_file for directories.\n\n{listing}"
        )
    });
    if ui {
        result["structuredContent"] = view.ui_metadata(p, true, false);
    }
    Ok((result, file_view::extension(p), None, None))
}

// Same caps and ordering as legacy file_view; each child is explicitly
// resolved and guarded before inspecting metadata or descending. A refused
// child (protected path, protected alias, inaccessible/unverifiable entry)
// is omitted, not surfaced as a path to protected state.
fn held_list(ctx: &OsUserPathContext, root: &ResolvedOsUserPath, depth: u64) -> Result<String> {
    if root
        .parent
        .metadata(&root.relative)
        .is_ok_and(|m| m.is_file())
    {
        ctx.revalidate(root)?;
        return file_view::list(&root.parent, &root.relative, depth);
    }
    let mut rows = Vec::new();
    held_walk(ctx, root, Path::new(""), depth.min(5), true, &mut rows)?;
    Ok(rows.join("\n"))
}
fn held_walk(
    ctx: &OsUserPathContext,
    current: &ResolvedOsUserPath,
    display: &Path,
    depth: u64,
    top: bool,
    rows: &mut Vec<String>,
) -> Result<()> {
    if depth == 0 {
        return Ok(());
    }
    ctx.revalidate(current)?;
    let label = if display.as_os_str().is_empty() {
        current
            .requested
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    } else {
        display.to_string_lossy().into_owned()
    };
    let entries = match current.parent.read_dir(&current.relative) {
        Ok(entries) => entries,
        Err(e) => {
            rows.push(if e.kind()==std::io::ErrorKind::NotFound{format!("[NOT_FOUND] {label} — path does not exist")}else{format!("[DENIED] {label} — not accessible (permission denied, cloud-only file, or Full Disk Access not granted)")});
            return Ok(());
        }
    };
    let mut names = Vec::new();
    for item in entries.take(file_view::MAX_COUNT + 1) {
        names.push(item?.file_name());
    }
    let overflow = names.len() > file_view::MAX_COUNT;
    names.truncate(file_view::MAX_COUNT);
    names.sort();
    let total = names.len();
    let take = if top {
        total.min(file_view::MAX_ENTRIES)
    } else {
        total.min(100)
    };
    for name in names.into_iter().take(take) {
        if rows.len() >= file_view::MAX_ENTRIES {
            rows.push("[WARNING] directory listing reached bounded result limit".into());
            return Ok(());
        }
        let path = current.requested.join(&name);
        let Ok(child) = ctx.resolve(&path, OsUserPathIntent::Target) else {
            continue;
        };
        ctx.revalidate(&child)?;
        let Ok(metadata) = child.parent.metadata(&child.relative) else {
            continue;
        };
        let rel = display.join(name);
        rows.push(format!(
            "{} {}",
            if metadata.is_dir() { "[DIR]" } else { "[FILE]" },
            rel.display()
        ));
        if metadata.is_dir() && depth > 1 {
            held_walk(ctx, &child, &rel, depth - 1, false, rows)?;
        }
        ctx.revalidate(&child)?;
        if rows.len() > file_view::MAX_ENTRIES {
            return Ok(());
        }
    }
    if total > take {
        rows.push(format!(
            "[WARNING] {label}: {} items hidden (showing first {take} of {total} total)",
            total - take
        ));
    }
    if overflow {
        rows.push(format!(
            "[WARNING] {label}: directory count exceeded bounded scan limit"
        ));
    }
    ctx.revalidate(current)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_policy::os_user::{LegacyScope, OsUserReceiptV3, OsUserSubject};
    use std::fs;

    struct Fixture {
        base: PathBuf,
        owned: bool,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if self.owned {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(
                        self.base.join("denied"),
                        fs::Permissions::from_mode(0o700),
                    );
                }
                let _ = fs::remove_dir_all(&self.base);
            }
        }
    }
    fn fixture() -> Result<Fixture> {
        #[cfg(windows)]
        {
            let base = PathBuf::from(
                std::env::var_os("AIC_HELD_FIXTURE")
                    .context("actual disposable Windows standard-account fixture required")?,
            )
            .canonicalize()?;
            Ok(Fixture { base, owned: false })
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            let base = std::env::temp_dir().join(format!("aic-held-file-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&base)?;
            let base = base.canonicalize()?;
            let fixture = Fixture { base, owned: true };
            for path in ["primary", "secondary", "home", "denied", "protected"] {
                fs::create_dir(fixture.base.join(path))?;
            }
            for (path, value) in [
                ("primary/sentinel.txt", "PRIMARY"),
                ("secondary/sentinel.txt", "SECONDARY"),
                ("home/sentinel.txt", "SYNTHETIC HOME"),
                ("primary/move.txt", "MOVE SENTINEL"),
                ("denied/sentinel.txt", "DENIED SYNTHETIC SENTINEL"),
                ("protected/secret.txt", "PRIVATE CONTROL CONTENT"),
            ] {
                fs::write(fixture.base.join(path), value)?;
            }
            symlink(
                fixture.base.join("secondary"),
                fixture.base.join("primary/junction"),
            )?;
            symlink(
                fixture.base.join("denied"),
                fixture.base.join("primary/denied-junction"),
            )?;
            symlink(
                fixture.base.join("protected"),
                fixture.base.join("primary/protected-junction"),
            )?;
            fs::hard_link(
                fixture.base.join("protected/secret.txt"),
                fixture.base.join("primary/protected-hardlink.txt"),
            )?;
            fs::set_permissions(
                fixture.base.join("denied"),
                fs::Permissions::from_mode(0o000),
            )?;
            Ok(fixture)
        }
    }
    #[cfg(target_os = "linux")]
    fn subject() -> Result<OsUserSubject> {
        ensure!(
            unsafe { libc::getuid() } == unsafe { libc::geteuid() }
                && unsafe { libc::getgid() } == unsafe { libc::getegid() },
            "ordinary effective token required"
        );
        OsUserSubject::linux_uid(unsafe { libc::geteuid() })
    }
    #[cfg(windows)]
    fn subject() -> Result<OsUserSubject> {
        use std::{
            mem::size_of,
            os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
            ptr::null_mut,
        };
        use windows_sys::Win32::{
            Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let mut h = null_mut();
        ensure!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) } != 0,
            "open current token"
        );
        let h = unsafe { OwnedHandle::from_raw_handle(h) };
        let mut e = TOKEN_ELEVATION::default();
        let mut size = 0;
        ensure!(
            unsafe {
                GetTokenInformation(
                    h.as_raw_handle(),
                    TokenElevation,
                    (&mut e as *mut TOKEN_ELEVATION).cast(),
                    size_of::<TOKEN_ELEVATION>() as u32,
                    &mut size,
                )
            } != 0
                && e.TokenIsElevated == 0,
            "ordinary non-elevated token required"
        );
        let out = std::process::Command::new(
            PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
                .join("System32/whoami.exe"),
        )
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
        ensure!(out.status.success(), "whoami failed");
        let text = String::from_utf8_lossy(&out.stdout);
        OsUserSubject::windows_sid(
            text.split('"')
                .find(|x| x.starts_with("S-1-"))
                .context("missing current SID")?,
        )
    }
    #[test]
    fn actual_os_user_held_file_kernel() -> Result<()> {
        let fixture = fixture()?;
        let base = &fixture.base;
        let cwd = base.join("primary").canonicalize()?;
        let home = base.join("home").canonicalize()?;
        let protected = base.join("protected").canonicalize()?;
        let actual_subject = subject()?;
        println!("ACTUAL_OS_USER_FILE_SUBJECT {}", actual_subject.as_str());
        let receipt = OsUserReceiptV3::from_confirmed_local_install(
            &actual_subject,
            &cwd,
            "https://synthetic.invalid",
        )?;
        receipt.validate_launch(
            3,
            &actual_subject,
            &cwd,
            "https://synthetic.invalid",
            LegacyScope::default(),
        )?;
        let ctx = Arc::new(OsUserPathContext::new(&cwd, &home, &[protected])?);
        let executor = Executor::new(&cwd)?;
        // Synthetic local one-use job binding only; no remote grant/dispatcher.
        let fixture_grant = uuid::Uuid::new_v4();
        struct ApprovedFixtureJob {
            grant: uuid::Uuid,
            tool: String,
            args: Value,
        }
        let invoke = |name: &str, args: Value| -> Value {
            let approved = ApprovedFixtureJob {
                grant: fixture_grant,
                tool: name.to_owned(),
                args: args.clone(),
            };
            let local = (|| -> Result<()> {
                ensure!(
                    approved.grant == fixture_grant
                        && approved.tool == name
                        && approved.args == args,
                    "fixture grant/job binding mismatch"
                );
                receipt.validate_launch(
                    3,
                    &subject()?,
                    &cwd,
                    "https://synthetic.invalid",
                    LegacyScope::default(),
                )?;
                Ok(())
            })();
            match local {
                Ok(()) if SEARCH_TOOLS.contains(&name) => {
                    executor.invoke_held_os_user_search(Arc::clone(&ctx), name, &args)
                }
                Ok(()) => executor.invoke_held_os_user_file(&ctx, name, &args),
                Err(e) => fail(format!("{e:#}")),
            }
        };
        let ok_result = |name: &str, args: Value| -> Result<Value> {
            let result = invoke(name, args);
            ensure!(result["isError"] != true, "{name} refused: {result}");
            Ok(result)
        };
        let output = |v: &Value| v["content"][0]["text"].as_str().unwrap_or("").to_owned();
        let sibling = base.join("secondary/sentinel.txt");
        let args = json!({"path":sibling});
        assert_eq!(
            executor.invoke("read_file", &args)["isError"],
            true,
            "old legacy scope still denies disjoint sibling"
        );
        for (path, expected) in [
            (sibling.to_string_lossy().into_owned(), "SECONDARY"),
            ("../secondary/sentinel.txt".to_owned(), "SECONDARY"),
            ("~/sentinel.txt".to_owned(), "SYNTHETIC HOME"),
            ("junction/sentinel.txt".to_owned(), "SECONDARY"),
        ] {
            assert!(
                output(&ok_result("read_file", json!({"path":path}))?).contains(expected),
                "{path}"
            );
        }
        println!("ACTUAL_HELD_DISJOINT_HOME_ALIAS_READ_OK");
        let ordinary = json!({"paths":["sentinel.txt","sentinel.txt"]});
        assert_eq!(
            ok_result("read_multiple_files", ordinary.clone())?,
            executor.invoke("read_multiple_files", &ordinary)
        );
        let mixed = ok_result(
            "read_multiple_files",
            json!({"paths":[
                "sentinel.txt","../secondary/sentinel.txt","~/sentinel.txt","junction/sentinel.txt",
                "../missing.txt","../denied/sentinel.txt","../protected/secret.txt","protected-hardlink.txt","../secondary"
            ]}),
        )?;
        let mixed_text = mixed["content"]
            .as_array()
            .context("missing batch content")?
            .iter()
            .filter_map(|item| item["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for expected in [
            "PRIMARY",
            "SECONDARY",
            "SYNTHETIC HOME",
            "Error -",
            "This is a directory",
        ] {
            assert!(
                mixed_text.contains(expected),
                "missing {expected}: {mixed_text}"
            );
        }
        for secret in ["PRIVATE CONTROL CONTENT", "DENIED SYNTHETIC SENTINEL"] {
            assert!(
                !mixed_text.contains(secret),
                "protected/denied bytes in batch"
            );
        }
        let count_cap = invoke(
            "read_multiple_files",
            json!({"paths":vec!["sentinel.txt";11]}),
        );
        assert_eq!(count_cap["isError"], true);
        let long = "a".repeat(120_000);
        fs::write(cwd.join("long-batch.txt"), long)?;
        let cap_args = json!({"paths":vec!["long-batch.txt";7]});
        let legacy_cap = executor.invoke("read_multiple_files", &cap_args);
        assert_eq!(
            legacy_cap["isError"], true,
            "fixture must reach aggregate cap"
        );
        let held_cap = invoke("read_multiple_files", cap_args);
        assert_eq!(
            held_cap, legacy_cap,
            "exact aggregate cap error remains unchanged"
        );
        fs::remove_file(cwd.join("long-batch.txt"))?;
        println!("ACTUAL_HELD_BATCH_GUARD_LIMITS_OK");
        // Same worker/retention/regex/ignore kernel; only actual per-child
        // source capability is selected. Use a small synthetic ordinary tree
        // and real denied/protected paths from the standard-account fixture.
        let search_root = base.join("secondary");
        fs::write(
            search_root.join("visible-search.txt"),
            "MATCH_SEARCH_NEEDLE\n",
        )?;
        fs::write(
            search_root.join("ignored-search.txt"),
            "MATCH_SEARCH_NEEDLE\n",
        )?;
        fs::write(search_root.join(".ignore"), "ignored-search.txt\n")?;
        let collect_search = |args: Value| -> Result<String> {
            let started = ok_result("start_search", args)?;
            let id = started["structuredContent"]["sessionId"]
                .as_str()
                .context("missing guarded search session")?
                .to_owned();
            let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                let page = ok_result(
                    "get_more_search_results",
                    json!({"sessionId":id,"offset":0,"length":100}),
                )?;
                if page["structuredContent"]["isComplete"] == true {
                    return Ok(output(&page));
                }
                ensure!(
                    std::time::Instant::now() < until,
                    "guarded search actual deadline"
                );
                std::thread::sleep(std::time::Duration::from_millis(30));
            }
        };
        let content = collect_search(
            json!({"path":search_root,"pattern":"MATCH_SEARCH_NEEDLE","searchType":"content","contextLines":0,"timeout_ms":15000}),
        )?;
        assert!(
            content.contains("visible-search.txt") && !content.contains("ignored-search.txt"),
            "{content}"
        );
        let names = collect_search(
            json!({"path":base,"pattern":"*.txt","searchType":"files","earlyTermination":false,"timeout_ms":15000}),
        )?;
        assert!(
            names.contains("visible-search.txt")
                && names.contains("primary")
                && names.contains("secondary"),
            "{names}"
        );
        for hidden in [
            "protected-hardlink.txt",
            "secret.txt",
            "denied-junction",
            "protected-junction",
            "PRIVATE CONTROL CONTENT",
            "DENIED SYNTHETIC SENTINEL",
        ] {
            assert!(
                !names.contains(hidden),
                "guarded filename result leaked {hidden}: {names}"
            );
        }
        let private = collect_search(
            json!({"path":base,"pattern":"PRIVATE CONTROL CONTENT","searchType":"content","contextLines":0,"timeout_ms":15000}),
        )?;
        assert!(
            !private.contains("PRIVATE CONTROL CONTENT") && !private.contains("secret.txt"),
            "{private}"
        );
        assert_eq!(
            invoke(
                "start_search",
                json!({"path":base.join("protected"),"pattern":"*","searchType":"files"})
            )["isError"],
            true
        );
        for path in ["visible-search.txt", "ignored-search.txt", ".ignore"] {
            fs::remove_file(search_root.join(path))?;
        }
        executor.searches.disconnect()?;
        println!("ACTUAL_HELD_ASYNC_SEARCH_GUARD_IGNORE_CLEANUP_OK");
        let written = ok_result(
            "write_file",
            json!({"path":"../secondary/created.txt","content":"alpha","mode":"rewrite"}),
        )?;
        assert!(output(&written).contains("../secondary/created.txt"));
        ok_result(
            "write_file",
            json!({"path":"../secondary/created.txt","content":" beta","mode":"append"}),
        )?;
        ok_result(
            "edit_block",
            json!({"file_path":"../secondary/created.txt","old_string":"beta","new_string":"gamma","expected_replacements":1}),
        )?;
        assert_eq!(
            fs::read_to_string(base.join("secondary/created.txt"))?,
            "alpha gamma"
        );
        let alias_write = ok_result(
            "write_file",
            json!({"path":"junction/sentinel.txt","content":"UPDATED","mode":"rewrite"}),
        )?;
        assert!(output(&alias_write).contains("junction/sentinel.txt"));
        assert_eq!(
            fs::read_to_string(base.join("secondary/sentinel.txt"))?,
            "UPDATED"
        );
        ok_result(
            "write_file",
            json!({"path":"junction/sentinel.txt","content":" tail","mode":"append"}),
        )?;
        ok_result(
            "edit_block",
            json!({"file_path":"junction/sentinel.txt","old_string":"tail","new_string":"final","expected_replacements":1}),
        )?;
        assert_eq!(
            fs::read_to_string(base.join("secondary/sentinel.txt"))?,
            "UPDATED final"
        );
        let utf16 = base.join("secondary/utf16.txt");
        let mut encoded = vec![0xff, 0xfe];
        for u in "alpha\n".encode_utf16() {
            encoded.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&utf16, &encoded)?;
        ok_result(
            "write_file",
            json!({"path":utf16,"content":"beta","mode":"append"}),
        )?;
        ok_result(
            "edit_block",
            json!({"file_path":utf16,"old_string":"beta","new_string":"gamma","expected_replacements":1}),
        )?;
        let mut expected = vec![0xff, 0xfe];
        for u in "alpha\ngamma".encode_utf16() {
            expected.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(fs::read(&utf16)?, expected);
        let failed = invoke(
            "edit_block",
            json!({"file_path":utf16,"old_string":"missing","new_string":"unexpected","expected_replacements":1}),
        );
        assert_eq!(failed["isError"], true);
        assert_eq!(fs::read(&utf16)?, expected);
        let ui = ok_result(
            "read_file",
            json!({"path":"junction/sentinel.txt","origin":"ui"}),
        )?;
        assert!(
            ui["structuredContent"]["filePath"]
                .as_str()
                .unwrap_or("")
                .contains("junction")
        );
        println!("ACTUAL_HELD_DISJOINT_WRITE_APPEND_EDIT_UI_ALIAS_OK");
        ok_result("create_directory", json!({"path":"../secondary/new/deep"}))?;
        assert!(base.join("secondary/new/deep").is_dir());
        let moved = ok_result(
            "move_file",
            json!({"source":"move.txt","destination":"../secondary/moved.txt"}),
        )?;
        assert!(output(&moved).contains("Successfully moved"));
        assert!(!cwd.join("move.txt").exists());
        assert_eq!(
            fs::read_to_string(base.join("secondary/moved.txt"))?,
            "MOVE SENTINEL"
        );
        let collision = invoke(
            "move_file",
            json!({"source":"sentinel.txt","destination":"../secondary/moved.txt"}),
        );
        assert_eq!(collision["isError"], true);
        assert_eq!(fs::read_to_string(cwd.join("sentinel.txt"))?, "PRIMARY");
        assert_eq!(
            fs::read_to_string(base.join("secondary/moved.txt"))?,
            "MOVE SENTINEL"
        );
        println!("ACTUAL_HELD_MKDIR_MOVE_NO_CLOBBER_OK");
        let listed = ok_result("list_directory", json!({"path":base,"depth":3}))?;
        let text = output(&listed);
        assert!(
            text.contains("secondary") && text.contains("created.txt"),
            "{text}"
        );
        for hidden in ["protected", "secret.txt", "PRIVATE CONTROL CONTENT"] {
            assert!(!text.contains(hidden), "{hidden} leaked in {text}");
        }
        let directory_read = ok_result("read_file", json!({"path":base}))?;
        assert!(!output(&directory_read).contains("protected"));
        assert!(
            output(&ok_result(
                "get_file_info",
                json!({"path":base.join("secondary/created.txt")})
            )?)
            .contains("size:")
        );
        for p in [
            base.join("denied/sentinel.txt"),
            cwd.join("denied-junction/sentinel.txt"),
            base.join("protected/secret.txt"),
            cwd.join("protected-junction/secret.txt"),
            cwd.join("protected-hardlink.txt"),
        ] {
            assert_eq!(
                invoke("read_file", json!({"path":p}))["isError"],
                true,
                "{p:?}"
            );
            assert_eq!(
                invoke(
                    "write_file",
                    json!({"path":p,"content":"unexpected","mode":"rewrite"})
                )["isError"],
                true,
                "{p:?}"
            );
        }
        assert_eq!(
            invoke(
                "move_file",
                json!({"source":base,"destination":base.join("unexpected")})
            )["isError"],
            true,
            "ancestor containing protected state"
        );
        assert_eq!(
            fs::read_to_string(base.join("protected/secret.txt"))?,
            "PRIVATE CONTROL CONTENT"
        );
        println!("ACTUAL_HELD_RECURSIVE_FILTER_OS_DENIED_PROTECTED_OK");
        Ok(())
    }
}
