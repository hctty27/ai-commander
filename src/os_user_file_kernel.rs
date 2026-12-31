//! Dormant OS-account file executor. Not registered with any remote dispatch.
//! Each operation retains its actual native path guard throughout I/O.
use super::*;
use crate::os_user_path::{OsUserPathContext, OsUserPathIntent, ResolvedOsUserPath};

#[path = "os_user_kernel.rs"]
mod checked_kernel;
pub(crate) use checked_kernel::{CheckedNativeCall, LocalOsUserKernel, OsUserKernel};

#[cfg(windows)]
fn held_read_tool(name: &str) -> bool {
    matches!(name, "read_file" | "read_multiple_files" | "list_directory")
}

#[cfg(windows)]
fn text_write_error(error: anyhow::Error) -> Value {
    use crate::os_user_path::TextWriteFailure;
    let mut result = fail(format!("{error:#}"));
    result["_meta"]["writeOutcome"] = match error.downcast_ref::<TextWriteFailure>() {
        Some(TextWriteFailure::RolledBack) => "rolled_back",
        Some(TextWriteFailure::Indeterminate) => "indeterminate",
        None => "not_started",
    }
    .into();
    result
}

fn structured_write(ext: &str) -> bool {
    matches!(
        ext,
        "docx" | "xlsx" | "pdf" | "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp"
    )
}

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
            doc_read_limit: self.doc_read_limit,
            bound_os_user_path: Some(BoundOsUserPath {
                input: input.to_owned(),
                relative: resolved.relative.clone(),
                display: resolved.requested.clone(),
            }),
        })
    }

    #[cfg(windows)]
    fn write_held_text(
        &self,
        ctx: &OsUserPathContext,
        target: &ResolvedOsUserPath,
        name: &str,
        args: &Value,
    ) -> Result<String> {
        match self.dir.symlink_metadata(&target.relative) {
            Ok(m) => {
                ensure!(
                    m.is_file() && !m.file_type().is_symlink(),
                    "not an ordinary file"
                );
                // The held publisher runs the final checks before releasing its rollback data.
                let origin = ctx.open_existing_text(target, MAX_TEXT_BYTES as usize)?;
                let text = self.write_tool_inner(name, args, Some(origin))?;
                Ok(self.write_tool_response(name, args, text))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && name == "write_file" => {
                let answer = self.execute(name, args)?;
                // Never delete a published name to undo creation: it may have been replaced.
                ctx.verify_write_postcondition(target, &target.requested)
                    .context(crate::os_user_path::TextWriteFailure::Indeterminate)?;
                Ok(answer)
            }
            Err(e) => Err(e.into()),
        }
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
                #[cfg(windows)]
                let root = ctx.begin_read()?.resolve(Path::new(input))?;
                #[cfg(not(windows))]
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
    pub(super) fn invoke_held_os_user_file(
        &self,
        ctx: &OsUserPathContext,
        name: &str,
        args: &Value,
    ) -> Value {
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
        #[cfg(windows)]
        let mut reads = held_read_tool(name).then(|| ctx.begin_read()).transpose()?;
        #[cfg(windows)]
        let mut resolve = |path: &str| match &mut reads {
            Some(scope) => scope.resolve(Path::new(path)),
            None => ctx.resolve(Path::new(path), OsUserPathIntent::Target),
        };
        #[cfg(not(windows))]
        let resolve = |path: &str| ctx.resolve(Path::new(path), OsUserPathIntent::Target);
        if name == "read_multiple_files" {
            return self.read_multi_with(
                args,
                crate::local_tool_catalog::MAX_NATIVE_BATCH_FILES,
                |path, read_args, allow_shrink| {
                    // The view remains bound to one operand even when siblings share pins.
                    let resolved = resolve(path)?;
                    #[cfg(windows)]
                    let recheck = || ctx.revalidate_batch(&resolved);
                    #[cfg(not(windows))]
                    let recheck = || ctx.revalidate(&resolved);
                    recheck()?;
                    let view = self.held_os_user_view(&resolved, path)?;
                    let result =
                        held_read_local_typed(ctx, &resolved, &view, read_args, allow_shrink)?;
                    recheck()?;
                    Ok(result)
                },
            );
        }
        if name == "move_file" {
            return self.held_os_user_move(ctx, args);
        }
        if name == "write_pdf" {
            return self.held_os_user_write_pdf(ctx, args);
        }
        let field = match name {
            "read_file" | "get_file_info" | "list_directory" | "write_file"
            | "create_directory" => "path",
            "edit_block" => "file_path",
            _ => bail!("file operation is not admitted by the OS-account kernel"),
        };
        let input = args[field].as_str().context("missing bound path")?;
        ensure!(
            !(name == "read_file" && args["isUrl"].as_bool() == Some(true)),
            "URL read is not a local held path"
        );
        let bind = |resolved: ResolvedOsUserPath| -> Result<_> {
            ctx.revalidate(&resolved)?;
            let view = self.held_os_user_view(&resolved, input)?;
            Ok((resolved, view))
        };
        #[cfg(windows)]
        let (resolved, view) = if matches!(name, "write_file" | "edit_block")
            && !structured_write(&file_view::extension(Path::new(input)))
        {
            // Only in-place ordinary writes can keep a no-delete read pin through publication.
            match ctx
                .begin_read()
                .and_then(|mut scope| scope.resolve(Path::new(input)))
                .and_then(bind)
            {
                Ok(bound) => bound,
                Err(e) => return Ok(text_write_error(e)),
            }
        } else {
            bind(resolve(input)?)?
        };
        #[cfg(not(windows))]
        let (resolved, view) = bind(resolve(input)?)?;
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
            "get_file_info" if args["memoryMetadataV1"].as_bool() == Some(true) => {
                let value = file_view::memory_probe(&view.dir, p)?;
                let mut result = ok("Metadata-only memory verification");
                result["structuredContent"] = value;
                result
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
                let is_structured = structured_write(&ext);
                if ext == "pdf" && name == "write_file" {
                    let content = args["content"].as_str().context("missing content")?;
                    let mode = if let Some(value) = args.get("mode") {
                        value.as_str().context("mode must be rewrite or append")?
                    } else {
                        match view.dir.symlink_metadata(p) {
                            Ok(m) if m.is_file() && m.len() > 0 => bail!(
                                "Write rejected to prevent accidental data loss: {input} already exists with content ({} bytes), and no 'mode' was specified — the default mode 'rewrite' would REPLACE the entire file. Retry with an explicit mode: 'append' to add your content to the end of the existing file, or 'rewrite' to replace all existing content.",
                                m.len()
                            ),
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e.into()),
                        }
                        "rewrite"
                    };
                    ensure!(matches!(mode, "rewrite" | "append"), "invalid write mode");
                    ensure!(
                        mode == "rewrite",
                        "PDF append not supported. Use write_pdf to modify existing PDF files."
                    );
                    let permissions = held_check_existing_writable(ctx, &resolved, &view, true)?;
                    let bytes = crate::pdf_worker::generate(content, &Value::Null, |reference| {
                        held_os_user_pdf_image(ctx, reference, &Value::Null)
                    })?;
                    ctx.revalidate(&resolved)?;
                    view.replace_bytes_with_permissions(p, &bytes, permissions)?;
                    ctx.revalidate_parent(&resolved)?;
                    let after = ctx.resolve(Path::new(input), OsUserPathIntent::Target)?;
                    ensure!(
                        after.effective == resolved.effective
                            && after.parent.metadata(&after.relative)?.is_file(),
                        "write postcondition failed"
                    );
                    ctx.revalidate(&after)?;
                    let response = view.write_tool_response(
                        name,
                        args,
                        format!("Successfully wrote to {input}"),
                    );
                    return Ok(ok(response));
                }
                if ext == "pdf" && name == "edit_block" {
                    let range = args["range"]
                        .as_str()
                        .filter(|r| !r.is_empty())
                        .context("PDF editing requires range and operation array")?;
                    ensure!(
                        args["content"].is_array(),
                        "PDF editing requires operation array"
                    );
                    let out = args["options"]["outputPath"].as_str().unwrap_or(input);
                    let out_resolved = ctx.resolve(Path::new(out), OsUserPathIntent::Target)?;
                    ctx.revalidate(&out_resolved)?;
                    let pdf_args = json!({
                        "path": input,
                        "outputPath": out,
                        "content": args["content"],
                        "options": args["options"]
                    });
                    let write_res = self.held_os_user_write_pdf(ctx, &pdf_args)?;
                    let text = if out_resolved.effective == resolved.effective {
                        format!("Successfully updated range {range} in {input}")
                    } else {
                        write_res["content"][0]["text"]
                            .as_str()
                            .unwrap_or("")
                            .to_owned()
                    };
                    let mut result = ok(text);
                    if args["origin"].as_str() == Some("ui") {
                        let out_view = self.held_os_user_view(&out_resolved, out)?;
                        result["structuredContent"] =
                            out_view.ui_metadata(&out_resolved.relative, false, false);
                    }
                    return Ok(result);
                }
                let response = |answer: String| {
                    let mut result = ok(answer);
                    if name == "edit_block" && args["origin"].as_str() == Some("ui") {
                        result["structuredContent"] = view.ui_metadata(p, false, false);
                    }
                    result
                };
                // Existing atomic replacement must not turn a writable parent
                // into permission to overwrite a read-only file. Check actual
                // OS file write access without altering bytes or truncation.
                #[cfg(not(windows))]
                let answer = {
                    let _ = is_structured;
                    let _ =
                        held_check_existing_writable(ctx, &resolved, &view, name == "write_file")?;
                    ctx.revalidate(&resolved)?;
                    view.execute(name, args)?
                };
                #[cfg(windows)]
                let answer = if is_structured {
                    match view.dir.symlink_metadata(p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not an ordinary file"
                            );
                        }
                        Err(e)
                            if e.kind() == std::io::ErrorKind::NotFound && name == "write_file" => {
                        }
                        Err(e) => return Err(e.into()),
                    }
                    ctx.revalidate(&resolved)?;
                    view.execute(name, args)?
                } else {
                    let published = view.write_held_text(ctx, &resolved, name, args);
                    return Ok(match published {
                        Ok(answer) => {
                            let mut result = response(answer);
                            result["_meta"]["writeOutcome"] = "committed".into();
                            result
                        }
                        Err(e) => text_write_error(e),
                    });
                };
                ctx.verify_write_postcondition(&resolved, Path::new(input))?;
                return Ok(response(answer));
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
    fn held_os_user_write_pdf(&self, ctx: &OsUserPathContext, args: &Value) -> Result<Value> {
        let path = args["path"].as_str().context("missing path")?;
        let output = args["outputPath"].as_str().unwrap_or(path);
        let out_resolved = ctx.resolve(Path::new(output), OsUserPathIntent::Target)?;
        ctx.revalidate(&out_resolved)?;
        ensure!(
            out_resolved
                .relative
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("pdf")),
            "PDF output must have .pdf extension"
        );
        let out_view = self.held_os_user_view(&out_resolved, output)?;
        let permissions = held_check_existing_writable(ctx, &out_resolved, &out_view, true)?;
        let parsed = args["content"]
            .as_str()
            .filter(|s| s.trim_start().starts_with('['))
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        let content = parsed.as_ref().unwrap_or(&args["content"]);
        let bytes = if let Some(text) = content.as_str() {
            crate::pdf_worker::generate(text, &args["options"], |reference| {
                held_os_user_pdf_image(ctx, reference, &args["options"])
            })?
        } else {
            let ops = content
                .as_array()
                .context("PDF content must be string or operations")?;
            let source_bytes = held_os_user_read_raw_bytes(ctx, path)?;
            crate::pdf_worker::modify(
                &source_bytes,
                ops,
                &args["options"],
                |source| held_os_user_read_raw_bytes(ctx, source),
                |reference| held_os_user_pdf_image(ctx, reference, &args["options"]),
            )?
        };
        ctx.revalidate(&out_resolved)?;
        out_view.replace_bytes_with_permissions(&out_resolved.relative, &bytes, permissions)?;
        ctx.revalidate_parent(&out_resolved)?;
        let after = ctx.resolve(Path::new(output), OsUserPathIntent::Target)?;
        ensure!(
            after.effective == out_resolved.effective
                && after.parent.metadata(&after.relative)?.is_file(),
            "PDF write postcondition failed"
        );
        ctx.revalidate(&after)?;
        Ok(ok(format!("Successfully wrote PDF to {output}")))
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
            #[cfg(windows)]
            Ok(existing)
                if metadata.is_file()
                    && existing.is_file()
                    && source.parent_path == target.parent_path
                    && ctx.same_existing_entry(&source, &target)? =>
            {
                // Keep ambiguous separators and dot segments visible to checked_names.
                let cwd = ctx
                    .cwd()
                    .to_str()
                    .context("invalid cwd spelling")?
                    .trim_end_matches('\\');
                let spelling = |raw: &str| {
                    if Path::new(raw).is_absolute() {
                        raw.to_owned()
                    } else {
                        format!("{cwd}\\{raw}")
                    }
                };
                let rename = crate::agent_state::WindowsCaseRename::prepare(
                    &source.parent_path,
                    &source.parent,
                    &spelling(from),
                    &spelling(to),
                    &source.relative,
                    &target.relative,
                )?;
                ctx.revalidate(&source)?;
                ctx.revalidate(&target)?;
                rename.commit()?;
                // Both spellings still resolve on case-insensitive volumes. The
                // rename primitive checks the exact on-disk name before returning.
                ctx.revalidate(&target)?;
                return Ok(ok(format!("Successfully moved {from} to {to}")));
            }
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

fn held_check_existing_writable(
    ctx: &OsUserPathContext,
    resolved: &ResolvedOsUserPath,
    view: &Executor,
    allow_create: bool,
) -> Result<Option<cap_std::fs::Permissions>> {
    let p = &resolved.relative;
    match view.dir.symlink_metadata(p) {
        Ok(m) => {
            ensure!(
                m.is_file() && !m.file_type().is_symlink(),
                "not an ordinary file"
            );
            let perms = m.permissions();
            #[cfg(not(windows))]
            {
                let mut opts = OpenOptions::new();
                opts.write(true);
                #[cfg(unix)]
                {
                    use cap_std::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
                let opened = view.dir.open_with(p, &opts)?;
                ensure!(opened.metadata()?.is_file(), "write target changed");
                ctx.revalidate(resolved)?;
                drop(opened);
            }
            #[cfg(windows)]
            {
                let _ = ctx;
            }
            Ok(Some(perms))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_create => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn held_os_user_read_raw_bytes(ctx: &OsUserPathContext, raw_path: &str) -> Result<Vec<u8>> {
    let resolved = ctx.resolve(Path::new(raw_path), OsUserPathIntent::Target)?;
    ctx.revalidate(&resolved)?;
    let bytes = file_view::bytes(&resolved.parent, &resolved.relative, MAX_BYTES)?;
    ctx.revalidate(&resolved)?;
    Ok(bytes)
}

fn held_os_user_pdf_image(
    ctx: &OsUserPathContext,
    reference: &str,
    options: &Value,
) -> Result<Vec<u8>> {
    let raw = reference.as_bytes();
    let mut decoded = Vec::with_capacity(raw.len());
    let mut i = 0;
    let digit = |v: u8| match v {
        b'0'..=b'9' => Some(v - b'0'),
        b'a'..=b'f' => Some(v - b'a' + 10),
        b'A'..=b'F' => Some(v - b'A' + 10),
        _ => None,
    };
    while i < raw.len() {
        if raw[i] == b'%' {
            ensure!(i + 2 < raw.len(), "invalid PDF image percent encoding");
            let a = digit(raw[i + 1]).context("invalid PDF image percent encoding")?;
            let b = digit(raw[i + 2]).context("invalid PDF image percent encoding")?;
            decoded.push(a * 16 + b);
            i += 3;
        } else {
            decoded.push(raw[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(decoded).context("PDF image path is not UTF-8")?;
    ensure!(
        !decoded.is_empty()
            && !decoded.starts_with("//")
            && !decoded
                .chars()
                .any(|c| c.is_control() || matches!(c, ':' | '\\' | '?' | '#' | '%')),
        "PDF images require local file paths"
    );
    let candidate = if Path::new(&decoded).is_absolute() {
        PathBuf::from(&decoded)
    } else {
        let base = match options.get("basedir") {
            None | Some(Value::Null) => ctx.cwd().to_path_buf(),
            Some(v) => {
                let s = v.as_str().context("PDF basedir must be a path string")?;
                let resolved_base = ctx.resolve(Path::new(s), OsUserPathIntent::Target)?;
                ctx.revalidate(&resolved_base)?;
                ensure!(
                    resolved_base
                        .parent
                        .metadata(&resolved_base.relative)?
                        .is_dir(),
                    "PDF basedir must be a directory"
                );
                resolved_base.effective
            }
        };
        base.join(&decoded)
    };
    let resolved = ctx.resolve(&candidate, OsUserPathIntent::Target)?;
    ctx.revalidate(&resolved)?;
    let bytes = file_view::bytes(&resolved.parent, &resolved.relative, MAX_BYTES)?;
    ctx.revalidate(&resolved)?;
    Ok(bytes)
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
    #[cfg(windows)]
    if let Some(file) = resolved.guard.read_file()? {
        return view.read_local_with_file(args, allow_shrink, Some(file));
    }
    if !resolved.parent.metadata(p)?.is_dir() {
        #[cfg(target_os = "linux")]
        {
            // Both held single and held batch paths revalidate this exact
            // operand before constructing the view and after decoding,
            // before emitting bytes. Avoid repeating both full ancestor/
            // control-tree validations inside the leaf identity open.
            let file = ctx.open_regular_read_between_validations(resolved)?;
            return view.read_local_with_file(args, allow_shrink, Some(file));
        }
        #[cfg(not(target_os = "linux"))]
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
    let depth = file_view::listing_depth(depth, &mut rows);
    held_walk(ctx, root, Path::new(""), depth, true, &mut rows)?;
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
    #[cfg(windows)]
    let mut children = None;
    #[cfg(windows)]
    let mut listed = Vec::new();
    #[cfg(windows)]
    let mut checked = ctx.ordinary_children(current, &names[..take])?.into_iter();
    for name in names.into_iter().take(take) {
        if rows.len() >= file_view::MAX_ENTRIES {
            rows.push("[WARNING] directory listing reached bounded result limit".into());
            #[cfg(windows)]
            ctx.validate_list_ids(&listed)?;
            return Ok(());
        }
        #[cfg(windows)]
        if let Some(id) = checked.next().flatten() {
            listed.push(id);
            rows.push(format!("[FILE] {}", display.join(name).display()));
            continue;
        }
        let path = current.requested.join(&name);
        #[cfg(windows)]
        let child = match &mut children {
            Some(scope) => scope,
            None => children.insert(ctx.begin_read()?),
        }
        .resolve(&path);
        #[cfg(not(windows))]
        let child = ctx.resolve(&path, OsUserPathIntent::Target);
        let Ok(child) = child else { continue };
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
            #[cfg(windows)]
            ctx.validate_list_ids(&listed)?;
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
    #[cfg(windows)]
    ctx.validate_list_ids(&listed)?;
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
    fn allowed_workdir() -> Result<(Fixture, OsUserPathContext, Executor)> {
        let fixture = Fixture {
            base: std::env::temp_dir().join(format!("aic-local-{}", uuid::Uuid::new_v4())),
            owned: true,
        };
        let work = fixture.base.join("work");
        let private = fixture.base.join("control");
        fs::create_dir_all(&work)?;
        fs::create_dir(&private)?;
        let ctx = OsUserPathContext::new(&work, &fixture.base, &[private])?
            .with_allowed_roots(&[work])?;
        let exec = Executor::for_os_user(ctx.cwd(), ctx.home(), false)?;
        Ok((fixture, ctx, exec))
    }

    #[test]
    fn local_regression_search_stops_inheriting_at_allowed_root() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let ctx = Arc::new(ctx);
        let work = fixture.base.join("work");
        let sub = work.join("sub");
        fs::create_dir(&sub)?;
        fs::write(fixture.base.join(".ignore"), "*.txt\n")?;
        fs::write(work.join(".ignore"), "skip.txt\n")?;
        fs::write(sub.join("keep.txt"), "needle")?;
        fs::write(sub.join("skip.txt"), "needle")?;
        let search = |path: &Path, kind, pattern| -> Result<Value> {
            let call = |name, args| exec.invoke_held_os_user_search(ctx.clone(), name, &args);
            let start = call(
                "start_search",
                json!({
                    "path": path, "searchType": kind, "pattern": pattern,
                    "literalSearch": true, "earlyTermination": false, "contextLines": 0
                }),
            );
            let id = &start["structuredContent"]["sessionId"];
            ensure!(id.is_string(), "{start}");
            for _ in 0..500 {
                let page = call("get_more_search_results", json!({"sessionId":id}));
                if page["structuredContent"]["isComplete"] == true {
                    return Ok(page);
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            bail!("search never finished")
        };
        for path in [&work, &sub] {
            for (kind, pattern) in [("files", "keep.txt"), ("content", "needle")] {
                let page = search(path, kind, pattern)?;
                assert_eq!(page["structuredContent"]["outcome"], "completed", "{page}");
                assert_eq!(page["structuredContent"]["totalMatches"], 1, "{page}");
                assert!(
                    page["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("keep.txt")
                );
            }
        }
        fs::write(work.join(".ignore"), [0xff])?;
        let page = search(&work, "content", "needle")?;
        assert_eq!(page["structuredContent"]["outcome"], "partial", "{page}");
        Ok(())
    }

    #[test]
    fn local_regression_directory_depth_is_not_silently_clamped() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let work = fixture.base.join("work");
        let deep = work.join("a/b/c/d/e");
        fs::create_dir_all(&deep)?;
        fs::write(deep.join("six.txt"), "six")?;
        let limit = deep.join("f/g/h/i/j/k/l/m/n/o");
        fs::create_dir_all(limit.join("p"))?;
        fs::write(limit.join("sixteen.txt"), "16")?;
        fs::write(limit.join("p/seventeen.txt"), "17")?;
        let root = ctx.resolve(&work, OsUserPathIntent::Target)?;
        for depth in [0, 5, 6, 16, u64::MAX] {
            let result = exec.invoke_held_os_user_file(
                &ctx,
                "list_directory",
                &json!({"path":work,"depth":depth}),
            );
            let text = result["content"][0]["text"].as_str().unwrap();
            assert_eq!(text, file_view::list(&root.parent, &root.relative, depth)?);
            assert_eq!(text.contains("six.txt"), depth >= 6, "{text}");
            assert_eq!(text.contains("sixteen.txt"), depth >= 16, "{text}");
            assert!(!text.contains("seventeen.txt"), "{text}");
            assert_eq!(text.contains("[WARNING]"), depth > 16, "{text}");
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_control_snapshot_rebuilds_once_and_keeps_protected_history() -> Result<()> {
        use crate::os_user_path::WATCH_RESULTS;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        let (fixture, ctx, _) = allowed_workdir()?;
        let private = fixture.base.join("control/new.txt");
        fs::write(&private, "private")?;
        WATCH_RESULTS.set([WAIT_OBJECT_0].into());
        ctx.begin_read()?;
        let former = fixture.base.join("work/former.txt");
        fs::rename(private, &former)?;
        WATCH_RESULTS.set([WAIT_OBJECT_0; 3].into());
        let err = ctx
            .begin_read()
            .err()
            .context("accepted unstable snapshot")?;
        assert_eq!(
            err.to_string(),
            "control tree changed during snapshot (root=0, stage=scan, attempts=2)"
        );
        assert!(WATCH_RESULTS.with_borrow(|q| q.is_empty()));
        assert!(ctx.begin_read()?.resolve(&former).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_control_snapshot_wait_failure_discards_cache_without_retry() -> Result<()> {
        use crate::os_user_path::WATCH_RESULTS;
        use windows_sys::Win32::Foundation::WAIT_FAILED;
        let (_fixture, ctx, _) = allowed_workdir()?;
        ctx.begin_read()?;
        for stage in ["cache", "scan"] {
            WATCH_RESULTS.set([WAIT_FAILED].into());
            let err = ctx.begin_read().err().context("accepted watch failure")?;
            assert_eq!(
                err.to_string(),
                format!("control watch wait failed (root=0, stage={stage}, code=6)")
            );
        }
        WATCH_RESULTS.set([128].into());
        let err = ctx
            .begin_read()
            .err()
            .context("accepted unexpected status")?;
        assert_eq!(
            err.to_string(),
            "unexpected control watch status (root=0, stage=scan, status=128)"
        );
        ctx.begin_read()?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_control_snapshot_write_postcheck_does_not_retry() -> Result<()> {
        use crate::os_user_path::WATCH_RESULTS;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        let (fixture, ctx, _) = allowed_workdir()?;
        let path = fixture.base.join("work/test.txt");
        fs::write(&path, "original")?;
        let held = ctx.begin_read()?.resolve(&path.canonicalize()?)?;
        assert!(held.guard.is_direct_read());
        WATCH_RESULTS.set([WAIT_OBJECT_0; 2].into());
        let err = ctx.verify_write_postcondition(&held, &path).unwrap_err();
        assert_eq!(
            err.to_string(),
            "control tree changed during snapshot (root=0, stage=scan, attempts=1)"
        );
        ctx.verify_write_postcondition(&held, &path)
    }

    #[cfg(windows)]
    #[test]
    fn windows_final_write_check_rolls_back_before_returning_an_error() -> Result<()> {
        use crate::os_user_path::FAIL_WRITE_POSTCHECKS;
        let (fixture, ctx, exec) = allowed_workdir()?;
        let path = fixture.base.join("work/test.txt");
        let original = format!("{}old", "x".repeat(8192));
        fs::write(&path, &original)?;
        let path = path.canonicalize()?;
        for (name, args, expected) in [
            (
                "write_file",
                json!({"path":path,"mode":"append","content":"!"}),
                format!("{original}!"),
            ),
            (
                "write_file",
                json!({"path":path,"mode":"rewrite","content":"short"}),
                "short".into(),
            ),
            (
                "edit_block",
                json!({"file_path":path,"old_string":"old","new_string":"changed","origin":"ui"}),
                format!("{}changed", "x".repeat(8192)),
            ),
        ] {
            fs::write(&path, &original)?;
            FAIL_WRITE_POSTCHECKS.set(1);
            let failed = exec.invoke_held_os_user_file(&ctx, name, &args);
            assert_eq!(failed["isError"], true, "{failed}");
            assert!(
                failed
                    .to_string()
                    .contains("injected final write check failure")
            );
            assert!(
                fs::read(&path)? == original.as_bytes(),
                "{name} left new bytes after a failed postcheck"
            );
            assert_eq!(failed["_meta"]["writeOutcome"], "rolled_back");
            assert!(failed.get("structuredContent").is_none());
            let retried = exec.invoke_held_os_user_file(&ctx, name, &args);
            assert_eq!(retried["_meta"]["writeOutcome"], "committed", "{retried}");
            assert!(fs::read(&path)? == expected.as_bytes());
            if name == "edit_block" {
                assert_eq!(retried["structuredContent"]["fileName"], "test.txt");
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_final_write_check_distinguishes_unverified_rollback_and_noop() -> Result<()> {
        use crate::os_user_path::FAIL_WRITE_POSTCHECKS;
        let (fixture, ctx, exec) = allowed_workdir()?;
        let path = fixture.base.join("work/outcome.txt");
        fs::write(&path, "original")?;
        let call = |content| {
            exec.invoke_held_os_user_file(
                &ctx,
                "write_file",
                &json!({"path":path,"mode":"rewrite","content":content}),
            )
        };
        FAIL_WRITE_POSTCHECKS.set(2);
        let failed = call("changed");
        assert_eq!(failed["isError"], true);
        assert_eq!(failed["_meta"]["writeOutcome"], "indeterminate", "{failed}");
        assert!(
            failed["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Do not retry")
        );
        assert_eq!(FAIL_WRITE_POSTCHECKS.get(), 0);
        assert_eq!(fs::read(&path)?, b"original");
        FAIL_WRITE_POSTCHECKS.set(1);
        assert_eq!(call("original")["_meta"]["writeOutcome"], "not_started");
        assert_eq!(FAIL_WRITE_POSTCHECKS.get(), 0);
        assert_eq!(call("original")["_meta"]["writeOutcome"], "committed");
        assert_eq!(fs::read(&path)?, b"original");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_final_write_check_after_create_must_not_invite_replay() -> Result<()> {
        use crate::os_user_path::FAIL_WRITE_POSTCHECKS;
        let (fixture, ctx, exec) = allowed_workdir()?;
        let path = fixture.base.join("work/new.txt");
        let args = json!({"path":path,"mode":"append","content":"once"});
        FAIL_WRITE_POSTCHECKS.set(1);
        let failed = exec.invoke_held_os_user_file(&ctx, "write_file", &args);
        assert_eq!(failed["isError"], true);
        assert_eq!(fs::read(&path)?, b"once");
        assert_eq!(failed["_meta"]["writeOutcome"], "indeterminate", "{failed}");
        assert!(
            failed["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Do not retry")
        );
        let denied = exec.invoke_held_os_user_file(
            &ctx,
            "write_file",
            &json!({"path":path,"content":"missing mode"}),
        );
        assert_eq!(denied["_meta"]["writeOutcome"], "not_started");
        assert_eq!(fs::read(&path)?, b"once");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_held_append_rollback_restores_prefix_and_length() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let path = fixture.base.join("work/append.txt");
        let original = "a".repeat(8193);
        fs::write(&path, &original)?;
        let held = ctx.begin_read()?.resolve(&path.canonicalize()?)?;
        let changed = format!("{original}added");
        let err = ctx
            .open_existing_text(&held, 16384)?
            .publish_injected_for_probe(changed.as_bytes(), 16384)
            .unwrap_err();
        assert!(
            err.to_string().contains("original bytes restored"),
            "{err:#}"
        );
        assert_eq!(fs::read_to_string(&path)?, original);
        let result = exec.invoke_held_os_user_file(
            &ctx,
            "write_file",
            &json!({"path":path,"mode":"append","content":"added"}),
        );
        assert_ne!(result["isError"], true, "{result}");
        assert_eq!(fs::read_to_string(&path)?, changed);
        Ok(())
    }

    #[test]
    fn native_batch_beyond_ten_keeps_order_authorization_and_size_limit() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let work = fixture.base.join("work");
        let mut paths = Vec::new();
        for n in 0..32 {
            let name = format!("file{n}.txt");
            fs::write(work.join(&name), format!("value={n}"))?;
            paths.push(name);
        }
        let batch = |paths: &[String]| {
            exec.invoke_held_os_user_file(&ctx, "read_multiple_files", &json!({"paths":paths}))
        };
        let result = batch(&paths);
        assert_ne!(result["isError"], true, "{result}");
        let items = result["content"].as_array().unwrap();
        assert_eq!(items.len(), 33);
        for (n, item) in items[1..].iter().enumerate() {
            assert!(
                item["text"]
                    .as_str()
                    .unwrap()
                    .ends_with(&format!("value={n}"))
            );
        }
        paths.push("overflow.txt".into());
        assert_eq!(batch(&paths)["isError"], true);
        fs::write(fixture.base.join("outside.txt"), "private data")?;
        paths[10] = "../outside.txt".into();
        let mixed = batch(&paths[..12]);
        assert_eq!(mixed["content"].as_array().unwrap().len(), 12);
        assert!(
            mixed["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Error -")
        );
        assert!(!mixed.to_string().contains("private data"));
        fs::write(work.join("big.txt"), "x".repeat(80_000))?;
        let oversized = batch(&vec!["big.txt".into(); 11]);
        assert_eq!(oversized["isError"], true);
        assert_eq!(
            oversized["content"][0]["text"],
            "aggregate file response exceeds preview limit"
        );
        let legacy = exec.invoke("read_multiple_files", &json!({"paths": &paths[..11]}));
        assert_eq!(legacy["content"][0]["text"], "preview limit 10 files");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_held_move_directory_and_case_without_clobber() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let work = fixture.base.join("work");
        fs::create_dir_all(work.join("tree/sub"))?;
        fs::create_dir(work.join("out"))?;
        fs::write(work.join("tree/sub/Readme.txt"), "original")?;
        fs::write(work.join("other.txt"), "other")?;
        let mv = |from, to| {
            exec.invoke_held_os_user_file(
                &ctx,
                "move_file",
                &json!({"source":from,"destination":to}),
            )
        };
        for to in ["tree/sub/child", "out", "other.txt", "../outside"] {
            assert_eq!(mv("tree", to)["isError"], true);
        }
        let moved = mv("tree", "out/new");
        assert_ne!(moved["isError"], true, "{moved}");
        assert!(!work.join("tree").exists());
        let dir = work.join("out/new/sub");
        let source = "out/new/sub/Readme.txt";
        let target = "out/new/sub/README.txt";
        for to in [source, "other.txt", "../outside.txt"] {
            assert_eq!(mv(source, to)["isError"], true);
        }
        for ambiguous in ["out/new/./sub/Readme.txt", "out/new//sub/Readme.txt"] {
            assert_eq!(mv(ambiguous, target)["isError"], true);
        }
        fs::hard_link(dir.join("Readme.txt"), work.join("alias.txt"))?;
        assert_eq!(mv(source, target)["isError"], true);
        fs::remove_file(work.join("alias.txt"))?;
        let renamed = mv(source, target);
        assert_ne!(renamed["isError"], true, "{renamed}");
        assert_eq!(
            fs::read_dir(&dir)?.next().unwrap()?.file_name(),
            "README.txt"
        );
        assert_eq!(fs::read(work.join(target))?, b"original");
        assert_eq!(fs::read(work.join("other.txt"))?, b"other");
        assert!(!fixture.base.join("outside").exists());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_native_revalidation_rejects_replacement_and_new_protected_link() -> Result<()> {
        let (fixture, ctx, _exec) = allowed_workdir()?;
        let path = fixture.base.join("work/target.txt");
        fs::write(&path, "first")?;
        let held = ctx.resolve(&path, OsUserPathIntent::Target)?;
        ctx.revalidate(&held)?;
        fs::rename(&path, path.with_extension("old"))?;
        fs::write(&path, "second")?;
        assert!(ctx.revalidate(&held).is_err());
        let replaced = ctx.resolve(&path, OsUserPathIntent::Entry)?;
        ctx.revalidate(&replaced)?;
        fs::hard_link(&path, fixture.base.join("control/protected.txt"))?;
        assert!(ctx.revalidate(&replaced).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_batch_rechecks_each_operand_before_and_after_read() -> Result<()> {
        use crate::os_user_path::WATCH_RESULTS;
        use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_TIMEOUT};
        let (fixture, _, exec) = allowed_workdir()?;
        let work = fixture.base.join("work").canonicalize()?;
        let explicit = fixture.base.join("explicit.txt");
        fs::write(&explicit, "private")?;
        let ctx = OsUserPathContext::new(
            &work,
            &fixture.base,
            &[fixture.base.join("control"), explicit],
        )?
        .with_allowed_roots(std::slice::from_ref(&work))?;
        let paths = ["first", "middle", "last"].map(|s| work.join(format!("{s}.txt")));
        for (path, body) in paths.iter().zip(["alpha", "discard-me", "omega"]) {
            fs::write(path, body)?;
        }
        // One scope poll and two polls per operand. Fail the middle operand on either side of I/O.
        for fail_at in [3, 4] {
            let mut statuses = vec![WAIT_TIMEOUT; if fail_at == 3 { 6 } else { 7 }];
            statuses[fail_at] = WAIT_FAILED;
            WATCH_RESULTS.set(statuses.into());
            let batch =
                exec.invoke_held_os_user_file(&ctx, "read_multiple_files", &json!({"paths":paths}));
            assert!(WATCH_RESULTS.with_borrow(|q| q.is_empty()));
            let parts = batch["content"].as_array().unwrap();
            assert_eq!(parts.len(), 3, "{batch}");
            assert!(
                parts[0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("middle.txt: Error - control watch wait failed")
            );
            assert!(!batch.to_string().contains("discard-me"));
            assert!(parts[1]["text"].as_str().unwrap().ends_with("alpha"));
            assert!(parts[2]["text"].as_str().unwrap().ends_with("omega"));
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_sibling_reads_preserve_parent_and_recheck_protection() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let work = fixture.base.join("work").canonicalize()?;
        let sub = work.join("nested");
        fs::create_dir(&sub)?;
        fs::write(work.join("same.txt"), "top")?;
        fs::write(sub.join("same.txt"), "nested")?;
        let hidden = fixture.base.join("control/blocked.txt");
        fs::write(&hidden, "PRIVATE")?;
        fs::hard_link(&hidden, work.join("hidden.txt"))?;
        let result = exec.invoke_held_os_user_file(
            &ctx,
            "read_multiple_files",
            &json!({"paths":[
                "same.txt", "hidden.txt", "nested/same.txt", "nested/../same.txt", "same.txt"
            ]}),
        );
        assert!(!result.to_string().contains("PRIVATE"));
        let items = result["content"].as_array().unwrap();
        assert_eq!(items.len(), 5, "{result}");
        for (item, expected) in items[1..].iter().zip(["top", "nested", "top", "top"]) {
            assert!(item["text"].as_str().unwrap().ends_with(expected));
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_unsorted_stream_page_retains_exact_relative_identity() -> Result<()> {
        let (fixture, ctx, _) = allowed_workdir()?;
        let work = fixture.base.join("work").canonicalize()?;
        let secret = fixture.base.join("control/secret");
        fs::write(&secret, "private")?;
        fs::write(work.join("Z-real.txt"), "z")?;
        fs::write(work.join("A-real.txt"), "a")?;
        fs::hard_link(&secret, work.join("hidden.txt"))?;
        let mut root = ctx.resolve(&work, OsUserPathIntent::TraversalEntry)?;
        ctx.pin_traversal(&mut root)?;
        assert!(root.guard.is_direct_read());
        let names =
            ["Z-real.txt", "hidden.txt", "A-real.txt", "missing.txt"].map(std::ffi::OsString::from);
        let checked = ctx.ordinary_children(&root, &names)?;
        assert!(checked[0].is_some());
        assert!(checked[1].is_none());
        assert!(checked[2].is_some());
        assert!(checked[3].is_none());
        ctx.validate_list_ids(&checked.into_iter().flatten().collect::<Vec<_>>())?;
        ctx.revalidate(&root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_grouped_listing_checks_multiple_pages_and_protected_links() -> Result<()> {
        let (fixture, ctx, exec) = allowed_workdir()?;
        let work = fixture.base.join("work").canonicalize()?;
        let secret = fixture.base.join("control/secret");
        fs::write(&secret, "private")?;
        fs::hard_link(&secret, work.join("hidden"))?;
        let mut expected = Vec::new();
        for i in 0..600 {
            let name = format!("entry-{i:04}-测试-😀.txt");
            fs::write(work.join(&name), "ok")?;
            expected.push(format!("[FILE] {name}"));
        }
        for _ in 0..2 {
            let result = exec.invoke_held_os_user_file(
                &ctx,
                "list_directory",
                &json!({"path": work, "depth": 1}),
            );
            assert_eq!(result["content"][0]["text"], expected.join("\n"));
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_read_scope_rechecks_links_history_and_replacements() -> Result<()> {
        let fixture = Fixture {
            base: std::env::temp_dir().join(format!("aic-reads-{}", uuid::Uuid::new_v4())),
            owned: true,
        };
        let root = &fixture.base;
        let work = root.join("work");
        let private = root.join("control");
        fs::create_dir_all(&work)?;
        fs::create_dir(&private)?;
        let file = work.join("ordinary.txt");
        fs::write(&file, "original")?;
        let control_file = root.join("explicit-control.txt");
        fs::write(&control_file, "PRIVATE")?;
        let ctx = OsUserPathContext::new(&work, root, &[private.clone(), control_file.clone()])?
            .with_allowed_roots(std::slice::from_ref(&work))?;
        let exec = Executor::for_os_user(ctx.cwd(), ctx.home(), false)?;
        let call = |name, args| exec.invoke_held_os_user_file(&ctx, name, &args);
        let listing = || call("list_directory", json!({"path":work, "depth":1}));
        assert_eq!(listing()["content"][0]["text"], "[FILE] ordinary.txt");
        let transient = private.join("transient.txt");
        fs::write(&transient, "PRIVATE")?;
        assert_eq!(listing()["content"][0]["text"], "[FILE] ordinary.txt");
        fs::rename(&transient, work.join("former-control.txt"))?;
        let junction = work.join("private-dir");
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&private)
            .output()?;
        assert!(status.status.success());
        let secret = private.join("new.txt");
        fs::write(&secret, "PRIVATE")?;
        let alias = work.join("hidden.txt");
        fs::hard_link(&secret, &alias)?;
        fs::hard_link(&file, work.join("allowed.txt"))?;
        assert_eq!(
            listing()["content"][0]["text"],
            "[FILE] allowed.txt\n[FILE] ordinary.txt"
        );
        fs::remove_file(&secret)?;
        let batch = call("read_multiple_files", json!({"paths":[file, alias, file]}));
        assert!(!batch.to_string().contains("PRIVATE"));
        assert_eq!(batch.to_string().matches("original").count(), 2);
        assert_eq!(call("read_file", json!({"path":alias}))["isError"], true);
        fs::remove_file(work.join("allowed.txt"))?;
        let mut scope = ctx.begin_read()?;
        // Hosted Windows temp paths can use an 8.3 alias. The optimized
        // no-alias path requires the exact canonical spelling; keep the
        // earlier calls testing safe resolution of the supplied spelling.
        let held = scope.resolve(&file.canonicalize()?)?;
        ctx.revalidate(&held)?;
        assert!(
            held.guard.read_file()?.is_some(),
            "canonical ordinary file must use the held read handle"
        );
        // Explicit file controls do not necessarily live under a watched
        // directory. A replacement must be observed at after-read recheck,
        // even if all directory watches are quiet.
        let staged_control = root.join("staged-control.txt");
        fs::write(&staged_control, "PRIVATE REPLACEMENT")?;
        fs::remove_file(&control_file)?;
        fs::rename(&staged_control, &control_file)?;
        ctx.revalidate(&held)?;
        let former = work.join("former-explicit.txt");
        fs::rename(&control_file, &former)?;
        fs::write(&control_file, "PRIVATE NEW")?;
        assert_eq!(call("read_file", json!({"path":former}))["isError"], true);
        assert!(!listing().to_string().contains("former-explicit"));
        let list_candidate = work.join("listed-then-protected.txt");
        fs::write(&list_candidate, "ordinary before control replacement")?;
        let held_dir = scope.resolve(&work.canonicalize()?)?;
        let listed = ctx
            .ordinary_children(&held_dir, &[list_candidate.file_name().unwrap().to_owned()])?
            .pop()
            .flatten()
            .context("expected fast-listed ordinary file")?;
        fs::remove_file(&control_file)?;
        fs::rename(&list_candidate, &control_file)?;
        assert!(ctx.validate_list_ids(&[listed]).is_err());
        let renamed = work.join("renamed.txt");
        if fs::rename(&file, &renamed).is_ok() {
            fs::write(&file, "replacement")?;
            assert!(ctx.revalidate(&held).is_err());
        } else {
            ctx.revalidate(&held)?;
        }
        drop(held);
        fs::write(&file, "new contents")?;
        let read = call("read_file", json!({"path":file}));
        assert!(read.to_string().contains("new contents"));
        let sub = work.join("nested");
        fs::create_dir(&sub)?;
        fs::write(sub.join("leaf.txt"), "inside")?;
        fs::write(private.join("private.txt"), "PRIVATE")?;
        let nested = call("list_directory", json!({"path":work, "depth":2}));
        let rows = nested["content"][0]["text"]
            .as_str()
            .context("missing listing")?;
        assert!(rows.contains(r"[FILE] nested\leaf.txt"), "{rows}");
        assert!(
            !rows.contains("private")
                && !rows.contains("hidden")
                && !rows.contains("former-control")
        );
        Ok(())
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
        let probe = ok_result(
            "get_file_info",
            json!({"path":base.join("secondary/sentinel.txt"),"memoryMetadataV1":true}),
        )?;
        assert_eq!(probe["structuredContent"]["schema"], "memory_metadata_v1");
        assert_eq!(probe["structuredContent"]["kind"], "file");
        assert!(probe["structuredContent"].get("content").is_none());
        let guarded = invoke(
            "get_file_info",
            json!({"path":base.join("protected/secret.txt"),"memoryMetadataV1":true}),
        );
        assert_eq!(
            guarded["isError"], true,
            "protected metadata not accessible"
        );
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
        // Exercise a real ordinary file above the prior whole-text boundary
        // via the actual held executor, without allocating a file-sized buffer.
        let large_path = cwd.join("large-held.txt");
        {
            use std::io::Write;
            let mut writer = std::io::BufWriter::new(fs::File::create(&large_path)?);
            let row = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
            for _ in 0..200_000 {
                writer.write_all(row)?;
            }
            writer.write_all(b"LAST-LARGE-HELD\n")?;
            writer.flush()?;
        }
        assert!(fs::metadata(&large_path)?.len() > 10 * 1024 * 1024);
        let first_page = output(&ok_result(
            "read_file",
            json!({"path":large_path,"offset":0,"length":1}),
        )?);
        assert!(first_page.contains("0123456789abcdefghijklmnopqrstuvwxyz"));
        let last_page = output(&ok_result(
            "read_file",
            json!({"path":large_path,"offset":-1,"length":1}),
        )?);
        assert!(last_page.contains("LAST-LARGE-HELD"));
        #[cfg(target_os = "linux")]
        {
            let pin = ctx.resolve(&large_path, OsUserPathIntent::Target)?;
            let saved = cwd.join("large-held-saved.txt");
            fs::rename(&large_path, &saved)?;
            fs::write(&large_path, b"not the resolved inode")?;
            assert!(ctx.open_regular_read(&pin).is_err());
            // The optimized one-shot path still refuses a transient
            // replacement even if the caller's initial check preceded it.
            assert!(ctx.open_regular_read_between_validations(&pin).is_err());
            fs::remove_file(&large_path)?;
            fs::rename(&saved, &large_path)?;

            // The read capability remains tied to the original inode even
            // if the name is transiently replaced after opening the stream.
            let mut opened = ctx.open_regular_read(&pin)?;
            fs::rename(&large_path, &saved)?;
            fs::write(&large_path, b"not the resolved inode")?;
            let mut first = [0u8; 10];
            std::io::Read::read_exact(&mut opened, &mut first)?;
            assert_eq!(&first, b"0123456789");
            assert!(ctx.revalidate(&pin).is_err());
            fs::remove_file(&large_path)?;
            fs::rename(&saved, &large_path)?;
            ctx.revalidate(&pin)?;
            drop(opened);

            let ordinary_link = cwd.join("large-held-link.txt");
            fs::hard_link(&large_path, &ordinary_link)?;
            let ordinary_pin = ctx.resolve(&ordinary_link, OsUserPathIntent::Target)?;
            assert!(ctx.open_regular_read(&ordinary_pin).is_ok());
            fs::remove_file(ordinary_link)?;
        }
        fs::remove_file(&large_path)?;
        println!("ACTUAL_HELD_LARGE_PAGE_AND_NATIVE_READ_PIN_OK");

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
            json!({"paths":vec!["sentinel.txt";crate::local_tool_catalog::MAX_NATIVE_BATCH_FILES + 1]}),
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

    #[cfg(target_os = "linux")]
    #[test]
    fn os_user_kernel_structured_writes_config_and_history() -> Result<()> {
        let fixture = fixture()?;
        let base = &fixture.base;
        let cwd = base.join("primary").canonicalize()?;
        let home = base.join("home").canonicalize()?;
        let protected = base.join("protected").canonicalize()?;
        let exe = std::env::current_exe()?.canonicalize()?;
        let core = checked_kernel::NativeExecutionCore::initialize(
            &cwd,
            &home,
            &[protected, exe],
            &[],
            false,
            true,
            None,
            None,
        )?;
        assert_eq!(core.capabilities().len(), 24);
        let call = |tool: &str, args: Value| -> Value {
            core.invoke(&checked_kernel::CheckedNativeCall::new_for_test(
                tool, &args,
            ))
        };

        // DOCX create, read outline, and edit_block
        let docx = cwd.join("notes.docx");
        let w = call(
            "write_file",
            json!({"path": docx, "content": "# Hello Title\n\nOriginal paragraph.", "mode": "rewrite"}),
        );
        assert_ne!(w["isError"], true, "docx write failed: {w}");
        let r = call("read_file", json!({"path": docx}));
        assert_ne!(r["isError"], true, "docx read failed: {r}");
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Original paragraph.")
        );
        let e = call(
            "edit_block",
            json!({"file_path": docx, "old_string": "Original paragraph.", "new_string": "Updated paragraph."}),
        );
        assert_ne!(e["isError"], true, "docx edit failed: {e}");
        let r2 = call("read_file", json!({"path": docx}));
        assert!(
            r2["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Updated paragraph.")
        );

        // XLSX create, range edit_block, and read back
        let xlsx = cwd.join("sheet.xlsx");
        let xw = call(
            "write_file",
            json!({"path": xlsx, "content": "[[\"Name\",\"Score\"],[\"Alice\",10]]", "mode": "rewrite"}),
        );
        assert_ne!(xw["isError"], true, "xlsx write failed: {xw}");
        let xe = call(
            "edit_block",
            json!({"file_path": xlsx, "range": "Sheet1!B2", "content": [[42]]}),
        );
        assert_ne!(xe["isError"], true, "xlsx edit failed: {xe}");
        let xr = call("read_file", json!({"path": xlsx}));
        assert_ne!(xr["isError"], true, "xlsx read failed: {xr}");
        assert!(xr["content"][0]["text"].as_str().unwrap().contains("42"));

        // get_config and set_config_value
        let cfg = call("get_config", json!({}));
        assert_ne!(cfg["isError"], true, "get_config failed: {cfg}");
        assert_eq!(cfg["structuredContent"]["config"]["fileWriteEnabled"], true);
        let shells = cfg["structuredContent"]["uiHints"]["availableShells"]
            .as_array()
            .unwrap();
        assert!(shells.iter().any(|s| s.as_str() == Some("/bin/sh")));
        let set_ok = call(
            "set_config_value",
            json!({"key": "fileReadLineLimit", "value": 250}),
        );
        assert_ne!(set_ok["isError"], true, "set_config_value failed: {set_ok}");
        let cfg2 = call("get_config", json!({}));
        assert_eq!(
            cfg2["structuredContent"]["config"]["fileReadLineLimit"],
            250
        );
        let set_ro = call(
            "set_config_value",
            json!({"key": "allowedDirectories", "value": ["/"]}),
        );
        assert_eq!(set_ro["isError"], true);

        // list_processes + history tools
        let procs = call("list_processes", json!({}));
        assert_ne!(procs["isError"], true, "list_processes failed: {procs}");
        assert!(
            procs["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("PID:")
        );
        let recent = call("get_recent_tool_calls", json!({"maxResults": 10}));
        assert_ne!(
            recent["isError"], true,
            "get_recent_tool_calls failed: {recent}"
        );
        assert!(
            recent["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("edit_block")
        );
        let stats = call("get_usage_stats", json!({}));
        assert_ne!(stats["isError"], true, "get_usage_stats failed: {stats}");
        assert!(
            stats["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("write_file")
        );

        core.disconnect()?;
        Ok(())
    }
}
