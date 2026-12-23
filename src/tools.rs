use crate::documents;
use crate::process::{PROCESS_TOOLS, Processes};
use crate::search::{SEARCH_TOOLS, Searches};
use crate::wire::{fail, ok};
use anyhow::{Context, Result, bail, ensure};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use serde_json::{Value, json};
use std::{
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_ENTRIES: usize = 1000;
pub const READ_ONLY: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "list_directory",
    "get_file_info",
    "get_config",
];
pub const WRITE_TOOLS: &[&str] = &[
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
];
pub const ALL_LOCAL: &[&str] = &[
    "read_file",
    "read_multiple_files",
    "list_directory",
    "get_file_info",
    "get_config",
    "set_config_value",
    "write_file",
    "write_pdf",
    "edit_block",
    "create_directory",
    "move_file",
];
pub struct Executor {
    root: PathBuf,
    dir: Dir,
    allow_write: bool,
    read_limit: std::sync::atomic::AtomicU64,
    processes: Processes,
    searches: Searches,
}
impl Executor {
    pub fn new(root: &Path) -> Result<Self> {
        let root = root.canonicalize()?;
        ensure!(
            root != Path::new("/"),
            "preview requires a dedicated directory"
        );
        let dir = Dir::open_ambient_dir(&root, ambient_authority())?;
        Ok(Self {
            processes: Processes::new(root.clone()),
            searches: Searches::new(),
            root,
            dir,
            allow_write: false,
            read_limit: std::sync::atomic::AtomicU64::new(1000),
        })
    }
    pub fn with_commands(mut self, commands: Vec<String>) -> Self {
        self.processes.set_allowed(commands);
        self
    }
    pub fn with_write(mut self, enabled: bool) -> Self {
        self.allow_write = enabled;
        self
    }
    fn relative(&self, p: &str) -> Result<PathBuf> {
        let p = Path::new(p);
        let rel = if p.is_absolute() {
            p.strip_prefix(&self.root)
                .context("path outside allowedDirectories")?
        } else {
            p
        };
        ensure!(
            !rel.components().any(|c| matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )),
            "path traversal denied"
        );
        Ok(if rel.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            rel.to_owned()
        })
    }
    fn read(&self, path: &str, offset: i64, length: u64) -> Result<String> {
        let text = self.raw_text(path)?;
        let lines: Vec<_> = text.lines().collect();
        let start = if offset < 0 {
            lines
                .len()
                .saturating_sub(offset.unsigned_abs().min(usize::MAX as u64) as usize)
        } else {
            (offset as usize).min(lines.len())
        };
        let end = if offset < 0 {
            lines.len()
        } else {
            (start + length.min(10000) as usize).min(lines.len())
        };
        Ok(lines[start..end].join("\n"))
    }
    fn raw_text(&self, path: &str) -> Result<String> {
        String::from_utf8(self.raw_bytes(path)?).context("preview supports UTF-8 text only")
    }
    fn raw_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let p = self.relative(path)?;
        let meta = self.dir.metadata(&p)?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_BYTES,
            "requires a regular text file at most 1 MiB"
        );
        let file = self.dir.open(&p)?;
        ensure!(file.metadata()?.is_file(), "not a regular file");
        let mut buf = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut buf)?;
        ensure!(buf.len() as u64 <= MAX_BYTES, "file too large");
        Ok(buf)
    }
    fn pdf_image(&self, reference: &str, options: &Value) -> Result<Vec<u8>> {
        // Decode the Markdown URL path exactly once. Do not accept a network
        // or file URL, query/fragment, control characters, or protocol-relative
        // reference, even if its punctuation was percent-encoded.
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
        // The original uses the caller's basedir before merging front matter.
        // Resolve both via the agent capability directory; an absolute path
        // must be within the authorized root, and relative paths cannot leave
        // the explicitly selected base directory.
        let p = self.relative(&decoded)?;
        let base = match options.get("basedir") {
            None | Some(Value::Null) => ".",
            Some(v) => v.as_str().context("PDF basedir must be a path string")?,
        };
        let base = self.relative(base)?;
        let base_dir = self
            .dir
            .open_dir(&base)
            .context("PDF image basedir is not an authorized directory")?;
        let (dir, path) = if Path::new(&decoded).is_absolute() {
            (self.dir.try_clone()?, p)
        } else {
            (base_dir, p)
        };
        let mut opts = cap_std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let file = dir
            .open_with(&path, &opts)
            .context("cannot read authorized PDF image file")?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= MAX_BYTES,
            "PDF image requires a regular file up to 1 MiB"
        );
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_BYTES,
            "PDF image file exceeds limit"
        );
        Ok(bytes)
    }
    fn replace(&self, path: &Path, content: &str) -> Result<()> {
        self.replace_bytes(path, content.as_bytes())
    }
    fn replace_bytes(&self, path: &Path, content: &[u8]) -> Result<()> {
        self.replace_bytes_with_permissions(path, content, None)
    }
    fn replace_bytes_with_permissions(
        &self,
        path: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
    ) -> Result<()> {
        ensure!(
            content.len() as u64 <= MAX_BYTES,
            "file exceeds 1 MiB preview limit"
        );
        ensure!(path.file_name().is_some(), "path must identify a file");
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let tmp = parent.join(format!(".ai-commander-{}.tmp", uuid::Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = self.dir.open_with(&tmp, &opts)?;
        let result = (|| -> Result<()> {
            f.write_all(content)?;
            if let Some(permissions) = permissions {
                #[cfg(unix)]
                {
                    use cap_std::fs::PermissionsExt;
                    f.set_permissions(cap_std::fs::Permissions::from_mode(
                        permissions.mode() & 0o777,
                    ))?;
                }
                #[cfg(not(unix))]
                f.set_permissions(permissions)?;
            }
            f.sync_all()?;
            drop(f);
            self.dir.rename(&tmp, &self.dir, path)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = self.dir.remove_file(&tmp);
        }
        result
    }
    fn write_tool(&self, name: &str, a: &Value) -> Result<String> {
        ensure!(
            self.allow_write,
            "file modification not enabled on this device"
        );
        match name {
            "write_pdf" => {
                let path = a["path"].as_str().context("missing path")?;
                let output = a["outputPath"].as_str().unwrap_or(path);
                let p = self.relative(output)?;
                ensure!(
                    p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("pdf")),
                    "PDF output must have .pdf extension"
                );
                let permissions = match self.dir.symlink_metadata(&p) {
                    Ok(m) => {
                        ensure!(
                            m.is_file() && !m.file_type().is_symlink(),
                            "PDF output not a regular file"
                        );
                        Some(m.permissions())
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                };
                let parsed = a["content"]
                    .as_str()
                    .filter(|s| s.trim_start().starts_with('['))
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                let content = parsed.as_ref().unwrap_or(&a["content"]);
                let bytes = if let Some(text) = content.as_str() {
                    crate::pdf_worker::generate(text, &a["options"], |reference| {
                        self.pdf_image(reference, &a["options"])
                    })?
                } else {
                    let ops = content
                        .as_array()
                        .context("PDF content must be string or operations")?;
                    crate::pdf_worker::modify(
                        &self.raw_bytes(path)?,
                        ops,
                        &a["options"],
                        |source| self.raw_bytes(source),
                        |reference| self.pdf_image(reference, &a["options"]),
                    )?
                };
                self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                Ok(format!("Successfully wrote PDF to {output}"))
            }
            "write_file" => {
                let path = a["path"].as_str().context("missing path")?;
                let p = self.relative(path)?;
                let content = a["content"].as_str().context("missing content")?;
                let mode = a["mode"].as_str().unwrap_or("rewrite");
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext == "pdf" {
                    ensure!(
                        mode == "rewrite",
                        "PDF append not supported. Use write_pdf to modify existing PDF files."
                    );
                    // write_file accepts Markdown text, not the operation-array
                    // preprocessing specific to write_pdf.
                    let permissions = match self.dir.symlink_metadata(&p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                            Some(m.permissions())
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => return Err(e.into()),
                    };
                    let bytes = crate::pdf_worker::generate(content, &Value::Null, |reference| {
                        self.pdf_image(reference, &Value::Null)
                    })?;
                    self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                    return Ok(format!("Successfully wrote to {path}"));
                }
                if ext == "xlsx" {
                    ensure!(matches!(mode, "rewrite" | "append"), "invalid write mode");
                    let permissions = match self.dir.symlink_metadata(&p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                            ensure!(
                                m.len() <= MAX_BYTES,
                                "existing XLSX exceeds preview size limit"
                            );
                            Some(m.permissions())
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => return Err(e.into()),
                    };
                    let original = if mode == "append" && permissions.is_some() {
                        Some(self.raw_bytes(path)?)
                    } else {
                        None
                    };
                    let bytes =
                        crate::excel_edit::write(original.as_deref(), content, MAX_BYTES as usize)?;
                    self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                    return Ok(format!("Successfully wrote to {path}"));
                }
                if ext == "docx" {
                    ensure!(
                        mode == "rewrite",
                        "DOCX append not supported. Use edit_block to modify existing DOCX files."
                    );
                    let permissions = match self.dir.symlink_metadata(&p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                            Some(m.permissions())
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => return Err(e.into()),
                    };
                    let bytes = crate::docx_edit::create(content, MAX_BYTES as usize)?;
                    self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                    return Ok(format!("Successfully wrote to {path}"));
                }
                ensure!(
                    !documents::is_special(&ext),
                    "unsupported structured format for write_file; original left unchanged"
                );
                let text = match mode {
                    "rewrite" => {
                        if let Ok(m) = self.dir.symlink_metadata(&p) {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                        }
                        content.to_owned()
                    }
                    "append" => match self.dir.symlink_metadata(&p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                            let mut text = self.raw_text(path)?;
                            text.push_str(content);
                            text
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => content.to_owned(),
                        Err(e) => return Err(e.into()),
                    },
                    _ => bail!("invalid write mode"),
                };
                self.replace(&p, &text)?;
                Ok(format!("Successfully wrote to {path}"))
            }
            "create_directory" => {
                let path = a["path"].as_str().context("missing path")?;
                let p = self.relative(path)?;
                self.dir.create_dir_all(p)?;
                Ok(format!("Successfully created directory: {path}"))
            }
            "move_file" => {
                let from = a["source"].as_str().context("missing source")?;
                let to = a["destination"].as_str().context("missing destination")?;
                let f = self.relative(from)?;
                let t = self.relative(to)?;
                ensure!(
                    f.file_name().is_some() && t.file_name().is_some(),
                    "cannot move root"
                );
                match self.dir.symlink_metadata(&t) {
                    Ok(_) => bail!("destination exists; preview does not overwrite"),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                self.dir.rename(f, &self.dir, t)?;
                Ok(format!("Successfully moved {from} to {to}"))
            }
            "edit_block" => {
                let path = a["file_path"].as_str().context("missing file_path")?;
                let p = self.relative(path)?;
                let m = self.dir.symlink_metadata(&p)?;
                ensure!(
                    m.is_file() && !m.file_type().is_symlink(),
                    "not a regular file"
                );
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if ext == "pdf" {
                    ensure!(
                        a["range"].as_str().is_some_and(|r| !r.is_empty()),
                        "PDF editing requires range and operation array"
                    );
                    ensure!(
                        a["content"].is_array(),
                        "PDF editing requires operation array"
                    );
                    let out = a["options"]["outputPath"].as_str().unwrap_or(path);
                    return self.write_tool(
                        "write_pdf",
                        &json!({"path":path,"outputPath":out,"content":a["content"],"options":a["options"]}),
                    );
                }
                if ext == "xlsx" {
                    let range = a["range"].as_str().context("XLSX editing requires range")?;
                    let bytes = crate::excel_edit::edit(
                        &self.raw_bytes(path)?,
                        range,
                        &a["content"],
                        MAX_BYTES as usize,
                    )?;
                    self.replace_bytes_with_permissions(&p, &bytes, Some(m.permissions()))?;
                    return Ok(format!("Successfully updated range {range} in {path}"));
                }
                ensure!(
                    ext == "docx" || !documents::is_special(&ext),
                    "structured document editing is not yet supported; original document left unchanged"
                );
                let old = a["old_string"]
                    .as_str()
                    .context("missing old_string; structured range not yet ported")?;
                let new = a["new_string"].as_str().context("missing new_string")?;
                ensure!(!old.is_empty(), "old_string must not be empty");
                let expect = if a["expected_replacements"].is_null() {
                    1
                } else {
                    a["expected_replacements"]
                        .as_u64()
                        .context("expected_replacements must be a positive integer")?
                };
                if ext == "docx" {
                    let (updated, count) = crate::docx_edit::edit(
                        &self.raw_bytes(path)?,
                        old,
                        new,
                        expect,
                        MAX_BYTES as usize,
                    )?;
                    self.replace_bytes_with_permissions(&p, &updated, Some(m.permissions()))?;
                    return Ok(format!("Successfully applied {count} edit(s) to {path}"));
                }
                let text = self.raw_text(path)?;
                let (updated, preview) =
                    crate::edit::plan(&text, old, new, expect, MAX_BYTES as usize)?;
                self.replace_bytes_with_permissions(&p, updated.as_bytes(), Some(m.permissions()))?;
                Ok(preview)
            }
            _ => bail!("unsupported write tool"),
        }
    }
    fn walk(&self, base: &Path, p: &Path, depth: u64, out: &mut Vec<String>) -> Result<()> {
        for e in self.dir.read_dir(p)? {
            if out.len() >= MAX_ENTRIES {
                break;
            }
            let e = e?;
            let path = p.join(e.file_name());
            let ty = e.file_type()?;
            let rel = path.strip_prefix(base).unwrap_or(&path);
            out.push(format!(
                "{} {}",
                if ty.is_dir() {
                    "[DIR]"
                } else if ty.is_symlink() {
                    "[LINK]"
                } else {
                    "[FILE]"
                },
                rel.display()
            ));
            if ty.is_dir() && !ty.is_symlink() && depth > 1 {
                self.walk(base, &path, depth - 1, out)?
            }
        }
        Ok(())
    }
    pub fn invoke(&self, name: &str, a: &Value) -> Value {
        if PROCESS_TOOLS.contains(&name) {
            return self.processes.invoke(
                name,
                a,
                self.read_limit.load(std::sync::atomic::Ordering::Relaxed),
            );
        }
        if name == "read_multiple_files" {
            let Some(paths) = a["paths"].as_array() else {
                return fail("paths must be an array");
            };
            if paths.len() > 10 {
                return fail("preview limit 10 files");
            };
            let mut content = vec![];
            for path in paths {
                let Some(text) = path.as_str() else {
                    return fail("path must be string");
                };
                content.push(json!({"type":"text","text":format!("File: {text}")}));
                let result = self.invoke("read_file", &json!({"path":text}));
                if let Some(items) = result["content"].as_array() {
                    content.extend(items.iter().cloned());
                }
                if serde_json::to_vec(&content)
                    .map(|b| b.len())
                    .unwrap_or(usize::MAX)
                    > 850_000
                {
                    return fail("aggregate file response exceeds preview limit");
                }
            }
            return json!({"content":content});
        }

        if name == "read_file" && !a["isUrl"].as_bool().unwrap_or(false) {
            if let Some(path) = a["path"].as_str() {
                let ext = Path::new(path)
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if documents::is_special(&ext) {
                    let mut args = a.clone();
                    if matches!(ext.as_str(), "xlsx" | "xlsm") {
                        if args["length"].is_null() {
                            args["length"] =
                                json!(self.read_limit.load(std::sync::atomic::Ordering::Relaxed));
                        }
                        if let Ok(rel) = self.relative(path) {
                            args["path"] = json!(self.root.join(rel).to_string_lossy());
                        }
                    }
                    return self
                        .raw_bytes(path)
                        .and_then(|b| documents::read_special(&ext, &b, &args))
                        .unwrap_or_else(|e| fail(format!("{e:#}")));
                }
            }
        }

        if SEARCH_TOOLS.contains(&name) {
            let path = if name == "start_search" {
                match a["path"]
                    .as_str()
                    .context("missing path")
                    .and_then(|p| self.relative(p))
                {
                    Ok(p) => Some(p),
                    Err(e) => return fail(e.to_string()),
                }
            } else {
                None
            };
            return self.searches.invoke(name, a, &self.dir, &self.root, path);
        }
        match self.execute(name, a) {
            Ok(v) => ok(v),
            Err(e) => fail(format!("{e:#}")),
        }
    }
    fn execute(&self, name: &str, a: &Value) -> Result<String> {
        if WRITE_TOOLS.contains(&name) {
            return self.write_tool(name, a);
        }
        if name == "set_config_value" {
            ensure!(
                a["key"] == "fileReadLineLimit",
                "this preview only supports non-security fileReadLineLimit updates; access policy requires local authorization"
            );
            let v = a["value"]
                .as_u64()
                .context("value must be positive integer")?;
            ensure!((1..=10000).contains(&v), "out of bounds");
            self.read_limit
                .store(v, std::sync::atomic::Ordering::Relaxed);
            return Ok(format!("Updated fileReadLineLimit to {v}"));
        }
        if name == "get_config" {
            return Ok(json!({"allowedDirectories":[self.root],"blockedCommands":["ALL in isolated preview"],"fileReadLineLimit":self.read_limit.load(std::sync::atomic::Ordering::Relaxed),"fileWriteEnabled":self.allow_write,"processAllowlistEnabled":self.processes.is_allowed()}).to_string());
        }
        if name == "read_multiple_files" {
            let paths = a["paths"].as_array().context("paths must be an array")?;
            ensure!(paths.len() <= 10, "preview limit 10 files");
            let mut results = vec![];
            for p in paths {
                let p = p.as_str().context("path must be string")?;
                results.push(format!(
                    "{p}:\n{}",
                    self.read(p, 0, 1000)
                        .unwrap_or_else(|e| format!("Error: {e}"))
                ));
            }
            return Ok(results.join("\n\n"));
        }
        let path = a["path"].as_str().context("missing path")?;
        match name {
            "read_file" => {
                ensure!(
                    !a["isUrl"].as_bool().unwrap_or(false),
                    "URL reads not yet ported"
                );
                self.read(
                    path,
                    a["offset"].as_i64().unwrap_or(0),
                    a["length"]
                        .as_u64()
                        .unwrap_or(self.read_limit.load(std::sync::atomic::Ordering::Relaxed)),
                )
            }
            "list_directory" => {
                let p = self.relative(path)?;
                let mut out = vec![];
                self.walk(
                    &p,
                    &p,
                    a["depth"].as_u64().unwrap_or(2).clamp(1, 5),
                    &mut out,
                )?;
                Ok(out.join("\n"))
            }
            "get_file_info" => {
                let p = self.relative(path)?;
                let m = self.dir.metadata(&p)?;
                let ext = p
                    .extension()
                    .and_then(|x| x.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if m.is_file() && matches!(ext.as_str(), "xlsx" | "xlsm" | "pdf") {
                    let stamp = |t: std::io::Result<cap_std::time::SystemTime>| {
                        t.ok()
                            .map(|x| {
                                json!(
                                    chrono::DateTime::<chrono::Utc>::from(x.into_std())
                                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                                )
                            })
                            .unwrap_or(Value::Null)
                    };
                    #[cfg(unix)]
                    let perms = {
                        use cap_std::fs::PermissionsExt;
                        format!("{:03o}", m.permissions().mode() & 0o777)
                    };
                    #[cfg(not(unix))]
                    let perms = if m.permissions().readonly() {
                        "444".to_owned()
                    } else {
                        "666".to_owned()
                    };
                    let (metadata, file_type) = if ext == "pdf" {
                        (
                            self.raw_bytes(path)
                                .and_then(|b| crate::pdf_worker::metadata(&b))
                                .unwrap_or_else(|_| json!({"isPdf":true})),
                            "binary",
                        )
                    } else {
                        (
                            match self
                                .raw_bytes(path)
                                .and_then(|b| crate::excel_read::metadata(&b))
                            {
                                Ok(sheets) => {
                                    json!({"isExcelFile":true,"sheets":sheets,"fileSize":m.len(),"isLargeFile":false})
                                }
                                Err(e) => {
                                    json!({"isExcelFile":true,"fileSize":m.len(),"error":true,"errorMessage":e.to_string()})
                                }
                            },
                            "excel",
                        )
                    };
                    return Ok(format!(
                        "size: {}\ncreated: {}\nmodified: {}\naccessed: {}\nisDirectory: false\nisFile: true\npermissions: {perms}\nfileType: {file_type}\nmetadata: {metadata}",
                        m.len(),
                        stamp(m.created()),
                        stamp(m.modified()),
                        stamp(m.accessed())
                    ));
                }
                Ok(
                    json!({"size":m.len(),"isDirectory":m.is_dir(),"isFile":m.is_file()})
                        .to_string(),
                )
            }
            _ => bail!("tool not implemented in read-only preview"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_device_read_only() {
        let root = std::env::temp_dir().join(format!("aic-readonly-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let ex = Executor::new(&root).unwrap();
        assert_eq!(
            ex.invoke("write_file", &json!({"path":"test.txt","content":"bad"}))["isError"],
            true
        );
        assert!(!root.join("test.txt").exists());
        drop(ex);
        std::fs::remove_dir_all(root).unwrap();
    }
}
