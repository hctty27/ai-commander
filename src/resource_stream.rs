//! Optional native resource continuation state. This state belongs to one
//! validated local MCP engine or one authenticated remote runtime generation.
//! Only bounded page/retry state is retained; cursor tokens are never paths.
use super::*;
use crate::os_user_path::{OsUserPathContext, OsUserPathIntent, ResolvedOsUserPath};
use cap_std::fs::{File, Metadata, ReadDir};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
const IDLE: Duration = Duration::from_secs(300);
// Working memory/handle concurrency budget, not a total-file/directory cap.
// Complete or cancel any stream to use the slot; sequential streams unlimited.
pub(super) const ACTIVE_PAGE_SLOTS: usize = 8;
const DIR_PAGE_BYTES: usize = 128 * 1024;
// Larger normal directory pages amortize exact per-page path/identity
// proofs. The serialized byte and elapsed-time budgets remain unchanged.
const DIR_PAGE_ENTRIES: u64 = 512;
const DIR_PAGE_STEPS: usize = 512;
const BATCH_PAGE_BYTES: usize = 800_000;

fn positive(args: &Value, key: &str, default: u64) -> Result<u64> {
    match args.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .filter(|n| *n > 0)
            .with_context(|| format!("{key} must be a positive integer")),
    }
}
fn nonnegative(args: &Value, key: &str, default: u64) -> Result<u64> {
    match args.get(key) {
        None => Ok(default),
        Some(v) => v
            .as_u64()
            .with_context(|| format!("{key} must be a nonnegative integer")),
    }
}
fn boolean_field(args: &Value, key: &str) -> Result<bool> {
    match args.get(key) {
        None => Ok(false),
        Some(v) => v
            .as_bool()
            .with_context(|| format!("{key} must be boolean")),
    }
}
fn cursor(args: &Value) -> Result<Option<String>> {
    match args.get("cursor") {
        None => Ok(None),
        Some(v) => {
            let text = v.as_str().context("cursor must be an opaque string")?;
            let id = uuid::Uuid::parse_str(text).context("invalid resource cursor")?;
            ensure!(
                !id.is_nil() && id.to_string() == text,
                "invalid resource cursor"
            );
            Ok(Some(text.to_owned()))
        }
    }
}
fn token() -> String {
    uuid::Uuid::new_v4().to_string()
}
fn resolve_read(ctx: &OsUserPathContext, path: &Path) -> Result<ResolvedOsUserPath> {
    #[cfg(windows)]
    {
        ctx.begin_read()?.resolve(path)
    }
    #[cfg(target_os = "linux")]
    {
        ctx.resolve(path, OsUserPathIntent::Target)
    }
}
#[derive(Clone, Eq, PartialEq)]
struct Mark {
    size: u64,
    modified: cap_std::time::SystemTime,
    #[cfg(unix)]
    ctime: (i64, i64),
}
impl Mark {
    fn from(m: Metadata) -> Result<Self> {
        #[cfg(unix)]
        use cap_std::fs::MetadataExt;
        Ok(Self {
            size: m.len(),
            modified: m.modified()?,
            #[cfg(unix)]
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
}
struct Text {
    resolved: ResolvedOsUserPath,
    file: File,
    mark: Mark,
    encoding: file_view::Encoding,
    offset: u64,
}
impl Text {
    fn new(ctx: &OsUserPathContext, path: &str, offset: u64) -> Result<Self> {
        let resolved = resolve_read(ctx, Path::new(path))?;
        ctx.revalidate(&resolved)?;
        let ext = file_view::ordinary_held_read_extension(&resolved.requested, &resolved.effective);
        ensure!(
            !crate::documents::is_special(&ext) && file_view::image_mime(&ext, true).is_none(),
            "streaming text does not replace image/document readers"
        );
        #[cfg(target_os = "linux")]
        let mut file = ctx.open_regular_read(&resolved)?;
        #[cfg(windows)]
        let mut file=resolved.guard.read_file()?.context("streaming requires an exact held ordinary file; use legacy read or file transfer for unsupported aliases")?;
        let m = file.metadata()?;
        ensure!(m.is_file(), "streaming text requires a regular file");
        let mark = Mark::from(m)?;
        let encoding = file_view::stream_text_encoding(&mut file)?;
        ctx.revalidate(&resolved)?;
        ensure!(offset <= mark.size, "byte offset exceeds file size");
        Ok(Self {
            resolved,
            file,
            mark,
            encoding,
            offset,
        })
    }
    fn validate(&self, ctx: &OsUserPathContext) -> Result<()> {
        ctx.revalidate(&self.resolved)?;
        ensure!(
            Mark::from(self.file.metadata()?)? == self.mark,
            "text stream file changed; restart explicitly"
        );
        Ok(())
    }
    fn page(&mut self, ctx: &OsUserPathContext, budget: u64) -> Result<(Value, bool)> {
        self.validate(ctx)?;
        let start = self.offset;
        let (text, next) = file_view::stream_text_page(
            &mut self.file,
            self.mark.size,
            self.encoding,
            start,
            budget,
        )?;
        self.validate(ctx)?;
        self.offset = next;
        let complete = next == self.mark.size;
        Ok((
            json!({"content":[{"type":"text","text":text}],
            "structuredContent":{"byteOffset":start,"nextByteOffset":next,"sizeBytes":self.mark.size,"isComplete":complete}}),
            complete,
        ))
    }
}
struct DirFrame {
    resolved: std::sync::Arc<ResolvedOsUserPath>,
    entries: ReadDir,
    display: PathBuf,
    remaining: u64,
    mark: Mark,
}
impl DirFrame {
    fn new(
        ctx: &OsUserPathContext,
        resolved: std::sync::Arc<ResolvedOsUserPath>,
        display: PathBuf,
        remaining: u64,
    ) -> Result<Self> {
        ctx.revalidate(&resolved)?;
        let m = resolved.parent.metadata(&resolved.relative)?;
        ensure!(
            m.is_dir(),
            "streaming directory requires an ordinary directory"
        );
        let mark = Mark::from(m)?;
        let entries = resolved.parent.read_dir(&resolved.relative)?;
        ctx.revalidate(&resolved)?;
        ensure!(
            Mark::from(resolved.parent.metadata(&resolved.relative)?)? == mark,
            "directory changed during open"
        );
        Ok(Self {
            resolved,
            entries,
            display,
            remaining,
            mark,
        })
    }
    fn validate(&self, ctx: &OsUserPathContext) -> Result<()> {
        ctx.revalidate(&self.resolved)?;
        ensure!(
            Mark::from(self.resolved.parent.metadata(&self.resolved.relative)?)? == self.mark,
            "directory changed during listing; restart explicitly"
        );
        Ok(())
    }
}
fn traversal(ctx: &OsUserPathContext, path: &Path) -> Result<(ResolvedOsUserPath, bool)> {
    let entry = ctx.resolve(path, OsUserPathIntent::TraversalEntry)?;
    #[cfg(windows)]
    let entry = {
        let mut entry = entry;
        ctx.pin_traversal(&mut entry)?;
        entry
    };
    ctx.revalidate(&entry)?;
    let m = entry.parent.symlink_metadata(&entry.relative)?;
    ensure!(!m.file_type().is_symlink(), "streaming listing skips links");
    #[cfg(windows)]
    ensure!(
        !ctx.is_reparse_entry(&entry)?,
        "streaming listing skips reparse entries"
    );
    ensure!(
        m.is_file() || m.is_dir(),
        "streaming listing skips nonordinary entries"
    );
    ctx.revalidate(&entry)?;
    Ok((entry, m.is_dir()))
}
struct Directory {
    root: std::sync::Arc<ResolvedOsUserPath>,
    root_mark: Mark,
    depth: u64,
    stack: Vec<DirFrame>,
    pending: Option<(ResolvedOsUserPath, PathBuf, bool, u64)>,
    emitted: u64,
    skipped: u64,
    cached_paths: Vec<PathBuf>,
}
impl Directory {
    fn new(ctx: &OsUserPathContext, path: &str, depth: u64) -> Result<Self> {
        let (root, dir) = traversal(ctx, Path::new(path))?;
        ensure!(
            dir,
            "streaming list_directory requires an ordinary directory"
        );
        let root = std::sync::Arc::new(root);
        let root_mark = Mark::from(root.parent.metadata(&root.relative)?)?;
        let mut stack = Vec::new();
        if depth > 0 {
            stack.push(DirFrame::new(ctx, root.clone(), PathBuf::new(), depth)?);
        }
        Ok(Self {
            root,
            root_mark,
            depth,
            stack,
            pending: None,
            emitted: 0,
            skipped: 0,
            cached_paths: Vec::new(),
        })
    }
    fn validate(&self, ctx: &OsUserPathContext) -> Result<()> {
        ctx.revalidate(&self.root)?;
        ensure!(
            Mark::from(self.root.parent.metadata(&self.root.relative)?)? == self.root_mark,
            "directory changed during listing; restart explicitly"
        );
        for frame in &self.stack {
            if !std::sync::Arc::ptr_eq(&frame.resolved, &self.root) {
                frame.validate(ctx)?;
            }
        }
        Ok(())
    }
    fn validate_retry(&self, ctx: &OsUserPathContext) -> Result<()> {
        self.validate(ctx)?;
        // Page names already returned to this same authorized generation,
        // but freshly check every retained name against current controls.
        for path in &self.cached_paths {
            traversal(ctx, path)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    fn check_page_files(
        &mut self,
        ctx: &OsUserPathContext,
        lines: &mut Vec<String>,
        pending: Vec<(usize, std::ffi::OsString)>,
    ) -> Result<()> {
        let (indices, names): (Vec<_>, Vec<_>) = pending.into_iter().unzip();
        let checked = ctx.ordinary_children(&self.root, &names)?;
        let mut listed = Vec::new();
        for (index, id) in indices.into_iter().zip(checked).rev() {
            if let Some(id) = id {
                listed.push(id);
            } else if !matches!(traversal(ctx, &self.cached_paths[index]), Ok((_, false))) {
                self.cached_paths.remove(index);
                lines.remove(index);
                self.skipped = self.skipped.saturating_add(1);
            }
        }
        ctx.validate_list_ids(&listed)
    }
    fn page(&mut self, ctx: &OsUserPathContext, length: u64) -> Result<(Value, bool)> {
        self.validate(ctx)?;
        self.cached_paths.clear();
        let start = self.emitted;
        let mut lines = Vec::new();
        #[cfg(windows)]
        let mut pending_files = Vec::new();
        let mut bytes = 0usize;
        let page_start = Instant::now();
        let max = length.min(DIR_PAGE_ENTRIES) as usize;
        let mut steps = 0usize;
        while lines.len() < max
            && steps < DIR_PAGE_STEPS
            && page_start.elapsed() < Duration::from_millis(1200)
        {
            steps += 1;
            let candidate = if let Some(p) = self.pending.take() {
                p
            } else {
                let Some(frame) = self.stack.last_mut() else {
                    break;
                };
                let Some(entry) = frame.entries.next() else {
                    self.stack.pop();
                    continue;
                };
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        self.skipped = self.skipped.saturating_add(1);
                        continue;
                    }
                };
                let name = entry.file_name();
                let display = frame.display.join(&name);
                let path = frame.resolved.requested.join(&name);
                let remaining = frame.remaining;
                #[cfg(windows)]
                if std::sync::Arc::ptr_eq(&frame.resolved, &self.root)
                    && self.root.guard.is_direct_read()
                    && entry.file_type().is_ok_and(|t| t.is_file())
                {
                    // Directory metadata is only a hint. No row is published before handle validation.
                    let row = format!("[FILE] {}", display.display());
                    let size = serde_json::to_vec(&row)?.len() + 1;
                    if bytes + size <= DIR_PAGE_BYTES {
                        pending_files.push((lines.len(), name));
                        self.cached_paths.push(path);
                        bytes += size;
                        lines.push(row);
                        continue;
                    }
                }
                match traversal(ctx, &path) {
                    Ok((child, dir)) => (child, display, dir, remaining),
                    Err(_) => {
                        self.skipped = self.skipped.saturating_add(1);
                        continue;
                    }
                }
            };
            let (child, display, dir, remaining) = candidate;
            let row = format!(
                "{} {}",
                if dir { "[DIR]" } else { "[FILE]" },
                display.display()
            );
            // Bound actual serialized bytes, not raw names (escaping may grow).
            let row_bytes = serde_json::to_vec(&row)?.len() + 1;
            ensure!(
                row_bytes <= DIR_PAGE_BYTES,
                "single directory entry exceeds response page bound"
            );
            if bytes + row_bytes > DIR_PAGE_BYTES {
                self.pending = Some((child, display, dir, remaining));
                break;
            }
            ctx.revalidate(&child)?;
            self.cached_paths.push(child.requested.clone());
            bytes += row_bytes;
            lines.push(row);
            if dir && remaining > 1 {
                match DirFrame::new(ctx, std::sync::Arc::new(child), display, remaining - 1) {
                    Ok(frame) => self.stack.push(frame),
                    Err(_) => self.skipped = self.skipped.saturating_add(1),
                }
            }
        }
        self.validate(ctx)?;
        #[cfg(windows)]
        {
            let mut fast = pending_files.iter().peekable();
            for (i, path) in self.cached_paths.iter().enumerate() {
                if fast.next_if(|(idx, _)| *idx == i).is_none() {
                    traversal(ctx, path)?;
                }
            }
            self.check_page_files(ctx, &mut lines, pending_files)?;
            self.validate(ctx)?;
        }
        #[cfg(not(windows))]
        self.validate_retry(ctx)?;
        self.emitted = start
            .checked_add(lines.len() as u64)
            .context("directory result index overflow")?;
        let complete = self.stack.is_empty() && self.pending.is_none();
        Ok((
            json!({"content":[{"type":"text","text":lines.join("\n")}],
            "structuredContent":{"firstOffset":start,"nextOffset":self.emitted,"returnedCount":lines.len(),"skippedUnverifiable":self.skipped,
            "isComplete":complete,"outcome":if self.skipped>0{"partial"}else if complete{"completed"}else{"running"}}}),
            complete,
        ))
    }
}
#[cfg(all(test, windows))]
#[test]
fn windows_directory_checks_fast_rows_and_retry() -> Result<()> {
    use std::fs;
    let base = std::env::temp_dir().join(format!("aic-page-{}", uuid::Uuid::new_v4()));
    let work = base.join("work");
    let private = base.join("control");
    fs::create_dir_all(&work)?;
    let result = (|| -> Result<()> {
        fs::create_dir(&private)?;
        fs::write(private.join("secret"), "private")?;
        fs::hard_link(private.join("secret"), work.join("hidden"))?;
        for i in 0..140 {
            fs::write(work.join(format!("visible-{i}")), "ok")?;
        }
        let ctx = OsUserPathContext::new(&work, &base, &[private])?
            .with_allowed_roots(&[work.clone()])?;
        let mut d = Directory::new(&ctx, work.canonicalize()?.to_str().unwrap(), 1)?;
        assert!(d.root.guard.is_direct_read());
        let mut names = Vec::new();
        loop {
            let (page, done) = d.page(&ctx, 64)?;
            let meta = &page["structuredContent"];
            assert_eq!(meta["firstOffset"], names.len());
            names.extend(
                page["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .lines()
                    .map(str::to_owned),
            );
            assert_eq!(meta["nextOffset"], names.len());
            d.validate_retry(&ctx)?;
            if done {
                assert_eq!(meta["skippedUnverifiable"], 1);
                assert_eq!(meta["outcome"], "partial");
                break;
            }
        }
        names.sort();
        let mut expected: Vec<_> = (0..140).map(|i| format!("[FILE] visible-{i}")).collect();
        expected.sort();
        assert_eq!(names, expected);
        fs::remove_file(&d.cached_paths[0])?;
        assert!(d.validate_retry(&ctx).is_err());
        Ok(())
    })();
    fs::remove_dir_all(base)?;
    result
}

enum State {
    Text(Text),
    Directory(Directory),
}
impl State {
    fn validate_retry(&self, ctx: &OsUserPathContext) -> Result<()> {
        match self {
            Self::Text(t) => t.validate(ctx),
            Self::Directory(d) => d.validate_retry(ctx),
        }
    }
}
struct Slot {
    tool: &'static str,
    path: String,
    state: State,
    touched: Instant,
    last_cursor: Option<String>,
    next_cursor: Option<String>,
    result: Option<Value>,
}
pub(super) struct Resources {
    slots: Arc<Mutex<Vec<Slot>>>,
    started: AtomicBool,
    family_closed: AtomicBool,
}
impl Resources {
    pub(super) fn new() -> Self {
        Self {
            slots: Arc::new(Mutex::new(Vec::new())),
            started: AtomicBool::new(false),
            family_closed: AtomicBool::new(false),
        }
    }
    pub(super) fn use_family_reaper(&self) {
        // The family supervisor owns the deadline and periodically prunes
        // slots, rather than spawning one reaper per independent family.
        self.started.store(true, Ordering::Release);
    }
    pub(super) fn close_family_admission(&self) {
        self.family_closed.store(true, Ordering::Release);
    }
    pub(super) fn active_count(&self) -> usize {
        match self.slots.try_lock() {
            Ok(mut slots) => {
                slots.retain(|s| s.touched.elapsed() < IDLE);
                slots.iter().filter(|s| s.next_cursor.is_some()).count()
            }
            Err(_) => ACTIVE_PAGE_SLOTS,
        }
    }
    fn reaper(&self) {
        if self.started.swap(true, Ordering::AcqRel) {
            return;
        }
        let weak = Arc::downgrade(&self.slots);
        // One bounded cleanup worker per native engine only when first used.
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(30));
                let Some(slots) = weak.upgrade() else {
                    break;
                };
                if let Ok(mut s) = slots.lock() {
                    s.retain(|x| x.touched.elapsed() < IDLE);
                }
            }
        });
    }
    /// A live continuation still owns native file/directory handles.
    /// Completed cached retries need not delay an otherwise idle update.
    pub(super) fn busy_for_update(&self) -> bool {
        match self.slots.try_lock() {
            Ok(mut slots) => {
                slots.retain(|s| s.touched.elapsed() < IDLE);
                slots.iter().any(|s| s.next_cursor.is_some())
            }
            Err(_) => true,
        }
    }
    // Includes completed cursor retry buffers, not only live native handles.
    pub(super) fn retains_for_handoff(&self) -> bool {
        match self.slots.try_lock() {
            Ok(mut slots) => {
                slots.retain(|slot| slot.touched.elapsed() < IDLE);
                !slots.is_empty()
            }
            Err(_) => true,
        }
    }
    pub(super) fn clear_family(&self) {
        self.close_family_admission();
        // An already-admitted slow page may hold this lock. Its result is
        // never disclosed after withdrawal, and its worker repeats cleanup
        // on completion; do not delay sibling lease expiry on slow I/O.
        if let Ok(mut slots) = self.slots.try_lock() {
            slots.clear();
        }
    }
    pub(super) fn clear(&self) {
        if let Ok(mut slots) = self.slots.lock() {
            slots.clear();
        }
    }
    pub(super) fn invoke(
        &self,
        ctx: &OsUserPathContext,
        exec: &Executor,
        tool: &str,
        args: &Value,
    ) -> Option<Value> {
        let handled = matches!(tool, "read_file" | "list_directory" | "read_multiple_files")
            && crate::local_tool_catalog::requires_resource_streaming(tool, args);
        if !handled {
            return None;
        }
        Some(
            self.inner(ctx, exec, tool, args)
                .unwrap_or_else(|e| fail(format!("{e:#}"))),
        )
    }
    fn inner(
        &self,
        ctx: &OsUserPathContext,
        exec: &Executor,
        tool: &str,
        args: &Value,
    ) -> Result<Value> {
        ensure!(
            !self.family_closed.load(Ordering::Acquire),
            "runtime family admission closed"
        );
        if tool == "read_multiple_files" {
            return batch(ctx, exec, args);
        }
        ensure!(
            boolean_field(args, "streaming")?,
            "resource cursor requires streaming:true"
        );
        ensure!(
            args.get("origin").is_none_or(|v| v.as_str() == Some("llm")),
            "streaming only supports ordinary MCP text"
        );
        let path = args["path"].as_str().context("missing resource path")?;
        ensure!(
            path.len() <= 4096,
            "resource path exceeds native path bound"
        );
        let cursor = cursor(args)?;
        let cancel = boolean_field(args, "cancel")?;
        let (tool, budget) = if tool == "read_file" {
            ensure!(
                ["offset", "length", "sheet", "range", "options"]
                    .iter()
                    .all(|k| args.get(*k).is_none())
                    && args.get("isUrl").is_none_or(|v| v == &json!(false)),
                "streaming text does not combine with legacy line/document or URL arguments"
            );
            ensure!(
                cursor.is_none() || args.get("byteOffset").is_none(),
                "byteOffset only allowed on initial page"
            );
            (
                "read_file",
                positive(args, "byteLength", file_view::STREAM_TEXT_PAGE_BYTES)?,
            )
        } else {
            (
                "list_directory",
                positive(args, "length", DIR_PAGE_ENTRIES)?,
            )
        };
        let mut slots = self
            .slots
            .lock()
            .map_err(|_| anyhow::anyhow!("resource cursor state unavailable"))?;
        ensure!(
            !self.family_closed.load(Ordering::Acquire),
            "runtime family admission closed"
        );
        slots.retain(|x| x.touched.elapsed() < IDLE);
        let index = if let Some(ref cursor) = cursor {
            let i = slots
                .iter()
                .position(|x| {
                    x.tool == tool
                        && x.path == path
                        && (x.last_cursor.as_ref() == Some(cursor)
                            || x.next_cursor.as_ref() == Some(cursor))
                })
                .context("resource cursor is stale, expired or belongs to another path/session")?;
            if cancel {
                slots.remove(i);
                return Ok(ok("Resource stream canceled"));
            }
            let slot = &mut slots[i];
            if let State::Directory(d) = &slot.state {
                ensure!(
                    args.get("depth").is_none() || nonnegative(args, "depth", 2)? == d.depth,
                    "directory depth changed across cursor"
                );
            }
            if slot.last_cursor.as_ref() == Some(cursor) {
                slot.state.validate_retry(ctx)?;
                return slot.result.clone().context("missing last resource page");
            }
            i
        } else {
            ensure!(!cancel, "cancel requires the active resource cursor");
            // Completed initial pages require no cursor state. Evict a
            // completed retry slot before refusing a live memory/handle budget.
            if slots.len() >= ACTIVE_PAGE_SLOTS {
                if let Some(i) = slots.iter().position(|x| x.next_cursor.is_none()) {
                    slots.remove(i);
                }
            }
            ensure!(
                slots.len() < ACTIVE_PAGE_SLOTS,
                "active resource cursor budget busy; finish or cancel another stream"
            );
            let state = if tool == "read_file" {
                State::Text(Text::new(ctx, path, nonnegative(args, "byteOffset", 0)?)?)
            } else {
                State::Directory(Directory::new(ctx, path, nonnegative(args, "depth", 2)?)?)
            };
            slots.push(Slot {
                tool,
                path: path.to_owned(),
                state,
                touched: Instant::now(),
                last_cursor: None,
                next_cursor: None,
                result: None,
            });
            slots.len() - 1
        };
        let page = match &mut slots[index].state {
            State::Text(t) => t.page(ctx, budget),
            State::Directory(d) => d.page(ctx, budget),
        };
        let (mut result, complete) = match page {
            Ok(v) => v,
            Err(e) => {
                slots.remove(index);
                return Err(e);
            }
        };
        let next = if complete { None } else { Some(token()) };
        result["structuredContent"]["nextCursor"] = json!(next);
        let summary = if let Some(n) = &next {
            format!("Streaming page; nextCursor: {n}")
        } else {
            "Streaming page complete".into()
        };
        // Older MCP protocol dates strip structuredContent, so provide an
        // explicit continuation instruction in a separate text block too.
        result["content"]
            .as_array_mut()
            .context("missing resource page content")?
            .insert(0, json!({"type":"text","text":summary}));
        if complete && cursor.is_none() {
            slots.remove(index);
        } else {
            let slot = &mut slots[index];
            slot.touched = Instant::now();
            slot.last_cursor = cursor;
            slot.next_cursor = next;
            slot.result = Some(result.clone());
        }
        drop(slots);
        self.reaper();
        Ok(result)
    }
}
fn batch(ctx: &OsUserPathContext, exec: &Executor, args: &Value) -> Result<Value> {
    let paths = args["paths"].as_array().context("paths must be an array")?;
    let offset = nonnegative(args, "offset", 0)?;
    let first = usize::try_from(offset).context("batch offset overflow")?;
    ensure!(first <= paths.len(), "batch offset exceeds path count");
    let count = positive(args, "length", 32)?.min(32) as usize;
    let mut rows = Vec::new();
    let mut used = 0usize;
    let mut next = first;
    for path in paths.iter().skip(first).take(count) {
        let result = if path.as_str().is_some_and(|s| s.len() <= 4096) {
            exec.invoke_held_os_user_file(ctx, "read_multiple_files", &json!({"paths":[path]}))
        } else {
            fail("Invalid batch path; expected native path string within path bound")
        };
        let items = result["content"]
            .as_array()
            .context("missing batch file result")?;
        let size = serde_json::to_vec(items)?.len() + 5;
        if used + size > BATCH_PAGE_BYTES && next != first {
            break;
        }
        if size > BATCH_PAGE_BYTES {
            rows.push(json!({"type":"text","text":format!("Path index {next}: single file result exceeds page budget; use read_file directly")}));
            used += 160;
        } else {
            used += size;
            rows.extend(items.iter().cloned());
        }
        next += 1;
    }
    rows.insert(0,json!({"type":"text","text":format!("Batch paths {first}..{next} of {}; nextOffset: {next}",paths.len())}));
    Ok(
        json!({"content":rows,"structuredContent":{"offset":first,"nextOffset":next,
        "totalPaths":paths.len(),"isComplete":next==paths.len()}}),
    )
}
