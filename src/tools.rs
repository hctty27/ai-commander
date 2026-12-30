use crate::agent_state::Store;
use crate::local_policy::{Access, LocalPolicy};
use crate::process::{PROCESS_TOOLS, Processes};
use crate::search::{SEARCH_TOOLS, Searches};
use crate::wire::{fail, ok};
use crate::{
    device_config::{DeviceConfig, write_response},
    documents, file_view,
};
pub use ai_commander_protocol::inventory::{ALL_LOCAL, READ_ONLY, WRITE_TOOLS};
use anyhow::{Context, Result, bail, ensure};
use cap_std::{
    ambient_authority,
    fs::{Dir, OpenOptions},
};
use serde_json::{Value, json};
use std::sync::Arc;
use std::{
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
const MAX_BYTES: u64 = 1024 * 1024;
const MAX_TEXT_BYTES: u64 = 10 * 1024 * 1024;

// Ordinary mutation preserves valid BOM-marked UTF-16LE on append/edit.
// Explicit rewrite and all existing UTF-8 paths retain their old semantics.
// The physical file bound and the existing UTF-8 working-text bound both
// apply; reject invalid UTF-16, UTF-32LE and embedded NUL rather than
// silently replacing malformed code units or treating UTF-32 as text.
struct MutationText {
    text: String,
    utf16le: bool,
}

impl MutationText {
    fn utf8(text: String) -> Self {
        Self {
            text,
            utf16le: false,
        }
    }

    fn utf16le(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.starts_with(&[0xff, 0xfe])
                && bytes.len().is_multiple_of(2)
                && !bytes.starts_with(&[0xff, 0xfe, 0, 0]),
            "invalid or unsupported UTF-16LE text"
        );
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect::<Vec<_>>();
        let text = String::from_utf16(&units).context("invalid UTF-16LE text")?;
        ensure!(
            !text.contains('\0') && text.len() <= MAX_TEXT_BYTES as usize,
            "UTF-16LE text contains NUL or exceeds the text working limit"
        );
        Ok(Self {
            text,
            utf16le: true,
        })
    }

    fn into_bytes(self) -> Result<Vec<u8>> {
        if !self.utf16le {
            return Ok(self.text.into_bytes());
        }
        ensure!(
            !self.text.contains('\0') && self.text.len() <= MAX_TEXT_BYTES as usize,
            "UTF-16LE text contains NUL or exceeds the text working limit"
        );
        let size = self
            .text
            .encode_utf16()
            .count()
            .checked_mul(2)
            .and_then(|n| n.checked_add(2))
            .context("UTF-16LE encoded size overflow")?;
        ensure!(
            size <= MAX_TEXT_BYTES as usize,
            "file exceeds 10 MiB text limit"
        );
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(&[0xff, 0xfe]);
        for unit in self.text.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        Ok(bytes)
    }
}

// Legacy atomic publisher and dormant held existing inode share the
// same bounded text preparation; legacy owner checks are unchanged.
#[cfg(windows)]
enum WindowsMutationOrigin<'a> {
    Legacy(crate::agent_state::WindowsTextOrigin),
    Held(crate::os_user_path::WindowsOsUserTextOrigin<'a>),
}
#[cfg(windows)]
impl WindowsMutationOrigin<'_> {
    fn bytes(&self, limit: usize) -> Result<Vec<u8>> {
        match self {
            Self::Legacy(o) => o.bytes(limit),
            Self::Held(o) => o.bytes(limit),
        }
    }
    fn text(&self, limit: usize) -> Result<String> {
        match self {
            Self::Legacy(o) => o.text(limit),
            Self::Held(o) => o.text(limit),
        }
    }
    fn sample(&self, limit: usize) -> Result<Vec<u8>> {
        match self {
            Self::Legacy(o) => o.sample(limit),
            Self::Held(o) => o.sample(limit),
        }
    }
    fn is_empty(&self) -> bool {
        match self {
            Self::Legacy(o) => o.is_empty(),
            Self::Held(o) => o.is_empty(),
        }
    }
    fn publish(self, bytes: &[u8], limit: usize) -> Result<()> {
        match self {
            Self::Legacy(o) => o.publish(bytes, limit),
            Self::Held(o) => o.publish(bytes, limit),
        }
    }
}
#[cfg(windows)]
fn windows_mutation_text(origin: &WindowsMutationOrigin<'_>) -> Result<MutationText> {
    if origin.sample(2)?.starts_with(&[0xff, 0xfe]) {
        MutationText::utf16le(&origin.bytes(MAX_TEXT_BYTES as usize)?)
    } else {
        Ok(MutationText::utf8(origin.text(MAX_TEXT_BYTES as usize)?))
    }
}

// Frozen DesktopCommanderMCP chooses the range path when both range and
// content are provided (even when text replacement arguments also exist).
// Ordinary text cannot implement that path. Do not silently apply a text
// mutation when the caller has selected another editing mode.
fn validate_plain_edit_intent(args: &Value) -> Result<()> {
    ensure!(
        args.get("expected_replacements")
            .is_none_or(|v| !v.is_null()),
        "expected_replacements must be a positive integer"
    );
    let range = args
        .get("range")
        .map(|v| v.as_str().context("range must be a string"))
        .transpose()?;
    let has_content = args.get("content").is_some_and(|v| v.as_str() != Some(""));
    ensure!(
        !(range.is_some_and(|r| !r.is_empty()) && has_content),
        "Range-based editing not supported for text files. Use old_string and new_string parameters instead."
    );
    Ok(())
}

// Optional origin selectors are typed; a malformed selector must not be
// treated as an omitted LLM-facing request.
fn read_origin(args: &Value) -> Result<bool> {
    match args.get("origin") {
        None => Ok(false),
        Some(value) => match value.as_str() {
            Some("ui") => Ok(true),
            Some("llm") => Ok(false),
            _ => bail!("origin must be ui or llm"),
        },
    }
}
// Windows canonicalize returns a verbatim DOS drive prefix. A caller typing
// the ordinary DOS spelling of the same authorized root must not have to know
// that internal prefix. Compare the identical drive and root components
// lexically, never resolve an outside path or grant any additional capability.
// Keep the existing verbatim and relative paths, plus all downstream checks.
#[cfg(windows)]
pub(crate) fn ordinary_dos_relative<'a>(root: &Path, path: &'a Path) -> Option<&'a Path> {
    use std::path::Prefix;

    let raw = path.to_str()?;
    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return None;
    }
    // Only ordinary literal components are eligible for the new prefix
    // translation. Reject normalization-sensitive names, device basenames,
    // alternate streams, dot/parent segments and repeated separators.
    let mut parts = raw[3..].split(['\\', '/']).peekable();
    while let Some(part) = parts.next() {
        if part.is_empty() && parts.peek().is_none() {
            break; // optional trailing directory separator
        }
        if part.is_empty()
            || matches!(part, "." | "..")
            || part.ends_with([' ', '.'])
            || part
                .chars()
                .any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return None;
        }
        let stem = part
            .split('.')
            .next()?
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(*prefix).is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        }) {
            return None;
        }
    }
    let mut request = path.components();
    let mut canonical = root.components();
    let Component::Prefix(ordinary) = request.next()? else {
        return None;
    };
    let Component::Prefix(verbatim) = canonical.next()? else {
        return None;
    };
    match (ordinary.kind(), verbatim.kind()) {
        (Prefix::Disk(a), Prefix::VerbatimDisk(b)) if a == b => {}
        _ => return None,
    }
    if request.next() != Some(Component::RootDir) || canonical.next() != Some(Component::RootDir) {
        return None;
    }
    for component in canonical {
        if !matches!(component, Component::Normal(_)) || request.next()? != component {
            return None;
        }
    }
    Some(request.as_path())
}

// Count compact JSON array bytes without allocating serialized copies of
// previously visited response items. The same serde_json serializer writes
// each item, so escaping, UTF-8 and binary preview strings count identically.
struct JsonArraySize {
    bytes: usize,
    count: usize,
}

impl JsonArraySize {
    fn new() -> Self {
        Self { bytes: 2, count: 0 }
    }

    fn append(&mut self, item: &Value) -> Result<()> {
        if self.count != 0 {
            self.bytes = self
                .bytes
                .checked_add(1)
                .context("JSON array size overflow")?;
        }
        serde_json::to_writer(&mut *self, item)?;
        self.count = self
            .count
            .checked_add(1)
            .context("JSON array count overflow")?;
        Ok(())
    }

    fn check(&self, limit: usize) -> Result<()> {
        self.check_with_prior_extra(limit, 0)
    }

    fn check_with_prior_extra(&self, limit: usize, extra: usize) -> Result<()> {
        ensure!(
            self.bytes.checked_add(extra).is_some_and(|n| n <= limit),
            "aggregate file response exceeds preview limit"
        );
        Ok(())
    }
}

impl Write for JsonArraySize {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self
            .bytes
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::other("JSON array size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Count the existing compact serializer exactly without allocating another
// complete envelope or copying escaped text.
fn serialized_value_size(value: &Value) -> Result<usize> {
    let mut size = JsonArraySize { bytes: 0, count: 0 };
    serde_json::to_writer(&mut size, value)?;
    Ok(size.bytes)
}

// The relay's supported ordinary-read argument sets. Suppress only the
// new shrinking presentation on unknown arguments: the relay may append
// an immediate advisory whose prior size decision must stay unchanged.
fn known_excel_shrink_arguments(args: &Value, supported: &[&str]) -> bool {
    args.as_object()
        .is_some_and(|object| object.keys().all(|key| supported.contains(&key.as_str())))
}

const EXCEL_SINGLE_RETAIN_LIMIT: usize = 1024 * 1024;
const EXCEL_HISTORY_OUTPUT_LIMIT: usize = 4096;

// Exact old and new whole ordinary Excel results (including UI metadata).
// Their static keys are unaffected by History::redact. Return the actual
// old result on a retention or history omission crossing, allowing the
// old relay/history layers to produce their original outcomes.
fn select_excel_single(value: Value, prior: Option<Value>) -> Value {
    let Some(prior) = prior else {
        return value;
    };
    match (serialized_value_size(&prior), serialized_value_size(&value)) {
        (Ok(old), Ok(new))
            if old <= EXCEL_SINGLE_RETAIN_LIMIT
                && new <= old
                && (old > EXCEL_HISTORY_OUTPUT_LIMIT) == (new > EXCEL_HISTORY_OUTPUT_LIMIT) =>
        {
            value
        }
        _ => prior,
    }
}

type ExampleEdit = (usize, crate::excel_read::SheetExample);

// Applied only after the exact stage40 result, including numeric fallback,
// has been selected. All spans come from the typed selected-sheet header.
fn apply_sheet_examples(result: &mut Value, edits: &[ExampleEdit], batch: bool) {
    if edits.is_empty() || edits.len() > 10 || result["isError"] == true {
        return;
    }
    let Some(content) = result["content"].as_array() else {
        return;
    };
    let mut removed = 0usize;
    let mut added = 0usize;
    let mut previous = None;
    for (index, proof) in edits {
        if previous.is_some_and(|p| p >= *index) || (batch && *index == 0) {
            return;
        }
        previous = Some(*index);
        let Some(text) = content.get(*index).and_then(|v| v["text"].as_str()) else {
            return;
        };
        let Some(end) = proof.offset.checked_add(proof.old.len()) else {
            return;
        };
        if text.get(proof.offset..end) != Some(proof.old.as_str()) {
            return;
        }
        let (Ok(old), Ok(new)) = (
            serde_json::to_string(&proof.old),
            serde_json::to_string(&proof.new),
        ) else {
            return;
        };
        removed += old.len();
        added += new.len();
    }
    let adjust = |old: usize| old.checked_sub(removed)?.checked_add(added);
    let Ok(old) = serialized_value_size(result) else {
        return;
    };
    let Some(new) = adjust(old) else {
        return;
    };
    if old > EXCEL_SINGLE_RETAIN_LIMIT
        || new > EXCEL_SINGLE_RETAIN_LIMIT
        || (old > EXCEL_HISTORY_OUTPUT_LIMIT) != (new > EXCEL_HISTORY_OUTPUT_LIMIT)
    {
        return;
    }
    if batch {
        let (mut items, mut total) = (JsonArraySize::new(), JsonArraySize::new());
        for (index, item) in content.iter().enumerate() {
            if total.append(item).is_err() || (index != 0 && items.append(item).is_err()) {
                return;
            }
        }
        if items.bytes > 800000
            || total.bytes > 850000
            || adjust(items.bytes).is_none_or(|n| n > 800000)
            || adjust(total.bytes).is_none_or(|n| n > 850000)
        {
            return;
        }
    }
    // The old exact stage40 prefix/final gates already succeeded. The
    // proposed whole item array also fits, hence every prefix fits.
    let Some(content) = result["content"].as_array_mut() else {
        return;
    };
    for (index, proof) in edits {
        if let Some(Value::String(text)) = content[*index].get_mut("text") {
            text.replace_range(proof.offset..proof.offset + proof.old.len(), &proof.new);
        }
    }
}

#[cfg(test)]
mod sheet_example_tests {
    use super::*;

    fn proof(old: &str, new: &str) -> crate::excel_read::SheetExample {
        crate::excel_read::SheetExample {
            offset: 0,
            old: old.into(),
            new: new.into(),
        }
    }

    #[test]
    fn exact_direct_crossings_and_span() {
        for target in [
            4095usize, 4096, 4097, 4098, 1048574, 1048575, 1048576, 1048577,
        ] {
            for (from, to) in [("A\u{0085}B", "Sheet1"), ("Sheet1", "A\u{0085}B")] {
                let mut old = ok(from);
                let fixed = serialized_value_size(&old).unwrap();
                old["content"][0]["text"] = json!(format!("{from}{}", "X".repeat(target - fixed)));
                let mut expected = old.clone();
                let candidate = ok(format!("{to}{}", "X".repeat(target - fixed)));
                let next = serialized_value_size(&candidate).unwrap();
                if target <= EXCEL_SINGLE_RETAIN_LIMIT
                    && next <= EXCEL_SINGLE_RETAIN_LIMIT
                    && (target > EXCEL_HISTORY_OUTPUT_LIMIT) == (next > EXCEL_HISTORY_OUTPUT_LIMIT)
                {
                    expected = candidate;
                }
                apply_sheet_examples(&mut old, &[(0, proof(from, to))], false);
                assert_eq!(old, expected);
            }
        }
        let mut old = ok("unrelated");
        apply_sheet_examples(&mut old, &[(0, proof("Sheet1", "A"))], false);
        assert_eq!(old, ok("unrelated"));
    }

    #[test]
    fn exact_batch_prefix_and_independent_final_crossings() {
        for (from, to) in [("A\u{0085}B", "Sheet1"), ("Sheet1", "A\u{0085}B")] {
            for (item_target, total_target) in [
                (799998usize, 820000usize),
                (800000, 820000),
                (800001, 820000),
                (790000, 849998),
                (790000, 850000),
                (790000, 850001),
            ] {
                let body = json!({"type":"text","text":from});
                let mut size = JsonArraySize::new();
                size.append(&body).unwrap();
                let body = json!({"type":"text","text":format!("{from}{}", "X".repeat(item_target-size.bytes))});
                let summary = json!({"type":"text","text":""});
                let mut size = JsonArraySize::new();
                size.append(&summary).unwrap();
                size.append(&body).unwrap();
                let summary = json!({"type":"text","text":"X".repeat(total_target-size.bytes)});
                let mut old = json!({"content":[summary,body]});
                let mut expected = old.clone();
                let delta = to.len() as i64 - from.len() as i64;
                if item_target <= 800000
                    && total_target <= 850000
                    && (item_target as i64 + delta) <= 800000
                    && (total_target as i64 + delta) <= 850000
                {
                    let text = expected["content"][1]["text"].as_str().unwrap();
                    expected["content"][1]["text"] = json!(format!("{to}{}", &text[from.len()..]));
                }
                apply_sheet_examples(&mut old, &[(1, proof(from, to))], true);
                assert_eq!(old, expected);
            }
        }
    }
}

struct RootCapability {
    root: PathBuf,
    dir: Dir,
    writable: bool,
}
// A single resolved OS-account operation view. Never a reusable directory
// grant or a remote-configurable capability.
#[cfg(any(target_os = "linux", windows))]
struct BoundOsUserPath {
    input: String,
    relative: PathBuf,
    display: PathBuf,
}
pub struct Executor {
    root: PathBuf,
    dir: Dir,
    allow_write: bool,
    config: Arc<DeviceConfig>,
    processes: Arc<Processes>,
    searches: Arc<Searches>,
    policy: Option<LocalPolicy>,
    additional_roots: Vec<RootCapability>,
    secondary_scope: bool,
    policy_persistent: bool,
    doc_read_limit: u64,
    #[cfg(any(target_os = "linux", windows))]
    bound_os_user_path: Option<BoundOsUserPath>,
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
            processes: Arc::new(Processes::new(root.clone())),
            searches: Arc::new(Searches::new()),
            root,
            dir,
            allow_write: false,
            config: Arc::new(DeviceConfig::default()),
            policy: None,
            additional_roots: Vec::new(),
            secondary_scope: false,
            policy_persistent: false,
            doc_read_limit: MAX_BYTES,
            #[cfg(any(target_os = "linux", windows))]
            bound_os_user_path: None,
        })
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn for_os_user(root: &Path, home: &Path, local_wait_cap: bool) -> Result<Self> {
        let mut ex = Self::new(root)?;
        let mut processes = Processes::new(ex.root.clone()).with_os_user_home(home.to_path_buf());
        if local_wait_cap {
            processes = processes.with_max_wait_ms(crate::process::LOCAL_MAX_WAIT_MS);
        }
        ex.processes = Arc::new(processes);
        Ok(ex)
    }
    #[cfg(any(target_os = "linux", windows))]
    pub(crate) fn with_max_file_bytes(mut self, bytes: u64) -> Self {
        let clamped = bytes.clamp(MAX_BYTES, 32 * 1024 * 1024);
        self.doc_read_limit = clamped;
        self.searches = Arc::new(Searches::new().with_max_file_bytes(clamped as usize));
        self
    }
    pub fn disconnect(&self) -> Result<()> {
        // Attempt both cleanups even if one fails. Preserve the authorized
        // directory capability and preference instance across connections.
        let search = self.searches.disconnect();
        let process = self.processes.disconnect();
        search.and(process)
    }
    pub fn root_path(&self) -> &Path {
        &self.root
    }
    pub fn with_store(mut self, store: Arc<Store>) -> Result<Self> {
        store.validate_root(&self.root)?;
        for grant in &self.additional_roots {
            store.validate_root(&grant.root)?;
        }
        self.config = Arc::new(DeviceConfig::with_store(store)?);
        Ok(self)
    }
    // Scoped views are internal and live only for a single file operation.
    // The consuming builder runs before any such view exists.
    pub fn with_commands(mut self, commands: Vec<String>) -> Self {
        Arc::get_mut(&mut self.processes)
            .expect("unique startup process state")
            .set_allowed(commands);
        self
    }
    pub fn with_review_commands(mut self, commands: Vec<String>) -> Self {
        Arc::get_mut(&mut self.processes)
            .expect("unique startup process state")
            .set_review_commands(commands);
        self
    }
    /// Explicit process-lifetime local opt-in. No remote tool can call this,
    /// and no persisted policy is implied by this constructor.
    pub fn with_local_policy(self, policy: LocalPolicy, store: Arc<Store>) -> Result<Self> {
        self.with_policy(policy, store, false)
    }
    /// Called by the installed launch path after reading owner-controlled
    /// local launch configuration under its existing state lock.
    pub fn with_installed_local_policy(
        self,
        policy: LocalPolicy,
        store: Arc<Store>,
    ) -> Result<Self> {
        self.with_policy(policy, store, true)
    }
    /// Validate a stopped installation's locally selected policy without
    /// starting the device or touching its credential. The destination
    /// prefix, not the standalone source artifact's location, is protected.
    pub fn validate_installed_local_policy(
        policy: &LocalPolicy,
        store: &Store,
        installed_prefix: &Path,
    ) -> Result<()> {
        let root = policy
            .roots()
            .first()
            .context("missing primary policy root")?
            .path();
        let dir = Dir::open_ambient_dir(root, ambient_authority())?;
        Self::open_policy_caps(root, &dir, policy, store, installed_prefix)?;
        Ok(())
    }
    fn open_policy_caps(
        root: &Path,
        dir: &Dir,
        policy: &LocalPolicy,
        store: &Store,
        executable_parent: &Path,
    ) -> Result<Vec<RootCapability>> {
        let actual_state = store.history_file();
        let protected = [
            actual_state
                .parent()
                .context("missing protected state")?
                .to_owned(),
            executable_parent.to_owned(),
        ];
        policy.encode(&protected)?;
        ensure!(
            policy
                .roots()
                .first()
                .is_some_and(|grant| grant.path() == root),
            "local policy primary root must match startup root"
        );
        store.validate_root(root)?;
        let mut additional = Vec::new();
        for grant in &policy.roots()[1..] {
            store.validate_root(grant.path())?;
            let dir = Dir::open_ambient_dir(grant.path(), ambient_authority())?;
            store.validate_root(grant.path())?;
            additional.push(RootCapability {
                root: grant.path().to_owned(),
                dir,
                writable: grant.writable(),
            });
        }
        let mut caps = vec![(root, dir)];
        caps.extend(
            additional
                .iter()
                .map(|entry| (entry.root.as_path(), &entry.dir)),
        );
        store.validate_policy_caps(&caps, executable_parent)?;
        Ok(additional)
    }
    fn with_policy(
        mut self,
        policy: LocalPolicy,
        store: Arc<Store>,
        persistent: bool,
    ) -> Result<Self> {
        let exe = std::env::current_exe()?;
        let additional = Self::open_policy_caps(
            &self.root,
            &self.dir,
            &policy,
            &store,
            exe.parent().context("missing executable parent")?,
        )?;
        self.allow_write = policy.roots()[0].writable();
        self = self
            .with_commands(policy.allowed_commands().to_vec())
            .with_review_commands(policy.review_commands().to_vec());
        self.additional_roots = additional;
        self.policy = Some(policy);
        self.policy_persistent = persistent;
        self.with_store(store)
    }
    // The selected secondary scope borrows the SAME configuration, terminal
    // and search state via Arc, not a newly constructed agent.
    fn scope_for(&self, path: &Path, access: Access) -> Result<Option<Self>> {
        let Some(policy) = &self.policy else {
            return Ok(None);
        };
        let selected = policy.select(path, access)?;
        if selected.root_index() == 0 {
            return Ok(None);
        }
        let grant = &self.additional_roots[selected.root_index() - 1];
        Ok(Some(Self {
            root: grant.root.clone(),
            dir: grant.dir.try_clone()?,
            allow_write: grant.writable,
            config: Arc::clone(&self.config),
            processes: Arc::clone(&self.processes),
            searches: Arc::clone(&self.searches),
            policy: None,
            additional_roots: Vec::new(),
            secondary_scope: true,
            policy_persistent: false,
            doc_read_limit: self.doc_read_limit,
            #[cfg(any(target_os = "linux", windows))]
            bound_os_user_path: None,
        }))
    }
    fn add_policy_config(&self, config: &mut Value) {
        if let Some(policy) = &self.policy {
            let roots = policy.roots().iter().map(|r| r.path()).collect::<Vec<_>>();
            config["allowedDirectories"] = json!(roots);
            config["fileWriteEnabled"] = json!(policy.roots().iter().any(|r| r.writable()));
            config["fileRootPermissions"] = json!(
                policy
                    .roots()
                    .iter()
                    .map(|r| { json!({"path":r.path(),"writable":r.writable()}) })
                    .collect::<Vec<_>>()
            );
            config["localPolicyPersistence"] = json!(if self.policy_persistent {
                "protected local launch configuration"
            } else {
                "explicit startup only"
            });
            if config.get("systemInfo").is_some() {
                config["systemInfo"]["examplePaths"]["accessible"] = json!(roots);
            }
        }
    }
    fn render_config(&self) -> Result<Value> {
        let mut result =
            self.config
                .render(&self.root, self.allow_write, self.processes.is_allowed())?;
        if self.policy.is_some() {
            let config = &mut result["structuredContent"]["config"];
            self.add_policy_config(config);
            let config = config.clone();
            if let Some(entries) = result["structuredContent"]["entries"].as_array_mut() {
                for entry in entries {
                    if entry["key"] == "allowedDirectories" {
                        entry["value"] = config["allowedDirectories"].clone();
                    }
                }
            }
            result["content"][0]["text"] = json!(format!(
                "Current configuration:\n{}",
                serde_json::to_string_pretty(&config)?
            ));
        }
        Ok(result)
    }
    pub fn invoke_reviewed_start(&self, a: &Value) -> Value {
        self.processes
            .invoke_reviewed_start(a, self.config.read_limit())
    }
    pub fn with_write(mut self, enabled: bool) -> Self {
        self.allow_write = enabled;
        self
    }
    fn relative(&self, p: &str) -> Result<PathBuf> {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(bound) = &self.bound_os_user_path {
            ensure!(
                bound.input == p,
                "OS-account view permits only its exact resolved operation path"
            );
            return Ok(bound.relative.clone());
        }
        let p = Path::new(p);
        if let Some(policy) = &self.policy {
            if let Ok(selected) = policy.select(p, Access::Read) {
                ensure!(
                    selected.root_index() == 0,
                    "secondary root unsupported for this operation"
                );
            }
        }
        let rel = if p.is_absolute() {
            let relative = p.strip_prefix(&self.root);
            #[cfg(windows)]
            let relative = relative.or_else(|e| ordinary_dos_relative(&self.root, p).ok_or(e));
            relative.context("path outside allowedDirectories")?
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
    fn raw_text(&self, path: &str) -> Result<MutationText> {
        let bytes = file_view::bytes(&self.dir, &self.relative(path)?, MAX_TEXT_BYTES)?;
        if bytes.starts_with(&[0xff, 0xfe]) {
            MutationText::utf16le(&bytes)
        } else {
            Ok(MutationText::utf8(
                String::from_utf8(bytes).context("preview supports UTF-8 text only")?,
            ))
        }
    }
    fn raw_bytes(&self, path: &str) -> Result<Vec<u8>> {
        file_view::bytes(&self.dir, &self.relative(path)?, MAX_BYTES)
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
    fn replace_bytes_with_permissions(
        &self,
        path: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
    ) -> Result<()> {
        self.replace_bytes_inner(path, content, permissions, None, MAX_BYTES)
    }
    #[cfg(unix)]
    fn replace_text_bytes_with_permissions(
        &self,
        path: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
    ) -> Result<()> {
        self.replace_bytes_inner(path, content, permissions, None, MAX_TEXT_BYTES)
    }
    #[cfg(unix)]
    fn check_text_origin(&self, path: &Path, original: &cap_std::fs::Metadata) -> Result<()> {
        use cap_std::fs::MetadataExt;
        let current = self.dir.symlink_metadata(path)?;
        ensure!(
            current.is_file()
                && !current.file_type().is_symlink()
                && current.dev() == original.dev()
                && current.ino() == original.ino()
                && current.uid() == original.uid()
                && current.gid() == original.gid()
                && current.mode() == original.mode(),
            "text file identity or mode changed during replacement"
        );
        Ok(())
    }
    fn replace_bytes_inner(
        &self,
        path: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
        text_origin: Option<&cap_std::fs::Metadata>,
        max_bytes: u64,
    ) -> Result<()> {
        self.replace_bytes_checked(
            path,
            content,
            permissions,
            text_origin,
            None,
            false,
            max_bytes,
        )
    }
    fn replace_bytes_checked(
        &self,
        path: &Path,
        content: &[u8],
        permissions: Option<cap_std::fs::Permissions>,
        checked_origin: Option<&cap_std::fs::Metadata>,
        image_ext: Option<&str>,
        create_only: bool,
        max_bytes: u64,
    ) -> Result<()> {
        ensure!(
            content.len() as u64 <= max_bytes,
            if max_bytes == MAX_BYTES {
                "file exceeds 1 MiB preview limit"
            } else {
                "file exceeds 10 MiB text limit"
            }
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
            if let Some(original) = checked_origin {
                #[cfg(unix)]
                {
                    use cap_std::fs::{MetadataExt, PermissionsExt};
                    let created = f.metadata()?;
                    if image_ext.is_some() {
                        ensure!(
                            created.uid() == original.uid() && created.gid() == original.gid(),
                            "image replacement cannot preserve ownership"
                        );
                    }
                    // Atomic replacement creates a new inode. Never copy group
                    // or other permissions to a different owner/group. Keep the
                    // private default if the ownership differs.
                    if created.uid() == original.uid()
                        && created.gid() == original.gid()
                        && created.mode() & 0o777 != original.mode() & 0o777
                    {
                        self.check_text_origin(path, original)?;
                        f.set_permissions(cap_std::fs::Permissions::from_mode(
                            original.mode() & 0o777,
                        ))?;
                    }
                }
                #[cfg(not(unix))]
                let _ = original;
            } else if let Some(permissions) = permissions {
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
            if let Some(original) = checked_origin {
                // Revalidate the existing target after staging. This is not
                // an inode-CAS rename.
                #[cfg(unix)]
                self.check_text_origin(path, original)?;
                #[cfg(not(unix))]
                let _ = original;
                if let Some(ext) = image_ext {
                    let current = self.dir.symlink_metadata(path)?;
                    #[cfg(unix)]
                    {
                        use cap_std::fs::MetadataExt;
                        ensure!(
                            current.len() == original.len()
                                && current.mtime() == original.mtime()
                                && current.mtime_nsec() == original.mtime_nsec()
                                && current.ctime() == original.ctime()
                                && current.ctime_nsec() == original.ctime_nsec(),
                            "image source changed during replacement"
                        );
                    }
                    ensure!(
                        current.len() == 0
                            || file_view::existing_image_signature(&self.dir, path, ext)?,
                        "existing file does not match the image format"
                    );
                } else {
                    ensure!(
                        !file_view::existing_binary(&self.dir, path)?,
                        "Cannot write binary files directly. Use start_process with appropriate tools (Python, Node.js libraries, command-line utilities)."
                    );
                }
            }
            drop(f);
            if create_only {
                // Publish a new image without clobbering an entry that raced
                // into existence after the initial metadata check.
                self.dir.hard_link(&tmp, &self.dir, path)?;
                if let Err(e) = self.dir.remove_file(&tmp) {
                    #[cfg(windows)]
                    if self.bound_os_user_path.is_some()
                        && image_ext.is_none()
                        && max_bytes == MAX_TEXT_BYTES
                    {
                        return Err(e)
                            .context("file published but temporary cleanup failed")
                            .context(crate::os_user_path::TextWriteFailure::Indeterminate);
                    }
                    return Err(e).context("image published but temporary cleanup failed");
                }
            } else {
                self.dir.rename(&tmp, &self.dir, path)?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = self.dir.remove_file(&tmp);
        }
        result
    }
    #[cfg(target_os = "linux")]
    fn open_move_parent(root: &Dir, path: &Path) -> Result<Dir> {
        use std::os::fd::{AsRawFd, FromRawFd};

        let mut dir = root.try_clone()?;
        for component in path.parent().unwrap_or(Path::new(".")).components() {
            match component {
                Component::CurDir => (),
                Component::Normal(name) => {
                    use std::os::unix::ffi::OsStrExt;
                    let name = std::ffi::CString::new(name.as_bytes())?;
                    // Each lookup is relative to the preceding open directory;
                    // no intermediate symbolic link is followed.
                    let fd = unsafe {
                        libc::openat(
                            dir.as_raw_fd(),
                            name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    };
                    if fd < 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                    dir = Dir::from_std_file(unsafe { std::fs::File::from_raw_fd(fd) });
                }
                _ => bail!("move parent path traversal denied"),
            }
        }
        Ok(dir)
    }

    // This is an observation-only result for an actually identical ordinary
    // move. It never performs rename, opens file data, or publishes anything.
    // Keep all old destination-exists denials when the limited proof fails.
    // In particular this does not emulate every LSM/path-rename hook or
    // filesystem-specific rename rule: require ordinary writable parent
    // authority and stable no-follow handles; do not promise broader rename
    // semantics or authorize a different destination.
    #[cfg(target_os = "linux")]
    fn identical_move_noop(
        &self,
        caller: &str,
        path: &Path,
        initial: &cap_std::fs::Metadata,
        before_recheck: impl FnOnce(),
    ) -> Result<()> {
        use cap_std::fs::MetadataExt as CapMetadataExt;
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::{ffi::OsStrExt, fs::MetadataExt as StdMetadataExt},
        };

        ensure!(
            self.allow_write,
            "file modification not enabled on this device"
        );
        // Reject all alternate lexical spellings, not just ParentDir already
        // rejected by relative(). The absolute spelling must be the exact
        // canonical capability-root prefix plus the ordinary relative name.
        let raw = path.as_os_str().as_bytes();
        ensure!(
            caller.len() <= 4096
                && !raw.is_empty()
                && raw
                    .split(|&b| b == b'/')
                    .all(|part| !part.is_empty() && part != b"." && part != b"..")
                && path.components().count() <= 64,
            "ambiguous identical move path"
        );
        let absolute = self.root.join(path);
        let spelling = if Path::new(caller).is_absolute() {
            absolute.as_os_str()
        } else {
            path.as_os_str()
        };
        ensure!(
            spelling.as_bytes() == caller.as_bytes(),
            "ambiguous identical move path"
        );
        ensure!(
            initial.is_file() && initial.nlink() == 1 && initial.mode() & 0o7000 == 0,
            "identical move requires a singly linked ordinary regular file"
        );
        let leaf = std::ffi::CString::new(
            path.file_name()
                .context("missing identical move leaf")?
                .as_bytes(),
        )?;

        // Reuse the proven cross-volume no-follow traversal. Reopen only
        // the held directory itself for fstatvfs on kernels whose O_PATH
        // capabilities cannot query mount flags directly.
        fn parent(root: &Dir, path: &Path) -> Result<Dir> {
            let held = Executor::open_move_parent(root, path)?;
            let fd = unsafe {
                libc::openat(
                    held.as_raw_fd(),
                    c".".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Dir::from_std_file(unsafe {
                std::fs::File::from_raw_fd(fd)
            }))
        }

        fn writable_parent(dir: &Dir, meta: &cap_std::fs::Metadata) -> Result<()> {
            // A conservative DAC check using the real identity only when
            // it equals the effective identity. No write or rename probe.
            ensure!(
                meta.is_dir()
                    && meta.mode() & 0o7000 == 0
                    && unsafe {
                        libc::getuid() == libc::geteuid()
                            && libc::getgid() == libc::getegid()
                            && libc::faccessat(
                                dir.as_raw_fd(),
                                c".".as_ptr(),
                                libc::W_OK | libc::X_OK,
                                0,
                            ) == 0
                    },
                "identical move parent authority unavailable"
            );
            let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            if unsafe { libc::fstatvfs(dir.as_raw_fd(), info.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            ensure!(
                unsafe { info.assume_init() }.f_flag & libc::ST_RDONLY as libc::c_ulong == 0,
                "identical move parent mount is read-only"
            );
            Ok(())
        }

        fn pin(parent: &Dir, leaf: &std::ffi::CStr) -> Result<std::fs::File> {
            // O_PATH holds an identity without opening data or causing
            // device/FIFO effects. A raced symlink opens itself, then the
            // regular-file identity check rejects it.
            let fd = unsafe {
                libc::openat(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(unsafe { std::fs::File::from_raw_fd(fd) })
        }

        fn same_leaf(a: &cap_std::fs::Metadata, b: &std::fs::Metadata) -> bool {
            a.is_file()
                && b.is_file()
                && a.nlink() == 1
                && b.nlink() == 1
                && a.mode() & 0o7000 == 0
                && a.dev() == b.dev()
                && a.ino() == b.ino()
                && a.mode() == b.mode()
                && a.uid() == b.uid()
                && a.gid() == b.gid()
                && a.len() == b.len()
                && a.mtime() == b.mtime()
                && a.mtime_nsec() == b.mtime_nsec()
                && a.ctime() == b.ctime()
                && a.ctime_nsec() == b.ctime_nsec()
        }

        fn same_parent(a: &cap_std::fs::Metadata, b: &cap_std::fs::Metadata) -> bool {
            a.is_dir()
                && b.is_dir()
                && a.dev() == b.dev()
                && a.ino() == b.ino()
                && a.nlink() == b.nlink()
                && a.mode() == b.mode()
                && a.uid() == b.uid()
                && a.gid() == b.gid()
                && a.len() == b.len()
                && a.mtime() == b.mtime()
                && a.mtime_nsec() == b.mtime_nsec()
                && a.ctime() == b.ctime()
                && a.ctime_nsec() == b.ctime_nsec()
        }

        fn is_overlayfs(dir: &Dir) -> bool {
            const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
            let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
            let ok = unsafe { libc::fstatfs(dir.as_raw_fd(), info.as_mut_ptr()) } == 0;
            ok && (unsafe { info.assume_init().f_type as i64 }) == OVERLAYFS_SUPER_MAGIC
        }

        let first_parent = parent(&self.dir, path)?;
        let first_parent_meta = first_parent.symlink_metadata(".")?;
        writable_parent(&first_parent, &first_parent_meta)?;
        let first = pin(&first_parent, &leaf)?;
        ensure!(
            (first_parent_meta.dev() == initial.dev() || is_overlayfs(&first_parent))
                && same_leaf(initial, &first.metadata()?),
            "identical move source identity changed"
        );
        before_recheck();
        // Rewalk from the root capability, not from the stale parent. Bind
        // both parent and leaf again while the first handles remain held.
        let final_parent = parent(&self.dir, path)?;
        let final_parent_meta = final_parent.symlink_metadata(".")?;
        writable_parent(&final_parent, &final_parent_meta)?;
        let final_leaf = pin(&final_parent, &leaf)?;
        ensure!(
            same_parent(&first_parent_meta, &final_parent_meta)
                && same_parent(&first_parent_meta, &first_parent.symlink_metadata(".")?)
                && same_parent(&first_parent_meta, &final_parent.symlink_metadata(".")?)
                && same_leaf(initial, &first.metadata()?)
                && same_leaf(initial, &final_leaf.metadata()?),
            "identical move path or identity changed"
        );
        Ok(())
    }

    // Cross-volume rename cannot preserve inode identity. Keep the fallback
    // deliberately regular-file-only and confined to verified, no-follow
    // parent capabilities, with a bounded copy and no-clobber publication.
    #[cfg(target_os = "linux")]
    fn move_cross_device(&self, source: &Path, target: &Path) -> Result<()> {
        self.move_cross_device_inner(source, target, || {}, || {})
    }
    #[cfg(target_os = "linux")]
    fn move_cross_device_inner(
        &self,
        source: &Path,
        target: &Path,
        before_publish: impl FnOnce(),
        before_capture: impl FnOnce(),
    ) -> Result<()> {
        use cap_std::fs::{
            DirBuilder, DirBuilderExt, MetadataExt, OpenOptionsExt, Permissions, PermissionsExt,
        };
        use std::os::fd::AsRawFd;

        fn same(a: &cap_std::fs::Metadata, b: &cap_std::fs::Metadata, ctime: bool) -> bool {
            a.is_file()
                && b.is_file()
                && a.dev() == b.dev()
                && a.ino() == b.ino()
                && a.nlink() == b.nlink()
                && a.mode() == b.mode()
                && a.uid() == b.uid()
                && a.gid() == b.gid()
                && a.len() == b.len()
                && a.mtime() == b.mtime()
                && a.mtime_nsec() == b.mtime_nsec()
                && (!ctime || (a.ctime() == b.ctime() && a.ctime_nsec() == b.ctime_nsec()))
        }

        fn no_attrs(file: &cap_std::fs::File) -> Result<()> {
            let n = unsafe { libc::flistxattr(file.as_raw_fd(), std::ptr::null_mut(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOTSUP) {
                    return Err(e.into());
                }
            }
            ensure!(
                n <= 0,
                "cross-filesystem move does not copy extended attributes"
            );
            Ok(())
        }

        fn private_dir(parent: &Dir) -> Result<(PathBuf, Dir)> {
            let name = PathBuf::from(format!(".ai-commander-{}.moving", uuid::Uuid::new_v4()));
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            parent.create_dir_with(&name, &builder)?;
            match Executor::open_move_parent(parent, &name.join("file")) {
                Ok(dir) => Ok((name, dir)),
                Err(e) => {
                    let _ = parent.remove_dir(&name);
                    Err(e.into())
                }
            }
        }

        let from = Path::new(source.file_name().context("missing source basename")?);
        let to = Path::new(target.file_name().context("missing destination basename")?);
        let source_parent = Self::open_move_parent(&self.dir, source)?;
        let target_parent = Self::open_move_parent(&self.dir, target)?;
        let original = source_parent.symlink_metadata(from)?;
        ensure!(
            original.is_file() && original.nlink() == 1 && original.mode() & 0o7000 == 0,
            "cross-filesystem move requires a singly linked ordinary regular file"
        );
        ensure!(
            original.len() <= MAX_TEXT_BYTES,
            "file exceeds 10 MiB cross-filesystem move limit"
        );
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        let mut input = source_parent.open_with(from, &opts)?;
        ensure!(
            same(&original, &input.metadata()?, true),
            "source changed before copying"
        );
        no_attrs(&input)?;
        let mut bytes = Vec::new();
        (&mut input)
            .take(MAX_TEXT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == original.len() && same(&original, &input.metadata()?, true),
            "source changed during copying"
        );

        let (target_tmp, stage) = private_dir(&target_parent)?;
        let result = (|| -> Result<()> {
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true).mode(0o600);
            let mut output = stage.open_with("file", &opts)?;
            let staged = output.metadata()?;
            ensure!(
                staged.uid() == original.uid() && staged.gid() == original.gid(),
                "cross-filesystem move cannot preserve ownership"
            );
            output.write_all(&bytes)?;
            output.set_permissions(Permissions::from_mode(original.mode() & 0o777))?;
            no_attrs(&output)?;
            let times = [
                libc::timespec {
                    tv_sec: original.atime() as _,
                    tv_nsec: original.atime_nsec() as _,
                },
                libc::timespec {
                    tv_sec: original.mtime() as _,
                    tv_nsec: original.mtime_nsec() as _,
                },
            ];
            ensure!(
                unsafe { libc::futimens(output.as_raw_fd(), times.as_ptr()) } == 0,
                "could not preserve source timestamps"
            );
            output.sync_all()?;
            use std::io::{Seek, SeekFrom};
            output.seek(SeekFrom::Start(0))?;
            let mut verified = Vec::new();
            (&mut output)
                .take(MAX_TEXT_BYTES + 1)
                .read_to_end(&mut verified)?;
            ensure!(verified == bytes, "staged copy verification failed");
            // Reading back can advance atime; restore it before publication.
            ensure!(
                unsafe { libc::futimens(output.as_raw_fd(), times.as_ptr()) } == 0,
                "could not preserve source timestamps"
            );
            output.sync_all()?;
            let checked = output.metadata()?;
            ensure!(
                checked.mode() & 0o777 == original.mode() & 0o777
                    && checked.mtime() == original.mtime()
                    && checked.mtime_nsec() == original.mtime_nsec()
                    && checked.atime() == original.atime()
                    && checked.atime_nsec() == original.atime_nsec(),
                "destination filesystem cannot preserve source metadata"
            );
            ensure!(
                same(&original, &source_parent.symlink_metadata(from)?, true)
                    && same(&original, &input.metadata()?, true),
                "source changed before publication"
            );
            no_attrs(&input)?;
            // linkat creates the destination atomically or fails if anything
            // exists there. Never rename over an entry created concurrently.
            before_publish();
            stage.hard_link("file", &target_parent, to)?;
            let published = target_parent.symlink_metadata(to)?;
            ensure!(
                same(&output.metadata()?, &published, true),
                "published copy identity changed; source retained"
            );

            // Do not unlink the live source pathname after merely stat-ing it:
            // move its entry into a private source-volume directory and
            // inspect that captured entry before deleting anything.
            ensure!(
                same(&original, &source_parent.symlink_metadata(from)?, true)
                    && same(&original, &input.metadata()?, true),
                "source changed after publication; destination retained"
            );
            let (source_tmp, hold) = private_dir(&source_parent)?;
            before_capture();
            if let Err(e) = source_parent.rename(from, &hold, "file") {
                let _ = source_parent.remove_dir(&source_tmp);
                return Err(e.into());
            }
            let deletion = (|| -> Result<()> {
                let held = hold.symlink_metadata("file")?;
                // Rename changes ctime, so check all other fields, including
                // inode, size, mode, owning ids and nanosecond mtime.
                ensure!(
                    same(&original, &held, false) && same(&held, &input.metadata()?, true),
                    "captured source identity changed; refusing deletion"
                );
                input.seek(SeekFrom::Start(0))?;
                let mut captured = Vec::new();
                (&mut input)
                    .take(MAX_TEXT_BYTES + 1)
                    .read_to_end(&mut captured)?;
                ensure!(
                    captured == bytes && same(&held, &input.metadata()?, true),
                    "captured source contents changed; refusing deletion"
                );
                no_attrs(&input)?;
                ensure!(
                    same(&published, &output.metadata()?, true)
                        && same(&published, &target_parent.symlink_metadata(to)?, true),
                    "destination changed; refusing deletion"
                );
                hold.remove_file("file")?;
                Ok(())
            })();
            if let Err(e) = deletion {
                // Restore only through a no-overwrite link. If the name was
                // occupied or the captured entry cannot be linked, retain the
                // recovery directory and tell the caller exactly where it is.
                if hold.symlink_metadata("file").is_ok_and(|m| m.is_file())
                    && hold.hard_link("file", &source_parent, from).is_ok()
                {
                    hold.remove_file("file")?;
                    source_parent.remove_dir(&source_tmp)?;
                    return Err(e.context("source restored; destination retained"));
                }
                bail!(
                    "{e}; refusing deletion; recover the captured source entry at {}/file",
                    source
                        .parent()
                        .unwrap_or(Path::new("."))
                        .join(&source_tmp)
                        .display()
                );
            }
            source_parent.remove_dir(&source_tmp)?;
            Ok(())
        })();
        let _ = stage.remove_file("file");
        let _ = target_parent.remove_dir(&target_tmp);
        result
    }
    fn write_tool(&self, name: &str, a: &Value) -> Result<String> {
        #[cfg(windows)]
        {
            self.write_tool_inner(name, a, None)
        }
        #[cfg(not(windows))]
        {
            self.write_tool_inner(name, a)
        }
    }

    fn write_tool_inner(
        &self,
        name: &str,
        a: &Value,
        #[cfg(windows)] mut held: Option<crate::os_user_path::WindowsOsUserTextOrigin<'_>>,
    ) -> Result<String> {
        ensure!(
            self.allow_write,
            "file modification not enabled on this device"
        );
        ensure!(
            !self.secondary_scope || name == "write_file",
            "secondary root unsupported for this operation"
        );
        if matches!(name, "write_file" | "edit_block") {
            read_origin(a)?;
        }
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
                let mode = if let Some(value) = a.get("mode") {
                    value.as_str().context("mode must be rewrite or append")?
                } else {
                    // Frozen original refuses silent replacement of an existing
                    // nonempty file if the caller omitted the write mode.
                    match self.dir.symlink_metadata(&p) {
                        Ok(m) if m.is_file() && m.len() > 0 => bail!(
                            "Write rejected to prevent accidental data loss: {path} already exists with content ({} bytes), and no 'mode' was specified — the default mode 'rewrite' would REPLACE the entire file. Retry with an explicit mode: 'append' to add your content to the end of the existing file, or 'rewrite' to replace all existing content.",
                            m.len()
                        ),
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                    "rewrite"
                };
                ensure!(matches!(mode, "rewrite" | "append"), "invalid write mode");
                let ext = p
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                ensure!(
                    !self.secondary_scope
                        || (!documents::is_special(&ext)
                            && file_view::image_mime(&ext, false).is_none()
                            && !matches!(
                                ext.as_str(),
                                "pdf"
                                    | "xlsx"
                                    | "docx"
                                    | "png"
                                    | "jpg"
                                    | "jpeg"
                                    | "webp"
                                    | "bmp"
                                    | "gif"
                            )),
                    "secondary root supports only ordinary text writes"
                );
                if matches!(
                    ext.as_str(),
                    "png" | "jpg" | "jpeg" | "webp" | "bmp" | "gif"
                ) {
                    use base64::{Engine, engine::general_purpose::STANDARD};
                    ensure!(mode == "rewrite", "Image append not supported.");
                    const MAX_IMAGE_BYTES: usize = 700_000;
                    ensure!(
                        !content.is_empty() && content.len() <= MAX_IMAGE_BYTES.div_ceil(3) * 4,
                        "encoded image exceeds bounded preview limit"
                    );
                    let bytes = STANDARD
                        .decode(content)
                        .context("invalid standard Base64 image")?;
                    ensure!(
                        !bytes.is_empty() && bytes.len() <= MAX_IMAGE_BYTES,
                        "image input exceeds bounded preview limit"
                    );
                    let original = match self.dir.symlink_metadata(&p) {
                        Ok(m) => {
                            ensure!(
                                m.is_file() && !m.file_type().is_symlink(),
                                "not a regular file"
                            );
                            ensure!(
                                m.len() == 0
                                    || file_view::existing_image_signature(&self.dir, &p, &ext)?,
                                "existing file does not match the image format"
                            );
                            Some(m)
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                        Err(e) => return Err(e.into()),
                    };
                    // The worker validates pixels and framing, but never
                    // supplies replacement bytes. Preserve the exact input.
                    crate::pdf_worker::validate_image(&ext, &bytes)?;
                    self.replace_bytes_checked(
                        &p,
                        &bytes,
                        None,
                        original.as_ref(),
                        Some(&ext),
                        original.is_none(),
                        MAX_BYTES,
                    )?;
                    return Ok(format!("Successfully wrote to {path}"));
                }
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
                    #[cfg(windows)]
                    {
                        let origin = if permissions.is_some() {
                            let guard = crate::agent_state::WindowsTextOrigin::open(
                                &self.root, &self.dir, &p,
                            )?;
                            ensure!(
                                a.get("mode").is_some() || guard.is_empty(),
                                "Existing file already has content; retry with explicit rewrite or append."
                            );
                            ensure!(
                                guard.len() <= MAX_BYTES,
                                "existing XLSX exceeds preview size limit"
                            );
                            Some(guard)
                        } else {
                            None
                        };
                        let original = if mode == "append" {
                            origin
                                .as_ref()
                                .map(|guard| guard.bytes(MAX_BYTES as usize))
                                .transpose()?
                        } else {
                            None
                        };
                        let bytes = crate::excel_edit::write(
                            original.as_deref(),
                            content,
                            MAX_BYTES as usize,
                        )?;
                        if let Some(guard) = origin {
                            guard.publish(&bytes, MAX_BYTES as usize)?;
                        } else {
                            self.replace_bytes_checked(
                                &p, &bytes, None, None, None, true, MAX_BYTES,
                            )?;
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let original = if mode == "append" && permissions.is_some() {
                            Some(self.raw_bytes(path)?)
                        } else {
                            None
                        };
                        let bytes = crate::excel_edit::write(
                            original.as_deref(),
                            content,
                            MAX_BYTES as usize,
                        )?;
                        self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                    }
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
                    #[cfg(windows)]
                    {
                        let origin = if permissions.is_some() {
                            let guard = crate::agent_state::WindowsTextOrigin::open(
                                &self.root, &self.dir, &p,
                            )?;
                            ensure!(
                                a.get("mode").is_some() || guard.is_empty(),
                                "Existing file already has content; retry with explicit rewrite or append."
                            );
                            Some(guard)
                        } else {
                            None
                        };
                        let bytes = crate::docx_edit::create(content, MAX_BYTES as usize)?;
                        if let Some(guard) = origin {
                            guard.publish(&bytes, MAX_BYTES as usize)?;
                        } else {
                            self.replace_bytes_checked(
                                &p, &bytes, None, None, None, true, MAX_BYTES,
                            )?;
                        }
                    }
                    #[cfg(not(windows))]
                    {
                        let bytes = crate::docx_edit::create(content, MAX_BYTES as usize)?;
                        self.replace_bytes_with_permissions(&p, &bytes, permissions)?;
                    }
                    return Ok(format!("Successfully wrote to {path}"));
                }
                ensure!(
                    !documents::is_special(&ext) && file_view::image_mime(&ext, false).is_none(),
                    "unsupported structured format for write_file; original left unchanged"
                );
                let original = match self.dir.symlink_metadata(&p) {
                    Ok(m) => {
                        ensure!(
                            m.is_file() && !m.file_type().is_symlink(),
                            "not a regular file"
                        );
                        Some(m)
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    // Do not propagate unverified metadata. For rewrite, retain
                    // the old private-default path if the stat itself fails.
                    #[cfg(unix)]
                    Err(_) if mode == "rewrite" => None,
                    Err(e) => return Err(e.into()),
                };
                #[cfg(windows)]
                ensure!(
                    self.bound_os_user_path.is_none() || held.is_some() == original.is_some(),
                    "held text target existence changed"
                );
                #[cfg(windows)]
                if original.is_some() {
                    let origin = match held.take() {
                        Some(origin) => WindowsMutationOrigin::Held(origin),
                        None => WindowsMutationOrigin::Legacy(
                            crate::agent_state::WindowsTextOrigin::open(&self.root, &self.dir, &p)?,
                        ),
                    };
                    ensure!(
                        a.get("mode").is_some() || origin.is_empty(),
                        "Existing file already has content; retry with explicit rewrite or append."
                    );
                    ensure!(
                        !file_view::binary(&origin.sample(file_view::SAMPLE)?),
                        "Cannot write binary files directly. Use start_process with appropriate tools (Python, Node.js libraries, command-line utilities)."
                    );
                    let bytes = if mode == "append" {
                        let mut text = windows_mutation_text(&origin)?;
                        text.text.push_str(content);
                        text.into_bytes()?
                    } else {
                        content.as_bytes().to_vec()
                    };
                    origin.publish(&bytes, MAX_TEXT_BYTES as usize)?;
                    return Ok(format!("Successfully wrote to {path}"));
                }
                if original.is_some() {
                    ensure!(
                        !file_view::existing_binary(&self.dir, &p)?,
                        "Cannot write binary files directly. Use start_process with appropriate tools (Python, Node.js libraries, command-line utilities)."
                    );
                }
                let bytes = if mode == "append" && original.is_some() {
                    let mut text = self.raw_text(path)?;
                    text.text.push_str(content);
                    text.into_bytes()?
                } else {
                    content.as_bytes().to_vec()
                };
                #[cfg(unix)]
                self.replace_bytes_inner(&p, &bytes, None, original.as_ref(), MAX_TEXT_BYTES)?;
                #[cfg(windows)]
                self.replace_bytes_checked(&p, &bytes, None, None, None, true, MAX_TEXT_BYTES)?;
                Ok(format!("Successfully wrote to {path}"))
            }
            "create_directory" => {
                let path = a["path"].as_str().context("missing path")?;
                let p = self.relative(path)?;
                self.dir.create_dir_all(p)?;
                Ok(format!("Successfully created directory {path}"))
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
                    Ok(existing) => {
                        #[cfg(target_os = "linux")]
                        if from == to
                            && f == t
                            && self.identical_move_noop(from, &f, &existing, || {}).is_ok()
                        {
                            return Ok(format!("Successfully moved {from} to {to}"));
                        }
                        #[cfg(windows)]
                        if existing.is_file()
                            && !existing.file_type().is_symlink()
                            && let Ok(rename) = crate::agent_state::WindowsCaseRename::prepare(
                                &self.root, &self.dir, from, to, &f, &t,
                            )
                        {
                            rename.commit()?;
                            return Ok(format!("Successfully moved {from} to {to}"));
                        }
                        #[cfg(not(any(target_os = "linux", windows)))]
                        let _ = existing;
                        bail!("destination exists; preview does not overwrite");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
                if let Err(e) = self.dir.rename(&f, &self.dir, &t) {
                    #[cfg(target_os = "linux")]
                    if e.raw_os_error() == Some(libc::EXDEV) {
                        self.move_cross_device(&f, &t)?;
                    } else {
                        return Err(e.into());
                    }
                    #[cfg(not(target_os = "linux"))]
                    return Err(e.into());
                }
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
                    let range = a["range"]
                        .as_str()
                        .filter(|r| !r.is_empty())
                        .context("PDF editing requires range and operation array")?;
                    ensure!(
                        a["content"].is_array(),
                        "PDF editing requires operation array"
                    );
                    let out = a["options"]["outputPath"].as_str().unwrap_or(path);
                    let output = self.relative(out)?;
                    let result = self.write_tool(
                        "write_pdf",
                        &json!({"path":path,"outputPath":out,"content":a["content"],"options":a["options"]}),
                    )?;
                    return Ok(if output == p {
                        format!("Successfully updated range {range} in {path}")
                    } else {
                        // The input was not modified: describe the actual output.
                        result
                    });
                }
                if ext == "xlsx" {
                    let range = a["range"].as_str().context("XLSX editing requires range")?;
                    #[cfg(windows)]
                    {
                        let origin =
                            crate::agent_state::WindowsTextOrigin::open(&self.root, &self.dir, &p)?;
                        let bytes = crate::excel_edit::edit(
                            &origin.bytes(MAX_BYTES as usize)?,
                            range,
                            &a["content"],
                            MAX_BYTES as usize,
                        )?;
                        origin.publish(&bytes, MAX_BYTES as usize)?;
                    }
                    #[cfg(not(windows))]
                    {
                        let bytes = crate::excel_edit::edit(
                            &self.raw_bytes(path)?,
                            range,
                            &a["content"],
                            MAX_BYTES as usize,
                        )?;
                        self.replace_bytes_with_permissions(&p, &bytes, Some(m.permissions()))?;
                    }
                    return Ok(format!("Successfully updated range {range} in {path}"));
                }
                ensure!(
                    ext == "docx" || !documents::is_special(&ext),
                    "structured document editing is not yet supported; original document left unchanged"
                );
                if ext != "docx" {
                    validate_plain_edit_intent(a)?;
                }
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
                    #[cfg(windows)]
                    let count = {
                        let origin =
                            crate::agent_state::WindowsTextOrigin::open(&self.root, &self.dir, &p)?;
                        let (updated, count) = crate::docx_edit::edit(
                            &origin.bytes(MAX_BYTES as usize)?,
                            old,
                            new,
                            expect,
                            MAX_BYTES as usize,
                        )?;
                        origin.publish(&updated, MAX_BYTES as usize)?;
                        count
                    };
                    #[cfg(not(windows))]
                    let count = {
                        let (updated, count) = crate::docx_edit::edit(
                            &self.raw_bytes(path)?,
                            old,
                            new,
                            expect,
                            MAX_BYTES as usize,
                        )?;
                        self.replace_bytes_with_permissions(&p, &updated, Some(m.permissions()))?;
                        count
                    };
                    return Ok(format!("Successfully applied {count} edit(s) to {path}"));
                }
                #[cfg(windows)]
                {
                    let origin = match held.take() {
                        Some(origin) => WindowsMutationOrigin::Held(origin),
                        None => WindowsMutationOrigin::Legacy(
                            crate::agent_state::WindowsTextOrigin::open(&self.root, &self.dir, &p)?,
                        ),
                    };
                    let mut text = windows_mutation_text(&origin)?;
                    let (updated, preview) =
                        crate::edit::plan(&text.text, old, new, expect, MAX_TEXT_BYTES as usize)?;
                    text.text = updated;
                    origin.publish(&text.into_bytes()?, MAX_TEXT_BYTES as usize)?;
                    Ok(preview)
                }
                #[cfg(unix)]
                {
                    let mut text = self.raw_text(path)?;
                    let (updated, preview) =
                        crate::edit::plan(&text.text, old, new, expect, MAX_TEXT_BYTES as usize)?;
                    text.text = updated;
                    self.replace_text_bytes_with_permissions(
                        &p,
                        &text.into_bytes()?,
                        Some(m.permissions()),
                    )?;
                    Ok(preview)
                }
            }
            _ => bail!("unsupported write tool"),
        }
    }
    fn ui_metadata(&self, p: &Path, directory: bool, image: bool) -> Value {
        #[cfg(any(target_os = "linux", windows))]
        if let Some(bound) = &self.bound_os_user_path {
            if p == bound.relative {
                return json!({"fileName":bound.display.file_name().unwrap_or_default().to_string_lossy(),"filePath":bound.display.to_string_lossy(),"fileType":file_view::preview_type(&bound.display,directory,image)});
            }
        }
        let full = self.root.join(
            p.components()
                .filter(|c| !matches!(c, Component::CurDir))
                .collect::<PathBuf>(),
        );
        json!({"fileName":full.file_name().unwrap_or_default().to_string_lossy(),"filePath":full.to_string_lossy(),"fileType":file_view::preview_type(&full,directory,image)})
    }
    fn read_local(&self, a: &Value) -> Result<Value> {
        let allow_shrink = known_excel_shrink_arguments(
            a,
            &[
                "path", "isUrl", "offset", "length", "sheet", "range", "options", "origin",
            ],
        );
        let (value, _, prior, example) = self.read_local_typed(a, allow_shrink)?;
        let mut selected = select_excel_single(value, prior);
        if let Some(example) = example {
            apply_sheet_examples(&mut selected, &[(0, example)], false);
        }
        Ok(selected)
    }

    // Keep the effective dispatch extension private so a batch never
    // re-resolves the caller's alias or guesses its type from its spelling.
    fn read_local_typed(
        &self,
        a: &Value,
        allow_excel_shrink: bool,
    ) -> Result<(
        Value,
        String,
        Option<Value>,
        Option<crate::excel_read::SheetExample>,
    )> {
        self.read_local_with_file(a, allow_excel_shrink, None)
    }

    fn read_local_with_file(
        &self,
        a: &Value,
        allow_excel_shrink: bool,
        opened: Option<cap_std::fs::File>,
    ) -> Result<(
        Value,
        String,
        Option<Value>,
        Option<crate::excel_read::SheetExample>,
    )> {
        let path = a["path"].as_str().context("missing path")?;
        let p = self.relative(path)?;
        // Held callers supply only verified non-directory handles.
        let is_dir = opened.is_none() && self.dir.metadata(&p)?.is_dir();
        if let Some(value) = a.get("isUrl") {
            ensure!(value.is_boolean(), "isUrl must be boolean");
        }
        let ui = read_origin(a)?;
        // Directory and image results ignore pagination, as before. Reject
        // only nonnumeric values there; regular-file integer parsing remains
        // unchanged except that explicit null is no longer an omission.
        if let Some(value) = a.get("offset") {
            ensure!(value.is_number(), "offset must be integer");
        }
        if let Some(value) = a.get("length") {
            ensure!(value.is_number(), "length must be a non-negative integer");
        }
        if is_dir {
            let listing = file_view::list(&self.dir, &p, 2)?;
            let mut result = ok(if ui {
                listing
            } else {
                format!(
                    "This is a directory, not a file. Use the list_directory tool instead of read_file for directories.\n\n{listing}"
                )
            });
            if ui {
                result["structuredContent"] = self.ui_metadata(&p, true, false)
            }
            return Ok((result, file_view::extension(&p), None, None));
        }
        // Unix ordinary reads already canonicalize/open once. Keep that
        // capability-relative target and its held file for both format
        // selection and bytes. Native Windows reads already hold the checked file.
        let (resolved, held) = if opened.is_some() {
            (None, opened)
        } else if cfg!(unix) {
            let (target, file) = file_view::open_regular_target(&self.dir, &p)?;
            (Some(target), Some(file))
        } else {
            (None, None)
        };
        let dispatch = match resolved.as_deref() {
            Some(target) => file_view::ordinary_dispatch_path(&p, target),
            None => p.as_path(),
        };
        let ext = match resolved.as_deref() {
            Some(target) => file_view::ordinary_held_read_extension(&p, target),
            None if cfg!(target_os = "linux")
                && held.is_some()
                && self.bound_os_user_path.is_some() =>
            {
                file_view::ordinary_held_read_extension(&p, &p)
            }
            None => file_view::ordinary_read_extension(dispatch),
        };
        let read_bytes = |file, max| match file {
            Some(file) => file_view::bytes_open(file, max),
            None => file_view::bytes(&self.dir, &p, max),
        };
        if let Some(mime) = file_view::image_mime(&ext, ui) {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let bytes = read_bytes(held, 700000)?;
            let valid = match ext.as_str() {
                "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
                "jpg" | "jpeg" => bytes.starts_with(&[0xff, 0xd8]),
                "gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
                "webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
                "bmp" => bytes.starts_with(b"BM"),
                "svg" => std::str::from_utf8(&bytes).is_ok_and(|s| s.contains("<svg")),
                _ => false,
            };
            ensure!(valid, "image signature mismatch");
            let data = STANDARD.encode(&bytes);
            if ui {
                let mut info = self.ui_metadata(&p, false, true);
                info["mimeType"] = json!(mime);
                return Ok((
                    json!({"content":[{"type":"text","text":data}],"structuredContent":info}),
                    ext,
                    None,
                    None,
                ));
            }
            return Ok((
                json!({"content":[{"type":"text","text":format!("Image file: {path} ({mime})\n")},{"type":"image","data":data,"mimeType":mime}]}),
                ext,
                None,
                None,
            ));
        }
        let offset = match a.get("offset") {
            None => 0,
            Some(value) => value.as_i64().context("offset must be integer")?,
        };
        let length = match a.get("length") {
            None => self.config.read_limit(),
            Some(value) => value
                .as_u64()
                .context("length must be a non-negative integer")?,
        };
        let mut prior = None;
        let mut example = None;
        let mut result = if documents::is_special(&ext) {
            let mut args = a.clone();
            if matches!(ext.as_str(), "xlsx" | "xlsm") {
                args["length"] = json!(length);
                args["path"] = json!(self.root.join(&p).to_string_lossy());
            }
            let bytes = read_bytes(held, self.doc_read_limit)?;
            let doc_limit = self.doc_read_limit as usize;
            if ext == "pdf" {
                crate::pdf_worker::read_local_display_bounded(&bytes, &args, doc_limit)?
            } else if allow_excel_shrink && matches!(ext.as_str(), "xlsx" | "xlsm") {
                // Same bounded source/read arguments; only the Excel
                // display can carry an internal prior result.
                let read =
                    crate::excel_read::read_with_prior_bounded(&bytes, &args, true, doc_limit)?;
                prior = read.prior;
                example = read.example;
                read.value
            } else {
                documents::read_special_bounded(&ext, &bytes, &args, doc_limit)?
            }
        } else {
            let text = match held {
                Some(file) => {
                    file_view::text_read_held(&self.dir, dispatch, Some(file), offset, length)?
                }
                None => file_view::text_read(&self.dir, &p, offset, length)?,
            };
            ok(text)
        };
        if ui && !result["isError"].as_bool().unwrap_or(false) {
            let metadata = self.ui_metadata(&p, false, false);
            if let Some(value) = &mut prior {
                value["structuredContent"] = metadata.clone();
            }
            result["structuredContent"] = metadata;
        }
        Ok((result, ext, prior, example))
    }
    fn read_multi(&self, a: &Value) -> Result<Value> {
        self.read_multi_with(a, 10, |path, args, allow_shrink| {
            self.scope_for(Path::new(path), Access::Read)
                .and_then(|scope| match scope {
                    Some(scope) => scope.read_local_typed(args, allow_shrink),
                    None => self.read_local_typed(args, allow_shrink),
                })
        })
    }

    // Same batch accounting, retention/history semantics and exact prefix
    // ordering for legacy or individually resolved OS-user operands.
    fn read_multi_with(
        &self,
        a: &Value,
        max_files: usize,
        mut read_one: impl FnMut(
            &str,
            &Value,
            bool,
        ) -> Result<(
            Value,
            String,
            Option<Value>,
            Option<crate::excel_read::SheetExample>,
        )>,
    ) -> Result<Value> {
        let paths = a["paths"].as_array().context("paths must be an array")?;
        ensure!(paths.len() <= max_files, "preview limit {max_files} files");
        let _pdf_batch = crate::pdf_worker::enter_batch();
        let mut summary = vec![];
        let mut items = vec![];
        let mut size = JsonArraySize::new();
        let mut prior_extra = 0usize;
        // Only shrinking Excel items may need restoration, and only while
        // the current full result can still cross the 4096 history gate.
        let mut prior_items = Vec::new();
        let mut example_edits = Vec::new();
        let allow_shrink = known_excel_shrink_arguments(a, &["paths"]);
        let mut args = json!({"path":null,"length":self.config.read_limit()});
        for path in paths {
            let path = path.as_str().context("path must be string")?;
            args["path"] = Value::from(path);
            let result = read_one(path, &args, allow_shrink);
            let (mut result, ext, prior, example) = match result {
                Ok(v) => v,
                Err(e) => {
                    summary.push(format!("{path}: Error - {e:#}"));
                    continue;
                }
            };
            if result["isError"] == true {
                summary.push(format!(
                    "{path}: Error - {}",
                    result["content"][0]["text"]
                        .as_str()
                        .unwrap_or("read failed")
                ));
                continue;
            }
            let before = items.len();
            let mut file_items = std::mem::take(
                result
                    .get_mut("content")
                    .and_then(Value::as_array_mut)
                    .context("missing file result")?,
            );
            let header = format!("\n--- {path} contents: ---\n");
            if ext == "pdf"
                && file_items
                    .first()
                    .and_then(|v| v["text"].as_str())
                    .is_some_and(|s| s.starts_with("PDF file:"))
            {
                file_items.remove(0);
                let n = file_items
                    .iter()
                    .filter(|v| {
                        v["text"]
                            .as_str()
                            .is_some_and(|s| s.starts_with("<!-- Page: "))
                    })
                    .count();
                summary.push(format!("{path}: PDF file with {n} pages"));
                items.push(json!({"type":"text","text":header}));
                for mut v in file_items {
                    if let Some(t) = v["text"].as_str() {
                        if t.starts_with("<!-- Page: ") {
                            if let Some((_, text)) = t.split_once(" -->\n") {
                                v["text"] = json!(text)
                            }
                        }
                    }
                    items.push(v)
                }
            } else if let Some(img) = file_items.iter_mut().find(|v| v["type"] == "image") {
                summary.push(format!(
                    "{path}: {} (image)",
                    img["mimeType"]
                        .as_str()
                        .unwrap_or("application/octet-stream")
                ));
                items.push(json!({"type":"text","text":header}));
                items.push(img.take());
            } else {
                let text = file_items
                    .first()
                    .and_then(|v| v["text"].as_str())
                    .unwrap_or("");
                let mime = if matches!(ext.as_str(), "xlsx" | "xlsm" | "xls") {
                    "application/json"
                } else {
                    "text/plain"
                };
                summary.push(format!("{path}: {mime} (text)"));
                let mut item = json!({"type":"text","text":format!("{header}{text}")});
                if let Some(prior) = prior {
                    // Only the typed Excel success may carry a prior text
                    // block. Compare the exact compact serialized batch
                    // item including caller path/header, not raw lengths.
                    let old_text = prior["content"][0]["text"]
                        .as_str()
                        .context("missing prior Excel text result")?;
                    let old_item = json!({"type":"text","text":format!("{header}{old_text}")});
                    match (
                        serialized_value_size(&old_item),
                        serialized_value_size(&item),
                    ) {
                        (Ok(old), Ok(new)) if old >= new => {
                            prior_extra = prior_extra
                                .checked_add(old - new)
                                .context("JSON array size overflow")?;
                            if size.bytes <= EXCEL_HISTORY_OUTPUT_LIMIT {
                                prior_items.push((items.len(), old_item));
                            }
                        }
                        _ => item = old_item,
                    }
                }
                if let Some(mut example) = example {
                    if let Some(offset) = example.offset.checked_add(header.len()) {
                        example.offset = offset;
                        example_edits.push((items.len() + 1, example));
                    }
                }
                items.push(item);
            }
            for item in &items[before..] {
                size.append(item)?;
            }
            // Keep the prior stage37 prefix gate at exactly this point in
            // the loop, before looking at any later path. No shrink bypass.
            size.check(800000)?;
            size.check_with_prior_extra(800000, prior_extra)?;
            if size.bytes > EXCEL_HISTORY_OUTPUT_LIMIT {
                prior_items.clear();
            }
        }
        items.insert(0, json!({"type":"text","text":summary.join("\n")}));
        size.append(&items[0])?;
        size.check(850000)?;
        size.check_with_prior_extra(850000, prior_extra)?;
        let mut result = json!({"content":null});
        result["content"] = Value::Array(items);
        if !prior_items.is_empty() {
            let actual = serialized_value_size(&result)?;
            let prior = actual
                .checked_add(prior_extra)
                .context("JSON array size overflow")?;
            // The exact prior content cap already keeps both whole result
            // envelopes below relay retention. Restore on a history class
            // crossing, with the same array index plus inserted summary.
            if actual <= EXCEL_HISTORY_OUTPUT_LIMIT && prior > EXCEL_HISTORY_OUTPUT_LIMIT {
                let content = result["content"]
                    .as_array_mut()
                    .context("missing batch content")?;
                for (index, old) in prior_items {
                    content[index + 1] = old;
                }
            }
        }
        apply_sheet_examples(&mut result, &example_edits, true);
        Ok(result)
    }
    pub fn invoke(&self, name: &str, a: &Value) -> Value {
        if let Some(policy) = &self.policy {
            // Unconverted path-bearing tools continue using only the primary
            // capability. Reject selected secondary top-level paths up front
            // even when a format-specific branch would ignore one argument.
            let primary_only: &[&str] = match name {
                "write_pdf" => &["path", "outputPath"],
                "edit_block" => &["file_path"],
                "move_file" => &["source", "destination"],
                "create_directory" | "start_search" => &["path"],
                _ => &[],
            };
            for field in primary_only {
                if let Some(path) = a[*field].as_str() {
                    if policy
                        .select(Path::new(path), Access::Read)
                        .is_ok_and(|selected| selected.root_index() != 0)
                    {
                        return fail("secondary root unsupported for this operation");
                    }
                }
            }
            if matches!(name, "write_pdf" | "edit_block") {
                for field in ["basedir", "outputPath"] {
                    if let Some(path) = a["options"][field].as_str() {
                        if policy
                            .select(Path::new(path), Access::Read)
                            .is_ok_and(|selected| selected.root_index() != 0)
                        {
                            return fail("secondary root unsupported for this operation");
                        }
                    }
                }
            }
            let access = match name {
                "read_file" if !a["isUrl"].as_bool().unwrap_or(false) => Some(Access::Read),
                "list_directory" | "get_file_info" => Some(Access::Read),
                "write_file" => Some(Access::Write),
                _ => None,
            };
            if let Some(access) = access {
                if let Some(path) = a["path"].as_str() {
                    match self.scope_for(Path::new(path), access) {
                        Ok(Some(scope)) => return scope.invoke(name, a),
                        Ok(None) => {}
                        Err(e) => return fail(format!("{e:#}")),
                    }
                }
            }
        }
        if PROCESS_TOOLS.contains(&name) {
            return self.processes.invoke(name, a, self.config.read_limit());
        }
        if name == "read_multiple_files" {
            return self
                .read_multi(a)
                .unwrap_or_else(|e| fail(format!("{e:#}")));
        }
        if name == "read_file" && !a["isUrl"].as_bool().unwrap_or(false) {
            return self
                .read_local(a)
                .unwrap_or_else(|e| fail(format!("{e:#}")));
        }
        if name == "list_directory" {
            return (|| -> Result<Value> {
                let path = a["path"].as_str().context("missing path")?;
                let p = self.relative(path)?;
                let depth = match a.get("depth") {
                    None => 2,
                    Some(value) => value
                        .as_u64()
                        .context("depth must be a non-negative integer")?,
                };
                let ui = read_origin(a)?;
                let text = file_view::list(&self.dir, &p, depth)?;
                let mut result = ok(text);
                if ui {
                    result["structuredContent"] = self.ui_metadata(&p, true, false)
                }
                Ok(result)
            })()
            .unwrap_or_else(|e| fail(format!("{e:#}")));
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
        if name == "get_config" {
            return self
                .render_config()
                .unwrap_or_else(|e| fail(format!("{e:#}")));
        }
        match self.execute(name, a) {
            Ok(v) => {
                let mut result = ok(v);
                // The original widget uses structuredContent as the save-success
                // signal. Emit it only once a supported edit has succeeded;
                // never synthesize it on an error or an LLM-facing call.
                if name == "edit_block" && a["origin"].as_str() == Some("ui") {
                    if let Some(path) = a["file_path"].as_str() {
                        if let Ok(p) = self.relative(path) {
                            let ext = file_view::extension(&p);
                            if matches!(ext.as_str(), "docx" | "xlsx" | "pdf")
                                || !documents::is_special(&ext)
                            {
                                // For a separate PDF output, the widget must
                                // re-read the file that was actually edited.
                                let output = if ext == "pdf" {
                                    a["options"]["outputPath"]
                                        .as_str()
                                        .and_then(|out| self.relative(out).ok())
                                        .unwrap_or(p)
                                } else {
                                    p
                                };
                                result["structuredContent"] =
                                    self.ui_metadata(&output, false, false);
                            }
                        }
                    }
                }
                result
            }
            Err(e) => fail(format!("{e:#}")),
        }
    }
    fn write_tool_response(&self, name: &str, a: &Value, result: String) -> String {
        if name == "write_file" {
            write_response(
                a["path"].as_str().unwrap_or(""),
                a["mode"].as_str().unwrap_or("rewrite"),
                a["content"].as_str().unwrap_or(""),
                self.config.write_limit(),
            )
        } else {
            result
        }
    }
    fn execute(&self, name: &str, a: &Value) -> Result<String> {
        if WRITE_TOOLS.contains(&name) {
            let result = self.write_tool(name, a)?;
            return Ok(self.write_tool_response(name, a, result));
        }
        if name == "set_config_value" {
            let key = a["key"].as_str().context("missing config key")?;
            let value = a.get("value").context("missing config value")?;
            if self.policy.is_some() {
                let applied = self.config.update(key, value)?;
                let mut config =
                    self.config
                        .base(&self.root, self.allow_write, self.processes.is_allowed());
                self.add_policy_config(&mut config);
                return Ok(format!(
                    "Successfully set {key} to {}\n\nUpdated configuration:\n{}",
                    serde_json::to_string_pretty(&applied)?,
                    serde_json::to_string_pretty(&config)?
                ));
            }
            return self.config.set_response(
                key,
                value,
                &self.root,
                self.allow_write,
                self.processes.is_allowed(),
            );
        }
        let path = a["path"].as_str().context("missing path")?;
        match name {
            "read_file" => bail!("URL reads must be handled by the agent transport"),
            "get_file_info" => file_view::info(&self.dir, &self.relative(path)?),
            _ => bail!("tool not implemented in read-only preview"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_policy_runtime_held_capability_identity_refuses_alias() -> Result<()> {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let base = std::env::temp_dir().join(format!("aic-cap-identity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&base)?;
        let base = Cleanup(base.canonicalize()?);
        let first = base.0.join("first");
        let second = base.0.join("second");
        let state = base.0.join("state");
        let executable = base.0.join("executable");
        for path in [&first, &second, &executable] {
            std::fs::create_dir(path)?;
        }
        let store = Store::open_for_root(&state, &first)?;
        let first_cap = Dir::open_ambient_dir(&first, ambient_authority())?;
        let second_cap = Dir::open_ambient_dir(&second, ambient_authority())?;
        let state_cap = Dir::open_ambient_dir(&state, ambient_authority())?;
        let executable_cap = Dir::open_ambient_dir(&executable, ambient_authority())?;
        store.validate_policy_caps(&[(&first, &first_cap), (&second, &second_cap)], &executable)?;
        assert!(
            store
                .validate_policy_caps(&[(&first, &second_cap)], &executable)
                .is_err()
        );
        assert!(
            store
                .validate_policy_caps(&[(&first, &state_cap)], &executable)
                .is_err()
        );
        assert!(
            store
                .validate_policy_caps(&[(&state, &state_cap)], &executable)
                .is_err()
        );
        assert!(
            store
                .validate_policy_caps(&[(&executable, &executable_cap)], &executable)
                .is_err()
        );
        assert!(
            store
                .validate_policy_caps(&[(&first, &first_cap), (&first, &first_cap)], &executable)
                .is_err()
        );
        #[cfg(unix)]
        {
            let alias = base.0.join("alias");
            std::os::unix::fs::symlink(&first, &alias)?;
            assert!(
                store
                    .validate_policy_caps(&[(&alias, &first_cap)], &executable)
                    .is_err()
            );
        }
        Ok(())
    }
    #[test]
    fn plain_edit_intent_rejects_conflicting_and_malformed_fields() {
        for args in [
            json!({"expected_replacements": null}),
            json!({"range": null}),
            json!({"range": false}),
            json!({"range": 1}),
            json!({"range": []}),
            json!({"range": "A1", "content": null}),
            json!({"range": "A1", "content": false}),
            json!({"range": "A1", "content": 0}),
            json!({"range": "A1", "content": []}),
            json!({"range": "A1", "content": {}}),
            json!({"range": " ", "content": "x"}),
        ] {
            assert!(validate_plain_edit_intent(&args).is_err());
        }
        for args in [
            json!({}),
            json!({"expected_replacements": 1}),
            json!({"range": "A1"}),
            json!({"content": null}),
            json!({"range": "", "content": []}),
            json!({"range": "A1", "content": ""}),
            json!({"range": "", "content": ""}),
        ] {
            assert!(validate_plain_edit_intent(&args).is_ok());
        }
    }

    #[test]
    fn read_origin_is_strict_optional_enum() {
        assert!(!read_origin(&json!({})).unwrap());
        assert!(!read_origin(&json!({"origin":"llm"})).unwrap());
        assert!(read_origin(&json!({"origin":"ui"})).unwrap());
        for value in [Value::Null, json!(true), json!(1), json!("unknown")] {
            assert!(read_origin(&json!({"origin":value})).is_err());
        }
    }

    #[test]
    fn excel_single_shrink_preserves_exact_retention_and_history_classes() {
        for (target, use_new) in [
            (4095usize, true),
            (4096, true),
            (4097, false),
            (4098, false),
            (4099, true),
            (1024 * 1024, true),
            (1024 * 1024 + 1, false),
        ] {
            let seed = json!({"content":[{"type":"text","text":"中文 \"\\\n"}],
                              "structuredContent":{"fileName":"\u{1}.xlsx","filePath":"\u{1}.xlsx","fileType":"unsupported"}});
            let fixed = serialized_value_size(&seed).unwrap();
            let mut old = seed.clone();
            let mut new = seed;
            old["content"][0]["text"] = json!(format!("中文 \"\\\n{}", "x".repeat(target - fixed)));
            new["content"][0]["text"] =
                json!(format!("中文 \"\\\n{}", "x".repeat(target - fixed - 2)));
            assert_eq!(serialized_value_size(&old).unwrap(), target);
            assert_eq!(serialized_value_size(&new).unwrap(), target - 2);
            assert_eq!(
                serialized_value_size(&old).unwrap(),
                serde_json::to_vec(&old).unwrap().len()
            );
            assert_eq!(
                select_excel_single(new.clone(), Some(old.clone())),
                if use_new { new } else { old }
            );
        }
        assert!(known_excel_shrink_arguments(
            &json!({"path":"a","length":1}),
            &["path", "length"]
        ));
        assert!(!known_excel_shrink_arguments(
            &json!({"path":"a","view_range":"ignored"}),
            &["path", "length"]
        ));
        assert!(!known_excel_shrink_arguments(
            &json!({"paths":["a"],"offset":0}),
            &["paths"]
        ));
    }

    #[test]
    fn excel_batch_prior_extra_retains_exact_prefix_and_final_bounds() {
        let prior = json!({"type":"text","text":"中文 \"\\\n[[9007199254740992.0]]"});
        let smaller = json!({"type":"text","text":"中文 \"\\\n[[9007199254740992]]"});
        // A stage37 already-grown item is not subtracted from the old
        // display budget, even when another Excel item gets smaller.
        let grown = json!({"type":"text","text":"[[100000000000000000000]]"});
        let extra =
            serialized_value_size(&prior).unwrap() - serialized_value_size(&smaller).unwrap();
        assert_eq!(extra, 2);
        for limit in [800000usize, 850000] {
            for target in [limit - 1, limit, limit + 1] {
                let empty = json!({"type":"text","text":""});
                let fixed = serde_json::to_vec(&[prior.clone(), grown.clone(), empty])
                    .unwrap()
                    .len();
                let pad = json!({"type":"text","text":"x".repeat(target - fixed)});
                let mut actual = JsonArraySize::new();
                actual.append(&smaller).unwrap();
                actual.append(&grown).unwrap();
                actual.append(&pad).unwrap();
                assert_eq!(actual.bytes, target - extra);
                assert!(actual.check(limit).is_ok());
                assert_eq!(
                    actual.check_with_prior_extra(limit, extra).is_ok(),
                    target <= limit
                );
            }
        }
    }

    #[test]
    fn batch_preserves_mixed_items_and_stops_before_later_paths() -> Result<()> {
        let exec = Executor::new(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let image = json!({"type":"image","mimeType":"image/png","data":"AAAA"});
        let read = |path: &str, args: &Value, _: bool| {
            assert_eq!(args["path"], path);
            let value = match path {
                "missing" => bail!("not found"),
                "image" => json!({"content":[image]}),
                "text" => ok("hello"),
                "large" => ok("\"".repeat(400_000)),
                _ => panic!("read past aggregate limit"),
            };
            Ok((value, String::new(), None, None))
        };
        let paths = json!({"paths":["text","missing","image","text"]});
        let result = exec.read_multi_with(&paths, 10, read)?;
        let items = result["content"].as_array().unwrap();
        assert_eq!(items.len(), 5);
        assert_eq!(
            items[0]["text"].as_str().unwrap().lines().nth(1),
            Some("missing: Error - not found")
        );
        assert_eq!(items[1], items[4]);
        assert_eq!(items[3], image);
        let paths = json!({"paths":["large","never"]});
        let err = exec.read_multi_with(&paths, 10, read).unwrap_err();
        assert_eq!(
            err.to_string(),
            "aggregate file response exceeds preview limit"
        );
        Ok(())
    }

    #[test]
    fn batch_json_size_exact_escaped_and_boundaries() {
        let mixed = [
            json!({"type":"text","text":"PDF page: 中文 \"quotes\" \\ slash\n\r\t\u{0000}\u{001f}"}),
            json!({"type":"image","mimeType":"image/png","data":"iVBORw0KGgo="}),
            json!({"type":"text","text":"line 😀"}),
        ];
        let mut size = JsonArraySize::new();
        assert_eq!(
            size.bytes,
            serde_json::to_vec(&Vec::<Value>::new()).unwrap().len()
        );
        for (i, item) in mixed.iter().enumerate() {
            size.append(item).unwrap();
            assert_eq!(size.bytes, serde_json::to_vec(&mixed[..=i]).unwrap().len());
        }
        let summary = json!({"type":"text","text":"missing: Error - 中文\n"});
        size.append(&summary).unwrap();
        let mut final_items = mixed.to_vec();
        final_items.insert(0, summary);
        assert_eq!(size.bytes, serde_json::to_vec(&final_items).unwrap().len());

        for limit in [800000, 850000] {
            for target in [limit - 1, limit, limit + 1] {
                let mut size = JsonArraySize::new();
                let seed = json!({"type":"text","text":"中文\n\"\\"});
                let empty = json!({"type":"text","text":""});
                size.append(&seed).unwrap();
                let fixed = serde_json::to_vec(&[seed.clone(), empty]).unwrap().len();
                let pad = json!({"type":"text","text":"x".repeat(target - fixed)});
                size.append(&pad).unwrap();
                assert_eq!(size.bytes, target);
                assert_eq!(size.bytes, serde_json::to_vec(&[seed, pad]).unwrap().len());
                assert_eq!(size.check(limit).is_ok(), target <= limit);
                if target > limit {
                    assert_eq!(
                        size.check(limit).unwrap_err().to_string(),
                        "aggregate file response exceeds preview limit"
                    );
                }
            }
        }
    }

    #[test]
    fn blank_pdf_batch_json_is_never_smaller_at_either_limit() {
        // The actual read_multi strips the PDF page comment before the
        // same compact serializer counts each text block. A LF costs two
        // JSON bytes; the scope never changes a body larger than two
        // unescaped ASCII spaces or an empty body.
        for old_spaces in 0..=2 {
            let old_page = json!({"type":"text","text":" ".repeat(old_spaces)});
            let new_page = json!({"type":"text","text":"\n"});
            let growth = 2 - old_spaces;
            assert_eq!(
                serde_json::to_vec(&new_page).unwrap().len(),
                serde_json::to_vec(&old_page).unwrap().len() + growth
            );
            for target in [799_999usize, 800_000, 800_001] {
                let header =
                    json!({"type":"text","text":"\n--- /synthetic/blank.pdf contents: ---\n"});
                let empty_pad = json!({"type":"text","text":""});
                let fixed = serde_json::to_vec(&[header.clone(), old_page.clone(), empty_pad])
                    .unwrap()
                    .len();
                let pad = json!({"type":"text","text":"x".repeat(target - fixed)});
                for (page, delta) in [(&old_page, 0), (&new_page, growth)] {
                    let mut size = JsonArraySize::new();
                    for v in [&header, page, &pad] {
                        size.append(v).unwrap();
                    }
                    assert_eq!(size.bytes, target + delta);
                    assert_eq!(size.check(800_000).is_ok(), target + delta <= 800_000);
                }
            }
            // The per-file items fit the initial 800k gate. Only after
            // inserting the exact summary may the 850k gate reject.
            for target in [849_999usize, 850_000, 850_001] {
                let pad = json!({"type":"text","text":"x".repeat(700_000)});
                let empty_summary = json!({"type":"text","text":""});
                let fixed = serde_json::to_vec(&[old_page.clone(), pad.clone(), empty_summary])
                    .unwrap()
                    .len();
                let summary = json!({"type":"text","text":"s".repeat(target - fixed)});
                for (page, delta) in [(&old_page, 0), (&new_page, growth)] {
                    let mut size = JsonArraySize::new();
                    size.append(page).unwrap();
                    size.append(&pad).unwrap();
                    assert!(size.check(800_000).is_ok());
                    size.append(&summary).unwrap();
                    assert_eq!(size.bytes, target + delta);
                    assert_eq!(size.check(850_000).is_ok(), target + delta <= 850_000);
                }
            }
        }
        // Explicitly keep the prior three-space (and longer) controls
        // ineligible, since their old serialized body would shrink.
        assert!(
            serde_json::to_vec(&json!({"type":"text","text":"   "}))
                .unwrap()
                .len()
                > serde_json::to_vec(&json!({"type":"text","text":"\n"}))
                    .unwrap()
                    .len()
        );
    }

    #[test]
    fn ordinary_single_line_batch_json_growth_is_exact_and_nonshrinking() {
        // read_multi removes the page marker and serializes compact JSON.
        // Same old text, one literal space plus three escaped LF bytes.
        let old_page = json!({"type":"text","text":"Alpha"});
        let new_page = json!({"type":"text","text":"Alpha \n\n\n"});
        let growth = 7;
        assert_eq!(
            serde_json::to_vec(&new_page).unwrap().len(),
            serde_json::to_vec(&old_page).unwrap().len() + growth
        );
        for target in [799_992usize, 799_993, 799_994, 800_000, 800_001] {
            let header = json!({"type":"text","text":"\n--- /synthetic/one.pdf contents: ---\n"});
            let empty_pad = json!({"type":"text","text":""});
            let fixed = serde_json::to_vec(&[header.clone(), old_page.clone(), empty_pad])
                .unwrap()
                .len();
            let pad = json!({"type":"text","text":"x".repeat(target - fixed)});
            for (page, delta) in [(&old_page, 0), (&new_page, growth)] {
                let mut size = JsonArraySize::new();
                for v in [&header, page, &pad] {
                    size.append(v).unwrap();
                }
                assert_eq!(size.bytes, target + delta);
                assert_eq!(size.check(800_000).is_ok(), target + delta <= 800_000);
            }
        }
        for target in [849_992usize, 849_993, 849_994, 850_000, 850_001] {
            let pad = json!({"type":"text","text":"x".repeat(700_000)});
            let empty_summary = json!({"type":"text","text":""});
            let fixed = serde_json::to_vec(&[old_page.clone(), pad.clone(), empty_summary])
                .unwrap()
                .len();
            let summary = json!({"type":"text","text":"s".repeat(target - fixed)});
            for (page, delta) in [(&old_page, 0), (&new_page, growth)] {
                let mut size = JsonArraySize::new();
                size.append(page).unwrap();
                size.append(&pad).unwrap();
                assert!(size.check(800_000).is_ok());
                size.append(&summary).unwrap();
                assert_eq!(size.bytes, target + delta);
                assert_eq!(size.check(850_000).is_ok(), target + delta <= 850_000);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_absolute_path_keeps_existing_capability_boundary() {
        let root = std::env::temp_dir().join(format!("aic-absolute-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        std::fs::write(root.join("fixture.txt"), "SYNTHETIC").unwrap();
        let executor = Executor::new(&root).unwrap();
        let absolute = executor.root_path().join("fixture.txt");
        let relative = executor.invoke("read_file", &json!({"path":"fixture.txt"}));
        assert!(relative.get("isError").is_none());
        assert_eq!(
            executor.invoke("read_file", &json!({"path":absolute})),
            relative
        );
        let escape = json!({"path":root.join("../outside.txt")});
        assert_eq!(executor.invoke("read_file", &escape)["isError"], true);
        let denied = json!({"path":absolute,"mode":"rewrite","content":"denied"});
        assert_eq!(executor.invoke("write_file", &denied)["isError"], true);
        assert_eq!(
            std::fs::read(root.join("fixture.txt")).unwrap(),
            b"SYNTHETIC"
        );
    }

    #[cfg(windows)]
    #[test]
    fn ordinary_dos_absolute_translation_is_strictly_lexical() {
        let root = Path::new(r"\\?\C:\synthetic\Allowed");
        for path in [
            r"C:\synthetic\Allowed\file.txt",
            "C:/synthetic/Allowed/file.txt",
            r"C:\synthetic\Allowed",
            r"C:\synthetic\Allowed\",
        ] {
            let relative = ordinary_dos_relative(root, Path::new(path)).unwrap();
            let expected = if path.ends_with("file.txt") {
                Path::new("file.txt")
            } else {
                Path::new("")
            };
            assert_eq!(relative, expected, "{path}");
        }
        for path in [
            r"D:\synthetic\Allowed\file.txt",
            r"C:\synthetic\allowed\file.txt",
            r"C:\synthetic\Allowed-other\file.txt",
            r"C:\synthetic\Allowed\..\file.txt",
            r"C:\synthetic\Allowed\.\file.txt",
            r"C:\synthetic\Allowed\\file.txt",
            r"C:\synthetic\Allowed\file.txt.",
            r"C:\synthetic\Allowed\file.txt ",
            r"C:\synthetic\Allowed\file.txt:stream",
            r"C:\synthetic\Allowed\NUL.txt",
            r"C:\synthetic\Allowed\COM¹",
            r"C:\synthetic\Allowed\CONOUT$",
            r"C:synthetic\Allowed\file.txt",
            r"\synthetic\Allowed\file.txt",
            r"\\.\C:\synthetic\Allowed\file.txt",
            r"\\server\share\synthetic\Allowed\file.txt",
            r"\\?\C:\synthetic\Allowed\file.txt",
        ] {
            assert!(
                ordinary_dos_relative(root, Path::new(path)).is_none(),
                "{path}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identical_move_noop_keeps_authority_spelling_and_denials() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        let root = std::env::temp_dir().join(format!("aic-move-noop-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let root = &cleanup.0;
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("ordinary"), "same").unwrap();
        std::fs::write(root.join("nested/leaf"), "nested").unwrap();
        std::fs::write(root.join("other"), "other").unwrap();
        std::fs::write(root.join("linked"), "hard").unwrap();
        std::fs::hard_link(root.join("linked"), root.join("hard")).unwrap();
        symlink("nested", root.join("parent")).unwrap();
        symlink("ordinary", root.join("link")).unwrap();
        let read_only = Executor::new(root).unwrap();
        let args = json!({"source":"ordinary","destination":"ordinary"});
        assert_eq!(
            read_only.invoke("move_file", &args)["isError"],
            true,
            "identical move never bypasses write enablement"
        );
        let ex = Executor::new(root).unwrap().with_write(true);
        let before = std::fs::metadata(root.join("ordinary")).unwrap();
        let parent_before = std::fs::metadata(root).unwrap();
        assert_eq!(
            ex.invoke("move_file", &args)["content"][0]["text"],
            "Successfully moved ordinary to ordinary"
        );
        let after = std::fs::metadata(root.join("ordinary")).unwrap();
        let parent_after = std::fs::metadata(root).unwrap();
        let identity = |m: &std::fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.mode(),
                m.nlink(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        assert_eq!(identity(&before), identity(&after));
        assert_eq!(identity(&parent_before), identity(&parent_after));
        assert_eq!(std::fs::read(root.join("ordinary")).unwrap(), b"same");
        let absolute = ex.root_path().join("ordinary");
        assert_eq!(
            ex.invoke(
                "move_file",
                &json!({"source":absolute,"destination":absolute})
            )["content"][0]["text"],
            format!(
                "Successfully moved {} to {}",
                absolute.display(),
                absolute.display()
            )
        );
        for (source, destination) in [
            ("ordinary", "./ordinary"),
            ("./ordinary", "./ordinary"),
            ("nested//leaf", "nested//leaf"),
            ("nested/./leaf", "nested/./leaf"),
            ("parent/leaf", "parent/leaf"),
            ("link", "link"),
            ("nested", "nested"),
            ("hard", "hard"),
            ("hard", "linked"),
            ("ordinary", "other"),
        ] {
            let result = ex.invoke(
                "move_file",
                &json!({"source":source,"destination":destination}),
            );
            assert_eq!(result["isError"], true, "{source} -> {destination}");
            assert_eq!(
                result["content"][0]["text"],
                "destination exists; preview does not overwrite"
            );
        }
        // Unprivileged users must not get a success from the conservative
        // parent DAC proof when ordinary write authority is absent. Root
        // legitimately passes DAC; the real MCP fixture is non-root.
        if unsafe { libc::geteuid() } != 0 {
            let restrictive = root.join("nested");
            std::fs::set_permissions(&restrictive, std::fs::Permissions::from_mode(0o500)).unwrap();
            let result = ex.invoke(
                "move_file",
                &json!({"source":"nested/leaf","destination":"nested/leaf"}),
            );
            std::fs::set_permissions(&restrictive, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(result["isError"], true);
            assert_eq!(
                result["content"][0]["text"],
                "destination exists; preview does not overwrite"
            );
        }
        assert_eq!(std::fs::read(root.join("other")).unwrap(), b"other");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn identical_move_noop_fails_on_leaf_and_parent_rebinding() {
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("aic-move-noop-race-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let root = &cleanup.0;
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("ordinary"), "first").unwrap();
        std::fs::write(root.join("nested/leaf"), "nested").unwrap();
        let ex = Executor::new(root).unwrap().with_write(true);
        let original = ex.dir.symlink_metadata("ordinary").unwrap();
        let result = ex.identical_move_noop("ordinary", Path::new("ordinary"), &original, || {
            std::fs::rename(root.join("ordinary"), root.join("previous")).unwrap();
            std::fs::write(root.join("ordinary"), "replacement").unwrap();
        });
        assert!(result.is_err());
        assert_eq!(
            std::fs::read(root.join("ordinary")).unwrap(),
            b"replacement"
        );
        assert_eq!(std::fs::read(root.join("previous")).unwrap(), b"first");

        let original = ex.dir.symlink_metadata("nested/leaf").unwrap();
        let result =
            ex.identical_move_noop("nested/leaf", Path::new("nested/leaf"), &original, || {
                std::fs::rename(root.join("nested"), root.join("saved")).unwrap();
                symlink("saved", root.join("nested")).unwrap();
            });
        assert!(result.is_err());
        assert_eq!(std::fs::read(root.join("saved/leaf")).unwrap(), b"nested");
        assert_eq!(
            std::fs::read_link(root.join("nested")).unwrap(),
            Path::new("saved")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cross_device_move_publication_and_capture_races() {
        let root = std::env::temp_dir().join(format!("aic-move-race-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let root = &cleanup.0;
        let ex = Executor::new(root).unwrap().with_write(true);

        // Deterministic injection immediately before atomic publication:
        // no-clobber hard-link must fail, source and the raced target survive.
        std::fs::write(root.join("source"), "source").unwrap();
        let result = ex.move_cross_device_inner(
            Path::new("source"),
            Path::new("destination"),
            || std::fs::write(root.join("destination"), "raced target").unwrap(),
            || {},
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(root.join("source")).unwrap(), b"source");
        assert_eq!(
            std::fs::read(root.join("destination")).unwrap(),
            b"raced target"
        );
        std::fs::remove_file(root.join("destination")).unwrap();

        // Replace the source name after its final live-path identity check,
        // directly before the capture rename. The captured replacement must
        // not be deleted, and restoration cannot overwrite another name.
        let result = ex.move_cross_device_inner(
            Path::new("source"),
            Path::new("destination"),
            || {},
            || {
                std::fs::rename(root.join("source"), root.join("previous")).unwrap();
                std::fs::write(root.join("source"), "raced source").unwrap();
            },
        );
        assert!(result.unwrap_err().to_string().contains("source restored"));
        assert_eq!(std::fs::read(root.join("source")).unwrap(), b"raced source");
        assert_eq!(std::fs::read(root.join("previous")).unwrap(), b"source");
        assert_eq!(std::fs::read(root.join("destination")).unwrap(), b"source");
        std::fs::remove_file(root.join("destination")).unwrap();

        // Modify the published inode, rather than replacing its name: the
        // original publication snapshot must detect the write and keep source.
        let result = ex.move_cross_device_inner(
            Path::new("source"),
            Path::new("destination"),
            || {},
            || std::fs::write(root.join("destination"), "updated destination").unwrap(),
        );
        assert!(result.unwrap_err().to_string().contains("source restored"));
        assert_eq!(std::fs::read(root.join("source")).unwrap(), b"raced source");
        assert_eq!(
            std::fs::read(root.join("destination")).unwrap(),
            b"updated destination"
        );
        assert!(std::fs::read_dir(root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ai-commander-")
        }));
    }
    #[cfg(unix)]
    #[test]
    fn replacement_refuses_source_that_became_binary() {
        let root = std::env::temp_dir().join(format!("aic-binary-race-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let ex = Executor::new(&cleanup.0).unwrap().with_write(true);
        let file = cleanup.0.join("source.dat");
        std::fs::write(&file, b"text").unwrap();
        let original = ex.dir.symlink_metadata("source.dat").unwrap();
        assert!(!file_view::existing_binary(&ex.dir, Path::new("source.dat")).unwrap());
        // Same inode and mode, but the bytes change before publication.
        std::fs::write(&file, b"\0binary").unwrap();
        let result = ex.replace_bytes_inner(
            Path::new("source.dat"),
            b"new",
            None,
            Some(&original),
            MAX_TEXT_BYTES,
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Cannot write binary files")
        );
        assert_eq!(std::fs::read(&file).unwrap(), b"\0binary");
        assert_eq!(std::fs::read_dir(&cleanup.0).unwrap().count(), 1);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn new_image_publication_does_not_clobber_raced_entry() {
        let root = std::env::temp_dir().join(format!("aic-image-race-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let ex = Executor::new(&cleanup.0).unwrap().with_write(true);
        let dest = cleanup.0.join("new.png");
        // The parent has already validated the replacement bytes but another
        // entry was created after the initial absent-destination check.
        std::fs::write(&dest, b"raced destination").unwrap();
        let result = ex.replace_bytes_checked(
            Path::new("new.png"),
            b"already validated fixture",
            None,
            None,
            Some("png"),
            true,
            MAX_BYTES,
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"raced destination");
        assert_eq!(std::fs::read_dir(&cleanup.0).unwrap().count(), 1);
    }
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
    #[cfg(unix)]
    #[test]
    fn text_write_mode_retention_and_raced_source() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("aic-text-modes-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&base).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(base);
        let root = cleanup.0.join("allowed");
        std::fs::create_dir(&root).unwrap();
        let ex = Executor::new(&root).unwrap().with_write(true);
        let mode = |name: &str| {
            std::fs::metadata(root.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        for (name, write_mode, source_mode, expected) in [
            ("rewrite.txt", "rewrite", 0o640, "new"),
            ("append.txt", "append", 0o640, "oldnew"),
            ("special.txt", "rewrite", 0o4640, "new"),
            ("readonly.txt", "rewrite", 0o440, "new"),
        ] {
            let p = root.join(name);
            std::fs::write(&p, "old").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(source_mode)).unwrap();
            let r = ex.invoke(
                "write_file",
                &json!({"path":name,"mode":write_mode,"content":"new"}),
            );
            assert_ne!(r["isError"], true, "{r}");
            assert_eq!(std::fs::read_to_string(p).unwrap(), expected);
            assert_eq!(mode(name), source_mode & 0o777);
        }
        let r = ex.invoke(
            "write_file",
            &json!({"path":"new.txt","mode":"rewrite","content":"new"}),
        );
        assert_ne!(r["isError"], true, "{r}");
        assert_eq!(mode("new.txt"), 0o600);

        // The existing atomic replacement policy changes only the authorized
        // directory entry, never another name of the old inode.
        let outside = cleanup.0.join("outside.txt");
        std::fs::write(&outside, "sentinel").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::hard_link(&outside, root.join("hard.txt")).unwrap();
        let r = ex.invoke(
            "write_file",
            &json!({"path":"hard.txt","mode":"append","content":"new"}),
        );
        assert_ne!(r["isError"], true, "{r}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "sentinel");
        assert_eq!(
            std::fs::read_to_string(root.join("hard.txt")).unwrap(),
            "sentinelnew"
        );
        assert_eq!(mode("hard.txt"), 0o640);
        std::os::unix::fs::symlink(&outside, root.join("link.txt")).unwrap();
        let r = ex.invoke(
            "write_file",
            &json!({"path":"link.txt","mode":"rewrite","content":"bad"}),
        );
        assert_eq!(r["isError"], true, "{r}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "sentinel");

        // A stale metadata snapshot must not transfer permissions to another
        // pathname occupant or a concurrently chmod-ed file.
        let race = root.join("race.txt");
        std::fs::write(&race, "old").unwrap();
        std::fs::set_permissions(&race, std::fs::Permissions::from_mode(0o640)).unwrap();
        let stale = ex.dir.symlink_metadata("race.txt").unwrap();
        std::fs::rename(&race, root.join("previous.txt")).unwrap();
        std::fs::write(&race, "replacement").unwrap();
        std::fs::set_permissions(&race, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            ex.replace_bytes_inner(
                Path::new("race.txt"),
                b"bad",
                None,
                Some(&stale),
                MAX_TEXT_BYTES,
            )
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&race).unwrap(), "replacement");
        assert_eq!(mode("race.txt"), 0o600);
        let prior = root.join("previous.txt");
        let stale = ex.dir.symlink_metadata("previous.txt").unwrap();
        std::fs::set_permissions(&prior, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            ex.replace_bytes_inner(
                Path::new("previous.txt"),
                b"bad",
                None,
                Some(&stale),
                MAX_TEXT_BYTES,
            )
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&prior).unwrap(), "old");
        assert_eq!(mode("previous.txt"), 0o600);
        assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ai-commander-")
        }));
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires disposable standard-account native CI root"]
    fn native_text_acl_new_no_clobber() {
        let root =
            PathBuf::from(std::env::var_os("AIC_TEXT_ACL_PROBE_ROOT").expect("synthetic CI root"));
        assert!(std::env::var_os("GITHUB_ACTIONS").is_some());
        let ex = Executor::new(&root).unwrap();
        let dest = Path::new("no-clobber-existing.txt");
        std::fs::write(root.join(dest), b"stable").unwrap();
        assert!(
            ex.replace_bytes_checked(dest, b"never", None, None, None, true, MAX_TEXT_BYTES)
                .is_err()
        );
        assert_eq!(std::fs::read(root.join(dest)).unwrap(), b"stable");
        assert!(std::fs::read_dir(&root).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".ai-commander-")
        }));
        println!(
            "PASS actual native new-file publication refuses raced destination and cleans stage"
        );
    }

    #[test]
    fn large_text_file_supports_write_append_and_edit_above_one_mib() {
        let root = std::env::temp_dir().join(format!("aic-large-text-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let work = cleanup.0.join("work");
        std::fs::create_dir(&work).unwrap();

        #[cfg(windows)]
        let (ctx, ex) = {
            let protected = cleanup.0.join("protected");
            std::fs::create_dir(&protected).unwrap();
            let ctx =
                crate::os_user_path::OsUserPathContext::new(&work, &work, &[protected]).unwrap();
            let ex = Executor::for_os_user(ctx.cwd(), ctx.home(), false).unwrap();
            (ctx, ex)
        };
        #[cfg(not(windows))]
        let ex = Executor::new(&work).unwrap().with_write(true);

        let invoke = |name: &str, args: &Value| -> Value {
            #[cfg(windows)]
            {
                ex.invoke_held_os_user_file(&ctx, name, args)
            }
            #[cfg(not(windows))]
            {
                ex.invoke(name, args)
            }
        };

        // 1. Write a 1.5 MiB multi-line text file (exceeds old 1 MiB preview cap).
        let line = "x".repeat(99) + "\n";
        let mut initial = line.repeat(15_000);
        initial.push_str("TARGET_LINE_BEFORE\n");
        let write_res = invoke(
            "write_file",
            &json!({"path": "big.txt", "content": initial, "mode": "rewrite"}),
        );
        assert!(write_res["isError"] != true, "write_res={write_res}");

        // 2. Append another 600 KiB -> > 2.1 MiB total.
        let append_chunk = ("y".repeat(99) + "\n").repeat(6_000);
        let append_res = invoke(
            "write_file",
            &json!({"path": "big.txt", "content": append_chunk, "mode": "append"}),
        );
        assert!(append_res["isError"] != true, "append_res={append_res}");
        let len_after_append = std::fs::metadata(work.join("big.txt")).unwrap().len();
        assert!(len_after_append > 2_100_000);

        // 3. Edit block inside the 2.1 MiB text file.
        let edit_res = invoke(
            "edit_block",
            &json!({
                "file_path": "big.txt",
                "old_string": "TARGET_LINE_BEFORE",
                "new_string": "TARGET_LINE_AFTER"
            }),
        );
        assert!(edit_res["isError"] != true, "edit_res={edit_res}");
        let after = std::fs::read_to_string(work.join("big.txt")).unwrap();
        assert!(after.contains("TARGET_LINE_AFTER") && !after.contains("TARGET_LINE_BEFORE"));

        // 4. Files exceeding 10 MiB are still refused cleanly.
        let oversized = "z".repeat(MAX_TEXT_BYTES as usize + 1);
        let reject_res = invoke(
            "write_file",
            &json!({"path": "too_big.txt", "content": oversized, "mode": "rewrite"}),
        );
        assert_eq!(reject_res["isError"], true);
        assert!(!work.join("too_big.txt").exists());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn os_user_allowed_roots_enforces_narrowing_and_blocks_escape() {
        let root = std::env::temp_dir().join(format!("aic-allow-dir-{}", uuid::Uuid::new_v4()));
        let allowed_a = root.join("allowed-a");
        let allowed_b = root.join("allowed-b");
        let outside = root.join("outside");
        let protected = root.join("protected");
        for d in [&allowed_a, &allowed_b, &outside, &protected] {
            std::fs::create_dir_all(d).unwrap();
        }
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());

        std::fs::write(allowed_a.join("ok_a.txt"), "alpha-a").unwrap();
        std::fs::write(allowed_b.join("ok_b.txt"), "beta-b").unwrap();
        std::fs::write(outside.join("secret.txt"), "top-secret").unwrap();

        let ctx = crate::os_user_path::OsUserPathContext::new(&allowed_a, &root, &[protected])
            .unwrap()
            .with_allowed_roots(&[allowed_a.clone(), allowed_b.clone()])
            .unwrap();
        let ex = Executor::for_os_user(ctx.cwd(), ctx.home(), false).unwrap();

        // Reading inside either allowed root succeeds.
        let r_a = ex.invoke_held_os_user_file(&ctx, "read_file", &json!({"path": "ok_a.txt"}));
        assert!(r_a["isError"] != true, "r_a={r_a}");
        assert!(
            r_a["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("alpha-a")
        );
        let r_b = ex.invoke_held_os_user_file(
            &ctx,
            "read_file",
            &json!({"path": allowed_b.join("ok_b.txt").to_string_lossy()}),
        );
        assert!(r_b["isError"] != true, "r_b={r_b}");
        assert!(
            r_b["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("beta-b")
        );

        // Reading/writing/listing outside allowed roots (absolute or ../ escape) fails closed.
        for bad_path in [
            outside.join("secret.txt").to_string_lossy().into_owned(),
            "../outside/secret.txt".to_owned(),
            "~/outside/secret.txt".to_owned(),
        ] {
            let denied = ex.invoke_held_os_user_file(&ctx, "read_file", &json!({"path": bad_path}));
            assert_eq!(denied["isError"], true, "expected denial for {bad_path}");
            let msg = denied["content"][0]["text"].as_str().unwrap();
            assert!(
                msg.contains("--allow-dir"),
                "expected --allow-dir error for {bad_path}, got: {msg}"
            );
            assert!(!msg.contains("top-secret"));
        }
        let denied_write = ex.invoke_held_os_user_file(
            &ctx,
            "write_file",
            &json!({"path": "../outside/pwn.txt", "content": "nope", "mode": "rewrite"}),
        );
        assert_eq!(denied_write["isError"], true);
        assert!(!outside.join("pwn.txt").exists());
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn max_file_bytes_enables_large_content_search_above_one_mib() {
        let root = std::env::temp_dir().join(format!("aic-max-file-mb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());

        // 1.5 MiB log file with needle at the very end (exceeds default 1 MiB search cap).
        let mut content = "0123456789abcdef\n".repeat(95_000);
        content.push_str("UNIQUE_LARGE_FILE_NEEDLE_2026\n");
        assert!(content.len() > 1_500_000);
        std::fs::write(root.join("big.log"), &content).unwrap();

        let poll_matches = |ex: &Executor| -> u64 {
            let started = ex.invoke(
                "start_search",
                &json!({
                    "path": ".",
                    "pattern": "UNIQUE_LARGE_FILE_NEEDLE_2026",
                    "searchType": "content",
                    "literalSearch": true,
                    "timeout_ms": 5000
                }),
            );
            assert!(started["isError"] != true, "started={started}");
            let sid = started["structuredContent"]["sessionId"]
                .as_str()
                .unwrap()
                .to_owned();
            for _ in 0..50 {
                let more = ex.invoke("get_more_search_results", &json!({"sessionId": sid}));
                assert!(more["isError"] != true, "more={more}");
                if more["structuredContent"]["isComplete"] == json!(true) {
                    return more["structuredContent"]["totalMatches"]
                        .as_u64()
                        .unwrap_or(0);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            panic!("search did not complete in time");
        };

        // Default 1 MiB cap preserves parity behavior (skips >1 MiB file).
        let default_ex = Executor::new(&root).unwrap();
        assert_eq!(poll_matches(&default_ex), 0);

        // Opt-in 4 MiB cap finds the needle at the end of the 1.5 MiB file.
        let expanded_ex = Executor::new(&root)
            .unwrap()
            .with_max_file_bytes(4 * 1024 * 1024);
        assert_eq!(poll_matches(&expanded_ex), 1);
    }
}

#[cfg(any(target_os = "linux", windows))]
#[path = "os_user_file_kernel.rs"]
#[allow(dead_code)] // Dormant, no remote dispatch.
mod os_user_file_kernel;
#[cfg(any(target_os = "linux", windows))]
pub(crate) use os_user_file_kernel::{CheckedNativeCall, LocalOsUserKernel, OsUserKernel};
