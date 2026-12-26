// Frozen upstream local read/list/get_file_info view semantics, with bounded
// capability-relative file access. No external processes or ambient paths.
use anyhow::{Result, bail, ensure};
use cap_std::fs::{Dir, File, Metadata, OpenOptions};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
const META_SCAN: u64 = 10 * 1024 * 1024;
const PAGE_BYTES: usize = 128 * 1024;
pub(crate) const SAMPLE: usize = 515;
const MAX_ENTRIES: usize = 1000;
const MAX_COUNT: usize = 10000;
pub(crate) fn open_regular(dir: &Dir, p: &Path) -> Result<File> {
    Ok(open_regular_target(dir, p)?.1)
}

pub(crate) fn open_regular_target(dir: &Dir, p: &Path) -> Result<(PathBuf, File)> {
    // Resolve within the directory capability, then forbid a last-component
    // symlink race and blocking device/FIFO opens. An internal symlink may
    // resolve to an authorized regular file; an external target cannot.
    let actual = dir.canonicalize(p)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    ensure!(dir.metadata(&actual)?.is_file(), "requires a regular file");
    let f = dir.open_with(&actual, &opts)?;
    ensure!(f.metadata()?.is_file(), "requires a regular file");
    // Carry the capability-relative name used for this open with the held
    // file. A later dispatch must not resolve or reopen the caller's alias.
    Ok((actual, f))
}
pub(crate) fn bytes(dir: &Dir, p: &Path, max: u64) -> Result<Vec<u8>> {
    bytes_open(open_regular(dir, p)?, max)
}

pub(crate) fn bytes_open(f: File, max: u64) -> Result<Vec<u8>> {
    ensure!(f.metadata()?.len() <= max, "file exceeds bounded read size");
    let mut data = Vec::new();
    f.take(max + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= max, "file exceeds bounded read size");
    Ok(data)
}
pub(crate) fn extension(p: &Path) -> String {
    p.extension()
        .and_then(|v| v.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}
// Only ordinary file type dispatch is reconciled here. Document alias
// parsing/payload semantics are not changed by this read-only correction.
pub(crate) fn ordinary_dispatch_path<'a>(requested: &'a Path, target: &'a Path) -> &'a Path {
    if !cfg!(unix) || requested == target {
        return requested;
    }
    let document = |ext: &str| matches!(ext, "pdf" | "docx" | "xlsx" | "xls" | "xlsm");
    if document(&extension(requested)) || document(&extension(target)) {
        requested
    } else {
        target
    }
}

pub(crate) fn image_mime(ext: &str, ui: bool) -> Option<&'static str> {
    match ext {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "bmp" => Some("image/bmp"),
        "svg" if ui => Some("image/svg+xml"),
        _ => None,
    }
}
// The frozen image handler uses a case-insensitive suffix match. A file
// named exactly ".png" (or another supported image suffix) is therefore
// treated as an image even though Path::extension reports no extension.
// Restrict this to ordinary read/info dispatch; write/edit/document/search
// callers keep the existing extension semantics.
pub(crate) fn ordinary_read_extension(p: &Path) -> String {
    let ext = extension(p);
    if !ext.is_empty() {
        return ext;
    }
    let Some(suffix) = p
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix('.'))
    else {
        return ext;
    };
    let suffix = suffix.to_ascii_lowercase();
    if image_mime(&suffix, true).is_some() {
        suffix
    } else {
        ext
    }
}
// Hidden document basenames need suffix dispatch only for direct regular
// Linux files. The caller supplies the capability-relative target from
// open_regular_target; aliases retain their prior format selection.
pub(crate) fn direct_hidden_document_extension(
    requested: &Path,
    target: &Path,
) -> Option<&'static str> {
    if !cfg!(target_os = "linux") || requested != target {
        return None;
    }
    let suffix = requested.file_name()?.to_str()?.strip_prefix('.')?;
    ["docx", "xlsx", "xlsm", "pdf"]
        .into_iter()
        .find(|ext| suffix.eq_ignore_ascii_case(ext))
}

pub(crate) fn ordinary_held_read_extension(requested: &Path, target: &Path) -> String {
    direct_hidden_document_extension(requested, target)
        .map(str::to_owned)
        .unwrap_or_else(|| ordinary_read_extension(ordinary_dispatch_path(requested, target)))
}

fn sample(f: &mut File) -> Result<Vec<u8>> {
    let mut b = vec![];
    f.seek(SeekFrom::Start(0))?;
    f.take(SAMPLE as u64).read_to_end(&mut b)?;
    Ok(b)
}
// Similar bounded signature/control-byte/UTF8 detection to the upstream's
// isbinaryfile dependency. The rare protobuf heuristic is intentionally not
// used as a proof of binary format.
pub(crate) fn binary(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    for bom in [
        &[0xef, 0xbb, 0xbf][..],
        &[0, 0, 0xfe, 0xff],
        &[0xff, 0xfe],
        &[0xfe, 0xff],
        &[0x84, 0x31, 0x95, 0x33],
    ] {
        if buf.starts_with(bom) {
            return false;
        }
    }
    if buf.starts_with(b"%PDF-") {
        return true;
    }
    let scan = buf.len().min(512);
    let mut i = 0;
    let mut suspect = 0;
    while i < scan {
        let b = buf[i];
        if b == 0 {
            return true;
        }
        if (7..=14).contains(&b) || (32..=127).contains(&b) {
            i += 1;
            continue;
        }
        let width = if (0xc0..=0xdf).contains(&b) {
            2
        } else if (0xe0..=0xef).contains(&b) {
            3
        } else if (0xf0..=0xf7).contains(&b) {
            4
        } else {
            1
        };
        if width > 1
            && i + width <= buf.len()
            && buf[i + 1..i + width]
                .iter()
                .all(|x| (0x80..=0xbf).contains(x))
        {
            i += width;
            continue;
        }
        suspect += 1;
        i += 1;
    }
    suspect * 100 > scan * 10
}
// Existing text writes use the same bounded binary classifier as reads.
// Open the named leaf without following a last-component symlink and
// reject non-regular files before looking at its contents.
pub(crate) fn existing_binary(dir: &Dir, p: &Path) -> Result<bool> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let mut file = dir.open_with(p, &opts)?;
    ensure!(file.metadata()?.is_file(), "requires a regular file");
    Ok(binary(&sample(&mut file)?))
}

// The existing image target must not actually be another binary/text format.
// Signature check uses the same bounded, no-follow read as text detection;
// full validation of the supplied replacement runs in the isolated worker.
pub(crate) fn existing_image_signature(dir: &Dir, p: &Path, ext: &str) -> Result<bool> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let mut file = dir.open_with(p, &opts)?;
    ensure!(file.metadata()?.is_file(), "requires a regular file");
    let bytes = sample(&mut file)?;
    Ok(match ext {
        "png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "jpg" | "jpeg" => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        "webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        "bmp" => bytes.starts_with(b"BM"),
        "gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        _ => false,
    })
}

#[derive(Clone, Copy)]
enum Encoding {
    Utf8,
    Utf16Le,
}
fn encoding(s: &[u8]) -> Encoding {
    if s.starts_with(&[0xff, 0xfe]) {
        Encoding::Utf16Le
    } else {
        Encoding::Utf8
    }
}
fn decode(bytes: &[u8], enc: Encoding, initial: bool) -> Cow<'_, str> {
    match enc {
        Encoding::Utf8 => String::from_utf8_lossy(bytes),
        Encoding::Utf16Le => {
            let bytes = if initial && bytes.starts_with(&[0xff, 0xfe]) {
                &bytes[2..]
            } else {
                bytes
            };
            let units = bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect::<Vec<_>>();
            Cow::Owned(String::from_utf16_lossy(&units))
        }
    }
}
struct Lines<'a> {
    rest: &'a str,
}
impl<'a> Lines<'a> {
    fn new(s: &'a str) -> Self {
        Self { rest: s }
    }
}
impl<'a> Iterator for Lines<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let s = self.rest;
        if let Some(i) = s.bytes().position(|b| b == b'\n' || b == b'\r') {
            let width = if s.as_bytes()[i] == b'\r' && s.as_bytes().get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            self.rest = &s[i + width..];
            Some(&s[..i])
        } else {
            self.rest = "";
            Some(s)
        }
    }
}
// For an already decoded bounded scan without a reported total, find the
// exact last N Lines without walking all preceding lines. A terminal line
// break ends the last line; CRLF is one break, and lone CR is one break.
fn tail_window(scan: &str, requested: usize) -> (&str, usize) {
    if requested == 0 || scan.is_empty() {
        return ("", 0);
    }
    let bytes = scan.as_bytes();
    let mut before = bytes.len();
    if bytes[before - 1] == b'\n' {
        before -= 1;
        if before != 0 && bytes[before - 1] == b'\r' {
            before -= 1;
        }
    } else if bytes[before - 1] == b'\r' {
        before -= 1;
    }
    let mut count = 1;
    while let Some(i) = bytes[..before]
        .iter()
        .rposition(|b| *b == b'\r' || *b == b'\n')
    {
        if count == requested {
            return (&scan[i + 1..], count);
        }
        count += 1;
        before = if bytes[i] == b'\n' && i != 0 && bytes[i - 1] == b'\r' {
            i - 1
        } else {
            i
        };
    }
    (scan, count)
}

// Only ASCII CR/LF determine line boundaries. Lossy decoding cannot introduce
// either character, and UTF-16LE discards the same initial BOM and odd tail.
// The last unit never starts another line: a terminal break ends the last line.
fn raw_line_count(bytes: &[u8], enc: Encoding) -> usize {
    match enc {
        Encoding::Utf8 => {
            if bytes.is_empty() {
                return 0;
            }
            1 + bytes
                .windows(2)
                .filter(|w| w[0] == b'\n' || (w[0] == b'\r' && w[1] != b'\n'))
                .count()
        }
        Encoding::Utf16Le => {
            let b = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
            let mut it = b.chunks_exact(2).map(|w| u16::from_le_bytes([w[0], w[1]]));
            let Some(mut prev) = it.next() else {
                return 0;
            };
            let mut n = 1;
            for unit in it {
                n += usize::from(prev == 10 || (prev == 13 && unit != 10));
                prev = unit;
            }
            n
        }
    }
}
fn total_lines(f: &mut File, size: u64, enc: Encoding) -> Result<Option<usize>> {
    if size >= META_SCAN {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(0))?;
    let mut b = Vec::new();
    f.take(META_SCAN + 1).read_to_end(&mut b)?;
    ensure!(
        b.len() as u64 <= META_SCAN,
        "file grew past line-count bound"
    );
    Ok(Some(raw_line_count(&b, enc)))
}
// For large files only, the existing presentation has no line total.
// Prove a small page from a strict, complete head or suffix window. If
// decoding, line boundaries, or the requested range are ambiguous, retain
// the full legacy bounded scan (including its error precedence).
const FAST_TEXT_WINDOW: u64 = 8 * 1024;
const FAST_TEXT_LINES: u64 = 256;

// Skip a speculative read for deep pages, or when the requested number
// of lines cannot justify a tiny probe. The legacy scan remains unchanged.
fn fast_text_page_eligible(size: u64, offset: i64, length: u64) -> bool {
    size >= META_SCAN
        && if offset < 0 {
            offset.unsigned_abs() <= FAST_TEXT_LINES
        } else {
            length != 0 && (offset as u64).saturating_add(length) <= FAST_TEXT_LINES
        }
}

fn proven_large_text_page(bytes: &[u8], enc: Encoding, offset: i64, length: u64) -> Option<String> {
    let initial = offset >= 0;
    let decoded = match enc {
        Encoding::Utf8 => Cow::Borrowed(std::str::from_utf8(bytes).ok()?),
        Encoding::Utf16Le => {
            let bytes = if initial {
                bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes)
            } else {
                bytes
            };
            // A trailing odd byte at EOF was already ignored by decode().
            // For the head the caller always reads an even-length window.
            let units: Vec<_> = bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect();
            Cow::Owned(String::from_utf16(&units).ok()?)
        }
    };
    let scan = decoded.as_ref();
    let (scan, first, wanted) = if initial {
        if length == 0 {
            return None;
        }
        let first = usize::try_from(offset).ok()?;
        let wanted = usize::try_from(length).ok()?;
        if first.checked_add(wanted)? > MAX_COUNT {
            return None;
        }
        // Never accept an unterminated line at the probe boundary.
        let end = scan.rfind(['\r', '\n'])?;
        (&scan[..=end], first, wanted)
    } else {
        // The suffix starts later than the original ten-MiB window.
        // Discard the first possibly partial line, even if the suffix
        // begins on a real line boundary. Enough remaining complete
        // lines (including the actual EOF) proves the same tail.
        let i = scan.bytes().position(|b| b == b'\r' || b == b'\n')?;
        let width = if scan.as_bytes()[i] == b'\r' && scan.as_bytes().get(i + 1) == Some(&b'\n') {
            2
        } else {
            1
        };
        let wanted = usize::try_from(offset.unsigned_abs()).ok()?;
        let (tail, count) = tail_window(&scan[i + width..], wanted);
        if count != wanted {
            return None;
        }
        (tail, 0, wanted)
    };
    let mut body = String::new();
    let mut n = 0;
    for line in Lines::new(scan).skip(first).take(wanted) {
        if body.len() + line.len() + usize::from(n > 0) > PAGE_BYTES {
            return None;
        }
        if n > 0 {
            body.push('\n');
        }
        body.push_str(line);
        n += 1;
    }
    if n != wanted {
        return None;
    }
    let status = if offset < 0 {
        format!("[Reading last {n} lines]")
    } else if offset == 0 {
        format!("[Reading {n} lines from start]")
    } else {
        format!("[Reading {n} lines from line {offset}]")
    };
    Some(format!("{status}\n\n{body}"))
}

// Keep probe stack storage and decode work out of the legacy scan's
// function body and do not perturb its large-buffer allocation on failure.
#[inline(never)]
fn try_large_text_page(
    f: &mut File,
    size: u64,
    enc: Encoding,
    offset: i64,
    length: u64,
) -> Result<Option<String>> {
    debug_assert!(fast_text_page_eligible(size, offset, length));
    let mut start = if offset < 0 {
        size - FAST_TEXT_WINDOW
    } else {
        0
    };
    if matches!(enc, Encoding::Utf16Le) && start % 2 != 0 {
        start += 1;
    }
    let count = if offset < 0 {
        size - start
    } else {
        FAST_TEXT_WINDOW
    };
    // A speculative probe error must not replace the legacy scan's error.
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Ok(None);
    }
    let mut bytes = [0u8; FAST_TEXT_WINDOW as usize];
    let wanted = count as usize;
    let mut read = 0;
    while read < wanted {
        match f.read(&mut bytes[read..wanted]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(None),
        }
    }
    ensure!(
        f.metadata()?.len() == size,
        "file size changed during bounded read; read again explicitly"
    );
    if read != wanted {
        return Ok(None);
    }
    Ok(proven_large_text_page(
        &bytes[..wanted],
        enc,
        offset,
        length,
    ))
}

pub(crate) fn text_read(dir: &Dir, p: &Path, offset: i64, length: u64) -> Result<String> {
    text_read_held(dir, p, None, offset, length)
}

pub(crate) fn text_read_held(
    dir: &Dir,
    p: &Path,
    held: Option<File>,
    offset: i64,
    length: u64,
) -> Result<String> {
    ensure!(
        length <= 10000 && offset.unsigned_abs() <= usize::MAX as u64,
        "text pagination argument exceeds bound"
    );
    if offset < 0 {
        ensure!(offset.unsigned_abs() <= 10000, "tail line limit is 10000")
    }
    let mut f = match held {
        Some(file) => file,
        None => open_regular(dir, p)?,
    };
    let size = f.metadata()?.len();
    let s = sample(&mut f)?;
    if binary(&s) {
        let filename = p.file_name().unwrap_or_default().to_string_lossy();
        return Ok(format!(
            "Cannot read binary file as text: {filename}\n\nUse start_process + interact_with_process to analyze binary files with appropriate tools (Node.js or Python libraries, command-line utilities, etc.).\n\nThe read_file tool only handles text files, images, and Excel files."
        ));
    }
    let enc = encoding(&s);
    if fast_text_page_eligible(size, offset, length) {
        if let Some(page) = try_large_text_page(&mut f, size, enc, offset, length)? {
            return Ok(page);
        }
    }
    let mut start = if offset < 0 {
        size.saturating_sub(META_SCAN)
    } else {
        0
    };
    if matches!(enc, Encoding::Utf16Le) && start % 2 != 0 {
        start += 1
    }
    f.seek(SeekFrom::Start(start))?;
    let mut buf = vec![];
    (&mut f).take(META_SCAN).read_to_end(&mut buf)?;
    ensure!(
        f.metadata()?.len() == size,
        "file size changed during bounded read; read again explicitly"
    );
    let complete = size <= META_SCAN && start == 0 && (buf.len() as u64) == size;
    let decoded = decode(&buf, enc, start == 0);
    let mut scan = decoded.as_ref();
    if start > 0 {
        let Some(i) = scan.bytes().position(|b| b == b'\r' || b == b'\n') else {
            bail!("tail scan limit reached before a complete line")
        };
        let width = if scan.as_bytes()[i] == b'\r' && scan.as_bytes().get(i + 1) == Some(&b'\n') {
            2
        } else {
            1
        };
        scan = &scan[i + width..];
    }
    if offset >= 0 && !complete && !scan.ends_with(['\r', '\n']) {
        scan = scan.rfind(['\r', '\n']).map_or("", |i| &scan[..=i]);
    }
    let total = if complete && size < META_SCAN {
        Some(Lines::new(scan).count())
    } else {
        None
    };
    let (scan, first, limit) = if offset < 0 {
        let requested = offset.unsigned_abs() as usize;
        if let Some(count) = total {
            (scan, count.saturating_sub(requested), requested.min(count))
        } else {
            let (tail, count) = tail_window(scan, requested);
            ensure!(
                start == 0 || count >= requested,
                "tail scan limit reached before requested lines"
            );
            (tail, 0, count)
        }
    } else {
        let first = offset as usize;
        (scan, first, length as usize)
    };
    // Preserve the range error before checking response size, even for a
    // truncated scan. Only the selected, bounded number of line slices is
    // retained; no full scan clone or second count is needed without a total.
    let selected: Vec<_> = Lines::new(scan).skip(first).take(limit).collect();
    let n = selected.len();
    ensure!(
        offset < 0 || complete || length == 0 || n == length as usize,
        "text scan limit reached before requested range"
    );
    let mut text = String::new();
    for (i, line) in selected.into_iter().enumerate() {
        ensure!(
            text.len() + line.len() + usize::from(i > 0) <= PAGE_BYTES,
            "text page exceeds response limit; request fewer lines"
        );
        if i > 0 {
            text.push('\n')
        }
        text.push_str(line)
    }
    let status = if offset < 0 {
        if let Some(total) = total {
            format!("[Reading last {n} lines (total: {total} lines)]")
        } else {
            format!("[Reading last {n} lines]")
        }
    } else {
        let pos = if offset == 0 {
            "start".to_owned()
        } else {
            format!("line {offset}")
        };
        if let Some(total) = total {
            format!(
                "[Reading {n} lines from {pos} (total: {total} lines, {} remaining)]",
                total.saturating_sub((offset as usize).saturating_add(n))
            )
        } else {
            format!("[Reading {n} lines from {pos}]")
        }
    };
    Ok(format!("{status}\n\n{text}"))
}
// Match Node 22.12 fs.Stats: conversion of the two timespec fields to
// f64 milliseconds, then Math.round (half toward positive infinity).
#[cfg(any(target_os = "linux", windows))]
fn node_date_stamp(t: chrono::DateTime<chrono::Utc>) -> String {
    let ms = t.timestamp() as f64 * 1000.0 + t.timestamp_subsec_nanos() as f64 / 1_000_000.0;
    let floor = ms.floor();
    let rounded = if ms - floor >= 0.5 {
        floor + 1.0
    } else {
        floor
    };
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(rounded as i64)
        .map(|date| json!(date.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).to_string())
        .unwrap_or("null".into())
}
fn stamp(t: std::io::Result<cap_std::time::SystemTime>) -> String {
    t.ok()
        .map(|x| {
            let date = chrono::DateTime::<chrono::Utc>::from(x.into_std());
            #[cfg(target_os = "linux")]
            {
                node_date_stamp(date)
            }
            #[cfg(windows)]
            if (0..=i64::from(u32::MAX)).contains(&date.timestamp()) {
                return node_date_stamp(date);
            }
            #[cfg(not(target_os = "linux"))]
            {
                json!(date.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).to_string()
            }
        })
        .unwrap_or("null".into())
}
fn created(m: &Metadata) -> String {
    if let Ok(t) = m.created() {
        return stamp(Ok(t));
    }
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        if let Some(t) = chrono::DateTime::<chrono::Utc>::from_timestamp(
            m.ctime(),
            m.ctime_nsec().clamp(0, 999999999) as u32,
        ) {
            return json!(t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)).to_string();
        }
    }
    "null".into()
}
// Only this new hidden-document metadata case needs direct-target evidence.
// Keep initial metadata (including access time) and reuse the held file.
// If opening fails, retain the old ordinary metadata fallback, without
// a second attempt. A detected retarget must fail closed.
fn hidden_document_info_source(
    dir: &Dir,
    p: &Path,
    initial: &Metadata,
) -> Result<Option<(String, Result<File>)>> {
    #[cfg(target_os = "linux")]
    {
        use cap_std::fs::MetadataExt;
        if initial.is_file() && direct_hidden_document_extension(p, p).is_some() {
            return Ok(Some(match open_regular_target(dir, p) {
                Ok((target, file)) => {
                    let actual = file.metadata()?;
                    ensure!(
                        initial.dev() == actual.dev() && initial.ino() == actual.ino(),
                        "hidden document info target changed"
                    );
                    let ext = direct_hidden_document_extension(p, &target)
                        .map(str::to_owned)
                        .unwrap_or_else(|| ordinary_read_extension(p));
                    (ext, Ok(file))
                }
                Err(error) => {
                    if let Ok(current) = dir.symlink_metadata(p) {
                        ensure!(
                            current.is_file()
                                && current.dev() == initial.dev()
                                && current.ino() == initial.ino(),
                            "hidden document info target changed"
                        );
                    }
                    (ordinary_read_extension(p), Err(error))
                }
            }));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (dir, p, initial);
    Ok(None)
}

pub(crate) fn info(dir: &Dir, p: &Path) -> Result<String> {
    // For ordinary non-link leaves, retain the existing metadata-only
    // path (including image/directory info). Follow an internal link only
    // using the directory capability; bind regular-file metadata to its
    // held target before classifying or sampling the target.
    #[cfg(unix)]
    let (mut m, linked) = {
        let m = dir.symlink_metadata(p)?;
        if m.file_type().is_symlink() {
            (dir.metadata(p)?, true)
        } else {
            (m, false)
        }
    };
    #[cfg(not(unix))]
    let (mut m, linked) = (dir.metadata(p)?, false);
    let (ext, mut held) = if linked && m.is_file() {
        let (target, file) = open_regular_target(dir, p)?;
        m = file.metadata()?;
        (
            ordinary_read_extension(ordinary_dispatch_path(p, &target)),
            Some(Ok(file)),
        )
    } else if let Some((ext, file)) = hidden_document_info_source(dir, p, &m)? {
        (ext, Some(file))
    } else {
        (ordinary_read_extension(p), None)
    };
    let mut source = || match held.take() {
        Some(result) => result,
        None => open_regular(dir, p),
    };
    let mut extra = String::new();
    let kind = if m.is_dir() {
        "directory"
    } else if !m.is_file() {
        "text"
    } else if ext == "docx" {
        // Frozen public get_file_info does not forward DOCX-specific
        // metadata from its internal handler. Retain the bounded read,
        // worker invocation and fallback; emit only the legacy fields.
        let _ = source()
            .and_then(|f| bytes_open(f, 1024 * 1024))
            .and_then(|b| crate::pdf_worker::docx_metadata(&b))
            .unwrap_or(json!({"isDocx":true}));
        "docx"
    } else if ext == "pdf" {
        let meta = source()
            .and_then(|f| bytes_open(f, 1024 * 1024))
            .and_then(|b| crate::pdf_worker::metadata(&b))
            .unwrap_or(json!({"isPdf":true}));
        extra += "\nisPdf: true\ntotalPages: ";
        extra += &meta
            .get("totalPages")
            .map(Value::to_string)
            .unwrap_or("undefined".into());
        // The frozen public PDF adapter does not forward embedded /Info
        // title/author. The bounded Metadata worker retains both fields.
        "binary"
    } else if matches!(ext.as_str(), "xlsx" | "xlsm" | "xls") {
        let sheets = if ext == "xls" {
            Err(anyhow::anyhow!(
                "binary XLS workbook metadata is not supported by the original ExcelJS reader"
            ))
        } else {
            source()
                .and_then(|f| bytes_open(f, 1024 * 1024))
                .and_then(|b| crate::pdf_worker::excel_metadata(&b))
        };
        match sheets {
            Ok(sheets) => {
                if sheets.is_empty() {
                    extra += "\nsheets: []"
                } else {
                    extra += "\nsheets: \n";
                    extra += &sheets
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            format!(
                                "  [{i}] {{ name: {}, rowCount: {}, colCount: {} }}",
                                s["name"].as_str().unwrap_or(""),
                                s["rowCount"],
                                s["colCount"]
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                }
                extra += "\nisExcelFile: true";
            }
            Err(e) => extra += &format!("\nerrorMessage: {e}"),
        }
        "excel"
    } else if image_mime(&ext, false).is_some() {
        extra += "\nisImage: true";
        "image"
    } else {
        match source().and_then(|mut f| {
            let sample = sample(&mut f)?;
            Ok((f, sample))
        }) {
            Ok((_, s)) if binary(&s) => {
                extra += "\nisBinary: true";
                "binary"
            }
            Ok((mut f, s)) => {
                if let Ok(Some(n)) = total_lines(&mut f, m.len(), encoding(&s)) {
                    extra += &format!(
                        "\nlineCount: {n}\nlastLine: {}\nappendPosition: {n}",
                        n as i64 - 1
                    )
                }
                "text"
            }
            Err(_) => "text",
        }
    };
    #[cfg(unix)]
    let permissions = {
        use cap_std::fs::PermissionsExt;
        let mode = m.permissions().mode() & 0o777;
        if m.is_file() && matches!(ext.as_str(), "pdf" | "docx") {
            format!("{mode:o}")
        } else {
            format!("{mode:03o}")
        }
    };
    #[cfg(not(unix))]
    let permissions = if m.permissions().readonly() {
        "444"
    } else {
        "666"
    }
    .to_string();
    // Node/libuv reports size zero for directories on Windows, regardless
    // of the NTFS directory allocation exposed by Rust metadata.
    let apparent_size = if cfg!(windows) && m.is_dir() {
        0
    } else {
        m.len()
    };
    // Handler getInfo takes timestamps before content scanning. Access-time
    // updates from classification need not be guessed from the OS clock.
    Ok(format!(
        "size: {}\ncreated: {}\nmodified: {}\naccessed: {}\nisDirectory: {}\nisFile: {}\npermissions: {permissions}\nfileType: {kind}{extra}",
        apparent_size,
        created(&m),
        stamp(m.modified()),
        stamp(m.accessed()),
        m.is_dir(),
        m.is_file()
    ))
}
// Direct-file listing reports the resolved target basename in the frozen
// original. Keep this metadata-only: ordinary directory traversal and
// recursive alias labels still use the caller's directory entries.
#[cfg(unix)]
fn direct_file_label(dir: &Dir, p: &Path, initial: &Metadata) -> Result<String> {
    use cap_std::fs::MetadataExt;
    fn same_regular(initial: &Metadata, m: &Metadata) -> bool {
        m.is_file() && m.dev() == initial.dev() && m.ino() == initial.ino()
    }
    const CHANGED: &str = "direct file listing target changed";
    const INACCESSIBLE: &str = "direct file listing target changed or is not accessible";
    let denied = || anyhow::anyhow!("{INACCESSIBLE}");
    let leaf = dir.symlink_metadata(p).map_err(|_| denied())?;
    if same_regular(initial, &leaf) {
        // No final-component alias: even when a parent is an internal
        // symlink, the ordinary leaf basename is already the target label.
        let basename = p.file_name().unwrap_or_default();
        return Ok(basename.to_string_lossy().into_owned());
    }
    ensure!(leaf.file_type().is_symlink(), "{CHANGED}");
    let actual = dir.canonicalize(p).map_err(|_| denied())?;
    let target = dir.symlink_metadata(&actual).map_err(|_| denied())?;
    ensure!(same_regular(initial, &target), "{CHANGED}");
    // Revalidate the alias and regular-file identity before emitting only
    // the authorized in-capability basename. No contents or ambient paths
    // are opened, and a detected retarget/resolution failure is an error.
    let confirmed = dir.canonicalize(p).map_err(|_| denied())?;
    let confirmed_meta = dir.symlink_metadata(&confirmed).map_err(|_| denied())?;
    let stable = actual == confirmed && same_regular(initial, &confirmed_meta);
    ensure!(stable, "{CHANGED}");
    let basename = actual.file_name().unwrap_or_default();
    Ok(basename.to_string_lossy().into_owned())
}
pub(crate) fn list(dir: &Dir, p: &Path, depth: u64) -> Result<String> {
    if let Ok(m) = dir.metadata(p) {
        if m.is_file() {
            #[cfg(unix)]
            let label = direct_file_label(dir, p, &m)?;
            #[cfg(not(unix))]
            let label = p.file_name().unwrap_or_default().to_string_lossy();
            return Ok(format!("[FILE] {label}"));
        }
    }
    let mut rows = Vec::new();
    walk(dir, p, Path::new(""), depth.min(5), true, &mut rows)?;
    Ok(rows.join("\n"))
}
fn walk(
    dir: &Dir,
    p: &Path,
    display: &Path,
    depth: u64,
    top: bool,
    rows: &mut Vec<String>,
) -> Result<()> {
    if depth == 0 {
        return Ok(());
    }
    let label = if display.as_os_str().is_empty() {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    } else {
        display.to_string_lossy().into_owned()
    };
    let entries = match dir.read_dir(p) {
        Ok(e) => e,
        Err(e) => {
            rows.push(if e.kind()==std::io::ErrorKind::NotFound{format!("[NOT_FOUND] {label} — path does not exist")}else{format!("[DENIED] {label} — not accessible (permission denied, cloud-only file, or Full Disk Access not granted)")});
            return Ok(());
        }
    };
    let mut names = Vec::new();
    for e in entries.take(MAX_COUNT + 1) {
        let e = e?;
        names.push(e.file_name())
    }
    let overflow = names.len() > MAX_COUNT;
    names.truncate(MAX_COUNT);
    names.sort();
    let total = names.len();
    let take = if top {
        total.min(MAX_ENTRIES)
    } else {
        total.min(100)
    };
    for name in names.into_iter().take(take) {
        if rows.len() >= MAX_ENTRIES {
            rows.push("[WARNING] directory listing reached bounded result limit".into());
            return Ok(());
        }
        let full = p.join(&name);
        let rel = display.join(&name);
        // Capability metadata may follow an internal symlink, never an external
        // one. Do not recurse into a target that cannot be safely resolved.
        let directory = dir.metadata(&full).is_ok_and(|m| m.is_dir());
        rows.push(format!(
            "{} {}",
            if directory { "[DIR]" } else { "[FILE]" },
            rel.display()
        ));
        if directory && depth > 1 {
            if let Ok(actual) = dir.canonicalize(&full) {
                walk(dir, &actual, &rel, depth - 1, false, rows)?
            }
        }
        if rows.len() > MAX_ENTRIES {
            return Ok(());
        }
    }
    if total > take {
        rows.push(format!(
            "[WARNING] {label}: {} items hidden (showing first {take} of {total} total)",
            total - take
        ))
    }
    if overflow {
        rows.push(format!(
            "[WARNING] {label}: directory count exceeded bounded scan limit"
        ))
    }
    Ok(())
}
pub(crate) fn preview_type(path: &Path, directory: bool, image: bool) -> &'static str {
    if directory {
        return "directory";
    }
    if image {
        return "image";
    }
    let ext = extension(path);
    match ext.as_str() {
        "md" | "markdown" | "mdx" => "markdown",
        "html" | "htm" => "html",
        "txt" | "text" | "log" | "json" | "yaml" | "yml" | "toml" | "ini" | "xml" | "css"
        | "scss" | "less" | "js" | "cjs" | "mjs" | "ts" | "jsx" | "tsx" | "sh" | "bash" | "zsh"
        | "py" | "rb" | "java" | "go" | "rs" | "sql" | "srt" | "vtt" => "text",
        _ => {
            if path.file_name().is_some_and(|n| {
                matches!(
                    n.to_string_lossy().to_ascii_lowercase().as_str(),
                    ".env" | ".gitignore" | ".gitattributes" | "dockerfile" | "makefile"
                )
            }) {
                "text"
            } else {
                "unsupported"
            }
        }
    }
}

#[cfg(test)]
mod pagination_tests {
    use super::*;

    #[test]
    fn large_text_probe_eligibility_stays_small_and_bounded() {
        assert!(!fast_text_page_eligible(META_SCAN - 1, 0, 1));
        assert!(fast_text_page_eligible(META_SCAN, 0, 1));
        assert!(fast_text_page_eligible(META_SCAN, 255, 1));
        assert!(!fast_text_page_eligible(META_SCAN, 256, 1));
        assert!(!fast_text_page_eligible(META_SCAN, 0, 257));
        assert!(!fast_text_page_eligible(META_SCAN, 0, 0));
        assert!(!fast_text_page_eligible(META_SCAN, i64::MAX, u64::MAX));
        assert!(fast_text_page_eligible(META_SCAN, -256, u64::MAX));
        assert!(!fast_text_page_eligible(META_SCAN, -257, 1));
        assert!(!fast_text_page_eligible(META_SCAN, i64::MIN, 1));
    }

    #[test]
    fn large_text_page_requires_complete_proven_ranges() {
        let b = b"first\r\nsecond\rthird\npartial";
        let p = |offset, length| proven_large_text_page(b, Encoding::Utf8, offset, length);
        assert_eq!(
            p(0, 1).as_deref(),
            Some("[Reading 1 lines from start]\n\nfirst")
        );
        assert_eq!(
            p(1, 2).as_deref(),
            Some("[Reading 2 lines from line 1]\n\nsecond\nthird")
        );
        assert!(p(0, 4).is_none());
        assert!(p(3, 1).is_none());
        assert!(p(0, 0).is_none());
        assert!(p(i64::MAX, 1).is_none());
        assert_eq!(
            p(-1, 1).as_deref(),
            Some("[Reading last 1 lines]\n\npartial")
        );
        assert_eq!(
            p(-3, 1).as_deref(),
            Some("[Reading last 3 lines]\n\nsecond\nthird\npartial")
        );
        assert!(p(-4, 1).is_none());
        assert!(proven_large_text_page(b"no break", Encoding::Utf8, -1, 1).is_none());
        assert!(proven_large_text_page(b"valid\n\xff", Encoding::Utf8, 0, 1).is_none());
        assert!(proven_large_text_page(b"\x80\nvalid", Encoding::Utf8, -1, 1).is_none());
    }

    #[test]
    fn large_text_page_utf16_alignment_and_odd_eof() {
        let encoded = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        };
        let mut head = vec![0xff, 0xfe];
        head.extend(encoded("甲\r\n乙\n未完"));
        assert_eq!(
            proven_large_text_page(&head, Encoding::Utf16Le, 0, 2).as_deref(),
            Some("[Reading 2 lines from start]\n\n甲\n乙")
        );
        assert!(proven_large_text_page(&head, Encoding::Utf16Le, 0, 3).is_none());
        let mut tail = encoded("部分\r\n甲\n尾\r\n");
        tail.push(0xff);
        assert_eq!(
            proven_large_text_page(&tail, Encoding::Utf16Le, -2, 1).as_deref(),
            Some("[Reading last 2 lines]\n\n甲\n尾")
        );
        assert!(proven_large_text_page(&tail, Encoding::Utf16Le, -3, 1).is_none());
        head.extend([0x00, 0xd8]);
        assert!(proven_large_text_page(&head, Encoding::Utf16Le, 0, 1).is_none());
    }

    #[test]
    fn proven_large_pages_match_legacy_lines_exhaustively() {
        for len in 1..=6 {
            for mut code in 0..3usize.pow(len) {
                let mut data = Vec::new();
                for _ in 0..len {
                    data.push(b"a\r\n"[code % 3]);
                    code /= 3;
                }
                let full = std::str::from_utf8(&data).unwrap();
                let lines: Vec<_> = Lines::new(full).collect();
                for cut in 0..data.len() {
                    for first in 0..=3 {
                        for wanted in 1..=3 {
                            if let Some(page) = proven_large_text_page(
                                &data[..cut],
                                Encoding::Utf8,
                                first as i64,
                                wanted as u64,
                            ) {
                                let pos = if first == 0 {
                                    "start".to_owned()
                                } else {
                                    format!("line {first}")
                                };
                                assert_eq!(
                                    page,
                                    format!(
                                        "[Reading {wanted} lines from {pos}]\n\n{}",
                                        lines[first..first + wanted].join("\n")
                                    )
                                );
                            }
                        }
                    }
                    for wanted in 1..=3 {
                        if let Some(page) = proven_large_text_page(
                            &data[cut..],
                            Encoding::Utf8,
                            -(wanted as i64),
                            1,
                        ) {
                            assert_eq!(
                                page,
                                format!(
                                    "[Reading last {wanted} lines]\n\n{}",
                                    lines[lines.len() - wanted..].join("\n")
                                )
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn tail_window_matches_forward_lines() {
        // Exhaust every short sequence of ordinary bytes, LF and lone CR.
        // Consecutive delimiters cover empty lines and CRLF boundaries.
        const ALPHABET: &[u8] = b"a\r\n";
        for len in 0..=8 {
            for mut n in 0..3usize.pow(len) {
                let mut data = Vec::new();
                for _ in 0..len {
                    data.push(ALPHABET[n % ALPHABET.len()]);
                    n /= ALPHABET.len();
                }
                let text = std::str::from_utf8(&data).unwrap();
                let all: Vec<_> = Lines::new(text).collect();
                for request in 0..=10 {
                    let (tail, count) = tail_window(text, request);
                    let expected = &all[all.len().saturating_sub(request)..];
                    assert_eq!(count, expected.len(), "{text:?}, {request}");
                    assert_eq!(Lines::new(tail).collect::<Vec<_>>(), expected);
                }
            }
        }
        for data in [
            &b"\xff\x80\r\nlast\r"[..],
            &b"\xe4\xbd\r\n\xa0\xe5\xa5\xbd\n"[..],
            &b"\r\r\n\n\xff\r"[..],
        ] {
            let decoded = decode(data, Encoding::Utf8, false);
            let all: Vec<_> = Lines::new(&decoded).collect();
            for request in 0..=8 {
                let (tail, count) = tail_window(&decoded, request);
                let expected = &all[all.len().saturating_sub(request)..];
                assert_eq!(count, expected.len());
                assert_eq!(Lines::new(tail).collect::<Vec<_>>(), expected);
            }
        }
    }
}

#[cfg(test)]
mod ordinary_read_extension_tests {
    use super::*;

    #[test]
    fn hidden_image_read_extension_matches_suffix_handler() {
        for (name, expected) in [
            (".png", "png"),
            (".PNG", "png"),
            (".jpg", "jpg"),
            (".jpeg", "jpeg"),
            (".GIF", "gif"),
            (".webp", "webp"),
            (".bmp", "bmp"),
            (".svg", "svg"),
            ("nested/.png", "png"),
        ] {
            let path = Path::new(name);
            assert_eq!(extension(path), "", "{name}");
            assert_eq!(ordinary_read_extension(path), expected, "{name}");
        }
        assert_eq!(
            image_mime(&ordinary_read_extension(Path::new(".svg")), false),
            None
        );
        assert_eq!(
            image_mime(&ordinary_read_extension(Path::new(".svg")), true),
            Some("image/svg+xml")
        );
    }

    #[test]
    fn held_direct_hidden_documents_only_on_linux() {
        for (name, expected) in [
            (".docx", "docx"),
            (".DOCX", "docx"),
            (".xlsx", "xlsx"),
            (".XLSM", "xlsm"),
            ("nested/.PDF", "pdf"),
        ] {
            let path = Path::new(name);
            assert_eq!(extension(path), "");
            assert_eq!(ordinary_read_extension(path), "");
            assert_eq!(
                ordinary_held_read_extension(path, path),
                if cfg!(target_os = "linux") {
                    expected
                } else {
                    ""
                }
            );
            assert_eq!(
                ordinary_held_read_extension(path, Path::new("elsewhere/normal.docx")),
                ordinary_read_extension(ordinary_dispatch_path(
                    path,
                    Path::new("elsewhere/normal.docx")
                ))
            );
            assert_eq!(
                ordinary_held_read_extension(path, Path::new("elsewhere/.docx")),
                ordinary_read_extension(ordinary_dispatch_path(path, Path::new("elsewhere/.docx")))
            );
        }
        for name in [".xls", ".docx.txt", "normal.pdf", ".png", ".env", "."] {
            let path = Path::new(name);
            assert_eq!(direct_hidden_document_extension(path, path), None);
            assert_eq!(
                ordinary_held_read_extension(path, path),
                ordinary_read_extension(path)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hidden_info_uses_held_direct_file_and_rejects_stale_metadata() -> Result<()> {
        let root = std::env::temp_dir().join(format!("aic-hidden-info-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root)?;
        let result = (|| -> Result<()> {
            let dir = Dir::open_ambient_dir(&root, cap_std::ambient_authority())?;
            std::fs::write(root.join(".docx"), b"direct")?;
            std::fs::write(root.join("other"), b"other")?;
            std::fs::create_dir(root.join("real"))?;
            std::fs::write(root.join("real/.docx"), b"parent alias")?;
            std::os::unix::fs::symlink("real", root.join("parent-link"))?;
            let direct = Path::new(".docx");
            let initial = dir.symlink_metadata(direct)?;
            let (ext, held) = hidden_document_info_source(&dir, direct, &initial)?.unwrap();
            assert_eq!(ext, "docx");
            assert_eq!(bytes_open(held?, 1024)?, b"direct".to_vec());
            let alias = Path::new("parent-link/.docx");
            let initial = dir.symlink_metadata(alias)?;
            let (ext, held) = hidden_document_info_source(&dir, alias, &initial)?.unwrap();
            assert_eq!(ext, "");
            assert_eq!(bytes_open(held?, 1024)?, b"parent alias".to_vec());
            let stale = dir.symlink_metadata("other")?;
            assert!(hidden_document_info_source(&dir, direct, &stale).is_err());
            Ok(())
        })();
        std::fs::remove_dir_all(root)?;
        result
    }

    #[test]
    fn ordinary_read_extension_preserves_other_names() {
        for name in [
            ".png.txt",
            "a.PNG",
            "a.",
            ".png/leaf",
            ".json",
            ".pdf",
            ".docx",
            ".xlsx",
            ".md",
            ".env",
            ".jpegish",
            "png",
            "ordinary",
        ] {
            let path = Path::new(name);
            assert_eq!(ordinary_read_extension(path), extension(path), "{name}");
        }
    }
}
