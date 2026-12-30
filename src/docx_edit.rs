// DOCX text edit based on DesktopCommanderMCP v0.3.9 (MIT), docx.ts.
// Keep all unmodified package parts; edit the same pretty-printed XML as upstream.
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use std::{
    collections::HashSet,
    io::{Cursor, Read, Write},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
const XML_LIMIT: usize = 1024 * 1024;
const EXPANDED_LIMIT: u64 = 32 * 1024 * 1024;
const ENTRY_LIMIT: usize = 512;

pub(crate) fn pretty(xml: &str) -> Result<String> {
    let mut result = String::new();
    let mut depth = 0usize;
    // Same boundary as JS split(/(?<=>)(?=<)/), without look-around.
    let mut start = 0;
    for end in xml
        .match_indices("><")
        .map(|(i, _)| i + 1)
        .chain(std::iter::once(xml.len()))
    {
        let part = xml[start..end].trim_matches(js_whitespace);
        start = end;
        if part.is_empty() {
            continue;
        }
        let closing = part.starts_with("</");
        let selfclosing = part.ends_with("/>");
        let instruction = part.starts_with("<?");
        let inline = !closing && !selfclosing && part.contains("</");
        if closing {
            depth = depth.saturating_sub(1);
        }
        ensure!(depth <= 256, "DOCX XML nesting exceeds limit");
        ensure!(
            result.len() + depth * 2 + part.len() + 1 <= 2 * XML_LIMIT,
            "DOCX XML preview exceeds limit"
        );
        if !result.is_empty() {
            result.push('\n');
        }
        result.push_str(&"  ".repeat(depth));
        result.push_str(part);
        if !closing && !selfclosing && !inline && !instruction {
            depth += 1;
        }
    }
    Ok(result)
}

pub(crate) fn validate_xml(xml: &str) -> Result<Vec<u8>> {
    ensure!(
        !xml.is_empty() && xml.len() <= XML_LIMIT,
        "DOCX XML exceeds limit"
    );
    let mut reader = Reader::from_str(xml);
    reader.config_mut().check_comments = true;
    let mut root = None;
    let mut depth = 0usize;
    loop {
        match reader.read_event()? {
            Event::Start(el) => {
                if depth == 0 {
                    ensure!(root.is_none(), "multiple XML roots");
                    root = Some(el.name().as_ref().to_vec());
                }
                for attr in el.attributes() {
                    attr?.unescape_value()?;
                }
                depth += 1;
                ensure!(depth <= 256, "XML nesting exceeds limit");
            }
            Event::Empty(el) => {
                if depth == 0 {
                    ensure!(root.is_none(), "multiple XML roots");
                    root = Some(el.name().as_ref().to_vec());
                }
                for attr in el.attributes() {
                    attr?.unescape_value()?;
                }
            }
            Event::End(_) => {
                ensure!(depth > 0, "unmatched XML end");
                depth -= 1;
            }
            Event::Text(t) => {
                let text = t.decode()?;
                ensure!(depth > 0 || text.trim().is_empty(), "text outside XML root");
            }
            Event::CData(_) => {
                ensure!(depth > 0, "CDATA outside XML root");
            }
            Event::DocType(_) => bail!("DOCTYPE not allowed in DOCX XML"),
            Event::GeneralRef(r) => {
                ensure!(depth > 0, "entity outside XML root");
                let name = r.decode()?;
                ensure!(
                    matches!(name.as_ref(), "amp" | "lt" | "gt" | "quot" | "apos")
                        || (name.starts_with('#') && r.resolve_char_ref()?.is_some()),
                    "unrecognized XML entity"
                );
            }
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(depth == 0, "unclosed XML elements");
    root.context("missing XML root")
}

fn part_number(name: &str) -> u64 {
    name.strip_suffix(".xml")
        .unwrap_or(name)
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

pub(crate) fn archive_parts(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Result<Vec<String>> {
    ensure!(
        archive.len() <= ENTRY_LIMIT,
        "DOCX contains too many ZIP entries"
    );
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut sum = 0u64;
    for i in 0..archive.len() {
        let f = archive.by_index(i)?;
        let name = f.name().to_owned();
        ensure!(
            f.enclosed_name().is_some() && !name.contains('\\') && !name.is_empty(),
            "unsafe ZIP entry name"
        );
        ensure!(
            !f.is_symlink() && !f.encrypted(),
            "unsupported symlink or encrypted DOCX part"
        );
        ensure!(seen.insert(name.clone()), "duplicate ZIP entry");
        sum = sum.checked_add(f.size()).context("ZIP size overflow")?;
        ensure!(sum <= EXPANDED_LIMIT, "expanded DOCX exceeds limit");
        names.push(name);
    }
    Ok(names)
}

pub(crate) fn read_xml(archive: &mut ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<String> {
    let entry = archive.by_name(name)?;
    ensure!(
        !entry.is_dir() && entry.size() <= XML_LIMIT as u64,
        "invalid or oversized DOCX XML"
    );
    let mut xml = String::new();
    entry
        .take((XML_LIMIT + 1) as u64)
        .read_to_string(&mut xml)?;
    ensure!(xml.len() <= XML_LIMIT, "DOCX XML too large");
    Ok(xml)
}

pub(crate) fn edit(
    bytes: &[u8],
    old: &str,
    new: &str,
    expected: u64,
    max_bytes: usize,
) -> Result<(Vec<u8>, usize)> {
    ensure!(!old.is_empty() && expected > 0, "invalid DOCX replacement");
    ensure!(bytes.len() <= max_bytes, "DOCX exceeds size limit");
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = archive_parts(&mut archive)?;
    ensure!(
        names.iter().any(|s| s == "word/document.xml"),
        "Invalid DOCX: missing word/document.xml"
    );
    let mut parts = names
        .iter()
        .filter(|n| {
            (n.starts_with("word/header") || n.starts_with("word/footer")) && n.ends_with(".xml")
        })
        .cloned()
        .collect::<Vec<_>>();
    parts.sort_by_key(|n| (n.starts_with("word/footer"), part_number(n)));
    parts.insert(0, "word/document.xml".to_owned());
    let mut selected = None;
    for part in parts {
        let raw = read_xml(&mut archive, &part)?;
        let formatted = pretty(&raw)?;
        let count = formatted.matches(old).count();
        if count == 0 {
            continue;
        }
        ensure!(
            count as u64 == expected,
            "Expected {expected} occurrence(s) but found {count}. Set expected_replacements to {count} to replace all, or add more context to make the search unique."
        );
        let len = formatted
            .len()
            .checked_sub(old.len() * count)
            .and_then(|n| new.len().checked_mul(count).and_then(|m| n.checked_add(m)));
        ensure!(
            len.is_some_and(|n| n <= 2 * XML_LIMIT),
            "DOCX replacement exceeds size limit"
        );
        let updated = formatted.replace(old, new);
        let compact = updated
            .split('\n')
            .map(|line| line.trim_start_matches(js_whitespace))
            .collect::<String>();
        ensure!(
            validate_xml(&raw)? == validate_xml(&compact)?,
            "DOCX root element changed"
        );
        selected = Some((part, compact, count));
        break;
    }
    let (target, xml, count) = selected.context("Search string not found in DOCX")?;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_raw_comment(archive.comment().to_vec().into_boxed_slice());
    for i in 0..archive.len() {
        let f = archive.by_index(i)?;
        if f.name() == target {
            let mut opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            if let Some(mode) = f.unix_mode() {
                opts = opts.unix_permissions(mode & 0o777);
            }
            writer.start_file(&target, opts)?;
            writer.write_all(xml.as_bytes())?;
        } else {
            writer.raw_copy_file(f)?;
        }
    }
    let result = writer.finish()?.into_inner();
    ensure!(result.len() <= max_bytes, "edited DOCX exceeds size limit");
    // Re-open to verify package structure and target payload before atomic replacement.
    let mut verified = ZipArchive::new(Cursor::new(result.as_slice()))?;
    ensure!(
        archive_parts(&mut verified)? == names,
        "DOCX package members changed"
    );
    ensure!(
        read_xml(&mut verified, &target)? == xml,
        "DOCX edited payload did not round trip"
    );
    Ok((result, count))
}

pub(crate) fn raw_read(bytes: &[u8], offset: i64, length: Option<u64>) -> Result<String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    archive_parts(&mut archive)?;
    let pretty = pretty(&read_xml(&mut archive, "word/document.xml")?)?;
    raw_page(&pretty, offset, length)
}

const RAW_PAGE_BYTES: usize = 500_000;

// Count and select the same pretty XML lines as the historical display, but
// retain only complete lines that fit the reply budget. Reuse offset/length:
// no new cursor state, no false end-of-file, no oversized response allocation.
fn raw_page(pretty: &str, offset: i64, length: Option<u64>) -> Result<String> {
    let total = pretty.split('\n').count() as u64;
    let start_display = if offset < 0 {
        total.saturating_sub(offset.unsigned_abs())
    } else {
        offset as u64
    };
    let start = start_display.min(total) as usize;
    let end = if offset < 0 {
        total as usize
    } else {
        start
            .saturating_add(length.unwrap_or(total).min(10000) as usize)
            .min(total as usize)
    };
    let mut page = String::new();
    let mut count = 0usize;
    for line in pretty.split('\n').skip(start).take(end - start) {
        let separator = usize::from(count > 0);
        if page
            .len()
            .saturating_add(separator)
            .saturating_add(line.len())
            > RAW_PAGE_BYTES
        {
            ensure!(count > 0, "DOCX XML response exceeds limit");
            break;
        }
        if count > 0 {
            page.push('\n');
        }
        page.push_str(line);
        count += 1;
    }
    let end_display = i128::from(start_display) + count as i128;
    let mut result = format!(
        "[DOCX XML: lines {start_display}-{} of {} ({} remaining)]\n{page}",
        end_display - 1,
        total,
        i128::from(total) - end_display
    );
    if count < end - start {
        result.push_str(&format!(
            "\n[Page shortened to fit the response budget. Continue with offset={end_display}.]"
        ));
    }
    Ok(result)
}

// Read the original DOCX outline representation, with raw XML fragments
// suitable for passing directly to edit_block. Use parsed XML boundaries
// instead of a regular expression for nested element slicing.
pub(crate) fn slices<'a>(xml: &'a str, tag: Option<&[u8]>) -> Result<Vec<&'a str>> {
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut selected: Option<(usize, usize)> = None;
    let mut out = Vec::new();
    loop {
        let start = reader.buffer_position() as usize;
        match reader.read_event()? {
            Event::Start(e) => {
                if selected.is_none() && tag.map_or(depth == 0, |n| e.name().as_ref() == n) {
                    selected = Some((start, depth));
                }
                depth += 1;
            }
            Event::Empty(e) => {
                if selected.is_none() && tag.map_or(depth == 0, |n| e.name().as_ref() == n) {
                    out.push(&xml[start..reader.buffer_position() as usize]);
                }
            }
            Event::End(_) => {
                ensure!(depth > 0, "unbalanced XML fragment");
                depth -= 1;
                if let Some((at, d)) = selected {
                    if d == depth {
                        out.push(&xml[at..reader.buffer_position() as usize]);
                        selected = None;
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        ensure!(out.len() <= 20000, "too many XML elements");
    }
    Ok(out)
}
pub(crate) fn body_inner(body: &str) -> Result<&str> {
    let mut reader = Reader::from_str(body);
    match reader.read_event()? {
        Event::Start(_) => {}
        Event::Empty(_) => return Ok(""),
        _ => bail!("invalid DOCX body"),
    }
    let start = reader.buffer_position() as usize;
    let end = body.rfind("</").context("missing body close")?;
    Ok(&body[start..end])
}
fn text_fragments<'a>(xml: &'a str, re: &regex::Regex) -> Vec<&'a str> {
    re.captures_iter(xml)
        .filter(|c| !c[1].trim_matches(js_whitespace).is_empty())
        .filter_map(|c| c.get(0).map(|m| m.as_str()))
        .collect()
}
fn all_text(xml: &str, re: &regex::Regex) -> String {
    re.captures_iter(xml)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .collect::<String>()
        .trim_matches(js_whitespace)
        .to_owned()
}
fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}
fn js_truncate(s: &str, n: usize) -> String {
    String::from_utf16_lossy(&s.encode_utf16().take(n).collect::<Vec<_>>())
}
fn size_kb(s: &str) -> String {
    // JS toFixed(1) rounds exact positive half ties up, unlike Rust's
    // floating formatter. Lengths are bounded by XML_LIMIT.
    let tenths = (js_len(s) * 10 + 512) / 1024;
    format!("{}.{}", tenths / 10, tenths % 10)
}
fn append(out: &mut String, line: &str) -> Result<()> {
    ensure!(
        out.len().saturating_add(line.len()) <= 500_000,
        "DOCX outline exceeds response limit; use raw offset"
    );
    out.push_str(line);
    Ok(())
}
fn style<'a>(xml: &'a str, re: &regex::Regex) -> Option<&'a str> {
    re.captures(xml).and_then(|c| c.get(1)).map(|m| m.as_str())
}
fn header_footer(name: &str) -> bool {
    (name.starts_with("word/header") || name.starts_with("word/footer")) && name.ends_with(".xml")
}
// Word metadata follows the original *raw XML* counts, not the outline's
// visible/outer body-child counts or decoded Word text. JS String.split(/\s+/)
// includes BOM but excludes NEL; match that word boundary behavior exactly.
fn js_whitespace(c: char) -> bool {
    let n = c as u32;
    (0x09..=0x0d).contains(&n)
        || (0x2000..=0x200a).contains(&n)
        || [
            0x20, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff,
        ]
        .contains(&n)
}
pub(crate) fn metadata(bytes: &[u8]) -> Result<serde_json::Value> {
    use regex::Regex;
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    archive_parts(&mut archive)?;
    let xml = read_xml(&mut archive, "word/document.xml")?;
    validate_xml(&xml)?;
    let text_re = Regex::new(r"<w:t(?:\s[^>]*)?>([^<]*)</w:t>")?;
    let text = text_re
        .captures_iter(&xml)
        .map(|c| c[1].to_owned())
        .collect::<String>();
    let count = |tag: &str| Regex::new(tag).map(|r| r.find_iter(&xml).count());
    Ok(serde_json::json!({
        "isDocx": true,
        "paragraphCount": count(r"<w:p[\s>]")?,
        "tableCount": count(r"<w:tbl[\s>]")?,
        "imageCount": count(r"<w:drawing[\s>]")?,
        "wordCount": text.split(js_whitespace).filter(|s| !s.is_empty()).count(),
    }))
}
pub(crate) fn outline(bytes: &[u8]) -> Result<String> {
    use regex::Regex;
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = archive_parts(&mut archive)?;
    let xml = read_xml(&mut archive, "word/document.xml")?;
    validate_xml(&xml)?;
    let text_re = Regex::new(r"<w:t(?:\s[^>]*)?>([^<]*)</w:t>")?;
    let p_style = Regex::new(r#"<w:pStyle\s+w:val="([^"]+)""#)?;
    let tbl_style = Regex::new(r#"<w:tblStyle\s+w:val="([^"]+)""#)?;
    let inner_table = Regex::new(r"<w:tbl[\s>]")?;
    let mut out = String::new();
    // The original outline ignores a UTF-8 BOM before the XML prolog.
    // Quick-XML's positions exclude the BOM; slice against that same view,
    // leaving the raw XML for validation, metadata, size and package edits.
    let body_xml = xml.strip_prefix('\u{feff}').unwrap_or(&xml);
    if let Some(body) = slices(body_xml, Some(b"w:body"))?.first() {
        let children = slices(body_inner(body)?, None)?;
        let (mut paragraphs, mut tables, mut images) = (0, 0, 0);
        let mut lines = String::new();
        for (i, child) in children.iter().enumerate() {
            let tag = child
                .trim_start_matches('<')
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("");
            let mut line = format!("[{i}] {tag}");
            match tag {
                "w:p" => {
                    paragraphs += 1;
                    let text = all_text(child, &text_re);
                    let fragments = text_fragments(child, &text_re);
                    if let Some(st) = style(child, &p_style) {
                        line.push_str(&format!(" style=\"{st}\""));
                    }
                    let drawing =
                        child.contains("<w:drawing") || child.contains("<mc:AlternateContent");
                    if drawing {
                        images += 1;
                        if !text.is_empty() {
                            line.push_str(" (+ drawing/image)");
                        } else {
                            line.push_str(&format!(" [drawing/image, {}KB]", size_kb(child)));
                        }
                    }
                    if !fragments.is_empty() {
                        let joined = fragments.concat();
                        line.push_str("\n  ");
                        if js_len(&joined) > 500 {
                            line.push_str(&fragments.iter().take(8).copied().collect::<String>());
                            line.push_str("...");
                        } else {
                            line.push_str(&joined);
                        }
                    } else if !drawing {
                        line.push_str(" (empty)");
                    }
                }
                "w:tbl" => {
                    tables += 1;
                    let mut rows = Vec::new();
                    for row in slices(child, Some(b"w:tr"))? {
                        let cells = slices(row, Some(b"w:tc"))?
                            .iter()
                            .map(|c| all_text(c, &text_re))
                            .collect::<Vec<_>>();
                        if !cells.is_empty() {
                            rows.push(cells);
                        }
                    }
                    line.push_str(&format!(" ({} rows)", rows.len()));
                    if let Some(st) = style(child, &tbl_style) {
                        line.push_str(&format!(" style=\"{st}\""));
                    }
                    for (r, row) in rows.iter().enumerate() {
                        let cells = row
                            .iter()
                            .map(|c| {
                                if js_len(c) > 60 {
                                    format!("{}…", js_truncate(c, 60))
                                } else {
                                    c.clone()
                                }
                            })
                            .collect::<Vec<_>>();
                        append(&mut line, &format!("\n  row{r}: [{}]", cells.join(" | ")))?;
                    }
                }
                "w:sdt" => {
                    let n = inner_table.find_iter(child).count();
                    if n > 0 {
                        tables += n;
                        line.push_str(&format!(
                            " (contains {n} table{})",
                            if n == 1 { "" } else { "s" }
                        ));
                    }
                    let fragments = text_fragments(child, &text_re);
                    if !fragments.is_empty() {
                        let joined = fragments.concat();
                        line.push_str("\n  ");
                        if js_len(&joined) > 150 {
                            line.push_str(&fragments.iter().take(3).copied().collect::<String>());
                            line.push_str("...");
                        } else {
                            line.push_str(&joined);
                        }
                    }
                }
                "w:sectPr" => line.push_str(" (section properties)"),
                "mc:AlternateContent" => {
                    images += 1;
                    line.push_str(&format!(" [drawing, {}KB — skipped]", size_kb(child)));
                }
                _ => line.push_str(&format!(" ({}KB)", size_kb(child))),
            }
            if !lines.is_empty() {
                append(&mut lines, "\n")?;
            }
            append(&mut lines, &line)?;
        }
        // Format the count first (the original uses body children before divider).
        out = format!(
            "DOCX Outline: {} body children, {paragraphs} paragraphs, {tables} tables, {images} images\nEdit with: edit_block(file, old_string=\"<w:t>old text</w:t>\", new_string=\"<w:t>new text</w:t>\")\nRaw XML: use read_file with offset=1 to see pretty-printed XML for advanced edits.\n{}\n",
            children.len(),
            "─".repeat(70)
        );
        append(&mut out, &lines)?;
    } else {
        out.push_str("[No w:body found in document.xml]");
    }
    let mut wrote_header = false;
    for name in names.iter().filter(|n| header_footer(n)) {
        let xml = read_xml(&mut archive, name)?;
        validate_xml(&xml)?;
        if !wrote_header {
            append(&mut out, "\n\nHeaders/Footers:")?;
            wrote_header = true;
        }
        let t = all_text(&xml, &text_re);
        let name = name.strip_prefix("word/").unwrap_or(name);
        if t.is_empty() {
            append(&mut out, &format!("\n{name}: (no text content)"))?;
        } else {
            let t = if js_len(&t) > 100 {
                format!("{}...", js_truncate(&t, 100))
            } else {
                t
            };
            append(&mut out, &format!("\n{name}: \"{t}\""))?;
        }
    }
    let n = pretty(&xml)?.split('\n').count();
    append(
        &mut out,
        &format!(
            "\n\nRaw XML: {n} lines, {}KB.\nFor bulk changes (translation, mass find/replace): use start_process with a Python script using zipfile to edit <w:t> elements.",
            size_kb(&xml)
        ),
    )?;
    Ok(out)
}

pub(crate) fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
pub(crate) fn create(text: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(text.len() <= XML_LIMIT, "DOCX input exceeds limit");
    ensure!(
        text.chars()
            .all(|c| matches!(c, '\t' | '\n' | '\r')
                || c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}'),
        "invalid XML character in DOCX input"
    );
    // JS's unanchored heading text capture stops at CR, LF, LS and PS.
    // Do not normalize the original body lines, which preserve CR verbatim.
    let heading = regex::Regex::new(r"^(#{1,6})\s+([^\r\n\x{2028}\x{2029}]+)")?;
    let mut paragraphs = String::new();
    for line in text.split('\n') {
        let p = if let Some(c) = heading.captures(line) {
            format!(
                "<w:p><w:pPr><w:pStyle w:val=\"Heading{}\"/></w:pPr><w:r><w:t>{}</w:t></w:r></w:p>",
                c[1].len(),
                escape_xml(&c[2])
            )
        } else if line.trim().is_empty() {
            "<w:p/>".to_owned()
        } else {
            format!(
                "<w:p><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
                escape_xml(line)
            )
        };
        ensure!(
            paragraphs.len() + p.len() <= XML_LIMIT,
            "DOCX document exceeds XML limit"
        );
        paragraphs.push_str(&p);
    }
    let doc = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{paragraphs}<w:sectPr><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440"/></w:sectPr></w:body></w:document>"#
    );
    validate_xml(&doc)?;
    const TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>"#;
    const RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
    const DOC_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;
    const STYLES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults><w:style w:type="paragraph" w:styleId="Normal" w:default="1"><w:name w:val="Normal"/></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:pPr><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:pPr><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="28"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:pPr><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="24"/></w:rPr></w:style></w:styles>"#;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in [
        ("[Content_Types].xml", TYPES),
        ("_rels/.rels", RELS),
        ("word/_rels/document.xml.rels", DOC_RELS),
        ("word/styles.xml", STYLES),
        ("word/document.xml", doc.as_str()),
    ] {
        writer.start_file(name, opts)?;
        writer.write_all(data.as_bytes())?;
    }
    let result = writer.finish()?.into_inner();
    ensure!(result.len() <= max_bytes, "DOCX output exceeds limit");
    let mut archive = ZipArchive::new(Cursor::new(result.as_slice()))?;
    archive_parts(&mut archive)?;
    ensure!(
        read_xml(&mut archive, "word/document.xml")? == doc,
        "DOCX document roundtrip mismatch"
    );
    Ok(result)
}

#[cfg(test)]
mod kb_rounding_tests {
    use super::*;

    #[test]
    fn positive_half_ties_and_neighbors() {
        for (len, expected) in [
            (0, "0.0"),
            (51, "0.0"),
            (52, "0.1"),
            (255, "0.2"),
            (256, "0.3"),
            (257, "0.3"),
            (767, "0.7"),
            (768, "0.8"),
            (769, "0.8"),
            (1279, "1.2"),
            (1280, "1.3"),
            (1281, "1.3"),
            (1792, "1.8"),
            (XML_LIMIT, "1024.0"),
        ] {
            assert_eq!(size_kb(&"a".repeat(len)), expected);
        }
    }

    #[test]
    fn counts_utf16_not_utf8_or_scalars() {
        assert_eq!(size_kb(&"中".repeat(256)), "0.3");
        assert_eq!(size_kb(&"🙂".repeat(128)), "0.3");
        assert_eq!(size_kb(&"🙂".repeat(127)), "0.2");
    }
}

#[cfg(test)]
mod adaptive_raw_page_tests {
    use super::*;

    #[test]
    fn ordinary_and_past_end_displays_are_unchanged() {
        let xml = "a\nb\nc";
        assert_eq!(
            raw_page(xml, 1, Some(2)).unwrap(),
            "[DOCX XML: lines 1-2 of 3 (0 remaining)]\nb\nc"
        );
        assert_eq!(
            raw_page(xml, -2, Some(1)).unwrap(),
            "[DOCX XML: lines 1-2 of 3 (0 remaining)]\nb\nc"
        );
        assert_eq!(
            raw_page(xml, 8, Some(4)).unwrap(),
            "[DOCX XML: lines 8-7 of 3 (-5 remaining)]\n"
        );
        assert_eq!(
            raw_page("", 0, None).unwrap(),
            "[DOCX XML: lines 0-0 of 1 (0 remaining)]\n"
        );
    }

    #[test]
    fn valid_large_docx_paginates_complete_xml_lines_with_exact_offsets() {
        let mut document = String::from(
            "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>",
        );
        for n in 0..700 {
            document.push_str(&format!(
                "<w:p><w:r><w:t>{n:04}{}</w:t></w:r></w:p>",
                "界".repeat(250)
            ));
        }
        document.push_str("</w:body></w:document>");
        assert!(document.len() < XML_LIMIT);
        validate_xml(&document).unwrap();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file(
                "word/document.xml",
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
            )
            .unwrap();
        writer.write_all(document.as_bytes()).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let expected = pretty(&document).unwrap();
        assert!(expected.len() > RAW_PAGE_BYTES);
        let mut offset = 0i64;
        let mut collected = Vec::new();
        loop {
            let output = raw_read(&bytes, offset, Some(10000)).unwrap();
            let (_, body) = output.split_once('\n').unwrap();
            if let Some((page, hint)) = body
                .rsplit_once("\n[Page shortened to fit the response budget. Continue with offset=")
            {
                let next: i64 = hint.strip_suffix(".]").unwrap().parse().unwrap();
                assert!(next > offset);
                assert!(page.len() <= RAW_PAGE_BYTES);
                assert_eq!(page.split('\n').count() as i64, next - offset);
                collected.push(page.to_owned());
                offset = next;
            } else {
                assert!(body.len() <= RAW_PAGE_BYTES);
                collected.push(body.to_owned());
                break;
            }
        }
        assert_eq!(collected.join("\n"), expected);
        assert!(raw_page(&"x".repeat(RAW_PAGE_BYTES + 1), 0, Some(1)).is_err());
    }
}
