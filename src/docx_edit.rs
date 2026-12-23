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
        let part = xml[start..end].trim();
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

fn validate_xml(xml: &str) -> Result<Vec<u8>> {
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

fn archive_parts(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Result<Vec<String>> {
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

fn read_xml(archive: &mut ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<String> {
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
        let compact = updated.split('\n').map(str::trim_start).collect::<String>();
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
    let lines: Vec<_> = pretty.split('\n').collect();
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
        start
            .saturating_add(length.unwrap_or(lines.len() as u64).min(10000) as usize)
            .min(lines.len())
    };
    let text = lines[start..end].join("\n");
    ensure!(text.len() <= 500_000, "DOCX XML response exceeds limit");
    Ok(format!(
        "[DOCX XML: lines {start}-{} of {} ({} remaining)]\n{text}",
        end as i64 - 1,
        lines.len(),
        lines.len() - end
    ))
}
