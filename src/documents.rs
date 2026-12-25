use crate::{pdf_worker::PdfReadPresentation, wire::ok};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lopdf::{Document, Object};
use serde_json::{Value, json};
use std::io::Cursor;
const LIMIT: usize = 1024 * 1024;

// Materialize inherited attributes before moving leaves. Never let an
// imported page acquire a different destination's font, crop or rotation.
const INHERITED: [&[u8]; 4] = [b"Resources", b"MediaBox", b"CropBox", b"Rotate"];
const MAX_PAGES: usize = 100;
fn flatten_pages(doc: &mut Document) -> Result<(lopdf::ObjectId, Vec<Object>)> {
    use lopdf::{Dictionary, ObjectId};
    fn walk(
        doc: &Document,
        id: ObjectId,
        parent: Option<ObjectId>,
        depth: usize,
        inherit: &Dictionary,
        seen: &mut std::collections::HashSet<ObjectId>,
        leaves: &mut Vec<(ObjectId, Dictionary)>,
    ) -> Result<()> {
        ensure!(
            depth <= 32 && seen.len() < 1000 && seen.insert(id),
            "invalid or excessive PDF page tree"
        );
        let d = doc.get_dictionary(id)?;
        if let Some(parent) = parent {
            ensure!(
                d.get(b"Parent")?.as_reference()? == parent,
                "inconsistent PDF page parent"
            );
        }
        let mut attrs = inherit.clone();
        for k in INHERITED {
            if let Ok(v) = d.get(k) {
                attrs.set(k, v.clone());
            }
        }
        match d.get(b"Type")?.as_name()? {
            b"Pages" => {
                let kids = doc.dereference(d.get(b"Kids")?)?.1.as_array()?;
                let before = leaves.len();
                for kid in kids {
                    walk(
                        doc,
                        kid.as_reference()?,
                        Some(id),
                        depth + 1,
                        &attrs,
                        seen,
                        leaves,
                    )?;
                }
                ensure!(
                    d.get(b"Count")?.as_i64()? == (leaves.len() - before) as i64,
                    "inconsistent PDF page count"
                );
            }
            b"Page" => {
                ensure!(leaves.len() < MAX_PAGES, "PDF preview page limit");
                ensure!(attrs.get(b"MediaBox").is_ok(), "PDF page missing MediaBox");
                if attrs.get(b"CropBox").is_err() {
                    attrs.set("CropBox", attrs.get(b"MediaBox")?.clone());
                }
                if attrs.get(b"Resources").is_err() {
                    attrs.set("Resources", Dictionary::new());
                }
                if attrs.get(b"Rotate").is_err() {
                    attrs.set("Rotate", 0);
                }
                leaves.push((id, attrs));
            }
            _ => bail!("invalid PDF page tree node"),
        }
        Ok(())
    }
    let root = doc.catalog()?.get(b"Pages")?.as_reference()?;
    let mut leaves = vec![];
    walk(
        doc,
        root,
        None,
        0,
        &Dictionary::new(),
        &mut Default::default(),
        &mut leaves,
    )?;
    ensure!(!leaves.is_empty(), "PDF contains no pages");
    let mut kids = vec![];
    for (id, attrs) in leaves {
        let d = doc.get_dictionary_mut(id)?;
        for k in INHERITED {
            d.set(k, attrs.get(k)?.clone());
        }
        d.set("Parent", root);
        kids.push(Object::Reference(id));
    }
    set_pages(doc, root, &kids)?;
    Ok((root, kids))
}
fn set_pages(doc: &mut Document, root: lopdf::ObjectId, kids: &[Object]) -> Result<()> {
    ensure!(kids.len() <= MAX_PAGES, "PDF preview page limit");
    let d = doc.get_dictionary_mut(root)?;
    d.set("Count", kids.len() as i64);
    d.set("Kids", kids.to_vec());
    Ok(())
}
fn checked_pdf(bytes: &[u8]) -> Result<Document> {
    ensure!(bytes.len() <= LIMIT, "PDF exceeds preview size limit");
    let doc = Document::load_mem(bytes)?;
    ensure!(!doc.is_encrypted(), "encrypted PDF unsupported");
    // lopdf intentionally skips malformed normal/ObjStm objects instead of
    // failing its whole load. A faster worker can hit its recoverable
    // decompression error before the OS resource limit, producing a partial
    // document. Never report or rewrite such a truncated object graph.
    use lopdf::xref::XrefEntry;
    ensure!(
        doc.reference_table.entries.len() <= 10_000,
        "PDF cross-reference limit"
    );
    for (&number, entry) in &doc.reference_table.entries {
        let id = match entry {
            XrefEntry::Normal { generation, .. } => (number, *generation),
            XrefEntry::Compressed { .. } => (number, 0),
            XrefEntry::Free | XrefEntry::UnusableFree => continue,
        };
        ensure!(
            doc.objects.contains_key(&id),
            "PDF object missing after parsing (invalid or excessive stream)"
        );
    }

    // ObjectStream::new also ignores errors from stream.decompress() and
    // can return a container with a partial or empty index. Validate the
    // decoded header and every referenced compressed member explicitly.
    let mut container_indices = std::collections::BTreeMap::<u32, Vec<u32>>::new();
    let mut aggregate = 0usize;
    for (&(number, _), object) in &doc.objects {
        let Ok(stream) = object.as_stream() else {
            continue;
        };
        if !stream.dict.has_type(b"ObjStm") {
            continue;
        }
        aggregate = aggregate
            .checked_add(stream.content.len())
            .context("PDF object stream size overflow")?;
        ensure!(
            stream.content.len() <= 8 * LIMIT && aggregate <= 16 * LIMIT,
            "PDF object stream expansion limit"
        );
        ensure!(
            stream.dict.get(b"Filter").is_err(),
            "PDF object stream could not be decompressed"
        );
        let first = usize::try_from(stream.dict.get(b"First")?.as_i64()?)?;
        let count = usize::try_from(stream.dict.get(b"N")?.as_i64()?)?;
        ensure!(
            count <= 10_000 && first <= stream.content.len(),
            "invalid PDF object stream header"
        );
        let header = std::str::from_utf8(&stream.content[..first])
            .context("invalid PDF object stream index")?;
        let mut words = header.split_ascii_whitespace();
        let mut ids = Vec::with_capacity(count);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..count {
            let id = words
                .next()
                .context("incomplete PDF object stream index")?
                .parse::<u32>()?;
            let offset = words
                .next()
                .context("incomplete PDF object stream index")?
                .parse::<usize>()?;
            ensure!(
                offset < stream.content.len() - first
                    && seen.insert(id)
                    && doc.objects.contains_key(&(id, 0)),
                "invalid or missing PDF object stream member"
            );
            ids.push(id);
        }
        ensure!(
            words.next().is_none(),
            "inconsistent PDF object stream count"
        );
        container_indices.insert(number, ids);
    }
    for (&number, entry) in &doc.reference_table.entries {
        if let XrefEntry::Compressed { container, index } = entry {
            ensure!(
                container_indices
                    .get(container)
                    .and_then(|ids| ids.get(*index as usize))
                    == Some(&number),
                "inconsistent PDF compressed object index"
            );
        }
    }
    ensure!(
        doc.objects.len() <= 10_000 && doc.max_id < 1_000_000,
        "PDF object limit"
    );
    Ok(doc)
}
fn page_index(index: &Value, count: usize, allow_end: bool) -> Result<usize> {
    let index = index.as_i64().context("integer page index required")?;
    let normalized = if index < 0 {
        (count as i64)
            .checked_add(index)
            .context("invalid page index")?
    } else {
        index
    };
    ensure!(
        normalized >= 0 && (normalized < count as i64 || allow_end && normalized == count as i64),
        "invalid page index"
    );
    Ok(normalized as usize)
}
pub(crate) fn modify_pdf_local(
    bytes: &[u8],
    ops: &[Value],
    options: &Value,
    read_source: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut doc = checked_pdf(bytes)?;
    ensure!(ops.len() <= 100, "too many PDF operations");
    let (root, mut kids) = flatten_pages(&mut doc)?;
    let first = doc.get_dictionary(kids[0].as_reference()?)?;
    let original_layout = crate::pdf_markdown::Layout::from_page(&doc, first)?;
    let mut total_input = bytes.len();
    for op in ops {
        match op["type"].as_str() {
            Some("delete") => {
                let indices = op["pageIndexes"]
                    .as_array()
                    .context("pageIndexes array required")?;
                ensure!(indices.len() <= MAX_PAGES, "too many page indices");
                let mut idx = std::collections::BTreeSet::new();
                for i in indices {
                    idx.insert(page_index(i, kids.len(), false)?);
                }
                ensure!(idx.len() < kids.len(), "cannot delete all pages");
                for i in idx.into_iter().rev() {
                    kids.remove(i);
                }
            }
            Some("insert") => {
                let idx = page_index(&op["pageIndex"], kids.len(), true)?;
                let md = op["markdown"].as_str();
                let src = op["sourcePdfPath"].as_str();
                ensure!(
                    md.is_some() != src.is_some(),
                    "insert requires exactly one markdown or sourcePdfPath"
                );
                let imported = if let Some(md) = md {
                    let ids = op["imageSources"]
                        .as_array()
                        .context("missing authorized PDF image sources")?;
                    ensure!(
                        ids.len() <= crate::pdf_markdown_images::MAX_IMAGES,
                        "PDF image source limit"
                    );
                    let assets = ids
                        .iter()
                        .map(|id| read_source(id.as_str().context("invalid image source index")?))
                        .collect::<Result<Vec<_>>>()?;
                    crate::pdf_markdown::generate_with_assets(
                        md,
                        options,
                        Some(original_layout),
                        &op["pdfOptions"],
                        &assets,
                    )?
                } else {
                    read_source(src.unwrap())?
                };
                total_input = total_input
                    .checked_add(imported.len())
                    .context("PDF size overflow")?;
                ensure!(
                    total_input <= 4 * LIMIT,
                    "total PDF input exceeds preview limit"
                );
                let mut src = checked_pdf(&imported)?;
                // Imported OpenType font streams require PDF 1.6 or later.
                if src.version > doc.version {
                    doc.version = src.version.clone();
                }
                // Validate before renumbering, which itself traverses the page tree.
                flatten_pages(&mut src)?;
                src.renumber_objects_with(
                    doc.max_id
                        .checked_add(1)
                        .context("PDF object number overflow")?,
                );
                let (_, src_kids) = flatten_pages(&mut src)?;
                ensure!(
                    kids.len() + src_kids.len() <= MAX_PAGES,
                    "PDF preview page limit"
                );
                for r in &src_kids {
                    src.get_dictionary_mut(r.as_reference()?)?
                        .set("Parent", root);
                }
                ensure!(
                    doc.objects.len() + src.objects.len() <= 20_000,
                    "total PDF object limit"
                );
                doc.max_id = doc.max_id.max(src.max_id);
                doc.objects.extend(src.objects);
                kids.splice(idx..idx, src_kids);
            }
            _ => bail!("unsupported PDF operation"),
        }
        set_pages(&mut doc, root, &kids)?;
    }
    doc.prune_objects();
    let mut out = vec![];
    doc.save_to(&mut out)?;
    ensure!(
        out.len() <= LIMIT,
        "modified PDF exceeds preview size limit"
    );
    Ok(out)
}
fn bounds(len: usize, off: i64, take: u64) -> (usize, usize) {
    let start = if off < 0 {
        len.saturating_sub(off.unsigned_abs().min(usize::MAX as u64) as usize)
    } else {
        (off as usize).min(len)
    };
    let end = if off < 0 {
        len
    } else {
        (start + take.min(10000) as usize).min(len)
    };
    (start, end)
}
fn pdf_info(doc: &Document, count: usize) -> Value {
    let info = doc
        .trailer
        .get(b"Info")
        .ok()
        .and_then(|v| doc.dereference(v).ok())
        .and_then(|(_, v)| v.as_dict().ok());
    let mut meta = json!({"isPdf":true,"totalPages":count});
    for (key, name) in [(b"Author".as_slice(), "author"), (b"Title", "title")] {
        if let Some(value) = info
            .and_then(|d| d.get(key).ok())
            .and_then(|v| lopdf::decode_text_string(v).ok())
        {
            meta[name] = json!(value);
        }
    }
    meta
}
pub(crate) fn pdf_metadata_local(bytes: &[u8]) -> Result<Value> {
    let mut doc = checked_pdf(bytes)?;
    let (_, pages) = flatten_pages(&mut doc)?;
    Ok(pdf_info(&doc, pages.len()))
}
fn pdf_summary(
    path: &str,
    count: usize,
    meta: &Value,
    presentation: PdfReadPresentation,
) -> (String, usize) {
    let mut embedded = format!("PDF file: {path}");
    for (key, label) in [("author", "Author"), ("title", "Title")] {
        if let Some(v) = meta[key].as_str().filter(|v| !v.is_empty()) {
            embedded.push_str(&format!(", {label}: {v}"));
        }
    }
    embedded.push_str(&format!(" ({count} pages) \n"));
    // Retain the previous response-byte budget even when the frozen
    // local public presentation omits embedded /Info author and title.
    let budget = embedded.len();
    let display = match presentation {
        PdfReadPresentation::EmbeddedInfo => embedded,
        PdfReadPresentation::LegacyLocal => format!("PDF file: {path} ({count} pages) \n"),
    };
    (display, budget)
}

pub(crate) fn pdf_read_local(
    bytes: &[u8],
    a: &Value,
    presentation: PdfReadPresentation,
) -> Result<Value> {
    let mut doc = checked_pdf(bytes)?;
    let (_, pages) = flatten_pages(&mut doc)?;
    let (start, end) = bounds(
        pages.len(),
        a["offset"].as_i64().unwrap_or(0),
        a["length"].as_u64().unwrap_or(1000),
    );
    let meta = pdf_info(&doc, pages.len());
    let (summary, mut total) = pdf_summary(
        a["path"].as_str().unwrap_or("URL"),
        pages.len(),
        &meta,
        presentation,
    );
    let mut content = vec![json!({"type":"text","text":summary})];
    let mut extractor = crate::pdf_images::Extraction::new();
    for i in start..end {
        let p = (i + 1) as u32;
        let t = doc.extract_text(&[p])?;
        let (images, notes) = extractor.page(&doc, pages[i].as_reference()?);
        for image in images {
            total += image["data"]
                .as_str()
                .context("PDF image block missing data")?
                .len();
            ensure!(
                total <= 700_000,
                "extracted PDF exceeds preview response limit"
            );
            content.push(image);
        }
        let mut text = format!("<!-- Page: {p} -->\n{}", t.trim_end_matches('\n'));
        if !notes.is_empty() {
            text.push_str(&format!(
                "\n[PDF image extraction incomplete: {}]",
                notes.join("; ")
            ));
        }
        total += text.len();
        ensure!(
            total <= 700_000,
            "extracted PDF exceeds preview response limit"
        );
        content.push(json!({"type":"text","text":text}));
    }
    Ok(json!({"content":content}))
}
fn docx_read(bytes: &[u8], a: &Value) -> Result<Value> {
    let offset = a["offset"].as_i64().unwrap_or(0);
    if offset != 0 {
        return Ok(ok(crate::docx_edit::raw_read(
            bytes,
            offset,
            a["length"].as_u64(),
        )?));
    }
    Ok(ok(crate::docx_edit::outline(bytes)?))
}
fn parse_cell(s: &str) -> Result<(u32, u32)> {
    let clean = s.trim().replace('$', "");
    let split = clean
        .find(|c: char| c.is_ascii_digit())
        .context("invalid Excel cell reference")?;
    let (col, row) = clean.split_at(split);
    ensure!(
        !col.is_empty() && col.len() <= 3 && col.bytes().all(|b| b.is_ascii_alphabetic()),
        "invalid Excel column"
    );
    let c = col.bytes().fold(0u32, |n, b| {
        n * 26 + (b.to_ascii_uppercase() - b'A' + 1) as u32
    });
    let r = row.parse::<u32>()?;
    ensure!(
        r > 0 && r <= 1_048_576 && c > 0 && c <= 16_384,
        "Excel cell out of range"
    );
    Ok((r - 1, c - 1))
}
fn cell_json(c: &calamine::Data) -> Value {
    use calamine::Data;
    match c {
        Data::Int(n) => json!(n),
        Data::Float(n) => json!(n),
        Data::Bool(b) => json!(b),
        Data::String(s) => json!(s),
        Data::Empty => Value::Null,
        v => json!(v.to_string()),
    }
}
fn excel_read(bytes: &[u8], a: &Value) -> Result<Value> {
    use calamine::{Reader, open_workbook_auto_from_rs};
    let mut book = open_workbook_auto_from_rs(Cursor::new(bytes))?;
    let sheets = book.sheet_names();
    let sheet = match a["sheet"].as_str() {
        Some(s) => {
            if sheets.contains(&s.to_owned()) {
                s.to_owned()
            } else {
                let n = s.parse::<usize>().context("sheet not found")?;
                sheets.get(n).context("sheet index out of range")?.clone()
            }
        }
        None => sheets.first().context("no sheets")?.to_owned(),
    };
    let range = book.worksheet_range(&sheet)?;
    let (size_h, size_w) = range.get_size();
    ensure!(
        size_h.saturating_mul(size_w) <= 100_000,
        "spreadsheet exceeds preview cell limit"
    );
    let rows = if let Some(spec) = a["range"].as_str() {
        let (first, last) = spec.split_once(':').unwrap_or((spec, spec));
        let (r1, c1) = parse_cell(first)?;
        let (r2, c2) = parse_cell(last)?;
        ensure!(
            r2 >= r1 && c2 >= c1 && (r2 - r1 + 1) as u64 * (c2 - c1 + 1) as u64 <= 100_000,
            "invalid or oversized Excel range"
        );
        (r1..=r2)
            .map(|r| {
                (c1..=c2)
                    .map(|c| {
                        range
                            .get_value((r, c))
                            .map(cell_json)
                            .unwrap_or(Value::Null)
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
    } else {
        let (start, end) = bounds(
            size_h,
            a["offset"].as_i64().unwrap_or(0),
            a["length"].as_u64().unwrap_or(1000),
        );
        range
            .rows()
            .skip(start)
            .take(end - start)
            .map(|r| r.iter().map(cell_json).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    };
    Ok(ok(json!({"sheet":sheet,"rows":rows}).to_string()))
}
pub fn read_special(ext: &str, bytes: &[u8], a: &Value) -> Result<Value> {
    ensure!(bytes.len() <= LIMIT, "file too large");
    match ext {
        "pdf" => crate::pdf_worker::read(bytes, a),
        "docx" => docx_read(bytes, a),
        "xlsx" | "xlsm" => crate::excel_read::read(bytes, a),
        "xls" => excel_read(bytes, a),
        "png" | "jpg" | "jpeg" | "gif" | "webp" => {
            let mime = match ext {
                "png" if bytes.starts_with(b"\x89PNG\r\n\x1a\n") => "image/png",
                "jpg" | "jpeg" if bytes.starts_with(&[0xff, 0xd8]) => "image/jpeg",
                "gif" if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") => {
                    "image/gif"
                }
                "webp" if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") => {
                    "image/webp"
                }
                _ => bail!("image signature mismatch"),
            };
            ensure!(
                bytes.len() <= 700_000,
                "image response too large for preview"
            );
            Ok(json!({"content":[{"type":"image","data":STANDARD.encode(bytes),"mimeType":mime}]}))
        }
        _ => bail!("unsupported document format"),
    }
}
pub fn is_special(ext: &str) -> bool {
    matches!(
        ext,
        "pdf" | "docx" | "xlsx" | "xls" | "xlsm" | "png" | "jpg" | "jpeg" | "gif" | "webp"
    )
}

#[cfg(test)]
mod pdf_summary_tests {
    use super::*;

    #[test]
    fn local_omits_only_display_metadata_and_retains_old_budget() {
        let path = "local (7 pages), Title path.pdf";
        let title = "中文🙂 (9 pages) \n, Author: unusual";
        let author = "作者 (2 pages) \nTitle: unusual";
        let meta = json!({"title":title,"author":author});
        let (full, full_budget) = pdf_summary(path, 2, &meta, PdfReadPresentation::EmbeddedInfo);
        let (local, local_budget) = pdf_summary(path, 2, &meta, PdfReadPresentation::LegacyLocal);
        assert_eq!(
            full,
            format!("PDF file: {path}, Author: {author}, Title: {title} (2 pages) \n")
        );
        assert_eq!(local, format!("PDF file: {path} (2 pages) \n"));
        assert_eq!(local_budget, full_budget);
        assert_eq!(full_budget, full.len());
        assert!(local.len() < local_budget);
        let empty = json!({"title":"","author":""});
        assert_eq!(
            pdf_summary(path, 2, &empty, PdfReadPresentation::EmbeddedInfo),
            pdf_summary(path, 2, &empty, PdfReadPresentation::LegacyLocal)
        );
    }
}
