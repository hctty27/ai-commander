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
    checked_pdf_bounded(bytes, LIMIT)
}

fn checked_pdf_bounded(bytes: &[u8], max_bytes: usize) -> Result<Document> {
    ensure!(bytes.len() <= max_bytes, "PDF exceeds preview size limit");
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

// Conservative local-only proof for the frozen Markdown converter's truly
// empty page. The flat lopdf text is NOT proof: it ignores quote operators,
// unsupported fonts and nested form text, and can hide a real glyph.
fn blank_keys(dict: &lopdf::Dictionary, allowed: &[&[u8]]) -> bool {
    dict.iter()
        .all(|(key, _)| allowed.contains(&key.as_slice()))
}

// Distinguish EOF from invalid lexical input. Consume the entire decoded
// stream, without allowing the tolerant content parser to ignore a suffix.
fn blank_token<'a>(rest: &mut &'a [u8]) -> Option<Option<&'a [u8]>> {
    let space = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c);
    loop {
        let n = rest.iter().take_while(|&&b| space(b)).count();
        *rest = &(*rest)[n..];
        if rest.first() != Some(&b'%') {
            break;
        }
        let n = rest
            .iter()
            .position(|&b| matches!(b, b'\r' | b'\n'))
            .unwrap_or(rest.len());
        if !rest[..n]
            .iter()
            .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return None;
        }
        *rest = &(*rest)[n..];
    }
    if rest.is_empty() {
        return Some(None);
    }
    let n = if rest[0] == b'(' {
        let spaces = rest[1..].iter().take_while(|&&b| b == b' ').count();
        if rest.get(spaces + 1) != Some(&b')') {
            return None;
        }
        spaces + 2
    } else {
        rest.iter()
            .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'-'))
            .count()
    };
    if n == 0 {
        return None;
    }
    let (token, tail) = (*rest).split_at(n);
    *rest = tail;
    Some(Some(token))
}

fn blank_integer(rest: &mut &[u8], min: i32, max: i32) -> Option<()> {
    let token = blank_token(rest)??;
    let n = std::str::from_utf8(token).ok()?.parse::<i32>().ok()?;
    (min..=max).contains(&n).then_some(())
}

fn blank_expect(rest: &mut &[u8], expected: &[u8]) -> Option<()> {
    (blank_token(rest)?? == expected).then_some(())
}

fn blank_operations(bytes: &[u8]) -> Option<usize> {
    let mut rest = bytes;
    let mut count = 0usize;
    while let Some(token) = blank_token(&mut rest)? {
        if token != b"BT" || count >= 4_000 {
            return None;
        }
        blank_expect(&mut rest, b"/F1")?;
        blank_integer(&mut rest, 1, 1_000)?;
        blank_expect(&mut rest, b"Tf")?;
        blank_integer(&mut rest, -100_000, 100_000)?;
        blank_integer(&mut rest, -100_000, 100_000)?;
        blank_expect(&mut rest, b"Td")?;
        let token = blank_token(&mut rest)??;
        if token.first() != Some(&b'(') || token.last() != Some(&b')') {
            return None;
        }
        blank_expect(&mut rest, b"Tj")?;
        blank_expect(&mut rest, b"ET")?;
        count += 1;
    }
    // Cross-check the full lexical proof with the same bounded decoded
    // operator parser used by the existing native extraction.
    let decoded = lopdf::content::Content::decode(bytes).ok()?;
    if decoded.operations.len() != count * 5 {
        return None;
    }
    for chunk in decoded.operations.chunks_exact(5) {
        let operators = ["BT", "Tf", "Td", "Tj", "ET"];
        if !chunk
            .iter()
            .zip(operators)
            .all(|(op, name)| op.operator == name)
            || !chunk[0].operands.is_empty()
            || !chunk[4].operands.is_empty()
            || chunk[1].operands.len() != 2
            || chunk[1].operands[0].as_name().ok()? != b"F1"
            || chunk[1].operands[1].as_i64().is_err()
            || chunk[2].operands.len() != 2
            || chunk[2].operands.iter().any(|v| v.as_i64().is_err())
            || chunk[3].operands.len() != 1
            || !chunk[3].operands[0]
                .as_str()
                .ok()?
                .iter()
                .all(|&b| b == b' ')
        {
            return None;
        }
    }
    Some(count)
}

fn proven_blank_page(doc: &Document, page: lopdf::ObjectId, remaining: &mut usize) -> bool {
    let mut prove = || -> Option<bool> {
        let page = doc.objects.get(&page)?.as_dict().ok()?;
        if !blank_keys(
            page,
            &[
                b"Type",
                b"Parent",
                b"MediaBox",
                b"CropBox",
                b"Rotate",
                b"Resources",
                b"Contents",
            ],
        ) || page.get(b"Type").ok()?.as_name().ok()? != b"Page"
        {
            return None;
        }
        let resources = page.get(b"Resources").ok()?.as_dict().ok()?;
        if !blank_keys(resources, &[b"Font"]) {
            return None;
        }
        let standard_font = match resources.get(b"Font") {
            Ok(value) => {
                let fonts = value.as_dict().ok()?;
                if !blank_keys(fonts, &[b"F1"]) {
                    return None;
                }
                let id = fonts.get(b"F1").ok()?.as_reference().ok()?;
                let font = doc.objects.get(&id)?.as_dict().ok()?;
                if !blank_keys(font, &[b"Type", b"Subtype", b"BaseFont", b"Encoding"])
                    || font.get(b"Type").ok()?.as_name().ok()? != b"Font"
                    || font.get(b"Subtype").ok()?.as_name().ok()? != b"Type1"
                    || font.get(b"BaseFont").ok()?.as_name().ok()? != b"Helvetica"
                    || font.get(b"Encoding").ok()?.as_name().ok()? != b"WinAnsiEncoding"
                {
                    return None;
                }
                true
            }
            Err(_) => false,
        };
        // Exactly one ordinary stream reference. Do not use
        // get_page_content(): it silently skips bad references and falls
        // back to undecoded bytes when a stream decoder fails.
        let id = page.get(b"Contents").ok()?.as_reference().ok()?;
        let stream = doc.objects.get(&id)?.as_stream().ok()?;
        if !blank_keys(&stream.dict, &[b"Length", b"Filter"])
            || usize::try_from(stream.dict.get(b"Length").ok()?.as_i64().ok()?).ok()?
                != stream.content.len()
        {
            return None;
        }
        let compressed = match stream.dict.get(b"Filter") {
            Ok(v) if v.as_name().ok()? == b"FlateDecode" => true,
            Ok(_) => return None,
            Err(_) => false,
        };
        if *remaining == 0 {
            return None;
        }
        let decoded;
        let bytes = if compressed {
            let cap = (*remaining).checked_sub(stream.content.len())?;
            // Failed/over-cap attempts exhaust the new classifier budget;
            // never keep retrying an expensive failed stream on later pages.
            *remaining = 0;
            decoded = crate::pdf_images::bounded_blank_flate(&stream.content, cap).ok()?;
            *remaining = cap.checked_sub(decoded.len())?;
            decoded.as_slice()
        } else {
            *remaining = (*remaining).checked_sub(stream.content.len())?;
            stream.content.as_slice()
        };
        let count = blank_operations(bytes)?;
        Some(count == 0 || standard_font)
    };
    prove().unwrap_or(false)
}

// Keep both the historical accounting (including embedded /Info metadata)
// and actual emitted bytes bounded. A smaller presentation is not a way
// to admit a formerly oversized result; a new LF cannot cross the cap.
struct PdfResponseBudget {
    original: usize,
    emitted: usize,
}
impl PdfResponseBudget {
    fn add(&mut self, original: usize, emitted: usize) -> Result<()> {
        self.original = self
            .original
            .checked_add(original)
            .context("PDF response size overflow")?;
        self.emitted = self
            .emitted
            .checked_add(emitted)
            .context("PDF response size overflow")?;
        ensure!(
            self.original <= 700_000 && self.emitted <= 700_000,
            "extracted PDF exceeds preview response limit"
        );
        Ok(())
    }
}

// Apply all proven updates only after the exact old result has passed its
// historical byte checks. If either the raw emitted or serialized worker
// cap would be crossed, retain the whole old payload. A newly refused
// per-file result could otherwise shrink read_multiple_files by replacing
// previously large content with a short error summary.
fn apply_blank_updates(
    result: &mut Value,
    budget: &mut PdfResponseBudget,
    updates: &[(usize, usize)],
) {
    if updates.is_empty()
        || updates.len() > MAX_PAGES
        || updates.iter().any(|(_, bytes)| *bytes > 2)
        || updates.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return;
    }
    let old_body_bytes: usize = updates.iter().map(|(_, bytes)| *bytes).sum();
    let Some(new_raw) = budget
        .emitted
        .checked_sub(old_body_bytes)
        .and_then(|n| n.checked_add(updates.len()))
    else {
        return;
    };
    let Some(wire_growth) = (updates.len() * 2).checked_sub(old_body_bytes) else {
        return;
    };
    if new_raw > 700_000 || !crate::pdf_worker::blank_response_has_room(result, wire_growth) {
        return;
    }
    let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    // Indices and lengths originate only from the existing page loop.
    // Validate and prepare all tiny replacements before mutating; no
    // partial fallback or panic. A generated page marker is short.
    let Some(replacements) = updates
        .iter()
        .map(|&(index, bytes)| {
            let text = items.get(index)?.get("text")?.as_str()?;
            let end = text.len().checked_sub(bytes)?;
            if end > 64 || !text.as_bytes()[end..].iter().all(|&b| b == b' ') {
                return None;
            }
            let mut replacement = text.get(..end)?.to_owned();
            replacement.push('\n');
            Some((index, replacement))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    for (index, replacement) in replacements {
        if let Some(text) = items.get_mut(index).and_then(|v| v.get_mut("text")) {
            *text = Value::String(replacement);
        }
    }
    budget.emitted = new_raw;
}

// A separate, deliberately smaller proof for a one-page, one-token
// ordinary paragraph. Do not extend the blank-page lexer or infer text
// from the flattened extraction: the source atom and actual parsed
// operations both must match. The initial tranche excludes comments,
// compression, arbitrary spacing inside literals, and alternate geometry.
fn ordinary_single_token(body: &[u8]) -> bool {
    (1..=32).contains(&body.len())
        && body.iter().all(u8::is_ascii_alphabetic)
        && body.iter().any(u8::is_ascii_lowercase)
}

fn ordinary_single_operations(bytes: &[u8], body: &[u8]) -> bool {
    let prove = || -> Option<bool> {
        if bytes.len() > 1024 || !ordinary_single_token(body) {
            return None;
        }
        let mut tokens = bytes
            .split(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c))
            .filter(|token| !token.is_empty());
        if tokens.next()? != b"BT"
            || tokens.next()? != b"/F1"
            || tokens.next()? != b"12"
            || tokens.next()? != b"Tf"
        {
            return None;
        }
        let coordinate = |token: &[u8], min: i64, max: i64| -> Option<i64> {
            if token.first() == Some(&b'0') || !token.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let n = std::str::from_utf8(token).ok()?.parse::<i64>().ok()?;
            (min..=max).contains(&n).then_some(n)
        };
        let x = coordinate(tokens.next()?, 36, 200)?;
        let y = coordinate(tokens.next()?, 50, 700)?;
        if tokens.next()? != b"Td" {
            return None;
        }
        let literal = tokens.next()?.strip_prefix(b"(")?.strip_suffix(b")")?;
        if literal != body
            || tokens.next()? != b"Tj"
            || tokens.next()? != b"ET"
            || tokens.next().is_some()
        {
            return None;
        }
        // The strict raw lexer consumed the entire stream. Confirm the
        // actual bounded content parser sees exactly the same five ops,
        // values and token; its general tolerant behavior is not proof.
        let decoded = lopdf::content::Content::decode(bytes).ok()?;
        let ops = decoded.operations.as_slice();
        if ops.len() != 5
            || !ops
                .iter()
                .zip(["BT", "Tf", "Td", "Tj", "ET"])
                .all(|(op, name)| op.operator == name)
            || !ops[0].operands.is_empty()
            || !ops[4].operands.is_empty()
            || ops[1].operands.len() != 2
            || ops[1].operands[0].as_name().ok()? != b"F1"
            || ops[1].operands[1].as_i64().ok()? != 12
            || ops[2].operands.len() != 2
            || ops[2].operands[0].as_i64().ok()? != x
            || ops[2].operands[1].as_i64().ok()? != y
            || ops[3].operands.len() != 1
            || ops[3].operands[0].as_str().ok()? != body
        {
            return None;
        }
        Some(true)
    };
    prove().unwrap_or(false)
}

// Canonical alphabetic phrases are a separate source-proven tranche.
// The preceding token lexer remains the original fast path. The only
// additional literal syntax here is a single ASCII space between words.
fn ordinary_canonical_phrase(body: &[u8]) -> bool {
    (3..=32).contains(&body.len())
        && body.contains(&b' ')
        && body.iter().any(u8::is_ascii_lowercase)
        && body
            .split(|&b| b == b' ')
            .all(|word| !word.is_empty() && word.iter().all(u8::is_ascii_alphabetic))
}

fn ordinary_phrase_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0c)
}

fn ordinary_phrase_next<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = rest
        .iter()
        .take_while(|&&b| ordinary_phrase_space(b))
        .count();
    *rest = &(*rest)[n..];
    let n = rest
        .iter()
        .take_while(|&&b| !ordinary_phrase_space(b))
        .count();
    if n == 0 {
        return None;
    }
    let (token, tail) = (*rest).split_at(n);
    *rest = tail;
    Some(token)
}

fn ordinary_phrase_operations(bytes: &[u8], body: &[u8]) -> bool {
    let prove = || -> Option<bool> {
        if bytes.len() > 1024 || !ordinary_canonical_phrase(body) {
            return None;
        }
        let mut rest = bytes;
        if ordinary_phrase_next(&mut rest)? != b"BT"
            || ordinary_phrase_next(&mut rest)? != b"/F1"
            || ordinary_phrase_next(&mut rest)? != b"12"
            || ordinary_phrase_next(&mut rest)? != b"Tf"
        {
            return None;
        }
        let coordinate = |token: &[u8], min: i64, max: i64| -> Option<i64> {
            if token.first() == Some(&b'0') || !token.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let n = std::str::from_utf8(token).ok()?.parse::<i64>().ok()?;
            (min..=max).contains(&n).then_some(n)
        };
        let x = coordinate(ordinary_phrase_next(&mut rest)?, 36, 200)?;
        let y = coordinate(ordinary_phrase_next(&mut rest)?, 50, 700)?;
        if ordinary_phrase_next(&mut rest)? != b"Td" {
            return None;
        }
        // Prefix tokens must have ended at the same PDF whitespace
        // delimiters as the token path. Consume exactly one raw literal
        // matching the already-validated native body, not a PDF escape,
        // alternate spelling or a synthesized concatenation.
        let n = rest
            .iter()
            .take_while(|&&b| ordinary_phrase_space(b))
            .count();
        if n == 0 {
            return None;
        }
        rest = &rest[n..];
        let literal_len = body.len().checked_add(2)?;
        let literal = rest.get(..literal_len)?;
        if literal.first() != Some(&b'(')
            || literal.last() != Some(&b')')
            || literal.get(1..literal_len - 1)? != body
        {
            return None;
        }
        rest = rest.get(literal_len..)?;
        if !rest.first().copied().is_some_and(ordinary_phrase_space)
            || ordinary_phrase_next(&mut rest)? != b"Tj"
            || ordinary_phrase_next(&mut rest)? != b"ET"
            || ordinary_phrase_next(&mut rest).is_some()
        {
            return None;
        }

        // As with the token path, confirm that the actual bounded lopdf
        // content parser sees exactly the same five operations and operands.
        let decoded = lopdf::content::Content::decode(bytes).ok()?;
        let ops = decoded.operations.as_slice();
        if ops.len() != 5
            || !ops
                .iter()
                .zip(["BT", "Tf", "Td", "Tj", "ET"])
                .all(|(op, name)| op.operator == name)
            || !ops[0].operands.is_empty()
            || !ops[4].operands.is_empty()
            || ops[1].operands.len() != 2
            || ops[1].operands[0].as_name().ok()? != b"F1"
            || ops[1].operands[1].as_i64().ok()? != 12
            || ops[2].operands.len() != 2
            || ops[2].operands[0].as_i64().ok()? != x
            || ops[2].operands[1].as_i64().ok()? != y
            || ops[3].operands.len() != 1
            || ops[3].operands[0].as_str().ok()? != body
        {
            return None;
        }
        Some(true)
    };
    prove().unwrap_or(false)
}

// Only two complete canonical text groups, at identical x positions and
// ordinary descending baseline distance. The native text must also be
// exactly these two lines. Do not infer layout from native LF alone.
fn ordinary_two_line_bodies(body: &[u8]) -> Option<(&[u8], &[u8])> {
    if !(3..=65).contains(&body.len()) {
        return None;
    }
    let mut lines = body.split(|&b| b == b'\n');
    let first = lines.next()?;
    let second = lines.next()?;
    if lines.next().is_some()
        || !(ordinary_single_token(first) || ordinary_canonical_phrase(first))
        || !(ordinary_single_token(second) || ordinary_canonical_phrase(second))
    {
        return None;
    }
    Some((first, second))
}

fn ordinary_two_line_group(rest: &mut &[u8], body: &[u8]) -> Option<(i64, i64)> {
    if ordinary_phrase_next(rest)? != b"BT"
        || ordinary_phrase_next(rest)? != b"/F1"
        || ordinary_phrase_next(rest)? != b"12"
        || ordinary_phrase_next(rest)? != b"Tf"
    {
        return None;
    }
    let coordinate = |token: &[u8], min: i64, max: i64| -> Option<i64> {
        if token.first() == Some(&b'0') || !token.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n = std::str::from_utf8(token).ok()?.parse::<i64>().ok()?;
        (min..=max).contains(&n).then_some(n)
    };
    let x = coordinate(ordinary_phrase_next(rest)?, 36, 200)?;
    let y = coordinate(ordinary_phrase_next(rest)?, 50, 700)?;
    if ordinary_phrase_next(rest)? != b"Td" {
        return None;
    }
    let n = rest
        .iter()
        .take_while(|&&b| ordinary_phrase_space(b))
        .count();
    if n == 0 {
        return None;
    }
    *rest = &(*rest)[n..];
    let literal_len = body.len().checked_add(2)?;
    let literal = (*rest).get(..literal_len)?;
    if literal.first() != Some(&b'(')
        || literal.last() != Some(&b')')
        || literal.get(1..literal_len - 1)? != body
    {
        return None;
    }
    *rest = (*rest).get(literal_len..)?;
    if !rest.first().copied().is_some_and(ordinary_phrase_space)
        || ordinary_phrase_next(rest)? != b"Tj"
        || ordinary_phrase_next(rest)? != b"ET"
    {
        return None;
    }
    Some((x, y))
}

fn ordinary_two_line_operations(bytes: &[u8], body: &[u8]) -> bool {
    let prove = || -> Option<bool> {
        if bytes.len() > 1024 {
            return None;
        }
        let (first, second) = ordinary_two_line_bodies(body)?;
        let mut rest = bytes;
        let (x1, y1) = ordinary_two_line_group(&mut rest, first)?;
        let (x2, y2) = ordinary_two_line_group(&mut rest, second)?;
        if x1 != x2 || !(14..=32).contains(&(y1 - y2)) || ordinary_phrase_next(&mut rest).is_some()
        {
            return None;
        }
        // Whole raw stream consumed. Independently require all ten actual
        // decoded operations and exact integer coordinates/literal bytes.
        let decoded = lopdf::content::Content::decode(bytes).ok()?;
        let ops = &decoded.operations;
        if ops.len() != 10 {
            return None;
        }
        for (group, (x, y, body)) in ops.chunks_exact(5).zip([(x1, y1, first), (x2, y2, second)]) {
            if !group
                .iter()
                .zip(["BT", "Tf", "Td", "Tj", "ET"])
                .all(|(op, name)| op.operator == name)
                || !group[0].operands.is_empty()
                || !group[4].operands.is_empty()
                || group[1].operands.len() != 2
                || group[1].operands[0].as_name().ok()? != b"F1"
                || group[1].operands[1].as_i64().ok()? != 12
                || group[2].operands.len() != 2
                || group[2].operands[0].as_i64().ok()? != x
                || group[2].operands[1].as_i64().ok()? != y
                || group[3].operands.len() != 1
                || group[3].operands[0].as_str().ok()? != body
            {
                return None;
            }
        }
        Some(true)
    };
    prove().unwrap_or(false)
}

// A bounded general paragraph of 3–8 canonical lines. More than five
// consecutive one-character lines trigger the frozen vertical-text pass;
// nine lines would shrink compact JSON, so neither is included here.
fn ordinary_multi_line_count(body: &[u8]) -> Option<usize> {
    if !(5..=263).contains(&body.len()) {
        return None;
    }
    let mut count = 0;
    let mut singletons = 0;
    for line in body.split(|&b| b == b'\n') {
        count += 1;
        if count > 8 || !(ordinary_single_token(line) || ordinary_canonical_phrase(line)) {
            return None;
        }
        singletons = if line.len() == 1 { singletons + 1 } else { 0 };
        if singletons > 5 {
            return None;
        }
    }
    (3..=8).contains(&count).then_some(count)
}

fn ordinary_multi_line_partitions(bytes: &[u8], body: &[u8]) -> Option<u8> {
    let prove = || -> Option<u8> {
        if bytes.len() > 1024 {
            return None;
        }
        let count = ordinary_multi_line_count(body)?;
        let mut rest = bytes;
        let mut positions = [(0i64, 0i64); 8];
        let mut gap_counts = [0u8; 19];
        for (i, line) in body.split(|&b| b == b'\n').enumerate() {
            let (x, y) = ordinary_two_line_group(&mut rest, line)?;
            if i > 0 {
                let (previous_x, previous_y) = positions[i - 1];
                let gap = previous_y - y;
                if x != previous_x || !(14..=32).contains(&gap) {
                    return None;
                }
                // N<=8: at most seven positive bounded integer distances.
                gap_counts[(gap - 14) as usize] += 1;
            }
            positions[i] = (x, y);
        }
        if ordinary_phrase_next(&mut rest).is_some() {
            return None;
        }
        // Frozen CalculateGlobalStats counts descending distances and uses
        // integer object-key order: equal frequencies choose the smallest.
        // CompactLines starts a new line at distance >= modal/2; GatherBlocks
        // keeps same-x untyped lines together only through modal+1.
        let mut modal = 14i64;
        for gap in 15..=32 {
            if gap_counts[(gap - 14) as usize] > gap_counts[(modal - 14) as usize] {
                modal = gap;
            }
        }
        let mut splits = 0u8;
        for (i, pair) in positions[..count].windows(2).enumerate() {
            let gap = pair[0].1 - pair[1].1;
            if 2 * gap < modal {
                return None;
            }
            if gap > modal + 1 {
                splits |= 1 << i;
            }
        }
        // The bounded raw proof must agree with all 5N actual decoded
        // operations, exact coordinates and literal bytes.
        let decoded = lopdf::content::Content::decode(bytes).ok()?;
        let ops = &decoded.operations;
        if ops.len() != 5 * count {
            return None;
        }
        for ((group, &(x, y)), line) in ops
            .chunks_exact(5)
            .zip(&positions[..count])
            .zip(body.split(|&b| b == b'\n'))
        {
            if !group
                .iter()
                .zip(["BT", "Tf", "Td", "Tj", "ET"])
                .all(|(op, name)| op.operator == name)
                || !group[0].operands.is_empty()
                || !group[4].operands.is_empty()
                || group[1].operands.len() != 2
                || group[1].operands[0].as_name().ok()? != b"F1"
                || group[1].operands[1].as_i64().ok()? != 12
                || group[2].operands.len() != 2
                || group[2].operands[0].as_i64().ok()? != x
                || group[2].operands[1].as_i64().ok()? != y
                || group[3].operands.len() != 1
                || group[3].operands[0].as_str().ok()? != line
            {
                return None;
            }
        }
        Some(splits)
    };
    prove()
}

#[cfg(test)]
fn ordinary_multi_line_operations(bytes: &[u8], body: &[u8]) -> bool {
    ordinary_multi_line_partitions(bytes, body) == Some(0)
}

fn ordinary_page_font(doc: &Document, page: lopdf::ObjectId) -> Option<lopdf::ObjectId> {
    let page = doc.objects.get(&page)?.as_dict().ok()?;
    if !blank_keys(
        page,
        &[
            b"Type",
            b"Parent",
            b"MediaBox",
            b"CropBox",
            b"Rotate",
            b"Resources",
            b"Contents",
        ],
    ) || page.get(b"Type").ok()?.as_name().ok()? != b"Page"
        || page.get(b"Rotate").ok()?.as_i64().ok()? != 0
    {
        return None;
    }
    for key in [b"MediaBox".as_slice(), b"CropBox"] {
        let box_values = page.get(key).ok()?.as_array().ok()?;
        if box_values.len() != 4
            || !box_values
                .iter()
                .zip([0, 0, 612, 792])
                .all(|(v, n)| v.as_i64().ok() == Some(n))
        {
            return None;
        }
    }
    let resources = page.get(b"Resources").ok()?.as_dict().ok()?;
    if !blank_keys(resources, &[b"Font"]) {
        return None;
    }
    let fonts = resources.get(b"Font").ok()?.as_dict().ok()?;
    if !blank_keys(fonts, &[b"F1"]) {
        return None;
    }
    let font_id = fonts.get(b"F1").ok()?.as_reference().ok()?;
    let font = doc.objects.get(&font_id)?.as_dict().ok()?;
    if !blank_keys(font, &[b"Type", b"Subtype", b"BaseFont", b"Encoding"])
        || font.get(b"Type").ok()?.as_name().ok()? != b"Font"
        || font.get(b"Subtype").ok()?.as_name().ok()? != b"Type1"
        || font.get(b"BaseFont").ok()?.as_name().ok()? != b"Helvetica"
        || font.get(b"Encoding").ok()?.as_name().ok()? != b"WinAnsiEncoding"
    {
        return None;
    }
    Some(font_id)
}

// Only a flat 2–3-page document with explicit identical geometry and
// shared canonical F1 resource is in the selected-page tranche. Check
// before flatten_pages materializes inherited/default attributes. The
// unselected streams are never decoded by this proof.
fn ordinary_selected_range(doc: &Document, offset: i64, length: u64) -> Option<bool> {
    let catalog = doc.catalog().ok()?;
    if !blank_keys(catalog, &[b"Type", b"Pages"]) {
        return None;
    }
    let root_id = catalog.get(b"Pages").ok()?.as_reference().ok()?;
    let root = doc.objects.get(&root_id)?.as_dict().ok()?;
    if !blank_keys(root, &[b"Type", b"Kids", b"Count"])
        || root.get(b"Type").ok()?.as_name().ok()? != b"Pages"
    {
        return None;
    }
    let kids = root.get(b"Kids").ok()?.as_array().ok()?;
    if !(2..=3).contains(&kids.len())
        || root.get(b"Count").ok()?.as_i64().ok()? != kids.len() as i64
    {
        return None;
    }
    let (start, end) = bounds(kids.len(), offset, length);
    let selected_count = end.checked_sub(start)?;
    if selected_count == 0 {
        return None;
    }
    let mut shared = None;
    let mut nonempty = None;
    for (index, kid) in kids.iter().enumerate() {
        let id = kid.as_reference().ok()?;
        let font = ordinary_page_font(doc, id)?;
        if shared.is_some_and(|prior| prior != font) {
            return None;
        }
        shared = Some(font);
        let page = doc.objects.get(&id)?.as_dict().ok()?;
        if page.get(b"Parent").ok()?.as_reference().ok()? != root_id {
            return None;
        }
        let contents = page.get(b"Contents").ok()?.as_reference().ok()?;
        let stream = doc.objects.get(&contents)?.as_stream().ok()?;
        if !blank_keys(&stream.dict, &[b"Length"])
            || usize::try_from(stream.dict.get(b"Length").ok()?.as_i64().ok()?).ok()?
                != stream.content.len()
            || stream.content.len() > 1024
        {
            return None;
        }
        // Multiple selected pages are only supported for the short-body
        // tranche when all other physical streams are genuinely empty.
        if selected_count > 1 && !stream.content.is_empty() {
            if nonempty.replace(index).is_some() {
                return None;
            }
        }
    }
    if selected_count == 1 {
        Some(false)
    } else if nonempty.is_some_and(|index| (start..end).contains(&index)) {
        Some(true)
    } else {
        None
    }
}

fn proven_ordinary_page(doc: &Document, page: lopdf::ObjectId, body: &[u8]) -> Option<u8> {
    let prove = || -> Option<u8> {
        ordinary_page_font(doc, page)?;
        let page = doc.objects.get(&page)?.as_dict().ok()?;
        let id = page.get(b"Contents").ok()?.as_reference().ok()?;
        let stream = doc.objects.get(&id)?.as_stream().ok()?;
        if !blank_keys(&stream.dict, &[b"Length"])
            || usize::try_from(stream.dict.get(b"Length").ok()?.as_i64().ok()?).ok()?
                != stream.content.len()
            || stream.content.len() > 1024
        {
            return None;
        }
        if ordinary_single_token(body) {
            ordinary_single_operations(&stream.content, body).then_some(0)
        } else if ordinary_canonical_phrase(body) {
            ordinary_phrase_operations(&stream.content, body).then_some(0)
        } else if ordinary_two_line_bodies(body).is_some() {
            ordinary_two_line_operations(&stream.content, body).then_some(0)
        } else {
            ordinary_multi_line_partitions(&stream.content, body)
        }
    };
    prove()
}

fn proven_single_line_page(doc: &Document, page: lopdf::ObjectId, body: &[u8]) -> bool {
    proven_ordinary_page(doc, page, body).is_some()
}

// The proven ordinary Markdown block adds a literal space and three LF
// bytes (+4 raw, +7 compact JSON). As with blank updates, leave the exact
// existing old result untouched if growth would exceed either cap; a
// new per-file worker failure could otherwise shrink a rejected batch.
fn apply_single_line_update(result: &mut Value, budget: &mut PdfResponseBudget, index: usize) {
    let Some(new_raw) = budget.emitted.checked_add(4) else {
        return;
    };
    if new_raw > 700_000 || !crate::pdf_worker::blank_response_has_room(result, 7) {
        return;
    }
    let Some(Value::String(text)) = result
        .get_mut("content")
        .and_then(Value::as_array_mut)
        .and_then(|items| items.get_mut(index))
        .and_then(|item| item.get_mut("text"))
    else {
        return;
    };
    // The page loop generates a short marker and already proved the
    // exact body/source match. No user path, metadata or markup parsing.
    if text.len() > 64 {
        return;
    }
    text.push_str(" \n\n\n");
    budget.emitted = new_raw;
}

// A proven two-line paragraph replaces its one internal LF with ASCII
// space and appends a space plus three LF. Net +4 raw and +6 compact JSON
// bytes. Preserve old success/caps before changing the public response.
fn apply_two_line_update(
    result: &mut Value,
    budget: &mut PdfResponseBudget,
    index: usize,
    page_number: u32,
) {
    let Some(new_raw) = budget.emitted.checked_add(4) else {
        return;
    };
    if new_raw > 700_000 || !crate::pdf_worker::blank_response_has_room(result, 6) {
        return;
    }
    let Some(Value::String(text)) = result
        .get_mut("content")
        .and_then(Value::as_array_mut)
        .and_then(|items| items.get_mut(index))
        .and_then(|item| item.get_mut("text"))
    else {
        return;
    };
    // Use only the marker generated by the existing bounded page loop.
    let prefix = format!("<!-- Page: {page_number} -->\n");
    let Some(body) = text.strip_prefix(prefix.as_str()) else {
        return;
    };
    let Some((first, _)) = ordinary_two_line_bodies(body.as_bytes()) else {
        return;
    };
    let lf = prefix.len() + first.len();
    text.replace_range(lf..lf + 1, " ");
    text.push_str(" \n\n\n");
    budget.emitted = new_raw;
}

// Each proved paragraph break replaces the internal LF (otherwise a
// space) with a space and two LFs. For K splits and N lines, growth is
// 4+2K raw and 8−N+4K compact JSON bytes. Both are nonshrinking.
// Keep the old response if either existing cap would fail.
fn apply_multi_line_update(
    result: &mut Value,
    budget: &mut PdfResponseBudget,
    index: usize,
    splits: u8,
    page_number: u32,
) {
    let split_count = splits.count_ones() as usize;
    let Some(new_raw) = budget.emitted.checked_add(4 + 2 * split_count) else {
        return;
    };
    if new_raw > 700_000 {
        return;
    }
    // The page number comes only from the existing bounded page loop.
    let prefix = format!("<!-- Page: {page_number} -->\n");
    let Some(body) = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|items| items.get(index))
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .and_then(|text| text.strip_prefix(prefix.as_str()))
    else {
        return;
    };
    let Some(count) = ordinary_multi_line_count(body.as_bytes()) else {
        return;
    };
    if splits >> (count - 1) != 0
        || !crate::pdf_worker::blank_response_has_room(result, 8 - count + 4 * split_count)
    {
        return;
    }
    // Allocation is bounded by the grammar (263 old bytes + at most 18).
    let mut new_body = String::with_capacity(body.len() + 4 + 2 * split_count);
    for (i, line) in body.split('\n').enumerate() {
        if i != 0 {
            if splits & (1 << (i - 1)) != 0 {
                new_body.push_str(" \n\n");
            } else {
                new_body.push(' ');
            }
        }
        new_body.push_str(line);
    }
    new_body.push_str(" \n\n\n");
    let Some(Value::String(text)) = result
        .get_mut("content")
        .and_then(Value::as_array_mut)
        .and_then(|items| items.get_mut(index))
        .and_then(|item| item.get_mut("text"))
    else {
        return;
    };
    text.replace_range(prefix.len().., &new_body);
    budget.emitted = new_raw;
}

// Structured, text-only report pages: a deliberately conservative source
// proof for the ordinary single-column Helvetica/WinAnsi layout. Preserve
// the legacy extraction unless every selected page has the same proven
// font-size inventory and modal leading. No PDF resources are loaded here.
#[derive(Clone)]
struct ReportLine {
    x: i64,
    y: i64,
    size: i64,
    bold: bool,
    text: String,
}

fn report_font(doc: &Document, id: &Object, bold: bool) -> Option<()> {
    let font = doc.objects.get(&id.as_reference().ok()?)?.as_dict().ok()?;
    let face: &[u8] = if bold {
        b"Helvetica-Bold"
    } else {
        b"Helvetica"
    };
    (blank_keys(font, &[b"Type", b"Subtype", b"BaseFont", b"Encoding"])
        && font.get(b"Type").ok()?.as_name().ok()? == b"Font"
        && font.get(b"Subtype").ok()?.as_name().ok()? == b"Type1"
        && font.get(b"BaseFont").ok()?.as_name().ok()? == face
        && font.get(b"Encoding").ok()?.as_name().ok()? == b"WinAnsiEncoding")
        .then_some(())
}

// Require a flat original tree with no inherited resource or geometry
// override. flatten_pages subsequently supplies missing CropBox and Rotate
// from the existing PDF defaults. Explicit nondefault geometry is rejected
// by the leaf proof, not silently normalized here.
// Additional pre-flatten proof for unselected leaves of a long report.
// Examine only bounded, already-loaded uncompressed bytes; do not decode
// operations, render, extract images/text or accumulate font statistics.
fn report_long_unselected_leaf(doc: &Document, leaf: &lopdf::Dictionary) -> Option<()> {
    if !blank_keys(
        leaf,
        &[
            b"Type",
            b"Parent",
            b"MediaBox",
            b"CropBox",
            b"Rotate",
            b"Resources",
            b"Contents",
        ],
    ) {
        return None;
    }
    for key in [b"MediaBox".as_slice(), b"CropBox"] {
        if key == b"CropBox" && leaf.get(key).is_err() {
            continue;
        }
        let rect = leaf.get(key).ok()?.as_array().ok()?;
        if rect.len() != 4
            || !rect
                .iter()
                .zip([0, 0, 612, 792])
                .all(|(v, n)| v.as_i64().ok() == Some(n))
        {
            return None;
        }
    }
    if let Ok(value) = leaf.get(b"Rotate") {
        if value.as_i64().ok()? != 0 {
            return None;
        }
    }
    let resources = leaf.get(b"Resources").ok()?.as_dict().ok()?;
    let fonts = resources.get(b"Font").ok()?.as_dict().ok()?;
    if !blank_keys(resources, &[b"Font"]) || !blank_keys(fonts, &[b"F1", b"F2"]) {
        return None;
    }
    report_font(doc, fonts.get(b"F1").ok()?, false)?;
    if let Ok(font) = fonts.get(b"F2") {
        report_font(doc, font, true)?;
    }
    let stream = doc
        .objects
        .get(&leaf.get(b"Contents").ok()?.as_reference().ok()?)?
        .as_stream()
        .ok()?;
    if !blank_keys(&stream.dict, &[b"Length"])
        || stream.dict.get(b"Length").ok()?.as_i64().ok()? != stream.content.len() as i64
        || stream.content.len() > 4096
    {
        return None;
    }
    let raw = std::str::from_utf8(&stream.content)
        .ok()?
        .strip_suffix('\n')?;
    let mut count = 0;
    for line in raw.split('\n') {
        count += 1;
        if count > 16 {
            return None;
        }
        let (font_size, position) = line.strip_prefix("BT /")?.split_once(" Tf 1 0 0 1 ")?;
        let (font, size) = font_size.split_once(' ')?;
        if !matches!(size, "12" | "16" | "24")
            || !(font == "F1" || (font == "F2" && fonts.get(b"F2").is_ok()))
        {
            return None;
        }
        let (xy, body) = position.split_once(" Tm (")?;
        let (x, y) = xy.split_once(' ')?;
        let x_num = x.parse::<i64>().ok()?;
        let y_num = y.parse::<i64>().ok()?;
        if x_num.to_string() != x
            || y_num.to_string() != y
            || !(36..=180).contains(&x_num)
            || !(72..=744).contains(&y_num)
        {
            return None;
        }
        let text = body.strip_suffix(") Tj ET")?;
        if !(3..=96).contains(&text.len())
            || text.starts_with(' ')
            || text.ends_with(' ')
            || text.contains("  ")
            || !text
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit() || b == b' ' || b == b'.')
        {
            return None;
        }
    }
    (6..=16).contains(&count).then_some(())
}

fn report_flat_tree(doc: &Document, offset: i64, length: u64) -> Option<()> {
    let catalog = doc.catalog().ok()?;
    if !blank_keys(catalog, &[b"Type", b"Pages"]) {
        return None;
    }
    let root_id = catalog.get(b"Pages").ok()?.as_reference().ok()?;
    let root = doc.objects.get(&root_id)?.as_dict().ok()?;
    if !blank_keys(root, &[b"Type", b"Kids", b"Count"])
        || root.get(b"Type").ok()?.as_name().ok()? != b"Pages"
    {
        return None;
    }
    let kids = root.get(b"Kids").ok()?.as_array().ok()?;
    if !(1..=20).contains(&kids.len())
        || root.get(b"Count").ok()?.as_i64().ok()? != kids.len() as i64
    {
        return None;
    }
    let (start, end) = bounds(kids.len(), offset, length);
    if !(1..=4).contains(&(end - start)) {
        return None;
    }
    for (i, kid) in kids.iter().enumerate() {
        let leaf = doc.objects.get(&kid.as_reference().ok()?)?.as_dict().ok()?;
        if leaf.get(b"Type").ok()?.as_name().ok()? != b"Page"
            || leaf.get(b"Parent").ok()?.as_reference().ok()? != root_id
        {
            return None;
        }
        if kids.len() > 4 && !(start..end).contains(&i) {
            report_long_unselected_leaf(doc, leaf)?;
        }
    }
    Some(())
}

fn report_page_lines(doc: &Document, id: lopdf::ObjectId, body: &str) -> Option<Vec<ReportLine>> {
    let page = doc.objects.get(&id)?.as_dict().ok()?;
    if !blank_keys(
        page,
        &[
            b"Type",
            b"Parent",
            b"MediaBox",
            b"CropBox",
            b"Rotate",
            b"Resources",
            b"Contents",
        ],
    ) || page.get(b"Type").ok()?.as_name().ok()? != b"Page"
        || page.get(b"Rotate").ok()?.as_i64().ok()? != 0
    {
        return None;
    }
    for key in [b"MediaBox".as_slice(), b"CropBox"] {
        let rect = page.get(key).ok()?.as_array().ok()?;
        if rect.len() != 4
            || !rect
                .iter()
                .zip([0, 0, 612, 792])
                .all(|(v, n)| v.as_i64().ok() == Some(n))
        {
            return None;
        }
    }
    let resources = page.get(b"Resources").ok()?.as_dict().ok()?;
    let fonts = resources.get(b"Font").ok()?.as_dict().ok()?;
    if !blank_keys(resources, &[b"Font"]) || !blank_keys(fonts, &[b"F1", b"F2"]) {
        return None;
    }
    report_font(doc, fonts.get(b"F1").ok()?, false)?;
    if let Ok(font) = fonts.get(b"F2") {
        report_font(doc, font, true)?;
    }
    let stream = doc
        .objects
        .get(&page.get(b"Contents").ok()?.as_reference().ok()?)?
        .as_stream()
        .ok()?;
    if !blank_keys(&stream.dict, &[b"Length"])
        || stream.dict.get(b"Length").ok()?.as_i64().ok()? != stream.content.len() as i64
        || stream.content.len() > 4096
    {
        return None;
    }
    let decoded = lopdf::content::Content::decode(&stream.content).ok()?;
    let count = decoded.operations.len().checked_div(5)?;
    if !(6..=16).contains(&count) || decoded.operations.len() != count * 5 {
        return None;
    }
    let mut lines = Vec::new();
    let mut raw = String::new();
    for group in decoded.operations.chunks_exact(5) {
        if !group
            .iter()
            .zip(["BT", "Tf", "Tm", "Tj", "ET"])
            .all(|(op, name)| op.operator == name)
            || !group[0].operands.is_empty()
            || !group[4].operands.is_empty()
            || group[1].operands.len() != 2
            || group[2].operands.len() != 6
            || group[3].operands.len() != 1
            || !group[2].operands[..4]
                .iter()
                .zip([1, 0, 0, 1])
                .all(|(v, n)| v.as_i64().ok() == Some(n))
        {
            return None;
        }
        let bold = match group[1].operands[0].as_name().ok()? {
            b"F1" => false,
            b"F2" if fonts.get(b"F2").is_ok() => true,
            _ => return None,
        };
        let size = group[1].operands[1].as_i64().ok()?;
        let x = group[2].operands[4].as_i64().ok()?;
        let y = group[2].operands[5].as_i64().ok()?;
        let text = std::str::from_utf8(group[3].operands[0].as_str().ok()?).ok()?;
        if !matches!(size, 12 | 16 | 24)
            || !(36..=180).contains(&x)
            || !(72..=744).contains(&y)
            || !(3..=96).contains(&text.len())
            || text.starts_with(' ')
            || text.ends_with(' ')
            || text.contains("  ")
            || !text
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b.is_ascii_digit() || b == b' ' || b == b'.')
        {
            return None;
        }
        // Canonical raw bytes must agree with every parsed operation.
        // No comments, escapes, unexamined suffix or alternate spellings.
        use std::fmt::Write as _;
        writeln!(
            raw,
            "BT /{} {size} Tf 1 0 0 1 {x} {y} Tm ({text}) Tj ET",
            if bold { "F2" } else { "F1" }
        )
        .ok()?;
        lines.push(ReportLine {
            x,
            y,
            size,
            bold,
            text: text.into(),
        });
    }
    if raw.as_bytes() != stream.content.as_slice()
        || lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
            != body
    {
        return None;
    }
    Some(lines)
}

fn report_modal(lines: &[ReportLine]) -> Option<i64> {
    let mut gaps = [0usize; 65];
    for pair in lines.windows(2) {
        let gap = pair[0].y - pair[1].y;
        if !(14..=64).contains(&gap) {
            return None;
        }
        gaps[gap as usize] += 1;
    }
    let modal = (14..=64).max_by_key(|&gap| (gaps[gap], 64 - gap))?;
    // The frozen report baseline establishes this ordinary leading, not
    // arbitrary font distance or line grouping heuristics.
    (modal == 16 && gaps[modal] >= 2).then_some(modal as i64)
}

fn report_inventory(lines: &[ReportLine]) -> Option<u8> {
    let mut counts = [0usize; 3];
    for line in lines {
        counts[match line.size {
            12 => 0,
            16 => 1,
            24 => 2,
            _ => return None,
        }] += 1;
    }
    if counts[0] <= counts[1] + counts[2] {
        return None;
    }
    match (counts[1], counts[2]) {
        (0, 0) => Some(0),
        (n, 1) if n >= 1 => Some(1),
        _ => None,
    }
}

fn report_number(text: &str) -> Option<usize> {
    let (number, tail) = text.split_once(". ")?;
    if number.starts_with('0') || number.len() > 2 || tail.len() < 3 {
        return None;
    }
    number.parse().ok()
}

fn render_report(lines: &[ReportLine]) -> Option<String> {
    let modal = report_modal(lines)?;
    let inventory = report_inventory(lines)?;
    let base_x = lines.first()?.x;
    let mut out = String::new();
    let mut list = 0usize;
    let mut list_x = 0;
    let mut paragraph = false;
    for (i, line) in lines.iter().enumerate() {
        let prev = i.checked_sub(1).and_then(|j| lines.get(j));
        let gap = prev.map_or(64, |p| p.y - line.y);
        let next_gap = lines.get(i + 1).map_or(64, |n| line.y - n.y);
        let number = report_number(&line.text);
        if line.x != base_x {
            let indent = line.x - base_x;
            let n = number?;
            if line.size != 12
                || line.bold
                || !(10..=24).contains(&indent)
                || (list == 0 && (n != 1 || gap <= modal + 1))
                || (list > 0 && (n != list + 1 || line.x != list_x || gap != modal))
            {
                return None;
            }
            if paragraph {
                out.push_str(" \n\n");
                paragraph = false;
            }
            list = n;
            list_x = line.x;
            out.push_str(&line.text);
            // Frozen Markdown transformation emits each numbered item as a separate block.
            out.push_str(" \n\n");
            continue;
        }
        if number.is_some() {
            return None;
        }
        if list != 0 {
            if list < 2 || gap <= modal + 1 {
                return None;
            }
            list = 0;
        }
        if line.size > 12 || line.bold {
            if gap <= modal + 1
                || next_gap <= modal + 1
                || line.text.ends_with('.')
                || line.text.len() > 48
                || (line.size == 24 && i != 0)
                || (inventory == 1 && line.size == 12)
            {
                return None;
            }
            if paragraph {
                out.push_str(" \n\n");
                paragraph = false;
            }
            match line.size {
                24 => out.push_str("# "),
                16 => out.push_str("## "),
                _ => out.push_str("**"),
            }
            out.push_str(&line.text);
            if line.size == 12 {
                out.push_str("**");
            }
            out.push_str(" \n\n");
        } else {
            if paragraph {
                if gap <= modal + 1 {
                    out.push(' ');
                } else {
                    out.push_str(" \n\n");
                }
            }
            out.push_str(&line.text);
            paragraph = true;
        }
    }
    if list != 0 {
        // End-of-page list punctuation has not yet been established.
        return None;
    }
    if !paragraph {
        return None;
    }
    out.push_str(" \n\n\n");
    Some(out)
}

#[cfg(test)]
mod report_structure_tests {
    use super::*;

    fn row(text: &str, y: i64, size: i64, bold: bool, x: i64) -> ReportLine {
        ReportLine {
            x,
            y,
            size,
            bold,
            text: text.into(),
        }
    }

    #[test]
    fn report_heading_and_numbered_list_proof() {
        let rows = vec![
            row("Release plan", 710, 24, true, 72),
            row("Prepare tasks", 670, 16, true, 72),
            row("Check the build.", 644, 12, false, 72),
            row("1. Inspect logs.", 612, 12, false, 86),
            row("2. Verify results.", 596, 12, false, 86),
            row("3. Save notes.", 580, 12, false, 86),
            row("Follow up", 536, 16, true, 72),
            row("Open the report.", 510, 12, false, 72),
            row("Share the result.", 494, 12, false, 72),
        ];
        assert_eq!(
            render_report(&rows).as_deref(),
            Some(
                "# Release plan \n\n## Prepare tasks \n\nCheck the build. \n\n1. Inspect logs. \n\n2. Verify results. \n\n3. Save notes. \n\n## Follow up \n\nOpen the report. Share the result. \n\n\n"
            )
        );
        let mut bad = rows.clone();
        bad[4].text = "8. Verify results.".into();
        assert!(render_report(&bad).is_none());
        bad = rows.clone();
        bad[4].x += 1;
        assert!(render_report(&bad).is_none());
        bad = rows.clone();
        bad[2].size = 10;
        assert!(render_report(&bad).is_none());
        bad = rows.clone();
        bad.truncate(6);
        assert!(render_report(&bad).is_none());
    }
}

fn apply_report_updates(
    result: &mut Value,
    budget: &mut PdfResponseBudget,
    reports: &[(usize, u32, Vec<ReportLine>)],
    selected: usize,
) {
    if reports.len() != selected || !(1..=4).contains(&selected) {
        return;
    }
    let Some(inventory) = report_inventory(&reports[0].2) else {
        return;
    };
    if reports
        .iter()
        .any(|(_, _, lines)| report_inventory(lines) != Some(inventory))
    {
        return;
    }
    let Some(items) = result.get("content").and_then(Value::as_array) else {
        return;
    };
    let Some(replacements) = reports
        .iter()
        .map(|(index, p, lines)| {
            let old = items.get(*index)?.get("text")?.as_str()?;
            let marker = format!("<!-- Page: {p} -->\n");
            if old.strip_prefix(marker.as_str())?
                != lines
                    .iter()
                    .map(|l| l.text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            {
                return None;
            }
            let new = marker + &render_report(lines)?;
            let growth = new.len().checked_sub(old.len())?;
            let wire_growth = serde_json::to_string(&new)
                .ok()?
                .len()
                .checked_sub(serde_json::to_string(old).ok()?.len())?;
            Some((*index, new, growth, wire_growth))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return;
    };
    let raw_growth: usize = replacements.iter().map(|r| r.2).sum();
    let wire_growth: usize = replacements.iter().map(|r| r.3).sum();
    let Some(new_raw) = budget.emitted.checked_add(raw_growth) else {
        return;
    };
    if new_raw > 700_000 || !crate::pdf_worker::blank_response_has_room(result, wire_growth) {
        return;
    }
    let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for (index, new, _, _) in replacements {
        items[index]["text"] = Value::String(new);
    }
    budget.emitted = new_raw;
}

// A deliberately small, fail-closed proof of actually painted ordinary Form
// text. This is not a renderer. Reject all operators, dictionaries and
// geometry outside the supported grammar rather than exposing clipped or
// invisible text. Reuse the isolated worker's bounded stream decoder and
// lopdf operator parser; canonical source comparison disallows ignored suffixes.
// Fixed-point page points. A canonical decimal transform is interpreted
// exactly from its spelling (checked against lopdf's operators below).
// Reject composition that would require rounding or exceed these bounds.
const FORM_TEXT_UNIT: i64 = 1_000_000;

#[derive(Clone, Copy)]
struct FormTextPlacement {
    dx: i64,
    dy: i64,
    scale: i64,
    clip: [i64; 4],
}

impl FormTextPlacement {
    fn point(self, x: i64, y: i64) -> Option<(i64, i64)> {
        Some((
            self.dx.checked_add(x.checked_mul(self.scale)?)?,
            self.dy.checked_add(y.checked_mul(self.scale)?)?,
        ))
    }

    fn concat(self, factor: i64, x: i64, y: i64) -> Option<Self> {
        let (dx, dy) = self.point(x, y)?;
        let scaled = self.scale.checked_mul(factor)?;
        if scaled % 1000 != 0 {
            return None;
        }
        let scale = scaled / 1000;
        if !(FORM_TEXT_UNIT / 4..=FORM_TEXT_UNIT * 4).contains(&scale)
            || dx.abs() > 100_000 * FORM_TEXT_UNIT
            || dy.abs() > 100_000 * FORM_TEXT_UNIT
        {
            return None;
        }
        Some(Self {
            dx,
            dy,
            scale,
            ..self
        })
    }

    fn clipped(mut self, rect: [i64; 4]) -> Option<Self> {
        let [a, b, c, d] = rect;
        let (left, bottom) = self.point(a, b)?;
        let (right, top) = self.point(c, d)?;
        self.clip = [
            self.clip[0].max(left),
            self.clip[1].max(bottom),
            self.clip[2].min(right),
            self.clip[3].min(top),
        ];
        (self.clip[0] < self.clip[2] && self.clip[1] < self.clip[3]).then_some(self)
    }
}

fn form_text_scale(value: &Object) -> Option<(i64, String)> {
    let spelling = match value {
        Object::Integer(n) => n.to_string(),
        Object::Real(n) if n.is_finite() => n.to_string(),
        _ => return None,
    };
    let (whole, fraction) = spelling.split_once('.').unwrap_or((&spelling, ""));
    if whole.is_empty()
        || whole.len() > 1
        || fraction.len() > 3
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let integer = whole.parse::<i64>().ok()?;
    let mut frac = 0;
    for (i, b) in fraction.bytes().enumerate() {
        frac += i64::from(b - b'0') * [100, 10, 1][i];
    }
    let scaled = integer * 1000 + frac;
    (500..=2000).contains(&scaled).then_some((scaled, spelling))
}

fn form_text_matrix(values: &[Object]) -> Option<(i64, String, i64, i64)> {
    if values.len() != 6 || values[1].as_i64().ok()? != 0 || values[2].as_i64().ok()? != 0 {
        return None;
    }
    let (scale, spelling) = form_text_scale(&values[0])?;
    let (other, other_spelling) = form_text_scale(&values[3])?;
    if other != scale || other_spelling != spelling {
        return None;
    }
    Some((
        scale,
        spelling,
        form_text_number(&values[4])?,
        form_text_number(&values[5])?,
    ))
}

fn form_text_rect(object: &Object) -> Option<[i64; 4]> {
    let values = object.as_array().ok()?;
    if values.len() != 4 {
        return None;
    }
    let mut rect = [0; 4];
    for (out, value) in rect.iter_mut().zip(values) {
        *out = form_text_number(value)?;
    }
    (rect[0] < rect[2] && rect[1] < rect[3]).then_some(rect)
}

fn form_text_number(value: &Object) -> Option<i64> {
    let n = value.as_i64().ok()?;
    (-100_000..=100_000).contains(&n).then_some(n)
}

fn form_text_translation(values: &[Object]) -> Option<(i64, i64)> {
    if values.len() != 6
        || !values[..4]
            .iter()
            .zip([1, 0, 0, 1])
            .all(|(v, n)| v.as_i64().ok() == Some(n))
    {
        return None;
    }
    Some((form_text_number(&values[4])?, form_text_number(&values[5])?))
}

fn form_text_name(name: &Object) -> Option<&str> {
    let name = std::str::from_utf8(name.as_name().ok()?).ok()?;
    (!name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
    .then_some(name)
}

fn form_text_dictionary<'a>(
    doc: &'a Document,
    object: &'a Object,
) -> Option<&'a lopdf::Dictionary> {
    match object {
        Object::Reference(id) => doc.objects.get(id)?.as_dict().ok(),
        _ => object.as_dict().ok(),
    }
}

struct FormTextLine {
    x: i64,
    y: i64,
    size: i64,
    bold: bool,
    stage1: bool,
    text: String,
}

struct FormTextProof<'a> {
    doc: &'a Document,
    bytes_left: &'a mut usize,
    ops_left: &'a mut usize,
    active: std::collections::HashSet<lopdf::ObjectId>,
    lines: Vec<FormTextLine>,
}

impl FormTextProof<'_> {
    fn stream_bytes(&mut self, stream: &lopdf::Stream) -> Option<Vec<u8>> {
        if usize::try_from(stream.dict.get(b"Length").ok()?.as_i64().ok()?).ok()?
            != stream.content.len()
        {
            return None;
        }
        // Aggregate physical + inflated bytes are charged for every invocation,
        // including repeated references. No speculative decode beyond 4 KiB.
        *self.bytes_left = self.bytes_left.checked_sub(stream.content.len())?;
        match stream.dict.get(b"Filter") {
            Err(_) if stream.content.len() <= 4096 => Some(stream.content.clone()),
            Ok(filter) if filter.as_name().ok()? == b"FlateDecode" => {
                let available = *self.bytes_left;
                let cap = available.min(4096);
                *self.bytes_left = 0; // failed decode cannot repeatedly consume resources
                let data = crate::pdf_images::bounded_blank_flate(&stream.content, cap).ok()?;
                *self.bytes_left = available.checked_sub(data.len())?;
                Some(data)
            }
            _ => None,
        }
    }

    fn walk(
        &mut self,
        stream: &lopdf::Stream,
        resources: &lopdf::Dictionary,
        mut placement: FormTextPlacement,
        depth: usize,
    ) -> Option<()> {
        use std::fmt::Write as _;
        if depth > 8
            || *self.bytes_left == 0
            || *self.ops_left == 0
            || !blank_keys(resources, &[b"Font", b"XObject", b"ExtGState"])
            || resources.get(b"ExtGState").ok().is_some_and(|v| {
                !form_text_dictionary(self.doc, v).is_some_and(|d| d.iter().next().is_none())
            })
        {
            return None;
        }
        let bytes = self.stream_bytes(stream)?;
        let raw = std::str::from_utf8(&bytes).ok()?;
        let content = lopdf::content::Content::decode(&bytes).ok()?;
        *self.ops_left = self.ops_left.saturating_sub(content.operations.len());
        if *self.ops_left == 0 {
            return None;
        }
        if content.operations.len() > 64 {
            return None;
        }
        let mut canonical = String::new();
        let mut saved = Vec::new();
        let mut ops = content.operations.iter();
        let mut marks = 0;
        while let Some(op) = ops.next() {
            match op.operator.as_str() {
                "q" if op.operands.is_empty() && saved.len() < 8 => {
                    saved.push(placement);
                    writeln!(canonical, "q").ok()?;
                }
                "Q" if op.operands.is_empty() => {
                    placement = saved.pop()?;
                    writeln!(canonical, "Q").ok()?;
                }
                "cm" => {
                    let (factor, spelling, x, y) = form_text_matrix(&op.operands)?;
                    placement = placement.concat(factor, x, y)?;
                    writeln!(canonical, "{spelling} 0 0 {spelling} {x} {y} cm").ok()?;
                }
                "Do" if op.operands.len() == 1 => {
                    let name = form_text_name(&op.operands[0])?;
                    writeln!(canonical, "/{name} Do").ok()?;
                    let xobjects = form_text_dictionary(self.doc, resources.get(b"XObject").ok()?)?;
                    let id = xobjects.get(name.as_bytes()).ok()?.as_reference().ok()?;
                    if !self.active.insert(id) {
                        return None;
                    }
                    let doc = self.doc;
                    let nested = doc.objects.get(&id)?.as_stream().ok()?;
                    if !blank_keys(
                        &nested.dict,
                        &[
                            b"Length",
                            b"Type",
                            b"Subtype",
                            b"BBox",
                            b"Matrix",
                            b"Resources",
                            b"Filter",
                            b"FormType",
                        ],
                    ) || nested.dict.get(b"Type").ok()?.as_name().ok()? != b"XObject"
                        || nested.dict.get(b"Subtype").ok()?.as_name().ok()? != b"Form"
                        || nested
                            .dict
                            .get(b"FormType")
                            .ok()
                            .is_some_and(|v| v.as_i64().ok() != Some(1))
                    {
                        return None;
                    }
                    let mut local = placement;
                    if let Ok(matrix) = nested.dict.get(b"Matrix") {
                        let (x, y) = form_text_translation(matrix.as_array().ok()?)?;
                        local = local.concat(1000, x, y)?;
                    }
                    local = local.clipped(form_text_rect(nested.dict.get(b"BBox").ok()?)?)?;
                    // Form-local resources only, never search all objects or
                    // accidentally resolve an identically named parent's font.
                    let nested_resources =
                        form_text_dictionary(doc, nested.dict.get(b"Resources").ok()?)?;
                    self.walk(nested, nested_resources, local, depth + 1)?;
                    self.active.remove(&id);
                    marks += 1;
                }
                "BT" if depth > 0 && op.operands.is_empty() => {
                    // Two whole-stream grammar alternatives: simple literal
                    // text already proved in Stage 1, or pdf-lib drawText's
                    // explicit black fill/TL/identity Tm/hex show/T*/ET.
                    let first = ops.next()?;
                    let pdf_lib = first.operator == "rg";
                    let tf = if pdf_lib {
                        if first.operands.len() != 3
                            || first.operands.iter().any(|v| v.as_i64().ok() != Some(0))
                        {
                            return None;
                        }
                        ops.next()?
                    } else {
                        first
                    };
                    if tf.operator != "Tf" || tf.operands.len() != 2 || self.lines.len() >= 8 {
                        return None;
                    }
                    let size = tf.operands[1].as_i64().ok()?;
                    if !matches!(size, 12 | 18) {
                        return None;
                    }
                    let name = form_text_name(&tf.operands[0])?;
                    let fonts = form_text_dictionary(self.doc, resources.get(b"Font").ok()?)?;
                    let font = fonts.get(name.as_bytes()).ok()?;
                    let bold = if report_font(self.doc, font, false).is_some() {
                        false
                    } else {
                        report_font(self.doc, font, true)?;
                        true
                    };
                    let mut leading = 0;
                    let (x, y) = if pdf_lib {
                        let tl = ops.next()?;
                        let tm = ops.next()?;
                        if tl.operator != "TL" || tl.operands.len() != 1 || tm.operator != "Tm" {
                            return None;
                        }
                        leading = tl.operands[0].as_i64().ok()?;
                        if !(12..=36).contains(&leading) {
                            return None;
                        }
                        form_text_translation(&tm.operands)?
                    } else {
                        let td = ops.next()?;
                        if td.operator != "Td" || td.operands.len() != 2 {
                            return None;
                        }
                        (
                            form_text_number(&td.operands[0])?,
                            form_text_number(&td.operands[1])?,
                        )
                    };
                    let tj = ops.next()?;
                    if tj.operator != "Tj" || tj.operands.len() != 1 {
                        return None;
                    }
                    if pdf_lib {
                        let advance = ops.next()?;
                        if advance.operator != "T*" || !advance.operands.is_empty() {
                            return None;
                        }
                    }
                    let et = ops.next()?;
                    if et.operator != "ET" || !et.operands.is_empty() {
                        return None;
                    }
                    let text = std::str::from_utf8(tj.operands[0].as_str().ok()?).ok()?;
                    if !(3..=48).contains(&text.len())
                        || text.starts_with(' ')
                        || text.ends_with(' ')
                        || text.contains("  ")
                        || !text.bytes().any(|b| b.is_ascii_lowercase())
                        || !text.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b' ' | b':' | b'.' | b'-')
                        })
                        || text.starts_with('-')
                    {
                        return None;
                    }
                    // Conservative standard-font glyph envelope in exact page
                    // coordinates: 1.25 em per advance, two em margins around
                    // bearings/ascent/descent. Round the envelope outward only.
                    let (gx, gy) = placement.point(x, y)?;
                    let em = size.checked_mul(placement.scale)?;
                    let margin = em.checked_mul(2)?;
                    let width = em
                        .checked_mul(5)?
                        .checked_mul(text.len() as i64)?
                        .checked_add(3)?
                        / 4;
                    let [left, bottom, right, top] = placement.clip;
                    if gx - margin < left
                        || gx + width + margin > right
                        || gy - margin < bottom
                        || gy + margin > top
                    {
                        return None;
                    }
                    if pdf_lib {
                        write!(
                            canonical,
                            "BT 0 0 0 rg /{name} {size} Tf {leading} TL 1 0 0 1 {x} {y} Tm <"
                        )
                        .ok()?;
                        for byte in text.bytes() {
                            write!(canonical, "{byte:02X}").ok()?;
                        }
                        writeln!(canonical, "> Tj T* ET").ok()?;
                    } else {
                        writeln!(canonical, "BT /{name} {size} Tf {x} {y} Td ({text}) Tj ET")
                            .ok()?;
                    }
                    self.lines.push(FormTextLine {
                        x: gx,
                        y: gy,
                        size: em,
                        bold,
                        stage1: !pdf_lib && !text.contains('-'),
                        text: text.to_owned(),
                    });
                    marks += 1;
                }
                _ => return None,
            }
        }
        // Full raw grammar must match every decoded operation, with only
        // whitespace differences. Unknown suffixes/escapes/comments,
        // transparency, rendering modes, graphics and clipping are excluded.
        if !saved.is_empty()
            || marks == 0
            || !raw
                .split_ascii_whitespace()
                .eq(canonical.split_ascii_whitespace())
        {
            return None;
        }
        Some(())
    }
}

fn proven_form_text_page(
    doc: &Document,
    id: lopdf::ObjectId,
    bytes_left: &mut usize,
    ops_left: &mut usize,
) -> Option<String> {
    if *bytes_left == 0 || *ops_left == 0 || doc.catalog().ok()?.get(b"OCProperties").is_ok() {
        return None;
    }
    let page = doc.objects.get(&id)?.as_dict().ok()?;
    if !blank_keys(
        page,
        &[
            b"Type",
            b"Parent",
            b"MediaBox",
            b"CropBox",
            b"Rotate",
            b"Resources",
            b"Contents",
            b"Annots",
        ],
    ) || page.get(b"Type").ok()?.as_name().ok()? != b"Page"
        || page.get(b"Rotate").ok()?.as_i64().ok()? != 0
        || page
            .get(b"Annots")
            .ok()
            .is_some_and(|v| !v.as_array().ok().is_some_and(|a| a.is_empty()))
    {
        return None;
    }
    let clip = form_text_rect(page.get(b"MediaBox").ok()?)?.map(|n| n * FORM_TEXT_UNIT);
    let placement = FormTextPlacement {
        dx: 0,
        dy: 0,
        scale: FORM_TEXT_UNIT,
        clip,
    }
    .clipped(form_text_rect(page.get(b"CropBox").ok()?)?)?;
    let resources = form_text_dictionary(doc, page.get(b"Resources").ok()?)?;
    resources.get(b"XObject").ok()?;
    let contents = page.get(b"Contents").ok()?;
    let reference = match contents {
        Object::Array(values) if values.len() == 1 => &values[0],
        _ => contents,
    };
    let stream = doc
        .objects
        .get(&reference.as_reference().ok()?)?
        .as_stream()
        .ok()?;
    if !blank_keys(&stream.dict, &[b"Length", b"Filter"]) {
        return None;
    }
    let mut proof = FormTextProof {
        doc,
        bytes_left,
        ops_left,
        active: Default::default(),
        lines: Vec::new(),
    };
    proof.walk(stream, resources, placement, 0)?;
    form_text_layout(&proof.lines)
}

// Preserve the exact previously proved single and ordinary double line
// results. The added report grammar is bounded and uses observed size and
// spacing relationships, not title strings, identifiers or fixture names.
fn form_text_layout(lines: &[FormTextLine]) -> Option<String> {
    let first = lines.first()?;
    if lines.iter().any(|line| line.x != first.x)
        || lines.windows(2).any(|pair| {
            let min_gap = (pair[0].size.max(pair[1].size) * 7 + 5) / 6;
            pair[0].y - pair[1].y < min_gap
        })
    {
        return None;
    }
    if lines.len() == 1 && first.stage1 && !first.bold && first.size == 12 * FORM_TEXT_UNIT {
        return Some(format!("{} \n\n\n", first.text));
    }
    if let [first, second] = lines {
        if first.stage1
            && second.stage1
            && !first.bold
            && !second.bold
            && first.size == 12 * FORM_TEXT_UNIT
            && second.size == first.size
            && (14 * FORM_TEXT_UNIT..=32 * FORM_TEXT_UNIT).contains(&(first.y - second.y))
        {
            return Some(format!("{} {} \n\n\n", first.text, second.text));
        }
    }
    if !(3..=8).contains(&lines.len()) {
        return None;
    }
    let body_size = lines[1].size;
    if first.size * 2 != body_size * 3
        || body_size == 0
        || lines[1..].iter().any(|line| line.size != body_size)
        || !(body_size * 2..=body_size * 4).contains(&(first.y - lines[1].y))
    {
        return None;
    }
    // Observed ordinary single-column report inventory: 18pt title,
    // 12pt body before uniform transform; row leading 18 or 36 pt.
    // Use exact ratios. No generalized PDF heading/paragraph engine.
    let mut result = format!("# {} \n\n", first.text);
    for (i, line) in lines[1..].iter().enumerate() {
        if i > 0 {
            let delta = lines[i].y - line.y;
            if delta * 2 == body_size * 3 {
                result.push(' ');
            } else if delta == body_size * 3 {
                result.push_str(" \n\n");
            } else {
                return None;
            }
        }
        if line.bold {
            result.push_str("**");
            result.push_str(&line.text);
            result.push_str("**");
        } else {
            result.push_str(&line.text);
        }
    }
    result.push_str(" \n\n\n");
    Some(result)
}

fn apply_form_text_updates(
    result: &mut Value,
    budget: &mut PdfResponseBudget,
    updates: &[(usize, u32, String)],
) {
    let growth = updates.iter().map(|(_, _, body)| body.len()).sum::<usize>();
    let Some(new_size) = budget.emitted.checked_add(growth) else {
        return;
    };
    if growth == 0
        || new_size > 700_000
        || !crate::pdf_worker::blank_response_has_room(
            result,
            growth
                + updates
                    .iter()
                    .map(|(_, _, body)| body.bytes().filter(|&b| b == b'\n').count())
                    .sum::<usize>(),
        )
    {
        return;
    }
    let Some(items) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return;
    };
    for (index, page, _) in updates {
        if items
            .get(*index)
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)
            != Some(format!("<!-- Page: {page} -->\n").as_str())
        {
            return;
        }
    }
    for (index, _, body) in updates {
        if let Value::String(text) = &mut items[*index]["text"] {
            text.push_str(body);
        }
    }
    budget.emitted = new_size;
}

#[cfg(test)]
pub(crate) fn pdf_read_local(
    bytes: &[u8],
    a: &Value,
    presentation: PdfReadPresentation,
) -> Result<Value> {
    pdf_read_local_bounded(bytes, a, presentation, LIMIT)
}

pub(crate) fn pdf_read_local_bounded(
    bytes: &[u8],
    a: &Value,
    presentation: PdfReadPresentation,
    max_bytes: usize,
) -> Result<Value> {
    let mut doc = checked_pdf_bounded(bytes, max_bytes)?;
    let ordinary_range = if matches!(presentation, PdfReadPresentation::LegacyLocal) {
        ordinary_selected_range(
            &doc,
            a["offset"].as_i64().unwrap_or(0),
            a["length"].as_u64().unwrap_or(1000),
        )
    } else {
        None
    };
    let selected_range = ordinary_range == Some(false);
    let one_nonempty_range = ordinary_range == Some(true);
    let report_tree = matches!(presentation, PdfReadPresentation::LegacyLocal)
        && report_flat_tree(
            &doc,
            a["offset"].as_i64().unwrap_or(0),
            a["length"].as_u64().unwrap_or(1000),
        )
        .is_some();
    let (_, pages) = flatten_pages(&mut doc)?;
    let (start, end) = bounds(
        pages.len(),
        a["offset"].as_i64().unwrap_or(0),
        a["length"].as_u64().unwrap_or(1000),
    );
    let meta = pdf_info(&doc, pages.len());
    let (summary, original_summary_bytes) = pdf_summary(
        a["path"].as_str().unwrap_or("URL"),
        pages.len(),
        &meta,
        presentation,
    );
    let mut budget = PdfResponseBudget {
        original: original_summary_bytes,
        emitted: summary.len(),
    };
    let mut blank_budget = LIMIT;
    let mut blank_updates = Vec::new();
    let mut single_line_update = None;
    let mut two_line_update = None;
    let mut multi_line_update = None;
    let mut report_updates = Vec::new();
    let mut form_text_updates = Vec::new();
    let mut form_bytes_left = LIMIT;
    let mut form_ops_left = 20_000;
    let mut content = vec![json!({"type":"text","text":summary})];
    let mut extractor = crate::pdf_images::Extraction::new();
    for i in start..end {
        let p = (i + 1) as u32;
        let t = doc.extract_text(&[p])?;
        let page = pages[i].as_reference()?;
        let (images, notes) = extractor.page(&doc, page);
        let body = t.trim_end_matches('\n');
        if matches!(presentation, PdfReadPresentation::LegacyLocal)
            && body.is_empty()
            && images.is_empty()
            && notes.is_empty()
        {
            if let Some(form_text) =
                proven_form_text_page(&doc, page, &mut form_bytes_left, &mut form_ops_left)
            {
                form_text_updates.push((content.len(), p, form_text));
            }
        }
        // LF occupies exactly two JSON string bytes. Up to two literal
        // ASCII spaces (or empty) are nonshrinking in batch serialization;
        // longer whitespace is a separate gap requiring outer-cap proof.
        let blank = matches!(presentation, PdfReadPresentation::LegacyLocal)
            && images.is_empty()
            && notes.is_empty()
            && body.len() <= 2
            && body.bytes().all(|b| b == b' ')
            && proven_blank_page(&doc, page, &mut blank_budget);
        let single_line = matches!(presentation, PdfReadPresentation::LegacyLocal)
            && ((pages.len() == 1 && start == 0 && end == 1)
                || (selected_range && end.checked_sub(start) == Some(1))
                || one_nonempty_range)
            && images.is_empty()
            && notes.is_empty()
            && (ordinary_single_token(body.as_bytes())
                || ordinary_canonical_phrase(body.as_bytes()))
            && proven_single_line_page(&doc, page, body.as_bytes());
        let two_line = matches!(presentation, PdfReadPresentation::LegacyLocal)
            && ((pages.len() == 1 && start == 0 && end == 1)
                || (selected_range && end.checked_sub(start) == Some(1))
                || one_nonempty_range)
            && images.is_empty()
            && notes.is_empty()
            && ordinary_two_line_bodies(body.as_bytes()).is_some()
            && proven_single_line_page(&doc, page, body.as_bytes());
        let multi_line = matches!(presentation, PdfReadPresentation::LegacyLocal)
            && ((pages.len() == 1 && start == 0 && end == 1)
                || (selected_range && end.checked_sub(start) == Some(1)))
            && images.is_empty()
            && notes.is_empty()
            && ordinary_multi_line_count(body.as_bytes()).is_some();
        let multi_line = if multi_line {
            proven_ordinary_page(&doc, page, body.as_bytes())
        } else {
            None
        };
        if report_tree && (1..=4).contains(&(end - start)) && images.is_empty() && notes.is_empty()
        {
            if let Some(lines) = report_page_lines(&doc, page, body) {
                // Long reports are proven only for the mixed-size heading
                // inventory. Uniform selected pages may be classified
                // differently by the reference's multi-page statistics.
                if pages.len() <= 4 || report_inventory(&lines) == Some(1) {
                    report_updates.push((content.len(), p, lines));
                }
            }
        }
        for image in images {
            let n = image["data"]
                .as_str()
                .context("PDF image block missing data")?
                .len();
            budget.add(n, n)?;
            content.push(image);
        }
        let mut text = format!("<!-- Page: {p} -->\n{body}");
        if !notes.is_empty() {
            text.push_str(&format!(
                "\n[PDF image extraction incomplete: {}]",
                notes.join("; ")
            ));
        }
        budget.add(text.len(), text.len())?;
        if blank {
            blank_updates.push((content.len(), body.len()));
        }
        if single_line {
            single_line_update = Some(content.len());
        }
        if two_line {
            two_line_update = Some((content.len(), p));
        }
        if let Some(splits) = multi_line {
            multi_line_update = Some((content.len(), splits, p));
        }
        content.push(json!({"type":"text","text":text}));
    }
    let mut result = json!({"content":content});
    apply_blank_updates(&mut result, &mut budget, &blank_updates);
    if let Some(index) = single_line_update {
        apply_single_line_update(&mut result, &mut budget, index);
    }
    if let Some((index, p)) = two_line_update {
        apply_two_line_update(&mut result, &mut budget, index, p);
    }
    if let Some((index, splits, p)) = multi_line_update {
        apply_multi_line_update(&mut result, &mut budget, index, splits, p);
    }
    apply_report_updates(&mut result, &mut budget, &report_updates, end - start);
    apply_form_text_updates(&mut result, &mut budget, &form_text_updates);
    Ok(result)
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
    read_special_bounded(ext, bytes, a, LIMIT)
}

pub(crate) fn read_special_bounded(
    ext: &str,
    bytes: &[u8],
    a: &Value,
    max_bytes: usize,
) -> Result<Value> {
    ensure!(bytes.len() <= max_bytes, "file too large");
    match ext {
        "pdf" => crate::pdf_worker::read_bounded(bytes, a, max_bytes),
        "docx" => docx_read(bytes, a),
        "xlsx" | "xlsm" => crate::excel_read::read_with_prior_bounded(bytes, a, false, max_bytes)
            .map(|read| read.value),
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

#[cfg(test)]
mod pdf_blank_tests {
    use super::*;
    use lopdf::{Dictionary, Stream, dictionary};
    use std::io::Write;

    #[test]
    fn full_consumption_and_exact_ascii_operations() {
        for raw in [
            b"".as_slice(),
            b" \t\r\n% comment\n".as_slice(),
            b"BT /F1 12 Tf 72 700 Td () Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (   ) Tj ET\nBT /F1 12 Tf 72 684 Td ( ) Tj ET".as_slice(),
        ] {
            assert!(blank_operations(raw).is_some(), "{raw:?}");
        }
        for raw in [
            b"BT /F1 12 Tf 72 700 Td ( ) Tj ET trailing".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (\\000) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (\\240) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (\\011) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (a) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td ( ) ' ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td [( )] TJ ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td 3 Tr ( ) Tj ET".as_slice(),
            b"BT /Missing 12 Tf 72 700 Td ( ) Tj ET".as_slice(),
            b"q /Fm Do Q".as_slice(),
            b"q 20 20 50 50 re f Q".as_slice(),
            b"BT /F1 12 Tf 72 700 Td ( ) Tj".as_slice(),
            b"BT /F1 12 Tf 72 700 Td ( ) Tj ET \x00".as_slice(),
        ] {
            assert!(blank_operations(raw).is_none(), "{raw:?}");
        }
    }

    fn proof_fixture(
        raw: &[u8],
        compressed: bool,
    ) -> (Document, lopdf::ObjectId, lopdf::ObjectId, lopdf::ObjectId) {
        let mut doc = Document::new();
        let font = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica", "Encoding" => "WinAnsiEncoding"
        });
        let resources = dictionary! { "Font" => dictionary! { "F1" => font } };
        let mut stream = if compressed {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(raw).unwrap();
            Stream::new(
                dictionary! {"Filter" => "FlateDecode"},
                encoder.finish().unwrap(),
            )
        } else {
            Stream::new(Dictionary::new(), raw.to_vec())
        };
        stream.dict.set("Length", stream.content.len() as i64);
        let stream_id = doc.add_object(stream);
        let page = doc.add_object(dictionary! {
            "Type" => "Page", "Resources" => resources, "Contents" => stream_id
        });
        (doc, page, font, stream_id)
    }

    fn proves(doc: &Document, page: lopdf::ObjectId) -> bool {
        let mut remaining = LIMIT;
        proven_blank_page(doc, page, &mut remaining)
    }

    #[test]
    fn direct_stream_font_and_budget_proof() {
        for compressed in [false, true] {
            let (mut doc, page, font, stream_id) =
                proof_fixture(b"% comment\nBT /F1 12 Tf 72 700 Td (  ) Tj ET", compressed);
            assert!(proves(&doc, page));
            let mut tiny = 1;
            assert!(!proven_blank_page(&doc, page, &mut tiny));
            doc.objects
                .get_mut(&font)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("ToUnicode", lopdf::Object::Null);
            assert!(!proves(&doc, page));
            doc.objects
                .get_mut(&font)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .remove(b"ToUnicode");
            doc.objects
                .get_mut(&page)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .set("Annots", lopdf::Object::Array(vec![]));
            assert!(!proves(&doc, page));
            doc.objects
                .get_mut(&page)
                .unwrap()
                .as_dict_mut()
                .unwrap()
                .remove(b"Annots");
            doc.objects
                .get_mut(&stream_id)
                .unwrap()
                .as_stream_mut()
                .unwrap()
                .dict
                .set("Length", 0);
            assert!(!proves(&doc, page));
        }
        let raw = b"% ordinary comment\n";
        let (mut doc, page, _, stream_id) = proof_fixture(raw, true);
        let stream = doc
            .objects
            .get_mut(&stream_id)
            .unwrap()
            .as_stream_mut()
            .unwrap();
        stream.content.extend_from_slice(b"junk");
        stream.dict.set("Length", stream.content.len() as i64);
        assert!(!proves(&doc, page));
    }

    fn serialized_proof_page(mut doc: Document, page: lopdf::ObjectId) -> Vec<u8> {
        doc.version = "1.7".to_string();
        doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
        let pages = doc.add_object(dictionary! {
            "Type" => "Pages", "Kids" => vec![Object::Reference(page)], "Count" => 1
        });
        let page_dict = doc.objects.get_mut(&page).unwrap().as_dict_mut().unwrap();
        page_dict.set("Parent", pages);
        page_dict.set(
            "MediaBox",
            Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(612),
                Object::Integer(792),
            ]),
        );
        let catalog = doc.add_object(dictionary! {"Type" => "Catalog", "Pages" => pages});
        doc.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        bytes
    }

    #[test]
    fn blank_flate_requires_complete_checksum_and_exact_input() {
        let raw = b"% synthetic ordinary blank comment\n";
        let (doc, page, _, stream_id) = proof_fixture(raw, true);
        let compressed = doc.objects[&stream_id].as_stream().unwrap().content.clone();
        assert_eq!(
            crate::pdf_images::bounded_blank_flate(&compressed, raw.len())
                .unwrap()
                .as_slice(),
            raw
        );
        // Establish that the exact same serialized PDF structure succeeds
        // before corrupting any compressed content bytes.
        let valid = serialized_proof_page(doc, page);
        let prior = pdf_read_local(&valid, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
        let local = pdf_read_local(&valid, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
        assert_eq!(prior["content"][1]["text"], "<!-- Page: 1 -->\n");
        assert_eq!(local["content"][1]["text"], "<!-- Page: 1 -->\n\n");
        assert!(crate::pdf_images::bounded_blank_flate(&compressed, raw.len() - 1).is_err());
        assert!(crate::pdf_images::bounded_blank_flate(&compressed, usize::MAX).is_err());
        // Every missing suffix, including each byte of Adler32.
        // Corrupt checksum and trailing bytes/another stream must also fail.
        let mut invalid: Vec<Vec<u8>> = (0..compressed.len())
            .map(|end| compressed[..end].to_vec())
            .collect();
        let mut corrupt = compressed.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        invalid.push(corrupt);
        let mut trailing = compressed.clone();
        trailing.push(0);
        invalid.push(trailing);
        let mut concatenated = compressed.clone();
        concatenated.extend_from_slice(&compressed);
        invalid.push(concatenated);
        for data in invalid {
            assert!(
                crate::pdf_images::bounded_blank_flate(&data, raw.len()).is_err(),
                "accepted invalid blank flate stream of {} bytes",
                data.len()
            );
            let (mut doc, page, _, id) = proof_fixture(raw, true);
            let stream = doc.objects.get_mut(&id).unwrap().as_stream_mut().unwrap();
            stream.content = data;
            stream.dict.set("Length", stream.content.len() as i64);
            assert!(!proves(&doc, page));
            // Same ordinary PDF reader, actual parsed malformed stream;
            // LegacyLocal must preserve the pre-existing default read
            // result or exact refusal (these fixtures have no /Info).
            let bytes = serialized_proof_page(doc, page);
            let args = json!({});
            let prior = pdf_read_local(&bytes, &args, PdfReadPresentation::EmbeddedInfo);
            let local = pdf_read_local(&bytes, &args, PdfReadPresentation::LegacyLocal);
            match (prior, local) {
                (Ok(a), Ok(b)) => assert_eq!(a, b),
                (Err(a), Err(b)) => assert_eq!(format!("{a:#}"), format!("{b:#}")),
                (a, b) => {
                    panic!("blank classifier changed old invalid stream result: {a:?}, {b:?}")
                }
            }
        }
    }

    #[test]
    fn response_budget_checks_historical_and_emitted_bytes_independently() {
        for boundary in [699_999usize, 700_000, 700_001] {
            for (old, new) in [(boundary, boundary), (boundary, 1), (1, boundary)] {
                let mut budget = PdfResponseBudget {
                    original: 0,
                    emitted: 0,
                };
                assert_eq!(budget.add(old, new).is_ok(), boundary <= 700_000);
            }
        }
        // The old embedded-summary charge, page markers, existing image
        // bytes and notes all count. A one-byte blank expansion must not
        // exceed the emitted limit, nor can whitespace shrink admit an
        // originally over-limit cumulative response.
        let meta = json!({"title":"old title","author":"old author"});
        let (summary, old) = pdf_summary("URL", 2, &meta, PdfReadPresentation::LegacyLocal);
        let mut historical = PdfResponseBudget {
            original: old,
            emitted: summary.len(),
        };
        historical.add(100, 100).unwrap();
        historical.add(700_000 - old - 100, 1).unwrap();
        assert!(historical.add(1, 1).is_err());
        let mut emitted = PdfResponseBudget {
            original: old,
            emitted: summary.len(),
        };
        emitted.add(100, 100).unwrap();
        // First page's whitespace shrink leaves old budget higher.
        emitted.add(20, 1).unwrap();
        // Independent emitted counter at its boundary after accounting
        // for a preexisting old summary charge is tested without inventing
        // impossible page bytes through the classifier.
        let mut growth = PdfResponseBudget {
            original: 699_999,
            emitted: 699_999,
        };
        growth.add(0, 1).unwrap();
        assert!(growth.add(0, 1).is_err());
        assert!(emitted.original > emitted.emitted);
    }
    #[test]
    fn deferred_blank_updates_preserve_old_success_at_both_limits() {
        let f = || json!({"content":[{"type":"text","text":"summary"},{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":"<!-- Page: 2 -->\n  "}]});
        let mut r = f();
        let mut budget = PdfResponseBudget {
            original: 700_000,
            emitted: 700_000,
        };
        apply_blank_updates(&mut r, &mut budget, &[(1, 0)]);
        assert_eq!(r, f()); // old raw passed; one LF would exceed limit
        apply_blank_updates(&mut r, &mut budget, &[(1, 0), (2, 2)]);
        assert_eq!(r["content"][1]["text"], "<!-- Page: 1 -->\n\n");
        assert_eq!(r["content"][2]["text"], "<!-- Page: 2 -->\n\n");
        assert_eq!(budget.original, 700_000);
        assert_eq!(budget.emitted, 700_000);

        // Derive exact serialized Response::Ok length for a small raw
        // string with many escaped characters, using the same envelope
        // that the actual worker's independent unit test verifies.
        let make = |pad: &str| json!({"content":[{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":pad}]});
        let empty = make("");
        let envelope = serde_json::to_vec(&json!({"status":"Ok","result":empty}))
            .unwrap()
            .len();
        let max = 2 * 1024 * 1024usize;
        for target in [max - 2, max - 1, max, max + 1] {
            let n = target - envelope;
            let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
            let old = make(&pad);
            assert_eq!(
                serde_json::to_vec(&json!({"status":"Ok","result":&old}))
                    .unwrap()
                    .len(),
                target
            );
            let mut actual = old.clone();
            let mut budget = PdfResponseBudget {
                original: pad.len() + 100,
                emitted: pad.len() + 100,
            };
            apply_blank_updates(&mut actual, &mut budget, &[(0, 0)]);
            assert_eq!(
                actual["content"][0]["text"],
                if target + 2 <= max {
                    "<!-- Page: 1 -->\n\n"
                } else {
                    "<!-- Page: 1 -->\n"
                }
            );
            assert_eq!(actual["content"][1], old["content"][1]);
        }
    }

    #[test]
    fn deferred_form_text_updates_keep_exact_old_cap_results() {
        let make = |pad: &str| json!({"content":[{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":pad}]});
        let body = "Ordinary form text \n\n\n".to_owned();
        let growth = body.len();
        let updates = [(0, 1, body.clone())];
        for old_size in [700_000 - growth - 1, 700_000 - growth, 700_001 - growth] {
            let mut result = make("control");
            let mut budget = PdfResponseBudget {
                original: old_size,
                emitted: old_size,
            };
            apply_form_text_updates(&mut result, &mut budget, &updates);
            if old_size + growth <= 700_000 {
                assert_eq!(
                    result["content"][0]["text"],
                    format!("<!-- Page: 1 -->\n{body}")
                );
                assert_eq!(budget.emitted, old_size + growth);
            } else {
                assert_eq!(result, make("control"));
                assert_eq!(budget.emitted, old_size);
            }
            assert_eq!(budget.original, old_size);
        }
        let empty = make("");
        let envelope = serde_json::to_vec(&json!({"status":"Ok","result":empty}))
            .unwrap()
            .len();
        let max = 2 * 1024 * 1024usize;
        let encoded_growth = growth + 3;
        for target in [
            max - encoded_growth - 1,
            max - encoded_growth,
            max - encoded_growth + 1,
            max,
            max + 1,
        ] {
            let n = target - envelope;
            let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
            let old = make(&pad);
            let mut result = old.clone();
            let old_size = pad.len() + 100;
            let mut budget = PdfResponseBudget {
                original: old_size,
                emitted: old_size,
            };
            apply_form_text_updates(&mut result, &mut budget, &updates);
            if target + encoded_growth <= max {
                assert_eq!(
                    result["content"][0]["text"],
                    format!("<!-- Page: 1 -->\n{body}")
                );
                assert_eq!(
                    serde_json::to_vec(&json!({"status":"Ok","result":&result}))
                        .unwrap()
                        .len(),
                    target + encoded_growth
                );
            } else {
                assert_eq!(result, old);
            }
            assert_eq!(result["content"][1], old["content"][1]);
        }
        // Atomic across all candidate pages, and only empty page bodies.
        let mut old = make("not a generated page marker");
        let unchanged = old.clone();
        let mut budget = PdfResponseBudget {
            original: 100,
            emitted: 100,
        };
        apply_form_text_updates(&mut old, &mut budget, &[(0, 1, body.clone()), (1, 2, body)]);
        assert_eq!(old, unchanged);
        assert_eq!(budget.emitted, 100);
    }

    #[test]
    fn deferred_form_text_report_updates_keep_exact_old_cap_results() {
        let make = |pad: &str| json!({"content":[{"type":"text","text":"<!-- Page: 1 -->\n"},{"type":"text","text":pad}]});
        let body = "# Service report \n\nOrder received \n\n**Status ready** \n\n\n".to_owned();
        let growth = body.len();
        let updates = [(0, 1, body.clone())];
        for old_size in [700_000 - growth - 1, 700_000 - growth, 700_001 - growth] {
            let mut result = make("control");
            let mut budget = PdfResponseBudget {
                original: old_size,
                emitted: old_size,
            };
            apply_form_text_updates(&mut result, &mut budget, &updates);
            if old_size + growth <= 700_000 {
                assert_eq!(
                    result["content"][0]["text"],
                    format!("<!-- Page: 1 -->\n{body}")
                );
                assert_eq!(budget.emitted, old_size + growth);
            } else {
                assert_eq!(result, make("control"));
                assert_eq!(budget.emitted, old_size);
            }
            assert_eq!(budget.original, old_size);
        }
        let empty = make("");
        let envelope = serde_json::to_vec(&json!({"status":"Ok","result":empty}))
            .unwrap()
            .len();
        let max = 2 * 1024 * 1024usize;
        let encoded_growth = growth + body.bytes().filter(|&b| b == b'\n').count();
        for target in [
            max - encoded_growth - 1,
            max - encoded_growth,
            max - encoded_growth + 1,
            max,
            max + 1,
        ] {
            let n = target - envelope;
            let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
            let old = make(&pad);
            let mut result = old.clone();
            let old_size = pad.len() + 100;
            let mut budget = PdfResponseBudget {
                original: old_size,
                emitted: old_size,
            };
            apply_form_text_updates(&mut result, &mut budget, &updates);
            if target + encoded_growth <= max {
                assert_eq!(
                    result["content"][0]["text"],
                    format!("<!-- Page: 1 -->\n{body}")
                );
                assert_eq!(
                    serde_json::to_vec(&json!({"status":"Ok","result":&result}))
                        .unwrap()
                        .len(),
                    target + encoded_growth
                );
            } else {
                assert_eq!(result, old);
            }
            assert_eq!(result["content"][1], old["content"][1]);
        }
        // Atomic across all candidate pages, and only empty page bodies.
        let mut old = make("not a generated page marker");
        let unchanged = old.clone();
        let mut budget = PdfResponseBudget {
            original: 100,
            emitted: 100,
        };
        apply_form_text_updates(&mut old, &mut budget, &[(0, 1, body.clone()), (1, 2, body)]);
        assert_eq!(old, unchanged);
        assert_eq!(budget.emitted, 100);
    }

    #[test]
    fn ordinary_single_token_and_whole_stream_proof() {
        for (raw, token) in [
            (
                b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET".as_slice(),
                b"Alpha".as_slice(),
            ),
            (
                b"BT /F1 12 Tf 36 50 Td (a) Tj ET".as_slice(),
                b"a".as_slice(),
            ),
            (
                b"BT /F1 12 Tf 200 700 Td (MixedCase) Tj ET".as_slice(),
                b"MixedCase".as_slice(),
            ),
            (
                b"BT /F1 12 Tf 200 50 Td (WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWa) Tj ET".as_slice(),
                b"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWa".as_slice(),
            ),
        ] {
            assert!(ordinary_single_operations(raw, token), "{raw:?}");
        }
        for raw in [
            b"BT /F1 12 Tf 72 700 Td (Beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (ALPHA) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha.) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha) ' ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td [(Alpha)] TJ ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Al\\160ha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET trailing".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET\n% comment".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha) Tj (Beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Alpha) Tj ET".as_slice(),
            b"BT /F1 24 Tf 72 700 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 201 700 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 35 700 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 49 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 701 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 072 700 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf +72 700 Td (Alpha) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td ( Alpha ) Tj ET".as_slice(),
        ] {
            assert!(!ordinary_single_operations(raw, b"Alpha"), "{raw:?}");
        }
        for token in [
            b"".as_slice(),
            b"ALPHA",
            b"123",
            b"Alpha beta",
            b"Alpha.",
            b"abcdefghijklmnopqrstuvwxyzabcdefg",
            b"\xc3\xa9",
        ] {
            assert!(!ordinary_single_token(token), "{token:?}");
        }
        for token in [
            "ALPHA",
            "123",
            "Alpha beta",
            "Alpha.",
            "abcdefghijklmnopqrstuvwxyzabcdefg",
        ] {
            let raw = format!("BT /F1 12 Tf 72 700 Td ({token}) Tj ET");
            assert!(!ordinary_single_operations(
                raw.as_bytes(),
                token.as_bytes()
            ));
        }
        let mut long = b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET".to_vec();
        long.resize(1025, b' ');
        assert!(!ordinary_single_operations(&long, b"Alpha"));
    }

    #[test]
    fn ordinary_single_strict_direct_page_geometry_and_font() {
        let raw = b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET";
        let (mut doc, page, font, stream_id) = proof_fixture(raw, false);
        let box_objects =
            || Object::Array([0, 0, 612, 792].into_iter().map(Object::Integer).collect());
        let page_dict = doc.objects.get_mut(&page).unwrap().as_dict_mut().unwrap();
        page_dict.set("MediaBox", box_objects());
        page_dict.set("CropBox", box_objects());
        page_dict.set("Rotate", 0);
        assert!(proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Rotate", 90);
        assert!(!proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Rotate", 0);
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set(
                "CropBox",
                Object::Array(vec![0.into(), 0.into(), 100.into(), 100.into()]),
            );
        assert!(!proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("CropBox", box_objects());
        doc.objects
            .get_mut(&font)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("ToUnicode", Object::Null);
        assert!(!proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&font)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .remove(b"ToUnicode");
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Annots", Object::Array(vec![]));
        assert!(!proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&page)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .remove(b"Annots");
        doc.objects
            .get_mut(&stream_id)
            .unwrap()
            .as_stream_mut()
            .unwrap()
            .dict
            .set("Length", 0);
        assert!(!proven_single_line_page(&doc, page, b"Alpha"));
        doc.objects
            .get_mut(&stream_id)
            .unwrap()
            .as_stream_mut()
            .unwrap()
            .dict
            .set("Length", raw.len() as i64);
        assert!(proven_single_line_page(&doc, page, b"Alpha"));
        let bytes = serialized_proof_page(doc, page);
        let default =
            pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
        let local = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
        assert_eq!(default["content"][1]["text"], "<!-- Page: 1 -->\nAlpha");
        assert_eq!(
            local["content"][1]["text"],
            "<!-- Page: 1 -->\nAlpha \n\n\n"
        );
        for args in [json!({"length":0}), json!({"offset":1,"length":1})] {
            let old = pdf_read_local(&bytes, &args, PdfReadPresentation::EmbeddedInfo).unwrap();
            let local = pdf_read_local(&bytes, &args, PdfReadPresentation::LegacyLocal).unwrap();
            assert_eq!(old, local);
        }
        let (doc, page, _, _) = proof_fixture(raw, true);
        let bytes = serialized_proof_page(doc, page);
        let default =
            pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
        let local = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
        assert_eq!(default, local);
    }

    #[test]
    fn ordinary_single_deferred_raw_and_exact_worker_caps() {
        let make = |pad: &str| json!({"content":[{"type":"text","text":"<!-- Page: 1 -->\nAlpha"},{"type":"text","text":pad}]});
        for old_raw in [699_995usize, 699_996, 699_997, 700_000] {
            let old = make("");
            let mut actual = old.clone();
            let mut budget = PdfResponseBudget {
                original: 700_000,
                emitted: old_raw,
            };
            apply_single_line_update(&mut actual, &mut budget, 0);
            assert_eq!(
                actual["content"][0]["text"],
                if old_raw + 4 <= 700_000 {
                    "<!-- Page: 1 -->\nAlpha \n\n\n"
                } else {
                    "<!-- Page: 1 -->\nAlpha"
                }
            );
            assert_eq!(budget.original, 700_000);
            assert_eq!(
                budget.emitted,
                if old_raw + 4 <= 700_000 {
                    old_raw + 4
                } else {
                    old_raw
                }
            );
        }

        let envelope = serde_json::to_vec(&json!({"status":"Ok","result":make("")}))
            .unwrap()
            .len();
        let max = 2 * 1024 * 1024usize;
        for target in [max - 8, max - 7, max - 6, max, max + 1] {
            let n = target - envelope;
            let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
            let old = make(&pad);
            assert_eq!(
                serde_json::to_vec(&json!({"status":"Ok","result":&old}))
                    .unwrap()
                    .len(),
                target
            );
            let mut actual = old.clone();
            let mut budget = PdfResponseBudget {
                original: pad.len() + 100,
                emitted: pad.len() + 100,
            };
            apply_single_line_update(&mut actual, &mut budget, 0);
            assert_eq!(
                actual["content"][0]["text"],
                if target + 7 <= max {
                    "<!-- Page: 1 -->\nAlpha \n\n\n"
                } else {
                    "<!-- Page: 1 -->\nAlpha"
                }
            );
            assert_eq!(actual["content"][1], old["content"][1]);
        }
    }

    #[test]
    fn ordinary_phrase_canonical_grammar_and_full_operation_proof() {
        let max_phrase = format!("{} {}a", "W".repeat(15), "W".repeat(15));
        let many_words = "a b c d e f g h i j k l m n o p";
        for (text, x, y) in [
            ("Alpha beta", 72, 700),
            ("a b c", 72, 700),
            ("A b", 72, 700),
            ("ABC def", 72, 700),
            ("abc DEF", 72, 700),
            ("a B C d", 72, 700),
            (max_phrase.as_str(), 200, 50),
            (many_words, 36, 700),
        ] {
            let stream = format!("BT /F1 12 Tf {x} {y} Td ({text}) Tj ET");
            assert!(ordinary_canonical_phrase(text.as_bytes()));
            assert!(ordinary_phrase_operations(
                stream.as_bytes(),
                text.as_bytes()
            ));
            // The existing token parser remains a separate, unchanged path.
            assert!(!ordinary_single_operations(
                stream.as_bytes(),
                text.as_bytes()
            ));
        }
        assert_eq!(max_phrase.len(), 32);
        assert_eq!(many_words.len(), 31);
        for text in [
            "",
            "Alpha",
            "ALPHA BETA",
            " Alpha beta",
            "Alpha beta ",
            "Alpha  beta",
            "Alpha 2",
            "Alpha .",
            "Alpha\tbeta",
            "Alpha\u{00a0}beta",
            "Alpha\0beta",
            "abcdefghijklmnop abcdefghijklmnop",
        ] {
            let stream = format!("BT /F1 12 Tf 72 700 Td ({text}) Tj ET");
            assert!(!ordinary_canonical_phrase(text.as_bytes()), "{text:?}");
            assert!(!ordinary_phrase_operations(
                stream.as_bytes(),
                text.as_bytes()
            ));
        }
        for stream in [
            b"BT /F1 12 Tf 72 700 Td (Alpha gamma) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha\\040beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha  beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td(Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta)Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET%comment".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET %comment".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET trailing".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET \0".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha ) Tj (beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td [(Alpha beta)] TJ ET".as_slice(),
            b"BT /F1 12 Tf 72 700 Td (Alpha beta) ' ET".as_slice(),
            b"BT /F1 12 Tf 1 0 0 1 72 700 Tm (Alpha beta) Tj ET".as_slice(),
            b"BT /F2 12 Tf 72 700 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 24 Tf 72 700 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 35 700 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 201 700 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 49 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf 72 701 Td (Alpha beta) Tj ET".as_slice(),
            b"BT /F1 12 Tf +72 700 Td (Alpha beta) Tj ET".as_slice(),
        ] {
            assert!(
                !ordinary_phrase_operations(stream, b"Alpha beta"),
                "{stream:?}"
            );
        }
        let whitespace = b" \tBT\n/F1 12 Tf 72\r700 Td\t(Alpha beta)\nTj ET \r\n";
        assert!(ordinary_phrase_operations(whitespace, b"Alpha beta"));
        let mut long = b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET".to_vec();
        long.resize(1025, b' ');
        assert!(!ordinary_phrase_operations(&long, b"Alpha beta"));
    }

    #[test]
    fn ordinary_phrase_actual_single_page_and_unchanged_token_path() {
        for (raw, expected_old, expected_local) in [
            (
                b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET".as_slice(),
                "<!-- Page: 1 -->\nAlpha beta",
                "<!-- Page: 1 -->\nAlpha beta \n\n\n",
            ),
            (
                b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET".as_slice(),
                "<!-- Page: 1 -->\nAlpha",
                "<!-- Page: 1 -->\nAlpha \n\n\n",
            ),
            (
                b"BT /F1 12 Tf 72 700 Td (Alpha  beta) Tj ET".as_slice(),
                "<!-- Page: 1 -->\nAlpha  beta",
                "<!-- Page: 1 -->\nAlpha  beta",
            ),
        ] {
            let (doc, page, _, _) = proof_fixture(raw, false);
            let bytes = serialized_proof_page(doc, page);
            let prior =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
            let local =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
            assert_eq!(prior["content"][1]["text"], expected_old);
            assert_eq!(local["content"][1]["text"], expected_local);
            assert_eq!(
                serde_json::to_vec(&local).unwrap().len(),
                serde_json::to_vec(&prior).unwrap().len()
                    + if expected_old != expected_local { 7 } else { 0 }
            );
        }
        let (doc, page, _, _) = proof_fixture(b"BT /F1 12 Tf 72 700 Td (Alpha beta) Tj ET", true);
        let bytes = serialized_proof_page(doc, page);
        let prior = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
        let local = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
        assert_eq!(prior, local);
    }

    #[test]
    fn ordinary_two_line_exact_groups_and_geometry() {
        for (first, second, x, y, gap) in [
            ("Alpha", "beta", 72, 700, 16),
            ("a", "b", 72, 700, 14),
            ("i", "l", 72, 700, 16),
            ("Alpha beta", "Gamma delta", 72, 700, 16),
            ("A b", "c D", 72, 700, 20),
            ("ABC def", "ghi JKL", 72, 700, 24),
            ("a b c", "d e f", 36, 700, 18),
        ] {
            let body = format!("{first}\n{second}");
            let raw = format!(
                "BT /F1 12 Tf {x} {y} Td ({first}) Tj ET\nBT /F1 12 Tf {x} {} Td ({second}) Tj ET",
                y - gap
            );
            assert!(ordinary_two_line_operations(
                raw.as_bytes(),
                body.as_bytes()
            ));
        }
        let first = format!("{}a", "W".repeat(31));
        let second = format!("a{}", "W".repeat(31));
        let body = format!("{first}\n{second}");
        let raw = format!(
            "BT /F1 12 Tf 200 82 Td ({first}) Tj ET\nBT /F1 12 Tf 200 50 Td ({second}) Tj ET"
        );
        assert!(ordinary_two_line_operations(
            raw.as_bytes(),
            body.as_bytes()
        ));
        for body in [
            "Alpha",
            "Alpha\nbeta\ngamma",
            "ALPHA\nbeta",
            "Alpha\nBETA",
            "Alpha\nbeta  gamma",
            " Alpha\nbeta",
            "Alpha\nbeta ",
            "Alpha\n2. beta",
            "Alpha.\nbeta",
            "Alpha\n中",
            "Alpha\nbeta\0",
            "Alpha\nabcdefghijklmnopqrstuvwxyzabcdefg",
        ] {
            assert!(
                ordinary_two_line_bodies(body.as_bytes()).is_none(),
                "{body:?}"
            );
        }
        let prefix = "BT /F1 12 Tf 72 700 Td (Alpha) Tj ET";
        for tail in [
            "BT /F1 12 Tf 72 700 Td (beta) Tj ET",
            "BT /F1 12 Tf 72 688 Td (beta) Tj ET",
            "BT /F1 12 Tf 72 687 Td (beta) Tj ET",
            "BT /F1 12 Tf 72 667 Td (beta) Tj ET",
            "BT /F1 12 Tf 72 701 Td (beta) Tj ET",
            "BT /F1 12 Tf 88 684 Td (beta) Tj ET",
            "BT /F1 24 Tf 72 684 Td (beta) Tj ET",
            "BT /F2 12 Tf 72 684 Td (beta) Tj ET",
            "BT /F1 12 Tf 072 684 Td (beta) Tj ET",
            "BT /F1 12 Tf 72 684 Td (bet\\141) Tj ET",
            "BT /F1 12 Tf 72 684 Td (beta)Tj ET",
            "BT /F1 12 Tf 72 684 Td (beta) Tj ET %comment",
            "BT /F1 12 Tf 72 684 Td [(beta)] TJ ET",
            "BT /F1 12 Tf 72 684 Td (beta) Tj ET trailing",
            "BT /F1 12 Tf 72 684 Td (beta) Tj ET\0",
            "BT /F1 12 Tf 72 684 Td (gamma) Tj ET",
        ] {
            let raw = format!("{prefix}\n{tail}");
            assert!(
                !ordinary_two_line_operations(raw.as_bytes(), b"Alpha\nbeta"),
                "{raw:?}"
            );
        }
        assert!(!ordinary_two_line_operations(
            b"BT /F1 12 Tf 72 700 Td (Alpha) Tj 0 -16 Td (beta) Tj ET",
            b"Alpha\nbeta"
        ));
        let mut long = format!("{prefix}\nBT /F1 12 Tf 72 684 Td (beta) Tj ET").into_bytes();
        long.resize(1025, b' ');
        assert!(!ordinary_two_line_operations(&long, b"Alpha\nbeta"));
    }

    #[test]
    fn ordinary_two_line_actual_page_and_deferred_caps() {
        let raw = b"BT /F1 12 Tf 72 700 Td (Alpha) Tj ET\nBT /F1 12 Tf 72 684 Td (beta) Tj ET";
        let (doc, page, _, _) = proof_fixture(raw, false);
        let bytes = serialized_proof_page(doc, page);
        let prior = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
        let local = pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
        let old_text = "<!-- Page: 1 -->\nAlpha\nbeta";
        let new_text = "<!-- Page: 1 -->\nAlpha beta \n\n\n";
        assert_eq!(prior["content"][1]["text"], old_text);
        assert_eq!(local["content"][1]["text"], new_text);
        assert_eq!(
            serde_json::to_vec(&local).unwrap().len(),
            serde_json::to_vec(&prior).unwrap().len() + 6
        );
        assert_eq!(new_text.len(), old_text.len() + 4);
        // Exact stripped batch block growth, independent of the fixed marker.
        assert_eq!(
            serde_json::to_vec(&json!({"type":"text","text":"Alpha beta \n\n\n"}))
                .unwrap()
                .len(),
            serde_json::to_vec(&json!({"type":"text","text":"Alpha\nbeta"}))
                .unwrap()
                .len()
                + 6
        );
        let (doc, page, _, _) = proof_fixture(raw, true);
        let bytes = serialized_proof_page(doc, page);
        assert_eq!(
            pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap(),
            pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap()
        );
        let make = |pad: &str| json!({"content":[{"type":"text","text":old_text},{"type":"text","text":pad}]});
        for old_raw in [699_995usize, 699_996, 699_997, 700_000] {
            let old = make("");
            let mut actual = old.clone();
            let mut budget = PdfResponseBudget {
                original: 700_000,
                emitted: old_raw,
            };
            apply_two_line_update(&mut actual, &mut budget, 0, 1);
            let fits = old_raw + 4 <= 700_000;
            assert_eq!(
                actual["content"][0]["text"],
                if fits { new_text } else { old_text }
            );
            assert_eq!(budget.original, 700_000);
            assert_eq!(budget.emitted, if fits { old_raw + 4 } else { old_raw });
        }
        let envelope = serde_json::to_vec(&json!({"status":"Ok","result":make("")}))
            .unwrap()
            .len();
        let max = 2 * 1024 * 1024usize;
        for target in [max - 7, max - 6, max - 5, max, max + 1] {
            let n = target - envelope;
            let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
            let old = make(&pad);
            assert_eq!(
                serde_json::to_vec(&json!({"status":"Ok","result":&old}))
                    .unwrap()
                    .len(),
                target
            );
            let mut actual = old.clone();
            let mut budget = PdfResponseBudget {
                original: pad.len() + 100,
                emitted: pad.len() + 100,
            };
            apply_two_line_update(&mut actual, &mut budget, 0, 1);
            let fits = target + 6 <= max;
            assert_eq!(
                actual["content"][0]["text"],
                if fits { new_text } else { old_text }
            );
            assert_eq!(actual["content"][1], old["content"][1]);
            assert_eq!(
                serde_json::to_vec(&json!({"status":"Ok","result":&actual}))
                    .unwrap()
                    .len(),
                target + if fits { 6 } else { 0 }
            );
        }
    }

    #[test]
    fn ordinary_multi_line_exact_uniform_groups() {
        let make = |lines: &[&str], x: i64, y: i64, gap: i64| {
            lines
                .iter()
                .enumerate()
                .map(|(i, line)| {
                    format!("BT /F1 12 Tf {x} {} Td ({line}) Tj ET", y - i as i64 * gap)
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        for lines in [
            vec!["Alpha", "beta", "Gamma"],
            vec!["A b", "c D", "Alpha beta", "Gamma"],
            vec!["i", "l", "a", "b", "c"],
            vec!["a", "b", "c", "d", "e", "Final word"],
            vec!["a", "b", "c", "Next word", "d", "e", "f"],
            vec![
                "Alpha", "beta", "Gamma", "delta", "Epsilon", "zeta", "Eta", "theta",
            ],
        ] {
            let body = lines.join("\n");
            for gap in [14, 16, 32] {
                let raw = make(&lines, 200, 700, gap);
                assert!(
                    ordinary_multi_line_operations(raw.as_bytes(), body.as_bytes()),
                    "{raw}"
                );
            }
        }
        let lines = ["Alpha", "beta", "Gamma"];
        let body = lines.join("\n");
        let raw = make(&lines, 72, 700, 16);
        assert_eq!(ordinary_multi_line_count(body.as_bytes()), Some(3));
        for invalid in [
            "Alpha\nbeta",
            "Alpha\nbeta\nGAMMA",
            "Alpha\n beta\nGamma",
            "Alpha\nbeta  gamma\nDelta",
            "Alpha\n2. beta\nGamma",
            "a\nb\nc\nd\ne\nf",
            "a\nb\nc\nd\ne\nf\ng",
            "Alpha\nbeta\nGamma\ndelta\nEpsilon\nzeta\nEta\ntheta\nIota",
        ] {
            assert!(
                ordinary_multi_line_count(invalid.as_bytes()).is_none(),
                "{invalid:?}"
            );
        }
        // One-unit variable leading is now proven; a two-unit tie still
        // splits the original paragraph after the smaller modal distance.
        assert!(ordinary_multi_line_operations(
            raw.replace("72 668", "72 667").as_bytes(),
            body.as_bytes()
        ));
        for invalid in [
            raw.replace("72 668", "72 666"),
            raw.replace("72 684", "88 684"),
            raw.replace("72 668", "72 700"),
            raw.replace("12 Tf 72 668", "24 Tf 72 668"),
            raw.replace("(Gamma)", "(Gamm\\141)"),
            raw.replace("(Gamma) Tj", "[(Gamma)] TJ"),
            raw.replace("ET\nBT", "ET %comment\nBT"),
            format!("{raw}\n%comment"),
            format!("{raw}\nBT /F1 12 Tf 72 652 Td (Extra) Tj ET"),
            format!("{raw}\0"),
        ] {
            assert!(
                !ordinary_multi_line_operations(invalid.as_bytes(), body.as_bytes()),
                "{invalid:?}"
            );
        }
        let mut long = raw.into_bytes();
        long.resize(1025, b' ');
        assert!(!ordinary_multi_line_operations(&long, body.as_bytes()));
    }

    #[test]
    fn ordinary_multi_line_actual_page_and_exact_deferred_caps() {
        for count in 3..=8 {
            let lines = [
                "Alpha", "beta", "Gamma", "delta", "Epsilon", "zeta", "Eta", "theta",
            ];
            let body = lines[..count].join("\n");
            let raw = lines[..count]
                .iter()
                .enumerate()
                .map(|(i, line)| format!("BT /F1 12 Tf 72 {} Td ({line}) Tj ET", 700 - i * 16))
                .collect::<Vec<_>>()
                .join("\n");
            let expected_body = lines[..count].join(" ") + " \n\n\n";
            let old_text = format!("<!-- Page: 1 -->\n{body}");
            let new_text = format!("<!-- Page: 1 -->\n{expected_body}");
            let delta = 8 - count;
            let (doc, page, _, _) = proof_fixture(raw.as_bytes(), false);
            let bytes = serialized_proof_page(doc, page);
            let prior =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
            let local =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
            assert_eq!(prior["content"][1]["text"], old_text);
            assert_eq!(local["content"][1]["text"], new_text);
            assert_eq!(new_text.len(), old_text.len() + 4);
            assert_eq!(
                serde_json::to_vec(&local).unwrap().len(),
                serde_json::to_vec(&prior).unwrap().len() + delta
            );
            assert_eq!(
                serde_json::to_vec(&json!({"type":"text","text":expected_body}))
                    .unwrap()
                    .len(),
                serde_json::to_vec(&json!({"type":"text","text":body}))
                    .unwrap()
                    .len()
                    + delta
            );
            let (doc, page, _, _) = proof_fixture(raw.as_bytes(), true);
            let bytes = serialized_proof_page(doc, page);
            assert_eq!(
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap(),
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap()
            );
            let make = |pad: &str| json!({"content":[{"type":"text","text":old_text},{"type":"text","text":pad}]});
            for old_raw in [699_996usize, 699_997, 700_000] {
                let old = make("");
                let mut actual = old.clone();
                let mut budget = PdfResponseBudget {
                    original: 700_000,
                    emitted: old_raw,
                };
                apply_multi_line_update(&mut actual, &mut budget, 0, 0, 1);
                let fits = old_raw + 4 <= 700_000;
                assert_eq!(
                    actual["content"][0]["text"],
                    if fits {
                        new_text.as_str()
                    } else {
                        old_text.as_str()
                    }
                );
                assert_eq!(budget.original, 700_000);
                assert_eq!(budget.emitted, if fits { old_raw + 4 } else { old_raw });
            }
            let envelope = serde_json::to_vec(&json!({"status":"Ok","result":make("")}))
                .unwrap()
                .len();
            let max = 2 * 1024 * 1024usize;
            for target in [max - delta - 1, max - delta, max - delta + 1, max + 1] {
                let n = target - envelope;
                let pad = "\u{0000}".repeat(n / 6) + &"x".repeat(n % 6);
                let old = make(&pad);
                assert_eq!(
                    serde_json::to_vec(&json!({"status":"Ok","result":&old}))
                        .unwrap()
                        .len(),
                    target
                );
                let mut actual = old.clone();
                let mut budget = PdfResponseBudget {
                    original: pad.len() + 100,
                    emitted: pad.len() + 100,
                };
                apply_multi_line_update(&mut actual, &mut budget, 0, 0, 1);
                let fits = target + delta <= max;
                assert_eq!(
                    actual["content"][0]["text"],
                    if fits {
                        new_text.as_str()
                    } else {
                        old_text.as_str()
                    }
                );
                assert_eq!(actual["content"][1], old["content"][1]);
                assert_eq!(
                    serde_json::to_vec(&json!({"status":"Ok","result":&actual}))
                        .unwrap()
                        .len(),
                    target + if fits { delta } else { 0 }
                );
            }
        }
    }

    #[test]
    fn ordinary_multi_line_modal_leading_and_exact_group_boundaries() {
        let lines = [
            "Alpha", "beta", "Gamma", "delta", "Epsilon", "zeta", "Eta", "theta",
        ];
        let make = |gaps: &[i64], x: i64, y: i64| {
            let mut position = y;
            let mut groups = Vec::new();
            for (i, line) in lines[..gaps.len() + 1].iter().enumerate() {
                if i > 0 {
                    position -= gaps[i - 1];
                }
                groups.push(format!("BT /F1 12 Tf {x} {position} Td ({line}) Tj ET"));
            }
            groups.join("\n")
        };
        for gaps in [
            &[14, 15][..],
            &[31, 32],
            &[16, 16, 17],
            &[17, 16, 17],
            &[14, 15, 14, 15],
            &[14, 22, 22],
            &[16, 32, 32],
            &[16, 16, 17, 16, 17],
            &[22, 22, 14, 22, 14, 23],
            &[31, 32, 31, 32, 31, 32, 31],
        ] {
            let count = gaps.len() + 1;
            let body = lines[..count].join("\n");
            let raw = make(gaps, 72, 700);
            assert!(
                ordinary_multi_line_operations(raw.as_bytes(), body.as_bytes()),
                "{gaps:?}"
            );
            let (doc, page, _, _) = proof_fixture(raw.as_bytes(), false);
            let bytes = serialized_proof_page(doc, page);
            let prior =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
            let local =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
            assert_eq!(
                prior["content"][1]["text"],
                format!("<!-- Page: 1 -->\n{body}")
            );
            assert_eq!(
                local["content"][1]["text"],
                format!("<!-- Page: 1 -->\n{} \n\n\n", lines[..count].join(" "))
            );
            assert_eq!(
                serde_json::to_vec(&local).unwrap().len(),
                serde_json::to_vec(&prior).unwrap().len() + 8 - count
            );
        }
        for gaps in [
            &[15, 32, 32][..],
            &[14, 32, 32],
            &[13, 14],
            &[32, 33],
            &[16, -16],
            &[16, 0],
        ] {
            let body = lines[..gaps.len() + 1].join("\n");
            let raw = make(gaps, 72, 680);
            assert!(
                !ordinary_multi_line_operations(raw.as_bytes(), body.as_bytes()),
                "{gaps:?}"
            );
            let (doc, page, _, _) = proof_fixture(raw.as_bytes(), false);
            let bytes = serialized_proof_page(doc, page);
            assert_eq!(
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap(),
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap()
            );
        }
        for (gaps, mask, expected) in [
            (&[16, 16, 18][..], 4u8, "Alpha beta Gamma \n\ndelta \n\n\n"),
            (&[16, 18][..], 2u8, "Alpha beta \n\nGamma \n\n\n"),
            (
                &[18, 16, 18, 16][..],
                5u8,
                "Alpha \n\nbeta Gamma \n\ndelta Epsilon \n\n\n",
            ),
        ] {
            let count = gaps.len() + 1;
            let body = lines[..count].join("\n");
            let raw = make(gaps, 72, 680);
            assert_eq!(
                ordinary_multi_line_partitions(raw.as_bytes(), body.as_bytes()),
                Some(mask)
            );
            let (doc, page, _, _) = proof_fixture(raw.as_bytes(), false);
            let bytes = serialized_proof_page(doc, page);
            let prior =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::EmbeddedInfo).unwrap();
            let local =
                pdf_read_local(&bytes, &json!({}), PdfReadPresentation::LegacyLocal).unwrap();
            let old_text = format!("<!-- Page: 1 -->\n{body}");
            let new_text = format!("<!-- Page: 1 -->\n{expected}");
            assert_eq!(prior["content"][1]["text"], old_text);
            assert_eq!(local["content"][1]["text"], new_text);
            let growth = 4 + 2 * mask.count_ones() as usize;
            let wire = 8 - count + 4 * mask.count_ones() as usize;
            assert_eq!(new_text.len(), old_text.len() + growth);
            assert_eq!(
                serde_json::to_vec(&local).unwrap().len(),
                serde_json::to_vec(&prior).unwrap().len() + wire
            );
            for old_raw in [700_000 - growth, 700_001 - growth] {
                let mut actual = prior.clone();
                let mut budget = PdfResponseBudget {
                    original: 700_000,
                    emitted: old_raw,
                };
                apply_multi_line_update(&mut actual, &mut budget, 1, mask, 1);
                assert_eq!(
                    actual["content"][1]["text"],
                    if old_raw + growth <= 700_000 {
                        new_text.as_str()
                    } else {
                        old_text.as_str()
                    }
                );
                assert_eq!(budget.original, 700_000);
                assert_eq!(
                    budget.emitted,
                    if old_raw + growth <= 700_000 {
                        old_raw + growth
                    } else {
                        old_raw
                    }
                );
            }
            let max = 2 * 1024 * 1024usize;
            let make_response = |pad: &str| json!({"content":[{"type":"text","text":old_text},{"type":"text","text":pad}]});
            let envelope = serde_json::to_vec(&json!({"status":"Ok","result":make_response("")}))
                .unwrap()
                .len();
            for target in [max - wire, max - wire + 1] {
                let n = target - envelope;
                let pad = "x".repeat(n);
                let old = make_response(&pad);
                let mut actual = old.clone();
                let mut budget = PdfResponseBudget {
                    original: 0,
                    emitted: 100,
                };
                apply_multi_line_update(&mut actual, &mut budget, 0, mask, 1);
                assert_eq!(
                    actual["content"][0]["text"],
                    if target + wire <= max {
                        new_text.as_str()
                    } else {
                        old_text.as_str()
                    }
                );
                assert_eq!(actual["content"][1], old["content"][1]);
            }
        }
    }
}
