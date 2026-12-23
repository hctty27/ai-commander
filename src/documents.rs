use crate::wire::ok;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use lopdf::{
    Document, Object, Stream,
    content::{Content, Operation},
    dictionary,
};
use serde_json::{Value, json};
use std::io::{Cursor, Read};
const LIMIT: usize = 1024 * 1024;

pub fn plain_pdf(text: &str) -> Result<Vec<u8>> {
    ensure!(
        text.is_ascii() && text.len() <= 100_000,
        "PDF preview accepts ASCII text up to 100 KB; rich Markdown/CJK rendering is pending"
    );
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font=doc.add_object(dictionary!{"Type"=>"Font","Subtype"=>"Type1","BaseFont"=>"Helvetica","Encoding"=>"WinAnsiEncoding"});
    let mut lines = vec![];
    for line in text.lines() {
        if line.is_empty() {
            lines.push(String::new())
        } else {
            for b in line.as_bytes().chunks(85) {
                lines.push(String::from_utf8(b.to_vec())?);
            }
        }
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    let mut children = vec![];
    for page in lines.chunks(47) {
        let mut ops = vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![50.into(), 780.into()]),
            Operation::new("TL", vec![15.into()]),
        ];
        for (i, l) in page.iter().enumerate() {
            if i > 0 {
                ops.push(Operation::new("T*", vec![]));
            }
            ops.push(Operation::new(
                "Tj",
                vec![Object::string_literal(l.as_str())],
            ));
        }
        ops.push(Operation::new("ET", vec![]));
        let content = Content { operations: ops };
        let stream = doc.add_object(Stream::new(dictionary! {}, content.encode()?));
        let id=doc.add_object(dictionary!{"Type"=>"Page","Parent"=>pages_id,"Contents"=>stream,"Resources"=>dictionary!{"Font"=>dictionary!{"F1"=>font}}});
        children.push(Object::Reference(id));
    }
    doc.objects.insert(pages_id,Object::Dictionary(dictionary!{"Type"=>"Pages","Kids"=>children.clone(),"Count"=>children.len() as i64,"MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()]}));
    let catalog = doc.add_object(dictionary! {"Type"=>"Catalog","Pages"=>pages_id});
    doc.trailer.set("Root", catalog);
    doc.compress();
    let mut bytes = vec![];
    doc.save_to(&mut bytes)?;
    Ok(bytes)
}
fn flat_pages(doc: &Document) -> Result<(lopdf::ObjectId, Vec<Object>)> {
    let root = doc.catalog()?.get(b"Pages")?.as_reference()?;
    let d = doc.get_dictionary(root)?;
    let kids = d.get(b"Kids")?.as_array()?.clone();
    ensure!(
        kids.len() == doc.get_pages().len()
            && kids.iter().all(|o| o
                .as_reference()
                .ok()
                .and_then(|id| doc.get_dictionary(id).ok())
                .and_then(|x| x.get(b"Type").ok())
                .and_then(|t| t.as_name().ok())
                == Some(b"Page")),
        "preview insertion supports flat page trees only"
    );
    Ok((root, kids))
}
fn insert_pdf(doc: &mut Document, source: &[u8], idx: usize) -> Result<()> {
    let (main_root, mut kids) = flat_pages(doc)?;
    ensure!(idx <= kids.len(), "PDF insert index out of bounds");
    let mut src = Document::load_mem(source)?;
    ensure!(!src.is_encrypted(), "encrypted source PDFs unsupported");
    src.renumber_objects_with(doc.max_id + 1);
    let (src_root, src_kids) = flat_pages(&src)?;
    let inherit = src.get_dictionary(src_root)?.clone();
    for r in &src_kids {
        let d = src.get_dictionary_mut(r.as_reference()?)?;
        for key in [b"Resources".as_slice(), b"MediaBox", b"CropBox", b"Rotate"] {
            if d.get(key).is_err() {
                if let Ok(v) = inherit.get(key) {
                    d.set(key, v.clone());
                }
            }
        }
        d.set("Parent", main_root);
    }
    doc.max_id = doc.max_id.max(src.max_id);
    doc.objects.extend(src.objects);
    kids.splice(idx..idx, src_kids);
    let root = doc.get_dictionary_mut(main_root)?;
    root.set("Count", kids.len() as i64);
    root.set("Kids", kids);
    Ok(())
}
pub fn modify_pdf(
    bytes: &[u8],
    ops: &[Value],
    read_source: impl Fn(&str) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let mut doc = Document::load_mem(bytes)?;
    ensure!(!doc.is_encrypted(), "encrypted PDF unsupported");
    ensure!(ops.len() <= 100, "too many PDF operations");
    for op in ops {
        let idx = op["pageIndex"].as_u64().context("pageIndex required")?;
        let count = doc.get_pages().len();
        match op["type"].as_str() {
            Some("delete") => {
                ensure!(
                    count > 1 && idx < count as u64,
                    "page index out of bounds or cannot delete all pages"
                );
                doc.delete_pages(&[(idx + 1) as u32]);
            }
            Some("insert") => {
                let md = op["markdown"].as_str();
                let src = op["sourcePdfPath"].as_str();
                ensure!(
                    md.is_some() != src.is_some(),
                    "insert requires exactly one markdown or sourcePdfPath"
                );
                let imported = if let Some(md) = md {
                    plain_pdf(md)?
                } else {
                    read_source(src.unwrap())?
                };
                insert_pdf(&mut doc, &imported, idx as usize)?;
            }
            _ => bail!("unsupported PDF operation"),
        }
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
fn pdf_read(bytes: &[u8], a: &Value) -> Result<Value> {
    let doc = Document::load_mem(bytes)?;
    ensure!(
        !doc.is_encrypted(),
        "encrypted PDF is unsupported in preview"
    );
    let pages = doc.get_pages();
    ensure!(pages.len() <= 100, "PDF preview page limit");
    let (start, end) = bounds(
        pages.len(),
        a["offset"].as_i64().unwrap_or(0),
        a["length"].as_u64().unwrap_or(1000),
    );
    let mut text = String::new();
    for i in start..end {
        let p = pages.keys().nth(i).copied().context("page unavailable")?;
        let t = doc.extract_text(&[p])?;
        text.push_str(&format!("<!-- Page: {p} -->\n{t}\n"));
        ensure!(
            text.len() <= LIMIT,
            "extracted PDF exceeds preview text limit"
        );
    }
    Ok(ok(text))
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
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let entry = archive.by_name("word/document.xml")?;
    ensure!(
        entry.size() <= LIMIT as u64,
        "DOCX XML exceeds preview limit"
    );
    let mut xml = String::new();
    entry.take(LIMIT as u64 + 1).read_to_string(&mut xml)?;
    ensure!(xml.len() <= LIMIT, "DOCX XML too large");
    let mut reader = quick_xml::Reader::from_str(&xml);
    let mut text = String::new();
    let mut in_text = false;
    loop {
        match reader.read_event()? {
            quick_xml::events::Event::Start(e) => {
                if e.local_name().as_ref() == b"t" {
                    in_text = true;
                }
            }
            quick_xml::events::Event::End(e) => match e.local_name().as_ref() {
                b"t" => in_text = false,
                b"p" => text.push('\n'),
                _ => {}
            },
            quick_xml::events::Event::Text(e) if in_text => {
                text.push_str(&quick_xml::escape::unescape(&e.decode()?)?)
            }
            quick_xml::events::Event::Eof => break,
            _ => {}
        }
    }
    let lines = text.lines().collect::<Vec<_>>();
    let (start, end) = bounds(
        lines.len(),
        a["offset"].as_i64().unwrap_or(0),
        a["length"].as_u64().unwrap_or(1000),
    );
    Ok(ok(lines[start..end].join("\n")))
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
        "pdf" => pdf_read(bytes, a),
        "docx" => docx_read(bytes, a),
        "xlsx" | "xls" | "xlsm" => excel_read(bytes, a),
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
