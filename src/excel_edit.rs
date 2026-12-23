// Bounded XLSX range edit following DesktopCommanderMCP v0.3.9 (MIT),
// src/utils/files/excel.ts. Preserve untouched members and untouched cell XML.
use crate::docx_edit::{archive_parts, body_inner, escape_xml, read_xml, slices, validate_xml};
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{Cursor, Write},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
const MAX_CELLS: usize = 10000;

fn cell(s: &str) -> Result<(u32, u32)> {
    let i = s
        .find(|c: char| c.is_ascii_digit())
        .context("invalid Excel cell")?;
    let (col, row) = s.split_at(i);
    ensure!(
        !col.is_empty()
            && col.len() <= 3
            && col.bytes().all(|b| b.is_ascii_alphabetic())
            && row.bytes().all(|b| b.is_ascii_digit()),
        "invalid Excel cell"
    );
    let c = col.bytes().fold(0u32, |n, b| {
        n * 26 + (b.to_ascii_uppercase() - b'A' + 1) as u32
    });
    let r: u32 = row.parse()?;
    ensure!(
        (1..=1048576).contains(&r) && (1..=16384).contains(&c),
        "Excel cell outside bounds"
    );
    Ok((r, c))
}
fn reference((r, mut c): (u32, u32)) -> String {
    let mut col = String::new();
    while c > 0 {
        c -= 1;
        col.insert(0, (b'A' + (c % 26) as u8) as char);
        c /= 26;
    }
    format!("{col}{r}")
}
fn range(s: &str) -> Result<((u32, u32), Option<(u32, u32)>)> {
    if let Some((a, b)) = s.split_once(':') {
        let a = cell(a)?;
        let b = cell(b)?;
        Ok((
            (a.0.min(b.0), a.1.min(b.1)),
            Some((a.0.max(b.0), a.1.max(b.1))),
        ))
    } else {
        Ok((cell(s)?, None))
    }
}

type Attrs = Vec<(String, String)>;
fn attributes(fragment: &str, tag: &str) -> Result<Attrs> {
    let mut reader = Reader::from_str(fragment);
    let e = match reader.read_event()? {
        Event::Start(e) | Event::Empty(e) => e,
        _ => bail!("invalid XML element"),
    };
    ensure!(
        e.name().as_ref() == tag.as_bytes(),
        "unexpected XML element (supported standard unprefixed XLSX only)"
    );
    e.attributes()
        .map(|a| {
            let a = a?;
            Ok((
                String::from_utf8(a.key.as_ref().to_vec())?,
                a.unescape_value()?.into_owned(),
            ))
        })
        .collect()
}
fn attr<'a>(attrs: &'a Attrs, k: &str) -> Option<&'a str> {
    attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}
fn open_tag(tag: &str, attrs: &Attrs) -> String {
    let mut s = format!("<{tag}");
    for (k, v) in attrs {
        s.push_str(&format!(" {k}=\"{}\"", escape_xml(v)));
    }
    s.push('>');
    s
}
fn set_attr(attrs: &mut Attrs, k: &str, v: String) {
    if let Some((_, value)) = attrs.iter_mut().find(|(n, _)| n == k) {
        *value = v
    } else {
        attrs.push((k.to_owned(), v));
    }
}
fn xml_replace(xml: &str, old: &str, new: &str) -> String {
    let i = old.as_ptr() as usize - xml.as_ptr() as usize;
    format!("{}{}{}", &xml[..i], new, &xml[i + old.len()..])
}
fn worksheet_path(archive: &mut ZipArchive<Cursor<&[u8]>>, sheet: &str) -> Result<String> {
    let xml = read_xml(archive, "xl/workbook.xml")?;
    ensure!(validate_xml(&xml)? == b"workbook", "invalid workbook root");
    let mut id = None;
    for fragment in slices(&xml, Some(b"sheet"))? {
        let a = attributes(fragment, "sheet")?;
        if attr(&a, "name") == Some(sheet) {
            ensure!(id.is_none(), "duplicate sheet name");
            id = Some(
                attr(&a, "r:id")
                    .context("worksheet has no relationship")?
                    .to_owned(),
            );
        }
    }
    let id = id.context("worksheet not found; creating new sheet is not yet supported")?;
    let rels = read_xml(archive, "xl/_rels/workbook.xml.rels")?;
    ensure!(
        validate_xml(&rels)? == b"Relationships",
        "invalid workbook relationships"
    );
    let mut target = None;
    for f in slices(&rels, Some(b"Relationship"))? {
        let a = attributes(f, "Relationship")?;
        if attr(&a, "Id") == Some(id.as_str()) {
            ensure!(target.is_none(), "duplicate worksheet relationship");
            ensure!(
                attr(&a, "TargetMode").is_none_or(|v| v == "Internal"),
                "external worksheet relationship refused"
            );
            ensure!(attr(&a,"Type").is_some_and(|v|v=="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"||v=="http://purl.oclc.org/ooxml/officeDocument/relationships/worksheet"),"invalid worksheet relationship type");
            let t = attr(&a, "Target").context("missing worksheet relationship target")?;
            let p = if let Some(t) = t.strip_prefix('/') {
                t.to_owned()
            } else {
                format!("xl/{t}")
            };
            ensure!(
                p.starts_with("xl/worksheets/")
                    && p.ends_with(".xml")
                    && p.split('/').all(|s| !s.is_empty()
                        && s != "."
                        && s != ".."
                        && !s.contains('\\')
                        && !s.contains(':')),
                "unsafe worksheet package path"
            );
            target = Some(p);
        }
    }
    target.context("worksheet relationship missing")
}
fn xml_text(s: &str) -> Result<String> {
    ensure!(
        s.chars()
            .all(|c| matches!(c, '\t' | '\n' | '\r')
                || c >= ' ' && c != '\u{fffe}' && c != '\u{ffff}'),
        "invalid XML text"
    );
    Ok(escape_xml(s))
}
fn new_cell(pos: (u32, u32), old: Option<&str>, v: &Value, calc_chain: bool) -> Result<String> {
    let mut a = if let Some(xml) = old {
        let a = attributes(xml, "c")?;
        ensure!(
            attr(&a, "cm").is_none() && attr(&a, "vm").is_none(),
            "cell metadata not supported for safe range editing"
        );
        let formulas = slices(xml, Some(b"f"))?;
        for f in formulas {
            let fa = attributes(f, "f")?;
            ensure!(
                attr(&fa, "t").is_none() || attr(&fa, "t") == Some("normal"),
                "shared/array/data-table formula editing not supported"
            );
            ensure!(
                !calc_chain,
                "workbook calculation-chain edit not yet supported"
            );
        }
        // Unknown child data must not be silently removed.
        for child in slices(body_inner(xml)?, None)? {
            let name = child
                .trim_start_matches('<')
                .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("");
            ensure!(matches!(name, "f" | "v" | "is"), "unsupported cell child");
        }
        a
    } else {
        vec![("r".into(), reference(pos))]
    };
    a.retain(|(k, _)| k != "t");
    let body = match v {
        Value::Null => String::new(),
        Value::Bool(b) => {
            set_attr(&mut a, "t", "b".to_owned());
            format!("<v>{}</v>", if *b { 1 } else { 0 })
        }
        Value::Number(n) => format!("<v>{n}</v>"),
        Value::String(s) if s.starts_with('=') => {
            ensure!(
                !calc_chain,
                "workbook calculation-chain edit not yet supported"
            );
            ensure!(s.len() > 1, "empty formula");
            format!("<f>{}</f>", xml_text(&s[1..])?)
        }
        Value::String(s) => {
            set_attr(&mut a, "t", "inlineStr".to_owned());
            format!("<is><t xml:space=\"preserve\">{}</t></is>", xml_text(s)?)
        }
        _ => bail!("unsupported Excel cell value; use string, number, boolean, null or =formula"),
    };
    Ok(format!("{}{body}</c>", open_tag("c", &a)))
}

fn patch_sheet(
    xml: &str,
    changes: &BTreeMap<(u32, u32), Value>,
    calc_chain: bool,
) -> Result<String> {
    ensure!(validate_xml(xml)? == b"worksheet", "invalid worksheet XML");
    let data = slices(xml, Some(b"sheetData"))?;
    ensure!(data.len() == 1, "worksheet sheetData missing or ambiguous");
    let data = data[0];
    for merge in slices(xml, Some(b"mergeCell"))? {
        let attrs = attributes(merge, "mergeCell")?;
        let (start, end) = range(attr(&attrs, "ref").context("missing merge reference")?)?;
        let end = end.unwrap_or(start);
        ensure!(
            !changes
                .keys()
                .any(|&(r, c)| r >= start.0 && r <= end.0 && c >= start.1 && c <= end.1),
            "editing merged cells may change other cells; refused"
        );
    }
    let mut rows: BTreeMap<u32, String> = BTreeMap::new();
    let mut bounds: Option<((u32, u32), (u32, u32))> = None;
    let mut extend = |p: (u32, u32)| {
        bounds = Some(match bounds {
            Some((lo, hi)) => (
                (lo.0.min(p.0), lo.1.min(p.1)),
                (hi.0.max(p.0), hi.1.max(p.1)),
            ),
            None => (p, p),
        });
    };
    let mut cells_seen = 0usize;
    for raw in slices(body_inner(data)?, None)? {
        let a = attributes(raw, "row")?;
        let r: u32 = attr(&a, "r").context("row reference required")?.parse()?;
        ensure!(
            (1..=1048576).contains(&r) && !rows.contains_key(&r),
            "invalid duplicate row"
        );
        cells_seen += 1;
        let mut cells: BTreeMap<u32, String> = BTreeMap::new();
        for raw_cell in slices(body_inner(raw)?, None)? {
            let a = attributes(raw_cell, "c")?;
            let p = cell(attr(&a, "r").context("cell reference required")?)?;
            ensure!(
                p.0 == r && !cells.contains_key(&p.1),
                "invalid duplicate or mislocated cell"
            );
            extend(p);
            cells.insert(p.1, raw_cell.to_owned());
            cells_seen += 1;
            ensure!(cells_seen <= 100000, "worksheet exceeds preview cell limit");
        }
        let mut matching = changes.range((r, 0)..=(r, u32::MAX)).peekable();
        if matching.peek().is_none() {
            rows.insert(r, raw.to_owned());
            continue;
        }
        for (&p, v) in matching {
            let n = new_cell(p, cells.get(&p.1).map(String::as_str), v, calc_chain)?;
            cells.insert(p.1, n);
            extend(p);
        }
        let mut a = a;
        a.retain(|(k, _)| k != "spans");
        rows.insert(
            r,
            format!(
                "{}{}</row>",
                open_tag("row", &a),
                cells.into_values().collect::<String>()
            ),
        );
    }
    for (&p, _) in changes {
        if rows.contains_key(&p.0) {
            continue;
        }
        let a = vec![("r".to_owned(), p.0.to_string())];
        let mut output = open_tag("row", &a);
        for (&p, v) in changes.range((p.0, 0)..=(p.0, u32::MAX)) {
            output.push_str(&new_cell(p, None, v, calc_chain)?);
            extend(p);
        }
        output.push_str("</row>");
        rows.insert(p.0, output);
    }
    let a = attributes(data, "sheetData")?;
    let replacement = format!(
        "{}{}</sheetData>",
        open_tag("sheetData", &a),
        rows.into_values().collect::<String>()
    );
    let updated = xml_replace(xml, data, &replacement);
    let mut result = updated.clone();
    let dims = slices(&updated, Some(b"dimension"))?;
    ensure!(dims.len() <= 1, "ambiguous worksheet dimension");
    if let (Some(dim), Some((lo, hi))) = (dims.first(), bounds) {
        let mut a = attributes(dim, "dimension")?;
        let (start, end) = range(attr(&a, "ref").context("missing dimension ref")?)?;
        let end = end.unwrap_or(start);
        let lo = (lo.0.min(start.0), lo.1.min(start.1));
        let hi = (hi.0.max(end.0), hi.1.max(end.1));
        let range = if lo == hi {
            reference(lo)
        } else {
            format!("{}:{}", reference(lo), reference(hi))
        };
        set_attr(&mut a, "ref", range);
        let tag = open_tag("dimension", &a);
        result = xml_replace(&updated, dim, &format!("{}/>", &tag[..tag.len() - 1]));
    }
    validate_xml(&result)?;
    Ok(result)
}

pub(crate) fn edit(bytes: &[u8], spec: &str, content: &Value, max_bytes: usize) -> Result<Vec<u8>> {
    let (sheet, cells) = spec
        .split_once('!')
        .context("range editing requires Sheet!A1 or Sheet!A1:C10; whole-sheet editing pending")?;
    let sheet = if sheet.len() >= 2 && sheet.starts_with('\'') && sheet.ends_with('\'') {
        sheet[1..sheet.len() - 1].replace("''", "'")
    } else {
        sheet.to_owned()
    };
    ensure!(!sheet.is_empty(), "worksheet name required");
    let (start, end) = range(cells)?;
    let content = if let Some(s) = content.as_str() {
        serde_json::from_str::<Value>(s).context("invalid JSON range content")?
    } else {
        content.clone()
    };
    let rows = content
        .as_array()
        .context("Content must be a 2D array for range editing")?;
    if let Some(end) = end {
        let height = (end.0 - start.0 + 1) as usize;
        let width = (end.1 - start.1 + 1) as usize;
        ensure!(
            rows.len() <= height
                && rows
                    .iter()
                    .all(|r| r.as_array().is_some_and(|r| r.len() <= width)),
            "content exceeds range; nothing was written"
        );
    }
    let mut changes = BTreeMap::new();
    for (r, row) in rows.iter().enumerate() {
        let row = row
            .as_array()
            .context("range content rows must be arrays")?;
        for (c, v) in row.iter().enumerate() {
            ensure!(
                changes.len() < MAX_CELLS,
                "range exceeds preview cell limit"
            );
            let p = (
                start
                    .0
                    .checked_add(u32::try_from(r)?)
                    .context("row overflow")?,
                start
                    .1
                    .checked_add(u32::try_from(c)?)
                    .context("column overflow")?,
            );
            ensure!(p.0 <= 1048576 && p.1 <= 16384, "Excel cell outside bounds");
            if let Some(end) = end {
                ensure!(
                    p.0 <= end.0 && p.1 <= end.1,
                    "content exceeds range; nothing was written"
                );
            }
            ensure!(
                v.is_string() || v.is_number() || v.is_boolean() || v.is_null(),
                "unsupported Excel cell value"
            );
            changes.insert(p, v.clone());
        }
    }
    ensure!(!changes.is_empty(), "empty range content");
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = archive_parts(&mut archive)?;
    let sheet = worksheet_path(&mut archive, &sheet)?;
    let xml = read_xml(&mut archive, &sheet)?;
    let updated = patch_sheet(
        &xml,
        &changes,
        names.iter().any(|n| n == "xl/calcChain.xml"),
    )?;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_raw_comment(archive.comment().to_vec().into_boxed_slice());
    for i in 0..archive.len() {
        let f = archive.by_index(i)?;
        if f.name() == sheet {
            let mut opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            if let Some(mode) = f.unix_mode() {
                opt = opt.unix_permissions(mode & 0o777);
            }
            writer.start_file(&sheet, opt)?;
            writer.write_all(updated.as_bytes())?;
        } else {
            writer.raw_copy_file(f)?;
        }
    }
    let result = writer.finish()?.into_inner();
    ensure!(
        result.len() <= max_bytes,
        "edited workbook exceeds size limit"
    );
    let mut check = ZipArchive::new(Cursor::new(result.as_slice()))?;
    ensure!(
        archive_parts(&mut check)? == names,
        "workbook package membership changed"
    );
    ensure!(
        read_xml(&mut check, &sheet)? == updated,
        "worksheet edit did not roundtrip"
    );
    Ok(result)
}
