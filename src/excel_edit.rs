// Bounded XLSX range edit following DesktopCommanderMCP v0.3.9 (MIT),
// src/utils/files/excel.ts. Preserve untouched members and untouched cell XML.
use crate::docx_edit::{archive_parts, body_inner, escape_xml, read_xml, slices, validate_xml};
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    io::{Cursor, Write},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
#[path = "excel_date.rs"]
mod dates;
#[path = "excel_hyperlinks.rs"]
mod hyperlinks;
#[path = "excel_text_escapes.rs"]
mod text_escapes;
pub(crate) use dates::date_iso;
use dates::{DateScan, DateValues};
pub(crate) use text_escapes::TextCorrection;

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
fn worksheet_path(archive: &mut ZipArchive<Cursor<&[u8]>>, sheet: &str) -> Result<Option<String>> {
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
    let Some(id) = id else {
        return Ok(None);
    };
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
    Ok(Some(target.context("worksheet relationship missing")?))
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
// Normal object formula values and styled runs, with no external evaluation.
fn error_value(v: &Value) -> Result<&str> {
    let obj = v.as_object().context("invalid Excel error value")?;
    ensure!(obj.len() == 1, "unsupported Excel error properties");
    let error = obj
        .get("error")
        .and_then(Value::as_str)
        .context("Excel error must be text")?;
    ensure!(
        matches!(
            error,
            "#NULL!" | "#DIV/0!" | "#VALUE!" | "#REF!" | "#NAME?" | "#NUM!" | "#N/A"
        ),
        "unsupported Excel error"
    );
    Ok(error)
}
fn limited_cell_text(s: &str) -> Result<String> {
    ensure!(
        s.encode_utf16().count() <= 32767,
        "Excel cell text exceeds character limit"
    );
    xml_text(s)
}
fn cached_formula(a: &mut Attrs, v: &Value, calc_chain: bool) -> Result<String> {
    ensure!(
        !calc_chain,
        "workbook calculation-chain edit not yet supported"
    );
    let obj = v.as_object().context("invalid Excel formula")?;
    ensure!(
        obj.keys()
            .all(|k| matches!(k.as_str(), "formula" | "result")),
        "shared/array/unknown formula properties not supported"
    );
    let formula = obj
        .get("formula")
        .and_then(Value::as_str)
        .context("Excel formula must be text")?;
    ensure!(
        !formula.trim().is_empty()
            && formula.encode_utf16().count() <= 8192
            && !formula.starts_with('='),
        "unsupported empty, prefixed, or oversized formula"
    );
    // Like the original =formula path, the expression is stored as text.
    // No calculation or external relationship creation takes place here.
    let mut out = format!("<f>{}</f>", xml_text(formula)?);
    match obj.get("result").unwrap_or(&Value::Null) {
        Value::Null => {}
        Value::Bool(b) => {
            set_attr(a, "t", "b".to_owned());
            out.push_str(if *b { "<v>1</v>" } else { "<v>0</v>" });
        }
        Value::Number(n) => {
            out.push_str(&format!("<v>{n}</v>"));
        }
        Value::String(s) => {
            set_attr(a, "t", "str".to_owned());
            out.push_str(&format!("<v>{}</v>", limited_cell_text(s)?));
        }
        result @ Value::Object(_) => {
            set_attr(a, "t", "e".to_owned());
            out.push_str(&format!("<v>{}</v>", xml_text(error_value(result)?)?));
        }
        _ => bail!("unsupported Excel formula cached result"),
    }
    Ok(out)
}
fn rich_text(a: &mut Attrs, v: &Value) -> Result<String> {
    let runs = v["richText"]
        .as_array()
        .context("richText must contain an array of runs")?;
    ensure!(
        v.as_object().is_some_and(|o| o.len() == 1) && !runs.is_empty() && runs.len() <= 128,
        "unsupported or excessive richText runs"
    );
    let mut out = String::from("<is>");
    let mut text_len = 0usize;
    for run in runs {
        let obj = run.as_object().context("invalid richText run")?;
        ensure!(
            obj.keys().all(|k| matches!(k.as_str(), "text" | "font")),
            "unsupported richText run property"
        );
        let t = obj
            .get("text")
            .and_then(Value::as_str)
            .context("richText run requires text")?;
        text_len += t.encode_utf16().count();
        ensure!(text_len <= 32767, "richText exceeds Excel character limit");
        out.push_str("<r>");
        if let Some(font) = obj.get("font") {
            let font = font.as_object().context("invalid richText font")?;
            ensure!(
                font.keys().all(|k| matches!(
                    k.as_str(),
                    "bold" | "italic" | "strike" | "name" | "color" | "size"
                )),
                "unsupported richText font property"
            );
            out.push_str("<rPr>");
            for (name, tag) in [("bold", "b"), ("italic", "i"), ("strike", "strike")] {
                if let Some(b) = font.get(name) {
                    ensure!(b.is_boolean(), "richText font flag must be boolean");
                    if b.as_bool() == Some(true) {
                        out.push_str(&format!("<{tag}/>"));
                    }
                }
            }
            if let Some(color) = font.get("color") {
                let color = color.as_object().context("invalid richText color")?;
                let argb = color
                    .get("argb")
                    .and_then(Value::as_str)
                    .context("richText color requires ARGB")?;
                ensure!(
                    color.len() == 1
                        && argb.len() == 8
                        && argb.bytes().all(|b| b.is_ascii_hexdigit()),
                    "unsupported richText color"
                );
                out.push_str(&format!("<color rgb=\"{}\"/>", argb.to_ascii_uppercase()));
            }
            if let Some(size) = font.get("size") {
                let size = size
                    .as_u64()
                    .context("richText font size must be an integer")?;
                ensure!((1..=409).contains(&size), "invalid richText font size");
                out.push_str(&format!("<sz val=\"{size}\"/>"));
            }
            if let Some(name) = font.get("name") {
                let name = name.as_str().context("richText font name must be text")?;
                ensure!(
                    !name.is_empty() && name.encode_utf16().count() <= 128,
                    "invalid richText font name"
                );
                out.push_str(&format!("<rFont val=\"{}\"/>", xml_text(name)?));
            }
            out.push_str("</rPr>");
        }
        out.push_str(&format!(
            "<t xml:space=\"preserve\">{}</t></r>",
            xml_text(t)?
        ));
    }
    ensure!(text_len > 0, "empty richText cell not supported");
    out.push_str("</is>");
    set_attr(a, "t", "inlineStr".to_owned());
    Ok(out)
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
        Value::Object(obj) if obj.contains_key("formula") => cached_formula(&mut a, v, calc_chain)?,
        Value::Object(obj) if obj.contains_key("richText") => rich_text(&mut a, v)?,
        Value::Object(obj) if obj.contains_key("hyperlink") => {
            let (text, _, _) = hyperlinks::hyperlink_value(v)?;
            set_attr(&mut a, "t", "inlineStr".to_owned());
            format!(
                "<is><t xml:space=\"preserve\">{}</t></is>",
                limited_cell_text(text)?
            )
        }
        Value::Object(obj) if obj.contains_key("error") => {
            set_attr(&mut a, "t", "e".to_owned());
            format!("<v>{}</v>", xml_text(error_value(v)?)?)
        }
        _ => bail!("unsupported Excel cell value"),
    };
    Ok(format!("{}{body}</c>", open_tag("c", &a)))
}

// ExcelJS merged child cells forward their value assignment to the
// top-left master. Sweep non-overlapping merge rectangles in row order,
// so sparse or large ranges never require expanding every covered cell.
struct MergeSweep {
    ranges: Vec<(Position, Position)>,
    next: usize,
    active: BTreeMap<u32, (Position, Position)>,
    expiry: BTreeMap<(u32, u32), ()>,
}
impl MergeSweep {
    fn new(xml: &str) -> Result<Self> {
        let mut ranges = Vec::new();
        for merge in slices(xml, Some(b"mergeCell"))? {
            let attrs = attributes(merge, "mergeCell")?;
            let (lo, hi) = range(attr(&attrs, "ref").context("missing merge reference")?)?;
            ranges.push((lo, hi.unwrap_or(lo)));
        }
        ranges.sort_unstable();
        Ok(Self {
            ranges,
            next: 0,
            active: BTreeMap::new(),
            expiry: BTreeMap::new(),
        })
    }
    fn expire(&mut self, row: u32) {
        while let Some((&(end_row, col), _)) = self.expiry.first_key_value() {
            if end_row >= row {
                break;
            }
            self.expiry.pop_first();
            self.active.remove(&col);
        }
    }
    fn advance(&mut self, row: u32) -> Result<()> {
        while let Some(&(lo, hi)) = self.ranges.get(self.next) {
            if lo.0 > row {
                break;
            }
            self.expire(lo.0);
            // ExcelJS does not accept overlapping merge rectangles. Detect
            // ambiguous definitions without trusting a single child's value.
            ensure!(
                self.active
                    .range(..=lo.1)
                    .next_back()
                    .is_none_or(|(_, (_, prev_hi))| prev_hi.1 < lo.1)
                    && self
                        .active
                        .range(lo.1..)
                        .next()
                        .is_none_or(|(&next_col, _)| next_col > hi.1),
                "overlapping worksheet merge ranges"
            );
            self.active.insert(lo.1, (lo, hi));
            self.expiry.insert((hi.0, lo.1), ());
            self.next += 1;
        }
        self.expire(row);
        Ok(())
    }
    fn master(&self, pos: Position) -> Position {
        self.active
            .range(..=pos.1)
            .next_back()
            .filter(|(_, (_, hi))| pos.1 <= hi.1)
            .map(|(_, (lo, _))| *lo)
            .unwrap_or(pos)
    }
}
fn merged_changes(
    xml: &str,
    changes: BTreeMap<Position, Value>,
    calc_chain: bool,
) -> Result<BTreeMap<Position, Value>> {
    let mut sweep = MergeSweep::new(xml)?;
    if sweep.ranges.is_empty() {
        return Ok(changes);
    }
    let mut mapped = BTreeMap::new();
    // BTreeMap iteration matches the original row-major assignment order.
    // If several supplied coordinates are in one logical merged cell, the
    // last assignment wins. Still validate overwritten inputs before losing
    // them so merging cannot bypass existing unsupported-object checks.
    for (pos, value) in changes {
        sweep.advance(pos.0)?;
        let master = sweep.master(pos);
        if let Some(previous) = mapped.insert(master, value) {
            new_cell(master, None, &previous, calc_chain)?;
        }
    }
    sweep.advance(u32::MAX)?;
    Ok(mapped)
}

fn patch_sheet(
    xml: &str,
    changes: &BTreeMap<(u32, u32), Value>,
    calc_chain: bool,
    whole: bool,
) -> Result<String> {
    ensure!(validate_xml(xml)? == b"worksheet", "invalid worksheet XML");
    let data = slices(xml, Some(b"sheetData"))?;
    ensure!(data.len() == 1, "worksheet sheetData missing or ambiguous");
    let data = data[0];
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
        if whole {
            for (&c, raw_cell) in cells.iter_mut() {
                if !changes.contains_key(&(r, c)) {
                    let cleared = new_cell((r, c), Some(raw_cell), &Value::Null, calc_chain)?;
                    *raw_cell = cleared;
                }
            }
        }
        if !whole && matching.peek().is_none() {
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

// Insert a child into a validated, unprefixed XML element without changing its other children.
fn append_child(xml: &str, tag: &str, child: &str) -> Result<String> {
    let parts = slices(xml, Some(tag.as_bytes()))?;
    ensure!(
        parts.len() == 1,
        "missing or ambiguous package XML element {tag}"
    );
    let original = parts[0];
    let inner = body_inner(original)?;
    let replacement = format!(
        "{}{inner}{child}</{tag}>",
        open_tag(tag, &attributes(original, tag)?)
    );
    let result = xml_replace(xml, original, &replacement);
    validate_xml(&result)?;
    Ok(result)
}

const EMPTY_SHEET: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><dimension ref="A1"/><sheetData/></worksheet>"#;
const WORKSHEET_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
const WORKSHEET_CT: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";

fn new_sheet(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    names: &[String],
    name: &str,
) -> Result<(String, BTreeMap<String, String>)> {
    ensure!(
        !name.is_empty()
            && name.encode_utf16().count() <= 31
            && !name.eq_ignore_ascii_case("History")
            && !name.starts_with("'")
            && !name.ends_with("'")
            && !name
                .chars()
                .any(|c| matches!(c, '[' | ']' | '*' | '?' | ':' | '/' | '\\') || c.is_control()),
        "invalid worksheet name"
    );
    let escaped = xml_text(name)?;
    let workbook = read_xml(archive, "xl/workbook.xml")?;
    let rels = read_xml(archive, "xl/_rels/workbook.xml.rels")?;
    let types = read_xml(archive, "[Content_Types].xml")?;
    ensure!(
        validate_xml(&workbook)? == b"workbook"
            && validate_xml(&rels)? == b"Relationships"
            && validate_xml(&types)? == b"Types",
        "invalid XLSX package roots"
    );
    let mut used_names = HashSet::new();
    let mut used_sheet_ids = HashSet::new();
    let mut used_sheet_rels = HashSet::new();
    let mut max_sheet = 0u32;
    for f in slices(&workbook, Some(b"sheet"))? {
        let a = attributes(f, "sheet")?;
        let n = attr(&a, "name")
            .context("missing worksheet name")?
            .to_lowercase();
        ensure!(used_names.insert(n), "duplicate worksheet name");
        let id: u32 = attr(&a, "sheetId").context("missing sheet ID")?.parse()?;
        ensure!(
            id > 0 && used_sheet_ids.insert(id),
            "duplicate or invalid sheet ID"
        );
        max_sheet = max_sheet.max(id);
        ensure!(
            used_sheet_rels.insert(
                attr(&a, "r:id")
                    .context("missing sheet relationship")?
                    .to_owned()
            ),
            "duplicate sheet relationship"
        );
    }
    ensure!(
        !used_names.contains(&name.to_lowercase()),
        "worksheet name conflicts with an existing sheet"
    );
    let sheet_id = max_sheet.checked_add(1).context("sheet ID overflow")?;
    let mut rel_ids = HashSet::new();
    let mut used_targets = HashSet::new();
    for f in slices(&rels, Some(b"Relationship"))? {
        let a = attributes(f, "Relationship")?;
        let id = attr(&a, "Id").context("missing relationship ID")?;
        ensure!(rel_ids.insert(id.to_owned()), "duplicate relationship ID");
        let t = attr(&a, "Target").context("missing relationship target")?;
        let p = t
            .strip_prefix('/')
            .map(str::to_owned)
            .unwrap_or_else(|| format!("xl/{t}"));
        if attr(&a, "Type") == Some(WORKSHEET_REL) {
            ensure!(
                attr(&a, "TargetMode").is_none_or(|v| v == "Internal")
                    && p.starts_with("xl/worksheets/")
                    && p.ends_with(".xml")
                    && p.split('/').all(|s| !s.is_empty()
                        && s != "."
                        && s != ".."
                        && !s.contains(['\\', ':', '%', '?', '#'])),
                "unsafe worksheet relationship target"
            );
        }
        used_targets.insert(p.to_lowercase());
    }
    ensure!(
        used_sheet_rels.is_subset(&rel_ids),
        "existing sheet relationship missing"
    );
    let mut overrides = HashSet::new();
    for f in slices(&types, Some(b"Override"))? {
        let a = attributes(f, "Override")?;
        let p = attr(&a, "PartName").context("missing content type part")?;
        ensure!(
            overrides.insert(p.to_lowercase()),
            "duplicate content type part"
        );
    }
    let rel_id = (1..=4096)
        .map(|n| format!("rId{n}"))
        .find(|id| !rel_ids.contains(id))
        .context("no free worksheet relationship ID")?;
    let sheet_path = (1..=4096)
        .map(|n| format!("xl/worksheets/sheet{n}.xml"))
        .find(|p| {
            !names.iter().any(|n| n.eq_ignore_ascii_case(p))
                && !used_targets.contains(&p.to_lowercase())
                && !overrides.contains(&format!("/{}", p.to_lowercase()))
        })
        .context("no free worksheet package part")?;
    let sheet_tag = format!(
        r#"<sheet name="{escaped}" sheetId="{sheet_id}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" r:id="{rel_id}"/>"#
    );
    let rel_tag = format!(
        r#"<Relationship Id="{rel_id}" Type="{WORKSHEET_REL}" Target="{}"/>"#,
        sheet_path.strip_prefix("xl/").unwrap()
    );
    let type_tag = format!(r#"<Override PartName="/{sheet_path}" ContentType="{WORKSHEET_CT}"/>"#);
    let replacements = BTreeMap::from([
        (
            "xl/workbook.xml".into(),
            append_child(&workbook, "sheets", &sheet_tag)?,
        ),
        (
            "xl/_rels/workbook.xml.rels".into(),
            append_child(&rels, "Relationships", &rel_tag)?,
        ),
        (
            "[Content_Types].xml".into(),
            append_child(&types, "Types", &type_tag)?,
        ),
    ]);
    Ok((sheet_path, replacements))
}

pub(crate) fn edit(bytes: &[u8], spec: &str, content: &Value, max_bytes: usize) -> Result<Vec<u8>> {
    let (sheet, cells) = spec
        .split_once('!')
        .map(|(s, c)| (s, Some(c)))
        .unwrap_or((spec, None));
    let whole = cells.is_none();
    let sheet =
        if cells.is_some() && sheet.len() >= 2 && sheet.starts_with("'") && sheet.ends_with("'") {
            sheet[1..sheet.len() - 1].replace("''", "'")
        } else {
            sheet.to_owned()
        };
    ensure!(!sheet.is_empty(), "worksheet name required");
    let (start, end) = if let Some(cells) = cells {
        range(cells)?
    } else {
        ((1, 1), None)
    };
    let content = if let Some(s) = content.as_str() {
        serde_json::from_str::<Value>(s).context("invalid JSON range content")?
    } else {
        content.clone()
    };
    edit_sheet(bytes, &sheet, start, end, whole, &content, max_bytes)
}

fn edit_sheet(
    bytes: &[u8],
    sheet: &str,
    start: (u32, u32),
    end: Option<(u32, u32)>,
    whole: bool,
    content: &Value,
    max_bytes: usize,
) -> Result<Vec<u8>> {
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
                v.is_string() || v.is_number() || v.is_boolean() || v.is_null() || v.is_object(),
                "unsupported Excel cell value"
            );
            changes.insert(p, v.clone());
        }
    }
    // An empty 2D array clears an entire sheet. For a range it's a no-op
    // (and on a missing sheet it still creates the sheet, as in ExcelJS).
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let mut names = archive_parts(&mut archive)?;
    let existing = worksheet_path(&mut archive, sheet)?;
    let (sheet_path, mut replacements, is_new) = match existing {
        Some(path) => (path, BTreeMap::new(), false),
        None => {
            let (path, parts) = new_sheet(&mut archive, &names, sheet)?;
            (path, parts, true)
        }
    };
    let xml = if is_new {
        EMPTY_SHEET.to_owned()
    } else {
        read_xml(&mut archive, &sheet_path)?
    };
    let calc_chain = names.iter().any(|n| n == "xl/calcChain.xml");
    let changes = merged_changes(&xml, changes, calc_chain)?;
    let updated = patch_sheet(&xml, &changes, calc_chain, whole)?;
    if !is_new && !whole && changes.is_empty() {
        return Ok(bytes.to_vec());
    }
    let (updated, link_rels) =
        hyperlinks::patch_hyperlinks(&mut archive, &names, &sheet_path, &updated, &changes, whole)?;
    replacements.insert(sheet_path.clone(), updated);
    let mut new_members = Vec::new();
    if is_new {
        new_members.push(sheet_path.clone());
    }
    if let Some((path, xml)) = link_rels {
        if !names.contains(&path) {
            new_members.push(path.clone());
            // The existing workbook normally has the rels default. Retain
            // other content types and add it when a new related part needs it.
            let types = match replacements.get("[Content_Types].xml") {
                Some(s) => s.clone(),
                None => read_xml(&mut archive, "[Content_Types].xml")?,
            };
            if let Some(types) = hyperlinks::ensure_rels_content_type(&types)? {
                replacements.insert("[Content_Types].xml".into(), types);
            }
        }
        replacements.insert(path, xml);
    }
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer.set_raw_comment(archive.comment().to_vec().into_boxed_slice());
    for i in 0..archive.len() {
        let f = archive.by_index(i)?;
        if let Some(xml) = replacements.get(f.name()) {
            let mut opt =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            if let Some(mode) = f.unix_mode() {
                opt = opt.unix_permissions(mode & 0o777);
            }
            writer.start_file(f.name(), opt)?;
            writer.write_all(xml.as_bytes())?;
        } else {
            writer.raw_copy_file(f)?;
        }
    }
    for part in new_members {
        writer.start_file(
            &part,
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )?;
        writer.write_all(replacements[&part].as_bytes())?;
        names.push(part);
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
    for (name, xml) in replacements {
        ensure!(
            read_xml(&mut check, &name)? == xml,
            "workbook edit did not roundtrip"
        );
    }
    ensure!(
        worksheet_path(&mut check, sheet)?.as_deref() == Some(sheet_path.as_str()),
        "worksheet relationship did not roundtrip"
    );
    Ok(result)
}

// Ordered top-level JSON map: the original uses Object.entries, so preserve
// sheet insertion order even though serde_json's default map is sorted.
enum WorkbookInput {
    Single(Vec<Value>),
    Named(Vec<(String, Value)>),
}
impl<'de> serde::Deserialize<'de> for WorkbookInput {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct InputVisitor;
        impl<'de> serde::de::Visitor<'de> for InputVisitor {
            type Value = WorkbookInput;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("2D array or object with worksheet names")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut rows = Vec::new();
                while let Some(v) = seq.next_element::<Value>()? {
                    if rows.len() >= 10000 {
                        return Err(serde::de::Error::custom("too many rows"));
                    }
                    rows.push(v);
                }
                Ok(WorkbookInput::Single(rows))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                let mut names = HashSet::new();
                while let Some((k, v)) = map.next_entry::<String, Value>()? {
                    if entries.len() >= 32 || !names.insert(k.clone()) {
                        return Err(serde::de::Error::custom(
                            "duplicate or too many sheet names",
                        ));
                    }
                    entries.push((k, v))
                }
                // JS Object.entries enumerates canonical uint32 index keys first.
                entries.sort_by_key(|(s, _)| {
                    s.parse::<u32>()
                        .ok()
                        .filter(|n| *n < u32::MAX && n.to_string() == *s)
                        .unwrap_or(u32::MAX)
                });
                Ok(WorkbookInput::Named(entries))
            }
        }
        deserializer.deserialize_any(InputVisitor)
    }
}
pub(crate) fn workbook_sheets(bytes: &[u8]) -> Result<Vec<String>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    archive_parts(&mut archive)?;
    workbook_sheet_names(&mut archive)
}

fn workbook_sheet_names(archive: &mut ZipArchive<Cursor<&[u8]>>) -> Result<Vec<String>> {
    let xml = read_xml(archive, "xl/workbook.xml")?;
    ensure!(validate_xml(&xml)? == b"workbook", "invalid workbook root");
    let mut names = Vec::new();
    let mut folded = HashSet::new();
    for f in slices(&xml, Some(b"sheet"))? {
        let attrs = attributes(f, "sheet")?;
        let name = attr(&attrs, "name").context("missing worksheet name")?;
        ensure!(
            folded.insert(name.to_lowercase()),
            "duplicate worksheet name"
        );
        names.push(name.to_owned());
    }
    Ok(names)
}
pub(crate) type Position = (u32, u32);
pub(crate) struct SheetLayout {
    pub(crate) last: Position,
    pub(crate) merges: Vec<(Position, Position)>,
}
// The structural pass already decodes every cell's attributes and checks its
// coordinate. Save raw numeric-cell and formula hints for a nonempty read.
// The spans refer to one immutable, validated worksheet String; no file or
// package is reopened while consuming them.
struct NumericCell {
    pos: Position,
    style: Option<String>,
    span: std::ops::Range<usize>,
}

// For reads only, formula *presence* determines how ExcelJS exposes a cached
// value. Expanding shared formula text is unnecessary. Calamine 0.30.1
// expands rectangular shared ranges only in the first column, and allocates
// by shared index / declared reference rather than by real fixture cells.
struct FormulaHint {
    pos: Position,
    span: std::ops::Range<usize>,
}

fn formula_text_present(fragment: &str) -> Result<bool> {
    // The worksheet has already passed full XML validation, including entity
    // checks. Like calamine's ordinary formula reader, count only text (and
    // its character/entity references), not comments or CDATA.
    let mut reader = Reader::from_str(body_inner(fragment)?);
    let mut present = false;
    loop {
        match reader.read_event()? {
            Event::Text(t) => present |= !t.is_empty(),
            Event::GeneralRef(_) => present = true,
            Event::Start(_) | Event::Empty(_) | Event::End(_) => {
                bail!("invalid Excel formula content")
            }
            Event::Eof => return Ok(present),
            _ => {}
        }
    }
}

fn formula_positions(xml: &str, hints: Vec<FormulaHint>) -> Result<HashSet<Position>> {
    let mut present = HashSet::new();
    let mut seen = HashSet::new();
    // Shared IDs are keys, not indices into an allocating vector. No group
    // area is expanded into per-cell formulas or evaluated.
    let mut masters = BTreeMap::<u32, (Position, Position)>::new();
    let mut followers = Vec::<(u32, Position)>::new();
    for hint in hints {
        ensure!(seen.insert(hint.pos), "duplicate Excel cell formula");
        let fragment = &xml[hint.span];
        let attrs = attributes(fragment, "f")?;
        let has_text = formula_text_present(fragment)?;
        if attr(&attrs, "t") != Some("shared") {
            if has_text {
                present.insert(hint.pos);
            }
            continue;
        }
        let id = attr(&attrs, "si")
            .context("missing Excel shared formula index")?
            .parse::<u32>()
            .context("invalid Excel shared formula index")?;
        if let Some(reference) = attr(&attrs, "ref") {
            let (lo, end) = range(reference)?;
            let hi = end.unwrap_or(lo);
            ensure!(
                has_text && hint.pos == lo && cell(reference.split(':').next().unwrap())? == lo,
                "invalid Excel shared formula master/reference"
            );
            // Retain the worksheet's 100,000-cell absolute extent bound for
            // logical shared references, even if only a few cells are present.
            ensure!(
                u64::from(hi.0) * u64::from(hi.1) <= 100000,
                "Excel shared formula reference exceeds preview cell limit"
            );
            ensure!(
                masters.insert(id, (lo, hi)).is_none(),
                "duplicate Excel shared formula master"
            );
        } else {
            ensure!(!has_text, "unexpected Excel shared formula follower text");
            followers.push((id, hint.pos));
        }
        present.insert(hint.pos);
    }
    for (id, pos) in followers {
        let &(lo, hi) = masters
            .get(&id)
            .context("Excel shared formula follower has no master")?;
        ensure!(
            pos != lo && pos.0 >= lo.0 && pos.0 <= hi.0 && pos.1 >= lo.1 && pos.1 <= hi.1,
            "Excel shared formula follower outside master reference"
        );
    }
    Ok(present)
}

pub(crate) struct DateSource<'a> {
    archive: ZipArchive<Cursor<&'a [u8]>>,
    names: Vec<String>,
    xml: String,
    numeric: Vec<NumericCell>,
    formulas: Vec<FormulaHint>,
    has_inline: bool,
    iso: BTreeMap<Position, (String, u32)>,
}

// Retain the one validated, bounded worksheet and archive already opened by
// layout. Exceptional text corrections inspect this same XML, never reopen bytes.
pub(crate) struct TextSource<'a> {
    archive: ZipArchive<Cursor<&'a [u8]>>,
    xml: String,
    has_inline: bool,
    iso: BTreeMap<Position, (String, u32)>,
}

impl TextSource<'_> {
    pub(crate) fn iso_year(&self, pos: Position, text: &str) -> Option<u32> {
        self.iso
            .get(&pos)
            .filter(|(raw, _)| raw == text)
            .map(|(_, year)| *year)
    }

    pub(crate) fn needs_correction(&self, text: &str) -> bool {
        text_escapes::needs_text_correction(text, self.has_inline)
    }

    pub(crate) fn corrections(
        &mut self,
        selected: &BTreeMap<Position, &str>,
    ) -> BTreeMap<Position, TextCorrection> {
        let result = text_escapes::inspect(&mut self.archive, &self.xml, selected);
        result.unwrap_or_default()
    }
}

impl<'a> DateSource<'a> {
    pub(crate) fn values(mut self) -> Result<(DateValues, HashSet<Position>, TextSource<'a>)> {
        let formulas = formula_positions(&self.xml, self.formulas)?;
        let mut scan = DateScan::new(&mut self.archive, &self.names)?;
        if scan.has_styles() {
            for c in self.numeric {
                scan.capture(c.pos, c.style.as_deref(), &self.xml[c.span])?;
            }
        }
        if scan.default_date_style() {
            self.iso.clear();
        }
        Ok((
            scan.into_values(),
            formulas,
            TextSource {
                archive: self.archive,
                xml: self.xml,
                has_inline: self.has_inline,
                iso: self.iso,
            },
        ))
    }
}

pub(crate) fn layout(bytes: &[u8], name: &str) -> Result<SheetLayout> {
    Ok(layout_inner(bytes, name, false)?.0)
}

// Keep styles/epoch/date parsing after the layout and range checks. A request
// for an empty page, or metadata/edit callers, never reads the date styles.
pub(crate) fn layout_for_read<'a>(
    bytes: &'a [u8],
    name: &str,
) -> Result<(SheetLayout, DateSource<'a>)> {
    let (layout, source) = layout_inner(bytes, name, true)?;
    Ok((
        layout,
        source.context("missing validated worksheet source")?,
    ))
}

// ExcelJS leaves an inline string with a sole empty <t> as a null cell.
// Unlike a shared empty string or a whitespace-containing <t>, it does not
// extend dataExtent. The caller still tracks its physical coordinate before
// this classification, and all XML/ZIP/coordinate guards remain in force.
fn xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn empty_inline_extent(xml: &str) -> bool {
    // Most ordinary inline strings have text or rich runs. Only inspect
    // possible empty final text elements, without scanning their payload.
    let Some(tail) = xml.strip_suffix("</is>") else {
        return false;
    };
    let tail = tail.trim_end_matches(xml_space);
    if !tail.ends_with("/>") && !tail.ends_with("></t>") {
        return false;
    }
    let Ok(body) = body_inner(xml) else {
        return false;
    };
    let t = body.trim_matches(xml_space);
    if !t.starts_with("<t") {
        return false;
    }
    let Some(after_tag) = t.as_bytes().get(2).copied() else {
        return false;
    };
    if !matches!(after_tag, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>') {
        return false;
    }
    // Don't reinterpret comments, nested elements, unknown attributes, extra
    // children or nonempty character data. Only the verified simple shape.
    matches!(slices(t, None), Ok(parts) if parts.as_slice() == [t])
        && body_inner(t).is_ok_and(str::is_empty)
        && attributes(xml, "is").is_ok_and(|a| a.is_empty())
        && attributes(t, "t").is_ok_and(|a| {
            a.iter()
                .all(|(k, v)| k == "xml:space" && matches!(v.as_str(), "default" | "preserve"))
        })
}

// Only the source-proven ordinary unstyled date/UTC shapes. No arbitrary parseFloat.
fn ordinary_iso_year(raw: &str) -> Option<u32> {
    let b = raw.as_bytes();
    if !matches!(b.len(), 10 | 20 | 24) || !b[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year = raw.get(..4)?.parse::<u32>().ok()?;
    if year == 0 {
        return None;
    }
    let date = chrono::NaiveDate::parse_from_str(raw.get(..10)?, "%Y-%m-%d").ok()?;
    if date.format("%Y-%m-%d").to_string() != raw.get(..10)? {
        return None;
    }
    if b.len() != 10 {
        if b[10] != b'T'
            || b[b.len() - 1] != b'Z'
            || (b.len() == 24 && b[19] != b'.')
            || raw.get(17..19)?.parse::<u8>().ok()? >= 60
        {
            return None;
        }
        let dt = chrono::DateTime::parse_from_rfc3339(raw).ok()?;
        if dt.to_rfc3339_opts(
            if b.len() == 20 {
                chrono::SecondsFormat::Secs
            } else {
                chrono::SecondsFormat::Millis
            },
            true,
        ) != raw
        {
            return None;
        }
    }
    Some(year)
}

// The same immutable package has already passed archive_parts. Metadata
// reuses this open archive for each sheet, rather than rechecking identical
// entry headers; all worksheet and relationship checks still run in order.
pub(crate) fn metadata_layouts(bytes: &[u8]) -> Result<Vec<(String, Position)>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    archive_parts(&mut archive)?;
    let names = workbook_sheet_names(&mut archive)?;
    names
        .into_iter()
        .map(|name| {
            let (layout, _) = scan_layout(&mut archive, &name, false)?;
            Ok((name, layout.last))
        })
        .collect()
}

struct WorksheetIndex {
    xml: String,
    numeric: Vec<NumericCell>,
    formulas: Vec<FormulaHint>,
    has_inline: bool,
    iso: BTreeMap<Position, (String, u32)>,
}

fn layout_inner<'a>(
    bytes: &'a [u8],
    name: &str,
    index_for_read: bool,
) -> Result<(SheetLayout, Option<DateSource<'a>>)> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = archive_parts(&mut archive)?;
    let (layout, index) = scan_layout(&mut archive, name, index_for_read)?;
    Ok((
        layout,
        index.map(|index| DateSource {
            archive,
            names,
            xml: index.xml,
            numeric: index.numeric,
            formulas: index.formulas,
            has_inline: index.has_inline,
            iso: index.iso,
        }),
    ))
}

// The complete original XML validation has already succeeded. This optional
// index accelerates only ordinary sheetData/row/c/(v|f) shapes. Its capacity
// bound selects the original slow path, never raises or changes a refusal.
// Every slice below refers to the same immutable validated XML.
#[derive(Default)]
struct OrdinaryWorksheet<'a> {
    rows: Vec<&'a str>,
    row_cells: Vec<std::ops::Range<usize>>,
    cells: Vec<&'a str>,
    cell_bodies: Vec<&'a str>,
    cell_children: Vec<std::ops::Range<usize>>,
    children: Vec<&'a str>,
}

impl<'a> OrdinaryWorksheet<'a> {
    fn inspect(xml: &'a str) -> Option<Self> {
        // Quick-XML positions for a BOM-prefixed source are not interchangeable
        // with the original byte view. Keep that and unusual shapes on old path.
        if xml.starts_with('\u{feff}') {
            return None;
        }
        const MAX_INDEX_ELEMENTS: usize = 20_000;
        let mut reader = Reader::from_str(xml);
        let mut out = Self::default();
        let mut depth = 0usize;
        let mut in_data = false;
        let mut data_seen = false;
        let mut row: Option<(usize, usize)> = None;
        let mut cell: Option<(usize, usize, usize)> = None;
        let mut leaf: Option<usize> = None;
        let mut elements = 0usize;
        loop {
            let start = usize::try_from(reader.buffer_position()).ok()?;
            let event = reader.read_event().ok()?;
            let end = usize::try_from(reader.buffer_position()).ok()?;
            match event {
                Event::Start(e) => {
                    if e.name().as_ref() == b"sheetData" {
                        if depth != 1 || data_seen {
                            return None;
                        }
                        data_seen = true;
                        in_data = true;
                    } else if in_data {
                        elements += 1;
                        if elements > MAX_INDEX_ELEMENTS {
                            return None;
                        }
                        match (depth, e.name().as_ref()) {
                            (2, b"row") => row = Some((start, out.cells.len())),
                            (3, b"c") => cell = Some((start, end, out.children.len())),
                            (4, b"v" | b"f") => leaf = Some(start),
                            _ => return None,
                        }
                    }
                    depth = depth.checked_add(1)?;
                }
                Event::Empty(e) => {
                    if e.name().as_ref() == b"sheetData" {
                        if depth != 1 || data_seen {
                            return None;
                        }
                        data_seen = true;
                    } else if in_data {
                        elements += 1;
                        if elements > MAX_INDEX_ELEMENTS {
                            return None;
                        }
                        let fragment = xml.get(start..end)?;
                        match (depth, e.name().as_ref()) {
                            (2, b"row") => {
                                out.rows.push(fragment);
                                out.row_cells.push(out.cells.len()..out.cells.len());
                            }
                            (3, b"c") => {
                                out.cells.push(fragment);
                                out.cell_bodies.push("");
                                out.cell_children
                                    .push(out.children.len()..out.children.len());
                            }
                            (4, b"v" | b"f") => out.children.push(fragment),
                            _ => return None,
                        }
                    }
                }
                Event::End(_) => {
                    depth = depth.checked_sub(1)?;
                    if in_data {
                        match depth {
                            1 => in_data = false,
                            2 => {
                                let (at, first) = row.take()?;
                                out.rows.push(xml.get(at..end)?);
                                out.row_cells.push(first..out.cells.len());
                            }
                            3 => {
                                let (at, body, first) = cell.take()?;
                                out.cells.push(xml.get(at..end)?);
                                out.cell_bodies.push(xml.get(body..start)?);
                                out.cell_children.push(first..out.children.len());
                            }
                            4 => out.children.push(xml.get(leaf.take()?..end)?),
                            _ => return None,
                        }
                    }
                }
                Event::Text(t) if in_data && depth < 5 => {
                    if !t.decode().ok()?.trim().is_empty() {
                        return None;
                    }
                }
                Event::Text(_) => {}
                Event::Eof => break,
                // Complex content inside a sheetData (including inline/rich
                // strings, entity references, comments or nested values)
                // retains the exact existing traversal and error ordering.
                _ if in_data => return None,
                _ => {}
            }
        }
        (depth == 0 && data_seen && !in_data && row.is_none() && cell.is_none() && leaf.is_none())
            .then_some(out)
    }
}

fn scan_layout(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    index_for_read: bool,
) -> Result<(SheetLayout, Option<WorksheetIndex>)> {
    let path = worksheet_path(archive, name)?;
    let Some(path) = path else {
        return Ok((
            SheetLayout {
                last: (0, 0),
                merges: vec![],
            },
            index_for_read.then(|| WorksheetIndex {
                xml: String::new(),
                numeric: Vec::new(),
                formulas: Vec::new(),
                has_inline: false,
                iso: BTreeMap::new(),
            }),
        ));
    };
    let xml = read_xml(archive, &path)?;
    ensure!(
        validate_xml(&xml)? == b"worksheet",
        "invalid worksheet root"
    );
    // Metadata and edit paths remain exactly as before. For ordinary
    // reads, share bounded spans instead of reparsing every nested fragment.
    let ordinary = index_for_read
        .then(|| OrdinaryWorksheet::inspect(&xml))
        .flatten();
    let old_rows;
    let rows = if let Some(index) = &ordinary {
        index.rows.as_slice()
    } else {
        let data = slices(&xml, Some(b"sheetData"))?;
        ensure!(data.len() == 1, "worksheet sheetData missing or ambiguous");
        old_rows = slices(body_inner(data[0])?, None)?;
        old_rows.as_slice()
    };
    let mut last = (0, 0);
    let mut max = (0, 0);
    let mut populated = HashSet::new();
    let mut seen = HashSet::new();
    let mut numeric = Vec::new();
    let mut formulas = Vec::new();
    let mut has_inline = false;
    let mut iso = BTreeMap::new();
    for (row_no, &row) in rows.iter().enumerate() {
        let a = attributes(row, "row")?;
        let r: u32 = attr(&a, "r").context("row reference required")?.parse()?;
        ensure!((1..=1048576).contains(&r), "invalid worksheet row");
        let old_cells;
        let (cells, first_cell) = if let Some(index) = &ordinary {
            let range = &index.row_cells[row_no];
            (&index.cells[range.clone()], range.start)
        } else {
            old_cells = slices(body_inner(row)?, None)?;
            (old_cells.as_slice(), 0)
        };
        for (cell_no, &c) in cells.iter().enumerate() {
            let attrs = attributes(c, "c")?;
            let p = cell(attr(&attrs, "r").context("cell reference required")?)?;
            ensure!(
                p.0 == r && seen.insert(p),
                "mislocated or duplicate worksheet cell"
            );
            max = (max.0.max(p.0), max.1.max(p.1));
            let mut has_value = false;
            let kind = attr(&attrs, "t");
            has_inline |= index_for_read && kind == Some("inlineStr");
            let old_children;
            let (cell_body, children) = if let Some(index) = &ordinary {
                let n = first_cell + cell_no;
                (
                    index.cell_bodies[n],
                    &index.children[index.cell_children[n].clone()],
                )
            } else {
                let body = body_inner(c)?;
                old_children = slices(body, None)?;
                (body, old_children.as_slice())
            };
            let sole_inline = kind == Some("inlineStr") && children.len() == 1;
            if index_for_read && kind == Some("d") && attrs.len() == 2 && children.len() == 1 {
                if let Some(v) = children[0]
                    .strip_prefix("<v>")
                    .and_then(|v| v.strip_suffix("</v>"))
                {
                    if cell_body == children[0]
                        && let Some(year) = ordinary_iso_year(v)
                    {
                        iso.insert(p, (v.to_owned(), year));
                    }
                }
            }
            for &child in children {
                let tag = child
                    .trim_start_matches('<')
                    .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                    .next()
                    .unwrap_or("");
                if tag == "is"
                    && sole_inline
                    && empty_inline_extent(child)
                    && cell_body.trim_matches(xml_space) == child
                {
                    continue;
                }
                if matches!(tag, "f" | "is") || (tag == "v" && !body_inner(child)?.is_empty()) {
                    has_value = true;
                }
                if index_for_read && tag == "f" {
                    let start = child.as_ptr() as usize - xml.as_ptr() as usize;
                    formulas.push(FormulaHint {
                        pos: p,
                        span: start..start + child.len(),
                    });
                }
            }
            if index_for_read && matches!(kind, None | Some("n")) {
                // attributes() already decoded the style. Move it rather than
                // reparsing or cloning it; preserve even malformed raw hints
                // for exactly the same later date validation.
                let style = attrs.into_iter().find_map(|(k, v)| (k == "s").then_some(v));
                let start = c.as_ptr() as usize - xml.as_ptr() as usize;
                numeric.push(NumericCell {
                    pos: p,
                    style,
                    span: start..start + c.len(),
                });
            }
            if has_value {
                populated.insert(p);
                last = (last.0.max(p.0), last.1.max(p.1));
            }
        }
    }
    // Guard the allocating calamine reader before handing it a sparse worksheet.
    ensure!(
        (max.0 as u64) * (max.1 as u64) <= 100000,
        "worksheet physical extent exceeds preview cell limit"
    );
    let mut merges = Vec::new();
    for m in slices(&xml, Some(b"mergeCell"))? {
        let a = attributes(m, "mergeCell")?;
        let (p, end) = range(attr(&a, "ref").context("missing merge reference")?)?;
        let end = end.unwrap_or(p);
        // ExcelJS counts merged children as occupied cells even if the
        // master value is null. A lone-cell merge has no such children.
        if populated.contains(&p) || p != end {
            last = (last.0.max(end.0), last.1.max(end.1));
            merges.push((p, end));
        }
    }
    ensure!(
        (last.0 as u64) * (last.1 as u64) <= 100000,
        "worksheet data extent exceeds preview cell limit"
    );
    Ok((
        SheetLayout { last, merges },
        index_for_read.then(|| WorksheetIndex {
            xml,
            numeric,
            formulas,
            has_inline,
            iso,
        }),
    ))
}
fn last_data_row(bytes: &[u8], name: &str) -> Result<u32> {
    Ok(layout(bytes, name)?.last.0)
}

fn empty_workbook() -> Result<Vec<u8>> {
    const TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>"#;
    const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#;
    const BOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets/><calcPr calcId="171027" fullCalcOnLoad="1"/></workbook>"#;
    const BOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;
    const STYLES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fonts count="1"><font><sz val="11"/><name val="Calibri"/><family val="2"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>"#;
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    for (name, xml) in [
        ("[Content_Types].xml", TYPES),
        ("_rels/.rels", ROOT_RELS),
        ("xl/workbook.xml", BOOK),
        ("xl/_rels/workbook.xml.rels", BOOK_RELS),
        ("xl/styles.xml", STYLES),
    ] {
        writer.start_file(name, options)?;
        writer.write_all(xml.as_bytes())?;
    }
    Ok(writer.finish()?.into_inner())
}
pub(crate) fn write(existing: Option<&[u8]>, content: &str, max_bytes: usize) -> Result<Vec<u8>> {
    ensure!(
        content.len() <= max_bytes,
        "XLSX input exceeds preview limit"
    );
    let input: WorkbookInput = serde_json::from_str(content).context(
        "Invalid content format. Expected JSON string with 2D array or object with sheet names.",
    )?;
    let mut bytes = match existing {
        Some(b) => b.to_vec(),
        None => empty_workbook()?,
    };
    let names = workbook_sheets(&bytes)?;
    let sheets = match input {
        WorkbookInput::Single(rows) => {
            let name = if names.iter().any(|n| n == "Sheet1") {
                "Sheet1".into()
            } else {
                names.first().cloned().unwrap_or("Sheet1".into())
            };
            vec![(name, Value::Array(rows))]
        }
        WorkbookInput::Named(sheets) => sheets,
    };
    // Apply in memory only; the caller performs one atomic file replacement
    // after every named sheet has parsed and succeeded.
    let mut total = 0usize;
    for (name, data) in sheets {
        let rows = data
            .as_array()
            .context("worksheet data must be a 2D array")?;
        for row in rows {
            let row = row.as_array().context("worksheet rows must be arrays")?;
            total = total
                .checked_add(row.len())
                .context("cell count overflow")?;
            ensure!(
                total <= MAX_CELLS,
                "workbook write exceeds preview cell limit"
            );
        }
        let next = if existing.is_some() {
            last_data_row(&bytes, &name)?
                .checked_add(1)
                .context("append row overflow")?
        } else {
            1
        };
        ensure!(
            next <= 1048576 || rows.is_empty(),
            "append exceeds Excel row limit"
        );
        bytes = edit_sheet(&bytes, &name, (next, 1), None, false, &data, max_bytes)?;
    }
    ensure!(bytes.len() <= max_bytes, "workbook exceeds size limit");
    Ok(bytes)
}

#[cfg(test)]
mod inline_extent_tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn ordinary_iso_date_shapes_only() {
        for (s, y) in [
            ("2026-12-25T20:10:30Z", 2026),
            ("1998-02-03T04:05:06.123Z", 1998),
            ("0001-01-01", 1),
            ("9999-12-31", 9999),
        ] {
            assert_eq!(ordinary_iso_year(s), Some(y));
        }
        for s in [
            "0",
            "0000-01-01",
            "2025-02-29",
            "2026-1-01",
            "2026-12-25T20:10:30+00:00",
            "2026-12-25T20:10:30.1Z",
            "2026-12-25T20:10:60Z",
            "2026-12-25<script>",
        ] {
            assert_eq!(ordinary_iso_year(s), None);
        }
    }

    #[test]
    fn only_ordinary_empty_inline_text_is_null_for_extent() {
        for xml in [
            "<is><t/></is>",
            "<is><t></t></is>",
            "<is> <t xml:space=\"preserve\"></t> </is>",
            "<is>\n<t xml:space='default' />\r</is>",
        ] {
            assert!(empty_inline_extent(xml), "{xml}");
        }
        for xml in [
            "<is><t> </t></is>",
            "<is><t>abc</t></is>",
            "<is><r><t/></r></is>",
            "<is><t/><!-- keep --></is>",
            "<is><t/><t/></is>",
            "<is><t><![CDATA[]]></t></is>",
            "<is><t unknown='x'/></is>",
            "<is><t xml:space='other'/></is>",
            "<is unknown='x'><t/></is>",
            "<is/>",
        ] {
            assert!(!empty_inline_extent(xml), "{xml}");
        }
    }

    fn with_extra_row(row: &str) -> Vec<u8> {
        let bytes = write(None, r#"[["anchor"]]"#, 1024 * 1024).unwrap();
        let mut archive = ZipArchive::new(Cursor::new(bytes.as_slice())).unwrap();
        let mut out = ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).unwrap();
            if entry.name() == "xl/worksheets/sheet1.xml" {
                let options = SimpleFileOptions::default().compression_method(entry.compression());
                let mut xml = String::new();
                entry.read_to_string(&mut xml).unwrap();
                assert!(xml.contains("</sheetData>"));
                let xml = xml.replace("</sheetData>", &format!("{row}</sheetData>"));
                out.start_file("xl/worksheets/sheet1.xml", options).unwrap();
                out.write_all(xml.as_bytes()).unwrap();
            } else {
                out.raw_copy_file(entry).unwrap();
            }
        }
        out.finish().unwrap().into_inner()
    }

    #[test]
    fn layout_and_append_share_null_extent_but_keep_physical_guard() {
        let row = r#"<row r="4"><c r="C4" t="inlineStr"><is><t/></is></c></row>"#;
        let empty = with_extra_row(row);
        assert_eq!(layout(&empty, "Sheet1").unwrap().last, (1, 1));
        assert_eq!(layout_for_read(&empty, "Sheet1").unwrap().0.last, (1, 1));
        let after = write(Some(&empty), r#"[["next"]]"#, 1024 * 1024).unwrap();
        assert_eq!(layout(&after, "Sheet1").unwrap().last, (2, 1));
        let row = r#"<row r="4"><c r="C4" t="inlineStr"><is><t> </t></is></c></row>"#;
        let whitespace = with_extra_row(row);
        assert_eq!(layout(&whitespace, "Sheet1").unwrap().last, (4, 3));
        let row = r#"<row r="40000"><c r="C40000" t="inlineStr"><is><t/></is></c></row>"#;
        let excessive = with_extra_row(row);
        assert!(layout(&excessive, "Sheet1").is_err());
        assert!(layout_for_read(&excessive, "Sheet1").is_err());
        assert!(write(Some(&excessive), r#"[["next"]]"#, 1024 * 1024).is_err());
    }
}

#[cfg(test)]
mod ordinary_worksheet_tests {
    use super::*;

    #[test]
    fn ordinary_worksheet_index_matches_old_fragment_views() {
        for xml in [
            "<worksheet><dimension ref=\"A1:C2\"/><sheetData>\n<row r=\"1\"><c r=\"A1\"><v>1</v></c><c r=\"B1\"/><c r=\"C1\"><f>1+2</f><v>3</v></c></row>\n<row r=\"2\"/></sheetData><mergeCells><mergeCell ref=\"A1:A2\"/></mergeCells></worksheet>",
            "<worksheet><sheetData><row r=\"1\"><c r=\"A1\"> <v/> </c><c r=\"B1\"></c></row></sheetData></worksheet>",
            "<worksheet><sheetData/></worksheet>",
            "<worksheet><sheetData>\n</sheetData></worksheet>",
        ] {
            assert_eq!(validate_xml(xml).unwrap(), b"worksheet");
            let index = OrdinaryWorksheet::inspect(xml).unwrap();
            let data = slices(xml, Some(b"sheetData")).unwrap();
            let rows = slices(body_inner(data[0]).unwrap(), None).unwrap();
            assert_eq!(rows, index.rows);
            for (i, row) in rows.iter().enumerate() {
                let cells = slices(body_inner(row).unwrap(), None).unwrap();
                let range = index.row_cells[i].clone();
                assert_eq!(cells, index.cells[range.clone()]);
                for (j, cell) in cells.iter().enumerate() {
                    let n = range.start + j;
                    let body = body_inner(cell).unwrap();
                    assert_eq!(body, index.cell_bodies[n]);
                    assert_eq!(
                        slices(body, None).unwrap(),
                        index.children[index.cell_children[n].clone()]
                    );
                }
            }
        }
    }

    #[test]
    fn ordinary_worksheet_index_falls_back_without_new_refusals() {
        for xml in [
            "\u{feff}<worksheet><sheetData/></worksheet>",
            "<worksheet><sheetData/><sheetData/></worksheet>",
            "<worksheet><other><sheetData/></other></worksheet>",
            "<worksheet><sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>x</t></is></c></row></sheetData></worksheet>",
            "<worksheet><sheetData><row r=\"1\"><c r=\"A1\"><v><v>1</v></v></c></row></sheetData></worksheet>",
            "<worksheet><sheetData><row r=\"1\"><c r=\"A1\"><v>1&amp;2</v></c></row></sheetData></worksheet>",
            "<worksheet><sheetData><!--comment--><row r=\"1\"/></sheetData></worksheet>",
            "<worksheet><sheetData><![CDATA[text]]></sheetData></worksheet>",
            "<worksheet><sheetData><row r=\"1\"><c r=\"A1\"><other/></c></row></sheetData></worksheet>",
            "<worksheet><sheetData><other/></sheetData></worksheet>",
        ] {
            assert_eq!(validate_xml(xml).unwrap(), b"worksheet");
            assert!(OrdinaryWorksheet::inspect(xml).is_none(), "{xml}");
        }
        // Eligibility cap, not document refusal: a structurally validated
        // XML with many cells falls through to the exact old coordinate guard.
        let xml = format!(
            "<worksheet><sheetData><row r=\"1\">{}</row></sheetData></worksheet>",
            "<c r=\"A1\"><v>1</v></c>".repeat(10_001)
        );
        assert_eq!(validate_xml(&xml).unwrap(), b"worksheet");
        assert!(OrdinaryWorksheet::inspect(&xml).is_none());
    }
}

#[cfg(test)]
mod layout_attr_diagnostic {
    use super::*;
    use std::{borrow::Cow, hint::black_box, time::Instant};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Missing,
        Numeric,
        Inline,
        Iso,
        Other,
    }
    fn kind(t: Option<&str>) -> Kind {
        match t {
            None => Kind::Missing,
            Some("n") => Kind::Numeric,
            Some("inlineStr") => Kind::Inline,
            Some("d") => Kind::Iso,
            _ => Kind::Other,
        }
    }
    #[derive(Debug, PartialEq, Eq)]
    enum Fields {
        Row(u32),
        Cell {
            position: Position,
            kind: Kind,
            attribute_count: usize,
            raw_style: Option<String>,
        },
    }

    // The actual stage45 owned parser and the fields consumed by scan_layout.
    // Keep the raw style undecoded until the existing later DateScan.
    fn baseline(fragment: &str, tag: &str) -> Result<Fields> {
        let attrs = attributes(fragment, tag)?;
        if tag == "row" {
            let row: u32 = attr(&attrs, "r").context("row reference required")?.parse()?;
            ensure!((1..=1048576).contains(&row), "invalid worksheet row");
            return Ok(Fields::Row(row));
        }
        let position = cell(attr(&attrs, "r").context("cell reference required")?)?;
        let kind = kind(attr(&attrs, "t"));
        let attribute_count = attrs.len();
        let raw_style = if matches!(kind, Kind::Missing | Kind::Numeric) {
            attrs.into_iter().find_map(|(k, v)| (k == "s").then_some(v))
        } else {
            None
        };
        Ok(Fields::Cell { position, kind, attribute_count, raw_style })
    }

    // Test-only trial: use the same QuickXML parse and validate every
    // attribute before interpreting coordinates, but accept only known
    // ASCII unescaped shapes whose raw and decoded values match.
    // On ANY unexpected shape/error return None and invoke the original
    // owned parser; do not manufacture different validation/error text.
    fn borrowed(fragment: &str, tag: &str) -> Option<Result<Fields>> {
        let mut reader = Reader::from_str(fragment);
        let e = match reader.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) => e,
            _ => return None,
        };
        if e.name().as_ref() != tag.as_bytes() || !matches!(tag, "row" | "c") {
            return None;
        }
        let (mut reference, mut cell_type, mut style) = (None, None, None);
        let mut attribute_count = 0;
        for a in e.attributes() {
            let a = a.ok()?;
            let key = a.key.as_ref();
            if !key.is_ascii() || !a.value.is_ascii() || a.value.contains(&b'&') {
                return None;
            }
            // Keep old unescape validation even for the eligible literal
            // case. Only an identical borrowed value is eligible.
            let decoded = a.unescape_value().ok()?;
            if decoded.as_bytes() != a.value.as_ref() {
                return None;
            }
            drop(decoded);
            let Cow::Borrowed(raw) = a.value else {
                return None;
            };
            let value = std::str::from_utf8(raw).ok()?;
            attribute_count += 1;
            match (tag, key) {
                (_, b"r") => reference = Some(value),
                ("c", b"t") if matches!(value, "n" | "s" | "b" | "e" | "str" | "d" | "inlineStr") => cell_type = Some(value),
                ("c", b"s") => style = Some(value),
                ("row", b"spans" | b"x14ac:dyDescent") => {}
                _ => return None,
            }
        }
        if tag == "row" {
            return Some((|| {
                let row: u32 = reference.context("row reference required")?.parse()?;
                ensure!((1..=1048576).contains(&row), "invalid worksheet row");
                Ok(Fields::Row(row))
            })());
        }
        // No validation of style content and no coordinate parse until the
        // entire original attribute iterator has succeeded.
        Some((|| {
            let position = cell(reference.context("cell reference required")?)?;
            let kind = kind(cell_type);
            let raw_style = if matches!(kind, Kind::Missing | Kind::Numeric) {
                style.map(str::to_owned)
            } else {
                None
            };
            Ok(Fields::Cell { position, kind, attribute_count, raw_style })
        })())
    }

    fn candidate(fragment: &str, tag: &str) -> Result<Fields> {
        borrowed(fragment, tag).unwrap_or_else(|| baseline(fragment, tag))
    }

    fn assert_equivalent(fragment: &str, tag: &str, expected_fast: bool) {
        assert_eq!(borrowed(fragment, tag).is_some(), expected_fast, "eligibility {fragment}");
        match (baseline(fragment, tag), candidate(fragment, tag)) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{fragment}"),
            (Err(a), Err(b)) => {
                assert_eq!(a.to_string(), b.to_string(), "{fragment}");
                assert_eq!(format!("{a:#}"), format!("{b:#}"), "{fragment}");
                assert_eq!(a.chain().map(ToString::to_string).collect::<Vec<_>>(),
                           b.chain().map(ToString::to_string).collect::<Vec<_>>(), "{fragment}");
            }
            (a, b) => panic!("result changed {fragment}: {a:?}, {b:?}"),
        }
    }

    #[test]
    fn exact_attribute_fields_and_fallbacks() {
        for (tag, xml, fast) in [
            ("row", "<row r=\"1\" spans=\"1:16\" x14ac:dyDescent=\"0.25\"/>", true),
            ("row", "<row r=\"1048576\"/>", true),
            ("row", "<row r=\"0\"/>", true),
            ("row", "<row r=\"malformed\"/>", true),
            ("row", "<row/>", true),
            ("row", "<row customHeight=\"1\" r=\"1\"/>", false),
            ("row", "<row r=\"&#49;\"/>", false),
            ("row", "<row r=\"中文\"/>", false),
            ("row", "<row r=\"1\" r=\"2\"/>", false),
            ("row", "<row r='1' invalid/>", false),
            ("row", "<r r=\"1\"/>", false),
            ("c", "<c r=\"A1\"/>", true),
            ("c", "<c r=\"XFD1048576\" t=\"s\"/>", true),
            ("c", "<c t=\"d\" r=\"A1\"/>", true),
            ("c", "<c t=\"d\" r=\"A1\" s=\"0\"/>", true),
            ("c", "<c t=\"d\" r=\"A1\" extra=\"x\"/>", false),
            ("c", "<c r=\"A1\" t=\"inlineStr\"/>", true),
            ("c", "<c r=\"A1\" t=\"n\" s=\"malformed\"/>", true),
            ("c", "<c r=\"A1\" s=\"malformed\"/>", true),
            ("c", "<c r=\"A1\" s=\"\"/>", true),
            ("c", "<c r=\"A1\" t=\"s\" s=\"malformed\"/>", true),
            ("c", "<c r=\"A1\" t=\"b\"/>", true),
            ("c", "<c r=\"A1\" t=\"e\"/>", true),
            ("c", "<c r=\"A1\" t=\"str\"/>", true),
            ("c", "<c r=\"A1\" t=\"unknown\"/>", false),
            ("c", "<c r=\"A1\" custom=\"x\"/>", false),
            ("c", "<c r=\"A1\" 属性=\"x\"/>", false),
            ("c", "<c r=\"A1\" s=\"中文\"/>", false),
            ("c", "<c r=\"A1\" s=\"1&amp;2\"/>", false),
            ("c", "<c r=\"&#65;1\"/>", false),
            ("c", "<c r=\"A1\" t=\"&#110;\"/>", false),
            ("c", "<c r=\"A1\" t=\"s\" t=\"n\"/>", false),
            ("c", "<c r=\"A1\" r=\"A2\"/>", false),
            ("c", "<c r=\"A1\" invalid/>", false),
            ("c", "<c r=\"A1\" s=\"&unknown;\"/>", false),
            ("c", "<c r=\"bad\" s=\"&unknown;\"/>", false),
            ("c", "<c r=\"bad\" unexpected=\"x\"/>", false),
            ("c", "<c r=\"A0\"/>", true),
            ("c", "<c r=\"XFE1\"/>", true),
            ("c", "<c r=\"bad\"/>", true),
            ("c", "<c/>", true),
            ("c", "<other r=\"A1\"/>", false),
            ("c", "<c r='A1' t='n'> <v>1</v></c>", true),
        ] {
            assert_equivalent(xml, tag, fast);
            println!("PASS borrowed attribute shape {tag} fast={fast} {xml}");
        }
    }

    fn corpus(rows: u32, cols: u32, sparse: bool) -> Vec<(&'static str, String)> {
        let mut out = Vec::new();
        for r in 1..=rows {
            out.push(("row", format!(r#"<row r="{r}" spans="1:{cols}" x14ac:dyDescent="0.25">"#)));
            for c in 1..=cols {
                if sparse && r != rows && c != 1 && (r + c) % 17 != 0 {
                    continue;
                }
                let address = reference((r, c));
                let cell = if (r + c) % 3 == 0 {
                    format!(r#"<c r="{address}" t="s"><v>1</v></c>"#)
                } else {
                    format!(r#"<c r="{address}"><v>{}</v></c>"#, r * 100 + c)
                };
                out.push(("c", cell));
            }
        }
        out
    }

    fn timed(corpus: &[(&str, String)], use_borrowed: bool) -> u64 {
        let start = Instant::now();
        if use_borrowed {
            for (tag, fragment) in corpus {
                let fields = candidate(black_box(fragment.as_str()), black_box(tag)).unwrap();
                black_box(fields);
            }
        } else {
            for (tag, fragment) in corpus {
                let fields = baseline(black_box(fragment.as_str()), black_box(tag)).unwrap();
                black_box(fields);
            }
        }
        start.elapsed().as_nanos() as u64
    }

    #[test]
    #[ignore = "optimized synthetic microdiagnostic, not production timing"]
    fn attribute_microdiagnostic() {
        let mut state = 20261226_u64;
        let mut random = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state >> 32
        };
        for (name, rows, cols, sparse, expected_cells) in [
            ("dense", 350, 16, false, 5600),
            ("sparse", 900, 20, true, 1924),
            ("small", 20, 5, false, 100),
        ] {
            let fragments = corpus(rows, cols, sparse);
            assert_eq!(fragments.len(), (rows + expected_cells) as usize);
            for (tag, fragment) in &fragments {
                assert_equivalent(fragment, tag, true);
            }
            // Randomized paired order, 24 measured pairs after two warm-ups.
            // This is only the attribute parser and field mapping; no worker,
            // ZIP, layout, or Calamine timing claim and no allocation counter.
            let mut pairs = Vec::new();
            for iteration in -2..24 {
                let borrowed_first = random() % 2 == 0;
                let mut sample = [0_u64; 2];
                for fast in [borrowed_first, !borrowed_first] {
                    sample[if fast { 1 } else { 0 }] = timed(&fragments, fast);
                }
                if iteration >= 0 {
                    pairs.push(sample);
                }
            }
            for (tag, fragment) in &fragments {
                assert_equivalent(fragment, tag, true);
            }
            println!("ATTR_MICRODIAGNOSTIC {}", serde_json::json!({
                "scope":"synthetic attribute parsing/semantic field mapping only; no production or allocation measurement",
                "name":name,"rows":rows,"cells":expected_cells,
                "fragments":fragments.len(),"fast_eligible":fragments.len(),
                "pairs_ns":pairs,"pair_columns":["baseline_ns","borrowed_ns"]
            }));
        }
    }
}
