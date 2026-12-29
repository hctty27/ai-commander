// Original DesktopCommanderMCP v0.3.9 ExcelJS read/pagination semantics.
// XLSX/XLSM package inspection is bounded before calamine is used.
use crate::excel_edit::{
    Position, TextCorrection, date_iso, layout_for_read, metadata_layouts, workbook_sheets,
};
use anyhow::{Context, Result, bail, ensure};
use calamine::{Data, Reader, open_workbook_auto_from_rs};
use serde_json::{Value, json};
use std::{collections::BTreeMap, io::Cursor};
const MAX_CELLS: u64 = 100000;
fn cell(s: &str) -> Result<Position> {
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
fn number(n: f64) -> Value {
    if n.is_finite() && n.fract() == 0.0 && n.abs() <= 9007199254740991.0 {
        json!(n as i64)
    } else {
        json!(n)
    }
}
// Change only the wire spelling of a selected, finite typed f64. The
// existing serializer supplies the shortest digits; no cell re-parsing,
// global JSON formatting, or string substitution is performed.
fn numeric_lexeme(value: &Value) -> Option<(usize, String)> {
    let n = value.as_number()?;
    if !n.is_f64() {
        return None;
    }
    let f = n.as_f64()?;
    let magnitude = f.abs();
    // Broad cheap prefilter; the actual old lexical shape below is the
    // authority, including rounding neighbors at a decimal threshold.
    if !f.is_finite()
        || !((1e-7..=1e-5).contains(&magnitude) || (9007199254740991.0..=1e21).contains(&magnitude))
    {
        return None;
    }
    let old = n.to_string();
    let replacement = if let Some((mantissa, exp)) = old.split_once('e') {
        let exp = exp.parse::<i32>().ok()?;
        if exp != -6 && !(16..=20).contains(&exp) {
            return None;
        }
        let (sign, mantissa) = match mantissa.strip_prefix('-') {
            Some(m) => ("-", m),
            None => ("", mantissa),
        };
        let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        if whole.is_empty()
            || !whole
                .bytes()
                .chain(frac.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let digits = format!("{whole}{frac}");
        let point = whole.len() as i32 + exp;
        let mut out = String::from(sign);
        if point <= 0 {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-point) as usize));
            out.push_str(&digits);
        } else if point as usize >= digits.len() {
            out.push_str(&digits);
            out.extend(std::iter::repeat_n('0', point as usize - digits.len()));
        } else {
            let point = point as usize;
            out.push_str(&digits[..point]);
            out.push('.');
            out.push_str(&digits[point..]);
        }
        out
    } else if magnitude > 9007199254740991.0 && f.fract() == 0.0 {
        let integer = old.strip_suffix(".0")?;
        let unsigned = integer.strip_prefix('-').unwrap_or(integer);
        if unsigned.is_empty() || !unsigned.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        integer.to_owned()
    } else {
        return None;
    };
    // Never accept a changed binary64 value. The bounded original-first
    // corpus separately verifies the frozen JS shortest digit convention.
    if replacement == old || replacement.parse::<f64>().ok()?.to_bits() != f.to_bits() {
        return None;
    }
    Some((old.len(), replacement))
}

const PAYLOAD_LIMIT: usize = 500000;

// A bounded alternate serializer is needed only if an eligible typed
// number was found. A shrinking alternate requires the typed prior display
// path; other callers keep the stage37 nonshrinking behavior.
struct AlternatePayload {
    bytes: Vec<u8>,
    limit: usize,
}

impl std::io::Write for AlternatePayload {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("alternate Excel payload bound"));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn alternate_payload(rows: &[Vec<Value>], old: &str, allow_shrink: bool) -> Option<String> {
    use std::io::Write;
    // Collect only altered typed numeric cells. Ordinary rows require no
    // alternate result allocation or second serialization.
    let mut replacements = Vec::new();
    let mut length = old.len();
    for (r, row) in rows.iter().enumerate() {
        for (c, value) in row.iter().enumerate() {
            if let Some((prior, next)) = numeric_lexeme(value) {
                length = length.checked_sub(prior)?.checked_add(next.len())?;
                replacements.push((r, c, next));
            }
        }
    }
    if replacements.is_empty() || (!allow_shrink && length < old.len()) || length > PAYLOAD_LIMIT {
        return None;
    }
    let mut out = AlternatePayload {
        bytes: Vec::with_capacity(length),
        limit: length,
    };
    let mut replacements = replacements.into_iter().peekable();
    out.write_all(b"[").ok()?;
    for (r, row) in rows.iter().enumerate() {
        if r > 0 {
            out.write_all(b",").ok()?;
        }
        out.write_all(b"[").ok()?;
        for (c, value) in row.iter().enumerate() {
            if c > 0 {
                out.write_all(b",").ok()?;
            }
            if replacements.peek().is_some_and(|v| (v.0, v.1) == (r, c)) {
                let (_, _, next) = replacements.next()?;
                out.write_all(next.as_bytes()).ok()?;
            } else {
                serde_json::to_writer(&mut out, value).ok()?;
            }
        }
        out.write_all(b"]").ok()?;
    }
    out.write_all(b"]").ok()?;
    if replacements.next().is_some() || out.bytes.len() != length {
        return None;
    }
    String::from_utf8(out.bytes).ok()
}

// Carry the exact prior successful display only for a shrinking alternate.
// The old raw payload limit is deliberately checked first, including when
// the smaller alternate would fit. Ordinary callers retain stage37 display.
fn bounded_payload_with_prior(
    rows: &[Vec<Value>],
    allow_shrink: bool,
) -> Result<(String, Option<String>)> {
    let old = serde_json::to_string(rows)?;
    ensure!(
        old.len() <= PAYLOAD_LIMIT,
        "Excel read response exceeds preview limit"
    );
    let Some(next) = alternate_payload(rows, &old, allow_shrink) else {
        return Ok((old, None));
    };
    if next.len() < old.len() {
        Ok((next, Some(old)))
    } else {
        Ok((next, None))
    }
}

fn bounded_payload(rows: &[Vec<Value>]) -> Result<String> {
    bounded_payload_with_prior(rows, false).map(|(value, _)| value)
}

fn val(data: &Data, is_formula: bool) -> Value {
    match data {
        // ExcelJS FormulaValue::_copyModel omits falsy cached results in its
        // public cell.value, though the raw OOXML cache is still present.
        // Match the original read handler's String(cell.value) fallback
        // without changing literal false/zero or destroying the cached data.
        Data::Int(0) | Data::Bool(false) if is_formula => json!("[object Object]"),
        Data::Float(n) if is_formula && *n == 0.0 => json!("[object Object]"),
        Data::String(s) if is_formula && s.is_empty() => json!("[object Object]"),
        Data::Int(n) => json!(n),
        Data::Float(n) => number(*n),
        Data::Bool(b) => json!(b),
        Data::String(s) => json!(s),
        Data::Empty if is_formula => json!("[object Object]"),
        Data::Empty => Value::Null,
        Data::DateTime(t) if t.is_datetime() => t
            .as_datetime()
            .map(|d| {
                json!(
                    d.and_utc()
                        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
                )
            })
            .unwrap_or(Value::Null),
        Data::DateTime(t) => number(t.as_f64()),
        Data::DateTimeIso(s) => json!(s),
        Data::DurationIso(s) => json!(s),
        Data::Error(e) if is_formula => json!({"error":e.to_string()}),
        Data::Error(_) => json!("[object Object]"),
    }
}
fn sheet_name(names: &[String], explicit: Option<&str>, embedded: Option<&str>) -> Result<String> {
    if names.is_empty() {
        return Ok(String::new());
    }
    let Some(s) = explicit.or(embedded) else {
        return Ok(names[0].clone());
    };
    // The upstream only converts numeric strings passed as sheet, not an
    // embedded sheet prefix ("2024!A1" remains the literal sheet name).
    if explicit.is_some() && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        let n = s.parse::<usize>().context("sheet index out of range")?;
        if n < names.len() {
            return Ok(names[n].clone());
        }
        if !names.iter().any(|name| name == s) {
            bail!("Sheet index {n} out of range (0-{})", names.len() - 1);
        }
    }
    if names.iter().any(|n| n == s) {
        Ok(s.to_owned())
    } else {
        bail!(
            "Sheet \"{s}\" not found. Available sheets: {}",
            names.join(", ")
        )
    }
}
fn read_range(spec: &str) -> Result<(Position, Option<Position>)> {
    if let Some((a, b)) = spec.split_once(':') {
        let a = cell(a)?;
        let b = cell(b)?;
        Ok((
            (a.0.min(b.0), a.1.min(b.1)),
            Some((a.0.max(b.0), a.1.max(b.1))),
        ))
    } else {
        Ok((cell(spec)?, None))
    }
}
pub(crate) fn metadata(bytes: &[u8]) -> Result<Vec<Value>> {
    Ok(metadata_layouts(bytes)?
        .into_iter()
        .map(|(name, e)| json!({"name":name,"rowCount":e.0,"colCount":e.1}))
        .collect())
}
pub(crate) struct SheetExample {
    pub offset: usize,
    pub old: String,
    pub new: String,
}

// ECMAScript WhiteSpace + LineTerminator, not Rust Unicode White_Space.
fn js_space(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000D}' | ' ' | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{2028}' | '\u{2029}' | '\u{202F}' | '\u{205F}' | '\u{3000}' | '\u{FEFF}')
}

pub(crate) struct ReadWithPrior {
    pub value: Value,
    pub prior: Option<Value>,
    pub example: Option<SheetExample>,
}

#[cfg(test)]
pub(crate) fn read(bytes: &[u8], a: &Value) -> Result<Value> {
    read_with_prior(bytes, a, false).map(|read| read.value)
}

// Local ordinary reads can carry a typed prior display to the outer
// executor. Preserve the same source byte guard as documents::read_special
// without changing that independent PDF/URL dispatch path.
#[cfg(test)]
pub(crate) fn read_with_prior(
    bytes: &[u8],
    a: &Value,
    allow_shrink: bool,
) -> Result<ReadWithPrior> {
    read_with_prior_bounded(bytes, a, allow_shrink, 1024 * 1024)
}

// Exact JSON byte accounting, with no temporary serialized cell allocation.
// The final serializer still enforces the existing response cap and typed
// numeric/ISO/text-proof rules.
#[derive(Default)]
struct PayloadCounter(usize);
impl std::io::Write for PayloadCounter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other("Excel cell JSON size overflow"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn cell_json_bytes(value: &Value) -> Result<usize> {
    let mut count = PayloadCounter::default();
    serde_json::to_writer(&mut count, value)?;
    Ok(count.0)
}

pub(crate) fn read_with_prior_bounded(
    bytes: &[u8],
    a: &Value,
    allow_shrink: bool,
    max_bytes: usize,
) -> Result<ReadWithPrior> {
    if allow_shrink {
        ensure!(bytes.len() <= max_bytes, "file too large");
    }
    let names = workbook_sheets(bytes)?;
    let spec = a["range"].as_str();
    let (embedded, cells) = match spec.and_then(|r| r.split_once('!')) {
        Some((s, c)) => (
            Some(if s.len() >= 2 && s.starts_with("'") && s.ends_with("'") {
                s[1..s.len() - 1].replace("''", "'")
            } else {
                s.to_owned()
            }),
            Some(c),
        ),
        None => (None, spec),
    };
    let explicit = a["sheet"].as_str();
    let sheet = sheet_name(
        &names,
        explicit,
        embedded.as_deref().filter(|s| !s.is_empty()),
    )?;
    let mut rows = vec![];
    let mut iso_places = Vec::new();
    let mut pair_places = Vec::new();
    let mut total = 0u64;
    let mut first_row = 1u64;
    let mut page_shortened = false;
    if !names.is_empty() {
        let (current, dates) = layout_for_read(bytes, &sheet)?;
        let mut start = (1, 1);
        let mut end = (current.last.0.max(1), current.last.1.max(1));
        if let Some(spec) = cells.filter(|s| !s.is_empty()) {
            let (p, e) = read_range(spec)?;
            start = p;
            if let Some(e) = e {
                end = e;
            }
        }
        let range_start = start.0 as u64;
        let end_row = end.0 as u64;
        total = if start.1 > end.1 || start.0 > end.0 {
            0
        } else {
            end_row - range_start + 1
        };
        let offset = a["offset"].as_i64().unwrap_or(0);
        let mut first = range_start;
        let mut last = end_row;
        if offset < 0 {
            first = first.max(last.saturating_add(1).saturating_sub(offset.unsigned_abs()));
        } else {
            first = first.saturating_add(offset as u64);
        }
        if offset >= 0 {
            let length = a["length"].as_u64().unwrap_or(1000);
            if length > 0 {
                last = last.min(first.saturating_add(length - 1));
            }
        }
        first_row = first - range_start + 1;
        if first <= last && start.1 <= end.1 {
            let width = (end.1 - start.1 + 1) as u64;
            // This bounds the page's working set, not the spreadsheet's
            // total extent. The independent dense calamine guard remains.
            let max_rows = MAX_CELLS / width;
            ensure!(
                max_rows > 0,
                "Excel row exceeds page cell budget; use a narrower range"
            );
            let page_last = last.min(first + max_rows - 1);
            page_shortened = page_last < last;
            let (dates, formulas, mut text_source) = dates.values()?;
            let mut book = open_workbook_auto_from_rs(Cursor::new(bytes))?;
            let data = book.worksheet_range(&sheet)?;
            let mut escape_candidates = BTreeMap::new();
            // Hold only references to the already validated workbook data,
            // at most one page of cells. Resolve text corrections before
            // measuring exact output bytes so earlier successful pages
            // (including source-proven shrink cases) stay byte-identical.
            let mut selected = Vec::new();
            for r in first..=page_last {
                for c in start.1..=end.1 {
                    let pos = (r as u32, c);
                    let mut p = pos;
                    for &(lo, hi) in &current.merges {
                        if pos.0 >= lo.0 && pos.0 <= hi.0 && pos.1 >= lo.1 && pos.1 <= hi.1 {
                            p = lo;
                            break;
                        }
                    }
                    let has_formula = formulas.contains(&p);
                    let value = data.get_value((p.0 - 1, p.1 - 1));
                    if !dates.contains_key(&p)
                        && !has_formula
                        && let Some(Data::String(s)) = value
                        && text_source.needs_correction(s)
                    {
                        escape_candidates.insert(p, s.as_str());
                    }
                    selected.push((pos, p, has_formula, value));
                }
            }
            let replacements = if escape_candidates.is_empty() {
                BTreeMap::new()
            } else {
                // Same already validated archive and worksheet, no new
                // ZIP inflation. Shared string corrections are Arc-backed.
                text_source.corrections(&escape_candidates)
            };
            let mut payload_bytes = 2usize; // enclosing JSON array
            'page: for cells in selected.chunks_exact(width as usize) {
                let mut row = Vec::new();
                let mut row_iso = Vec::new();
                let mut row_pairs = Vec::new();
                let mut row_bytes = 2usize; // enclosing row array
                for &(pos, p, has_formula, value) in cells {
                    let v = if let Some((serial, epoch)) = dates.get(&p) {
                        date_iso(
                            serial
                                .parse::<f64>()
                                .context("invalid numeric Excel date cache")?,
                            *epoch,
                        )?
                    } else {
                        if allow_shrink
                            && !has_formula
                            && p == pos
                            && !current.merges.iter().any(|(lo, _)| *lo == p)
                            && let Some(Data::DateTimeIso(s)) = value
                            && let Some(year) = text_source.iso_year(p, s)
                        {
                            row_iso.push((rows.len(), row.len(), year));
                        }
                        match replacements.get(&p) {
                            Some(TextCorrection::Text(value)) => json!(value.as_ref()),
                            Some(TextCorrection::Null) => Value::Null,
                            other => {
                                if allow_shrink && let Some(TextCorrection::Paired(value)) = other {
                                    row_pairs.push((rows.len(), row.len(), value.clone()));
                                }
                                value.map(|v| val(v, has_formula)).unwrap_or_else(|| {
                                    if has_formula {
                                        json!("[object Object]")
                                    } else {
                                        Value::Null
                                    }
                                })
                            }
                        }
                    };
                    let bytes = cell_json_bytes(&v)?;
                    row_bytes = row_bytes
                        .saturating_add(usize::from(!row.is_empty()))
                        .saturating_add(bytes);
                    if payload_bytes
                        .saturating_add(usize::from(!rows.is_empty()))
                        .saturating_add(row_bytes)
                        > PAYLOAD_LIMIT
                    {
                        ensure!(
                            !rows.is_empty(),
                            "Excel read response exceeds preview limit"
                        );
                        page_shortened = true;
                        break 'page;
                    }
                    row.push(v);
                }
                payload_bytes += usize::from(!rows.is_empty()) + row_bytes;
                rows.push(row);
                iso_places.extend(row_iso);
                pair_places.extend(row_pairs);
            }
        }
    }
    let count = rows.len() as u64;
    let mut pagination = if total <= count {
        String::new()
    } else if count > 0 {
        format!(
            "\n[Showing rows {first_row}-{} of {total} total. Use offset/length to paginate.]",
            first_row + count - 1
        )
    } else {
        format!(
            "\n[No rows returned: row {first_row} is past the end ({total} rows total). Use offset/length to paginate.]"
        )
    };
    if page_shortened {
        pagination.push_str(&format!(
            "\n[Page shortened to fit the response budget. Continue with offset={}.]",
            first_row + count - 1
        ));
    }
    let example = if sheet.chars().any(char::is_whitespace) {
        sheet.as_str()
    } else {
        "Sheet1"
    };
    let path = a["path"].as_str().unwrap_or("");
    let (payload, prior) = if allow_shrink {
        bounded_payload_with_prior(&rows, true)?
    } else {
        (bounded_payload(&rows)?, None)
    };
    // Compute the byte offset from the selected-sheet header, never by
    // searching the caller path or payload. Ordinary names keep the
    // existing single-allocation display path.
    let js_example = if sheet.chars().any(js_space) {
        sheet.as_str()
    } else {
        "Sheet1"
    };
    let mut proof = (allow_shrink && example != js_example && example.len() <= 128 && js_example.len() <= 128)
        .then(|| SheetExample {
            offset: format!("[Sheet: '{sheet}' from {path}]{pagination}\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: \"").len(),
            old: example.to_owned(),
            new: js_example.to_owned(),
        });
    let has_iso = !iso_places.is_empty();
    // Apply the typed ISO payload only after the stage41 selection and guards.
    // Mixed numeric or sheet-name alternates retain the already proven stage41 path.
    if proof.is_none()
        && example == js_example
        && !iso_places.is_empty()
        && prior.is_none()
        && !rows.iter().flatten().any(|v| numeric_lexeme(v).is_some())
    {
        for (r, c, year) in iso_places {
            rows[r][c] = json!(year);
        }
        let next = serde_json::to_string(&rows)?;
        if next.len() < payload.len() && next.len() <= PAYLOAD_LIMIT {
            proof = Some(SheetExample {
                offset: format!("[Sheet: '{sheet}' from {path}]{pagination}\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: \"{example}!E5\", content: [[newValue]]}}). read_file accepts the same range form, or pass sheet + range separately.]\n\n").len(),
                old: payload.clone(), new: next,
            });
        }
    }
    // Pair decoding shrinks an old successful payload. Keep the exact old
    // payload, all existing bounds and the prior numeric/header/ISO choice.
    if proof.is_none()
        && example == js_example
        && !has_iso
        && !pair_places.is_empty()
        && prior.is_none()
        && !rows.iter().flatten().any(|v| numeric_lexeme(v).is_some())
    {
        for (r, c, decoded) in pair_places {
            rows[r][c] = json!(decoded.as_ref());
        }
        let next = serde_json::to_string(&rows)?;
        if next.len() < payload.len() && next.len() <= PAYLOAD_LIMIT {
            proof = Some(SheetExample {
                offset: format!("[Sheet: '{sheet}' from {path}]{pagination}\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: \"{example}!E5\", content: [[newValue]]}}). read_file accepts the same range form, or pass sheet + range separately.]\n\n").len(),
                old: payload.clone(), new: next,
            });
        }
    }
    let display = |payload: String| {
        crate::wire::ok(format!(
            "[Sheet: '{sheet}' from {path}]{pagination}\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: \"{example}!E5\", content: [[newValue]]}}). read_file accepts the same range form, or pass sheet + range separately.]\n\n{payload}"
        ))
    };
    Ok(ReadWithPrior {
        value: display(payload),
        prior: prior.map(display),
        example: proof,
    })
}

#[cfg(test)]
mod numeric_lexeme_tests {
    use super::*;

    #[test]
    fn typed_number_lexemes_only_and_bit_roundtrip() {
        for (value, expected) in [
            (1e-6, "0.000001"),
            (-1e-6, "-0.000001"),
            (1.2345678901234567e-6, "0.0000012345678901234567"),
            (1e16, "10000000000000000"),
            (1e20, "100000000000000000000"),
            (-1e20, "-100000000000000000000"),
            (9007199254740992.0, "9007199254740992"),
            (-9007199254740992.0, "-9007199254740992"),
        ] {
            let (prior, next) = numeric_lexeme(&number(value)).unwrap();
            assert_eq!(prior, number(value).to_string().len());
            assert_eq!(next, expected);
            assert_eq!(next.parse::<f64>().unwrap().to_bits(), value.to_bits());
        }
        for value in [
            number(0.0),
            number(-0.0),
            number(1e-7),
            number(1e-5),
            number(1e21),
            number(1.25),
            json!("1e20"),
            json!("9007199254740992.0"),
            json!({"error":"#VALUE!"}),
            json!(false),
            Value::Null,
            json!(9007199254740992_i64),
        ] {
            assert!(numeric_lexeme(&value).is_none(), "{value}");
        }
    }

    #[test]
    fn aggregate_growth_preserves_strings_and_shrink_only_remains_old() {
        let rows = vec![vec![
            number(1e20),
            number(9007199254740992.0),
            json!("1e20 \" \\ \n 中文"),
            json!({"error":"#VALUE!"}),
            Value::Null,
            json!(false),
        ]];
        let old = serde_json::to_string(&rows).unwrap();
        let new = bounded_payload(&rows).unwrap();
        assert!(new.starts_with("[[100000000000000000000,9007199254740992,"));
        assert_eq!(new.len(), old.len() + 14);
        assert_eq!(
            serde_json::from_str::<Value>(&old).unwrap()[0]
                .as_array()
                .unwrap()[2..],
            serde_json::from_str::<Value>(&new).unwrap()[0]
                .as_array()
                .unwrap()[2..]
        );
        let shrink_only = vec![vec![number(9007199254740992.0), json!("literal")]];
        let old = serde_json::to_string(&shrink_only).unwrap();
        assert_eq!(bounded_payload(&shrink_only).unwrap(), old);
        let controls = vec![vec![json!("1e20"), json!(false), number(1.25)]];
        let old = serde_json::to_string(&controls).unwrap();
        assert!(alternate_payload(&controls, &old, false).is_none());
        assert_eq!(bounded_payload(&controls).unwrap(), old);
    }

    fn pad_to(value: Value, target: usize) -> Vec<Vec<Value>> {
        let mut rows = vec![vec![value, json!("")]];
        let fixed = serde_json::to_string(&rows).unwrap().len();
        rows[0][1] = json!("x".repeat(target - fixed));
        rows
    }

    #[test]
    fn exact_payload_bounds_keep_old_guard_and_new_fallback() {
        for target in [PAYLOAD_LIMIT - 17, PAYLOAD_LIMIT - 16, PAYLOAD_LIMIT - 15] {
            let rows = pad_to(number(1e20), target);
            let old = serde_json::to_string(&rows).unwrap();
            assert_eq!(old.len(), target);
            let next = bounded_payload(&rows).unwrap();
            if target + 16 <= PAYLOAD_LIMIT {
                assert_eq!(next.len(), target + 16);
                assert!(next.starts_with("[[100000000000000000000,"));
            } else {
                assert_eq!(next, old);
            }
        }
        let old_exact = pad_to(number(1e20), PAYLOAD_LIMIT);
        assert_eq!(
            bounded_payload(&old_exact).unwrap(),
            serde_json::to_string(&old_exact).unwrap()
        );
        for target in [PAYLOAD_LIMIT, PAYLOAD_LIMIT + 1, PAYLOAD_LIMIT + 2] {
            let rows = pad_to(number(9007199254740992.0), target);
            let old = serde_json::to_string(&rows).unwrap();
            if target <= PAYLOAD_LIMIT {
                assert_eq!(bounded_payload(&rows).unwrap(), old);
            } else {
                assert_eq!(
                    bounded_payload(&rows).unwrap_err().to_string(),
                    "Excel read response exceeds preview limit"
                );
            }
        }
    }

    #[test]
    fn typed_shrink_prior_retains_raw_cap_and_exact_stage37_display() {
        let rows = vec![vec![number(9007199254740992.0), json!("literal")]];
        let old = bounded_payload(&rows).unwrap();
        let (next, prior) = bounded_payload_with_prior(&rows, true).unwrap();
        assert_eq!(prior.as_deref(), Some(old.as_str()));
        assert_eq!(next, "[[9007199254740992,\"literal\"]]");
        let growth = vec![vec![number(1e20), number(9007199254740992.0)]];
        let (same, prior) = bounded_payload_with_prior(&growth, true).unwrap();
        assert!(prior.is_none());
        assert_eq!(same, bounded_payload(&growth).unwrap());
        for target in [PAYLOAD_LIMIT, PAYLOAD_LIMIT + 1] {
            let rows = pad_to(number(9007199254740992.0), target);
            if target == PAYLOAD_LIMIT {
                let (next, old) = bounded_payload_with_prior(&rows, true).unwrap();
                assert_eq!(next.len(), target - 2);
                assert_eq!(old.unwrap().len(), target);
            } else {
                assert_eq!(
                    bounded_payload_with_prior(&rows, true)
                        .unwrap_err()
                        .to_string(),
                    "Excel read response exceeds preview limit"
                );
            }
        }
    }

    #[test]
    fn exact_serialized_outer_numeric_growth_at_both_budget_boundaries() {
        let rows = vec![vec![number(1e20), number(9007199254740992.0)]];
        let old = serde_json::to_string(&rows).unwrap();
        let new = bounded_payload(&rows).unwrap();
        let old = json!({"type":"text","text":format!("Excel hint\n\n{old}")});
        let new = json!({"type":"text","text":format!("Excel hint\n\n{new}")});
        let growth =
            serde_json::to_vec(&new).unwrap().len() - serde_json::to_vec(&old).unwrap().len();
        assert_eq!(growth, 14);
        // Existing tools::batch_json_size_exact_escaped_and_boundaries
        // checks these exact limits with the actual JsonArraySize counter.
        // Demonstrate the numeric-only string's precise monotonic delta.
        for limit in [800000usize, 850000] {
            for target in [
                limit - growth - 1,
                limit - growth,
                limit - growth + 1,
                limit,
            ] {
                let seed = json!({"type":"text","text":"summary \n \""});
                let empty = json!({"type":"text","text":""});
                let fixed = serde_json::to_vec(&[seed.clone(), old.clone(), empty])
                    .unwrap()
                    .len();
                let pad = json!({"type":"text","text":"x".repeat(target - fixed)});
                let old_len = serde_json::to_vec(&[seed.clone(), old.clone(), pad.clone()])
                    .unwrap()
                    .len();
                let new_len = serde_json::to_vec(&[seed, new.clone(), pad]).unwrap().len();
                assert_eq!(old_len, target);
                assert_eq!(new_len, target + growth);
                assert!(new_len >= old_len);
                assert_eq!(new_len <= limit, target + growth <= limit);
            }
        }
    }
    #[test]
    fn adaptive_native_workbook_pages_preserve_every_row() {
        let input: Vec<Vec<Value>> = (0..800)
            .map(|n| vec![json!(format!("{n:04}-{}", "界".repeat(250)))])
            .collect();
        let bytes =
            crate::excel_edit::write(None, &serde_json::to_string(&input).unwrap(), 1024 * 1024)
                .unwrap();
        for allow_shrink in [false, true] {
            let mut offset = 0usize;
            let mut combined = Vec::<Vec<Value>>::new();
            loop {
                let a = json!({"path":"sheet.xlsx","offset":offset,"length":1000});
                let result =
                    read_with_prior_bounded(&bytes, &a, allow_shrink, 1024 * 1024).unwrap();
                let text = result.value["content"][0]["text"].as_str().unwrap();
                let (header, payload) = text.split_once("\n\n").unwrap();
                assert!(payload.len() <= PAYLOAD_LIMIT);
                let rows: Vec<Vec<Value>> = serde_json::from_str(payload).unwrap();
                assert!(!rows.is_empty());
                offset += rows.len();
                combined.extend(rows);
                if offset == input.len() {
                    assert!(!header.contains("Page shortened"));
                    break;
                }
                assert!(offset < input.len());
                assert!(header.contains(&format!("Continue with offset={offset}.")));
            }
            assert_eq!(combined, input);
        }
    }

    #[test]
    fn adaptive_page_still_refuses_one_oversized_row() {
        let rows = vec![vec![json!("x".repeat(30000)); 20]];
        let bytes =
            crate::excel_edit::write(None, &serde_json::to_string(&rows).unwrap(), 1024 * 1024)
                .unwrap();
        assert_eq!(
            read(&bytes, &json!({"path":"sheet.xlsx"}))
                .unwrap_err()
                .to_string(),
            "Excel read response exceeds preview limit"
        );
    }
}
