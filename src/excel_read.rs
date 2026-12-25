// Original DesktopCommanderMCP v0.3.9 ExcelJS read/pagination semantics.
// XLSX/XLSM package inspection is bounded before calamine is used.
use crate::excel_edit::{
    Position, TextCorrection, date_iso, layout, layout_for_read, workbook_sheets,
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
    let names = workbook_sheets(bytes)?;
    names
        .iter()
        .map(|name| {
            let e = layout(bytes, name)?.last;
            Ok(json!({"name":name,"rowCount":e.0,"colCount":e.1}))
        })
        .collect()
}
pub(crate) fn read(bytes: &[u8], a: &Value) -> Result<Value> {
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
    let mut total = 0u64;
    let mut first_row = 1u64;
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
            let count = (last - first + 1) * (end.1 - start.1 + 1) as u64;
            ensure!(
                count <= MAX_CELLS,
                "Excel read range exceeds preview cell limit; use pagination"
            );
            let (dates, formulas, mut text_source) = dates.values()?;
            let mut book = open_workbook_auto_from_rs(Cursor::new(bytes))?;
            let data = book.worksheet_range(&sheet)?;
            let mut escape_candidates = BTreeMap::new();
            let mut escape_places = Vec::new();
            for r in first..=last {
                let mut row = Vec::new();
                for c in start.1..=end.1 {
                    let pos = (r as u32, c);
                    let mut p = pos;
                    for &(lo, hi) in &current.merges {
                        if pos.0 >= lo.0 && pos.0 <= hi.0 && pos.1 >= lo.1 && pos.1 <= hi.1 {
                            p = lo;
                            break;
                        }
                    }
                    if let Some((serial, epoch)) = dates.get(&p) {
                        row.push(date_iso(
                            serial
                                .parse::<f64>()
                                .context("invalid numeric Excel date cache")?,
                            *epoch,
                        )?);
                        continue;
                    }
                    let has_formula = formulas.contains(&p);
                    let value = data.get_value((p.0 - 1, p.1 - 1));
                    if !has_formula
                        && let Some(Data::String(s)) = value
                        && text_source.needs_correction(s)
                    {
                        escape_candidates.insert(p, s.as_str());
                        escape_places.push((rows.len(), row.len(), p));
                    }
                    row.push(value.map(|v| val(v, has_formula)).unwrap_or_else(|| {
                        if has_formula {
                            json!("[object Object]")
                        } else {
                            Value::Null
                        }
                    }));
                }
                rows.push(row);
            }
            // No ZIP reopen or worksheet reinflation. Ordinary strings
            // require no extra XML traversal. For selected exceptional text,
            // inspect the same already validated worksheet and archive.
            if !escape_candidates.is_empty() {
                let replacements = text_source.corrections(&escape_candidates);
                for (r, c, pos) in escape_places {
                    if let Some(value) = replacements.get(&pos) {
                        rows[r][c] = match value {
                            TextCorrection::Text(value) => json!(value.as_ref()),
                            TextCorrection::Null => Value::Null,
                        };
                    }
                }
            }
        }
    }
    let count = rows.len() as u64;
    let pagination = if total <= count {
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
    let example = if sheet.chars().any(char::is_whitespace) {
        sheet.as_str()
    } else {
        "Sheet1"
    };
    let path = a["path"].as_str().unwrap_or("");
    let payload = serde_json::to_string(&rows)?;
    ensure!(
        payload.len() <= 500000,
        "Excel read response exceeds preview limit"
    );
    Ok(crate::wire::ok(format!(
        "[Sheet: '{sheet}' from {path}]{pagination}\n[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: \"{example}!E5\", content: [[newValue]]}}). read_file accepts the same range form, or pass sheet + range separately.]\n\n{payload}"
    )))
}
