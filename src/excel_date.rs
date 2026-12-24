// Match pinned ExcelJS 4.4.0 date-format recognition and epoch conversion.
// Only numeric cell values/caches are interpreted here; never evaluate formulas.
use super::{Position, attr, attributes, cell, worksheet_path};
use crate::docx_edit::{archive_parts, body_inner, read_xml, slices, validate_xml};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    io::Cursor,
    sync::LazyLock,
};
use zip::ZipArchive;

fn date_format(code: &str) -> bool {
    // ExcelJS isDateFmt removes bracket groups, then quoted groups, then
    // looks for any of these case-sensitive date-format characters.
    static BRACKETS: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\[[^\]]*\]").unwrap());
    static QUOTED: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r#""[^"]*""#).unwrap());
    let without_brackets = BRACKETS.replace_all(code, "");
    let plain = QUOTED.replace_all(&without_brackets, "");
    plain.bytes().any(|c| b"ymdhMsb".contains(&c))
}

pub(crate) fn date_iso(serial: f64, date1904: bool) -> Result<Value> {
    // ExcelJS uses a fixed 1899-12-30 or 1904-01-01 epoch without
    // manufacturing the nonexistent 1900-02-29. JS Math.round ties to +infinity.
    let millis = (serial - 25569.0 + if date1904 { 1462.0 } else { 0.0 }) * 86400000.0;
    ensure!(
        millis.is_finite() && millis.abs() <= 8_640_000_000_000_000.0,
        "invalid Excel date serial"
    );
    let floored = millis.floor();
    let rounded = if millis - floored >= 0.5 {
        floored + 1.0
    } else {
        floored
    };
    let date = chrono::DateTime::from_timestamp_millis(rounded as i64)
        .context("Excel date outside supported calendar range")?;
    Ok(json!(
        date.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    ))
}

pub(crate) fn date_values(bytes: &[u8], sheet: &str) -> Result<BTreeMap<Position, (String, bool)>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = archive_parts(&mut archive)?;
    let mut out = BTreeMap::new();
    if !names.iter().any(|n| n == "xl/styles.xml") {
        return Ok(out);
    }
    let styles = read_xml(&mut archive, "xl/styles.xml")?;
    ensure!(
        validate_xml(&styles)? == b"styleSheet",
        "invalid Excel styles root"
    );
    let mut custom = BTreeMap::new();
    if let Some(formats) = slices(&styles, Some(b"numFmts"))?.first() {
        for f in slices(body_inner(formats)?, Some(b"numFmt"))? {
            let a = attributes(f, "numFmt")?;
            if let (Some(id), Some(code)) = (attr(&a, "numFmtId"), attr(&a, "formatCode")) {
                custom.insert(id.parse::<u32>()?, date_format(code));
            }
        }
    }
    let mut date_styles = HashSet::new();
    if let Some(cell_xfs) = slices(&styles, Some(b"cellXfs"))?.first() {
        for (idx, xf) in slices(body_inner(cell_xfs)?, Some(b"xf"))?
            .into_iter()
            .enumerate()
        {
            let a = attributes(xf, "xf")?;
            let id = attr(&a, "numFmtId").unwrap_or("0").parse::<u32>()?;
            // Only built-in codes with ExcelJS .f entries that satisfy
            // isDateFmt; localized-only codes are not picked by getDefaultFmtCode.
            if custom
                .get(&id)
                .copied()
                .unwrap_or(matches!(id, 14..=22 | 45..=47))
            {
                date_styles.insert(idx);
            }
        }
    }
    if date_styles.is_empty() {
        return Ok(out);
    }
    let book = read_xml(&mut archive, "xl/workbook.xml")?;
    let date1904 = slices(&book, Some(b"workbookPr"))?
        .first()
        .map(|f| attributes(f, "workbookPr").map(|a| attr(&a, "date1904") == Some("1")))
        .transpose()?
        .unwrap_or(false);
    let Some(path) = worksheet_path(&mut archive, sheet)? else {
        return Ok(out);
    };
    let xml = read_xml(&mut archive, &path)?;
    ensure!(
        validate_xml(&xml)? == b"worksheet",
        "invalid worksheet root"
    );
    // layout() already validates and preflights the exact worksheet extent.
    let data = slices(&xml, Some(b"sheetData"))?;
    ensure!(data.len() == 1, "worksheet sheetData missing or ambiguous");
    for row in slices(body_inner(data[0])?, Some(b"row"))? {
        for f in slices(body_inner(row)?, Some(b"c"))? {
            let a = attributes(f, "c")?;
            if !matches!(attr(&a, "t"), None | Some("n")) {
                continue;
            }
            let style = attr(&a, "s").unwrap_or("0").parse::<usize>()?;
            if !date_styles.contains(&style) {
                continue;
            }
            let values = slices(body_inner(f)?, Some(b"v"))?;
            let Some(v) = values.first() else {
                continue;
            };
            let raw = body_inner(v)?.trim();
            if raw.is_empty() {
                continue;
            }
            let pos = cell(attr(&a, "r").context("cell reference required")?)?;
            out.insert(pos, (raw.to_owned(), date1904));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exceljs_format_classifier_and_fixed_epochs() {
        assert!(date_format("[h]:mm:ss"));
        assert!(date_format("yyyy-mm-dd"));
        for f in ["[h]", "[mm]", "[ss].0", "[Red]0.00", "0.00 \"hours\""] {
            assert!(!date_format(f), "{f}");
        }
        for (serial, epoch, expected) in [
            (0.0, false, "1899-12-30T00:00:00.000Z"),
            (1.0, false, "1899-12-31T00:00:00.000Z"),
            (59.0, false, "1900-02-27T00:00:00.000Z"),
            (60.0, false, "1900-02-28T00:00:00.000Z"),
            (0.123456789, false, "1899-12-30T02:57:46.667Z"),
            (-1.25, true, "1903-12-30T18:00:00.000Z"),
            (60.0, true, "1904-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(date_iso(serial, epoch).unwrap(), json!(expected));
        }
        assert!(date_iso(f64::INFINITY, false).is_err());
    }
}
