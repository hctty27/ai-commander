// Match pinned ExcelJS 4.4.0 date-format recognition and epoch conversion.
// Only numeric cell values/caches are interpreted here; never evaluate formulas.
use super::{Position, attr, attributes};
use crate::docx_edit::{body_inner, read_xml, slices, validate_xml};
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

// The immutable worksheet bytes already passed layout's structural and
// extent checks. Capture date candidates during that same traversal instead
// of reopening the ZIP and decoding/validating the worksheet a second time.
pub(crate) type DateValues = BTreeMap<Position, (String, bool)>;

#[derive(Default)]
pub(super) struct DateScan {
    styles: HashSet<usize>,
    date1904: bool,
    values: DateValues,
}

impl DateScan {
    pub(super) fn new(archive: &mut ZipArchive<Cursor<&[u8]>>, names: &[String]) -> Result<Self> {
        if !names.iter().any(|n| n == "xl/styles.xml") {
            return Ok(Self::default());
        }
        let styles = read_xml(archive, "xl/styles.xml")?;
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
            return Ok(Self::default());
        }
        let book = read_xml(archive, "xl/workbook.xml")?;
        let date1904 = slices(&book, Some(b"workbookPr"))?
            .first()
            .map(|f| attributes(f, "workbookPr").map(|a| attr(&a, "date1904") == Some("1")))
            .transpose()?
            .unwrap_or(false);
        Ok(Self {
            styles: date_styles,
            date1904,
            values: BTreeMap::new(),
        })
    }

    pub(super) fn default_date_style(&self) -> bool {
        self.styles.contains(&0)
    }

    pub(super) fn has_styles(&self) -> bool {
        !self.styles.is_empty()
    }

    pub(super) fn capture(
        &mut self,
        pos: Position,
        raw_style: Option<&str>,
        fragment: &str,
    ) -> Result<()> {
        if self.styles.is_empty() {
            return Ok(());
        }
        let style = raw_style.map(str::parse::<usize>).transpose()?.unwrap_or(0);
        if !self.styles.contains(&style) {
            return Ok(());
        }
        // Same recursive search for the first <v> as the old date pass,
        // including unusual nested values. Blank cached values are ignored.
        let values = slices(body_inner(fragment)?, Some(b"v"))?;
        let Some(v) = values.first() else {
            return Ok(());
        };
        let raw = body_inner(v)?.trim();
        if !raw.is_empty() {
            self.values.insert(pos, (raw.to_owned(), self.date1904));
        }
        Ok(())
    }

    pub(super) fn into_values(self) -> DateValues {
        self.values
    }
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

    fn fixture_cases() -> Vec<Value> {
        serde_json::from_str(include_str!("../tests/excel_date_fixture.json")).unwrap()
    }

    fn fixture_bytes(case: &Value) -> Vec<u8> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        STANDARD.decode(case["initial"].as_str().unwrap()).unwrap()
    }

    fn read_rows(bytes: &[u8], args: Value) -> Result<Value> {
        let r = crate::excel_read::read(bytes, &args)?;
        let text = r["content"][0]["text"].as_str().unwrap();
        Ok(serde_json::from_str(text.rsplit_once("\n\n").unwrap().1)?)
    }

    fn change_part(bytes: &[u8], name: &str, old: &str, new: &str) -> Vec<u8> {
        use std::io::Write;
        use zip::{ZipWriter, write::SimpleFileOptions};
        let mut archive = ZipArchive::new(Cursor::new(bytes)).unwrap();
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..archive.len() {
            let part = archive.by_index(i).unwrap();
            if part.name() == name {
                let opts = SimpleFileOptions::default().compression_method(part.compression());
                let mut xml = String::new();
                use std::io::Read;
                part.take(1024 * 1024).read_to_string(&mut xml).unwrap();
                assert!(xml.contains(old), "test XML substring missing");
                writer.start_file(name, opts).unwrap();
                writer.write_all(xml.replace(old, new).as_bytes()).unwrap();
            } else {
                writer.raw_copy_file(part).unwrap();
            }
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn fused_layout_preserves_frozen_dates_merged_masters_and_plain_sheet() {
        for case in fixture_cases() {
            let bytes = fixture_bytes(&case);
            assert_eq!(
                read_rows(&bytes, json!({"range":"Dates!A1:X1", "length":1})).unwrap(),
                case["read"]
            );
            assert_eq!(
                read_rows(&bytes, json!({"range":"Other!A1:A1", "length":1})).unwrap(),
                json!([["unchanged"]])
            );
            let merged = change_part(
                &bytes,
                "xl/worksheets/sheet1.xml",
                "</sheetData>",
                "</sheetData><mergeCells count=\"1\"><mergeCell ref=\"A1:A2\"/></mergeCells>",
            );
            let master = case["read"][0][0].clone();
            assert_eq!(
                read_rows(&merged, json!({"range":"Dates!A1:A2", "length":2})).unwrap(),
                json!([[master.clone()], [master]])
            );
            let blank = change_part(
                &bytes,
                "xl/worksheets/sheet1.xml",
                "<c r=\"A1\" s=\"1\"><v>1.5</v></c>",
                "<c r=\"A1\" s=\"1\"><v></v></c>",
            );
            // Date capture must not manufacture a date from an empty cache.
            let (_, source) = super::super::layout_for_read(&blank, "Dates").unwrap();
            assert!(!source.values().unwrap().0.contains_key(&(1, 1)));
        }
    }

    #[test]
    fn fused_layout_keeps_dates_deferred_on_empty_pages_and_structure_first() {
        let bytes = fixture_bytes(&fixture_cases()[0]);
        let bad_style = change_part(
            &bytes,
            "xl/styles.xml",
            "numFmtId=\"164\"",
            "numFmtId=\"invalid\"",
        );
        let bad_cell = change_part(
            &bytes,
            "xl/worksheets/sheet1.xml",
            "r=\"A1\" s=\"1\"",
            "r=\"A1\" s=\"invalid\"",
        );
        for malformed in [&bad_style, &bad_cell] {
            assert!(read_rows(malformed, json!({"range":"Dates!A1:X1", "length":1})).is_err());
            // Previous date_values was not called for an empty selection.
            assert_eq!(
                read_rows(malformed, json!({"range":"Dates!A1:X1", "offset":8})).unwrap(),
                json!([])
            );
            // The non-date callers have never interpreted the styles/cache.
            assert!(super::super::layout(malformed, "Dates").is_ok());
        }
        let duplicate = change_part(
            &bad_style,
            "xl/worksheets/sheet1.xml",
            "r=\"B1\"",
            "r=\"A1\"",
        );
        let err = read_rows(&duplicate, json!({"range":"Dates!A1:X1", "offset":8}))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("mislocated or duplicate worksheet cell"),
            "{err}"
        );
        let excessive = change_part(
            &bytes,
            "xl/worksheets/sheet1.xml",
            "</sheetData>",
            "</sheetData><mergeCells count=\"1\"><mergeCell ref=\"A1:XFD100\"/></mergeCells>",
        );
        let err = read_rows(&excessive, json!({"range":"Dates!A1:X1", "offset":8}))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("worksheet data extent exceeds preview cell limit"),
            "{err}"
        );
    }
}
