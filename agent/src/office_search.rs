// Literal Office text extraction for the frozen Desktop Commander search API.
// Invoked only in the resource-limited document worker with authorized bytes.
use anyhow::{Result, bail, ensure};
use calamine::{Data, Reader, open_workbook_auto_from_rs};
use serde::{Deserialize, Serialize};
use std::io::Cursor;
use zip::ZipArchive;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hit {
    pub suffix: String,
    pub line: usize,
    pub text: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hits {
    pub rows: Vec<Hit>,
    pub limited: bool,
}
const MAX_HITS: usize = 2000;
const MAX_HIT_BYTES: usize = 512 * 1024;
const PARTS: [&str; 7] = [
    "word/document.xml",
    "word/header1.xml",
    "word/header2.xml",
    "word/header3.xml",
    "word/footer1.xml",
    "word/footer2.xml",
    "word/footer3.xml",
];
struct Collector {
    term: String,
    insensitive: bool,
    limit: usize,
    bytes: usize,
    hits: Hits,
}
impl Collector {
    fn new(pattern: &str, insensitive: bool, max: usize) -> Self {
        Self {
            term: if insensitive {
                pattern.to_lowercase()
            } else {
                pattern.to_owned()
            },
            insensitive,
            limit: max.min(MAX_HITS),
            bytes: 0,
            hits: Hits {
                rows: vec![],
                limited: false,
            },
        }
    }
    // Returns true when at limit. Original concatenates & displays context,
    // not only the matched string as ripgrep does on ordinary text.
    fn add(&mut self, suffix: String, line: usize, text: &str) -> bool {
        let haystack = if self.insensitive {
            text.to_lowercase()
        } else {
            text.to_owned()
        };
        let Some(index) = haystack.find(&self.term) else {
            return false;
        };
        if self.hits.rows.len() >= self.limit {
            self.hits.limited = true;
            return true;
        }
        // Map folded character positions to original text boundaries. ASCII and
        // BMP CJK match the original; supplementary Unicode is codepoint-safe.
        let before = haystack[..index].chars().count();
        let matched = self.term.chars().count();
        let chars = text.chars().collect::<Vec<_>>();
        let start = before.saturating_sub(50).min(chars.len());
        let end = (before.saturating_add(matched).saturating_add(50)).min(chars.len());
        let mut preview = String::new();
        if start > 0 {
            preview.push_str("...")
        }
        preview.extend(chars[start..end].iter());
        if end < chars.len() {
            preview.push_str("...")
        }
        // Retain one extra codepoint for the parent's 100-character display.
        let preview = preview.chars().take(101).collect::<String>();
        let n = suffix.len() + preview.len() + 32;
        if self.bytes + n > MAX_HIT_BYTES {
            self.hits.limited = true;
            return true;
        }
        self.bytes += n;
        self.hits.rows.push(Hit {
            suffix,
            line,
            text: preview,
        });
        false
    }
}
// Match the original's JavaScript Number string exponent threshold only.
// Ordinary numbers and all nonnumeric cell representations remain unchanged.
// Keep the old decimal length for the existing per-row safety check.
fn search_number(n: f64, decimal: String) -> String {
    let magnitude = n.abs();
    if !n.is_finite() || magnitude == 0.0 || (1e-6..1e21).contains(&magnitude) {
        return decimal;
    }
    let (sign, unsigned) = match decimal.strip_prefix('-') {
        Some(value) => ("-", value),
        None => ("", decimal.as_str()),
    };
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = format!("{whole}{fraction}");
    let Some(first) = digits.bytes().position(|byte| byte != b'0') else {
        return decimal;
    };
    let exponent = whole.len() as i32 - first as i32 - 1;
    let significant = digits[first..].trim_end_matches('0');
    let mut result = format!("{sign}{}", &significant[..1]);
    if significant.len() > 1 {
        result.push('.');
        result.push_str(&significant[1..]);
    }
    result.push('e');
    result.push_str(&format!("{exponent:+}"));
    if result.parse::<f64>().ok().map(f64::to_bits) == Some(n.to_bits()) {
        result
    } else {
        decimal
    }
}
fn cell(data: &Data, formula: bool) -> String {
    match data {
        Data::Empty if formula => "[object Object]".into(),
        Data::Empty => String::new(),
        Data::Int(n) => n.to_string(),
        Data::Float(n) => n.to_string(),
        Data::Bool(v) => v.to_string(),
        Data::String(v) | Data::DateTimeIso(v) | Data::DurationIso(v) => v.clone(),
        Data::DateTime(v) if v.is_datetime() => v
            .as_datetime()
            .map(|d| {
                d.format("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)")
                    .to_string()
            })
            .unwrap_or_default(),
        Data::DateTime(v) => v.as_f64().to_string(),
        Data::Error(_) => "[object Object]".into(),
    }
}
fn excel(bytes: &[u8], sink: &mut Collector) -> Result<()> {
    let names = crate::excel_edit::workbook_sheets(bytes)?;
    ensure!(names.len() <= 64, "Office search worksheet limit");
    // Validate ALL sparse dimensions before handing any sheet to calamine.
    let layouts = names
        .iter()
        .map(|name| crate::excel_edit::layout(bytes, name))
        .collect::<Result<Vec<_>>>()?;
    let cells: u64 = layouts
        .iter()
        .map(|x| u64::from(x.last.0) * u64::from(x.last.1))
        .sum();
    ensure!(
        cells <= 200_000,
        "Office search total worksheet extent limit"
    );
    let mut workbook = open_workbook_auto_from_rs(Cursor::new(bytes))?;
    for (name, layout) in names.iter().zip(layouts) {
        let data = workbook.worksheet_range(name)?;
        let formulas = workbook.worksheet_formula(name)?;
        // Ensure dimensions seen by the parser agree with the checked OOXML.
        ensure!(
            data.get_size().0.saturating_mul(data.get_size().1) <= 100_000,
            "Office parsed data extent limit"
        );
        ensure!(
            formulas.get_size().0.saturating_mul(formulas.get_size().1) <= 100_000,
            "Office parsed formula extent limit"
        );
        for r in 1..=layout.last.0 {
            let mut row = String::new();
            let mut legacy_len = 0usize;
            for c in 1..=layout.last.1 {
                let mut pos = (r, c);
                for &(lo, hi) in &layout.merges {
                    if r >= lo.0 && r <= hi.0 && c >= lo.1 && c <= hi.1 {
                        pos = lo;
                        break;
                    }
                }
                let pos = (pos.0 - 1, pos.1 - 1);
                let has_formula = formulas.get_value(pos).is_some_and(|f| !f.is_empty());
                let datum = data.get_value(pos).unwrap_or(&Data::Empty);
                let value = cell(datum, has_formula);
                if value.trim().is_empty() {
                    continue;
                }
                let old_len = value.len();
                let value = match datum {
                    Data::Float(n) => search_number(*n, value),
                    _ => value,
                };
                ensure!(
                    row.len() + value.len() + 1 <= 128 * 1024
                        && legacy_len + old_len + 1 <= 128 * 1024,
                    "Office search row text limit"
                );
                if !row.is_empty() {
                    row.push(' ');
                    legacy_len += 1;
                }
                legacy_len += old_len;
                row.push_str(&value);
            }
            if !row.is_empty() && sink.add(format!(":{name}!Row{r}"), r as usize, &row) {
                return Ok(());
            }
        }
    }
    Ok(())
}
// Decode only a single layer of predefined or numeric references in already
// validated XML. Do not insert line breaks or control characters into a hit.
fn visible_xml_text(raw: &str) -> Option<String> {
    if !raw.contains('&') {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some((prefix, entity)) = rest.split_once('&') {
        out.push_str(prefix);
        let (name, tail) = entity.split_once(';')?;
        let ch = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            other => {
                let (digits, radix) = if let Some(hex) = other.strip_prefix("#x") {
                    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    (hex, 16)
                } else {
                    let dec = other.strip_prefix('#')?;
                    if dec.is_empty() || !dec.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    (dec, 10)
                };
                char::from_u32(u32::from_str_radix(digits, radix).ok()?)?
            }
        };
        if ch.is_control() || matches!(ch, '\u{fffe}' | '\u{ffff}' | '\u{2028}' | '\u{2029}') {
            return None;
        }
        out.push(ch);
        rest = tail;
    }
    out.push_str(rest);
    if out.len() > raw.len()
        || out
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return None;
    }
    Some(out)
}
fn docx(bytes: &[u8], sink: &mut Collector) -> Result<()> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    let names = crate::docx_edit::archive_parts(&mut archive)?;
    ensure!(
        names.iter().any(|n| n == PARTS[0]),
        "missing DOCX main document"
    );
    let regex = regex::Regex::new(r"<w:t(?:\s[^>]*)?>([^<]*)</w:t>")?;
    for part in PARTS {
        if !names.iter().any(|n| n == part) {
            continue;
        }
        let xml = crate::docx_edit::read_xml(&mut archive, part)?;
        crate::docx_edit::validate_xml(&xml)?;
        // The existing regex is retained for raw compatibility. Do not broaden
        // lexical matches inside comments, CDATA or processing instructions.
        let can_decode = !xml.contains("<!--")
            && !xml.contains("<![CDATA[")
            && xml.matches("<?").count() <= usize::from(xml.starts_with("<?xml "));
        let mut line = 0usize;
        for capture in regex.captures_iter(&xml) {
            let raw = capture.get(1).unwrap().as_str();
            if raw.trim().is_empty() {
                continue;
            }
            line += 1;
            let suffix = if part == PARTS[0] {
                String::new()
            } else {
                format!(":{}", part.strip_prefix("word/").unwrap())
            };
            let before = sink.hits.rows.len();
            if sink.add(suffix.clone(), line, raw) {
                return Ok(());
            }
            if can_decode && sink.hits.rows.len() == before {
                if let Some(visible) = visible_xml_text(raw) {
                    if sink.add(suffix, line, &visible) {
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}
pub(crate) fn extract(
    format: &str,
    bytes: &[u8],
    pattern: &str,
    insensitive: bool,
    max: usize,
) -> Result<Hits> {
    ensure!(
        bytes.len() <= 1024 * 1024 && pattern.len() <= 4096 && (1..=10000).contains(&max),
        "Office search input exceeds limit"
    );
    let mut sink = Collector::new(pattern, insensitive, max);
    match format {
        "xlsx" | "xlsm" => excel(bytes, &mut sink)?,
        "docx" => docx(bytes, &mut sink)?,
        "xls" | "xlsb" => {
            bail!("original ExcelJS search does not support this binary workbook format")
        }
        _ => bail!("unsupported Office format"),
    }
    Ok(sink.hits)
}

#[cfg(test)]
mod tests {
    use super::{search_number, visible_xml_text};

    #[test]
    fn docx_search_visible_entities() {
        for (raw, expected) in [
            ("R&amp;D", Some("R&D")),
            ("&lt;A&gt;", Some("<A>")),
            ("&amp;amp;", Some("&amp;")),
            ("&#x4E2D; &#25991;", Some("中 文")),
            ("&unknown;", None),
            ("&#0;", None),
            ("&#10;", None),
            ("&#x2028;", None),
            ("&#xD800;", None),
            ("&#x110000;", None),
            ("plain", None),
        ] {
            assert_eq!(visible_xml_text(raw).as_deref(), expected);
        }
    }

    #[test]
    fn office_search_numeric_exponents() {
        for (value, expected) in [
            (1e-7_f64, "1e-7"),
            (-1e-8, "-1e-8"),
            (2.5e-9, "2.5e-9"),
            (1e21, "1e+21"),
            (-1e22, "-1e+22"),
            (1e-6, "0.000001"),
            (1e20, "100000000000000000000"),
            (1234.56789, "1234.56789"),
            (0.0, "0"),
        ] {
            assert_eq!(search_number(value, value.to_string()), expected);
        }
    }
}
