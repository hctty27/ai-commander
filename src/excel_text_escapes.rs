// Read-only decoding of the exact ExcelJS text-run escape convention.
// No path access, writes, formula evaluation or mutation. All inspection uses
// the same immutable workbook bytes already authorized and read by the caller.
use super::{Position, attr, attributes, cell, worksheet_path};
use crate::docx_edit::{archive_parts, body_inner, read_xml, slices, validate_xml};
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, io::Cursor, sync::Arc};
use zip::ZipArchive;

fn code(token: &[u8]) -> Option<u16> {
    if token.len() < 7 || !token.starts_with(b"_x") || token[6] != b'_' {
        return None;
    }
    token[2..6].iter().try_fold(0u16, |n, &c| {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        Some(n * 16 + u16::from(d))
    })
}

pub(crate) fn has_escape(text: &str) -> bool {
    text.contains("_x") && text.as_bytes().windows(7).any(|w| code(w).is_some())
}

// Only the verified ordinary scalar subset is admitted. Do not reinterpret
// unsupported controls or UTF-16 surrogate escapes, and never decode again
// after an escaped underscore has created a literal-looking token.
fn decode_run(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("_x") {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(n) = code(rest.as_bytes()) {
            let ch = char::from_u32(u32::from(n))?;
            if !matches!(ch, '\t' | '\r' | '\n')
                && (ch.is_control() || ch == '\u{fffe}' || ch == '\u{ffff}')
            {
                return None;
            }
            out.push(ch);
            rest = &rest[7..];
        } else {
            out.push_str("_x");
            rest = &rest[2..];
        }
    }
    out.push_str(rest);
    Some(out)
}

fn tag(xml: &str) -> &str {
    xml.strip_prefix('<')
        .unwrap_or("")
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()
        .unwrap_or("")
}

fn text_body(xml: &str) -> Result<Option<&str>> {
    if tag(xml) != "t" {
        return Ok(None);
    }
    let body = body_inner(xml)?;
    // Do not guess about comments, CDATA, nested markup or mixed content.
    Ok((!body.contains('<')).then_some(body))
}

// A valid ordinary shared string is either one t or a sequence of rich r/t
// runs. Simple inline strings deliberately do not use TextXform in ExcelJS.
// Decline all other shapes; this is an optional display correction, never a
// new reason for a formerly successful read to fail.
fn runs(xml: &str, allow_simple: bool) -> Result<Option<Vec<&str>>> {
    let children = slices(body_inner(xml)?, None)?;
    if allow_simple && children.len() == 1 && tag(children[0]) == "t" {
        return Ok(text_body(children[0])?.map(|s| vec![s]));
    }
    if children.is_empty() || children.iter().any(|c| tag(c) != "r") {
        return Ok(None);
    }
    let mut out = Vec::new();
    for r in children {
        let mut text = None;
        let mut saw_style = false;
        for item in slices(body_inner(r)?, None)? {
            match tag(item) {
                "rPr" if !saw_style && text.is_none() => saw_style = true,
                "t" if text.is_none() => {
                    text = text_body(item)?;
                    if text.is_none() {
                        return Ok(None);
                    }
                }
                _ => return Ok(None),
            }
        }
        let Some(normal) = text else {
            return Ok(None);
        };
        out.push(normal);
    }
    Ok(Some(out))
}

fn decoded_runs(parts: &[&str], calamine: &str) -> Option<String> {
    let mut raw = String::new();
    let mut decoded = String::new();
    let mut qualified = false;
    // Each original TextXform receives its own complete string. A pattern
    // spanning two rich runs must remain literal, even after concatenation.
    for part in parts {
        let plain = quick_xml::escape::unescape(part).ok()?;
        raw.push_str(&plain);
        qualified |= has_escape(&plain);
        // The original SAX XML parser normalizes literal CRLF/CR to LF
        // *before* entity expansion. Preserve raw Calamine equality above.
        // Numeric &#13; and &#xD; references are not literal line endings.
        // Apply this normalization only to qualified escape-bearing cells.
        if part.contains('\r') {
            let normalized = part.replace("\r\n", "\n").replace('\r', "\n");
            let normalized = quick_xml::escape::unescape(&normalized).ok()?;
            decoded.push_str(&decode_run(&normalized)?);
        } else {
            decoded.push_str(&decode_run(&plain)?);
        }
    }
    (qualified && raw == calamine && decoded != raw).then_some(decoded)
}

fn shared_values(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    selected: &BTreeMap<Position, &str>,
    indexes: &BTreeMap<usize, Vec<Position>>,
) -> Result<BTreeMap<Position, Arc<str>>> {
    let xml = read_xml(archive, "xl/sharedStrings.xml")?;
    ensure!(
        validate_xml(&xml)? == b"sst",
        "unsupported shared string root"
    );
    let items = slices(&xml, Some(b"sst"))?;
    ensure!(items.len() == 1, "ambiguous shared strings");
    let mut out = BTreeMap::new();
    let max = indexes.keys().next_back().copied().unwrap_or(0);
    // Ensure every preceding item has a supported ordinary shape. Calamine
    // can omit unsupported/empty si entries, which would shift its indexes.
    for (i, si) in slices(body_inner(items[0])?, None)?.into_iter().enumerate() {
        if i > max {
            break;
        }
        ensure!(tag(si) == "si", "unsupported shared string entry");
        let Some(parts) = runs(si, true)? else {
            // The mapping is ambiguous, so discard all shared substitutions.
            return Ok(BTreeMap::new());
        };
        if let Some(positions) = indexes.get(&i) {
            // Shared references normally reuse the same raw string. Decode
            // just once, and verify each coordinate's raw value independently.
            if let Some(first) = positions.first().and_then(|p| selected.get(p))
                && let Some(decoded) = decoded_runs(&parts, first)
            {
                let decoded = Arc::<str>::from(decoded);
                for pos in positions {
                    if selected.get(pos) == Some(first) {
                        out.insert(*pos, decoded.clone());
                    }
                }
            }
        }
    }
    Ok(out)
}

fn inspect(
    bytes: &[u8],
    sheet: &str,
    selected: &BTreeMap<Position, &str>,
) -> Result<BTreeMap<Position, Arc<str>>> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))?;
    archive_parts(&mut archive)?;
    let Some(path) = worksheet_path(&mut archive, sheet)? else {
        return Ok(BTreeMap::new());
    };
    let xml = read_xml(&mut archive, &path)?;
    ensure!(
        validate_xml(&xml)? == b"worksheet",
        "unsupported worksheet root"
    );
    let data = slices(&xml, Some(b"sheetData"))?;
    ensure!(data.len() == 1, "ambiguous sheetData");
    let mut out = BTreeMap::new();
    let mut indexes = BTreeMap::<usize, Vec<Position>>::new();
    for row in slices(body_inner(data[0])?, None)? {
        for fragment in slices(body_inner(row)?, None)? {
            let a = attributes(fragment, "c")?;
            let pos = cell(attr(&a, "r").unwrap_or(""))?;
            let Some(raw) = selected.get(&pos) else {
                continue;
            };
            // The normal renderer already excludes formula-derived strings;
            // independently confirm there is no formula here.
            let parts = slices(body_inner(fragment)?, None)?;
            if parts.len() != 1 {
                continue;
            }
            match attr(&a, "t") {
                Some("s") if tag(parts[0]) == "v" => {
                    let idx = body_inner(parts[0])?;
                    if !idx.is_empty()
                        && idx.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(i) = idx.parse::<usize>()
                    {
                        indexes.entry(i).or_default().push(pos);
                    }
                }
                Some("inlineStr") if tag(parts[0]) == "is" => {
                    if let Some(parts) = runs(parts[0], false)?
                        && let Some(decoded) = decoded_runs(&parts, raw)
                    {
                        out.insert(pos, Arc::<str>::from(decoded));
                    }
                }
                _ => {}
            }
        }
    }
    if !indexes.is_empty() {
        // Oversized, unavailable, malformed or unsupported shared-string
        // parts retain prior display output; inline results remain independent.
        out.extend(shared_values(&mut archive, selected, &indexes).unwrap_or_default());
    }
    Ok(out)
}

pub(crate) fn escaped_strings(
    bytes: &[u8],
    sheet: &str,
    selected: &BTreeMap<Position, &str>,
) -> BTreeMap<Position, Arc<str>> {
    if selected.is_empty() {
        return BTreeMap::new();
    }
    inspect(bytes, sheet, selected).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uppercase_one_pass_and_supported_scalar_subset() {
        assert!(has_escape("Line1_x000D_Line2"));
        assert!(!has_escape("_x000d_"));
        assert_eq!(
            decode_run("Line1_x000D_Line2").as_deref(),
            Some("Line1\rLine2")
        );
        assert_eq!(decode_run("_x005F_x000D_").as_deref(), Some("_x000D_"));
        assert_eq!(
            decode_run("_x4E2D__x0009__x000A_").as_deref(),
            Some("中\t\n")
        );
        assert_eq!(decode_run("_x000d_").as_deref(), Some("_x000d_"));
        assert!(decode_run("_x000D__x0001_").is_none());
        assert!(decode_run("_xD800_").is_none());
        assert!(decode_run("_xFFFF_").is_none());
    }

    #[test]
    fn raw_equality_and_per_run_boundaries() {
        assert_eq!(
            decoded_runs(&["A_x000D_B", "tail"], "A_x000D_Btail").as_deref(),
            Some("A\rBtail")
        );
        assert_eq!(
            decoded_runs(&["start_x00", "0D_end"], "start_x000D_end"),
            None
        );
        assert_eq!(decoded_runs(&["_x000D_"], "different"), None);
        assert_eq!(
            decoded_runs(&["&amp;_x000D_"], "&_x000D_").as_deref(),
            Some("&\r")
        );
        assert_eq!(
            decoded_runs(&["_x000D_", "_xD800_"], "_x000D__xD800_"),
            None
        );
        assert!(runs("<is><t>_x000D_</t></is>", false).unwrap().is_none());
        assert_eq!(
            decoded_runs(&["A\r\nB_x000D_C"], "A\r\nB_x000D_C").as_deref(),
            Some("A\nB\rC")
        );
        assert_eq!(
            decoded_runs(&["A&#13;B_x000D_C"], "A\rB_x000D_C").as_deref(),
            Some("A\rB\rC")
        );
        assert_eq!(
            decoded_runs(&["A\rB", "_x000D_C"], "A\rB_x000D_C").as_deref(),
            Some("A\nB\rC")
        );
        assert_eq!(decoded_runs(&["A\r_x00", "0D_B"], "A\r_x000D_B"), None);
        assert_eq!(decoded_runs(&["A\rB"], "A\rB"), None);
    }
}
