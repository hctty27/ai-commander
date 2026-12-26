// Read-only decoding of the exact ExcelJS text-run escape convention.
// No path access, writes, formula evaluation or mutation. All inspection uses
// the same immutable workbook bytes already authorized and read by the caller.
use super::{Position, attr, attributes, cell};
use crate::docx_edit::{body_inner, read_xml, slices, validate_xml};
use anyhow::{Result, ensure};
use std::{collections::BTreeMap, io::Cursor, sync::Arc};
use zip::ZipArchive;

#[derive(Clone)]
pub(crate) enum TextCorrection {
    Paired(Arc<str>),
    Text(Arc<str>),
    Null,
}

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

pub(super) fn needs_text_correction(text: &str, has_inline: bool) -> bool {
    if text.is_empty() {
        has_inline
    } else {
        text.contains('\r') || has_escape(text)
    }
}

// Only the verified ordinary scalar subset is admitted. Do not reinterpret
// unsupported controls or lone UTF-16 surrogate escapes, and never decode again
// after an escaped underscore has created a literal-looking token.
fn decode_run(text: &str) -> Option<String> {
    decode_run_mode(text, false)
}

fn decode_run_mode(text: &str, paired: bool) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("_x") {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(n) = code(rest.as_bytes()) {
            if paired && (0xd800..=0xdbff).contains(&n) {
                let low = code(rest.as_bytes().get(7..)?)?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return None;
                }
                let scalar = 0x10000 + ((u32::from(n) - 0xd800) << 10) + u32::from(low) - 0xdc00;
                out.push(char::from_u32(scalar)?);
                rest = &rest[14..];
                continue;
            }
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
    decoded_runs_mode(parts, calamine, false)
}

fn decoded_runs_mode(parts: &[&str], calamine: &str, paired: bool) -> Option<String> {
    let mut raw = String::new();
    let mut decoded = String::new();
    let mut qualified = false;
    // Each original TextXform receives its own complete string. A pattern
    // spanning two rich runs must remain literal, even after concatenation.
    for part in parts {
        let plain = quick_xml::escape::unescape(part).ok()?;
        raw.push_str(&plain);
        qualified |= has_escape(&plain) || part.contains('\r');
        // The original SAX XML parser normalizes literal CRLF/CR to LF
        // *before* entity expansion. Preserve raw Calamine equality above.
        // Numeric &#13; and &#xD; references are not literal line endings.
        // Qualify literal line endings independently of the escape marker.
        if part.contains('\r') {
            let normalized = part.replace("\r\n", "\n").replace('\r', "\n");
            let normalized = quick_xml::escape::unescape(&normalized).ok()?;
            decoded.push_str(&if paired {
                decode_run_mode(&normalized, true)?
            } else {
                decode_run(&normalized)?
            });
        } else {
            decoded.push_str(&if paired {
                decode_run_mode(&plain, true)?
            } else {
                decode_run(&plain)?
            });
        }
    }
    (qualified && raw == calamine && decoded != raw).then_some(decoded)
}

fn run_correction(parts: &[&str], calamine: &str) -> Option<TextCorrection> {
    if let Some(decoded) = decoded_runs(parts, calamine) {
        return Some(TextCorrection::Text(Arc::from(decoded)));
    }
    decoded_runs_mode(parts, calamine, true)
        .map(|decoded| TextCorrection::Paired(Arc::from(decoded)))
}

// ExcelJS reads a sole inline <t> directly, not via TextXform. Correct
// only a source-proven empty simple inline cell or literal line ending;
// shared/rich empty values and formula caches are not interchangeable.
fn inline_value(xml: &str, calamine: &str) -> Result<Option<TextCorrection>> {
    let content = body_inner(xml)?;
    let children = slices(content, None)?;
    if children.len() == 1 && tag(children[0]) == "t" {
        let child = children[0];
        let start = child.as_ptr() as usize - content.as_ptr() as usize;
        let xml_space = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n');
        let before = &content[..start];
        let after = &content[start + child.len()..];
        let whitespace_only = |s: &str| s.trim_matches(xml_space).is_empty();
        if !whitespace_only(before) || !whitespace_only(after) {
            return Ok(None);
        }
        let Some(body) = text_body(child)? else {
            return Ok(None);
        };
        let raw = quick_xml::escape::unescape(body)?;
        if raw != calamine {
            return Ok(None);
        }
        if body.is_empty() {
            return Ok(Some(TextCorrection::Null));
        }
        if body.contains('\r') {
            let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
            let normalized = quick_xml::escape::unescape(&normalized)?;
            if normalized != raw {
                return Ok(Some(TextCorrection::Text(Arc::from(normalized.as_ref()))));
            }
        }
        return Ok(None);
    }
    Ok(runs(xml, false)?.and_then(|parts| run_correction(&parts, calamine)))
}

fn shared_values(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    selected: &BTreeMap<Position, &str>,
    indexes: &BTreeMap<usize, Vec<Position>>,
) -> Result<BTreeMap<Position, TextCorrection>> {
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
                && let Some(decoded) = run_correction(&parts, first)
            {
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

pub(super) fn inspect(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    xml: &str,
    selected: &BTreeMap<Position, &str>,
) -> Result<BTreeMap<Position, TextCorrection>> {
    let data = slices(xml, Some(b"sheetData"))?;
    ensure!(data.len() == 1, "ambiguous sheetData");
    let mut out = BTreeMap::new();
    let mut indexes = BTreeMap::<usize, Vec<Position>>::new();
    let mut remaining = selected.len();
    // The existing layout already validated the XML, coordinates, extent and
    // unique cells. Revisit only selected exceptional cells in that same XML.
    'rows: for row in slices(body_inner(data[0])?, None)? {
        for fragment in slices(body_inner(row)?, None)? {
            let a = attributes(fragment, "c")?;
            let pos = cell(attr(&a, "r").unwrap_or(""))?;
            if let Some(raw) = selected.get(&pos) {
                remaining -= 1;
                let parts = slices(body_inner(fragment)?, None)?;
                if parts.len() == 1 {
                    // No formula or additional child may participate.
                    match attr(&a, "t") {
                        Some("s") if !raw.is_empty() && tag(parts[0]) == "v" => {
                            let idx = body_inner(parts[0])?;
                            if !idx.is_empty()
                                && idx.bytes().all(|b| b.is_ascii_digit())
                                && let Ok(i) = idx.parse::<usize>()
                            {
                                indexes.entry(i).or_default().push(pos);
                            }
                        }
                        Some("inlineStr") if tag(parts[0]) == "is" => {
                            if let Some(value) = inline_value(parts[0], raw)? {
                                out.insert(pos, value);
                            }
                        }
                        _ => {}
                    }
                }
                if remaining == 0 {
                    break 'rows;
                }
            }
        }
    }
    if !indexes.is_empty() {
        // Empty shared strings are not null; do not read a shared part for
        // them. Oversized, unavailable, malformed or unsupported shared parts
        // retain prior display output; inline results remain independent.
        out.extend(shared_values(archive, selected, &indexes).unwrap_or_default());
    }
    Ok(out)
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
    fn valid_adjacent_surrogate_pairs_only() {
        for (token, scalar) in [
            ("_xD83D__xDE00_", "😀"),
            ("_xD834__xDD1E_", "𝄞"),
            ("_xD800__xDC00_", "𐀀"),
        ] {
            assert!(decode_run(token).is_none());
            assert_eq!(decode_run_mode(token, true).as_deref(), Some(scalar));
            assert!(
                matches!(run_correction(&[token], token), Some(TextCorrection::Paired(v)) if v.as_ref() == scalar)
            );
        }
        for token in [
            "_xD800_",
            "_xDC00_",
            "_xD800__xD800_",
            "_xD800__xdc00_",
            "_xD800__xDC00__x0001_",
        ] {
            assert!(run_correction(&[token], token).is_none());
        }
        assert!(run_correction(&["_xD83D_", "_xDE00_"], "_xD83D__xDE00_").is_none());
        assert!(run_correction(&["_xD83", "D__xDE", "00_"], "_xD83D__xDE00_").is_none());
        assert!(
            matches!(run_correction(&["_x005F_xD83D__x005F_xDE00_"], "_x005F_xD83D__x005F_xDE00_"), Some(TextCorrection::Text(v)) if v.as_ref() == "_xD83D__xDE00_")
        );
        assert!(
            inline_value("<is><t>_xD83D__xDE00_</t></is>", "_xD83D__xDE00_")
                .unwrap()
                .is_none()
        );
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
        assert_eq!(
            decoded_runs(&["A\r_x00", "0D_B"], "A\r_x000D_B").as_deref(),
            Some("A\n_x000D_B")
        );
        assert_eq!(decoded_runs(&["A\rB"], "A\rB").as_deref(), Some("A\nB"));
        assert_eq!(decoded_runs(&["A&#13;B"], "A\rB"), None);
    }

    #[test]
    fn inline_literal_newlines_and_empty_are_source_proven() {
        assert!(matches!(
            inline_value("<is><t/></is>", "").unwrap(),
            Some(TextCorrection::Null)
        ));
        assert!(matches!(
            inline_value("<is><t></t></is>", "").unwrap(),
            Some(TextCorrection::Null)
        ));
        assert!(matches!(
            inline_value("<is><t>A\r\nB_x000D_C</t></is>", "A\r\nB_x000D_C").unwrap(),
            Some(TextCorrection::Text(value)) if value.as_ref() == "A\nB_x000D_C"
        ));
        for (xml, raw) in [
            ("<is><t>A&#13;B</t></is>", "A\rB"),
            ("<is><t>A_x000D_B</t></is>", "A_x000D_B"),
            ("<is><t/></is>", "different"),
            ("<is><r><t/></r></is>", ""),
            ("<is><t><!--comment--></t></is>", ""),
            ("<is><t>&amp;</t></is>", ""),
            ("<is>unexpected<t/></is>", ""),
            ("<is><t/><!--comment--></is>", ""),
        ] {
            assert!(inline_value(xml, raw).unwrap().is_none(), "{xml}");
        }
        assert!(!needs_text_correction("ordinary text", true));
        assert!(!needs_text_correction("", false));
        assert!(needs_text_correction("", true));
        assert!(needs_text_correction("a\rb", false));
    }
}
