// Targeted OOXML hyperlink edits matching ExcelJS 4.4.0's stored values and
// relationship/location representation. Targets remain data, never fetched.
use super::{
    Attrs, append_child, attr, attributes, limited_cell_text, open_tag, range, reference,
    xml_replace,
};
use crate::docx_edit::{body_inner, read_xml, slices, validate_xml};
use anyhow::{Context, Result, ensure};
use quick_xml::{Reader, events::Event};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    io::Cursor,
};
use zip::ZipArchive;

const HYPERLINK_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink";
const STRICT_HYPERLINK_REL: &str =
    "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink";
const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const STRICT_REL_NS: &str = "http://purl.oclc.org/ooxml/officeDocument/relationships";
const PACKAGE_REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const PACKAGE_REL_CT: &str = "application/vnd.openxmlformats-package.relationships+xml";

pub(super) fn hyperlink_value(v: &Value) -> Result<(&str, &str, Option<&str>)> {
    let obj = v.as_object().context("invalid Excel hyperlink")?;
    ensure!(
        obj.keys()
            .all(|k| matches!(k.as_str(), "text" | "hyperlink" | "tooltip")),
        "unsupported hyperlink property"
    );
    let text = obj
        .get("text")
        .and_then(Value::as_str)
        .context("hyperlink requires display text")?;
    let target = obj
        .get("hyperlink")
        .and_then(Value::as_str)
        .context("hyperlink requires a target string")?;
    ensure!(
        !text.is_empty() && !target.is_empty(),
        "empty hyperlink display text or target"
    );
    limited_cell_text(text)?;
    limited_cell_text(target)?;
    let tooltip = match obj.get("tooltip") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v.as_str().context("hyperlink tooltip must be text")?;
            limited_cell_text(s)?;
            (!s.is_empty()).then_some(s)
        }
    };
    // This is an opaque spreadsheet relationship target. The agent neither
    // resolves/fetches it nor creates any file or URL named by it.
    Ok((text, target, tooltip))
}

// ExcelJS writes an external-mode hyperlink relationship even for internal
// targets matching /^[^!]+![a-zA-Z]+[\d]+$/ and adds location for those targets.
fn internal_hyperlink(target: &str) -> bool {
    let Some((sheet, address)) = target.split_once('!') else {
        return false;
    };
    let letters = address.bytes().take_while(u8::is_ascii_alphabetic).count();
    !sheet.is_empty()
        && letters > 0
        && letters < address.len()
        && address.as_bytes()[letters..]
            .iter()
            .all(u8::is_ascii_digit)
}
fn empty_tag(tag: &str, a: &Attrs) -> String {
    let mut s = open_tag(tag, a);
    s.pop();
    s.push_str("/>");
    s
}
fn relationship_path(path: &str) -> Result<String> {
    let (parent, name) = path.rsplit_once('/').context("invalid worksheet part")?;
    ensure!(!name.is_empty(), "invalid worksheet part filename");
    Ok(format!("{parent}/_rels/{name}.rels"))
}
fn tag_name(fragment: &str) -> &str {
    fragment
        .trim_start_matches('<')
        .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
        .next()
        .unwrap_or("")
}
fn relationship_ids(xml: &str) -> Result<HashSet<String>> {
    let mut reader = Reader::from_str(xml);
    let mut ids = HashSet::new();
    loop {
        match reader.read_event()? {
            Event::Start(e) | Event::Empty(e) => {
                for a in e.attributes() {
                    let a = a?;
                    let name = a.key.as_ref();
                    if name.ends_with(b":id")
                        || name.ends_with(b":embed")
                        || name.ends_with(b":link")
                    {
                        ids.insert(a.unescape_value()?.into_owned());
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(ids)
}
fn insert_hyperlinks(xml: &str, child: &str) -> Result<String> {
    let roots = slices(xml, Some(b"worksheet"))?;
    ensure!(roots.len() == 1, "missing worksheet root");
    // CT_Worksheet places hyperlinks after data validation and conditional
    // formatting, before print options and subsequent sheet resources.
    let later = [
        "printOptions",
        "pageMargins",
        "pageSetup",
        "headerFooter",
        "rowBreaks",
        "colBreaks",
        "customProperties",
        "cellWatches",
        "ignoredErrors",
        "smartTags",
        "drawing",
        "legacyDrawing",
        "legacyDrawingHF",
        "drawingHF",
        "picture",
        "oleObjects",
        "controls",
        "webPublishItems",
        "tableParts",
        "extLst",
    ];
    for fragment in slices(body_inner(roots[0])?, None)? {
        if later.contains(&tag_name(fragment)) {
            return Ok(xml_replace(xml, fragment, &format!("{child}{fragment}")));
        }
    }
    append_child(xml, "worksheet", child)
}

// Modify only worksheet hyperlink entries whose actual cells are changed, and
// only their now-unreferenced hyperlink relationships. Other relationship IDs,
// XML parts and hyperlink targets are not touched.
pub(super) fn patch_hyperlinks(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    names: &[String],
    sheet_path: &str,
    xml: &str,
    changes: &BTreeMap<(u32, u32), Value>,
    whole: bool,
) -> Result<(String, Option<(String, String)>)> {
    let mut new_links = Vec::new();
    for (&p, v) in changes {
        if v.as_object().is_some_and(|o| o.contains_key("hyperlink")) {
            new_links.push((p, hyperlink_value(v)?));
        }
    }
    let root = slices(xml, Some(b"worksheet"))?;
    ensure!(root.len() == 1, "missing worksheet root");
    let containers = slices(body_inner(root[0])?, None)?
        .into_iter()
        .filter(|x| tag_name(x) == "hyperlinks")
        .collect::<Vec<_>>();
    ensure!(containers.len() <= 1, "ambiguous worksheet hyperlinks");
    let mut kept = String::new();
    let mut removed_ids = HashSet::new();
    let mut removed = false;
    if let Some(container) = containers.first() {
        for link in slices(body_inner(container)?, None)? {
            if tag_name(link) != "hyperlink" {
                kept.push_str(link);
                continue;
            }
            let a = attributes(link, "hyperlink")?;
            let (lo, hi) = range(attr(&a, "ref").context("missing hyperlink reference")?)?;
            let hi = hi.unwrap_or(lo);
            let affected = if whole {
                (hi.0 - lo.0 + 1) as u64 * (hi.1 - lo.1 + 1) as u64
            } else {
                changes
                    .range((lo.0, 0)..=(hi.0, u32::MAX))
                    .filter(|(p, _)| p.1 >= lo.1 && p.1 <= hi.1)
                    .count() as u64
            };
            if affected == 0 {
                kept.push_str(link);
                continue;
            }
            ensure!(
                affected == (hi.0 - lo.0 + 1) as u64 * (hi.1 - lo.1 + 1) as u64,
                "partial edit of a multi-cell hyperlink range is not supported"
            );
            removed = true;
            // Standard ExcelJS r:id; recognize a different namespace prefix
            // without making any other relationship type eligible for removal.
            for (k, v) in a {
                if k.ends_with(":id") {
                    removed_ids.insert(v);
                }
            }
        }
    }
    if !removed && new_links.is_empty() {
        return Ok((xml.to_owned(), None));
    }
    let path = relationship_path(sheet_path)?;
    let existing = names.iter().any(|n| n == &path);
    ensure!(
        names
            .iter()
            .filter(|n| n.eq_ignore_ascii_case(&path))
            .count()
            == usize::from(existing),
        "ambiguous worksheet relationship package path"
    );
    let rels = if existing {
        read_xml(archive, &path)?
    } else {
        format!("<Relationships xmlns=\"{PACKAGE_REL_NS}\"/>")
    };
    ensure!(
        validate_xml(&rels)? == b"Relationships",
        "invalid worksheet relationships"
    );
    let roots = slices(&rels, Some(b"Relationships"))?;
    ensure!(roots.len() == 1, "ambiguous worksheet relationship root");
    let rel_root = roots[0];
    let fragments = slices(body_inner(rel_root)?, None)?;
    let mut used = relationship_ids(xml)?;
    let mut rel_ids = HashSet::new();
    for rel in &fragments {
        if tag_name(rel) == "Relationship" {
            let a = attributes(rel, "Relationship")?;
            let id = attr(&a, "Id").context("missing worksheet relationship ID")?;
            ensure!(rel_ids.insert(id.to_owned()), "duplicate relationship ID");
            used.insert(id.to_owned());
        }
    }
    let strict = attr(&attributes(root[0], "worksheet")?, "xmlns")
        == Some("http://purl.oclc.org/ooxml/spreadsheetml/main");
    let relationship_type = if strict {
        STRICT_HYPERLINK_REL
    } else {
        HYPERLINK_REL
    };
    let relationship_ns = if strict { STRICT_REL_NS } else { REL_NS };
    let mut new_rels = String::new();
    let mut next_id = 1u32;
    for (p, (_, target, tooltip)) in new_links {
        let id = loop {
            ensure!(next_id <= 40000, "worksheet relationship ID limit");
            let id = format!("rId{next_id}");
            next_id += 1;
            if used.insert(id.clone()) {
                break id;
            }
        };
        let mut a = vec![
            ("ref".to_owned(), reference(p)),
            ("xmlns:r".to_owned(), relationship_ns.to_owned()),
            ("r:id".to_owned(), id.clone()),
        ];
        if let Some(tooltip) = tooltip {
            a.push(("tooltip".into(), tooltip.into()));
        }
        if internal_hyperlink(target) {
            a.push(("location".into(), target.into()));
        }
        kept.push_str(&empty_tag("hyperlink", &a));
        new_rels.push_str(&empty_tag(
            "Relationship",
            &vec![
                ("Id".into(), id),
                ("Type".into(), relationship_type.into()),
                ("Target".into(), target.into()),
                ("TargetMode".into(), "External".into()),
            ],
        ));
    }
    let updated = if let Some(original) = containers.first() {
        let replacement = if kept.is_empty() {
            String::new()
        } else {
            format!(
                "{}{kept}</hyperlinks>",
                open_tag("hyperlinks", &attributes(original, "hyperlinks")?)
            )
        };
        xml_replace(xml, original, &replacement)
    } else {
        insert_hyperlinks(xml, &format!("<hyperlinks>{kept}</hyperlinks>"))?
    };
    validate_xml(&updated)?;
    let refs = relationship_ids(&updated)?;
    let mut rel_body = String::new();
    let mut rel_changed = !new_rels.is_empty();
    for fragment in fragments {
        if tag_name(fragment) == "Relationship" {
            let a = attributes(fragment, "Relationship")?;
            let id = attr(&a, "Id").context("missing worksheet relationship ID")?;
            let is_link = attr(&a, "Type")
                .is_some_and(|t| t == HYPERLINK_REL || t == STRICT_HYPERLINK_REL);
            if is_link && removed_ids.contains(id) && !refs.contains(id) {
                rel_changed = true;
                continue;
            }
        }
        rel_body.push_str(fragment);
    }
    if !rel_changed {
        return Ok((updated, None));
    }
    let rel_root_updated = format!(
        "{}{rel_body}{new_rels}</Relationships>",
        open_tag("Relationships", &attributes(rel_root, "Relationships")?)
    );
    let rels_updated = xml_replace(&rels, rel_root, &rel_root_updated);
    validate_xml(&rels_updated)?;
    Ok((updated, Some((path, rels_updated))))
}

pub(super) fn ensure_rels_content_type(xml: &str) -> Result<Option<String>> {
    ensure!(validate_xml(xml)? == b"Types", "invalid package content types");
    let mut found = false;
    for f in slices(xml, Some(b"Default"))? {
        let a = attributes(f, "Default")?;
        if attr(&a, "Extension").is_some_and(|s| s.eq_ignore_ascii_case("rels")) {
            ensure!(
                !found && attr(&a, "ContentType") == Some(PACKAGE_REL_CT),
                "invalid relationship content type"
            );
            found = true;
        }
    }
    if found {
        Ok(None)
    } else {
        Ok(Some(append_child(
            xml,
            "Types",
            &format!("<Default Extension=\"rels\" ContentType=\"{PACKAGE_REL_CT}\"/>"),
        )?))
    }
}
