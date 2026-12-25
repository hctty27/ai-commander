use super::{ir, legacy};
use lopdf::{Document, Object};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn fixture_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pdf_layout_dev")
}
fn pdfs(dir: &Path) -> Vec<PathBuf> {
    let mut files = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "pdf"))
        .collect::<Vec<_>>();
    files.sort();
    files
}
fn fixture(path: &Path) -> Document {
    let data = fs::read(path).unwrap();
    assert!(data.len() <= 1024 * 1024);
    let doc = Document::load_mem(&data).unwrap();
    assert!(!doc.is_encrypted() && doc.objects.len() <= 10_000 && doc.get_pages().len() <= 100);
    doc
}
fn equal_plain(old: lopdf::Result<String>, new: &lopdf::Result<String>, file: &Path) {
    match (old, new) {
        (Ok(a), Ok(b)) => assert_eq!(a, *b, "{}", file.display()),
        (Err(a), Err(b)) => {
            assert_eq!(format!("{a:?}"), format!("{b:?}"), "{}", file.display());
            assert_eq!(a.to_string(), b.to_string());
        }
        (a, b) => panic!("{} legacy mismatch {a:?} {b:?}", file.display()),
    }
}
fn kind(k: legacy::TransportKind) -> &'static str {
    match k {
        legacy::TransportKind::Raw => "raw",
        legacy::TransportKind::SingleFlate => "single-flate",
        legacy::TransportKind::LegacyOnly => "legacy-only",
    }
}
#[test]
fn exact_legacy_transport_and_lexer_corpus() {
    let root = fixture_root();
    let transport: Value =
        serde_json::from_slice(&fs::read(root.join("transport-manifest.json")).unwrap()).unwrap();
    let lexical: Value =
        serde_json::from_slice(&fs::read(root.join("lexer-manifest.json")).unwrap()).unwrap();
    let mut files = pdfs(&root.join("corpus"));
    files.extend(pdfs(&root.join("eligible")));
    let (mut pages, mut streams, mut tp, mut tn, mut lp, mut ln) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    for path in &files {
        let name = path.file_name().unwrap().to_str().unwrap();
        let doc = fixture(path);
        for (page, id) in doc.get_pages() {
            pages += 1;
            let legacy = legacy::read_page(&doc, id, true);
            equal_plain(doc.extract_text(&[page]), &legacy.plain, path);
            assert_eq!(legacy.stats.font_lookups, 1);
            assert_eq!(legacy.stats.content_reads, 1);
            assert_eq!(legacy.stats.content_decodes, 1);
            assert!(legacy.stats.decoder_calls as usize <= legacy.stats.stream_occurrences);
            if let Some(content) = &legacy.candidate {
                assert_eq!(content.bytes, legacy.stats.decoded_bytes);
                assert!(
                    content.tokens <= 8192
                        && content.glyphs <= 4096
                        && legacy.stats.strict_transport
                        && !legacy.stats.glue
                );
                assert!(legacy.rejection.is_none());
            } else {
                assert!(legacy.rejection.is_some());
            }
            for (i, sid) in doc.get_page_contents(id).into_iter().enumerate() {
                if let Ok(stream) = doc.get_object(sid).and_then(Object::as_stream) {
                    streams += 1;
                    let old = stream
                        .decompressed_content()
                        .unwrap_or_else(|_| stream.content.clone());
                    let status = legacy::read_transport(stream);
                    assert_eq!(old, status.bytes, "{} stream {i}", path.display());
                    assert!(status.decoder_calls <= 1);
                    if let Some(expected) = transport.get(name).and_then(|e| e.get(i)) {
                        assert_eq!(kind(status.kind), expected["kind"].as_str().unwrap());
                        assert_eq!(
                            status.strict,
                            expected["strict"].as_bool().unwrap(),
                            "{} stream {i}",
                            path.display()
                        );
                        assert_eq!(
                            status.decoder_calls as u64,
                            expected["calls"].as_u64().unwrap()
                        );
                        if status.strict {
                            tp += 1;
                            assert_eq!(
                                status.bytes.len() as u64,
                                expected["valid_output"].as_u64().unwrap()
                            );
                            assert!(status.read_error.is_none());
                            if status.kind == legacy::TransportKind::SingleFlate {
                                assert_eq!(
                                    status.consumed,
                                    Some(expected["input"].as_u64().unwrap())
                                );
                                assert_eq!(status.produced, Some(status.bytes.len() as u64));
                            }
                        } else {
                            tn += 1;
                        }
                    }
                }
            }
            if let Some(expected) = lexical.get(name).and_then(Value::as_bool) {
                assert_eq!(
                    legacy.candidate.is_some(),
                    expected,
                    "{} rejection {:?}",
                    path.display(),
                    legacy.rejection
                );
                if expected {
                    lp += 1;
                } else {
                    ln += 1;
                }
            }
        }
    }
    assert_eq!(
        (files.len(), pages, streams, tp, tn, lp, ln),
        (173, 183, 231, 35, 31, 14, 54)
    );
    println!("173 PDF / 183 pages / 231 streams, 66 transport and 68 lexical controls");
}

fn serialize_ir(doc: ir::DocumentIr) -> Value {
    json!({"fonts":doc.fonts.into_iter().map(|f|json!({"name":f.name})).collect::<Vec<_>>(),
 "pages":doc.pages.into_iter().map(|p|json!({"index":p.index,"runs":p.runs.into_iter().map(|r|
 json!({"x":r.x,"y":r.y,"width":r.width,"height":r.height,"font":r.font.0,"text":r.text})).collect::<Vec<_>>() })).collect::<Vec<_>>()})
}
fn doc_draft(doc: &Document, path: &Path) -> (Option<ir::DocumentIr>, Vec<(bool, bool)>) {
    let pages = doc.get_pages();
    let mut draft = ir::Draft::new(doc, 0, pages.len());
    let mut attempts = Vec::new();
    for (page, id) in pages {
        let read = legacy::read_page(doc, id, draft.is_some());
        equal_plain(doc.extract_text(&[page]), &read.plain, path);
        assert_eq!(read.stats.content_reads, 1);
        assert_eq!(read.stats.content_decodes, 1);
        let attempted = read.candidate.is_some() && draft.is_some();
        let accepted = match (draft.as_mut(), read.candidate) {
            (Some(d), Some(v)) => d.push(doc, (page - 1) as usize, id, v).is_ok(),
            _ => false,
        };
        attempts.push((attempted, accepted));
        if !accepted {
            draft = None;
        }
    }
    (draft.and_then(|d| d.finish().ok()), attempts)
}
#[test]
fn typed_ir_matches_actual_frozen_parser_only_in_proved_scope() {
    let root = fixture_root();
    let oracle: Value =
        serde_json::from_slice(&fs::read(root.join("typed-ir-original.json")).unwrap()).unwrap();
    let mut positive = 0;
    let mut pages = 0;
    for file in pdfs(&root.join("eligible")) {
        let name = file.file_name().unwrap().to_str().unwrap();
        let doc = fixture(&file);
        let (candidate, _) = doc_draft(&doc, &file);
        if ["layout.pdf", "blocks.pdf", "toc.pdf"].contains(&name) {
            assert!(candidate.is_none(), "{name} must remain unsupported");
            continue;
        }
        let value = serialize_ir(candidate.expect("proved finite candidate"));
        assert_eq!(value, oracle[name], "{name}");
        positive += 1;
        pages += doc.get_pages().len();
        // Partial selections never construct a draft.
        let n = doc.get_pages().len();
        if n > 1 {
            assert!(ir::Draft::new(&doc, 1, n).is_none());
        }
        assert!(ir::Draft::new(&doc, 0, 0).is_none());
    }
    assert_eq!((positive, pages), (5, 9));
    println!("5 proved typed documents / 9 pages match frozen parser");
}
#[test]
fn whole_document_fallback_controls() {
    let root = fixture_root();
    let mut n = 0;
    for file in pdfs(&root.join("negative")) {
        let doc = fixture(&file);
        let (candidate, attempts) = doc_draft(&doc, &file);
        assert!(candidate.is_none(), "{}", file.display());
        let name = file.file_name().unwrap().to_str().unwrap();
        if name.starts_with("middle_") && name != "middle_image.pdf" {
            assert!(attempts[0].1, "{name} first page must prove");
            assert!(!attempts[1].1, "{name} middle page must reject");
            assert_eq!(attempts[2], (false, false));
        }
        if name == "middle_image.pdf" {
            assert!(!attempts[0].1 && attempts[1..].iter().all(|v| *v == (false, false)));
        }
        n += 1;
    }
    assert_eq!(n, 9);
    println!("9 whole-document fallback controls; no partially completed IR");
}
#[test]
fn incomplete_draft_cannot_finish() {
    let file = fixture_root().join("eligible/producer.pdf");
    let doc = fixture(&file);
    let pages = doc.get_pages();
    let mut draft = ir::Draft::new(&doc, 0, pages.len()).unwrap();
    let id = pages[&1];
    let read = legacy::read_page(&doc, id, true);
    draft.push(&doc, 0, id, read.candidate.unwrap()).unwrap();
    assert!(draft.finish().is_err());
}

#[test]
fn unsupported_space_shapes_keep_entire_legacy_document() {
    let root = fixture_root().join("space-oracle");
    let oracle = fs::read_to_string(root.join("raw-oracle.log")).unwrap();
    for (name, reasons) in [
        (
            "space_rows.pdf",
            [
                "unsupported new-row leading space",
                "unsupported consecutive ASCII space",
            ],
        ),
        (
            "space_switch.pdf",
            [
                "unsupported consecutive ASCII space",
                "unsupported consecutive ASCII space",
            ],
        ),
        (
            "space_kerning.pdf",
            [
                "unsupported new-row leading space",
                "only disjoint descending horizontal rows",
            ],
        ),
    ] {
        let file = root.join(name);
        let doc = fixture(&file);
        let (candidate, attempts) = doc_draft(&doc, &file);
        assert!(candidate.is_none(), "{name} whole-doc fallback");
        assert_eq!(attempts, [(true, false), (false, false)]);
        let original = oracle
            .lines()
            .find_map(|l| l.strip_prefix(&format!("ORACLE {name} ")))
            .unwrap();
        let original: Value = serde_json::from_str(original).unwrap();
        assert_eq!(original["pages"].as_array().unwrap().len(), 2);
        for (page, id) in doc.get_pages() {
            let read = legacy::read_page(&doc, id, true);
            equal_plain(doc.extract_text(&[page]), &read.plain, &file);
            assert_eq!(read.stats.content_reads, 1);
            assert_eq!(read.stats.content_decodes, 1);
            let err = ir::diagnostic_page(&doc, id, &read.candidate.unwrap()).unwrap_err();
            assert_eq!(
                err.to_string(),
                reasons[(page - 1) as usize],
                "{name}/{page}"
            );
        }
    }
    println!(
        "3 actual frozen oracle PDFs / 6 pages intentionally ineligible; whole-doc legacy retained"
    );
}
