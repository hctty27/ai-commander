// This diagnostic compiles exact production source by reference. It does not
// provide an agent, server, worker, host filesystem access or authorization.
#![allow(dead_code)]

#[path = "../../../src/wire.rs"]
mod wire;
#[path = "../../../src/docx_edit.rs"]
mod docx_edit;
#[path = "../../../src/excel_edit.rs"]
mod excel_edit;
#[path = "../../../src/excel_read.rs"]
mod excel_read;
#[path = "../../../src/office_search.rs"]
mod office_search;

#[cfg(test)]
mod synthetic {
    use super::*;
    use serde_json::{Value, json};
    use std::io::Cursor;
    use zip::ZipArchive;

    const LIMIT: usize = 1024 * 1024;

    fn rows(bytes: &[u8], args: Value) -> Value {
        let r = excel_read::read(bytes, &args).unwrap();
        let s = r["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(s.rsplit_once("\n\n").unwrap().1).unwrap()
    }

    #[test]
    fn wire_roundtrip_and_randomness() {
        let challenge = wire::challenge("synthetic");
        assert_eq!(challenge.len(), 43);
        assert_eq!(wire::challenge("synthetic"), challenge);
        assert_ne!(wire::challenge("other"), challenge);
        let a = wire::secret();
        let b = wire::secret();
        assert_eq!(a.len(), 43);
        assert_eq!(b.len(), 43);
        assert_ne!(a, b);
        let id = uuid::Uuid::new_v4();
        let j = wire::Job { id, tool:"read_file".into(), args:json!({"path":"synthetic"}), review_once:false };
        let v = serde_json::to_value(j).unwrap();
        assert!(v.get("review_once").is_none());
        let read: wire::Job = serde_json::from_value(v).unwrap();
        assert_eq!(read.id, id);
        assert!(!read.review_once);
        assert_eq!(wire::fail("synthetic")["isError"], true);
    }

    #[test]
    fn docx_create_read_edit_and_search() {
        let original = docx_edit::create("Synthetic Alpha 测试\nSecond line", LIMIT).unwrap();
        let raw = docx_edit::raw_read(&original, 0, None).unwrap();
        assert!(raw.contains("Alpha"));
        assert!(raw.contains("测试"));
        let h = office_search::extract("docx", &original, "ALPHA", true, 10).unwrap();
        assert_eq!(h.rows.len(), 1);
        assert!(h.rows[0].text.contains("Alpha"));
        assert!(docx_edit::metadata(&original).unwrap().is_object());
        let (edited, count) = docx_edit::edit(&original, "Alpha", "Beta", 1, LIMIT).unwrap();
        assert_eq!(count, 1);
        let raw = docx_edit::raw_read(&edited, 0, None).unwrap();
        assert!(raw.contains("Beta") && raw.contains("测试") && !raw.contains("Alpha"));
        assert_eq!(office_search::extract("docx", &edited, "Beta", false, 10).unwrap().rows.len(), 1);
        assert!(docx_edit::edit(&edited, "missing", "x", 1, LIMIT).is_err());
        assert!(docx_edit::raw_read(b"not a zip", 0, None).is_err());
    }

    #[test]
    fn xlsx_create_paginate_edit_search_and_append() {
        let original = excel_edit::write(None, r#"{"Data":[["Alpha",42],["测试",7]]}"#, LIMIT).unwrap();
        assert!(excel_edit::workbook_sheets(&original).unwrap().contains(&"Data".into()));
        assert_eq!(rows(&original, json!({"range":"Data!A1:B2"})), json!([["Alpha",42],["测试",7]]));
        assert_eq!(rows(&original, json!({"range":"Data!A1:B2","offset":1,"length":1})), json!([["测试",7]]));
        assert!(excel_read::metadata(&original).unwrap().iter().any(|v| v.to_string().contains("Data")));
        let edited = excel_edit::edit(&original, "Data!B1", &json!([[43]]), LIMIT).unwrap();
        assert_eq!(rows(&edited, json!({"range":"Data!A1:B2"})), json!([["Alpha",43],["测试",7]]));
        let h = office_search::extract("xlsx", &edited, "alpha", true, 10).unwrap();
        assert_eq!(h.rows.len(), 1);
        assert!(h.rows[0].text.contains("Alpha"));
        let appended = excel_edit::write(Some(&edited), r#"{"Data":[["Third",9]]}"#, LIMIT).unwrap();
        assert_eq!(rows(&appended, json!({"range":"Data!A3:B3"})), json!([["Third",9]]));
        assert!(excel_edit::edit(&edited, "Data!XFE1", &json!([[1]]), LIMIT).is_err());
    }

    #[test]
    fn hyperlink_relationships_remain_unfetched_data() {
        let original = excel_edit::write(None, r#"[["Old"]]"#, LIMIT).unwrap();
        let edited = excel_edit::edit(&original, "Sheet1!A1", &json!([[{"text":"Display","hyperlink":"https://example.invalid/synthetic","tooltip":"Synthetic"}]]), LIMIT).unwrap();
        let mut zip = ZipArchive::new(Cursor::new(&edited[..])).unwrap();
        let rels = docx_edit::read_xml(&mut zip, "xl/worksheets/_rels/sheet1.xml.rels").unwrap();
        assert!(rels.contains("https://example.invalid/synthetic"));
        assert!(rels.contains("TargetMode=\"External\""));
        let sheet = docx_edit::read_xml(&mut zip, "xl/worksheets/sheet1.xml").unwrap();
        assert!(sheet.contains("hyperlink") && sheet.contains("Synthetic"));
        assert_eq!(rows(&edited, json!({"range":"Sheet1!A1:A1"})), json!([["Display"]]));
        assert!(excel_edit::edit(&edited, "Sheet1!A1", &json!([[{"text":"x","hyperlink":"y","unknown":1}]]), LIMIT).is_err());
    }
}

