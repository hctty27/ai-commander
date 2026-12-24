//! Test-only parser probe. Never executes shell input; never makes policy decisions.
mod semantic;
mod policy_preview;

use brush_parser::{Parser, ParserOptions};
use serde_json::Value;
use std::{env, fs, io::Cursor};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if env::args().nth(1).as_deref() == Some("policy-preview") {
        let path = env::args().nth(2).ok_or("usage: parser-probe policy-preview CONFIG_JSON")?;
        let input: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
        let result = policy_preview::preview(&input).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        println!("{}", serde_json::to_string_pretty(&result)?);
        return Ok(());
    }
    let path = env::args().nth(1).ok_or("usage: parser-probe ORACLE_JSON [AST_JSON]")?;
    let ast_path = env::args().nth(2);
    let oracle: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    assert_eq!(
        oracle["upstream"],
        "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
    );
    let mut count = 0;
    let mut mismatch = 0;
    let mut ast_rows = Vec::new();
    let mut semantic_compared = 0;
    let mut semantic_mismatch = 0;
    let mut semantic_unsupported = Vec::new();
    for row in oracle["results"].as_array().ok_or("missing results")? {
        // CMD/PowerShell readers are independent of POSIX grammar.
        if row.get("platform").is_some() {
            continue;
        }
        count += 1;
        let id = row["id"].as_str().ok_or("missing case id")?;
        let command = row["command"].as_str().ok_or("missing command")?;
        let expected_parse_error = row["decision"]["failureCategory"] == "parse_error";
        // Upstream uses one Bash/POSIX grammar for all POSIX shells; selected
        // native shell affects later semantics (e.g. brace expansion).
        let mut parser = Parser::new(Cursor::new(command.as_bytes()), &ParserOptions::default());
        let result = parser.parse_program();
        let observed_parse_error = result.is_err();
        // Keep the serialized syntax tree for the next command-reading stage.
        let parsed = match &result {
            Ok(ast) => serde_json::json!({"ast": ast}),
            Err(error) => serde_json::json!({"parse_error": format!("{error:?}")}),
        };
        match semantic::compare(row, parsed.get("ast")) {
            Some(actual) => {
                semantic_compared += 1;
                let expected = semantic::oracle_decision(row);
                if actual != expected {
                    semantic_mismatch += 1;
                    eprintln!("{id}: semantic upstream={expected} experimental={actual}");
                }
            }
            None => semantic_unsupported.push(id),
        }
        ast_rows.push(serde_json::json!({"id": id, "syntax": parsed}));
        if expected_parse_error != observed_parse_error {
            mismatch += 1;
            eprintln!(
                "{id}: upstream parse_error={expected_parse_error}, brush parse_error={observed_parse_error}"
            );
            if let Err(error) = result {
                eprintln!("  {error:?}");
            }
        }
    }
    if let Some(path) = ast_path {
        fs::write(path, serde_json::to_vec_pretty(&ast_rows)?)?;
    }
    println!("Brush parser probe: {count} POSIX rows; {mismatch} syntax verdict disagreements");
    println!("Experimental command reader: {semantic_compared} compared; {semantic_mismatch} decision disagreements; {} unsupported", semantic_unsupported.len());
    println!("Unsupported cases: {}", semantic_unsupported.join(", "));
    if mismatch != 0 || semantic_mismatch != 0 {
        return Err("experimental parser does not yet match syntax verdicts".into());
    }
    Ok(())
}
