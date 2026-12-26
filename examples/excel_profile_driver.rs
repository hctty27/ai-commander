// Test-only synthetic Excel read diagnostic. Never install or serve this example.
use ai_commander::tools::Executor;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::Path,
    time::Instant,
};

fn main() -> Result<()> {
    // Executor metadata uses the library's current_exe() worker dispatch.
    // Mirror the real agent's exact mode/argument gate and enter the same
    // production worker, including its non-root check and duplicated limits.
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some(ai_commander::pdf_worker::MODE) {
        ensure!(args.len() == 2, "invalid internal worker arguments");
        return ai_commander::pdf_worker::entry();
    }
    let root = args.get(1).context("synthetic fixture root")?;
    let root = Path::new(&root).canonicalize()?;
    ensure!(
        root.file_name().is_some_and(|n| n == "allowed")
            && root.parent().and_then(Path::file_name).is_some_and(|n| {
                n.to_string_lossy().starts_with("aic-excel-direct-diag-")
            }),
        "synthetic benchmark root required"
    );
    // Only fixed ordinary fixture files and two read-only tools; no command or write grants.
    let executor = Executor::new(&root)?;
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    writeln!(stdout, "{}", json!({"ready":true}))?;
    stdout.flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let call: Value = serde_json::from_str(&line)?;
        let name = call["name"].as_str().context("tool name")?;
        ensure!(matches!(name, "read_file" | "get_file_info"), "read-only diagnostic tool");
        let args = &call["args"];
        let path = Path::new(args["path"].as_str().context("fixture path")?);
        ensure!(
            path.parent() == Some(root.as_path())
                && path.file_stem().and_then(|n| n.to_str()).is_some_and(|n| {
                    matches!(n, "small" | "dense" | "sparse" | "multi" | "scale12")
                })
                && path.extension().and_then(|n| n.to_str()).is_some_and(|n| {
                    matches!(n, "xlsx" | "xlsm")
                })
                && std::fs::symlink_metadata(path)?.file_type().is_file(),
            "ordinary synthetic fixture required"
        );
        ensure!(
            args.as_object().is_some_and(|a| a.keys().all(|k| {
                matches!(k.as_str(), "path" | "sheet" | "range" | "offset" | "length")
            })),
            "unsupported diagnostic argument"
        );
        let started = Instant::now();
        let result = executor.invoke(name, args);
        let service_ns = started.elapsed().as_nanos();
        writeln!(stdout, "{}", json!({"result":result,"service_ns":service_ns}))?;
        stdout.flush()?;
    }
    executor.disconnect()?;
    Ok(())
}
