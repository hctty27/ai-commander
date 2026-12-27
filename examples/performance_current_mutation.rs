// Synthetic benchmark-only driver. Never compiled into a distributed agent.
use ai_commander::tools::Executor;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::Path,
    time::Instant,
};

fn main() -> Result<()> {
    let root = std::env::args().nth(1).context("synthetic fixture root")?;
    let root = Path::new(&root);
    ensure!(
        root.file_name().is_some_and(|n| n == "fixture")
            && root.parent().and_then(Path::file_name).and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("aic-perf-extra-"))
            && root.canonicalize()? == root,
        "only the disposable benchmark fixture is permitted"
    );
    let executor = Executor::new(root)?.with_write(true);
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    writeln!(stdout, "{}", json!({"ready":true}))?;
    stdout.flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        ensure!(line.len() <= 32 * 1024, "fixture request too large");
        let call: Value = serde_json::from_str(&line)?;
        let name = call["name"].as_str().context("tool name")?;
        let args = call["args"].as_object().context("fixture arguments")?;
        let (file, key, allowed): (&str, &str, &[&str]) = match name {
            "write_file" => {
                let mode = args.get("mode").and_then(Value::as_str);
                let file = match mode {
                    Some("rewrite") => "rewrite.txt",
                    Some("append") => "append.txt",
                    _ => anyhow::bail!("explicit fixture mode required"),
                };
                (file, "path", &["path", "mode", "content"])
            }
            "edit_block" => ("edit.txt", "file_path", &["file_path", "old_string", "new_string"]),
            "read_file" => ("dense.xlsx", "path", &["path", "sheet", "range"]),
            _ => anyhow::bail!("unsupported benchmark-only tool"),
        };
        ensure!(args.keys().all(|k| allowed.contains(&k.as_str())), "unexpected arguments");
        ensure!(
            args.get(key).and_then(Value::as_str).map(Path::new) == Some(root.join(file).as_path()),
            "outside the exact synthetic fixture"
        );
        let started = Instant::now();
        let result = executor.invoke(name, &call["args"]);
        let ns = started.elapsed().as_nanos();
        writeln!(stdout, "{}", json!({"result":result,"service_ns":ns}))?;
        stdout.flush()?;
    }
    executor.disconnect()?;
    Ok(())
}
