//! Disposable Windows-only performance fixture. No product transport or writes.
use ai_commander::tools::Executor;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{io::{self, BufRead, Write}, path::Path, time::Instant};

fn main() -> Result<()> {
    ensure!(cfg!(windows), "Windows benchmark only");
    let root = std::env::args().nth(1).context("synthetic fixture root")?;
    let root = Path::new(&root);
    ensure!(root.file_name().and_then(|x| x.to_str()) == Some("Allowed")
        && root.parent().and_then(|x| x.file_name()).and_then(|x| x.to_str())
            .is_some_and(|x| x.starts_with("aic-win-file-bench-")), "fixture only");
    let sentinel = root.parent().unwrap().join("outside-sentinel.txt");
    let ex = Executor::new(root)?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "AIC_WIN_BENCH {}", json!({"ready":true}))?;
    out.flush()?;
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line?)?;
        let name = request["name"].as_str().context("tool name")?;
        let args = &request["args"];
        ensure!(matches!(name, "read_file" | "read_multiple_files" | "list_directory" | "get_file_info"), "read-only fixture tools");
        let check = |value: &Value| -> Result<()> {
            let path = Path::new(value.as_str().context("synthetic path")?);
            ensure!(path.is_absolute() && (path.starts_with(root) || path == sentinel.as_path()), "synthetic path only");
            ensure!(!path.components().any(|x| matches!(x, std::path::Component::ParentDir)), "no parent components");
            Ok(())
        };
        if name == "read_multiple_files" {
            for value in args["paths"].as_array().context("synthetic paths")? { check(value)?; }
        } else { check(&args["path"])?; }
        let start = Instant::now();
        let result = ex.invoke(name, args);
        let service_ns = start.elapsed().as_nanos();
        #[cfg(aic_dir_profile)]
        let profile = ai_commander::tools::directory_profile_take();
        #[cfg(not(aic_dir_profile))]
        let profile = Value::Null;
        writeln!(out, "AIC_WIN_BENCH {}", json!({"result":result,"service_ns":service_ns,"profile":profile}))?;
        out.flush()?;
    }
    ex.disconnect()?;
    Ok(())
}
