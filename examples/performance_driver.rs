// A synthetic benchmark-only line protocol for the exact device Executor.
// Run as an isolated, unprivileged user. No test-only flags enter production.
use ai_commander::tools::Executor;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, Write},
    path::Path,
    time::Instant,
};

fn main() -> Result<()> {
    let root = std::env::args().nth(1).context("synthetic fixture root")?;
    let executor =
        Executor::new(Path::new(&root))?.with_commands(vec!["printf 'AIC_BENCH_OK\\n'".into()]);
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    writeln!(stdout, "{}", json!({"ready":true}))?;
    stdout.flush()?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let call: Value = serde_json::from_str(&line)?;
        let name = call["name"].as_str().context("tool name")?;
        // Never expose this process as a general-purpose CLI: only the synthetic
        // benchmark's read/search/fixed-command tools are accepted.
        anyhow::ensure!(
            matches!(
                name,
                "read_file"
                    | "list_directory"
                    | "start_search"
                    | "get_more_search_results"
                    | "stop_search"
                    | "start_process"
                    | "read_process_output"
            ),
            "unsupported benchmark tool"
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
