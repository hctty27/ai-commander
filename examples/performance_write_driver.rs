// Synthetic text mutation benchmark only. A dedicated fixture root is required.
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
    let executor = Executor::new(Path::new(&root))?.with_write(true);
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    writeln!(stdout, "{}", json!({"ready":true}))?;
    stdout.flush()?;
    for line in io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line?)?;
        let name = call["name"].as_str().context("tool name")?;
        ensure!(
            matches!(name, "write_file" | "edit_block"),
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
