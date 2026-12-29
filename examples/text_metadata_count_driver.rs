// Synthetic local metadata-only timing. Never used by production runtime.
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
    let executor = Executor::new(Path::new(&root))?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "{}", json!({"ready":true}))?;
    out.flush()?;
    for line in io::stdin().lock().lines() {
        let call: Value = serde_json::from_str(&line?)?;
        anyhow::ensure!(
            call.as_object().is_some_and(|obj| obj.len() == 1) && call["path"].is_string(),
            "only metadata path"
        );
        let start = Instant::now();
        let result = executor.invoke("get_file_info", &call);
        let service_ns = start.elapsed().as_nanos();
        writeln!(out, "{}", json!({"result":result,"service_ns":service_ns}))?;
        out.flush()?;
    }
    executor.disconnect()?;
    Ok(())
}
