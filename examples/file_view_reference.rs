use ai_commander::tools::Executor;
use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    io::{self, Read},
    path::Path,
};
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some(ai_commander::pdf_worker::MODE) {
        return ai_commander::pdf_worker::entry();
    }
    let root = std::env::args().nth(1).context("fixture root")?;
    let e = Executor::new(Path::new(&root))?
        .with_write(std::env::args().nth(2).as_deref() == Some("--allow-write"));
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let cases: Vec<Value> = serde_json::from_str(&input)?;
    let output: Vec<_> = cases
        .iter()
        .map(|c| e.invoke(c["name"].as_str().unwrap(), &c["args"]))
        .collect();
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}
