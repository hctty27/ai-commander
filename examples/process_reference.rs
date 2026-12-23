// Actual bounded process engine differential-test driver, synthetic commands only.
use ai_commander::tools::Executor;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};
const QUICK: &str = "printf 'one\\ntwo\\nthree\\n'";
const OPEN: &str = "printf 'prompt>'; sleep 1; printf ' appended\\nnext\\n'";
const UTF8: &str = "printf '\\344'; sleep 0.05; printf '\\275\\240\\n'";
const PROMPT: &str =
    "printf '>>> '; IFS= read -r v; printf 'answer:%s\\n>>> ' \"$v\"; IFS= read -r v";
const SLOW: &str = "sleep 3; printf 'later\\n'";
fn start(e: &Executor, cmd: &str, timeout: u64) -> Result<(Value, u64)> {
    let v = e.invoke(
        "start_process",
        &json!({"command":cmd,"shell":"/bin/sh","timeout_ms":timeout}),
    );
    let pid = v["structuredContent"]["pid"]
        .as_u64()
        .with_context(|| format!("missing pid: {v}"))?;
    Ok((v, pid))
}
fn read(e: &Executor, pid: u64, offset: i64, length: u64, timeout: u64) -> Value {
    e.invoke(
        "read_process_output",
        &json!({"pid":pid,"offset":offset,"length":length,"timeout_ms":timeout}),
    )
}
fn main() -> Result<()> {
    let root = std::env::args().nth(1).context("fixture root")?;
    let e = Executor::new(Path::new(&root))?.with_commands(
        [QUICK, OPEN, "cat", UTF8, PROMPT, SLOW, "sleep 4"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    );
    let mut r = json!({});
    let (v, p) = start(&e, QUICK, 1000)?;
    r["start"] = v;
    r["tail"] = read(&e, p, -2, 1, 0);
    r["absolute"] = read(&e, p, 1, 1, 0);
    r["new"] = read(&e, p, 0, 10, 0);
    r["empty"] = read(&e, p, 0, 10, 0);
    let (v, p) = start(&e, OPEN, 100)?;
    r["open_start"] = v;
    r["open1"] = read(&e, p, 0, 10, 0);
    r["open2"] = read(&e, p, 0, 10, 0);
    std::thread::sleep(Duration::from_millis(1200));
    r["appended"] = read(&e, p, 0, 10, 0);
    let (v, p) = start(&e, "cat", 100)?;
    r["cat_start"] = v;
    r["sessions"] = e.invoke("list_sessions", &json!({}));
    r["nowait"] = e.invoke(
        "interact_with_process",
        &json!({"pid":p,"input":"hello","wait_for_prompt":false}),
    );
    r["cat_read"] = read(&e, p, 0, 10, 200);
    r["cat_interact"] = e.invoke(
        "interact_with_process",
        &json!({"pid":p,"input":"hello2","timeout_ms":100}),
    );
    r["cat_read2"] = read(&e, p, 0, 10, 200);
    r["kill"] = e.invoke("force_terminate", &json!({"pid":p}));
    r["completed"] = read(&e, p, 0, 10, 0);
    r["no_active"] = e.invoke("list_sessions", &json!({}));
    let (v, p) = start(&e, UTF8, 1000)?;
    r["utf8_start"] = v;
    r["utf8_read"] = read(&e, p, 0, 10, 0);
    let (v, p) = start(&e, PROMPT, 1000)?;
    r["prompt_start"] = v;
    r["prompt_interact"] = e.invoke(
        "interact_with_process",
        &json!({"pid":p,"input":"value","timeout_ms":1000}),
    );
    r["prompt_kill"] = e.invoke("force_terminate", &json!({"pid":p}));
    let (v, p) = start(&e, SLOW, 5000)?;
    r["capped"] = v;
    r["capped_kill"] = e.invoke("force_terminate", &json!({"pid":p}));
    let (_, p) = start(&e, "sleep 4", 20)?;
    let begin = Instant::now();
    r["blocked_write"] = e.invoke(
        "interact_with_process",
        &json!({"pid":p,"input":"x".repeat(65536),"wait_for_prompt":false}),
    );
    ensure!(
        begin.elapsed() < Duration::from_secs(2),
        "blocking stdin did not honor deadline"
    );
    r["blocked_kill"] = e.invoke("force_terminate", &json!({"pid":p}));
    println!("{}", serde_json::to_string(&r)?);
    Ok(())
}
