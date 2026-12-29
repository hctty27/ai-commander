// Synthetic differential-test driver. Uses the real capability-restricted Executor.
use ai_commander::tools::Executor;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    path::Path,
    time::Duration,
};
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some(ai_commander::pdf_worker::MODE) {
        return ai_commander::pdf_worker::entry();
    }
    let root = std::env::args().nth(1).context("fixture root")?;
    let e = Executor::new(Path::new(&root))?;
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let cases: Vec<Value> = serde_json::from_str(&input)?;
    let mut output = Vec::new();
    for args in cases {
        let start = e.invoke("start_search", &args);
        let Some(id) = start["structuredContent"]["sessionId"].as_str() else {
            output.push(json!({"start":start}));
            continue;
        };
        let mut page = json!(null);
        for _ in 0..300 {
            page = e.invoke(
                "get_more_search_results",
                &json!({"sessionId":id,"offset":0,"length":100}),
            );
            if page["structuredContent"]["isComplete"] == true {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let tail = e.invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":-3,"length":1}),
        );
        let second = e.invoke(
            "get_more_search_results",
            &json!({"sessionId":id,"offset":1,"length":2}),
        );
        let stop = e.invoke("stop_search", &json!({"sessionId":id}));
        output.push(json!({"start":start,"page":page,"tail":tail,"second":second,"stop":stop}));
    }
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}
