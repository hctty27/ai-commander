// Synthetic benchmark-only public Executor invocation. No writes, terminal,
// other tools, or authorization changes.
use ai_commander::tools::Executor;
use anyhow::{Context,Result};
use serde_json::{Value,json};
use std::{io::{self,BufRead,Write},path::Path,time::Instant};
fn cpu_ns() -> u64 {
    let mut ts:libc::timespec=unsafe{std::mem::zeroed()};
    assert_eq!(unsafe{libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID,&mut ts)},0);
    ts.tv_sec as u64*1_000_000_000+ts.tv_nsec as u64
}
fn main()->Result<()>{
    // The production worker re-execs current_exe with a cleared environment.
    // Match the actual agent's private dispatch before the synthetic CI guard.
    if std::env::args().nth(1).as_deref()==Some(ai_commander::pdf_worker::MODE) {
        return ai_commander::pdf_worker::entry();
    }
    anyhow::ensure!(std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true"),"synthetic CI only");
    let root=std::env::args().nth(1).context("synthetic fixture root")?;
    let path=Path::new(&root);
    anyhow::ensure!(path.file_name().and_then(|x|x.to_str())==Some("allowed")
       && path.parent().and_then(|p|p.file_name()).and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("aic-batch-cap-")),
       "synthetic fixture root only");
    let ex=Executor::new(path)?;
    let mut out=io::BufWriter::new(io::stdout().lock());
    writeln!(out,"AIC_BATCH_PROTO {}",json!({"ready":true}))?;
    out.flush()?;
    for line in io::stdin().lock().lines(){
        let input:Value=serde_json::from_str(&line?)?;
        anyhow::ensure!(input["name"]=="read_multiple_files","only synthetic batch read");
        let wall=Instant::now();let cpu=cpu_ns();
        let result=ex.invoke("read_multiple_files",&input["args"]);
        let service_cpu_ns=cpu_ns()-cpu;
        let service_ns=wall.elapsed().as_nanos();
        writeln!(out,"AIC_BATCH_PROTO {}",json!({"result":result,"service_ns":service_ns,"service_cpu_ns":service_cpu_ns}))?;
        out.flush()?;
    }
    ex.disconnect()?;
    Ok(())
}
