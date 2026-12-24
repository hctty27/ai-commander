//! Test-only native document-worker prerequisite. No production Windows
//! document entry is enabled. All process roles and inputs are synthetic.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::io::{Read, Write, Cursor};
use windows_sys::Win32::{
    Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_HANDLE_EOF, ERROR_OPERATION_ABORTED},
    System::JobObjects::{
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME, JOB_OBJECT_LIMIT_JOB_TIME,
        JOBOBJECT_END_OF_JOB_TIME_INFORMATION, JobObjectEndOfJobTimeInformation,
        JOB_OBJECT_TERMINATE_AT_END_OF_JOB,
    },
};
const MIB: usize = 1024 * 1024;
const INPUT: usize = 7 * MIB;
const OUTPUT: usize = 2 * MIB;

#[derive(Clone, Copy, Debug)]
enum Role { Document, Duplex, Sleep, Oversize, Cpu, Limits }
impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Document => "fixture_document",
            Self::Duplex => "fixture_duplex",
            Self::Sleep => "fixture_sleep",
            Self::Oversize => "fixture_oversize",
            Self::Cpu => "fixture_cpu",
            Self::Limits => "fixture_limits",
        }
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p=std::env::temp_dir().join(format!("aic-document-job-{}",uuid::Uuid::new_v4()));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp { fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);} }
struct Child {
    job: OwnedHandle,
    process: OwnedHandle,
    stdin: Option<Arc<OwnedHandle>>,
    stdout: Arc<OwnedHandle>,
    stderr: Arc<OwnedHandle>,
}
fn limited_job() -> Result<OwnedHandle> {
    let job=handle(unsafe{CreateJobObjectW(null(),null())})?;
    let mut limits=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY |
        JOB_OBJECT_LIMIT_JOB_MEMORY | JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME;
    limits.BasicLimitInformation.ActiveProcessLimit=1;
    limits.BasicLimitInformation.PerProcessUserTimeLimit=3*10_000_000;
    limits.BasicLimitInformation.PerJobUserTimeLimit=3*10_000_000;
    limits.ProcessMemoryLimit=256*MIB;
    limits.JobMemoryLimit=256*MIB;
    api(unsafe{SetInformationJobObject(raw(&job),JobObjectExtendedLimitInformation,
        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),size_of_val(&limits) as u32)},
        "apply document resource Job")?;
    // Previous per-process-only native proof 51581412440 was genuinely
    // over budget (4.96875 seconds user CPU and normal exit). Add the
    // documented job-wide time limit and explicit kernel terminate action;
    // do not replace enforcement with a parent-side CPU polling fallback.
    let end=JOBOBJECT_END_OF_JOB_TIME_INFORMATION{EndOfJobTimeAction:JOB_OBJECT_TERMINATE_AT_END_OF_JOB};
    api(unsafe{SetInformationJobObject(raw(&job),JobObjectEndOfJobTimeInformation,
        (&end as *const JOBOBJECT_END_OF_JOB_TIME_INFORMATION).cast(),size_of_val(&end) as u32)},
        "set explicit terminate-at-end-of-job action")?;
    Ok(job)
}
fn limits_info(job:&OwnedHandle)->Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>{
    let mut extended=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    api(unsafe{QueryInformationJobObject(raw(job),JobObjectExtendedLimitInformation,
        (&mut extended as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),size_of_val(&extended) as u32,null_mut())},
        "query document Job resource limits")?;
    Ok(extended)
}
fn verify_limits(job:&OwnedHandle)->Result<()>{
    let extended=limits_info(job)?;
    let both=JOB_OBJECT_LIMIT_JOB_TIME|JOB_OBJECT_LIMIT_PROCESS_TIME;
    ensure!(extended.BasicLimitInformation.ActiveProcessLimit==1 &&
        extended.BasicLimitInformation.PerProcessUserTimeLimit==3*10_000_000 &&
        extended.BasicLimitInformation.PerJobUserTimeLimit==3*10_000_000 &&
        extended.BasicLimitInformation.LimitFlags & both == both &&
        extended.ProcessMemoryLimit==256*MIB && extended.JobMemoryLimit==256*MIB,
        "actual Job limits differ before resume");
    let mut end=JOBOBJECT_END_OF_JOB_TIME_INFORMATION::default();
    api(unsafe{QueryInformationJobObject(raw(job),JobObjectEndOfJobTimeInformation,
        (&mut end as *mut JOBOBJECT_END_OF_JOB_TIME_INFORMATION).cast(),size_of_val(&end) as u32,null_mut())},
        "query actual end-of-job action")?;
    ensure!(end.EndOfJobTimeAction==JOB_OBJECT_TERMINATE_AT_END_OF_JOB,"unexpected native end-of-job action");
    Ok(())
}
fn job_stats(job:&OwnedHandle)->Result<(u32,i64,usize)>{
    let mut info=JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    api(unsafe{QueryInformationJobObject(raw(job),JobObjectBasicAccountingInformation,
        (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),size_of_val(&info) as u32,null_mut())},
        "query document Job accounting")?;
    let extended=limits_info(job)?;
    // Limits/action were verified before resume; query final accounting
    // independently even if the OS changes limit state after expiration.
    Ok((info.ActiveProcesses,info.TotalUserTime,extended.PeakProcessMemoryUsed))
}
impl Child {
    fn spawn(role:Role, root:&Path)->Result<Self>{
        // Only the same test executable and a fixed ignored fixture test.
        let exe=std::env::current_exe()?;
        let exe_s=exe.to_str().context("invalid fixture exe")?;
        let line=format!("{} --ignored --exact process::windows::document_worker_proof::{} --nocapture", quote(exe_s),role.name());
        let exe_w=wide(&exe)?;let mut args=wide(&line)?;let cwd=wide(root)?;
        let (win,sys)=security::trusted_system()?;
        let env=environment(root,&win,&sys,&exe)?;
        let job=limited_job()?;
        let acl=security::PipeAcl::new()?;
        let (rd,stdin)=pipe::pair(&acl,true)?;
        let (wr,stdout)=pipe::pair(&acl,false)?;
        let (er,stderr)=pipe::pair(&acl,false)?;
        for h in [&stdin,&stdout,&stderr]{security::verify_pipe_acl(h)?;}
        let handles=[raw(&rd),raw(&wr),raw(&er)];
        let attrs=Attributes::handles(&handles)?;
        let mut startup=STARTUPINFOEXW::default();
        startup.StartupInfo.cb=size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput=handles[0];
        startup.StartupInfo.hStdOutput=handles[1];
        startup.StartupInfo.hStdError=handles[2];
        startup.lpAttributeList=attrs.ptr;
        let mut info=PROCESS_INFORMATION::default();
        let flags=CREATE_NO_WINDOW|CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT;
        api(unsafe{CreateProcessW(exe_w.as_ptr(),args.as_mut_ptr(),null(),null(),1,flags,
            env.as_ptr().cast(),cwd.as_ptr(),&startup.StartupInfo,&mut info)}, "spawn suspended document fixture")?;
        let process=handle(info.hProcess)?;
        let primary=handle(info.hThread)?;
        if unsafe{AssignProcessToJobObject(raw(&job),raw(&process))}==0 {
            let e=std::io::Error::last_os_error();
            unsafe{TerminateProcess(raw(&process),STOP_CODE);}
            let confirmed=wait(&process,1000).unwrap_or(false);
            bail!("assign document fixture Job failed: {e}; owned process ended={confirmed}");
        }
        if let Err(e)=verify_limits(&job){
            drop(job);
            let ended=wait(&process,1000).unwrap_or(false);
            bail!("verify actual suspended document Job limits: {e:#}; owned process ended={ended}");
        }
        if unsafe{ResumeThread(raw(&primary))}!=1 {
            drop(job);
            let confirmed=wait(&process,1000).unwrap_or(false);
            bail!("resume document fixture failed: owned process ended={confirmed}");
        }
        drop(primary);drop(attrs);drop(rd);drop(wr);drop(er);
        Ok(Self{job,process,stdin:Some(stdin),stdout,stderr})
    }
    fn end(&self, forced:bool)->Result<(u32,i64,usize)>{
        if forced { api(unsafe{TerminateJobObject(raw(&self.job),STOP_CODE)},"kill only document fixture Job")?; }
        ensure!(wait(&self.process,1000)?,"owned document fixture process not ended");
        let deadline=Instant::now()+Duration::from_secs(1);
        loop {
            let (active,user,peak)=job_stats(&self.job)?;
            if active==0 {
                let mut code=0;
                api(unsafe{GetExitCodeProcess(raw(&self.process),&mut code)},"query document fixture exit")?;
                return Ok((code,user,peak));
            }
            ensure!(Instant::now()<deadline,"document Job not drained");
            thread::sleep(Duration::from_millis(5));
        }
    }
}
fn broken(e:&anyhow::Error)->bool{
    e.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)
        .is_some_and(|n| matches!(n as u32,ERROR_BROKEN_PIPE|ERROR_NO_DATA|ERROR_HANDLE_EOF))
}
fn drain_pending(op:&mut Option<pipe::Io>)->Result<()>{
    if let Some(io)=op.as_mut(){
        io.cancel()?;
        ensure!(io.wait(1000)?,"document fixture I/O cancellation not confirmed");
        match io.poll(){
            Ok(Some(_))=>{},
            Ok(None)=>bail!("document fixture I/O still pending"),
            Err(e) if broken(&e) || e.downcast_ref::<std::io::Error>().and_then(std::io::Error::raw_os_error)==Some(ERROR_OPERATION_ABORTED as i32)=>{},
            Err(e)=>return Err(e),
        }
        op.take();
    }
    Ok(())
}
#[derive(Debug)]
struct Observed { failure:Option<&'static str>, code:u32, bytes:Vec<u8>, sent:usize, user_100ns:i64, peak:usize, elapsed_ms:u128 }
fn transfer(mut child:Child, input:&[u8], duration:Duration, cancel:&dyn Fn()->bool)->Result<Observed>{
    ensure!(input.len()<=INPUT,"test input limit");
    let begin=Instant::now();
    let deadline=begin+duration.min(Duration::from_secs(6));
    let mut write:Option<pipe::Io>=None;
    let mut read:[Option<pipe::Io>;2]=[None,None];
    let mut output=[Vec::new(),Vec::new()];
    let mut eof=[false,false];
    let mut sent=0;
    let mut failure=None;
    loop{
        if cancel(){failure=Some("cancelled");break;}
        if Instant::now()>=deadline{failure=Some("wall time limit");break;}
        let mut progress=false;
        if let Some(w)=write.as_mut(){
            match w.poll(){
                Ok(Some(n))=>{ensure!(n>0 && n<=input.len()-sent,"invalid actual write count");sent+=n;write.take();progress=true;},
                Ok(None)=>{},
                Err(e) if broken(&e)=>{write.take();child.stdin.take();},
                Err(e)=>return Err(e),
            }
        }
        if write.is_none(){
            if sent==input.len(){child.stdin.take();}
            else if let Some(w)=child.stdin.as_ref(){
                match pipe::Io::write(w.clone(),&input[sent..(sent+32768).min(input.len())]){
                    Ok(op)=>write=Some(op),
                    Err(e) if broken(&e)=>{child.stdin.take();},
                    Err(e)=>return Err(e),
                }
            }
        }
        for stream in 0..2{
            if eof[stream]{continue;}
            let handle=if stream==0{&child.stdout}else{&child.stderr};
            if read[stream].is_none(){
                match pipe::Io::read(handle.clone()){
                    Ok(op)=>read[stream]=Some(op),
                    Err(e) if broken(&e)=>{eof[stream]=true;progress=true;continue;},
                    Err(e)=>return Err(e),
                }
            }
            if let Some(r)=read[stream].as_mut(){
                match r.poll(){
                    Ok(Some(n))=>{
                        if n==0 {eof[stream]=true;}
                        else {
                            let cap=if stream==0{OUTPUT}else{65536};
                            if output[stream].len()+n>cap {failure=Some(if stream==0{"output limit"}else{"stderr limit"});}
                            else {output[stream].extend_from_slice(r.data(n));}
                        }
                        read[stream].take();
                        progress=true;
                    },
                    Ok(None)=>{},
                    Err(e) if broken(&e)=>{read[stream].take();eof[stream]=true;progress=true;},
                    Err(e)=>return Err(e),
                }
            }
        }
        if failure.is_some(){break;}
        if eof.iter().all(|v|*v) && wait(&child.process,0)? {break;}
        if !progress{thread::sleep(Duration::from_millis(2));}
    }
    // Confirm root, active count zero and pending I/O terminal results;
    // no unbounded waits, no arbitrary PID signals.
    let (code,user_100ns,peak)=child.end(failure.is_some())?;
    drain_pending(&mut write)?;
    for op in &mut read{drain_pending(op)?;}
    drop(child.stdin.take());
    if failure.is_none(){ensure!(eof.iter().all(|v|*v),"normal fixture missing EOF");}
    Ok(Observed{failure,code,bytes:output[0].split_off(0),sent,user_100ns,peak,elapsed_ms:begin.elapsed().as_millis()})
}

#[test]
#[ignore]
fn fixture_document(){crate::pdf_worker::native_job_fixture_document().unwrap();}
#[test]
#[ignore]
fn fixture_duplex(){
    let mut out=std::io::stdout().lock();out.write_all(&vec![b'P';128*1024]).unwrap();out.flush().unwrap();
    let mut data=Vec::new();
    std::io::stdin().lock().take((INPUT+1) as u64).read_to_end(&mut data).unwrap();
    assert_eq!(data.len(),INPUT);assert!(data.iter().all(|b|*b==b'D'));
    writeln!(out,"AIC_DUPLEX_INPUT={}",data.len()).unwrap();out.flush().unwrap();
}
#[test]
#[ignore]
fn fixture_sleep(){thread::sleep(Duration::from_secs(20));}
#[test]
#[ignore]
fn fixture_oversize(){
    std::io::stdout().lock().write_all(&vec![b'X';OUTPUT+65536]).unwrap();
}
#[test]
#[ignore]
fn fixture_cpu(){
    let start=Instant::now();
    let mut n=1u64;
    while start.elapsed()<Duration::from_secs(5){n=std::hint::black_box(n.wrapping_mul(1664525).wrapping_add(1013904223));}
    println!("CPU_LIMIT_NOT_ENFORCED={n}");
}
// Test-only native VM calls; a reservation uses address space but no commit.
// Allocation above the Job commit cap is immediately released if unexpected.
#[link(name="kernel32")]
unsafe extern "system"{
    fn VirtualAlloc(address:*mut c_void,size:usize,kind:u32,protect:u32)->*mut c_void;
    fn VirtualFree(address:*mut c_void,size:usize,kind:u32)->i32;
}
#[test]
#[ignore]
fn fixture_limits(){
    let reserve=unsafe{VirtualAlloc(null_mut(),512*MIB,0x2000,0x04)};
    assert!(!reserve.is_null(),"address reservation above commit cap unexpectedly failed");
    assert_ne!(unsafe{VirtualFree(reserve,0,0x8000)},0);
    let commit=unsafe{VirtualAlloc(null_mut(),257*MIB,0x3000,0x04)};
    if !commit.is_null(){unsafe{VirtualFree(commit,0,0x8000);}}
    assert!(commit.is_null(),"Job commit limit not enforced");
    println!("AIC_LIMIT_MEMORY commit257MiB refused; reserve512MiB allowed (not RLIMIT_AS)");
    let mut command=std::process::Command::new(std::env::current_exe().unwrap());
    command.args(["--ignored","--exact","process::windows::document_worker_proof::fixture_sleep","--nocapture"]);
    command.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    match command.spawn(){
        Err(e)=>println!("AIC_LIMIT_CHILD refused native process: {e}"),
        Ok(mut child)=>{
            let deadline=Instant::now()+Duration::from_secs(1);
            loop{
                if let Some(status)=child.try_wait().unwrap(){
                    assert!(!status.success(),"active process limit permitted child execution");
                    println!("AIC_LIMIT_CHILD terminated before fixture completion");
                    break;
                }
                if Instant::now()>=deadline{let _=child.kill();let _=child.wait();panic!("active process limit did not contain child");}
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    // Deliberately report the missing Job-only file restrictions, using
    // only a single harmless synthetic file in the private fixture CWD.
    std::fs::write("job-only-gap.txt",b"x").unwrap();
    let mut handles=Vec::new();
    for _ in 0..40{handles.push(std::fs::File::open("job-only-gap.txt").unwrap());}
    assert_eq!(handles.len(),40);
    println!("AIC_LIMIT_GAPS file growth permitted; 40 file handles opened (not FSIZE/NOFILE)");
}

fn pdf()->Vec<u8>{
    let objects=[
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources <<>> /Contents 4 0 R >>",
        "<< /Length 0 >>\nstream\n\nendstream",
        "<< /Title (Native fixture) /Author (Synthetic) >>",
    ];
    let mut file=b"%PDF-1.4\n".to_vec();let mut offsets=vec![];
    for (i,obj) in objects.iter().enumerate(){offsets.push(file.len());write!(file,"{} 0 obj\n{obj}\nendobj\n",i+1).unwrap();}
    let xref=file.len();
    write!(file,"xref\n0 {}\n0000000000 65535 f \n",objects.len()+1).unwrap();
    for at in offsets{write!(file,"{at:010} 00000 n \n").unwrap();}
    write!(file,"trailer\n<< /Size {} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n",objects.len()+1).unwrap();
    file
}
fn docx()->Vec<u8>{
    let mut zip=zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("word/document.xml",zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(br#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>native synthetic</w:t></w:r></w:p></w:body></w:document>"#).unwrap();
    zip.finish().unwrap().into_inner()
}
fn result(obs:Observed)->Value{
    assert!(obs.failure.is_none() && obs.code==0,"{obs:?}");
    let text=String::from_utf8(obs.bytes).unwrap();
    let marker=text.split("AIC_DOCUMENT_RESULT:").nth(1).unwrap_or_else(||panic!("document response marker missing: {text:?}"));
    serde_json::from_str(marker.lines().next().unwrap()).unwrap()
}
#[test]
fn native_document_worker_job_proof(){
    let root=Temp::new();
    let cases=[
        (json!({"op":"Metadata","pdf":STANDARD.encode(pdf())}),json!({"isPdf":true,"totalPages":1,"title":"Native fixture","author":"Synthetic"})),
        (json!({"op":"DocxMetadata","bytes":STANDARD.encode(docx())}),json!({"isDocx":true,"paragraphCount":1,"tableCount":0,"imageCount":0,"wordCount":2})),
    ];
    for (request,expected) in cases{
        let bytes=serde_json::to_vec(&request).unwrap();
        let obs=transfer(Child::spawn(Role::Document,&root.0).unwrap(),&bytes,Duration::from_secs(6),&||false).unwrap();
        assert_eq!(obs.sent,bytes.len());assert!(obs.peak<=256*MIB);
        println!("PASS actual document worker request={}B peak_commit={}B elapsed={}ms",bytes.len(),obs.peak,obs.elapsed_ms);
        assert_eq!(result(obs),json!({"status":"Ok","result":expected}));
    }
    let malformed=serde_json::to_vec(&json!({"op":"Metadata","pdf":STANDARD.encode(b"not a pdf")})).unwrap();
    let obs=transfer(Child::spawn(Role::Document,&root.0).unwrap(),&malformed,Duration::from_secs(6),&||false).unwrap();
    assert_eq!(result(obs)["status"],"Error");
    let input=vec![b'D';INPUT];
    let dual=transfer(Child::spawn(Role::Duplex,&root.0).unwrap(),&input,Duration::from_secs(6),&||false).unwrap();
    assert!(dual.failure.is_none()&&dual.code==0&&dual.sent==INPUT,"{dual:?}");
    assert!(String::from_utf8_lossy(&dual.bytes).contains("AIC_DUPLEX_INPUT=7340032"));
    println!("PASS actual full-duplex input {}B output {}B elapsed={}ms",dual.sent,dual.bytes.len(),dual.elapsed_ms);
    let stalled=transfer(Child::spawn(Role::Sleep,&root.0).unwrap(),&input,Duration::from_millis(150),&||false).unwrap();
    assert_eq!(stalled.failure,Some("wall time limit"));assert_eq!(stalled.code,STOP_CODE);assert!(stalled.elapsed_ms<2000);
    let began=Instant::now();
    let cancelled=transfer(Child::spawn(Role::Sleep,&root.0).unwrap(),&input,Duration::from_secs(6),&||began.elapsed()>Duration::from_millis(50)).unwrap();
    assert_eq!(cancelled.failure,Some("cancelled"));assert_eq!(cancelled.code,STOP_CODE);assert!(cancelled.elapsed_ms<2000);
    let over=transfer(Child::spawn(Role::Oversize,&root.0).unwrap(),&[],Duration::from_secs(6),&||false).unwrap();
    assert_eq!(over.failure,Some("output limit"));assert!(over.bytes.len()<=OUTPUT);
    println!("PASS wall/cancel/oversize terminated owned Job, pending I/O terminal, bounded output");
    let limits=transfer(Child::spawn(Role::Limits,&root.0).unwrap(),&[],Duration::from_secs(6),&||false).unwrap();
    assert!(limits.failure.is_none()&&limits.code==0,"{limits:?}");
    let output=String::from_utf8_lossy(&limits.bytes);
    assert!(output.contains("AIC_LIMIT_MEMORY")&&output.contains("AIC_LIMIT_CHILD")&&output.contains("AIC_LIMIT_GAPS"),"{output}");
    assert_eq!(std::fs::read(root.0.join("job-only-gap.txt")).unwrap(),b"x");
    println!("{output}");
    let cpu=transfer(Child::spawn(Role::Cpu,&root.0).unwrap(),&[],Duration::from_secs(6),&||false).unwrap();
    assert!(cpu.failure.is_none()&&cpu.code!=0&&cpu.user_100ns>25_000_000&&cpu.user_100ns<45_000_000,"{cpu:?}");
    assert!(!String::from_utf8_lossy(&cpu.bytes).contains("CPU_LIMIT_NOT_ENFORCED"));
    println!("PASS actual compound process+job CPU limit with explicit terminate action user100ns={} exit={} wall={}ms",cpu.user_100ns,cpu.code,cpu.elapsed_ms);
    println!("PASS native Job prerequisite; Windows document runtime remains disabled (FSIZE/NOFILE/address-space differences)");
}
