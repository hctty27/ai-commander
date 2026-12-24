//! Native Windows test-only proof. No daemon, no network, no arbitrary commands
//! or PID lookups. Job ownership is process lifecycle containment, not a sandbox.
use std::{
    collections::BTreeMap,
    ffi::{OsStr, c_void},
    fs::{File, create_dir, remove_dir_all},
    io::{self, BufRead, Read, Write},
    mem::{size_of, size_of_val},
    os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::{Path, PathBuf},
    process::{Command, Child},
    ptr::{null, null_mut},
    sync::mpsc::{self, Receiver, SyncSender},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{HANDLE,HANDLE_FLAG_INHERIT,SetHandleInformation,WAIT_OBJECT_0,WAIT_TIMEOUT},
    Security::SECURITY_ATTRIBUTES,
    System::{
        JobObjects::{
            AssignProcessToJobObject,CreateJobObjectW,SetInformationJobObject,
            TerminateJobObject,QueryInformationJobObject,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,JobObjectBasicAccountingInformation,
            JobObjectExtendedLimitInformation,
        },
        Pipes::CreatePipe,
        Threading::{
            CREATE_NO_WINDOW,CREATE_SUSPENDED,CREATE_UNICODE_ENVIRONMENT,
            EXTENDED_STARTUPINFO_PRESENT,STARTF_USESTDHANDLES,
            CreateProcessW,DeleteProcThreadAttributeList,InitializeProcThreadAttributeList,
            UpdateProcThreadAttribute,LPPROC_THREAD_ATTRIBUTE_LIST,PROCESS_INFORMATION,
            STARTUPINFOEXW,ResumeThread,TerminateProcess,WaitForSingleObject,GetExitCodeProcess,
        },
    },
};
mod bounded_pipe;
type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
const CLEANUP_MS:u32=2000;
const READY_MS:u64=5000;
const LIMIT:usize=64*1024;
// Win32 SDK macro ProcThreadAttributeValue(2,FALSE,TRUE,FALSE).
const HANDLE_LIST:usize=0x0002_0002;

fn expect(ok:bool,msg:&str)->Result<()> {
    if ok {Ok(())} else {Err(io::Error::other(msg).into())}
}
fn api(ok:i32,name:&str)->Result<()> {
    if ok!=0 { Ok(()) } else { Err(io::Error::other(format!("{name}: {}",io::Error::last_os_error())).into()) }
}
fn wide(s:impl AsRef<OsStr>)->Vec<u16> {s.as_ref().encode_wide().chain(Some(0)).collect()}
fn handle(h:HANDLE)->OwnedHandle {
    assert!(!h.is_null());
    // Only called on newly returned owned Win32 handles.
    unsafe {OwnedHandle::from_raw_handle(h)}
}
fn raw(h:&OwnedHandle)->HANDLE {h.as_raw_handle()}
fn pipe()->Result<(OwnedHandle,OwnedHandle)> {
    let mut rd:HANDLE=null_mut();let mut wr:HANDLE=null_mut();
    let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:null_mut(),bInheritHandle:1};
    api(unsafe{CreatePipe(&mut rd,&mut wr,&sa,4096)},"CreatePipe")?;
    Ok((handle(rd),handle(wr)))
}
fn parent_only(h:&OwnedHandle)->Result<()> {
    api(unsafe{SetHandleInformation(raw(h),HANDLE_FLAG_INHERIT,0)},"SetHandleInformation")
}
fn job()->Result<OwnedHandle> {
    let h=unsafe{CreateJobObjectW(null(),null())};
    if h.is_null(){return Err(io::Error::last_os_error().into())}
    let h=handle(h);
    let mut limits=JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    api(unsafe{SetInformationJobObject(raw(&h),JobObjectExtendedLimitInformation,
        (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),size_of_val(&limits) as u32)},
        "SetInformationJobObject kill-on-close")?;
    Ok(h)
}
fn active(job:&OwnedHandle)->Result<u32> {
    let mut info=JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
    api(unsafe{QueryInformationJobObject(raw(job),JobObjectBasicAccountingInformation,
        (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),size_of_val(&info) as u32,null_mut())},
        "QueryInformationJobObject")?;
    Ok(info.ActiveProcesses)
}
fn wait_job_empty(job:&OwnedHandle,ms:u32)->Result<bool>{
    let deadline=Instant::now()+Duration::from_millis(ms as u64);
    loop{
        if active(job)?==0{return Ok(true);}
        let remaining=deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero(){return Ok(false);}
        thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}
fn wait(h:&OwnedHandle,ms:u32)->Result<bool> {
    match unsafe{WaitForSingleObject(raw(h),ms)} {
        WAIT_OBJECT_0=>Ok(true),WAIT_TIMEOUT=>Ok(false),
        _=>Err(io::Error::last_os_error().into())
    }
}
fn exit_code(h:&OwnedHandle)->Result<u32>{
    let mut code=0u32;
    api(unsafe{GetExitCodeProcess(raw(h),&mut code)},"GetExitCodeProcess on owned handle")?;
    Ok(code)
}
struct AttributeList { _storage:Vec<usize>, ptr:LPPROC_THREAD_ATTRIBUTE_LIST }
impl AttributeList {
    fn new(handles:&[HANDLE])->Result<Self> {
        let mut bytes=0usize;
        // The documented sizing call intentionally fails with a size.
        unsafe{InitializeProcThreadAttributeList(null_mut(),1,0,&mut bytes)};
        expect(bytes>0 && bytes<65536,"unexpected attribute list allocation")?;
        let mut storage=vec![0usize;bytes.div_ceil(size_of::<usize>())];
        let ptr=storage.as_mut_ptr().cast();
        api(unsafe{InitializeProcThreadAttributeList(ptr,1,0,&mut bytes)},"InitializeProcThreadAttributeList")?;
        let a=Self{_storage:storage,ptr};
        api(unsafe{UpdateProcThreadAttribute(a.ptr,0,HANDLE_LIST,
             handles.as_ptr().cast_mut().cast::<c_void>(),size_of_val(handles),null_mut(),null_mut())},
             "UpdateProcThreadAttribute explicit std handles")?;
        Ok(a)
    }
}
impl Drop for AttributeList {
    fn drop(&mut self){unsafe{DeleteProcThreadAttributeList(self.ptr)}}
}
fn clean_env(root:&Path)->BTreeMap<String,String>{
    let sys=std::env::var("SystemRoot").expect("SystemRoot");
    let drive=Path::new(&sys).components().next().unwrap().as_os_str().to_string_lossy().to_string();
    let sys32=format!("{sys}\\System32");
    let home=root.to_string_lossy().to_string();
    BTreeMap::from([
        ("APPDATA".into(),home.clone()),("COMSPEC".into(),format!("{sys32}\\cmd.exe")),
        ("HOME".into(),home.clone()),("LOCALAPPDATA".into(),home.clone()),
        ("PATH".into(),sys32),("PATHEXT".into(),".COM;.EXE;.BAT;.CMD".into()),
        ("PROGRAMDATA".into(),home.clone()),("SYSTEMDRIVE".into(),drive),
        ("SYSTEMROOT".into(),sys.clone()),("TEMP".into(),home.clone()),("TMP".into(),home.clone()),
        ("USERPROFILE".into(),home),("WINDIR".into(),sys),
    ])
}
fn env_block(root:&Path)->Vec<u16>{
    let mut v=Vec::new();
    for (k,val) in clean_env(root){v.extend(wide(format!("{k}={val}")));}
    v.push(0);v
}
fn path_prefix(exe:&Path)->String{
    let s=exe.to_string_lossy();
    assert!(!s.contains('"'));format!("\"{s}\"")
}
struct OwnedProcess {
    job:Option<OwnedHandle>,process:OwnedHandle,stdin:Option<File>,overlapped:Option<OwnedHandle>,rx:Receiver<Event>,
}
enum Event { Data(usize,Vec<u8>),Eof(usize),Failure(String) }
fn reader(h:OwnedHandle,stream:usize,tx:SyncSender<Event>){reader_inner(h,stream,tx,false)}
fn reader_inner(h:OwnedHandle,stream:usize,tx:SyncSender<Event>,bulk:bool){
    thread::spawn(move||{
        let mut file=File::from(h);
        let mut total=0;
        let mut bytes=[0u8;4096]; // original fixture deliberately splits UTF-8
        let count=if bulk{4096}else{3};
        loop{
            match file.read(&mut bytes[..count]){
                Ok(0)=>{let _=tx.send(Event::Eof(stream));break;}
                Ok(n)=>{
                    total+=n;
                    if !bulk && total>LIMIT{let _=tx.send(Event::Failure("output cap exceeded".into()));break;}
                    if tx.send(Event::Data(stream,bytes[..n].to_vec())).is_err(){break;}
                }
                Err(e) if e.raw_os_error()==Some(109)=>{let _=tx.send(Event::Eof(stream));break;}
                Err(e)=>{let _=tx.send(Event::Failure(e.to_string()));break;}
            }
        }
    });
}
impl OwnedProcess{
    fn spawn(exe:&Path,command_line:&str,root:&Path)->Result<Self>{Self::spawn_inner(exe,command_line,root,None)}
    fn spawn_inner(exe:&Path,command_line:&str,root:&Path,custom_stdin:Option<(OwnedHandle,OwnedHandle)>)->Result<Self>{
        // Public prototype is never exposed as a shell/command interface.
        let job=job()?;
        let bulk=custom_stdin.is_some();
        let (stdin_rd,stdin_wr)=match custom_stdin{Some(p)=>p,None=>pipe()?};
        let (stdout_rd,stdout_wr)=pipe()?;
        let (stderr_rd,stderr_wr)=pipe()?;
        parent_only(&stdin_wr)?;parent_only(&stdout_rd)?;parent_only(&stderr_rd)?;
        let handles=[raw(&stdin_rd),raw(&stdout_wr),raw(&stderr_wr)];
        let attrs=AttributeList::new(&handles)?;
        let mut startup=STARTUPINFOEXW::default();
        startup.StartupInfo.cb=size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput=handles[0];
        startup.StartupInfo.hStdOutput=handles[1];
        startup.StartupInfo.hStdError=handles[2];
        startup.lpAttributeList=attrs.ptr;
        let mut info=PROCESS_INFORMATION::default();
        let exe=wide(exe);let mut args=wide(command_line);let env=env_block(root);let cwd=wide(root);
        let flags=CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT;
        api(unsafe{CreateProcessW(exe.as_ptr(),args.as_mut_ptr(),null(),null(),1,flags,
            env.as_ptr().cast(),cwd.as_ptr(),&startup.StartupInfo,&mut info)},"CreateProcessW suspended")?;
        let process=handle(info.hProcess);
        let primary=handle(info.hThread);
        // There is no instruction window in which this owned process can
        // create children before it is contained. Fail closed if assignment
        // (including nesting under the runner's job) fails.
        let assign=unsafe{AssignProcessToJobObject(raw(&job),raw(&process))};
        if assign==0 {
            let err=io::Error::last_os_error();
            unsafe{TerminateProcess(raw(&process),0xA1C)};
            let _=wait(&process,CLEANUP_MS);
            return Err(io::Error::other(format!("AssignProcessToJobObject failed closed: {err}")).into());
        }
        let old=unsafe{ResumeThread(raw(&primary))};
        if old==u32::MAX || old!=1 {
            // Job drop kills only the just-assigned tree.
            drop(job);let _=wait(&process,CLEANUP_MS);
            return Err(io::Error::other("ResumeThread did not release exactly one suspension").into());
        }
        drop(primary);drop(attrs);drop(stdin_rd);drop(stdout_wr);drop(stderr_wr);
        let (tx,rx)=mpsc::sync_channel(32);
        reader_inner(stdout_rd,0,tx.clone(),bulk);reader_inner(stderr_rd,1,tx,bulk);
        let (stdin,overlapped)=if bulk{(None,Some(stdin_wr))}else{(Some(File::from(stdin_wr)),None)};
        Ok(Self{job:Some(job),process,stdin,overlapped,rx})
    }
    fn send(&mut self,bytes:&[u8])->Result<()>{
        // The only fixture input is a tiny fixed line; no arbitrary input.
        self.stdin.as_mut().unwrap().write_all(bytes)?;
        self.stdin.as_mut().unwrap().flush()?;Ok(())
    }
    fn terminate(&mut self)->Result<()>{
        let j=self.job.as_ref().unwrap();
        api(unsafe{TerminateJobObject(raw(j),0xA1C)},"TerminateJobObject owned tree")?;
        expect(wait(&self.process,CLEANUP_MS)?,"owned process cleanup deadline")?;
        let deadline=Instant::now()+Duration::from_millis(CLEANUP_MS as u64);
        loop{
            if active(j)?==0 {break;}
            expect(Instant::now()<deadline,"job active process cleanup deadline")?;
            thread::sleep(Duration::from_millis(10));
        }
        expect(exit_code(&self.process)?==0xA1C,"explicit owned process exit code mismatch")?;
        println!("PASS explicit Job termination: active processes = 0, owned root exit=0xA1C");
        drop(self.stdin.take());Ok(())
    }
    fn close_job(&mut self)->Result<()>{
        drop(self.job.take()); // kill-on-close, no leaked Job handles
        expect(wait(&self.process,CLEANUP_MS)?,"kill-on-close process deadline")?;
        println!("PASS kill-on-close owned root exit={:#x}",exit_code(&self.process)?);
        drop(self.stdin.take());Ok(())
    }
}
#[derive(Default)]
struct Capture{raw:[Vec<u8>;2],eof:[bool;2],total:[usize;2]}
impl Capture{
    fn pump(&mut self,p:&OwnedProcess,deadline:Instant)->Result<()>{
        let time=deadline.saturating_duration_since(Instant::now());
        match p.rx.recv_timeout(time)?{
            Event::Data(stream,b)=>{
                self.total[stream]+=b.len();
                let tail=&mut self.raw[stream];
                let evict=(tail.len()+b.len()).saturating_sub(LIMIT);
                if evict>0{tail.drain(..evict);}
                tail.extend(b);
            },
            Event::Eof(stream)=>self.eof[stream]=true,
            Event::Failure(e)=>return Err(io::Error::other(e).into()),
        }Ok(())
    }
    fn until(&mut self,p:&OwnedProcess,needle:&[u8])->Result<()>{
        let deadline=Instant::now()+Duration::from_millis(READY_MS);
        while !self.raw[0].windows(needle.len()).any(|x|x==needle){
            self.pump(p,deadline)?;
        }Ok(())
    }
    fn finish(&mut self,p:&OwnedProcess)->Result<()>{
        let deadline=Instant::now()+Duration::from_millis(CLEANUP_MS as u64);
        while !self.eof.iter().all(|v|*v){self.pump(p,deadline)?;}
        Ok(())
    }
}
struct Sentinel(Child);
impl Drop for Sentinel{
    fn drop(&mut self){
        // Never signal a PID supplied by a caller; this is our exact Child.
        let _=self.0.kill();
        let deadline=Instant::now()+Duration::from_millis(CLEANUP_MS as u64);
        while Instant::now()<deadline{
            if matches!(self.0.try_wait(),Ok(Some(_))){break;}
            thread::sleep(Duration::from_millis(10));
        }
    }
}
fn role(role:&str)->Result<()>{
    match role{
        "--fixture-child"=>{
            let exe=std::env::current_exe()?;
            let mut out=io::stdout().lock();
            let data="UTF8_你好🌍\n".as_bytes();
            // Complete this deliberately separated UTF-8 write before another
            // writer shares the pipe, otherwise ordinary concurrent byte
            // interleaving can break a contiguous-marker test.
            for chunk in data.chunks(2){out.write_all(chunk)?;out.flush()?;thread::sleep(Duration::from_millis(8));}
            drop(out);
            // A real descendant inherits stdout/stderr; if it survives,
            // parent will not observe EOF after killing the root.
            let _descendant=Command::new(exe).arg("--descendant").spawn()?;
            let mut out=io::stdout().lock();
            out.write_all(b"CHILD_READY\n")?;out.flush()?;
            let mut err=io::stderr().lock();
            err.write_all("ERR_世界\n".as_bytes())?;err.flush()?;
            let mut line=String::new();io::stdin().lock().read_line(&mut line)?;
            expect(line=="ping\n","unexpected fixture stdin")?;
            out.write_all(b"ACK_ping\n")?;out.flush()?;
            thread::sleep(Duration::from_secs(20));Ok(())
        }
        "--descendant"=>{
            println!("DESCENDANT_READY");thread::sleep(Duration::from_secs(20));Ok(())
        }
        "--bulk-root"|"--bulk-descendant"=>bounded_pipe::bulk_role(role),
        "--sentinel"=>{thread::sleep(Duration::from_secs(60));Ok(())}
        _=>Err(io::Error::other("unsupported fixture role").into())
    }
}
fn fixture(root:&Path,exe:&Path,close_only:bool)->Result<()>{
    // An unrelated inheritable pipe must not leak to the new child.
    let (decoy_rd,decoy_wr)=pipe()?;parent_only(&decoy_rd)?;
    let command=format!("{} --fixture-child",path_prefix(exe));
    let mut p=OwnedProcess::spawn(exe,&command,root)?;
    drop(decoy_wr);
    let (tx,rx)=mpsc::sync_channel(32);reader(decoy_rd,0,tx);
    expect(matches!(rx.recv_timeout(Duration::from_millis(CLEANUP_MS as u64))?,Event::Eof(0)),
           "inheritable decoy pipe leaked into child")?;
    let mut c=Capture::default();
    c.until(&p,b"CHILD_READY\n")?;c.until(&p,b"DESCENDANT_READY")?;
    let n=active(p.job.as_ref().unwrap())?;
    expect(n>=2,"job did not include descendant")?;
    println!("PASS suspended-before-job + whitelist: active processes {n}, decoy EOF while tree live");
    p.send(b"ping\n")?;c.until(&p,b"ACK_ping\n")?;
    expect(!wait(&p.process,10)?,"bounded status wait unexpectedly ended")?;
    let now=Instant::now();
    if close_only{p.close_job()?;}else{p.terminate()?;}
    c.finish(&p)?;
    println!("FIXTURE stdout_hex={} stderr_hex={}",hex(&c.raw[0]),hex(&c.raw[1]));
    let out=String::from_utf8(c.raw[0].clone())?;
    let err=String::from_utf8(c.raw[1].clone())?;
    println!("FIXTURE decoded stdout={out:?} stderr={err:?}");
    expect(out.contains("UTF8_你好🌍\n") && err.contains("ERR_世界\n") && out.contains("ACK_ping\n"),
           "UTF-8, stderr or stdin fixture corrupted")?;
    println!("PASS {}: root and descendant pipe EOF, UTF-8 split bytes, stdin/stderr, cleanup {}ms",
             if close_only{"kill-on-close"}else{"explicit cleanup"},now.elapsed().as_millis());
    Ok(())
}
fn hex(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect()}
fn fixed_shell(root:&Path,exe:&Path,args:&str,marker:&str,strict_utf8:bool)->Result<()>{
    let command=format!("{} {args}",path_prefix(exe));
    let mut p=OwnedProcess::spawn(exe,&command,root)?;
    drop(p.stdin.take());
    let mut c=Capture::default();
    expect(wait(&p.process,READY_MS as u32)?,"shell fixture process deadline")?;
    c.finish(&p)?;
    let decoded=String::from_utf8_lossy(&c.raw[0]);
    let code=exit_code(&p.process)?;
    let job=p.job.as_ref().unwrap();
    let initial=active(job)?;
    println!("SHELL {:?}: root_exit={code} active_after_root_and_eof={initial} stdout_hex={} decoded={decoded:?} stderr_hex={}",
             exe.file_name().unwrap(),hex(&c.raw[0]),hex(&c.raw[1]));
    // A signaled root handle plus EOF does not imply the entire Job has
    // drained. Give the owned helper/descendant processes a bounded grace
    // period; if they remain, clean up only this Job and report that forced
    // cleanup as an unexpected natural-exit result (not a pass).
    let started=Instant::now();
    if !wait_job_empty(job,CLEANUP_MS)? {
        let remaining=active(job)?;
        api(unsafe{TerminateJobObject(raw(job),0xA1C)},"TerminateJobObject lingering shell tree")?;
        expect(wait_job_empty(job,CLEANUP_MS)?,"owned shell Job failed to drain after termination")?;
        return Err(io::Error::other(format!("shell root exited but {remaining} Job processes remained after grace; forced owned-tree cleanup confirmed")).into());
    }
    println!("PASS shell Job naturally drained in {}ms after root/EOF",started.elapsed().as_millis());
    expect(code==0,"shell fixture nonzero exit")?;
    expect(decoded.contains(marker),"shell fixture marker absent")?;
    if strict_utf8{expect(std::str::from_utf8(&c.raw[0]).is_ok() && decoded.contains("你好"),"UTF8 shell fixture failed")?;}
    Ok(())
}
fn main()->Result<()>{
    if let Some(r)=std::env::args().nth(1){return role(&r)}
    let root=std::env::temp_dir().join(format!("aic-win-owned-proof-{}",std::process::id()));
    create_dir(&root)?;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=remove_dir_all(&self.0);}}
    let cleanup=Cleanup(root);
    let exe=std::env::current_exe()?;
    let child=Command::new(&exe).arg("--sentinel").env_clear().envs(clean_env(&cleanup.0)).spawn()?;
    let mut sentinel=Sentinel(child);
    fixture(&cleanup.0,&exe,false)?;
    expect(sentinel.0.try_wait()?.is_none(),"unowned-to-job sentinel was terminated")?;
    fixture(&cleanup.0,&exe,true)?;
    expect(sentinel.0.try_wait()?.is_none(),"sentinel was terminated by job close")?;
    println!("PASS separate sentinel untouched by both Job cleanup methods");
    let system=PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    fixed_shell(&cleanup.0,&system.join("cmd.exe"),"/c echo AIC_CMD_你好","AIC_CMD_",false)?;
    fixed_shell(&cleanup.0,&system.join("WindowsPowerShell/v1.0/powershell.exe"),
        "-Command \"[Console]::WriteLine('AIC_PS_DEFAULT_你好')\"",
        "AIC_PS_DEFAULT_",false)?;
    fixed_shell(&cleanup.0,&system.join("WindowsPowerShell/v1.0/powershell.exe"),
        "-Command \"$b=[Text.Encoding]::UTF8.GetBytes('AIC_PS_UTF8_你好'+[Environment]::NewLine); [Console]::OpenStandardOutput().Write($b,0,$b.Length)\"",
        "AIC_PS_UTF8_",true)?;
    expect(sentinel.0.try_wait()?.is_none(),"sentinel terminated during shell fixtures")?;
    bounded_pipe::proof(&cleanup.0,&exe)?;
    expect(sentinel.0.try_wait()?.is_none(),"sentinel terminated during bounded bulk disconnect")?;
    println!("PASS sentinel untouched by bulk disconnect");
    println!("PASS native Windows owned process proof complete");
    Ok(())
}
