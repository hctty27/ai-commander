//! Synthetic Windows-only prerequisite, never used by product runtime.
//! Named pipe carries only fixed test bytes. No host data or arbitrary calls.
use super::*;
use windows_sys::Win32::{
    Foundation::{INVALID_HANDLE_VALUE, GENERIC_READ, ERROR_IO_PENDING, ERROR_IO_INCOMPLETE, ERROR_OPERATION_ABORTED, ERROR_NOT_FOUND, ERROR_PIPE_CONNECTED},
    Security::Cryptography::{BCryptGenRandom,BCRYPT_USE_SYSTEM_PREFERRED_RNG},
    Storage::FileSystem::{CreateFileW,WriteFile,FILE_FLAG_FIRST_PIPE_INSTANCE,FILE_FLAG_OVERLAPPED,OPEN_EXISTING,PIPE_ACCESS_OUTBOUND},
    System::{
        IO::{OVERLAPPED,CancelIoEx,GetOverlappedResult},
        Pipes::{CreateNamedPipeW,ConnectNamedPipe,GetNamedPipeClientProcessId,PIPE_REJECT_REMOTE_CLIENTS,PIPE_TYPE_BYTE,PIPE_READMODE_BYTE,PIPE_WAIT},
        Threading::CreateEventW,
    }
};
const INPUT_MS:u64=400;
const CHUNK:usize=1024;
const BULK:usize=512*1024;
const END_OUT:&[u8]=b"DESC_OUT_END\n";
const END_ERR:&[u8]=b"DESC_ERR_END\n";

fn last_code()->u32{io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32}
fn event()->Result<OwnedHandle>{
    let e=unsafe{CreateEventW(null(),1,0,null())};
    if e.is_null(){return Err(io::Error::last_os_error().into())}
    Ok(handle(e))
}
fn named_input()->Result<(OwnedHandle,OwnedHandle)>{
    let mut token=[0u8;16];
    expect(unsafe{BCryptGenRandom(null_mut(),token.as_mut_ptr(),token.len() as u32,BCRYPT_USE_SYSTEM_PREFERRED_RNG)}>=0,
        "system random failed")?;
    let name=wide(format!(r"\\.\pipe\aic-native-proof-{}-{}",std::process::id(),hex(&token)));
    // Private test endpoint: unpredictable first instance, reject remote
    // callers, verify client PID is this test process. Production must
    // separately review explicit security descriptor and endpoint ACL.
    let server=unsafe{CreateNamedPipeW(name.as_ptr(),
        PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED|FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT|PIPE_REJECT_REMOTE_CLIENTS,1,4096,0,0,null())};
    if server==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error().into())}
    let server=handle(server);
    let sa=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor:null_mut(),bInheritHandle:1};
    let rd=unsafe{CreateFileW(name.as_ptr(),GENERIC_READ,0,&sa,OPEN_EXISTING,0,null_mut())};
    if rd==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error().into())}
    let rd=handle(rd);
    let e=event()?;
    let mut op=OVERLAPPED::default();
    op.hEvent=raw(&e);
    let ok=unsafe{ConnectNamedPipe(raw(&server),&mut op)};
    if ok==0{
        let err=last_code();
        if err==ERROR_IO_PENDING{
            // Client is already opened by this process: this is unexpected,
            // but preserve the stack record until cancellation terminates.
            cancel_and_drain(&server,&e,&op)?;
            return Err(io::Error::other("connect unexpectedly pending").into());
        }
        expect(err==ERROR_PIPE_CONNECTED,"named pipe connect failed")?;
    }
    let mut client=0;
    api(unsafe{GetNamedPipeClientProcessId(raw(&server),&mut client)},"GetNamedPipeClientProcessId")?;
    expect(client==std::process::id(),"named pipe connected to unexpected peer")?;
    Ok((rd,server))
}
/// The operation and its backing buffer stay live until a terminal result.
/// On unexpected cancellation failure or noncompletion the *test process*
/// aborts to avoid unwinding stack memory under pending kernel I/O.
/// A production async module would retain operation ownership and mark the
/// transport unusable until completion, not abort the entire service.
fn cancel_and_drain(pipe:&OwnedHandle,e:&OwnedHandle,op:&OVERLAPPED)->Result<Option<u32>>{
    if unsafe{CancelIoEx(raw(pipe),op)}==0{
        let err=last_code();
        if err!=ERROR_NOT_FOUND{
            eprintln!("CancelIoEx failed ({err}); cannot free pending record; terminating test");
            std::process::abort();
        }
    }
    if !matches!(wait(e,CLEANUP_MS),Ok(true)){
        eprintln!("cancelled I/O failed to signal within cleanup deadline; terminating test");
        std::process::abort();
    }
    let mut n=0;
    if unsafe{GetOverlappedResult(raw(pipe),op,&mut n,0)}!=0{return Ok(Some(n))}
    let err=last_code();
    if err==ERROR_IO_INCOMPLETE{
        eprintln!("event signaled but operation incomplete; terminating test");
        std::process::abort();
    }
    expect(err==ERROR_OPERATION_ABORTED,"unexpected cancelled I/O error")?;
    Ok(None)
}
#[derive(Debug)]
struct WriteOutcome{confirmed:usize,timed_out:bool,cancelled:bool,elapsed_ms:u128}
fn write_deadline(pipe:&OwnedHandle,data:&[u8])->Result<WriteOutcome>{
    let start=Instant::now();
    let deadline=start+Duration::from_millis(INPUT_MS);
    let mut confirmed=0;
    let mut timed_out=false;
    let mut cancelled=false;
    while confirmed<data.len(){
        let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero(){timed_out=true;break;}
        let chunk=&data[confirmed..(confirmed+CHUNK).min(data.len())];
        let e=event()?;
        let mut op=OVERLAPPED::default();op.hEvent=raw(&e);
        let ok=unsafe{WriteFile(raw(pipe),chunk.as_ptr(),chunk.len() as u32,null_mut(),&mut op)};
        if ok==0 {
            let err=last_code();
            expect(err==ERROR_IO_PENDING,"overlapped WriteFile failure")?;
            let left=deadline.saturating_duration_since(Instant::now());
            match wait(&e,left.as_millis().max(1) as u32){
                Ok(true)=>{},
                Ok(false)=>{
                    timed_out=true;
                    // Timeout can race a successful write. Only successful
                    // terminal completions contribute to confirmed bytes.
                    // On cancellation an unknown partial side effect remains.
                    match cancel_and_drain(pipe,&e,&op)?{
                        Some(n)=>confirmed+=n as usize,
                        None=>cancelled=true,
                    }
                    break;
                }
                Err(err)=>{
                    cancel_and_drain(pipe,&e,&op)?;
                    return Err(err);
                }
            }
        }
        let mut n=0;
        if unsafe{GetOverlappedResult(raw(pipe),&op,&mut n,0)}==0 {
            if last_code()==ERROR_IO_INCOMPLETE{
                cancel_and_drain(pipe,&e,&op)?;
            }
            return Err(io::Error::other("write did not complete successfully").into());
        }
        expect(n>0 && n as usize<=chunk.len(),"invalid write completion count")?;
        confirmed+=n as usize;
    }
    Ok(WriteOutcome{confirmed,timed_out,cancelled,elapsed_ms:start.elapsed().as_millis()})
}

pub(super) fn bulk_role(role:&str)->Result<()>{
    // Markers follow separate sequential writer stages; no cross-writer
    // order is assumed. Root and descendant write exactly 512KiB per stream.
    let (a,b,out_end,err_end)=if role=="--bulk-root"{
        (b'R',b'r',b"ROOT_OUT_END\n".as_slice(),b"ROOT_ERR_END\n".as_slice())
    }else{(b'D',b'd',END_OUT,END_ERR)};
    {
        let mut out=io::stdout().lock();out.write_all(&vec![a;BULK])?;out.write_all(out_end)?;out.flush()?;
        let mut err=io::stderr().lock();err.write_all(&vec![b;BULK])?;err.write_all(err_end)?;err.flush()?;
    }
    if role=="--bulk-root"{
        let _desc=Command::new(std::env::current_exe()?).arg("--bulk-descendant").spawn()?;
    }
    // Both processes deliberately retain handles but never read stdin.
    thread::sleep(Duration::from_secs(20));Ok(())
}

pub(super) fn proof(root:&Path,exe:&Path)->Result<()>{
    let (rd,wr)=named_input()?;
    let command=format!("{} --bulk-root",path_prefix(exe));
    let mut p=OwnedProcess::spawn_inner(exe,&command,root,Some((rd,wr)))?;
    let mut c=Capture::default();
    let start=Instant::now();let deadline=start+Duration::from_millis(READY_MS);
    while !c.raw[0].ends_with(END_OUT)||!c.raw[1].ends_with(END_ERR){c.pump(&p,deadline)?;}
    expect(c.total[0]==2*BULK+b"ROOT_OUT_END\n".len()+END_OUT.len() &&
        c.total[1]==2*BULK+b"ROOT_ERR_END\n".len()+END_ERR.len(),"bulk output lost/duplicated")?;
    expect(c.raw[0].len()==LIMIT && c.raw[1].len()==LIMIT,"bounded tails wrong")?;
    expect(c.raw[0][..LIMIT-END_OUT.len()].iter().all(|b|*b==b'D')
        && c.raw[1][..LIMIT-END_ERR.len()].iter().all(|b|*b==b'd'),"retained tails corrupted")?;
    expect(active(p.job.as_ref().unwrap())?>=2,"bulk descendant not owned")?;
    let pipe=p.overlapped.as_ref().unwrap();
    let data=vec![b'X';65536];
    let first=write_deadline(pipe,&data)?;
    println!("BLOCKED_STDIN first={first:?}, requested={}",data.len());
    expect(first.timed_out && first.cancelled && first.confirmed>0 && first.confirmed<data.len(),
           "no real partial-write timeout/cancellation")?;
    expect(first.elapsed_ms>=350 && first.elapsed_ms<1200,"write timeout outside bounded window")?;
    // Reuse *only after* terminal cancellation above, fresh event and
    // OVERLAPPED. The full pipe remains blocked, so it must time out too.
    let second=write_deadline(pipe,&data[..CHUNK])?;
    println!("BLOCKED_STDIN second={second:?}");
    expect(second.timed_out && second.cancelled && second.confirmed==0 &&
           second.elapsed_ms>=350 && second.elapsed_ms<1200,"second operation did not cancel cleanly")?;
    expect(!wait(&p.process,0)?,"blocked writer killed root unexpectedly")?;
    let begin=Instant::now();
    // Simulated transport disconnect, product policy owns this Job only.
    p.terminate()?;
    drop(p.overlapped.take());
    c.finish(&p)?;
    expect(c.raw[0].ends_with(END_OUT)&&c.raw[1].ends_with(END_ERR),"bulk tail corrupted after EOF")?;
    println!("PASS bounded bulk output totals={:?}, retained={:?}, EOF={:?}, disconnect cleanup={}ms",
        c.total,[c.raw[0].len(),c.raw[1].len()],c.eof,begin.elapsed().as_millis());
    Ok(())
}
