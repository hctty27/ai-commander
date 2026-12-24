//! Native PowerShell parser transport experiment, not authorization.
//! Uses the exact frozen original helper script as a parser-only fixture.
//! Candidate strings are only JSON data passed to Parser::ParseInput.
use serde_json::Value;

fn reference()->Value{
    let v:Value=serde_json::from_str(include_str!("../../fixtures/upstream_windows_command_decisions.json")).unwrap();
    assert_eq!(v["platform"],"win32");
    assert_eq!(v["upstream"],"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4");
    v
}
fn base64(bytes:&[u8])->String{
    const ABC:&[u8]=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out=String::new();
    for chunk in bytes.chunks(3){
        let a=chunk[0] as usize;let b=chunk.get(1).copied().unwrap_or(0) as usize;let c=chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(ABC[a>>2] as char);
        out.push(ABC[((a&3)<<4)|(b>>4)] as char);
        out.push(if chunk.len()>1{ABC[((b&15)<<2)|(c>>6)] as char}else{'='});
        out.push(if chunk.len()>2{ABC[c&63] as char}else{'='});
    }
    out
}
fn args(shell:&str,fixture:&Value)->Vec<String>{
    let script=fixture["nativeHelper"]["script"].as_str().unwrap();
    let bytes:Vec<u8>=script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut args=vec![];
    if shell=="pwsh.exe"{args.push("-Login".into());}
    args.push("-EncodedCommand".into());
    args.push(base64(&bytes));
    args
}
#[test]
fn original_native_helper_encoding_and_launch_args_exact(){
    let fixture=reference();
    // Both exact original launch modes are preserved, independently of
    // whether this test binary runs on Windows or Linux.
    for shell in ["powershell.exe","pwsh.exe"]{
        assert_eq!(serde_json::json!(args(shell,&fixture)),fixture["nativeHelper"]["args"][shell]);
    }
}
#[cfg(windows)]
mod native {
    use super::*;
    use serde_json::json;
    use std::{
        collections::HashMap,fs,
        io::{Read,Write},
        path::PathBuf,
        process::{Command,Stdio},
        thread,time::{Duration,Instant,SystemTime,UNIX_EPOCH},
    };

    // Only installed native executables from the isolated CI runner's launch
    // PATH may parse fixtures; never use a shell path given by candidate text.
    fn native_path(shell:&str)->PathBuf{
        assert!(matches!(shell,"powershell.exe"|"pwsh.exe"));
        let path=std::env::var_os("PATH").expect("launch PATH");
        std::env::split_paths(&path).map(|dir|dir.join(shell)).find(|file|file.is_file())
            .expect("native parser unavailable").canonicalize().expect("resolve native parser")
    }
    fn run_reader(shell:&str,rows:&[&Value],fixture:&Value,home:&PathBuf)->HashMap<usize,Value>{
        let token="aic-frozen-native-parser-reference-synthetic";
        let executable=native_path(shell);
        let mut child=Command::new(executable).args(args(shell,fixture))
            .env("HOME",home).env("USERPROFILE",home)
            .env("PSModuleAnalysisCachePath","NUL")
            .env("PATHEXT",fixture["repairedPathext"].as_str().unwrap())
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
            .spawn().expect("native parser start");
        let mut input=child.stdin.take().unwrap();
        let mut stdout=child.stdout.take().unwrap();
        let mut stderr=child.stderr.take().unwrap();
        let requests=rows.iter().enumerate().map(|(id,row)|json!({"id":id+1,"token":token,"command":row["command"]}).to_string()+"\n").collect::<String>();
        let writer=thread::spawn(move||input.write_all(requests.as_bytes()));
        let out=thread::spawn(move||{let mut data=vec![];stdout.read_to_end(&mut data).unwrap();data});
        let err=thread::spawn(move||{let mut data=vec![];stderr.read_to_end(&mut data).unwrap();data});
        let deadline=Instant::now()+Duration::from_secs(45);
        let status=loop{
            if let Some(status)=child.try_wait().expect("native helper state"){break status;}
            if Instant::now()>deadline{let _=child.kill();let _=child.wait();panic!("native parser timed out")}
            thread::sleep(Duration::from_millis(25));
        };
        writer.join().unwrap().expect("native helper request write");
        let out=out.join().unwrap();let err=err.join().unwrap();
        assert!(status.success(),"native helper error: {}",String::from_utf8_lossy(&err));
        let mut answers=HashMap::new();
        for line in String::from_utf8_lossy(&out).lines(){
            let Ok(answer)=serde_json::from_str::<Value>(line.trim()) else{continue;};
            if answer["token"]!=token{continue;}
            if let Some(error)=answer["error"].as_str(){panic!("native parse error: {error}");}
            let id=answer["id"].as_u64().expect("request id") as usize;
            let reading=if answer.get("parseError").is_some(){
                json!({"commands":[],"functions":[],"parseError":answer["parseError"]})
            }else{
                // The original host applies withStopParsing for --% words;
                // none of the 52 native fixtures use this separate adaptation.
                assert!(answer["commands"].as_array().unwrap().iter().all(|c|!c["written"].as_array().unwrap().iter().any(|w|w=="--%")));
                json!({"commands":answer["commands"],"functions":answer["functions"]})
            };
            assert!(answers.insert(id,reading).is_none(),"duplicate native response");
        }
        answers
    }
    #[test]
    fn original_native_powershell_raw_vectors_via_rust_host(){
        let fixture=reference();
        let home=std::env::temp_dir().join(format!("aic-ps-parser-{}-{}",std::process::id(),SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir(&home).unwrap();
        let result=std::panic::catch_unwind(||{
            let mut count=0;
            for shell in ["powershell.exe","pwsh.exe"]{
                let rows=fixture["results"].as_array().unwrap().iter().filter(|r|r["shell"]==shell).collect::<Vec<_>>();
                let answers=run_reader(shell,&rows,&fixture,&home);
                assert_eq!(answers.len(),26,"native parser must actually answer every request");
                for (i,row) in rows.iter().enumerate(){
                    let reading=answers.get(&(i+1)).unwrap();
                    assert_eq!(reading,&row["reading"],"native raw PowerShell vector {}",row["id"]);
                    let blocked=row["blocked"].as_array().unwrap().iter().map(|v|v.as_str().unwrap()).collect::<Vec<_>>();
                    let reviewed=row["reviewed"].as_array().unwrap().iter().map(|v|v.as_str().unwrap()).collect::<Vec<_>>();
                    let mut read_child=|child_shell:&str,text:&str| -> Option<Value> {
                        let request=json!({"command":text});
                        // Same fixed native parser helper; child text stays
                        // JSON data passed to ParseInput, never executed.
                        let answer=run_reader(child_shell,&[&request],&fixture,&home);
                        answer.get(&1).cloned()
                    };
                    let decision=crate::powershell_decisions::check_ps(reading,&blocked,&reviewed,shell,&mut read_child,0);
                    assert_eq!(decision.as_ref(),Some(&row["decision"]),"native PowerShell decision {}",row["id"]);
                    count+=1;
                }
            }
            assert_eq!(count,52);
            eprintln!("Native Windows PowerShell host: {count} exact raw AST and ordered decision diagnostics");
        });
        let _=fs::remove_dir_all(home);
        if let Err(error)=result{std::panic::resume_unwind(error);}
    }
}
