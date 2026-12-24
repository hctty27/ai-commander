//! Bounded native PowerShell decision diagnostics, not authorization.
//! Unsupported wrapper kinds return None, never an allow.
use serde_json::{Value,json};
use crate::powershell_host_options::{shell_run,same_shell};

fn normalized(name:&str)->String{
    let name=name.trim_end_matches(['\\','/']).rsplit(['\\','/']).next().unwrap_or(name).to_lowercase();
    [".com",".exe",".bat",".cmd",".vbs",".vbe",".js",".jse",".wsf",".wsh",".msc"].iter()
        .find_map(|ext|name.strip_suffix(ext).filter(|n|!n.is_empty()).map(str::to_owned)).unwrap_or(name)
}
fn own_call(cmd:&Value,functions:&[Value])->bool{
    let Some(typed)=cmd["words"][0].as_str()else{return false;};
    if typed.contains(['\\','/']){return false;}
    functions.iter().any(|f|f["name"].as_str().is_some_and(|n|n.eq_ignore_ascii_case(typed))&&cmd["start"].as_u64().unwrap()>=f["end"].as_u64().unwrap())
}
pub(crate) fn check_ps<F>(reading:&Value,blocked:&[&str],reviewed:&[&str],shell:&str,read_child:&mut F,depth:usize)->Option<Value>
where F: FnMut(&str,&str)->Option<Value>{
    if depth>64{return None;}
    if reading.get("parseError").is_some(){return Some(json!({"verdict":"allowed"}));}
    let mut running=vec![];
    let functions=reading["functions"].as_array()?;
    for cmd in reading["commands"].as_array()?{
        if own_call(cmd,functions){continue;}
        running.push(cmd.clone());
        if normalized(cmd["name"].as_str()?)=="start-process"{
            if cmd.get("argumentError").is_some(){return None;}
            // Start-Process accepts its native resolved FilePath as a program;
            // arguments are not interpreted as command text by this wrapper.
            for file in cmd["filePaths"].as_array()?{
                let word=&file["word"];let written=&file["written"];
                running.push(json!({"name":word.as_str().or_else(||written.as_str())?,"nameAtRunTime":word.is_null(),
                    "words":[word],"written":[written],"wordTexts":[word.as_str().or_else(||written.as_str())?],"start":cmd["start"]}));
            }
        }
    }
    for f in &running{
        if f["nameAtRunTime"]==true{continue;}
        let exe=normalized(f["name"].as_str()?);
        if let Some(rule)=blocked.iter().find(|r|!reviewed.contains(r)&&normalized(r)==exe){
            return Some(json!({"verdict":"blocked","name":rule,"detectedExecutable":exe,"reader":"powershell"}));
        }
    }
    let mut unseen=vec![];
    let mut failure=None;
    for f in &running{
        let name=f["name"].as_str()?;let exe=normalized(name);
        if f["nameAtRunTime"]==true{unseen.push(json!({"what":name,"inFile":false}));continue;}
        if f.get("argumentError").is_some(){return None;}
        if name.to_ascii_lowercase().ends_with(".ps1"){
            unseen.push(json!({"what":name,"inFile":true}));continue;
        }
        // This experiment is scoped to native PS modes verified by the
        // frozen corpus. Generic cross-shell wrappers need the complete
        // port, so they remain unsupported instead of appearing allowed.
        if !["write-output","get-command","foreach-object","start-process","invoke-expression","powershell","pwsh","cmd","net","sc"].contains(&exe.as_str()){return None;}
        let same=same_shell(f)?;
        let nested=if matches!(exe.as_str(),"powershell"|"pwsh"){shell_run(f)?}else{json!({"texts":[]})};
        if let Some(file)=nested["file"].as_str(){unseen.push(json!({"what":file,"inFile":true}));}
        if (same.get("file").is_some()&&same["file"].is_null())||(nested.get("file").is_some()&&nested["file"].is_null()){
            unseen.push(json!({"what":name,"inFile":false}));
        }
        let mut children:Vec<(String,String)>=vec![];
        for t in same["texts"].as_array()?{children.push((shell.into(),t.as_str()?.into()));}
        for t in nested["texts"].as_array()?{children.push((if exe=="pwsh"{"pwsh.exe"}else{"powershell.exe"}.into(),t.as_str()?.into()));}
        if exe=="cmd"{
            let words=f["words"].as_array()?;
            let texts=f["wordTexts"].as_array()?;
            if words.iter().skip(1).any(Value::is_null){return None;}
            // Only the single /c text argument is currently in the native
            // corpus; all other CMD host modes are deferred to general reader.
            if words.len()!=3||words[1].as_str()?.to_ascii_lowercase()!="/c"{return None;}
            children.push(("cmd.exe".into(),texts[2].as_str()?.into()));
        }
        for (child_shell,text) in children{
            let child=if child_shell=="cmd.exe"{
                crate::cmd_reader::decision(&text,"unknown",blocked,reviewed)
            }else{
                let r=read_child(&child_shell,&text)?;
                check_ps(&r,blocked,reviewed,&child_shell,read_child,depth+1)?
            };
            match child["verdict"].as_str()?{
                "blocked"=>return Some(child),
                "failed"=>if failure.is_none(){failure=Some(child);},
                "unseen"=>unseen.extend(child["unseen"].as_array()?.iter().cloned()),
                _=>{},
            }
        }
    }
    Some(failure.unwrap_or_else(||if unseen.is_empty(){json!({"verdict":"allowed"})}else{json!({"verdict":"unseen","unseen":unseen})}))
}
#[test]
fn frozen_native_powershell_direct_diagnostics(){
    // Frozen raw AST vectors test the decision layer, not the native reader.
    // Recursive text needs the actual native callback; no fixture lookup or
    // source text guess is used, so those inputs explicitly defer offline.
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_windows_command_decisions.json")).unwrap();
    let(mut passed,mut deferred)=(0,vec![]);
    for row in fixture["results"].as_array().unwrap(){
        if row["shell"]=="cmd.exe"{continue;}
        let blocked=row["blocked"].as_array().unwrap().iter().map(|v|v.as_str().unwrap()).collect::<Vec<_>>();
        let reviewed=row["reviewed"].as_array().unwrap().iter().map(|v|v.as_str().unwrap()).collect::<Vec<_>>();
        let shell=row["shell"].as_str().unwrap();
        let actual=check_ps(&row["reading"],&blocked,&reviewed,shell,&mut |_,_|None,0);
        if let Some(actual)=actual{assert_eq!(actual,row["decision"],"native PS direct decision {}",row["id"]);passed+=1;}
        else{deferred.push(row["id"].as_str().unwrap());}
    }
    eprintln!("Native PS decision stage: {passed} differential rows; deferred actual native recursion: {deferred:?}");
    assert_eq!(passed+deferred.len(),52);
    assert_eq!(deferred.len(),6,"only nested native PowerShell remains deferred offline");
}
