//! Frozen original script/startup file role reader, preview diagnostics only.
use serde_json::{Value,json};
const POSIX:&[&str]=&["bash","sh","dash","zsh","ksh","ksh93","mksh","ash","fish"];
fn short(s:&str)->bool{s.len()>1&&s.starts_with(['-','+'])&&s[1..].chars().all(|c|c.is_ascii_alphabetic())}
fn values(s:&str)->usize{
    if ["-o","+o","-O","+O","--rcfile","--init-file"].contains(&s){1}
    else if short(s){s[1..].chars().filter(|c|matches!(c,'o'|'O')).count()}else{0}
}
fn quoted_scalar(s:&str)->bool{
    let Some(inner)=s.strip_prefix("\"$").and_then(|s|s.strip_suffix('"'))else{return false;};
    let name=inner.strip_prefix('{').and_then(|s|s.strip_suffix('}')).unwrap_or(inner);
    let mut chars=name.chars();
    chars.next().is_some_and(|c|c.is_ascii_alphabetic()||c=='_')&&chars.all(|c|c.is_ascii_alphanumeric()||c=='_')
}
fn script(args:&[Option<&str>],written:&[Option<&str>])->Option<Option<String>>{
    let(mut i,mut quoted)=(0,false);
    while i<args.len(){
        let Some(arg)=args[i]else{return Some(None);};
        if arg=="--command"||arg.strip_prefix('-').is_some_and(|s|s.chars().take_while(|c|c.is_ascii_alphabetic()).any(|c|matches!(c,'c'|'s'))){return None;}
        let n=values(arg);
        if n>0{
            let end=(i+1+n).min(args.len());
            for j in i+1..end{
                if args[j].is_none(){if !quoted_scalar(written.get(j).and_then(|v|*v).unwrap_or("")){return Some(None);}quoted=true;}
            }
            i+=n+1;continue;
        }
        if !arg.starts_with(['-','+']){return Some(Some(arg.into()));}
        i+=1;
    }
    quoted.then_some(None)
}
fn startup(args:&[Option<&str>])->Option<Option<String>>{
    let(mut file,mut interactive,mut login,mut norc)=(None,false,false,false);
    let mut i=0;
    while i<args.len(){
        let Some(arg)=args[i]else{break;};if arg=="--"{break;}
        if ["--rcfile","--init-file"].contains(&arg){i+=1;file=args.get(i).map(|v|v.map(str::to_owned));i+=1;continue;}
        if arg=="--norc"{norc=true;}
        if arg=="--login"{login=true;}
        if short(arg){
            if arg.contains('i'){interactive=arg.starts_with('-');}
            if arg.contains('l'){login=arg.starts_with('-');}
        }
        let n=values(arg);if n>0{i+=n+1;continue;}
        if !arg.starts_with(['-','+']){break;}
        i+=1;
    }
    if !interactive||login||norc||file.as_ref().and_then(Option::as_deref)==Some(""){None}else{file}
}
fn ps_script(program:&str,args:&[Option<&str>])->Option<Option<String>>{
    const VALUE_ALIASES:&[&str]=&["-ep","-if","-of","-wd","-ea"];
    const VALUE_OPTIONS:&[(&str,&str)]=&[("-executionpolicy","-ex"),("-inputformat","-inp"),("-outputformat","-o"),("-configurationname","-config"),("-configurationfile","-configurationfile"),("-custompipename","-cus"),("-workingdirectory","-wo"),("-settingsfile","-settings"),("-windowstyle","-w"),("-encodedarguments","-encodeda")];
    let mut i=0;
    while i<args.len(){
        let Some(arg)=args[i]else{return Some(None);};let opt=arg.to_ascii_lowercase();
        if arg=="-"||arg.is_empty(){return None;}
        if "-command".starts_with(&opt)||["-commandwithargs","-cwa","-ec"].contains(&opt.as_str())||"-encodedcommand".starts_with(&opt){return None;}
        if ["-f","-fi","-fil","-file"].contains(&opt.as_str()){
            return args.get(i+1).filter(|v|**v!=Some("-")).map(|v|v.map(str::to_owned));
        }
        if "-version".starts_with(&opt){
            if ["pwsh","pwsh.exe"].contains(&program){return None;}i+=2;continue;
        }
        if VALUE_ALIASES.contains(&opt.as_str())||VALUE_OPTIONS.iter().any(|(name,min)|opt.len()>=min.len()&&name.starts_with(&opt)){i+=2;continue;}
        if !arg.starts_with('-'){return Some(Some(arg.into()));}i+=1;
    }
    None
}
pub(crate) fn files(program:&str,args:&[Option<&str>],written:&[Option<&str>])->Vec<Option<String>>{
    if POSIX.contains(&program){
        let first=if program=="bash"{startup(args)}else{None};
        let second=script(args,if program=="bash"{written}else{&[]});
        let repeats=first==Some(None)&&second==Some(None);
        let mut out=first.into_iter().collect::<Vec<_>>();
        if !repeats{out.extend(second);}return out;
    }
    if ["pwsh","pwsh.exe","powershell","powershell.exe"].contains(&program){return ps_script(program,args).into_iter().collect();}
    vec![]
}
#[test]
fn original_script_file_roles_exact(){
    let reference:Value=serde_json::from_str(include_str!("../../fixtures/upstream_shell_script_files.json")).unwrap();
    assert_eq!(reference["upstream"],"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4");
    let rows=reference["results"].as_array().unwrap();assert_eq!(rows.len(),34);
    for row in rows{
        let args=row["args"].as_array().unwrap().iter().map(Value::as_str).collect::<Vec<_>>();
        let written=row["written"].as_array().unwrap().iter().map(Value::as_str).collect::<Vec<_>>();
        assert_eq!(json!(files(row["program"].as_str().unwrap(),&args,&written)),row["files"],"script-role {}",row["id"]);
    }
    eprintln!("Original shell startup and script file role readings: {} exact",rows.len());
}
