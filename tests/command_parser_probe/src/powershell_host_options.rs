//! Reference-only PowerShell host option and same-shell text diagnostic.
//! No shell invocation, permission determination, or production integration.
use serde_json::{Value,json};
use std::collections::HashSet;

const VALUE:&[&str]=&["executionpolicy","ep","windowstyle","workingdirectory","wd","configurationname","configurationfile","custompipename","inputformat","if","outputformat","of","settingsfile","version","psconsolefile","encodedarguments","ea"];
const SWITCHES:&[&str]=&["help","login","noexit","nologo","noninteractive","noprofile","noprofileloadtime","interactive","sta","mta","servermode","socketservermode","v2socketservermode","namedpipeservermode","sshservermode","removeworkingdirectorytrailingcharacter"];
const OTHERS:&[&str]=&["command","commandwithargs","cwa","encodedcommand","ec","file"];
fn prefix(names:&[&str],key:&str)->bool{names.iter().any(|n|n.starts_with(key))}
fn dash(c:char)->bool{matches!(c,'-'|'–'|'—'|'―')}
fn parameter(word:&str)->Option<String>{
    let mut chars=word.chars().peekable();let first=chars.next()?;
    if dash(first){if chars.peek()==Some(&first){chars.next();}}else if first!='/'{return None;}
    let tail=chars.collect::<String>();
    (!tail.is_empty()&&tail.chars().all(|c|c.is_ascii_alphabetic())).then(||tail.to_ascii_lowercase())
}
fn is_parameter(word:Option<&str>)->bool{word.and_then(parameter).is_some_and(|n|prefix(VALUE,&n)||prefix(SWITCHES,&n)||prefix(OTHERS,&n))}
fn unique<T:PartialEq>(values:&mut Vec<T>,v:T){if !values.contains(&v){values.push(v);}}
fn decode_utf16_base64(encoded:&str)->Option<String>{
    // Node Buffer.from(...,'base64') accepts URL-safe base64 and ignores
    // other characters. Do not equate malformed UTF-16 with a known decision.
    let mut bits=0u32;let mut count=0usize;let mut data=vec![];
    for c in encoded.chars(){
        if c=='='{break;}
        let v=match c{'A'..='Z'=>c as u32-'A' as u32,'a'..='z'=>26+c as u32-'a' as u32,'0'..='9'=>52+c as u32-'0' as u32,'+'|'-'=>62,'/'|'_'=>63,_=>continue};
        bits=(bits<<6)|v;count+=6;
        if count>=8{count-=8;data.push((bits>>count) as u8);bits&=(1<<count)-1;}
    }
    let units=data.chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect::<Vec<_>>();
    String::from_utf16(&units).ok()
}
struct Host<'a>{words:Vec<Option<&'a str>>,texts:Vec<&'a str>,program:&'a str,read:HashSet<usize>,out:Vec<String>,files:Vec<Option<String>>}
impl<'a> Host<'a>{
    fn add_texts(&mut self,texts:Vec<String>,parts:&[Option<&str>]){
        for text in texts{unique(&mut self.out,text);}
        if parts.contains(&None){unique(&mut self.files,None);}
    }
    fn from(&mut self,start:usize)->Option<()>{
        if !self.read.insert(start){return Some(());}
        let mut i=start;
        while i<self.words.len(){
            let word=self.words[i];
            let Some(word)=word else{
                unique(&mut self.files,None);
                if i+1<self.words.len(){unique(&mut self.out,self.texts[i+1..].join(" "));}
                self.from(i+2)?;i+=1;continue;
            };
            let p=parameter(word);
            if p.is_none()||(self.program!="pwsh"&&word.starts_with(['–','—','―'])){
                if self.program=="pwsh"||word.to_ascii_lowercase().ends_with(".ps1"){unique(&mut self.files,Some(word.into()));}
                else{let parts=self.words[i..].to_vec();self.add_texts(vec![self.texts[i..].join(" ")],&parts);}
                if p.is_none(){return Some(());}
            }
            let p=p.unwrap();
            if p=="ec"||"encodedcommand".starts_with(&p){
                let part=self.words.get(i+1).copied();
                let texts=if let Some(Some(s))=part{if !s.is_empty(){vec![decode_utf16_base64(s)?]}else{vec![]}}else{vec![]};
                self.add_texts(texts,&part.into_iter().collect::<Vec<_>>());return Some(());
            }
            if "command".starts_with(&p){
                let text=if self.words.get(i+1)==Some(&Some("-")){String::new()}else{self.texts[i+1..].join(" ")};
                let parts=self.words[i+1..].to_vec();
                self.add_texts(if text.is_empty(){vec![]}else{vec![text]},&parts);return Some(());
            }
            if p=="cwa"||p=="commandwithargs"{
                let part=self.words.get(i+1).copied();
                let texts=self.texts.get(i+1).map(|s|vec![s.to_string()]).unwrap_or_default();
                self.add_texts(texts,&part.into_iter().collect::<Vec<_>>());return Some(());
            }
            if "file".starts_with(&p){
                if let Some(file)=self.words.get(i+1).copied(){if file!=Some("-"){unique(&mut self.files,file.map(str::to_owned));}}
                return Some(());
            }
            if prefix(VALUE,&p)&&i+1<self.words.len(){
                if is_parameter(self.words[i+1])||prefix(SWITCHES,&p){self.from(i+1)?;}
                i+=1;
            }
            i+=1;
        }
        Some(())
    }
}
fn words(found:&Value)->Option<(Vec<Option<&str>>,Vec<&str>)>{
    let words=found["words"].as_array()?.iter().map(|v|v.as_str()).collect::<Vec<_>>();
    let texts=found["wordTexts"].as_array()?.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?;
    (words.len()==texts.len()&&found.get("argumentError").is_none()).then_some((words,texts))
}
fn program_name(name:&str)->String{
    let name=name.trim_end_matches(['\\','/']).rsplit(['\\','/']).next().unwrap_or(name).to_ascii_lowercase();
    // Exact fixture PATHEXT, deferred real custom-extension configuration.
    [".com",".exe",".bat",".cmd",".vbs",".vbe",".js",".jse",".wsf",".wsh",".msc"].iter()
        .find_map(|ext|name.strip_suffix(ext).filter(|n|!n.is_empty()).map(str::to_owned)).unwrap_or(name)
}
pub(crate) fn shell_run(found:&Value)->Option<Value>{
    let program=program_name(found["name"].as_str()?);
    if !matches!(program.as_str(),"pwsh"|"powershell"){return Some(json!({"texts":[]}));}
    let (words,texts)=words(found)?;
    let mut host=Host{words,texts,program:&program,read:HashSet::new(),out:vec![],files:vec![]};
    host.from(1)?;
    let mut result=json!({"texts":host.out});
    if host.files.len()==1{result["file"]=json!(host.files[0]);}
    else if host.files.len()>1{result["file"]=Value::Null;}
    Some(result)
}
pub(crate) fn same_shell(found:&Value)->Option<Value>{
    if program_name(found["name"].as_str()?)!="invoke-expression"{return Some(json!({"texts":[]}));}
    let (words,texts)=words(found)?;
    let at=words.iter().enumerate().filter(|(i,w)|*i>0&&w.is_none_or(|w|!w.chars().next().is_some_and(dash))).map(|(i,_)|i).collect::<Vec<_>>();
    let mut out=at.iter().map(|i|texts[*i].to_owned()).collect::<Vec<_>>();
    let mut colon_count=0;
    for w in words.iter().flatten(){
        let Some(first)=w.chars().next()else{continue;};if !dash(first){continue;}
        let Some((p,t))=w[first.len_utf8()..].split_once(':')else{continue;};
        if !p.is_empty()&&p.chars().all(|c|c.is_ascii_alphabetic())&&!t.is_empty()&&"command".starts_with(&p.to_ascii_lowercase()){
            out.push(format!("{} {}",texts[0],t));colon_count+=1;
        }
    }
    let mut result=json!({"texts":out});
    if (at.is_empty()&&colon_count==0)||at.iter().any(|i|words[*i].is_none()){result["file"]=Value::Null;}
    Some(result)
}
#[test]
fn frozen_original_powershell_options(){
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_powershell_host_options.json")).unwrap();
    assert_eq!(fixture["upstream"],"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4");
    let rows=fixture["results"].as_array().unwrap();assert_eq!(rows.len(),34);
    for row in rows{
        assert_eq!(shell_run(&row["found"]).as_ref(),Some(&row["run"]),"host option {}",row["id"]);
        assert_eq!(same_shell(&row["found"]).as_ref(),Some(&row["same"]),"same shell {}",row["id"]);
    }
    eprintln!("PowerShell host command/file/options and same-shell text: {} exact original readings", rows.len());
}
