//! Experimental port of frozen original cmd-commands.ts.
//! Pure lexical/grammar reader and comparison, never executes input.
use serde_json::{Value,json};

#[derive(Clone,Copy,PartialEq,Eq,Debug)]
enum Kind{Word,Op,Open,Close,Redirect}
#[derive(Clone,Debug)]
struct Token{
    kind:Kind,value:String,text:String,start:usize,runtime:bool,
    lead:usize,name_end:Option<usize>,text_end:Option<usize>,
}
fn token(kind:Kind,value:String,text:String,start:usize)->Token{
    Token{kind,value,text,start,runtime:false,lead:0,name_end:None,text_end:None}
}
fn chars(s:&str)->Vec<char>{s.chars().collect()}
fn span(a:&[char],start:usize,end:usize)->String{a[start.min(a.len())..end.min(a.len()).max(start.min(a.len()))].iter().collect()}
fn size(s:&str)->usize{s.chars().count()}
fn percent(text:&str,before:Option<usize>)->bool{
    let a=chars(text);let before=before.unwrap_or(a.len());
    for i in 0..a.len(){
        if a[i]!='%'{continue;}
        let mut j=i+1;
        while j<a.len()&&a[j]!='%'&&!a[j].is_whitespace(){j+=1;}
        if j>i+1&&a.get(j)==Some(&'%'){return i<before;}
    }
    false
}
fn delayed(value:&str,before:Option<usize>)->bool{
    let a=chars(value);let before=before.unwrap_or(a.len());let mut opening=None;let mut i=0;
    while i<a.len(){
        if a[i]=='^'{opening=None;i+=1;}
        else if a[i]=='!'{
            if opening.is_some_and(|n|n<before&&i>n+1){return true;}
            opening=Some(i);
        }
        i+=1;
    }
    false
}
fn command_word_value(text:&str)->String{
    let a=chars(text);let mut v=String::new();let mut i=0;
    while i<a.len(){if a[i]=='^'&&i+1<a.len(){i+=1;v.push(a[i]);}else if a[i]!='"'{v.push(a[i]);}i+=1;}
    v
}
fn tokenize(text:&str,mode:&str)->Vec<Token>{
    let a=chars(text);let mut tokens=vec![];let mut i=0;
    while i<a.len(){
        let c=a[i];
        if matches!(c,' '| '\t'){i+=1;}
        else if matches!(c,'\r'|'\n'){tokens.push(token(Kind::Op,"\n".into(),c.to_string(),i));i+=1;}
        else if matches!(c,'&'|'|'){
            let n=if a.get(i+1)==Some(&c){2}else{1};let v=span(&a,i,i+n);
            tokens.push(token(Kind::Op,v.clone(),v,i));i+=n;
        }else if matches!(c,'('|')'){
            tokens.push(token(if c=='('{Kind::Open}else{Kind::Close},c.to_string(),c.to_string(),i));i+=1;
        }else if matches!(c,'>'|'<')||(c.is_ascii_digit()&&matches!(a.get(i+1),Some('<'|'>'))){
            let start=i;if c.is_ascii_digit(){i+=1;}
            i+=if a.get(i)==Some(&'>')&&a.get(i+1)==Some(&'>'){2}else{1};
            if a.get(i)==Some(&'&')&&a.get(i+1).is_some_and(char::is_ascii_digit){i+=2;}
            let v=span(&a,start,i);tokens.push(token(Kind::Redirect,v.clone(),v,start));
        }else{
            let start=i;let mut value=String::new();let mut quotes=false;let mut ends=vec![];
            while i<a.len(){
                let c=a[i];
                if quotes{
                    if c=='"'{quotes=false;}else if matches!(c,'\r'|'\n'){break;}else{value.push(c);}
                    i+=1;
                }else if c=='"'{quotes=true;i+=1;}
                else if c=='^'&&i+1<a.len(){
                    if ";,=/".contains(a[i+1]){ends.push((size(&value),i-start));}
                    value.push(a[i+1]);i+=2;
                }else if " \t\r\n&|()<>".contains(c){break;}
                else{
                    if ";,=/".contains(c){ends.push((size(&value),i-start));}
                    value.push(c);i+=1;
                }
            }
            let written=span(&a,start,i);
            let lead=written.chars().take_while(|c|";,=@".contains(*c)).count();
            let v=chars(&value);
            let drive=v.get(lead).is_some_and(char::is_ascii_alphabetic)&&v.get(lead+1)==Some(&':');
            let end=ends.into_iter().find(|(at,_)|*at>=lead&&!(drive&&v.get(*at)==Some(&'/')));
            let runtime=percent(&written,None)||(mode=="on"&&delayed(&value,None));
            tokens.push(Token{kind:Kind::Word,value,text:written,start,runtime,lead,name_end:end.map(|e|e.0),text_end:end.map(|e|e.1)});
        }
    }
    tokens
}
fn command_name(t:&Token)->String{span(&chars(&t.value),t.lead,t.name_end.unwrap_or(size(&t.value)))}
fn after_name(t:&Token)->String{
    t.name_end.map(|i|span(&chars(&t.value),i,size(&t.value)).trim_start_matches([';',',','=']).to_owned()).unwrap_or_default()
}
fn written_after(t:&Token)->String{
    let Some(start)=t.text_end else{return String::new();};
    let a=chars(&t.text);let mut i=start;
    while i<a.len(){
        let candidate=if a[i]=='^'{i+1}else{i};
        if a.get(candidate).is_some_and(|c|";,=".contains(*c)){i=candidate+1;}else{break;}
    }
    span(&a,i,a.len())
}
fn if_length(words:&[Token],i:usize)->Option<usize>{
    let w=&words.get(i)?.value;let next=words.get(i+1).map(|w|w.value.as_str());
    if ["exist","defined","errorlevel","cmdextversion"].contains(&w.to_lowercase().as_str()){return Some(2);}
    if w.match_indices("==").any(|(n,_)|n>0&&n+2<w.len()){return Some(1);}
    if w.ends_with("=="){return Some(2);}
    if next==Some("=="){return Some(3);}
    if next.is_some_and(|w|w.starts_with("==")){return Some(2);}
    if next.is_some_and(|w|["equ","neq","lss","leq","gtr","geq"].contains(&w.to_lowercase().as_str())){return Some(3);}
    None
}
#[derive(Clone,Debug)]
struct Found{name:String,words:Vec<Option<String>>,written:Vec<String>,texts:Vec<String>,start:usize,runtime:bool}
struct Reader{tokens:Vec<Token>,text:Vec<char>,mode:String,pos:usize,commands:Vec<Found>}
impl Reader{
    fn new(text:&str,mode:&str)->Self{Self{tokens:tokenize(text,mode),text:chars(text),mode:mode.into(),pos:0,commands:vec![]}}
    fn current(&self)->Option<&Token>{self.tokens.get(self.pos)}
    fn read_list(&mut self,in_group:bool)->Result<(),String>{
        while let Some(t)=self.current(){
            if t.kind==Kind::Op{self.pos+=1;}
            else if t.kind==Kind::Close&&in_group{return Ok(());}
            else{self.read_command(in_group)?;}
        }
        if in_group{Err("a ( group is not closed with )".into())}else{Ok(())}
    }
    fn read_command(&mut self,in_group:bool)->Result<(),String>{
        while self.current().is_some_and(|w|w.kind==Kind::Word&&w.lead>0&&w.lead==size(&w.value)){self.pos+=1;}
        let Some(first)=self.current() else{return Ok(());};
        if first.kind==Kind::Op||(first.kind==Kind::Close&&in_group){return Ok(());}
        if first.kind==Kind::Open{
            self.pos+=1;self.read_list(true)?;self.pos+=1;self.skip_redirects();return Ok(());
        }
        let mut words=vec![];let mut parens=0i32;
        while let Some(t)=self.current().cloned(){
            if t.kind==Kind::Open&&parens==0&&self.read_for_set(&mut words)?{continue;}
            if t.kind==Kind::Op||(t.kind==Kind::Close&&parens==0&&in_group){break;}
            if t.kind==Kind::Redirect{self.skip_redirects();continue;}
            if !words.is_empty()&&t.kind!=Kind::Close&&Self::starts_after(&words,parens){
                self.read_command(in_group)?;return Ok(());
            }
            if t.kind==Kind::Open{parens+=1;}if t.kind==Kind::Close{parens-=1;}
            words.push(t);self.pos+=1;
        }
        if !words.is_empty()&&!Self::starts_after(&words,parens){self.add_command(&words);}
        Ok(())
    }
    fn starts_after(words:&[Token],parens:i32)->bool{
        let first=command_name(&words[0]).to_lowercase();
        if first=="else"{return words.len()==1;}
        if first=="call"{return words.len()==1&&after_name(&words[0]).is_empty();}
        if first=="for"{return words.len()>1&&parens==0&&words.last().unwrap().value.to_lowercase()=="do";}
        if first!="if"{return false;}
        let mut i=1;
        while i<words.len()&&["/i","not"].contains(&words[i].value.to_lowercase().as_str()){i+=1;}
        if_length(words,i).is_some_and(|len|words.len()==i+len)
    }
    fn skip_redirects(&mut self){
        while let Some(t)=self.current().filter(|t|t.kind==Kind::Redirect){
            let a=chars(&t.value);let handle=a.len()>=2&&a[a.len()-2]=='&'&&a[a.len()-1].is_ascii_digit();
            self.pos+=1;
            if !handle&&self.current().is_some_and(|t|t.kind==Kind::Word){self.pos+=1;}
        }
    }
    fn read_for_set(&mut self,words:&mut Vec<Token>)->Result<bool,String>{
        if words.is_empty()||command_name(&words[0]).to_lowercase()!="for"||words.last().unwrap().value.to_lowercase()!="in"{return Ok(false);}
        let rest=after_name(&words[0]);
        if !rest.is_empty()&&!words[0].name_end.and_then(|n|chars(&words[0].value).get(n).copied()).is_some_and(|c|";,=".contains(c)){return Ok(false);}
        let args=(!rest.is_empty()).then_some(rest).into_iter().chain(words[1..].iter().map(|w|w.value.clone())).collect::<Vec<_>>();
        if args.first().map(|w|w.to_lowercase()).as_deref()!=Some("/f"){return Ok(false);}
        let backq=args.get(1).is_some_and(|s|s.split_whitespace().any(|v|v.eq_ignore_ascii_case("usebackq")));
        let open=self.current().unwrap().clone();let mut start=open.start+1;
        while matches!(self.text.get(start),Some(' '| '\t')){start+=1;}
        let quote=self.text.get(start).copied();
        let cmd=quote==Some(if backq{'`'}else{'\''});
        let literal=quote==Some(if backq{'\''}else{'"'})||(backq&&quote==Some('"'));
        if !cmd&&!literal{return Ok(false);}
        let(mut end,mut depth,mut in_quotes,mut close)=(start+1,0i32,false,None);
        while end<self.text.len(){
            let c=self.text[end];
            if cmd&&c=='^'&&!in_quotes{end+=2;continue;}
            if cmd&&c=='"'{in_quotes=!in_quotes;}
            if !in_quotes&&depth==0&&Some(c)==quote{
                let mut next=end+1;while matches!(self.text.get(next),Some(' '| '\t')){next+=1;}
                if self.text.get(next)==Some(&')'){close=Some(next);break;}
            }
            if cmd&&!in_quotes{if c=='('{depth+=1;}if c==')'{depth-=1;}}
            end+=1;
        }
        let close=close.ok_or("a for /f quoted set is not closed")?;
        if cmd{
            let mut command=String::new();let mut offsets=vec![];let mut quotes=false;let mut i=start+1;
            while i<end{
                let c=self.text[i];if c=='"'{quotes=!quotes;}if c=='^'&&!quotes&&i+1<end{i+=1;}
                offsets.push(i);command.push(self.text[i]);i+=1;
            }
            let mut reader=Reader::new(&command,&self.mode);reader.read_list(false)?;
            for mut found in reader.commands{found.start=offsets[found.start];self.commands.push(found);}
        }
        words.push(open);words.push(token(Kind::Close,")".into(),")".into(),close));
        while self.current().is_some_and(|t|t.start<=close){self.pos+=1;}
        Ok(true)
    }
    fn add_command(&mut self,words:&[Token]){
        let first=&words[0];
        let raw=span(&chars(&first.text),first.lead,first.text_end.unwrap_or(size(&first.text)));
        let name=command_word_value(&raw);
        if name.is_empty()&&words.len()==1{return;}
        let rest=after_name(first);
        let name_len=size(&command_word_value(&span(&chars(&first.text),0,first.text_end.unwrap_or(size(&first.text)))));
        let runtime=percent(&first.text,first.text_end)||(self.mode=="on"&&delayed(&command_word_value(&first.text),Some(name_len)));
        let mut vals=vec![if runtime{None}else{Some(name.clone())}];
        let mut texts=vec![name.clone()];
        let mut written=if rest.is_empty(){vec![first.text.clone()]}else{
            vals.push((!first.runtime).then_some(rest.clone()));texts.push(rest);
            vec![span(&chars(&first.text),0,first.text_end.unwrap_or(size(&first.text))),written_after(first)]
        };
        for w in &words[1..]{vals.push((!w.runtime).then_some(w.value.clone()));texts.push(w.value.clone());written.push(w.text.clone());}
        self.commands.push(Found{name,words:vals,written,texts,start:first.start,runtime});
    }
}
fn read_cmd(text:&str,mode:&str)->Result<Vec<Found>,String>{
    let mut r=Reader::new(text,mode);r.read_list(false)?;r.commands.sort_by_key(|v|v.start);Ok(r.commands)
}

fn program_name(name:&str)->String{
    // Frozen original Windows standard PATHEXT; current native fixture only
    // exercises .EXE and bare names. Custom environment extensions need
    // separately captured native data before runtime use.
    let name=name.trim_end_matches(['\\','/']).rsplit(['\\','/']).next().unwrap_or(name).to_lowercase();
    let extensions=[".com",".exe",".bat",".cmd",".vbs",".vbe",".js",".jse",".wsf",".wsh",".msc"];
    if let Some(ext)=extensions.iter().find(|e|name.ends_with(**e)&&name.len()>e.len()){name[..name.len()-ext.len()].to_owned()}else{name}
}
fn quote_readings(line:&str,always_drop:bool)->Vec<String>{
    if !line.starts_with('"'){return vec![line.to_owned()];}
    let last=line.rfind('"').unwrap_or(0);
    let dropped=if last==0{line[1..].to_owned()}else{format!("{}{}", &line[1..last],&line[last+1..])};
    let inside=if last>0{&line[1..last]}else{""};
    let keeps=!always_drop&&line.chars().filter(|c|*c=='"').count()==2&&
        inside.chars().any(char::is_whitespace)&&!inside.chars().any(|c|"\"&<>()@^|".contains(c));
    if keeps{vec![line.to_owned(),dropped]}else{vec![dropped]}
}
fn cmd_runs(found:&Found)->(Vec<String>,String,bool){
    let noted=found.words.iter().skip(1).any(Option::is_none);
    let mut drop_quotes=false;let mut mode="unknown".to_owned();
    for i in 1..found.texts.len(){
        let w=&found.texts[i];if !w.starts_with('/') {break;}
        let mut run=None;
        for (at,c) in w.char_indices(){
            if c=='/'&&w[at+1..].chars().next().is_some_and(|ch|matches!(ch.to_ascii_lowercase(),'c'|'k'|'r')){
                run=Some(at);break;
            }
        }
        let switches=run.map(|at|&w[..at]).unwrap_or(w);
        if found.words[i].is_none(){mode="unknown".into();}
        else{
            for switch in switches.split('/').skip(1){
                let lower=switch.to_lowercase();
                if lower=="v:on"{mode="on".into();}else if lower=="v:off"{mode="off".into();}
            }
        }
        if switches.split('/').skip(1).any(|s|s.eq_ignore_ascii_case("s")){drop_quotes=true;}
        if let Some(at)=run{
            let suffix=&w[at+2..];
            let line_words=(!suffix.is_empty()).then_some(suffix).into_iter()
                .chain(found.texts[i+1..].iter().map(String::as_str)).collect::<Vec<_>>();
            if line_words.is_empty(){break;}
            let line=line_words.iter().map(|w|if w.is_empty()||w.chars().any(char::is_whitespace){format!("\"{w}\"")}else{(*w).to_owned()}).collect::<Vec<_>>().join(" ");
            return (quote_readings(&line,drop_quotes),mode,noted);
        }
    }
    (vec![],mode,noted)
}
pub(crate) fn decision(text:&str,mode:&str,blocked:&[&str],reviewed:&[&str])->Value{
    let commands=match read_cmd(text,mode){
        Ok(commands)=>commands,
        Err(reason)=>return json!({"verdict":"failed","reason":reason,"failureCategory":"parse_error","reader":"cmd"}),
    };
    // Original known programs are checked first before nested text and
    // unseen diagnostics. The bounded native matrix is intentionally only
    // CMD grammar and CMD nesting, not the full wrapper or native PS policy.
    for f in &commands{
        if f.runtime{continue;}
        let executable=program_name(&f.name);
        if let Some(rule)=blocked.iter().find(|rule|!reviewed.contains(rule)&&program_name(rule)==executable){
            return json!({"verdict":"blocked","name":rule,"detectedExecutable":executable,"reader":"cmd"});
        }
    }
    let mut unseen=vec![];let mut unreadable=None;
    for f in &commands{
        if f.runtime{unseen.push(json!({"what":f.name,"inFile":false}));continue;}
        if program_name(&f.name)=="cmd"{
            let (texts,mode,noted)=cmd_runs(f);
            if noted{unseen.push(json!({"what":f.name,"inFile":false}));}
            for child in texts{
                let d=decision(&child,&mode,blocked,reviewed);
                match d["verdict"].as_str(){
                    Some("blocked")=>return d,
                    Some("failed")=>{if unreadable.is_none(){unreadable=Some(d);}},
                    Some("unseen")=>unseen.extend(d["unseen"].as_array().unwrap().iter().cloned()),
                    _=>{},
                }
            }
        }
    }
    if let Some(failure)=unreadable{return failure;}
    if unseen.is_empty(){json!({"verdict":"allowed"})}else{json!({"verdict":"unseen","unseen":unseen})}
}
#[test]
fn original_native_windows_cmd_decisions_exact(){
    let reference:Value=serde_json::from_str(include_str!("../../fixtures/upstream_windows_command_decisions.json")).unwrap();
    assert_eq!(reference["platform"],"win32");
    assert_eq!(reference["upstream"],"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4");
    let mut count=0;
    for row in reference["results"].as_array().unwrap(){
        if row["shell"]!="cmd.exe"{continue;}
        let blocked=row["blocked"].as_array().unwrap().iter().filter_map(Value::as_str).collect::<Vec<_>>();
        let reviewed=row["reviewed"].as_array().unwrap().iter().filter_map(Value::as_str).collect::<Vec<_>>();
        let command=row["command"].as_str().unwrap();
        let mode=row["readerOptions"]["cmdDelayedExpansion"].as_str().unwrap_or("unknown");
        assert_eq!(decision(command,mode,&blocked,&reviewed),row["decision"],"native CMD reference {}",row["id"]);
        count+=1;
    }
    assert_eq!(count,34);
}

#[test]
fn original_native_windows_cmd_raw_vectors_exact(){
    let reference:Value=serde_json::from_str(include_str!("../../fixtures/upstream_windows_command_decisions.json")).unwrap();
    assert_eq!(reference["repairedPathext"],".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC");
    let mut count=0;
    for row in reference["results"].as_array().unwrap(){
        if row["shell"]!="cmd.exe"{continue;}
        let mode=row["readerOptions"]["cmdDelayedExpansion"].as_str().unwrap_or("unknown");
        let reading=match read_cmd(row["command"].as_str().unwrap(),mode){
            Ok(commands)=>json!({"commands":commands.iter().map(|c|json!({"name":c.name,"words":c.words,"written":c.written,"wordTexts":c.texts,"start":c.start,"nameAtRunTime":c.runtime})).collect::<Vec<_>>(),"functions":[]}),
            Err(e)=>json!({"commands":[],"functions":[],"parseError":e}),
        };
        assert_eq!(reading,row["reading"],"native raw CMD reading {}",row["id"]);
        count+=1;
    }
    assert_eq!(count,34);
}
