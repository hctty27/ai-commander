//! Test-only differential port of the frozen original generic option reader.
//! Exact upstream table objects are decoded from the reference artifact; this
//! module never starts a process or grants a permission.
use serde_json::{Value, json, Map};
use std::collections::{HashMap, HashSet};

fn index_encoded(v:&Value,defs:&mut HashMap<u64,Value>){
    if let Some(id)=v["$id"].as_u64(){defs.insert(id,v.clone());}
    if let Some(m)=v.as_object(){for child in m.values(){index_encoded(child,defs);}}
    if let Some(a)=v.as_array(){for child in a{index_encoded(child,defs);}}
}
fn decode(v: &Value, defs:&HashMap<u64,Value>, ids: &mut HashMap<u64, Value>) -> Value {
    if let Some(id) = v["$ref"].as_u64() { return ids.get(&id).cloned().unwrap_or_else(||decode(&defs[&id],defs,ids)); }
    if !v.is_object() { return v.clone(); }
    let id = v["$id"].as_u64().expect("encoded identity");
    if let Some(value)=ids.get(&id){return value.clone();}
    let decoded = if let Some(items)=v["$array"].as_array() {
        Value::Array(items.iter().map(|v| decode(v,defs,ids)).collect())
    } else if let Some(entries)=v["$map"].as_array() {
        json!({"$map":entries.iter().map(|p| json!([decode(&p[0],defs,ids),decode(&p[1],defs,ids)])).collect::<Vec<_>>()})
    } else if let Some(fields)=v["$object"].as_object() {
        // Original identity (including shared alias rule objects) is retained.
        let mut out=Map::new();
        for (k,v) in fields { out.insert(k.clone(),decode(v,defs,ids)); }
        out.insert("$identity".into(),json!(id));
        Value::Object(out)
    } else { panic!("unexpected frozen table encoding: {v}"); };
    ids.insert(id,decoded.clone());
    decoded
}
fn table_map<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v["$map"].as_array()?.iter().find(|p| p[0]==key).map(|p| &p[1])
}
fn strings(v:&Value)->Vec<&str> {
    v.as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}
fn contains(v:&Value,key:&str)->bool { strings(v).contains(&key) }
fn letter(v:&Value,c:char)->bool { v.as_str().is_some_and(|s| s.contains(c)) }
fn on(v:&Value)->bool { v.as_bool()==Some(true) }
fn num(v:&Value)->Option<usize>{v.as_u64().map(|n|n as usize)}
fn word(v:&[Option<String>],i:usize)->Option<&str>{v.get(i).and_then(Option::as_deref)}

#[derive(Clone,Debug,Default)]
struct Opt {
    next:usize,
    uncertain:bool,
    text:Option<String>,
    program:Option<String>,
    role:Option<String>,
}
fn role_of(r:&Value,key:&str)->Option<String>{r["operandRoles"][key].as_str().map(str::to_owned)}
fn long_name(r:&Value,n:&str)->Option<String>{
    let mut all=vec![];
    for key in ["long","longPairs","longFlags","noProgramLong"]{all.extend(strings(&r[key]));}
    all.extend(strings(&r["texts"]["long"]));
    all.extend(strings(&r["programOptions"]["long"]));
    if all.contains(&n){return Some(n.into());}
    if on(&r["equalsOnly"]){return None;}
    let matches=all.into_iter().filter(|item|item.starts_with(n)).collect::<Vec<_>>();
    (matches.len()==1).then(||matches[0].to_owned())
}
fn option_readings(option:&str,r:&Value)->Vec<Option<Opt>>{
    if on(&r["slash"]) && option.starts_with('/') { return vec![Some(Opt::default())]; }
    let long=option.strip_prefix("--").or_else(||on(&r["wordOptions"]).then(|| &option[1..]));
    if let Some(long)=long {
        let (raw,equals)=long.split_once('=').map(|(a,b)|(a,Some(b))).unwrap_or((long,None));
        let name=long_name(r,raw);
        let n=name.as_deref().unwrap_or("");
        if name.is_some() && contains(&r["noProgramLong"],n){return vec![None];}
        let role=role_of(r,n);
        let text=name.is_some()&&contains(&r["texts"]["long"],n);
        let program=name.is_some()&&contains(&r["programOptions"]["long"],n);
        if let Some(value)=equals {
            return vec![Some(Opt{role, text:text.then(||value.to_owned()), program:program.then(||value.to_owned()),..Default::default()})];
        }
        if on(&r["equalsOnly"]){return vec![Some(Opt{role,..Default::default()})];}
        if name.is_none(){return vec![Some(Opt::default()),Some(Opt{next:1,uncertain:true,..Default::default()})];}
        if text{return vec![Some(Opt{next:1,text:Some(String::new()),role,..Default::default()})];}
        if program{return vec![Some(Opt{next:1,program:Some(String::new()),..Default::default()})];}
        let next=if contains(&r["longPairs"],n){2}else if contains(&r["long"],n){1}else{0};
        return vec![Some(Opt{next,role,..Default::default()})];
    }
    let chars=option.char_indices().skip(1).collect::<Vec<_>>();
    let mut role=None;
    if r["groupValues"]=="words" {
        let mut values=0; let mut unlisted=0;
        for (_,c) in &chars{
            if letter(&r["noProgram"],*c){return vec![None];}
            if role.as_deref()!=Some("text"){role=role_of(r,&c.to_string()).or(role);}
            if letter(&r["letters"],*c){values+=1;}else if !letter(&r["flags"],*c){unlisted+=1;}
        }
        return (0..=unlisted).map(|taken|Some(Opt{next:values+taken,uncertain:taken>0,role:role.clone(),..Default::default()})).collect();
    }
    let mut readings=vec![];
    for (index,(offset,c)) in chars.iter().enumerate(){
        if role.as_deref()!=Some("text"){role=role_of(r,&c.to_string()).or(role);}
        let next=usize::from(index+1==chars.len());
        let value=Opt{next,role:role.clone(),..Default::default()};
        if letter(&r["noProgram"],*c){readings.push(None);return readings;}
        if letter(&r["texts"]["letters"],*c){readings.push(Some(Opt{text:Some(option[offset+c.len_utf8()..].to_owned()),..value}));return readings;}
        if letter(&r["programOptions"]["letters"],*c){readings.push(Some(Opt{program:Some(option[offset+c.len_utf8()..].to_owned()),..value}));return readings;}
        if letter(&r["attachedLetters"],*c){readings.push(Some(Opt{role,..Default::default()}));return readings;}
        if letter(&r["letters"],*c){readings.push(Some(value));return readings;}
        if !letter(&r["flags"],*c){readings.push(Some(Opt{uncertain:true,..value}));}
    }
    readings.push(Some(Opt{role,..Default::default()}));
    readings
}

#[derive(Default,Debug)]
struct Readings{
    operands:Vec<usize>,
    texts:Vec<Value>,
    programs:Vec<Value>,
    hidden:bool,
}
impl Readings {
    fn json(&self)->Value {json!({"operands":self.operands,"texts":self.texts,"programs":self.programs,"hidden":self.hidden})}
}
struct Reader<'a>{
    words:&'a [Option<String>],
    rules:&'a Value,
    read:HashSet<(usize,Option<String>,usize)>,
    result:Readings,
}
impl<'a> Reader<'a>{
    fn is_option(&self,i:usize)->bool{
        word(self.words,i).is_some_and(|v|v.starts_with('-') ||
            (on(&self.rules["plus"])&&v.len()>1&&v.starts_with('+')) ||
            (on(&self.rules["slash"])&&v.len()>1&&v.starts_with('/')))
    }
    fn end_text(&self,from:usize)->usize{
        (from..self.words.len()).find(|j|word(self.words,*j).is_some_and(|v|contains(&self.rules["textEnds"],v))).unwrap_or(self.words.len())
    }
    fn operand(&mut self,i:usize,role:Option<&str>,count:usize)->bool{
        match role {
            Some("text")=>{if i<self.words.len(){self.result.texts.push(json!({"text":self.words[i],"at":i,"after":i+1}));}return false;}
            Some("program")=>{if i<self.words.len(){self.result.programs.push(json!({"program":self.words[i],"at":i}));}return false;}
            Some("arguments")=>return false,
            _=>{}
        }
        if num(&self.rules["textOperands"])==Some(count){
            let to=self.end_text(i);
            if to>i{
                let text=self.words[i..to].iter().map(|w|w.as_deref()).collect::<Option<Vec<_>>>().map(|w|w.join(" "));
                self.result.texts.push(json!({"text":text,"at":i,"to":to,"after":to}));return false;
            }
            for j in i..self.words.len(){
                if word(self.words,j).is_some_and(|w|contains(&self.rules["commandArguments"],w)){
                    for k in j+1..self.end_text(j+1){
                        self.result.texts.push(json!({"text":self.words[k],"at":k,"after":k+1}));
                    }
                }
            }
            let after=self.words.get(i..).unwrap_or(&[]);
            if !self.rules["commandFiles"].is_null() && (after.iter().flatten().any(|w|contains(&self.rules["commandFiles"],w)) ||
                !after.iter().flatten().any(|w|contains(&self.rules["textEnds"],w))){self.result.hidden=true;}
            return false;
        }
        self.result.operands.push(i);
        on(&self.rules["permute"])
    }
    fn from(&mut self,i:usize,role:Option<String>,count:usize){
        if !self.read.insert((i,role.clone(),count)){return;}
        let current=self.words.get(i);
        if current==Some(&None){
            if self.operand(i,role.as_deref(),count){self.from(i+1,role.clone(),count+1);}
            self.from(i+1,role.clone(),count);
            if self.is_option(i+1){return;}
            self.from(i+2,role.clone(),count);
            if let Some(next)=self.words.get(i+1){
                if !self.rules["texts"].is_null(){
                    self.result.texts.push(json!({"text":next,"at":i+1,"after":i+2}));
                    if on(&self.rules["optionsAfterTexts"]){self.from(i+2,role.clone(),count);}
                }
            }
            if self.rules["operandRoles"].as_object().is_some_and(|m|m.values().any(|v|v=="text")){self.from(i+1,Some("text".into()),count);}
            if self.rules["operandRoles"].as_object().is_some_and(|m|m.values().any(|v|v=="program")){self.from(i+1,Some("program".into()),count);}
            return;
        }
        if !self.is_option(i){
            if current.is_some(){if self.operand(i,role.as_deref(),count){self.from(i+1,role,count+1);}}
            else{self.operand(i,role.as_deref(),count);}
            return;
        }
        let opt=current.and_then(Option::as_deref).unwrap();
        if opt=="--" {
            let(mut j,mut n)=(i+1,count);
            while self.operand(j,role.as_deref(),n)&&j<self.words.len(){j+=1;n+=1;}
            return;
        }
        for reading in option_readings(opt,self.rules).into_iter().flatten(){
            if reading.uncertain&&reading.next>0&&self.is_option(i+reading.next){continue;}
            let next=if reading.role.as_deref()==Some("text")||role.as_deref()==Some("text"){Some("text".into())}else{reading.role.clone().or(role.clone())};
            let at=(reading.next==1).then_some(i+1);
            if let Some(program)=reading.program{
                let v=match at{Some(at)=>self.words.get(at).cloned(),None=>Some(Some(program))};
                if let Some(v)=v{
                    let mut rec=json!({"program":v});if let Some(at)=at{rec["at"]=json!(at);}
                    self.result.programs.push(rec);
                }
                self.from(i+1+reading.next,next,count);
                continue;
            }
            match reading.text{
                None=>self.from(i+1+reading.next,next,count),
                Some(text)=>{
                    let v=match at{Some(at)=>self.words.get(at).cloned(),None=>Some(Some(text))};
                    let Some(text)=v else{continue;};
                    let missing=text.is_none();
                    let mut rec=json!({"text":text,"after":i+1+reading.next});
                    if let Some(at)=at{rec["at"]=json!(at);}
                    self.result.texts.push(rec);
                    if on(&self.rules["optionsAfterTexts"]){self.from(i+1+reading.next,next,count);}
                    else if missing{self.from(i+1,role.clone(),count);}
                }
            }
        }
    }
}
fn read_options(words:&[Option<String>],rules:&Value)->Readings{
    let mut reader=Reader{words,rules,read:HashSet::new(),result:Readings::default()};
    reader.from(1,None,0);
    reader.result
}
fn read_words(v:&Value)->Vec<Option<String>>{
    v.as_array().expect("words").iter().map(|v|v.as_str().map(str::to_owned)).collect()
}
fn table_data()->(Value,Value){
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_wrapper_readings_linux.json")).unwrap();
    assert_eq!(fixture["upstream"],"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4");
    let mut defs=HashMap::new(); index_encoded(&fixture["tables"],&mut defs);
    let tables=decode(&fixture["tables"],&defs,&mut HashMap::new());
    (fixture,tables)
}
#[test]
fn original_shell_option_modes_exact(){
    let (fixture,tables)=table_data();
    assert_eq!(tables["PROGRAMS"]["$map"].as_array().unwrap().len(),45);
    assert_eq!(tables["TEXT_PROGRAMS"]["$map"].as_array().unwrap().len(),10);
    for row in fixture["shellModes"].as_array().unwrap(){
        let words=read_words(&row["words"]);
        let rules=&tables[if word(&words,0)==Some("fish"){"FISH_OPTIONS"}else{"BASH_OPTIONS"}];
        assert_eq!(read_options(&words,rules).json(),row["readings"],"shell option mode {}",row["id"]);
    }
}

#[derive(Clone,Debug,Default)]
struct Started{
    words:Vec<Option<String>>,
    written:Vec<String>,
    texts:Vec<String>,
    start:usize,
}
impl Started{
    fn from_row(v:&Value)->Self{
        Self{words:read_words(&v["words"]),written:strings(&v["written"]).iter().map(|s|(*s).to_owned()).collect(),texts:strings(&v["wordTexts"]).iter().map(|s|(*s).to_owned()).collect(),start:num(&v["start"]).unwrap_or(0)}
    }
    fn slice(&self,i:usize,end:usize)->Self{
        Self{words:self.words[i..end].to_vec(),written:self.written[i..end].to_vec(),texts:self.texts[i..end].to_vec(),start:self.start}
    }
    fn rest(&self,i:usize)->Self{self.slice(i,self.words.len())}
    fn json(&self)->Value{
        let name=self.words[0].as_deref().unwrap_or(&self.written[0]);
        json!({"name":name,"words":self.words,"written":self.written,"wordTexts":self.texts,"start":self.start,"nameAtRunTime":self.words[0].is_none()})
    }
    fn append(&mut self,other:Self){
        self.words.extend(other.words);self.written.extend(other.written);self.texts.extend(other.texts);
    }
}
fn normalized(s:&str)->String{s.rsplit('/').next().unwrap_or(s).to_lowercase()}
fn subcommand<'a>(word:Option<&str>,rules:&'a Value)->Option<&'a Value>{
    let word=word.filter(|w|!w.is_empty())?;
    let map=&rules["subcommands"];
    if let Some(exact)=table_map(map,word){return Some(exact);}
    let mut ids=HashSet::new();let mut result=None;
    for pair in map["$map"].as_array()?{
        if pair[0].as_str().is_some_and(|n|n.starts_with(word)){
            let id=pair[1]["$identity"].as_u64()?;
            if ids.insert(id){result=Some(&pair[1]);}
        }
    }
    if ids.len()==1{result}else{None}
}
// Exact original scan for a literal assignment '=' outside expansions.
// The fixture's dynamic words preserve their written text separately.
fn written_equals(text:&str)->bool{
    let a=text.chars().collect::<Vec<_>>();
    let mut depth=0;let mut i=0;
    while i<a.len(){
        let c=a[i];
        if c=='\\'{
            i+=1;
            if depth==0&&a.get(i)==Some(&'='){return true;}
        }else if c=='\''&&depth==0{
            let Some(close)=(i+1..a.len()).find(|j|a[*j]=='\'') else{return false;};
            if a[i+1..close].contains(&'='){return true;}i=close;
        }else if c=='`'||(c=='%'&&depth==0){
            if let Some(close)=(i+1..a.len()).find(|j|a[*j]==c){i=close;}
        }else if c=='$'&&matches!(a.get(i+1),Some('{'|'(')){
            depth+=1;i+=1;
        }else if depth>0&&matches!(c,'{'|'('){depth+=1;}
        else if depth>0&&matches!(c,'}'|')'){depth-=1;}
        else if c=='='&&depth==0{return true;}
        i+=1;
    }
    false
}
fn env_split_reference(text:&str)->Started{
    // Char-based offsets match the original source substrings at UTF-8
    // boundaries; preserve written and expanded text separately.
    let a=text.chars().collect::<Vec<_>>();let mut result=Started::default();
    let(mut current,mut expanded,mut start,mut quote)=(None::<Option<String>>,String::new(),0,None::<char>);
    fn add(current:&mut Option<Option<String>>,expanded:&mut String,start:&mut usize,value:Option<&str>,at:usize,as_text:&str){
        if current.is_none(){*current=Some(Some(String::new()));expanded.clear();*start=at;}
        if let Some(Some(word))=current{if let Some(value)=value{word.push_str(value);}else{*current=Some(None);}}
        expanded.push_str(as_text);
    }
    fn end(current:&mut Option<Option<String>>,expanded:&mut String,start:usize,at:usize,a:&[char],out:&mut Started){
        if let Some(word)=current.take(){out.words.push(word);out.written.push(a[start..at].iter().collect());out.texts.push(expanded.clone());}
    }
    let mut i=0;
    while i<a.len(){
        let c=a[i];
        if quote==Some('\''){
            if c=='\''{quote=None;}
            else if c=='\\'&&matches!(a.get(i+1),Some('\\'|'\'')){
                let val=a[i+1].to_string(); add(&mut current,&mut expanded,&mut start,Some(&val),i,&val);i+=1;
            }else{let val=c.to_string();add(&mut current,&mut expanded,&mut start,Some(&val),i,&val);}
            i+=1;continue;
        }
        if c=='\\'{
            let at=i;i+=1;
            let next=a.get(i).copied();
            if next.is_none()||next==Some('c'){end(&mut current,&mut expanded,start,at,&a,&mut result);return result;}
            let next=next.unwrap();
            if next=='_'&&quote.is_none(){end(&mut current,&mut expanded,start,at,&a,&mut result);}
            else{
                let ch=match next{'f'=>'\x0c','n'=>'\n','r'=>'\r','t'=>'\t','v'=>'\x0b','_'=>' ',x=>x};
                let val=ch.to_string();add(&mut current,&mut expanded,&mut start,Some(&val),at,&val);
            }
            i+=1;continue;
        }
        if quote==Some(c){quote=None;i+=1;continue;}
        if quote.is_none()&&matches!(c,'"'|'\''){
            quote=Some(c);add(&mut current,&mut expanded,&mut start,Some(""),i,"");i+=1;continue;
        }
        if c=='$'&&a.get(i+1)==Some(&'{'){
            if let Some(close)=(i+1..a.len()).find(|j|a[*j]=='}'){
                let raw:String=a[i..=close].iter().collect();add(&mut current,&mut expanded,&mut start,None,i,&raw);i=close+1;continue;
            }
        }
        if quote.is_none()&&matches!(c,' '| '\t'|'\n'|'\x0b'|'\x0c'|'\r'){
            end(&mut current,&mut expanded,start,i,&a,&mut result);i+=1;continue;
        }
        if quote.is_none()&&c=='#'&&current.is_none(){break;}
        let val=c.to_string();add(&mut current,&mut expanded,&mut start,Some(&val),i,&val);i+=1;
    }
    end(&mut current,&mut expanded,start,a.len(),&a,&mut result);
    result
}
fn posix_programs(command:&Started,rules:&Value)->Vec<Started>{
    let words=&command.words;
    if word(words,1).is_some_and(|w|contains(&rules["noProgramWords"],&w.to_lowercase())){return vec![];}
    if !rules["programAfter"].is_null(){
        let after=&rules["programAfter"];let mut programs=vec![];let mut command_end=0;let mut i=1;
        while i<words.len(){
            let w=word(words,i);
            if w.is_some_and(|w|!contains(&after["words"],w)){
                if i>=command_end&&w.is_some_and(|w|contains(&after["values"],w)){i+=1;}
                i+=1;continue;
            }
            if w.is_none()&&i<command_end{i+=1;continue;}
            let stop=(i+1..words.len()).find(|j|word(words,*j).is_some_and(|v|contains(&after["ends"],v))).unwrap_or(words.len());
            if w.is_none(){programs.push(command.slice(i,stop));}else{command_end=command_end.max(stop);}
            if stop>i+1{programs.push(command.slice(i+1,stop));}
            i+=1;
        }
        return programs;
    }
    let read=read_options(words,rules);
    if !rules["programOptions"].is_null(){
        let end=words.iter().position(|w|w.as_deref()==Some("--"));
        let args=end.map(|i|i+1).unwrap_or(words.len());
        let mut named=read.programs;
        if named.is_empty()&&end.is_some(){
            if let Some(fallback)=rules["programOptions"]["default"].as_str(){named.push(json!({"program":fallback}));}
        }
        return named.iter().map(|named|{
            let program=named["program"].as_str().map(str::to_owned);
            let at=num(&named["at"]);
            let written=at.map(|i|command.written[i].clone()).unwrap_or_else(||program.clone().unwrap_or_default());
            let text=at.map(|i|command.texts[i].clone()).unwrap_or_else(||program.clone().unwrap_or_default());
            let mut p=Started{words:vec![program],written:vec![written],texts:vec![text],start:command.start};
            p.append(command.rest(args));p
        }).collect();
    }
    let remote=|i:usize|words[1..=i].iter().flatten().any(|word|strings(&rules["remote"]).iter().any(|prefix|word.starts_with(prefix)));
    let mut indices=vec![];
    let mut push=|i|{if !indices.contains(&i){indices.push(i);}};
    for mut i in read.operands{
        while on(&rules["assignments"])&&i<words.len()&&words[i].as_deref().unwrap_or(&command.written[i]).contains('='){
            if words[i].is_none()&&!written_equals(&command.written[i])&&!remote(i){push(i);}
            i+=1;
        }
        if on(&rules["beforeOptional"])&&i<words.len(){push(i);}
        i+=num(&rules["before"]).unwrap_or(0);
        if i<words.len()&&!remote(i){push(i);}
    }
    let mut programs=vec![];
    for i in indices{
        if let Some(rule)=subcommand(word(words,i),rules){programs.extend(posix_programs(&command.rest(i),rule));}
        else{programs.push(command.rest(i));}
    }
    for text in read.texts{
        if let Some(text_value)=text["text"].as_str(){
            let mut c=command.slice(0,1);c.append(env_split_reference(text_value));
            c.append(command.rest(num(&text["after"]).unwrap()));
            programs.extend(posix_programs(&c,rules));
        }
    }
    programs
}
fn direct_children(command:&Started,shell:&str,tables:&Value)->Vec<Started>{
    let Some(program)=word(&command.words,0).map(normalized) else{return vec![];};
    if program=="runuser"{
        let rules=&table_map(&tables["TEXT_PROGRAMS"],"runuser").unwrap()["rules"];
        return read_options(&command.words,rules).programs.iter().filter_map(|v|num(&v["at"]).map(|at|command.rest(at))).collect();
    }
    let rules=table_map(&tables["PROGRAMS"],&program).or_else(||table_map(&tables["POSIX_SHELL_COMMANDS"],&program))
        .or_else(||if normalized(shell)=="fish"{table_map(&tables["FISH_COMMANDS"],&program)}else{None});
    rules.map(|rules|posix_programs(command,rules)).unwrap_or_default()
}
fn running_many(commands:Vec<Started>,shell:&str,tables:&Value)->Vec<Value>{
    fn add(command:Started,shell:&str,tables:&Value,seen:&mut HashSet<String>,out:&mut Vec<Value>){
        let key=json!([command.start,command.words,command.written,null]).to_string();
        if !seen.insert(key){return;}
        out.push(command.json());
        if command.words[0].is_none(){return;}
        for child in direct_children(&command,shell,tables){add(child,shell,tables,seen,out);}
    }
    let mut result=vec![];let mut seen=HashSet::new();for command in commands{add(command,shell,tables,&mut seen,&mut result);}result
}
#[test]
fn original_wrapper_started_programs_exact(){
    let(fixture,tables)=table_data();
    let rows=fixture["results"].as_array().unwrap();
    assert_eq!(rows.len(),40);
    for row in rows{
        let actual=running_many(vec![Started::from_row(&row["found"])],row["shell"].as_str().unwrap(),&tables);
        assert_eq!(json!(actual),row["started"],"wrapper reading {}",row["id"]);
    }
}

#[test]
fn actual_posix_direct_vectors_expand_with_generic_tables(){
    let (_,tables)=table_data();
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_posix_raw_readings.json")).unwrap();
    let mut count=0;
    let mut parse_errors=0;
    for row in fixture["results"].as_array().unwrap(){
        assert!(row.get("stageError").is_none(),"original stage error");
        if row["reading"].get("parseError").is_some(){parse_errors+=1;continue;}
        let direct=row["direct"].as_array().unwrap().iter().map(Started::from_row).collect::<Vec<_>>();
        let actual=running_many(direct,row["shell"].as_str().unwrap(),&tables);
        assert_eq!(json!(actual),row["running"],"generic expansion of original raw POSIX vectors {}",row["id"]);
        count+=1;
    }
    assert_eq!(count,176);
    assert_eq!(parse_errors,1);
}

#[test]
fn original_known_rules_are_checked_before_any_nested_text(){
    let (_,tables)=table_data();
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_posix_raw_readings.json")).unwrap();
    let mut checked=0;
    let mut deferred=0;
    for row in fixture["results"].as_array().unwrap(){
        if row["reading"].get("parseError").is_some(){continue;}
        let direct=row["direct"].as_array().unwrap().iter().map(Started::from_row).collect::<Vec<_>>();
        let actual=running_many(direct,row["shell"].as_str().unwrap(),&tables);
        let blocked=strings(&row["blocked"]);
        let reviewed=strings(&row["reviewed"]);
        let matched=actual.iter().filter(|f|f["nameAtRunTime"]==false).find_map(|f|{
            let exe=normalized(f["name"].as_str()?);
            blocked.iter().find(|r|!reviewed.contains(r)&&normalized(r)==exe)
                .map(|r|json!({"verdict":"blocked","name":r,"detectedExecutable":exe,"reader":"posix"}))
        });
        if let Some(decision)=matched{
            // This stage must win even when an earlier nested shell text
            // would contain a different blocked rule.
            assert_eq!(decision,row["decision"],"known-first ordering {}",row["id"]);
            checked+=1;
        }else{deferred+=1;}
    }
    assert_eq!(checked,109);
    assert_eq!(deferred,67);
}

pub(crate) fn expand_candidate_reader(reading:&Value,shell:&str)->(Value,Value){
    let (_,tables)=table_data();
    let functions=reading["functions"].as_array().unwrap();
    let direct=reading["commands"].as_array().unwrap().iter().filter(|f|{
        let Some(name)=f["words"][0].as_str() else{return true;};
        if name.contains(['/', '\\']){return true;}
        !functions.iter().any(|func|func["name"]==name&&
            f["start"].as_u64().unwrap()>=func["end"].as_u64().unwrap())
    }).cloned().collect::<Vec<_>>();
    let running=running_many(direct.iter().map(Started::from_row).collect(),shell,&tables);
    (json!(direct),json!(running))
}
pub(crate) fn known_first_decision(running:&Value,blocked:&Value,reviewed:&Value)->Option<Value>{
    let blocked=strings(blocked);
    let reviewed=strings(reviewed);
    running.as_array()?.iter().filter(|f|f["nameAtRunTime"]==false).find_map(|f|{
        let exe=normalized(f["name"].as_str()?);
        blocked.iter().find(|r|!reviewed.contains(r)&&normalized(r)==exe)
            .map(|r|json!({"verdict":"blocked","name":r,"detectedExecutable":exe,"reader":"posix"}))
    })
}

// Exact frozen POSIX nested-text and script-file mode readers. Cross-platform
// embedded PowerShell/CMD text stays explicitly outside this experiment.
fn unique_push<T:PartialEq>(values:&mut Vec<T>,value:T){if !values.contains(&value){values.push(value);}}
fn readings_run(read:&Readings,found:&Started,script:bool)->Value{
    let mut texts=vec![];
    for t in &read.texts{
        let text=if let Some(at)=num(&t["at"]){
            if let Some(to)=num(&t["to"]){found.texts[at..to].join(" ")}else{found.texts[at].clone()}
        }else{t["text"].as_str().unwrap_or("").to_owned()};
        unique_push(&mut texts,text);
    }
    let mut after=vec![];
    for at in &read.operands{if *at<found.words.len(){unique_push(&mut after,found.words[*at].clone());}}
    let unknown=read.hidden||read.texts.iter().any(|t|num(&t["at"]).is_some()&&t["text"].is_null())||
        after.contains(&None)||(script&&after.len()>1);
    let mut out=json!({"texts":texts});
    if unknown{out["file"]=Value::Null;}
    else if script&&after.len()==1{out["file"]=json!(after[0]);}
    out
}
fn posix_shell_run(found:&Started,program:&str,tables:&Value)->Value{
    let rules=&tables[if program=="fish"{"FISH_OPTIONS"}else{"BASH_OPTIONS"}];
    readings_run(&read_options(&found.words,rules),found,true)
}
fn text_program_run(found:&Started,program:&str,tables:&Value)->Value{
    let Some(entry)=table_map(&tables["TEXT_PROGRAMS"],program)else{return json!({"texts":[]});};
    let rules=&entry["rules"];
    let mut read=read_options(&found.words,rules);
    let first=read.operands.iter().copied().min().unwrap_or(found.words.len()).min(found.words.len());
    let mut indices=read.operands.clone();
    if let Some(separator)=rules["separator"].as_str(){
        for (j,word) in found.words.iter().enumerate(){if j>first&&word.as_deref()==Some(separator){unique_push(&mut indices,j+1);}}
    }
    for at in indices{
        if let Some(sub)=subcommand(word(&found.words,at),rules){
            let own=read_options(&found.words[at..],sub);
            read.hidden|=own.hidden;
            for mut t in own.texts{
                t["after"]=json!(num(&t["after"]).unwrap()+at);
                if let Some(v)=num(&t["at"]){t["at"]=json!(v+at);}
                if let Some(v)=num(&t["to"]){t["to"]=json!(v+at);}
                read.texts.push(t);
            }
        }
    }
    let mut run=readings_run(&read,found,false);
    let shell=entry["shell"].as_str().unwrap();
    run["shell"]=json!(shell);
    let arguments=if let Some(after)=num(&rules["shellArgumentsAfter"]){
        let mut indices=read.operands.clone();indices.sort_unstable();indices.dedup();
        indices.into_iter().skip(after).filter(|i|*i<found.words.len()).collect::<Vec<_>>()
    }else{vec![]};
    if !run["texts"].as_array().unwrap().is_empty()||arguments.is_empty(){return run;}
    let mut shell_words=Started{words:vec![Some(shell.into())],written:vec![shell.into()],texts:vec![shell.into()],start:found.start};
    for at in arguments{shell_words.words.push(found.words[at].clone());shell_words.written.push(found.written[at].clone());shell_words.texts.push(found.texts[at].clone());}
    let inner=posix_shell_run(&shell_words,shell,tables);
    let mut texts=run["texts"].as_array().unwrap().clone();
    for text in inner["texts"].as_array().unwrap(){unique_push(&mut texts,text.clone());}
    run["texts"]=json!(texts);
    if !(run.get("file").is_some()&&run["file"].is_null()){
        if let Some(file)=inner.get("file"){run["file"]=file.clone();}
    }
    run
}
pub(crate) fn stage_tables()->Value{table_data().1}
pub(crate) fn posix_stage(found:&Value,tables:&Value)->Option<Value>{
    let started=Started::from_row(found);
    let name=found["name"].as_str()?;
    let program=normalized(name);
    let mut same=json!({"texts":[]});
    let mut nested=json!({"texts":[]});
    let mut unseen=vec![];
    if let Some(rules)=table_map(&tables["SAME_SHELL_PROGRAMS"],&program){
        same=readings_run(&read_options(&started.words,rules),&started,false);
        if same["texts"].as_array().is_some_and(|a|a.iter().any(|v|v=="!!")){same=json!({"texts":[],"file":null});}
    }else if program=="eval"{
        let from=if word(&started.words,1)==Some("--"){2}else{1};
        if from<started.words.len(){same["texts"]=json!([started.texts[from..].join(" ")]);}
        if started.words.get(from..).unwrap_or(&[]).contains(&None){same["file"]=Value::Null;}
    }
    const SHELLS:&[&str]=&["bash","sh","dash","zsh","ksh","ksh93","mksh","ash","fish"];
    if SHELLS.contains(&program.as_str()){
        nested=posix_shell_run(&started,&program,tables);
    }else if matches!(program.as_str(),"cmd"|"cmd.exe"|"pwsh"|"pwsh.exe"|"powershell"|"powershell.exe"){
        return None;
    }else{nested=text_program_run(&started,&program,tables);}
    if found["nameAtRunTime"]==true{
        unseen.push(json!({"what":name,"inFile":false}));
    }else{
        if matches!(program.as_str(),"source"|"."){
            if let Some(file)=started.words.get(1){
                unseen.push(match file{Some(file)=>json!({"what":file,"inFile":true}),None=>json!({"what":name,"inFile":false})});
            }
        }else{
            let args=started.words.iter().skip(1).map(Option::as_deref).collect::<Vec<_>>();
            let written=started.written.iter().skip(1).map(|w|Some(w.as_str())).collect::<Vec<_>>();
            let files=crate::shell_script_files::files(&program,&args,&written);
            if files.is_empty()&&nested.get("shell").is_some(){
                if let Some(file)=nested["file"].as_str(){unseen.push(json!({"what":file,"inFile":true}));}
            }
            for file in files{
                unseen.push(match file{Some(file)=>json!({"what":file,"inFile":true}),None=>json!({"what":name,"inFile":false})});
            }
        }
        let unknown=(same.get("file").is_some()&&same["file"].is_null())||
            (nested.get("file").is_some()&&nested["file"].is_null());
        if unknown&&!unseen.iter().any(|v|v["what"]==name&&v["inFile"]==false){unseen.push(json!({"what":name,"inFile":false}));}
    }
    Some(json!({"found":found,"sameShell":same,"nestedShell":nested,"unseen":unseen}))
}
