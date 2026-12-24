//! Experimental structural POSIX reader over the real brush AST and word AST.
//! Never authorizes or executes commands. Compare raw original vectors first.
use brush_parser::{Parser,ParserOptions,word::{self,WordPiece,WordPieceWithSource}};
use serde_json::{Value,json};
use std::{io::Cursor,collections::HashSet};

#[derive(Clone,Debug)]
struct ParsedWord { value:Option<String>,written:String,text:String,pos:usize,vanish:bool }
#[derive(Default)]
struct PieceValue { text:String, dynamic:bool, vanish:bool }
struct Collector { commands:Vec<Value>, unsupported:Vec<String> }
fn size(s:&str)->usize{s.chars().count()}
fn span(s:&str,a:usize,b:usize)->String{s.chars().skip(a).take(b.saturating_sub(a)).collect()}
fn local_start(v:&Value)->Option<usize>{v["loc"]["start"]["index"].as_u64().map(|x|x as usize)}
fn local_end(v:&Value)->Option<usize>{v["loc"]["end"]["index"].as_u64().map(|x|x as usize)}
fn first_location(v:&Value)->Option<usize>{
    if let Some(p)=local_start(v){return Some(p);}
    match v{Value::Array(a)=>a.iter().filter_map(first_location).min(),Value::Object(m)=>m.values().filter_map(first_location).min(),_=>None}
}
fn ansi_c(text:&str)->Option<String>{
    let a=text.chars().collect::<Vec<_>>();let mut out=String::new();let mut i=0;
    while i<a.len(){
        if a[i]!='\\'{out.push(a[i]);i+=1;continue;}
        i+=1;let c=*a.get(i)?;
        match c{
            'a'=>out.push('\x07'),'b'=>out.push('\x08'),'e'|'E'=>out.push('\x1b'),'f'=>out.push('\x0c'),
            'n'=>out.push('\n'),'r'=>out.push('\r'),'t'=>out.push('\t'),'v'=>out.push('\x0b'),
            '\\'|'\''|'"'|'?'=>out.push(c),
            'x'|'u'|'U'=>{
                let max=match c{'x'=>2,'u'=>4,_=>8};let mut n=0;let mut count=0;
                while count<max&&i+1<a.len(){let Some(d)=a[i+1].to_digit(16)else{break;};n=n*16+d;count+=1;i+=1;}
                if count==0{return None;}out.push(char::from_u32(n)?);
            }
            '0'..='7'=>{
                let mut n=c.to_digit(8)?;let mut k=1;while k<3&&i+1<a.len(){let Some(d)=a[i+1].to_digit(8)else{break;};n=n*8+d;k+=1;i+=1;}
                out.push(char::from_u32(n)?);
            }
            _=>{out.push('\\');out.push(c);}
        }
        i+=1;
    }
    Some(out)
}
fn brace_expanded(parts:&[word::BraceExpressionOrText])->Option<Vec<String>>{
    let mut product=vec![String::new()];
    for part in parts{
        let alternatives=match part{
            word::BraceExpressionOrText::Text(s)=>vec![s.clone()],
            word::BraceExpressionOrText::Expr(members)=>{
                let mut result=vec![];
                for member in members{
                    match member{
                        word::BraceExpressionMember::Child(parts)=>result.extend(brace_expanded(parts)?),
                        word::BraceExpressionMember::CharSequence{start,end,increment,..}=>{
                            let mut n=*start as i64;let end=*end as i64;let step=(*increment as i64).abs().max(1)*(if n<=end{1}else{-1});
                            while (step>0&&n<=end)||(step<0&&n>=end){if result.len()>1024{return None;}result.push(char::from_u32(n as u32)?.to_string());n+=step;}
                        }
                        _=>return None,
                    }
                }
                result
            }
        };
        let mut next=vec![];
        for p in &product{for a in &alternatives{if next.len()>1024{return None;}next.push(format!("{p}{a}"));}}
        product=next;
    }
    Some(product)
}
impl Collector{
    fn parse_nested(&mut self,text:&str,base:usize,fixed:Option<usize>){
        let mut parser=Parser::new(Cursor::new(text.as_bytes()),&ParserOptions::default());
        match parser.parse_program(){
            Ok(ast)=>match serde_json::to_value(ast){Ok(ast)=>self.walk(&ast,text,base,fixed),Err(e)=>self.unsupported.push(format!("AST serialization: {e}"))},
            Err(e)=>self.unsupported.push(format!("nested parse: {e:?}")),
        }
    }
    fn pieces(&mut self,pieces:&[WordPieceWithSource],raw:&str,pos:usize,fixed:Option<usize>,collect:bool)->PieceValue{
        let mut result=PieceValue{text:String::new(),dynamic:false,vanish:!pieces.is_empty()};
        for p in pieces{
            let piece_raw=span(raw,p.start_index,p.end_index);
            let at=pos+p.start_index;
            let mut value=PieceValue::default();
            match &p.piece{
                WordPiece::Text(t)|WordPiece::SingleQuotedText(t)=>value.text=t.clone(),
                WordPiece::EscapeSequence(t)=>value.text=t.strip_prefix('\\').unwrap_or(t).to_owned(),
                WordPiece::AnsiCQuotedText(t)=>match ansi_c(t){Some(v)=>value.text=v,None=>self.unsupported.push("ANSI-C escape".into())},
                WordPiece::DoubleQuotedSequence(inner)|WordPiece::GettextDoubleQuotedSequence(inner)=>{
                    value=self.pieces(inner,raw,pos,fixed,collect);value.vanish=false;
                }
                WordPiece::CommandSubstitution(text)=>{
                    value.text=piece_raw;value.dynamic=true;value.vanish=true;
                    if collect{self.parse_nested(text,at+2,fixed);}
                }
                WordPiece::BackquotedCommandSubstitution(text)=>{
                    value.text=piece_raw;value.dynamic=true;value.vanish=true;
                    if collect{self.parse_nested(text,at+1,Some(fixed.unwrap_or(at)));}
                }
                WordPiece::ParameterExpansion(expr)=>{
                    if collect&&(piece_raw.contains("$(")||piece_raw.contains('`')){
                        // Obtain the inner word from the typed parameter
                        // expression, and verify it is the exact source suffix.
                        // This handles default/assignment/alternate/error words;
                        // other parameter expressions remain explicitly unsupported.
                        let typed=serde_json::to_value(expr).ok();
                        let nested=typed.as_ref().and_then(|v|v.as_object()).and_then(|m|m.values().next())
                            .and_then(|v|["default_value","alternative_value","error_message"].iter().find_map(|k|v[*k].as_str()));
                        if let Some(inner)=nested{
                            if let Some(prefix)=piece_raw.strip_suffix('}').and_then(|s|s.strip_suffix(inner)){
                                self.words(inner,at+size(prefix),fixed,false,true);
                            }else{self.unsupported.push("parameter source span".into());}
                        }else{self.unsupported.push("parameter-nested expression kind".into());}
                    }
                    value.text=piece_raw;value.dynamic=true;value.vanish=true;
                }
                WordPiece::ArithmeticExpression(expr)=>{
                    if collect&&(expr.value.contains("$(")||expr.value.contains('`')){
                        // The native word AST exposes the unexpanded arithmetic
                        // expression's source. Parse its expansion pieces only.
                        if let Some(inner)=piece_raw.strip_prefix("$((").and_then(|s|s.strip_suffix("))")){
                            if inner==expr.value || inner.trim()==expr.value.trim(){
                                self.words(inner,at+3,fixed,false,true);
                            }else{self.unsupported.push("arithmetic source span".into());}
                        }else{self.unsupported.push("arithmetic expression mode".into());}
                    }
                    value.text=piece_raw;value.dynamic=true;
                }
                _=>{self.unsupported.push(format!("unimplemented word piece {:?}",p.piece));value.text=piece_raw;value.dynamic=true;}
            }
            result.text.push_str(&value.text);result.dynamic|=value.dynamic;result.vanish&=value.vanish;
        }
        result
    }
    fn words(&mut self,raw:&str,pos:usize,fixed:Option<usize>,heredoc:bool,collect:bool)->Vec<ParsedWord>{
        let parsed=if heredoc{word::parse_heredoc(raw,&ParserOptions::default())}else{word::parse(raw,&ParserOptions::default())};
        let Ok(pieces)=parsed else{self.unsupported.push("word parse".into());return vec![];};
        let original=self.pieces(&pieces,raw,pos,fixed,collect);
        if !heredoc&&raw.contains('{'){
            if let Ok(Some(parts))=word::parse_brace_expansions(raw,&ParserOptions::default()){
                if parts.iter().any(|part|matches!(part,word::BraceExpressionOrText::Expr(_))){
                    let Some(expanded)=brace_expanded(&parts)else{self.unsupported.push("brace range/limits".into());return vec![];};
                    let mut words=vec![];
                    for exp in expanded{
                        if exp.is_empty(){continue;}
                        let Ok(pieces)=word::parse(&exp,&ParserOptions::default())else{self.unsupported.push("brace word parse".into());continue;};
                        let part=self.pieces(&pieces,&exp,pos,fixed,false);
                        words.push(ParsedWord{value:(!part.dynamic).then(||part.text.clone()),written:raw.to_owned(),
                            text:if part.dynamic{original.text.clone()}else{part.text},pos,vanish:part.vanish});
                    }
                    return words;
                }
            }
        }
        vec![ParsedWord{value:(!original.dynamic).then(||original.text.clone()),written:raw.to_owned(),text:original.text,pos,vanish:original.vanish}]
    }
    fn append_word(&mut self,words:&mut Vec<ParsedWord>,node:&Value,base:usize,fixed:Option<usize>){
        if let (Some(raw),Some(pos))=(node["value"].as_str(),local_start(node)){words.extend(self.words(raw,base+pos,fixed,false,true));}
    }
    fn walk(&mut self,node:&Value,source:&str,base:usize,fixed:Option<usize>){
        match node{
            Value::Array(items)=>for item in items{self.walk(item,source,base,fixed);},
            Value::Object(map)=>{
                if let Some(simple)=map.get("Simple"){
                    let mut words=vec![];
                    let first_pos=first_location(simple).unwrap_or(0);
                    // Prefix assignments/redirections are not arguments, but
                    // their command substitutions are still read.
                    if let Some(parts)=simple["prefix"].as_array(){for part in parts{self.walk(part,source,base,fixed);}}
                    self.append_word(&mut words,&simple["word_or_name"],base,fixed);
                    let first_word_pos=words.first().map(|w|w.pos);
                    // Bash declaration-command assignment arguments are
                    // Assignment nodes in unbash, not command Word args.
                    // Still parse their nested substitutions below.
                    let declaration=words.first().and_then(|w|w.value.as_deref()).is_some_and(|w|["alias","declare","typeset","export","readonly","local"].contains(&w));
                    if let Some(parts)=simple["suffix"].as_array(){
                        for part in parts{
                            if let Some(w)=part.get("Word"){self.append_word(&mut words,w,base,fixed);}
                            else if let Some(w)=part.get("AssignmentWord"){
                                if declaration{let mut ignored=vec![];self.append_word(&mut ignored,&w[1],base,fixed);}
                                else{self.append_word(&mut words,&w[1],base,fixed);}
                            }
                            else if let Some(sub)=part.get("ProcessSubstitution"){
                                if let (Some(start),Some(end))=(local_start(&sub[1]),local_end(&sub[1])){
                                    let from=start.saturating_sub(1);let raw=span(source,from,end);
                                    words.push(ParsedWord{value:None,written:raw.clone(),text:raw,pos:base+from,vanish:false});
                                    self.walk(&sub[1],source,base,fixed);
                                }else{self.unsupported.push("process substitution position".into());}
                            }else{self.walk(part,source,base,fixed);}
                        }
                    }
                    // Assignment-only commands have no executable.
                    if simple["word_or_name"].is_null(){return;}
                    let mut runtime_sources=HashSet::new();
                    for i in 0..words.len(){
                        let name=&words[i];let remaining=&words[i..];
                        if name.value.is_some()||runtime_sources.insert(name.pos){
                            let start=fixed.unwrap_or(if Some(name.pos)==first_word_pos{base+first_pos}else{name.pos});
                            self.commands.push(json!({
                                "name":name.value.as_ref().unwrap_or(&name.written),"nameAtRunTime":name.value.is_none(),"start":start,
                                "words":remaining.iter().map(|w|w.value.clone()).collect::<Vec<_>>(),
                                "written":remaining.iter().map(|w|&w.written).collect::<Vec<_>>(),
                                "wordTexts":remaining.iter().map(|w|&w.text).collect::<Vec<_>>()
                            }));
                        }
                        if !name.vanish{break;}
                    }
                    return;
                }
                if let Some(f)=map.get("Function"){self.walk(&f["body"],source,base,fixed);return;}
                if let Some(w)=map.get("AssignmentWord"){let mut ignored=vec![];self.append_word(&mut ignored,&w[1],base,fixed);return;}
                if let Some(doc)=map.get("HereDocument"){
                    if doc[1]["requires_expansion"]==true{
                        if let (Some(raw),Some(pos))=(doc[1]["doc"]["value"].as_str(),local_start(&doc[1]["doc"])){
                            self.words(raw,base+pos,fixed,true,true);
                        }
                    }
                    return;
                }
                if let (Some(raw),Some(pos))=(node["value"].as_str(),local_start(node)){
                    self.words(raw,base+pos,fixed,false,true);return;
                }
                for value in map.values(){self.walk(value,source,base,fixed);}
            }
            _=>{}
        }
    }
}
fn functions(ast:&Value,commands:&[Value])->Vec<Value>{
    let runners=["eval","emulate","trap","mapfile","readarray",".","source","alias"];
    let prefixes=["builtin","command","noglob","nocorrect"];
    if commands.iter().any(|c|{
        let words=c["words"].as_array().unwrap();let mut i=0;
        while words.get(i).and_then(Value::as_str).is_some_and(|w|prefixes.contains(&w)){
            i+=1;while words.get(i).and_then(Value::as_str).is_some_and(|w|w.starts_with('-')){i+=1;}
        }
        match words.get(i){Some(Value::Null)=>true,Some(w)=>w.as_str().is_some_and(|w|runners.contains(&w)),None=>false}
    }){return vec![];}
    let mut found=vec![];
    let Some(lines)=ast["complete_commands"].as_array()else{return found;};
    for line in lines{let Some(statements)=line.as_array()else{continue;};for statement in statements{
        if statement[1]!="Sequence"{continue;}
        let and_or=&statement[0];let Some(seq)=and_or["first"]["seq"].as_array()else{continue;};
        if seq.len()!=1||and_or.get("rest").is_some_and(|v|v.as_array().is_some_and(|a|!a.is_empty())){continue;}
        let Some(f)=seq[0].get("Function")else{continue;};let Some(name)=f["fname"]["value"].as_str()else{continue;};
        let Some(body)=f["body"][0].as_object().and_then(|m|m.values().next())else{continue;};
        let Some(end)=local_end(body)else{continue;};
        let removed=commands.iter().any(|c|{
            let words=c["words"].as_array().unwrap();
            words.iter().position(|w|w.as_str().is_some_and(|s|["unset","unfunction","unhash","disable"].contains(&s)))
                .is_some_and(|at|words[at+1..].iter().any(|w|w.is_null()||w==name))
        });
        if !removed{found.push(json!({"name":name,"end":end}));}
    }}
    found
}
pub fn read(source:&str)->Result<(Value,Vec<String>),String>{
    let mut parser=Parser::new(Cursor::new(source.as_bytes()),&ParserOptions::default());
    let ast=parser.parse_program().map_err(|e|format!("{e:?}"))?;
    let ast=serde_json::to_value(ast).map_err(|e|e.to_string())?;
    let mut collector=Collector{commands:vec![],unsupported:vec![]};collector.walk(&ast,source,0,None);
    collector.commands.sort_by_key(|v|v["start"].as_u64().unwrap_or(0));
    let funcs=functions(&ast,&collector.commands);
    Ok((json!({"commands":collector.commands,"functions":funcs}),collector.unsupported))
}
#[test]
fn raw_posix_structural_candidate(){
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_posix_raw_readings.json")).unwrap();
    let(mut compared,mut unsupported,mut mismatches,mut syntax)=(0,vec![],vec![],0);
    let (mut expanded,mut known_first)=(0,0);
    for row in fixture["results"].as_array().unwrap(){
        let id=row["id"].as_str().unwrap();
        let expected=&row["reading"];
        match read(row["command"].as_str().unwrap()){
            Err(_) if expected.get("parseError").is_some()=>syntax+=1,
            Err(error)=>mismatches.push(format!("{id}: unexpected parse error {error}")),
            Ok((_,reasons)) if !reasons.is_empty()=>unsupported.push(format!("{id}: {}",reasons.join(", "))),
            Ok((actual,_))=>{
                compared+=1;
                if actual!=*expected{mismatches.push(format!("{id}: actual={actual} expected={expected}"));}
                else {
                    let (direct,running)=crate::wrapper_options::expand_candidate_reader(&actual,row["shell"].as_str().unwrap());
                    if direct!=row["direct"]||running!=row["running"]{mismatches.push(format!("{id}: candidate wrapper expansion differs"));}
                    else {
                        expanded+=1;
                        if let Some(decision)=crate::wrapper_options::known_first_decision(&running,&row["blocked"],&row["reviewed"]){
                            if decision!=row["decision"]{mismatches.push(format!("{id}: known first decision differs"));}
                            else{known_first+=1;}
                        }
                    }
                }
            }
        }
    }
    eprintln!("Raw POSIX AST reader: {compared} compared, {syntax} syntax error, {} unsupported, {} vector differences",unsupported.len(),mismatches.len());
    eprintln!("Actual Rust AST -> own functions -> original-table expansion: {expanded} vectors; {known_first} direct-known decisions");
    for reason in &unsupported{eprintln!("UNSUPPORTED {reason}");}
    for mismatch in &mismatches{eprintln!("DIFFERENCE {mismatch}");}
    assert!(mismatches.is_empty(),"non-identical supported AST vectors");
    assert!(unsupported.is_empty(),"current oracle unsupported rows");
    assert_eq!((compared,syntax,expanded,known_first),(176,1,176,109));
}

fn ordered_check(command:&str,shell:&str,blocked:&Value,reviewed:&Value,tables:&Value,depth:usize)->Option<Value>{
    if depth>64{return None;}
    let reading=match read(command){
        Ok((reading,reasons)) if reasons.is_empty()=>reading,
        Ok(_)=>return None,
        Err(error)=>{
            // Original parse error spelling for this recognized tokenizer
            // failure. Other parser failure translations are not yet covered.
            if error.contains("UnterminatedSingleQuote"){
                return Some(json!({"verdict":"failed","reason":"unterminated single quote","failureCategory":"parse_error","reader":"posix"}));
            }
            return None;
        }
    };
    let (_,running)=crate::wrapper_options::expand_candidate_reader(&reading,shell);
    if let Some(result)=crate::wrapper_options::known_first_decision(&running,blocked,reviewed){return Some(result);}
    let mut unseen=vec![];
    let mut failed=None;
    for found in running.as_array()?{
        let stage=crate::wrapper_options::posix_stage(found,tables)?;
        unseen.extend(stage["unseen"].as_array()?.iter().cloned());
        for mode in ["sameShell","nestedShell"]{
            let run_shell=if mode=="sameShell"{shell}else{stage[mode]["shell"].as_str().or_else(||found["name"].as_str())?};
            for text in stage[mode]["texts"].as_array()?{
                let run_name=run_shell.rsplit('/').next().unwrap_or(run_shell).to_lowercase();
                if ["cmd","cmd.exe","powershell","powershell.exe","pwsh","pwsh.exe"].contains(&run_name.as_str()){return None;}
                let result=ordered_check(text.as_str()?,run_shell,blocked,reviewed,tables,depth+1)?;
                match result["verdict"].as_str()?{
                    "blocked"=>return Some(result),
                    "failed"=>if failed.is_none(){failed=Some(result);},
                    "unseen"=>unseen.extend(result["unseen"].as_array()?.iter().cloned()),
                    _=>{},
                }
            }
        }
    }
    if let Some(failed)=failed{return Some(failed);}
    Some(if unseen.is_empty(){json!({"verdict":"allowed"})}else{json!({"verdict":"unseen","unseen":unseen})})
}
#[test]
fn full_ordered_posix_stage_and_decisions(){
    let fixture:Value=serde_json::from_str(include_str!("../../fixtures/upstream_posix_raw_readings.json")).unwrap();
    let tables=crate::wrapper_options::stage_tables();
    let(mut stages,mut decisions)=(0,0);
    let mut differences=vec![];
    for row in fixture["results"].as_array().unwrap(){
        let id=row["id"].as_str().unwrap();
        let command=row["command"].as_str().unwrap();
        let shell=row["shell"].as_str().unwrap();
        if let Ok((reading,reasons))=read(command){
            if !reasons.is_empty(){differences.push(format!("{id}: unsupported reading: {}",reasons.join(", ")));continue;}
            let (_,running)=crate::wrapper_options::expand_candidate_reader(&reading,shell);
            let actual=running.as_array().unwrap().iter().map(|found|crate::wrapper_options::posix_stage(found,&tables)).collect::<Option<Vec<_>>>();
            if let Some(actual)=actual{
                if json!(actual)!=row["stages"]{differences.push(format!("{id}: stage actual={} expected={}",json!(actual),row["stages"]));}
                else{stages+=actual.len();}
            }else{differences.push(format!("{id}: unsupported nested reader stage"));}
        }
        let result=ordered_check(command,shell,&row["blocked"],&row["reviewed"],&tables,0);
        if let Some(result)=result{
            if result!=row["decision"]{differences.push(format!("{id}: decision actual={result} expected={}",row["decision"]));}
            else{decisions+=1;}
        }else{differences.push(format!("{id}: no exact candidate decision"));}
    }
    eprintln!("Full ordered POSIX experimental evaluation: {stages} matched per-command stages, {decisions} matched final decisions, {} differences",differences.len());
    for difference in &differences{eprintln!("DIFFERENCE {difference}");}
    assert!(differences.is_empty());
    assert_eq!(decisions,177);
}
