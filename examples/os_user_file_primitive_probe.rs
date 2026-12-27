//! Test-only ordinary OS-account path primitives; never linked into agent.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, io::{self, Read}, path::{Component, Path, PathBuf}};
fn absolute(cwd: &Path, home: &Path, raw: &str) -> Result<PathBuf> {
    let source = if raw == "~" { home.to_owned() }
      else if let Some(tail) = raw.strip_prefix("~/") { home.join(tail) }
      else { cwd.join(raw) };
    normalize(&source)
}
fn normalize(source: &Path)->Result<PathBuf>{
    let mut out = PathBuf::from("/");
    for c in source.components() {
        match c {
            Component::RootDir => out=PathBuf::from("/"),
            Component::CurDir => (),
            Component::ParentDir => { out.pop(); }
            Component::Normal(n) => out.push(n),
            Component::Prefix(_) => bail!("non-Linux path"),
        }
    }
    ensure!(out.is_absolute(), "absolute normalized path needed");
    Ok(out)
}
fn effective(path: &Path, budget: &mut usize) -> Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(p) => return Ok(p),
        Err(e) if e.kind()==io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let parent=path.parent().context("path has no parent")?;
    let name=path.file_name().context("path has no final entry")?;
    let base=effective(parent,budget)?;
    let joined=base.join(name);
    match fs::symlink_metadata(&joined) {
        Ok(m) if m.file_type().is_symlink() => {
            ensure!(*budget>0,"too many symbolic links");
            *budget-=1;
            let target=fs::read_link(&joined)?;
            effective(&normalize(&base.join(target))?,budget)
        }
        Ok(_) => Ok(joined),
        Err(e) if e.kind()==io::ErrorKind::NotFound => Ok(joined),
        Err(e) => Err(e.into()),
    }
}
fn selected(base:&Path,cwd:&Path,home:&Path,raw:&str,entry:bool)->Result<PathBuf>{
    let requested=absolute(cwd,home,raw)?;
    // This is an isolated test harness guard only, not a proposed runtime scope.
    ensure!(requested.starts_with(base),"outside synthetic fixture");
    let mut budget=40;
    let p=if entry {
        effective(requested.parent().context("entry parent")?,&mut budget)?
            .join(requested.file_name().context("entry filename")?)
    } else { effective(&requested,&mut budget)? };
    ensure!(p.starts_with(base),"effective path outside synthetic fixture");
    Ok(p)
}
fn regular_if_exists(p:&Path)->Result<()> {
    match fs::metadata(p){
        Ok(m)=>ensure!(m.is_file(),"not ordinary file"),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>(),
        Err(e)=>return Err(e.into()),
    }
    Ok(())
}
fn run(base:&Path,cwd:&Path,home:&Path,c:&Value)->Result<Value>{
    let name=c["name"].as_str().context("name")?;
    let a=&c["args"];
    let str_arg=|k:&str| a[k].as_str().with_context(|| format!("missing argument {k}"));
    let path=|k:&str,entry:bool| selected(base,cwd,home,str_arg(k)?,entry);
    match name {
        "read_file"=>{let p=path("path",false)?; regular_if_exists(&p)?; Ok(json!(fs::read_to_string(p)?))}
        "write_file"=>{let p=path("path",false)?; regular_if_exists(&p)?; fs::write(p,str_arg("content")?)?; Ok(Value::Null)}
        "edit_block"=>{let p=path("file_path",false)?; regular_if_exists(&p)?; let old=fs::read_to_string(&p)?; let needle=str_arg("old_string")?; ensure!(old.matches(needle).count()==1,"nonunique exact edit"); fs::write(p,old.replacen(needle,str_arg("new_string")?,1))?; Ok(Value::Null)}
        "get_file_info"=>{let p=path("path",false)?;let m=fs::metadata(p)?; Ok(json!({"len":m.len(),"regular":m.is_file()}))}
        "list_directory"=>{let p=path("path",false)?;let mut entries=Vec::new();for item in fs::read_dir(p)?{ entries.push(item?.file_name().to_string_lossy().into_owned()); }entries.sort();Ok(json!(entries))}
        "create_directory"=>{fs::create_dir_all(path("path",false)?)?;Ok(Value::Null)}
        "move_file"=>{let src=path("source",true)?;let dst=path("destination",true)?;ensure!(!dst.exists()&&fs::symlink_metadata(&dst).is_err(),"fixture destination must be absent");fs::rename(src,dst)?;Ok(Value::Null)}
        _=>bail!("unsupported fixture command")
    }
}
fn main()->Result<()> {
    ensure!(unsafe{libc::geteuid()}!=0 && unsafe{libc::getegid()}!=0,"ordinary account required");
    let argv:Vec<_>=std::env::args().collect();ensure!(argv.len()==3,"expected synthetic fixture cwd and home");
    let cwd=fs::canonicalize(&argv[1])?;let home=fs::canonicalize(&argv[2])?;
    let base=cwd.parent().context("fixture parent")?;
    ensure!(base.to_string_lossy().starts_with("/tmp/aic-os-user-file-baseline-"),"not approved synthetic fixture");
    ensure!(home.parent()==Some(base),"fixture home mismatch");
    let mut s=String::new();io::stdin().read_to_string(&mut s)?;let cases:Vec<Value>=serde_json::from_str(&s)?;
    let mut results=Vec::new();
    for c in &cases { match run(base,&cwd,&home,c) {Ok(v)=>results.push(json!({"id":c["id"],"ok":true,"result":v})),Err(e)=>results.push(json!({"id":c["id"],"ok":false,"error":format!("{e:#}")}))} }
    println!("{}",serde_json::to_string(&results)?);Ok(())
}
