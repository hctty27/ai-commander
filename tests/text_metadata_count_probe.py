"""Stage51 metadata count differential validation (exact49 and candidate).

Micro: python3 tests/text_metadata_count_probe.py micro --source <exact49/src/file_view.rs>
Wire: python3 tests/text_metadata_count_probe.py wire --upstream <frozen built repo> --old <exact49 file_view_reference> [--candidate <candidate reference>]
Run as unprivileged user in an isolated no-network environment after tools are built.
Micro timings are in-memory kernels only, not public handler speed or original comparison.
Wire mode requires actual exact frozen original public handler and exact binary pins in caller workflow.
"""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import selectors
import subprocess
import tempfile
import time

STABLE_BLOB = "c8ee2e6e24d60f5ef433c911e10d9de674bb0a83"
LIMIT = 10 * 1024 * 1024

RUST = r'''
use std::{hint::black_box, time::Instant};
fn old(bytes: &[u8], enc: Encoding) -> usize {
    Lines::new(&decode(bytes, enc, true)).count()
}
// Experimental counting kernel only. Not copied into product.
#[inline(never)]
fn trial(bytes: &[u8], enc: Encoding) -> usize {
    match enc {
        Encoding::Utf8 => {
            if bytes.is_empty() {return 0}
            1 + bytes.windows(2).filter(|w| w[0] == b'\n' || (w[0] == b'\r' && w[1] != b'\n')).count()
        }
        Encoding::Utf16Le => {
            let b = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
            let mut it = b.chunks_exact(2).map(|w| u16::from_le_bytes([w[0],w[1]]));
            let Some(mut prev) = it.next() else { return 0 };
            let mut n = 1;
            for unit in it {
                n += usize::from(prev == 10 || (prev == 13 && unit != 10));
                prev = unit;
            }
            n
        }
    }
}
fn compare(b:&[u8], e:Encoding) {
    assert_eq!(old(b,e),trial(b,e),"exact count mismatch {:?}", &b[..b.len().min(80)]);
}
fn rec8(prefix:&mut Vec<u8>, n:usize, count:&mut usize) {
    compare(prefix,Encoding::Utf8); *count+=1;
    if n == 0 {return}
    for x in [0,10,13,65,0x80,0xbf,0xc0,0xe2,0xef,0xff] {
        prefix.push(x); rec8(prefix,n-1,count); prefix.pop();
    }
}
fn rec16(prefix:&mut Vec<u8>, n:usize, count:&mut usize) {
    for suffix in [None,Some(10),Some(13),Some(255)] {
        if let Some(x)=suffix{prefix.push(x)}
        compare(prefix,Encoding::Utf16Le); *count+=1;
        if suffix.is_some(){prefix.pop();}
    }
    if n==0{return}
    for x in [0u16,10,13,65,0x010a,0x0d00,0xd800,0xdc00,0xfeff,0xffff] {
        prefix.extend_from_slice(&x.to_le_bytes());rec16(prefix,n-1,count);prefix.truncate(prefix.len()-2);
    }
}
fn percentile(mut v:Vec<u128>, pct:usize)->u128{
    v.sort_unstable(); v[(v.len()*pct).div_ceil(100)-1]
}
fn bench(name:&str, b:&[u8], e:Encoding){
    assert!(b.len()<10*1024*1024);
    let expected=old(b,e);
    assert_eq!(expected,trial(b,e));
    for _ in 0..4 {black_box(old(black_box(b),e));black_box(trial(black_box(b),e));}
    let mut a=vec![];let mut z=vec![];
    for i in 0..41 {
        let order=if i%2==0 {[false,true]}else{[true,false]};
        for candidate in order{
            let start=Instant::now();
            let n=if candidate {trial(black_box(b),e)}else{old(black_box(b),e)};
            let ns=start.elapsed().as_nanos();
            assert_eq!(black_box(n),expected);
            if candidate{z.push(ns)}else{a.push(ns)}
        }
    }
    println!("TIMING {} bytes={} count={} old_p50_ns={} old_p95_ns={} trial_p50_ns={} trial_p95_ns={}",name,b.len(),expected,percentile(a.clone(),50),percentile(a,95),percentile(z.clone(),50),percentile(z,95));
}
fn repeat(pattern:&[u8], limit:usize)->Vec<u8> {
    let mut out=Vec::with_capacity(limit);
    while out.len()+pattern.len()<=limit{out.extend_from_slice(pattern)}
    out
}
fn main(){
    let mut count=0;
    rec8(&mut vec![],4,&mut count);
    rec16(&mut vec![],4,&mut count);
    rec16(&mut vec![0xff,0xfe],4,&mut count);
    for x in [[0xef,0xbb,0xbf,10].as_slice(), "中文\r\n😀\rβ\n".as_bytes()] {compare(x,Encoding::Utf8);count+=1}
    println!("PASS exact stage49 decode/Lines versus raw-count kernel {} exhaustive/control observations",count);
    let sparse_utf8="中文Latin😀\r\n".repeat(200);
    for (name,pat) in [("utf8-dense",b"a\r\n\n\r".as_slice()),("utf8-sparse",sparse_utf8.as_bytes())]{
        bench(name,&repeat(pat,10*1024*1024-1),Encoding::Utf8)
    }
    let sparse="中文😀".repeat(400)+"\r\n";
    for (name,pat) in [("utf16-dense","a\r\n\n\r"),("utf16-sparse",sparse.as_str())]{
        let p:Vec<u8>=pat.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut b=vec![0xff,0xfe]; b.extend(repeat(&p,10*1024*1024-3)); b.push(13);
        // Odd byte after complete code units also covered.
        bench(name,&b,Encoding::Utf16Le)
    }
}
'''
NODE = r'''
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [repo,request,out]=process.argv.slice(2);
const {handleGetFileInfo}=await import(pathToFileURL(path.join(repo,'dist/handlers/filesystem-handlers.js')));
const data=JSON.parse(await fs.readFile(request,'utf8'));
const rows=[], birthtimes=[];
for(const [i,item] of data.entries()){
  rows.push(await handleGetFileInfo(item.args));
  // Only the synthetic allowed regular file fixtures need timestamp attribution.
  // Do not follow the outside alias for this check.
  if(i<data.length-2){
    const st=await fs.lstat(item.args.path,{bigint:true});
    if(!st.isFile())throw new Error("expected synthetic regular-file fixture");
    birthtimes.push(st.birthtimeNs.toString());
  } else birthtimes.push(null);
}
await fs.writeFile(out,JSON.stringify({rows,birthtimes}));
process.exit(0);
'''

def run(cmd, **kw):
    return subprocess.run([str(x) for x in cmd], check=True, timeout=180, **kw)

def micro(args, lab):
    data=args.source.read_bytes()
    assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()==STABLE_BLOB
    s=data.decode()
    section=s[s.index("#[derive(Clone, Copy)]\nenum Encoding"):s.index("// For an already decoded bounded scan")]
    assert "struct Lines" in section and "String::from_utf16_lossy" in section
    rust=lab/"count.rs"
    kernels=RUST
    if args.candidate_source:
        raw=args.candidate_source.read_bytes()
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()=="35cfab9490d0aa4667c4d0d8b23f5c9457ec0a6a"
        candidate=raw.decode()
        start=candidate.index("fn raw_line_count(")
        end=candidate.index("fn total_lines(",start)
        actual=candidate[start:end].replace("fn raw_line_count(","fn trial(",1)
        first=kernels.index("fn trial(")
        last=kernels.index("fn compare(",first)
        kernels=kernels[:first]+actual+kernels[last:]
    rust.write_text("use std::borrow::Cow;\n"+section+kernels)
    run([args.rustc,"--edition=2024","-O",rust,"-o",lab/"count"])
    run([lab/"count"])

def seed(root):
    root.mkdir()
    fixtures={
        "empty.txt":b"",
        "cr.txt":b"a\rb\r",
        "lf.txt":b"a\nb\n",
        "crlf.txt":b"a\r\nb\r\n",
        "breaks.txt":b"\r\n\r\n\r\n\n\r",
        "terminal-none.txt":b"a\r\nb",
        "utf8bom.txt":b"\xef\xbb\xbf"+b"\r\n",
        "utf8-unicode.txt":"中文\r\n😀\rβ\n".encode(),
        "utf8-invalid.txt":b"ascii "*100+b"\n\xed\xa0\x80\r\n\xff\r",
        "u16-bom.txt":b"\xff\xfe",
        "u16-odd.txt":b"\xff\xfe\x0d",
        "u16-lone-surrogate.txt":b"\xff\xfe\x00\xd8\x0d\x00\x00\xdc\x0a\x00",
        "u16-crlf.txt":b"\xff\xfe"+"中文\r\n😀\rβ\n".encode("utf-16-le"),
        "u16-odd-after-cr.txt":b"\xff\xfe"+"x\r".encode("utf-16-le")+b"\n",
        "u16-non-break-byte.txt":b"\xff\xfe"+"\u010a\u0d00\r\n".encode("utf-16-le"),
        "binary-control.txt":b"\0"+b"x"*20,
    }
    for n,data in fixtures.items():
        (root/n).write_bytes(data)
    for n,size in [("near-limit.txt",LIMIT-1),("at-limit.txt",LIMIT),("over-limit.txt",LIMIT+1)]:
        p=root/n; p.write_bytes((b"x\r\n"* (size//3))+b"x"*(size%3))
    p=root/"u16-near-limit.txt"
    p.write_bytes(b"\xff\xfe"+("x\r\n".encode("utf-16-le")*((LIMIT-5)//6))+b"\r\x00")
    p=root/"utf8-sparse-near-limit.txt"
    unit=b"x"*4095+b"\n"
    p.write_bytes(unit*((LIMIT-1)//len(unit))+b"x"*((LIMIT-1)%len(unit)))
    p=root/"u16-sparse-near-limit.txt"
    unit=("x"*2047+"\n").encode("utf-16-le")
    p.write_bytes(b"\xff\xfe"+unit*((LIMIT-3)//len(unit))+b"x\x00"*(((LIMIT-3)%len(unit))//2))
    for p in root.iterdir(): 
        p.chmod(0o600)
        # Keep access time > mtime, with exact same underlying file for every engine.
        os.utime(p,ns=(1_900_000_000_000_000_000,1_800_000_000_000_000_000))
    return sorted(root.iterdir())

def fingerprint(p):
    st=p.stat()
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,hashlib.sha256(p.read_bytes()).hexdigest())

def wire(args,lab):
    root=lab/"allowed";paths=seed(root)
    outside=lab/"outside.txt";outside.write_text("SYNTHETIC_OUTSIDE_TOKEN")
    alias=root/"outside-link.txt";alias.symlink_to(outside)
    home=lab/"home";home.mkdir()
    config=home/".claude-server-commander"; config.mkdir()
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
    initial={p:fingerprint(p) for p in [*paths,outside]}
    requests=[{"name":"get_file_info","args":{"path":str(p)}} for p in [*paths,outside,alias]]
    request=lab/"requests.json";request.write_text(json.dumps(requests))
    out=lab/"original.json"; node=lab/"reference.mjs";node.write_text(NODE)
    env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1","DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1"}
    run(["node",node,args.upstream,request,out],env=env)
    evidence=json.loads(out.read_text())
    original=evidence["rows"]
    birthtimes=evidence["birthtimes"]
    def native(bin):
        result=run([bin,root],input=request.read_text(),capture_output=True,text=True)
        return json.loads(result.stdout)
    old=native(args.old)
    candidate=native(args.candidate) if args.candidate else old
    assert len(original)==len(old)==len(candidate)==len(birthtimes)==len(requests)
    for i,p in enumerate(paths):
        o,a,b=original[i],old[i],candidate[i]
        # Compare full externally formatted wire content, not a guessed count.
        assert not o.get("isError") and not a.get("isError") and not b.get("isError"),(p.name,o,a,b)
        # Original Node Date rounds to nearest milliseconds while native Chrono
        # SecondsFormat::Millis truncates. Prove both actual wire timestamps
        # independently from the *same* synthetic inode's exact birthtimeNs.
        # All other public wire text, metadata, keys and structure remain exact.
        ns=int(birthtimes[i])
        assert ns>0,(p.name,ns)
        def stamp(ms):
            epoch=datetime.datetime(1970,1,1,tzinfo=datetime.timezone.utc)
            return json.dumps((epoch+datetime.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00","Z"))
        node_created=stamp((ns+500000)//1000000)
        rust_created=stamp(ns//1000000)
        assert len(o["content"])==len(a["content"])==len(b["content"])==1
        ot=o["content"][0]["text"]
        assert re.findall(r"^created: (.+)$",ot,re.M)==[node_created],(p.name,ns,ot,node_created)
        assert re.findall(r"^created: (.+)$",a["content"][0]["text"],re.M)==[rust_created],(p.name,ns,a,rust_created)
        expected=json.loads(json.dumps(o["content"]))
        expected[0]["text"]=ot.replace("\ncreated: "+node_created+"\n","\ncreated: "+rust_created+"\n",1)
        assert expected==a["content"]==b["content"],(p.name,o,a,b)
        print("PASS birthtimeNs provenance",p.name,ns,node_created,rust_created,flush=True)
        if args.candidate:assert a==b,(p.name,a,b)
        text=a["content"][0]["text"]
        if p.name in {"at-limit.txt","over-limit.txt","binary-control.txt"}:
            assert "lineCount:" not in text
        else:
            assert "lineCount:" in text
        print("PASS actual public original and native (created quantization separately proven)",p.name,flush=True)
    for i in (-1,-2):
        assert all(r[i].get("isError") and "SYNTHETIC_OUTSIDE_TOKEN" not in json.dumps(r[i]) for r in [original,old,candidate])
        if args.candidate:assert old[i]==candidate[i]
    assert all(fingerprint(p)==v for p,v in initial.items()) and alias.readlink()==outside
    print("PASS strict outside/alias denial; sources unchanged; limits")
    if args.old_driver or args.candidate_driver:
        assert args.old_driver and args.candidate_driver and args.candidate
        direct_bench(args,root,paths,old)
        assert all(fingerprint(p)==v for p,v in initial.items())
 

def direct_bench(args,root,paths,old):
    procs=[]
    def line(p):
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            assert sel.select(20), "bounded benchmark response timeout"
            raw=p.stdout.readline()
        assert raw, "benchmark closed"
        return json.loads(raw)
    try:
        for exe in [args.old_driver,args.candidate_driver]:
            p=subprocess.Popen([str(exe),str(root)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
            procs.append(p)
            assert line(p)=={"ready":True}
        for path in [root/"near-limit.txt",root/"u16-near-limit.txt",root/"utf8-sparse-near-limit.txt",root/"u16-sparse-near-limit.txt",root/"utf8-unicode.txt"]:
            expected=old[paths.index(path)]
            samples=[[],[]]
            msg=json.dumps({"path":str(path)})+"\n"
            for i in range(45):
                for j in ([0,1] if i%2==0 else [1,0]):
                    proc=procs[j];proc.stdin.write(msg);proc.stdin.flush()
                    got=line(proc)
                    assert got["result"]==expected,(path.name,j,got["result"],expected)
                    if i>=4:samples[j].append(got["service_ns"])
            def pct(v,q):
                return sorted(v)[(len(v)*q+99)//100-1]
            print("ACTUAL_DIRECT_HANDLER_TIMING",path.name,"old_p50_ns",pct(samples[0],50),"old_p95_ns",pct(samples[0],95),"candidate_p50_ns",pct(samples[1],50),"candidate_p95_ns",pct(samples[1],95),flush=True)
    finally:
        for p in procs:
            p.stdin.close()
            try:p.wait(4)
            except subprocess.TimeoutExpired:p.kill();p.wait()
            assert p.returncode==0,p.returncode

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode", choices=["micro","wire"])
    parser.add_argument("--source",type=pathlib.Path)
    parser.add_argument("--candidate-source",type=pathlib.Path)
    parser.add_argument("--rustc",default="rustc")
    parser.add_argument("--upstream",type=pathlib.Path)
    parser.add_argument("--old",type=pathlib.Path)
    parser.add_argument("--candidate",type=pathlib.Path)
    parser.add_argument("--old-driver",type=pathlib.Path)
    parser.add_argument("--candidate-driver",type=pathlib.Path)
    args=parser.parse_args()
    assert os.getuid()!=0, "isolated standard user required"
    with tempfile.TemporaryDirectory(prefix="aic-text-count-probe-") as d:
        lab=pathlib.Path(d)
        if args.mode=="micro":micro(args,lab)
        else:wire(args,lab)
if __name__=="__main__":main()
