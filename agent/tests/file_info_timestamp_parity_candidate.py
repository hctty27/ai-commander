"""Stage52 actual frozen/old/candidate file-info timestamp parity.
Linux unprivileged/no-network; exact frozen and exact50 binaries pinned by caller.
Candidate must equal all actual frozen complete allowed wires.
"""
import argparse, datetime, hashlib, json, math, os, pathlib, re, subprocess, tempfile

NODE = r'''
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [repo,request,out]=process.argv.slice(2);
const {handleGetFileInfo}=await import(pathToFileURL(path.join(repo,'dist/handlers/filesystem-handlers.js')));
const requests=JSON.parse(await fs.readFile(request,'utf8'));
const snapshot=async p=>{
  const s=await fs.lstat(p,{bigint:true}), f=await fs.lstat(p);
  return {dev:s.dev.toString(),ino:s.ino.toString(),
    ns:[s.birthtimeNs,s.mtimeNs,s.atimeNs].map(String),
    float:[f.birthtimeMs,f.mtimeMs,f.atimeMs],
    date:[f.birthtime,f.mtime,f.atime].map(x=>x.toISOString())};
};
const rows=[];
for(const item of requests){
  if(item.allowed){
    const before=await snapshot(item.args.path);
    const wire=await handleGetFileInfo(item.args);
    const after=await snapshot(item.args.path);
    rows.push({before,after,wire});
  }else rows.push({wire:await handleGetFileInfo(item.args)});
}
await fs.writeFile(out,JSON.stringify(rows));
process.exit(0);
'''

def run(cmd, **kw):
    return subprocess.run([str(x) for x in cmd],check=True,timeout=180,**kw)

def stamp(ms):
    epoch=datetime.datetime(1970,1,1,tzinfo=datetime.timezone.utc)
    return (epoch+datetime.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00","Z")

FIELDS=("created","modified","accessed")
def wire_dates(wire):
    assert not wire.get("isError") and len(wire["content"])==1,wire
    t=wire["content"][0]["text"]
    return [json.loads(re.findall("^"+k+r": (.+)$",t,re.M)[0]) for k in FIELDS]

def inode(p):
    st=p.stat()
    return (st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_mtime_ns,st.st_atime_ns)

def content_fingerprint(p):
    st=p.stat()
    # Avoid reading file bytes here, since that would change negative atime controls.
    return (st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_mtime_ns)

def set_times(p,m,a):
    os.utime(p,ns=(a,m))
    st=p.stat()
    return (st.st_mtime_ns,st.st_atime_ns)==(m,a)

def main():
    args=argparse.ArgumentParser()
    for s in ("upstream","old"):args.add_argument("--"+s,type=pathlib.Path,required=True)
    args.add_argument("--candidate",type=pathlib.Path)
    a=args.parse_args()
    assert a.candidate is not None
    with tempfile.TemporaryDirectory(prefix="aic-date-parity-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        home=lab/"home";home.mkdir();config=home/".claude-server-commander";config.mkdir()
        (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        fixtures=[]
        second=1_800_000_000_000_000_000
        access=1_900_000_000_000_000_000
        offsets=[0,100_000,400_000,499_800,499_999,500_000,500_001,600_000,999_000,999_400,999_499,999_500,999_600,999_400_000,999_499_999,999_500_000,999_600_000]
        for i,off in enumerate(offsets):
            p=root/f"positive-{i}.txt";p.write_bytes(b"alpha\nbeta\n");p.chmod(0o600)
            m=second+off;at=access+offsets[-1-i]
            assert set_times(p,m,at),(p,m,at)
            fixtures.append((p,m,at))
        # Directory stat does not read its contents. Negative pre-epoch access
        # times would be unstable on regular file reads under relatime.
        for i,(m,at) in enumerate([(-1_600_000,-500_000),(-1_500_000,-1_400_000),(-600_000,-1_500_000),(-500_000,-600_000),(-400_000,-400_000),(-999_600_000,-999_500_000),(500_000,600_000)]):
            p=root/f"epoch-{i}";p.mkdir();p.chmod(0o700)
            if not set_times(p,m,at):
                assert m<0 or at<0,(p,m,at)
                print("SKIP filesystem did not preserve requested pre-epoch ns",p.name,m,at,flush=True)
                continue
            fixtures.append((p,m,at))
        outside=lab/"outside.txt";outside.write_text("SYNTHETIC_OUTSIDE_TOKEN")
        alias=root/"outside-link";alias.symlink_to(outside)
        records=[{"name":"get_file_info","args":{"path":str(p)},"allowed":True} for p,_,_ in fixtures]
        records.extend({"name":"get_file_info","args":{"path":str(p)},"allowed":False} for p in (outside,alias))
        request=lab/"request.json";request.write_text(json.dumps(records))
        node=lab/"reference.mjs";node.write_text(NODE);out=lab/"original.json"
        env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1","DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1"}
        initial={p:content_fingerprint(p) for p,_,_ in fixtures};initial[outside]=content_fingerprint(outside)
        outside_bytes=outside.read_bytes()
        run(["node",node,a.upstream,request,out],env=env)
        rows=json.loads(out.read_text())
        assert len(rows)==len(records)
        def native(bin):
            for p,m,at in fixtures:assert set_times(p,m,at)
            result=run([bin,root],input=request.read_text(),capture_output=True,text=True)
            return json.loads(result.stdout)
        old=native(a.old)
        candidate=native(a.candidate) if a.candidate else None
        assert len(old)==len(rows) and (candidate is None or len(candidate)==len(rows))
        mismatches={k:0 for k in FIELDS}
        for i,(p,m,at) in enumerate(fixtures):
            row=rows[i];before,after=row["before"],row["after"]
            assert before==after,(p.name,before,after)
            st=p.stat()
            assert before["dev"]==str(st.st_dev) and before["ino"]==str(st.st_ino),(p.name,before,st)
            ns=list(map(int,before["ns"]))
            assert ns[0]>0 and ns[1:]==[m,at],(p.name,ns,m,at)
            # Node constructs Number milliseconds from the two timespec fields.
            # Verify that rounding at actual binary64 precision, not integer ns.
            floats=[float(n//1_000_000_000)*1000.0+float(n%1_000_000_000)/1_000_000.0 for n in ns]
            assert floats==before['float'],(p.name,floats,before)
            rounded=[stamp(math.floor(v)+(v-math.floor(v)>=0.5)) for v in floats]
            truncated=[stamp(n//1_000_000) for n in ns]
            assert rounded==before["date"],(p.name,ns,before,rounded)
            o=row["wire"];n=old[i]
            assert wire_dates(o)==rounded and wire_dates(n)==truncated,(p.name,o,n,ns)
            # Reconstruct only each precise independently attributed timestamp
            # field; all other exact old/original wire bytes and keys must match.
            expected=json.loads(json.dumps(o))
            for j,k in enumerate(FIELDS):
                if rounded[j]!=truncated[j]:
                    mismatches[k]+=1
                    expected["content"][0]["text"]=expected["content"][0]["text"].replace(
                        "\n"+k+": "+json.dumps(rounded[j])+"\n",
                        "\n"+k+": "+json.dumps(truncated[j])+"\n",1)
            assert expected==n,(p.name,o,n)
            if candidate is not None:assert candidate[i]==o,(p.name,candidate[i],o)
            print("PASS timestamp provenance",p.name,ns,json.dumps(rounded),json.dumps(truncated),flush=True)
        assert mismatches["modified"]>0 and mismatches["accessed"]>0,mismatches
        print("PASS exact observed original/old timestamp mismatch counts",json.dumps(mismatches),flush=True)
        for i in (-1,-2):
            each=[rows[i]["wire"],old[i]]+([candidate[i]] if candidate is not None else [])
            assert all(v.get("isError") and "SYNTHETIC_OUTSIDE_TOKEN" not in json.dumps(v) for v in each)
            if candidate is not None:assert candidate[i]==old[i]
        assert all(content_fingerprint(p)==v for p,v in initial.items())
        assert outside.read_bytes()==outside_bytes and alias.readlink()==outside
        # Check source contents at the end only; atime has been measured already.
        assert all(p.read_bytes()==b"alpha\nbeta\n" for p,_,_ in fixtures if p.is_file())
        print("PASS strict outside/alias denials, source bytes/inodes/mode/mtime unchanged",flush=True)

if __name__=="__main__":main()
