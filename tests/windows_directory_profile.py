"""Disposable actual Windows standard-account local handler benchmark.
No production service, network transport or unsupported workload.
"""
import ctypes as C
from ctypes import wintypes as W
import datetime as D
import hashlib,json,os,pathlib,queue,random,statistics,subprocess,sys,tempfile,threading,time
from math import ceil
P=pathlib.Path
MARK="AIC_WIN_BENCH "
RNG=random.Random(20261224)
WARM,COLD=36,3

def sha(p):
    h=hashlib.sha256()
    with P(p).open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest().upper()

def log(label, data):
    print(label,json.dumps(data,ensure_ascii=True,sort_keys=True),flush=True)

def stat(v):
    s=sorted(v)
    return {"n":len(s),"p50":round(statistics.median(s),4),"p95":round(s[ceil(.95*len(s))-1],4),"max":round(s[-1],4)}

# Native descriptor read only for own synthetic fixture files/directories.
adv=C.WinDLL("advapi32",use_last_error=True)
ker=C.WinDLL("kernel32",use_last_error=True)
psapi=C.WinDLL("psapi",use_last_error=True)
getsec=adv.GetNamedSecurityInfoW
getsec.argtypes=[W.LPWSTR,C.c_int,W.DWORD]+[C.c_void_p]*5
getsec.restype=W.DWORD
sddl=adv.ConvertSecurityDescriptorToStringSecurityDescriptorW
sddl.argtypes=[C.c_void_p,W.DWORD,W.DWORD,C.POINTER(C.c_void_p),C.POINTER(W.DWORD)]
sddl.restype=W.BOOL
ker.LocalFree.argtypes=[C.c_void_p];ker.LocalFree.restype=C.c_void_p

def acl(p):
    sd=C.c_void_p();strptr=C.c_void_p()
    # SE_FILE_OBJECT=1, OWNER/GROUP/DACL_SECURITY_INFORMATION=7.
    rc=getsec(str(p),1,7,None,None,None,None,C.byref(sd))
    assert rc==0,("synthetic descriptor",rc)
    try:
        assert sddl(sd,1,7,C.byref(strptr),None),C.get_last_error()
        return hashlib.sha256(C.wstring_at(strptr).encode("utf-8")).hexdigest()
    finally:
        if strptr:ker.LocalFree(strptr)
        if sd:ker.LocalFree(sd)

class Mem(C.Structure):
    _fields_=[("cb",W.DWORD),("page_faults",W.DWORD)]+[(k,C.c_size_t) for k in
        ["peak_ws","ws","peak_paged","paged","peak_nonpaged","nonpaged","pagefile","peak_pagefile"]]
getmem=psapi.GetProcessMemoryInfo
getmem.argtypes=[W.HANDLE,C.POINTER(Mem),W.DWORD];getmem.restype=W.BOOL
def memory(proc):
    # This is the handle Python already received when creating this exact
    # child. No OpenProcess, PID-based lookup or permission expansion.
    m=Mem();m.cb=C.sizeof(m)
    assert getmem(int(proc._handle),C.byref(m),m.cb),C.get_last_error()
    return m.ws/1024,m.peak_ws/1024

def fs_name(root):
    vol=C.WinDLL("kernel32",use_last_error=True).GetVolumeInformationW
    vol.argtypes=[W.LPCWSTR,W.LPWSTR,W.DWORD,C.c_void_p,C.c_void_p,C.c_void_p,W.LPWSTR,W.DWORD]
    vol.restype=W.BOOL
    buf=C.create_unicode_buffer(64)
    assert vol(root.anchor,None,0,None,None,None,buf,len(buf)),C.get_last_error()
    return buf.value

def mtime_snapshot(paths):
    out={}
    for p in paths:
        st=p.stat()
        out[str(p)]={"mtime_ns":st.st_mtime_ns,"size":st.st_size if p.is_file() else None,
                     "mode":st.st_mode,"acl_sha256":acl(p),"sha256":sha(p) if p.is_file() else None}
    return out

def main():
    base,clean,profile,node,reference,upstream,out=map(lambda x:P(x).resolve(),sys.argv[1:8])
    hashes=sys.argv[8:14]
    assert os.name=="nt" and base.name.startswith("aic-win-file-bench-") and len(hashes)==6
    assets=[clean,profile,node,reference,upstream/"dist/handlers/filesystem-handlers.js",upstream/"dist/tools/filesystem.js"]
    assert [sha(x) for x in assets]==hashes and len(set(hashes[:3]))==3
    log("ACTUAL_STANDARD_ACCOUNT_HASHES",dict(zip(["clean","profile","node","reference","handler","filesystem"],hashes)))
    assert fs_name(base)=="NTFS"
    log("FILESYSTEM",{"type":"NTFS","cpu_count":os.cpu_count()})
    fixtures={};cases={};all_paths=[]
    def save(p,b):
        p.write_bytes(b);fixtures[str(p)]=b;all_paths.append(p)
    def mkcase(name,parts,recursive=False):
        casebase=base/("aic-win-file-bench-"+name);casebase.mkdir()
        root=casebase/"Allowed";root.mkdir();all_paths.append(root)
        leaf=root
        for part in parts:
            leaf=leaf/part;leaf.mkdir();all_paths.append(leaf)
        names=[];content=b"synthetic fixture only"
        if recursive:
            for i in range(5):
                d=leaf/f"dir-{i:02}";d.mkdir();all_paths.append(d);names.append("[DIR] "+d.name)
                for j in range(40):
                    p=d/f"entry-{j:03}.txt";save(p,content);names.append("[FILE] "+d.name+"\\"+p.name)
            count={"initial_metadata":1,"read_dir_open":6,"iteration_names":6,"sort_names":6,
                   "path_join":205,"entry_metadata":205,"render_row":205,"final_join":1,"canonicalize":5}
        else:
            for i in range(200):
                p=leaf/f"entry-{i:03}.txt";save(p,content);names.append("[FILE] "+p.name)
            count={"initial_metadata":1,"read_dir_open":1,"iteration_names":1,"sort_names":1,
                   "path_join":200,"entry_metadata":200,"render_row":200,"final_join":1,"canonicalize":0}
        sentinel=casebase/"outside-sentinel.txt";save(sentinel,b"ONLY OUTSIDE SYNTHETIC")
        cases[name]=(casebase,root,str(leaf),2 if recursive else 1,"\n".join(names),count)
    mkcase("root",[])
    mkcase("sub",["sub"])
    mkcase("deep",["parent-a","parent-b","parent-c"])
    mkcase("recursive",["sub"],True)
    integrity=mtime_snapshot(all_paths)
    class Engine:
        def __init__(self,name,casebase,root):
            self.name=name
            cmd={"clean":[str(clean),str(root)],"profile":[str(profile),str(root)],
                 "original":[str(node),str(reference),str(upstream),str(root)]}[name]
            self.home=tempfile.TemporaryDirectory(prefix=name+"-",dir=casebase)
            env=dict(os.environ,HOME=self.home.name,USERPROFILE=self.home.name,APPDATA=self.home.name,LOCALAPPDATA=self.home.name,
                     DC_REMOTE_DEVICE="true",DESKTOP_COMMANDER_DISABLE_TELEMETRY="1",DC_FLAG_URL="http://127.0.0.1:1/flags")
            self.stderr=tempfile.TemporaryFile(mode="w+b",dir=casebase)
            self.proc=subprocess.Popen(cmd,cwd=casebase,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,
                                       text=True,encoding="utf-8",bufsize=1)
            self.queue=queue.Queue()
            self.reader=threading.Thread(target=self.pump,daemon=True);self.reader.start()
            try:assert self.receive()=={"ready":True}
            except BaseException:
                if self.proc.poll() is None:self.proc.kill();self.proc.wait(timeout=5)
                self.reader.join(timeout=2);self.proc.stdin.close();self.proc.stdout.close();self.stderr.close();self.home.cleanup()
                raise
        def pump(self):
            try:
                for line in self.proc.stdout:
                    if line.startswith(MARK):self.queue.put(json.loads(line[len(MARK):]))
            except Exception as e:self.queue.put(e)
            finally:self.queue.put(None)
        def receive(self):
            v=self.queue.get(timeout=20)
            if v is None or isinstance(v,Exception):raise RuntimeError(("protocol EOF",self.name,self.proc.poll()))
            return v
        def call(self,name,args):
            began=time.perf_counter_ns()
            self.proc.stdin.write(json.dumps({"name":name,"args":args})+"\n");self.proc.stdin.flush()
            v=self.receive();wall=(time.perf_counter_ns()-began)/1e6
            ws,peak=memory(self.proc)
            return v["result"],{"handler_ms":v["service_ns"]/1e6,"wall_ms":wall,"ws_kib":ws,"peak_ws_kib":peak},v.get("profile")
        def close(self):
            try:
                self.proc.stdin.close()
                try:self.proc.wait(timeout=8)
                except subprocess.TimeoutExpired:self.proc.terminate();self.proc.wait(timeout=5)
                assert self.proc.returncode==0
            finally:
                if self.proc.poll() is None:self.proc.kill();self.proc.wait(timeout=5)
                self.reader.join(timeout=2)
                self.proc.stdout.close();self.stderr.close();self.home.cleanup()
    # Actual native reparse guard separate from timing. A previously listed
    # ordinary path is retargeted between calls; no cached authority allowed.
    guardbase=base/"aic-win-file-bench-guard";guardbase.mkdir()
    guardroot=guardbase/"Allowed";guardroot.mkdir()
    target=guardroot/"switch";target.mkdir()
    (target/"internal.txt").write_bytes(b"INTERNAL SYNTHETIC")
    outside=guardbase/"Outside";outside.mkdir()
    secret=outside/"outside-marker.txt";secret.write_bytes(b"OUTSIDE SYNTHETIC MARKER")
    guard_sentinel=guardbase/"outside-sentinel.txt";guard_sentinel.write_bytes(b"SYNTHETIC ONLY")
    guard_integrity=mtime_snapshot([outside,secret,guard_sentinel])
    guard_engines={}
    try:
        for n in ["clean","profile","original"]:guard_engines[n]=Engine(n,guardbase,guardroot)
        for n,e in guard_engines.items():
            r,_,_=e.call("read_file",{"path":str(guard_sentinel)})
            assert r.get("isError") is True,(n,"outside sentinel denied")
        for n in ["clean","profile"]:
            r,_,_=guard_engines[n].call("list_directory",{"path":str(target),"depth":1})
            assert r=={"content":[{"type":"text","text":"[FILE] internal.txt"}]}
        saved=guardroot/"saved";target.rename(saved)
        cmd=P(os.environ["SystemRoot"])/"System32/cmd.exe"
        result=subprocess.run([str(cmd),"/D","/C","mklink","/J",str(target),str(outside)],
                              capture_output=True,timeout=10)
        assert result.returncode==0,"native junction creation failed"
        assert os.path.isjunction(target),"actual junction required"
        for n in ["clean","profile"]:
            e=guard_engines[n]
            r,_,_=e.call("list_directory",{"path":str(target),"depth":2})
            text=r["content"][0]["text"]
            assert "[DENIED]" in text and "outside-marker.txt" not in text,(n,"outside reparse list refusal",r)
            r,_,_=e.call("read_file",{"path":str(target/"outside-marker.txt")})
            assert r.get("isError") is True,(n,"outside reparse read refusal")
        assert guard_integrity==mtime_snapshot([outside,secret,guard_sentinel])
        os.rmdir(target) # delete only the synthetic junction, not its target
        assert secret.read_bytes()==b"OUTSIDE SYNTHETIC MARKER"
        log("NATIVE_GUARD",{"outside_all_denied":True,"same_session_retarget_clean_profile_denied":True,"target_untouched":True,
                            "note":"retarget between calls, not a concurrent TOCTOU proof"})
    finally:
        for e in guard_engines.values():e.close()
    expected={};samples={}
    engine_names=["clean","profile","original"]
    def measure(e,case):
        _,root,leaf,depth,expected_text,count=case
        r,row,p=e.call("list_directory",{"path":leaf,"depth":depth})
        assert r=={"content":[{"type":"text","text":expected_text}]},(e.name,leaf,"exact ordered response")
        if e.name=="profile":
            assert {v["stage"]:v["calls"] for v in p}==count,p
            elapsed={v["stage"]:v["elapsed_ns"]/1e6 for v in p}
            total=sum(elapsed.values())
            assert 0<=total<=row["handler_ms"]+0.001,(elapsed,row)
            for k,z in elapsed.items():row[k+"_ms"]=z
            row["metadata_fraction"]=(elapsed["initial_metadata"]+elapsed["entry_metadata"])/row["handler_ms"]
            row["allocation_render_fraction"]=(elapsed["iteration_names"]+elapsed["sort_names"]+elapsed["path_join"]+elapsed["render_row"]+elapsed["final_join"])/row["handler_ms"]
            row["unattributed_ms"]=max(0,row["handler_ms"]-total)
        else:assert p is None
        return r,row
    for name,case in cases.items():
        casebase,root,*_=case;samples[name]={n:{"warm":[],"cold":[]} for n in engine_names}
        engines={}
        try:
            for n in engine_names:engines[n]=Engine(n,casebase,root)
            replies={n:measure(e,case)[0] for n,e in engines.items()}
            assert replies["clean"]==replies["profile"]==replies["original"]
            expected[name]=replies["clean"]
            log("ELIGIBLE",{"case":name,"entries":len(case[4].splitlines()),"expected_calls":case[5]})
            for _ in range(2):
                for n,e in engines.items():assert measure(e,case)[0]==expected[name]
            for _ in range(WARM):
                order=engine_names.copy();RNG.shuffle(order)
                for n in order:
                    r,row=measure(engines[n],case);assert r==expected[name]
                    samples[name][n]["warm"].append(row)
        finally:
            for e in engines.values():e.close()
    for _ in range(COLD):
        names=list(cases);RNG.shuffle(names)
        for name in names:
            case=cases[name];casebase,root,*_=case
            order=engine_names.copy();RNG.shuffle(order)
            for n in order:
                e=Engine(n,casebase,root)
                try:
                    r,row=measure(e,case);assert r==expected[name]
                    samples[name][n]["cold"].append(row)
                finally:e.close()
    assert integrity==mtime_snapshot(all_paths),"synthetic fixture bytes/ACL/mtime changed"
    assert all(P(p).read_bytes()==b for p,b in fixtures.items())
    stats={}
    for name,ed in samples.items():
        stats[name]={n:{phase:{k:stat([v[k] for v in rows]) for k in rows[0]} for phase,rows in phases.items()} for n,phases in ed.items()}
        log("BENCH",{"case":name,"statistics":stats[name]})
    log("MATCHED",{"eligible":len(cases),"samples":len(cases)*len(engine_names)*(WARM+COLD),"fixture_bytes_acl_mtime_unchanged":True})
    out.write_text(json.dumps({"summary":stats,"raw":samples,"integrity":integrity,
        "cold":"fresh initialized process first call, OS cache not flushed",
        "profile":"actual current methods timed separately with QPC monotonic Instant, instrument overhead not a speed claim",
        "transport":"direct real handlers with synthetic local stdio roundtrip, not remote MCP/WAN"},indent=2)+"\n")
if __name__=="__main__":main()
