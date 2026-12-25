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

def utc_value(raw):
    try: raw=json.loads(raw)
    except (ValueError,TypeError): pass
    assert isinstance(raw,str),("invalid timestamp",raw)
    try: v=D.datetime.fromisoformat(raw.replace("Z","+00:00"))
    except ValueError:
        # JavaScript Date.toString() with explicit numeric GMT offset.
        v=D.datetime.strptime(raw.split(" (",1)[0],"%a %b %d %Y %H:%M:%S GMT%z")
    assert v.tzinfo is not None
    return v.timestamp()

def fields(text):
    pairs=[line.split(": ",1) for line in text.split("\n")]
    assert all(len(x)==2 for x in pairs),pairs
    assert len({x[0] for x in pairs})==len(pairs),pairs
    return dict(pairs)

def normalized(result,kind,args,before,after,expected):
    assert isinstance(result,dict) and not result.get("isError"),"error response"
    assert isinstance(result.get("content"),list) and result["content"],"missing content"
    text=result["content"][0]["text"]
    if kind=="info":
        f=fields(text)
        actual_times={"created":getattr(before,"st_birthtime",before.st_ctime),"modified":before.st_mtime}
        assert abs(actual_times["created"]-getattr(after,"st_birthtime",after.st_ctime))<0.001
        assert abs(before.st_mtime-after.st_mtime)<0.001
        for k,v in actual_times.items():
            assert abs(utc_value(f[k])-v)<=2.0,(k,f[k],v)
        at=utc_value(f["accessed"])
        assert min(before.st_atime,after.st_atime)-2<=at<=max(before.st_atime,after.st_atime)+2
        assert {k:v for k,v in f.items() if k not in {"created","modified","accessed"}}==expected,(f,expected)
        # Keep original field order and all non-date fields. Only replace
        # independently verified timestamp values, not arbitrary labels/text.
        lines=[l.split(": ",1)[0]+": <verified-time>" if l.split(": ",1)[0] in {"created","modified","accessed"} else l for l in text.split("\n")]
        r=json.loads(json.dumps(result))
        r["content"][0]["text"]="\n".join(lines)
        return r
    if kind=="list":
        assert text==expected,("directory expected ordered entries",text[:100],expected[:100])
    elif kind=="read":
        assert text.endswith(expected),("selected source lines",text[-100:],expected[-100:])
    elif kind=="batch":
        assert len(result["content"])==len(expected)+1
        assert text=="\n".join(p+": text/plain (text)" for p,_ in expected)
        for item,(p,data) in zip(result["content"][1:],expected):
            assert item["type"]=="text" and item["text"].startswith("\n--- "+p+" contents: ---\n")
            assert item["text"].endswith(data),("batch source text",p)
    return result

def main():
    base,driver,node,reference,upstream,out=map(lambda x:P(x).resolve(),sys.argv[1:7])
    expect_driver,expect_node,expect_ref,expect_handler,expect_tool=sys.argv[7:12]
    assert os.name=="nt" and base.name.startswith("aic-win-file-bench-")
    assert [sha(x) for x in [driver,node,reference,upstream/"dist/handlers/filesystem-handlers.js",upstream/"dist/tools/filesystem.js"]]==[expect_driver,expect_node,expect_ref,expect_handler,expect_tool]
    assert expect_driver!=expect_node
    log("ACTUAL_STANDARD_ACCOUNT_HASHES",{"driver":expect_driver,"node":expect_node,"reference":expect_ref,"handler":expect_handler,"filesystem":expect_tool})
    root=base/"Allowed";root.mkdir()
    assert fs_name(root)=="NTFS","not same local NTFS fixture"
    log("FILESYSTEM",{"type":"NTFS","platform":sys.platform,"cpu_count":os.cpu_count()})
    files={}
    def save(p,b):
        p.write_bytes(b);files[str(p)]=b;return str(p)
    def gen(tag,n,width,cjk=False,delim="\n"):
        pattern='中文 "quote" \\ slash café ' if cjk else "ABCD1234 "
        return delim.join(f"{tag}-{i:04d} "+(pattern*((width//len(pattern))+1))[:width] for i in range(n)).encode("utf-8")
    small=save(root/"small.txt",gen("small",40,40))
    lf=save(root/"medium-lf.txt",gen("lf",1800,200,True))
    crlf=save(root/"medium-crlf.txt",gen("crlf",1800,200,True,"\r\n"))
    flat=root/"flat";flat.mkdir()
    flat_lines=[]
    for i in range(200):
        name=f"item-{i:03}.txt";save(flat/name,b"fixture");flat_lines.append("[FILE] "+name)
    nested=root/"nested";nested.mkdir()
    nested_lines=[]
    for i in range(5):
        name=f"dir-{i:02}";d=nested/name;d.mkdir();nested_lines.append("[DIR] "+name)
        for j in range(40):
            fn=f"entry-{j:03}.txt";save(d/fn,b"nested");nested_lines.append("[FILE] "+name+"\\"+fn)
    small_batch=[save(root/f"batch-small-{i:02}.txt",gen("s",40,40)) for i in range(10)]
    # Escaped text bytes kept below individual 128 KiB page and aggregate cap.
    big_batch=[save(root/f"batch-large-{i:02}.txt",gen("b",500,82,True)) for i in range(10)]
    sentinel=save(base/"outside-sentinel.txt",b"ONLY SYNTHETIC OUTSIDE SENTINEL")
    paths=[root,flat,nested]+list(nested.iterdir())+[P(x) for x in files]
    integrity=mtime_snapshot(paths)
    def readcase(p,offset,length):
        lines=files[p].decode().splitlines()
        selected=lines[-abs(offset):] if offset<0 else lines[offset:offset+length]
        return ("read_file",{"path":p,"offset":offset,"length":length},"read","\n".join(selected))
    def batchcase(paths):
        return ("read_multiple_files",{"paths":paths},"batch",[(p,files[p].decode()) for p in paths])
    cases={"small":readcase(small,0,40),"medium-head":readcase(lf,0,100),
           "medium-middle":readcase(lf,800,100),"medium-crlf-tail":readcase(crlf,-100,100),
           "directory-flat":("list_directory",{"path":str(flat),"depth":1},"list","\n".join(flat_lines)),
           "directory-nested":("list_directory",{"path":str(nested),"depth":2},"list","\n".join(nested_lines)),
           "metadata-file":("get_file_info",{"path":small},"info",{"size":str(len(files[small])),"isDirectory":"false","isFile":"true","permissions":"666","fileType":"text","lineCount":"40","lastLine":"39","appendPosition":"40"}),
           "metadata-directory":("get_file_info",{"path":str(flat)},"info",{"size":"0","isDirectory":"true","isFile":"false","permissions":"666","fileType":"directory"}),
           "batch-small":batchcase(small_batch),"batch-near-cap":batchcase(big_batch)}
    log("FIXTURES",{"file_count":len(files),"bytes":sum(map(len,files.values())),"case_count":len(cases),"large_batch_raw":sum(len(files[p]) for p in big_batch)})
    commands={"rust":[str(driver),str(root)],"original":[str(node),str(reference),str(upstream),str(root)]}
    class Engine:
        def __init__(self,name):
            self.name=name;self.home=tempfile.TemporaryDirectory(prefix=name+"-",dir=base)
            env=dict(os.environ,HOME=self.home.name,USERPROFILE=self.home.name,APPDATA=self.home.name,LOCALAPPDATA=self.home.name,
                     DC_REMOTE_DEVICE="true",DESKTOP_COMMANDER_DISABLE_TELEMETRY="1",DC_FLAG_URL="http://127.0.0.1:1/flags")
            self.stderr=tempfile.TemporaryFile(mode="w+b",dir=base)
            began=time.perf_counter_ns()
            self.proc=subprocess.Popen(commands[name],cwd=base,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,
                                       text=True,encoding="utf-8",bufsize=1)
            self.queue=queue.Queue()
            self.reader=threading.Thread(target=self.pump,daemon=True);self.reader.start()
            try:
                assert self.receive()=={"ready":True}
                self.startup_ms=(time.perf_counter_ns()-began)/1e6
                self.ready_ws,self.ready_peak=memory(self.proc)
            except BaseException:
                if self.proc.poll() is None:self.proc.kill();self.proc.wait(timeout=5)
                self.reader.join(timeout=2)
                self.proc.stdin.close();self.proc.stdout.close();self.stderr.close();self.home.cleanup()
                raise
        def pump(self):
            try:
                for line in self.proc.stdout:
                    if line.startswith(MARK):self.queue.put(json.loads(line[len(MARK):]))
            except Exception as e:self.queue.put(e)
            finally:self.queue.put(None)
        def receive(self):
            v=self.queue.get(timeout=20)
            if v is None or isinstance(v,Exception): raise RuntimeError(("engine protocol EOF",self.name,self.proc.poll()))
            return v
        def call(self,name,args):
            before=P(args["path"]).stat() if name=="get_file_info" else None
            began=time.perf_counter_ns()
            self.proc.stdin.write(json.dumps({"name":name,"args":args},ensure_ascii=False)+"\n");self.proc.stdin.flush()
            response=self.receive();wall=(time.perf_counter_ns()-began)/1e6
            after=P(args["path"]).stat() if before is not None else None
            ws,peak=memory(self.proc)
            return response["result"],{"handler_ms":response["service_ns"]/1e6,"wall_ms":wall,"ws_kib":ws,"peak_ws_kib":peak},before,after
        def close(self):
            try:
                self.proc.stdin.close()
                try:self.proc.wait(timeout=8)
                except subprocess.TimeoutExpired:self.proc.terminate();self.proc.wait(timeout=5)
                assert self.proc.returncode==0,("engine failed",self.name,self.proc.returncode)
            finally:
                if self.proc.poll() is None:self.proc.kill();self.proc.wait(timeout=5)
                self.reader.join(timeout=2)
                self.proc.stdout.close();self.stderr.close();self.home.cleanup()
    expected={};excluded={};samples={};engines={}
    def call_case(e,case):
        name,args,kind,oracle=case
        r,row,b,a=e.call(name,args)
        n=normalized(r,kind,args,b,a,oracle)
        return n,row
    try:
        for name in commands:engines[name]=Engine(name)
        for name,e in engines.items():
            r,*_=e.call("read_file",{"path":sentinel})
            assert r.get("isError") is True,(name,"outside sentinel must be denied")
        log("OUTSIDE_SENTINEL",{"rust_denied":True,"original_denied":True})
        for name,case in cases.items():
            try:
                values={n:call_case(e,case)[0] for n,e in engines.items()}
                assert values["rust"]==values["original"],"equivalent normalized whole response mismatch"
                size=len(json.dumps(values["rust"]["content"],ensure_ascii=False,separators=(",",":")).encode())
                if name=="batch-near-cap":assert 450000<=size<800000,size
                expected[name]=values["rust"]
                samples[name]={n:{"warm":[],"cold":[]} for n in commands}
                log("ELIGIBLE",{"case":name,"content_bytes":size})
            except AssertionError as e:
                excluded[name]=str(e)[:350]
                log("EXCLUDED",{"case":name,"reason":excluded[name]})
        assert {"read","list","info","batch"}=={cases[n][2] for n in expected},"not all requested tool families have equivalent cases"
        for _ in range(2):
            for name in expected:
                for n,e in engines.items():assert call_case(e,cases[name])[0]==expected[name]
        for _ in range(WARM):
            order=list(expected);RNG.shuffle(order)
            for name in order:
                order_engine=list(commands);RNG.shuffle(order_engine)
                for n in order_engine:
                    r,row=call_case(engines[n],cases[name]);assert r==expected[name]
                    samples[name][n]["warm"].append(row)
    finally:
        for e in engines.values():e.close()
    for _ in range(COLD):
        names=list(expected);RNG.shuffle(names)
        for name in names:
            order_engine=list(commands);RNG.shuffle(order_engine)
            for n in order_engine:
                e=Engine(n)
                try:
                    r,row=call_case(e,cases[name]);assert r==expected[name]
                    row.update(startup_ms=e.startup_ms,ready_ws_kib=e.ready_ws,ready_peak_ws_kib=e.ready_peak)
                    samples[name][n]["cold"].append(row)
                finally:e.close()
    assert integrity==mtime_snapshot(paths),"synthetic fixture data/ACL/mtime changed"
    assert all(P(p).read_bytes()==b for p,b in files.items()),"fixture bytes changed"
    stats={}
    for name,engine_data in samples.items():
        stats[name]={n:{phase:{k:stat([v[k] for v in rows]) for k in rows[0]} for phase,rows in phases.items()} for n,phases in engine_data.items()}
        log("BENCH",{"case":name,"statistics":stats[name]})
    log("MATCHED",{"eligible":len(expected),"excluded":excluded,"samples":len(expected)*2*(WARM+COLD),"fixture_bytes_acl_mtime_unchanged":True})
    out.write_text(json.dumps({"summary":stats,"raw":samples,"excluded":excluded,"fixtures":integrity,
                               "memory":"main spawned process owned handle WorkingSetSize/PeakWorkingSetSize, KiB",
                               "cold":"fresh initialized process first call; OS cache not flushed",
                               "transport":"direct real local handlers; stdio wall includes synthetic JSON framing; not MCP or WAN"},indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":main()
