"""Exact synthetic read_multi near-cap paired benchmark. Test-only profile
records actual existing aggregate serde_json serialization CPU time and bytes;
unprofiled release driver and original public handler independently measured.
Process-cold = first request after initialization, OS cache not flushed.
RSS sampled post-reply in main process, VmHWM lifetime main-process peak.
"""
import base64, hashlib, json, os, pathlib, random, statistics, struct, subprocess, sys, tempfile, time, zlib
from math import ceil
SCRIPT=pathlib.Path(__file__).with_name("batch_near_cap_reference.mjs").resolve()
WARM=36
COLD=3
RNG=random.Random(20261224)
MARK="AIC_BATCH_PROTO "

def log(label, value):
    print(label,json.dumps(value,ensure_ascii=False,sort_keys=True),flush=True)

def jbytes(value):
    return json.dumps(value,ensure_ascii=False,separators=(",",":")).encode("utf-8")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def error(r):
    return bool(r.get("isError"))

def rss(pid):
    lines=pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
    fields=dict(line.split(":",1) for line in lines if ":" in line)
    return int(fields["VmRSS"].split()[0]),int(fields["VmHWM"].split()[0])

def stat(xs):
    xs=sorted(xs);return {"n":len(xs),"p50":round(statistics.median(xs),4),
                          "p95":round(xs[ceil(.95*len(xs))-1],4),"max":round(xs[-1],4)}

def make_png(seed):
    rng=random.Random(seed);w=h=140
    raw=b"".join(b"\0"+rng.randbytes(w*3) for _ in range(h))
    def chunk(kind,data):
        return struct.pack("!I",len(data))+kind+data+struct.pack("!I",zlib.crc32(kind+data)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack("!IIBBBBB",w,h,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(raw,1))+chunk(b"IEND",b"")

def make_text(name, rows, width, escaped=False):
    body=[]
    pattern='中文 "quote" \\ backslash\t café ' if escaped else "ABCD1234 "
    for i in range(rows):
        line=f"{name}-{i:04d} "
        while len(jbytes(line+pattern+'"\n'))-2<=width:line+=pattern
        # exact compact JSON escaped string byte size per logical line,
        # not raw UTF8 byte count. Use simple ASCII for the final prefix.
        line+="x"*max(0,width-(len(jbytes(line+"\n"))-2))
        body.append(line+"\n")
    return "".join(body).encode("utf-8")

def main():
    current,profile,upstream,output=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
    assert current.is_file() and profile.is_file() and upstream.is_dir()
    assert sha(current.read_bytes())!=sha(profile.read_bytes()),"artifact identity"
    with tempfile.TemporaryDirectory(prefix="aic-batch-cap-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        # Separate sets: small controls, large near-cap valid, escaped/PNG
        # mix, and two deliberate current bound failures (not timed vs original).
        files={}
        def save(name,data):
            p=root/name;p.write_bytes(data);files[str(p)]=sha(data);return str(p)
        small=[save(f"small{i}.txt",make_text(f"small{i}",12,30)) for i in range(10)]
        near=[save(f"near{i}.txt",make_text(f"near{i}",500,149)) for i in range(10)]
        mixed=[save(f"mix{i}.txt",make_text(f"mix{i}",500,145,True)) for i in range(8)]
        pngs=[save(f"mix{i}.png",make_png(100+i)) for i in range(2)]
        # Interleave image paths, rather than placing all images last.
        mixed=mixed[:3]+pngs[:1]+mixed[3:6]+pngs[1:]+mixed[6:]
        assert len(mixed)==10
        over=[save(f"over{i}.txt",make_text(f"over{i}",500,168)) for i in range(10)]
        # First nine accepted at prefix cap, one huge synthetic *missing*
        # relative component causes a long error summary without data access.
        invalid=str(root/("z"*120000+".txt"))
        cases={"small":small,"near-cap":near,"mixed-escaped-png":mixed}
        bounds={"prefix-over-800000":over,"final-over-850000":over[:9]+[invalid],
                "missing-in-order":small[:4]+[str(root/"missing.txt")]+small[5:],"empty":[]}
        file_info={pathlib.Path(p).name:{"bytes":pathlib.Path(p).stat().st_size,"sha256":h} for p,h in files.items()}
        log("FIXTURES",{"files":len(files),"total_bytes":sum(i["bytes"] for i in file_info.values()),"image_bytes":[pathlib.Path(p).stat().st_size for p in pngs]})

        argv={"current":[str(current),str(root)],
              "profile":[str(profile),"--ignored","--exact","tools::tests::synthetic_read_multi_serialization_profile","--nocapture","--test-threads=1"],
              "original":["node",str(SCRIPT),str(upstream),str(root)]}
        class Engine:
            def __init__(self,n):
                self.n=n;self.home=tempfile.TemporaryDirectory(prefix=n+"-",dir=lab)
                env=dict(os.environ,HOME=self.home.name,USERPROFILE=self.home.name,XDG_CONFIG_HOME=self.home.name,
                         AIC_BATCH_PROFILE_ROOT=str(root),DESKTOP_COMMANDER_DISABLE_TELEMETRY="1",
                         DC_REMOTE_DEVICE="true",DC_FLAG_URL="http://127.0.0.1:1/flags")
                self.stderr=tempfile.TemporaryFile(mode="w+b")
                self.p=subprocess.Popen(argv[n],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,
                                        env=env,text=True,encoding="utf-8",bufsize=1)
                assert self.read()=={"ready":True},n
            def read(self):
                for line in self.p.stdout:
                    if MARK in line:return json.loads(line.split(MARK,1)[1])
                self.stderr.seek(0)
                raise RuntimeError((self.n,"protocol EOF",self.p.poll(),self.stderr.read()[-1000:].decode(errors="replace")))
            def call(self,paths):
                start=time.perf_counter_ns()
                self.p.stdin.write(json.dumps({"name":"read_multiple_files","args":{"paths":paths}},ensure_ascii=False)+"\n")
                self.p.stdin.flush()
                v=self.read()
                wall=time.perf_counter_ns()-start
                r,h=rss(self.p.pid)
                result=v["result"]
                assert isinstance(result,dict) and isinstance(result.get("content"),list)
                row={"service_ms":v["service_ns"]/1e6,"wall_ms":wall/1e6,"rss_kib":r,"hwm_kib":h}
                if "service_cpu_ns" in v:row["service_cpu_ms"]=v["service_cpu_ns"]/1e6
                trace=v.get("profile")
                if trace is not None:
                    row["serialized_bytes"]=sum(q["bytes"] for q in trace)
                    row["serialization_cpu_ms"]=sum(q["cpu_ns"] for q in trace)/1e6
                    row["serialization_wall_ms"]=sum(q["wall_ns"] for q in trace)/1e6
                    row["serialization_cpu_fraction"]=row["serialization_cpu_ms"]/row["service_cpu_ms"]
                    row["checkpoints"]=len(trace)
                return result,row,trace
            def close(self):
                try:
                    self.p.stdin.close()
                    try:self.p.wait(timeout=6)
                    except subprocess.TimeoutExpired:self.p.terminate();self.p.wait(timeout=5)
                    if self.p.poll():
                        self.stderr.seek(0)
                        raise RuntimeError((self.n,"bad exit",self.p.returncode,self.stderr.read()[-1000:].decode(errors="replace")))
                finally:
                    if self.p.poll() is None:self.p.kill();self.p.wait()
                    self.p.stdout.close();self.stderr.close();self.home.cleanup()

        def validate_case(paths,response,trace):
            assert not error(response),response["content"][0]["text"][:200]
            items=response["content"]
            assert items[0]["type"]=="text"
            count=0;prefix=[]
            for p in paths:
                if p.endswith(".png"):
                    assert items[count+1]["type"]=="text" and p in items[count+1]["text"]
                    assert items[count+2]["type"]=="image"
                    assert base64.b64decode(items[count+2]["data"],validate=True)==pathlib.Path(p).read_bytes()
                    count+=2
                else:
                    item=items[count+1]
                    assert item["type"]=="text" and p in item["text"]
                    raw=pathlib.Path(p).read_text(encoding="utf-8")
                    # Exact source text, excluding final line terminator if
                    # preview removes it. Whole reply equality independently gated.
                    assert raw.rstrip("\n") in item["text"],p
                    count+=1
                prefix.append(len(jbytes(items[1:count+1])))
            assert count+1==len(items)
            assert [x["stage"] for x in trace]==["prefix"]*len(paths)+["final"]
            assert [x["bytes"] for x in trace]==prefix+[len(jbytes(items))],(trace,prefix)
            assert all(x<=800000 for x in prefix) and trace[-1]["bytes"]<=850000
            return len(jbytes(items)),prefix

        verdict={};verified=[];expected={};measurements={}
        engines={}
        try:
            for n in argv:engines[n]=Engine(n)
            for name,paths in cases.items():
                got={};tr=None
                for n,e in engines.items():
                    r,_,trace=e.call(paths);got[n]=r
                    if n=="profile":tr=trace
                assert got["current"]==got["profile"],"profile changed actual reply"
                size,prefix=validate_case(paths,got["current"],tr)
                assert not error(got["current"])
                equal=got["current"]==got["original"] and not error(got["original"])
                log("PRECHECK",{"case":name,"exact_original":equal,"content_array_bytes":size,
                                "prefix_bytes":prefix,"response_sha256":sha(jbytes(got["current"])),
                                "original_sha256":sha(jbytes(got["original"])),
                                "total_serialized_bytes":sum(x["bytes"] for x in tr)})
                if equal:
                    verified.append(name);expected[name]=got["current"]
                    measurements[name]={n:{"cold":[],"warm":[]} for n in argv}
            assert verified,"no valid equivalent workloads"
            assert "small" in verified and "near-cap" in verified and "mixed-escaped-png" in verified,verified
            assert 700000<=len(jbytes(expected["near-cap"]["content"][1:]))<=800000
            assert 650000<=len(jbytes(expected["mixed-escaped-png"]["content"][1:]))<=800000
            # Deliberate bounds and mixed error order: current vs profiling
            # only, no original timing on non-equivalent response limits.
            for name,paths in bounds.items():
                a,_,_=engines["current"].call(paths);b,_,tr=engines["profile"].call(paths)
                assert a==b,(name,"profile changed reply")
                if name=="prefix-over-800000":
                    assert error(a) and "aggregate file response exceeds preview limit" in a["content"][0]["text"]
                    assert len(tr)==10 and all(x["stage"]=="prefix" for x in tr)
                    assert all(x["bytes"]<=800000 for x in tr[:-1]) and tr[-1]["bytes"]>800000,tr
                elif name=="final-over-850000":
                    assert error(a) and "aggregate file response exceeds preview limit" in a["content"][0]["text"]
                    assert [x["stage"] for x in tr]==["prefix"]*9+["final"]
                    assert all(x["bytes"]<=800000 for x in tr[:-1]) and tr[-1]["bytes"]>850000,tr
                elif name=="missing-in-order":
                    assert not error(a) and "missing.txt: Error -" in a["content"][0]["text"]
                    assert [x["stage"] for x in tr]==["prefix"]*9+["final"]
                    assert tr[-1]["bytes"]==len(jbytes(a["content"]))
                else:
                    assert not error(a) and len(a["content"])==1
                    assert len(tr)==1 and tr[0]["stage"]=="final" and tr[0]["bytes"]==len(jbytes(a["content"]))
                verdict[name]={"error":error(a),"stages":[{"stage":x["stage"],"bytes":x["bytes"]} for x in tr],
                               "exact_response":True}
                log("BOUNDARY",{"case":name,**verdict[name]})
            for _ in range(2):
                for name in verified:
                    for n,e in engines.items():
                        r,_,_=e.call(cases[name]);assert r==expected[name]
            for i in range(WARM):
                seq=verified.copy();RNG.shuffle(seq)
                for name in seq:
                    order=list(argv);RNG.shuffle(order)
                    for n in order:
                        r,row,tr=engines[n].call(cases[name])
                        assert r==expected[name],(name,n,"warm reply")
                        if tr is not None:validate_case(cases[name],r,tr)
                        measurements[name][n]["warm"].append(row)
        finally:
            for e in engines.values():e.close()
        for _ in range(COLD):
            seq=verified.copy();RNG.shuffle(seq)
            for name in seq:
                order=list(argv);RNG.shuffle(order)
                for n in order:
                    e=Engine(n)
                    try:
                        r,row,tr=e.call(cases[name]);assert r==expected[name],(name,n,"cold reply")
                        if tr is not None:validate_case(cases[name],r,tr)
                        measurements[name][n]["cold"].append(row)
                    finally:e.close()
        assert all(sha(pathlib.Path(p).read_bytes())==h for p,h in files.items()),"fixture mutated"
        summary={}
        for name,engine_data in measurements.items():
            summary[name]={n:{phase:{k:stat([v[k] for v in rows]) for k in rows[0]}
                              for phase,rows in phases.items()} for n,phases in engine_data.items()}
            log("BENCH",{"case":name,"statistics":summary[name]})
        log("MATCHED",{"cases":len(verified),"cold":COLD,"warm":WARM,"samples":len(verified)*len(argv)*(COLD+WARM)})
        output.write_text(json.dumps({"summary":summary,"raw":measurements,"boundaries":verdict,"files":file_info,
                                      "cold":"fresh initialized process; OS cache not flushed",
                                      "rss":"main process sampled after reply; main VmHWM lifetime peak",
                                      "profile":"exact existing to_vec().len() elapsed and Linux thread CPU only"},indent=2)+"\n")
if __name__=="__main__":main()
