"""Exact synthetic read_multi paired baseline/candidate/frozen public handler benchmark.
Process-cold = first request after initialization, OS cache not flushed.
Main-process RSS sampled after reply; VmHWM lifetime main-process peak.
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

def make_pdf():
    stream=b"BT /F1 12 Tf 10 50 Td (SYNTHETIC PDF PAGE) Tj ET"
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",
             b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
             b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
             b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
             b"<< /Length "+str(len(stream)).encode()+b" >>\nstream\n"+stream+b"\nendstream"]
    body=b"%PDF-1.4\n"; offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(body));body+=str(i).encode()+b" 0 obj\n"+obj+b"\nendobj\n"
    xref=len(body);body+=b"xref\n0 6\n0000000000 65535 f \n"
    for offset in offsets[1:]:body+=f"{offset:010d} 00000 n \n".encode()
    return body+b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"+str(xref).encode()+b"\n%%EOF\n"

def main():
    current,candidate,upstream,output=[pathlib.Path(x).resolve() for x in sys.argv[1:5]]
    assert current.is_file() and candidate.is_file() and upstream.is_dir()
    assert sha(current.read_bytes())!=sha(candidate.read_bytes()),"artifact identity"
    log("ARTIFACTS",{"baseline":sha(current.read_bytes()),"candidate":sha(candidate.read_bytes())})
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
        pdf=save("synthetic.pdf",make_pdf())
        cases={"small":small,"near-cap":near,"mixed-escaped-png":mixed}
        bounds={"prefix-over-800000":over,"final-over-850000":over[:9]+[invalid],
                "missing-in-order":small[:4]+[str(root/"missing.txt")]+small[5:],"empty":[]}
        file_info={pathlib.Path(p).name:{"bytes":pathlib.Path(p).stat().st_size,"sha256":h} for p,h in files.items()}
        log("FIXTURES",{"files":len(files),"total_bytes":sum(i["bytes"] for i in file_info.values()),"image_bytes":[pathlib.Path(p).stat().st_size for p in pngs]})

        argv={"current":[str(current),str(root)],
              "candidate":[str(candidate),str(root)],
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
            assert all(x<=800000 for x in prefix) and len(jbytes(items))<=850000
            return len(jbytes(items)),prefix

        verdict={};verified=[];expected={};measurements={}
        engines={}
        try:
            for n in argv:engines[n]=Engine(n)
            for name,paths in cases.items():
                got={};tr=None
                for n,e in engines.items():
                    r,_,trace=e.call(paths);got[n]=r
                    if n=="candidate":tr=trace
                assert got["current"]==got["candidate"],"candidate changed actual reply"
                size,prefix=validate_case(paths,got["current"],tr)
                assert not error(got["current"])
                equal=got["current"]==got["original"] and not error(got["original"])
                log("PRECHECK",{"case":name,"exact_original":equal,"content_array_bytes":size,
                                "prefix_bytes":prefix,"response_sha256":sha(jbytes(got["current"])),
                                "original_sha256":sha(jbytes(got["original"])),
                                "previous_cumulative_bytes":sum(prefix)+size})
                if equal:
                    verified.append(name);expected[name]=got["current"]
                    measurements[name]={n:{"cold":[],"warm":[]} for n in argv}
            assert verified,"no valid equivalent workloads"
            assert "small" in verified and "near-cap" in verified and "mixed-escaped-png" in verified,verified
            assert 700000<=len(jbytes(expected["near-cap"]["content"][1:]))<=800000
            assert 650000<=len(jbytes(expected["mixed-escaped-png"]["content"][1:]))<=800000
            # Deliberate bounds and mixed error order: current vs candidate
            # only, no original timing on non-equivalent response limits.
            for name,paths in bounds.items():
                a,_,_=engines["current"].call(paths);b,_,tr=engines["candidate"].call(paths)
                assert a==b,(name,"candidate changed reply")
                if name=="prefix-over-800000":
                    assert error(a) and "aggregate file response exceeds preview limit" in a["content"][0]["text"]
                elif name=="final-over-850000":
                    assert error(a) and "aggregate file response exceeds preview limit" in a["content"][0]["text"]
                elif name=="missing-in-order":
                    assert not error(a) and "missing.txt: Error -" in a["content"][0]["text"]
                    assert a["content"][0]["text"].index("missing.txt: Error -") < a["content"][0]["text"].index("small5.txt")
                else:
                    assert not error(a) and len(a["content"])==1
                    assert len(jbytes(a["content"]))==27
                verdict[name]={"error":error(a),"content_bytes":len(jbytes(a["content"])),
                               "exact_response":True}
                log("BOUNDARY",{"case":name,**verdict[name]})
            # Untimed mixed native PDF/PNG/text comparison; baseline/candidate
            # must match exactly even if the frozen renderer differs.
            pdf_paths=[small[0],pdf,pngs[0],small[1]]
            a,_,_=engines["current"].call(pdf_paths)
            b,_,_=engines["candidate"].call(pdf_paths)
            original,_,_=engines["original"].call(pdf_paths)
            assert a==b and not error(a),(a["content"][0]["text"][:200],b["content"][0]["text"][:200])
            assert any("SYNTHETIC PDF PAGE" in x.get("text","") for x in a["content"]),a["content"][0]["text"]
            assert any(x["type"]=="image" and base64.b64decode(x["data"])==pathlib.Path(pngs[0]).read_bytes() for x in a["content"])
            log("PDF-MIXED",{"exact_candidate":True,"exact_original":a==original,"content_bytes":len(jbytes(a["content"]))})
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
                        validate_case(cases[name],r,tr)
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
                        validate_case(cases[name],r,tr)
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
                                      "cpu":"Linux per-handler thread CPU measured by same driver for baseline/candidate"},indent=2)+"\n")
if __name__=="__main__":main()
