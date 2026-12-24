"""Paired same-host direct handler benchmark for current/eighth/frozen original.

Process-cold = first request in newly initialized process; OS page cache is not
flushed, model and network not included. Warm = same long-lived process, mixed
case sequence interleaved across engines. Compare complete reply objects only
after verifying independent cells. Sample RSS after each reply; VmHWM is main
process lifetime peak, not aggregate transient subtree memory.
"""
import base64
import hashlib
import json
import os
import pathlib
import random
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile
from math import ceil

SCRIPT=pathlib.Path(__file__).with_name("excel_formula_bench_reference.mjs").resolve()
GOLD=pathlib.Path(__file__).with_name("excel_shared_formula_fixture.json")
COLD=3
WARM=36
RNG=random.Random(20261224)

def print_json(label,result):
    print(label,json.dumps(result,ensure_ascii=False,sort_keys=True),flush=True)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def normal(result):
    assert isinstance(result,dict) and isinstance(result.get("content"),list)
    return result

def error(result):
    return bool(result.get("isError"))

def values(result):
    assert not error(result), result
    assert len(result["content"])==1 and result["content"][0]["type"]=="text"
    return json.loads(result["content"][0]["text"].rsplit("\n\n",1)[-1])

def rss(pid):
    status=pathlib.Path("/proc")/str(pid)/"status"
    try:
        fields=dict(line.split(":",1) for line in status.read_text().splitlines() if ":" in line)
        return int(fields["VmRSS"].split()[0]),int(fields["VmHWM"].split()[0])
    except (OSError,KeyError,ValueError):
        return None,None

class Engine:
    def __init__(self,name,argv,lab):
        self.name=name
        self.home=tempfile.TemporaryDirectory(prefix=name+"-",dir=lab)
        env=dict(os.environ,HOME=self.home.name,USERPROFILE=self.home.name,
                 XDG_CONFIG_HOME=self.home.name,DESKTOP_COMMANDER_DISABLE_TELEMETRY="1",
                 DC_REMOTE_DEVICE="true",DC_FLAG_URL="http://127.0.0.1:1/flags")
        self.stderr=tempfile.TemporaryFile(mode="w+b")
        t=time.perf_counter_ns()
        self.p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                stderr=self.stderr,env=env,text=True,encoding="utf-8",bufsize=1)
        try:
            ready=self.read()
            assert ready=={"ready":True},(name,ready)
        except BaseException:
            self.close()
            raise
        self.start_ns=time.perf_counter_ns()-t
    def read(self):
        line=self.p.stdout.readline()
        if not line:
            self.stderr.seek(0)
            raise RuntimeError((self.name,"protocol EOF",self.p.poll(),self.stderr.read()[-1000:].decode(errors="replace")))
        return json.loads(line)
    def call(self,args):
        start=time.perf_counter_ns()
        self.p.stdin.write(json.dumps({"name":"read_file","args":args},ensure_ascii=False)+"\n")
        self.p.stdin.flush()
        v=self.read()
        wall=time.perf_counter_ns()-start
        assert isinstance(v["service_ns"],int) and 0<=v["service_ns"]<=wall*1.2,(self.name,v["service_ns"],wall)
        r,h=rss(self.p.pid)
        assert r is not None and h is not None,(self.name,"RSS missing")
        return normal(v["result"]),{"service_ms":v["service_ns"]/1e6,"wall_ms":wall/1e6,
                                     "rss_kib":r,"hwm_kib":h,"start_ms":self.start_ns/1e6}
    def close(self):
        try:
            self.p.stdin.close()
            try:self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:self.p.terminate();self.p.wait(timeout=5)
            if self.p.poll(): 
                self.stderr.seek(0)
                raise RuntimeError((self.name,"nonzero exit",self.p.returncode,self.stderr.read()[-1000:].decode(errors="replace")))
        finally:
            if self.p.poll() is None:self.p.kill();self.p.wait()
            self.p.stdout.close();self.stderr.close();self.home.cleanup()

def stat(xs):
    xs=sorted(xs);return {"n":len(xs),"p50":round(statistics.median(xs),4),
                          "p95":round(xs[ceil(.95*len(xs))-1],4),"max":round(xs[-1],4)}

def summarize(rows):
    return {k:stat([r[k] for r in rows]) for k in ("service_ms","wall_ms","rss_kib","hwm_kib","start_ms")}

def main():
    baseline,current,upstream,output=map(lambda x:pathlib.Path(x).resolve(),sys.argv[1:5])
    assert baseline.is_file() and current.is_file() and upstream.is_dir()
    assert digest(baseline.read_bytes())!=digest(current.read_bytes()),"same binary"
    with tempfile.TemporaryDirectory(prefix="aic-shared-formula-bench-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        subprocess.run(["node",str(SCRIPT),str(upstream),str(root),"generate"],check=True,timeout=120)
        fixture=json.loads(GOLD.read_text(encoding="utf-8"))
        (root/"rectangular.xlsx").write_bytes(base64.b64decode(fixture["initial"],validate=True))
        (root/"unicode.xlsx").write_bytes(base64.b64decode(fixture["unicodeInitial"],validate=True))
        files={}
        for f in sorted(root.glob("*.xlsx")):
            with zipfile.ZipFile(f) as z:
                sheet_xml=[i for i in z.infolist() if i.filename.startswith("xl/worksheets/sheet") and i.filename.endswith(".xml")]
                files[f.name]={"sha256":digest(f.read_bytes()),"zip_bytes":f.stat().st_size,
                               "sheet_xml_bytes":sum(i.file_size for i in sheet_xml)}
        print_json("FIXTURES",files)
        argv={"eighth":[str(baseline),str(root)],"twelfth":[str(current),str(root)],
              "original":["node",str(SCRIPT),str(upstream),str(root),"serve"]}
        def case(name,file,sheet,ran,offset,length,first,last,ncols,kind):
            return {"name":name,"args":{"path":str(root/file),"sheet":sheet,"range":ran,"offset":offset,"length":length},
                    "expected":[[r]+([r*2+c for c in range(1,ncols)] if kind=="v" else [r+c for c in range(1,ncols)]) for r in range(first,last+1)]}
        cases=[
          case("vertical-page","vertical.xlsx","Vertical","A2:I3601",0,1000,2,1001,9,"v"),
          case("vertical-middle","vertical.xlsx","Vertical","A2:I3601",1600,50,1602,1651,9,"v"),
          case("vertical-tail","vertical.xlsx","Vertical","A2:I3601",-50,50,3552,3601,9,"v"),
          case("horizontal-full","horizontal.xlsx","Horizontal","A2:Y641",0,640,2,641,25,"h"),
          case("horizontal-middle","horizontal.xlsx","Horizontal","A2:Y641",320,50,322,371,25,"h"),
          case("ordinary-page","ordinary.xlsx","Ordinary","A2:I3601",0,1000,2,1001,9,"v"),
          case("ordinary-middle","ordinary.xlsx","Ordinary","A2:I3601",1600,50,1602,1651,9,"v"),
        ]
        engines={}
        verified=[]
        expected_replies={}
        correctness={}
        measurements={}
        try:
            for n in argv:engines[n]=Engine(n,argv[n],lab)
            # Separate known correctness fixtures: compare current and actual
            # frozen result to frozen golden, classify old mismatches/errors.
            for filename in ("rectangular.xlsx","unicode.xlsx"):
                counts={n:{"matched":0,"different":0,"error":0} for n in argv}
                for spec,golden in zip(fixture["cases"],fixture["original"],strict=True):
                    args={"path":str(root/filename),**spec}
                    for n,e in engines.items():
                        r,_=e.call(args)
                        if error(r):counts[n]["error"]+=1
                        elif r["content"][0]["text"].replace(args["path"],"<FILE>")==golden:
                            counts[n]["matched"]+=1
                        else:counts[n]["different"]+=1
                assert counts["twelfth"]["matched"]==len(fixture["cases"]),counts
                assert counts["original"]["matched"]==len(fixture["cases"]),counts
                correctness[filename]=counts
                print_json("CORRECTNESS ONLY",{"fixture":filename,"counts":counts})
            # Only equal complete response objects and exact independent data
            # are eligible for timing. Do not benchmark errors/mismatches.
            for c in cases:
                responses={}
                labels={}
                for n,e in engines.items():
                    r,_=e.call(c["args"]);responses[n]=r
                    if error(r):labels[n]={"error":r["content"][0]["text"][:250]}
                    else:
                        try:labels[n]={"expected_cells":values(r)==c["expected"],
                                       "response_sha256":digest(json.dumps(r,ensure_ascii=False,sort_keys=True).encode())}
                        except (AssertionError,ValueError,KeyError,IndexError) as ex:labels[n]={"decode_error":str(ex)[:250]}
                ok=all(labels[n].get("expected_cells") for n in argv) and responses["eighth"]==responses["twelfth"]==responses["original"]
                print_json("PRECHECK",{"case":c["name"],"exact":bool(ok),"engines":labels})
                if ok:
                    verified.append(c);expected_replies[c["name"]]=responses["original"]
                    measurements[c["name"]]={n:{"cold":[],"warm":[]} for n in argv}
            assert verified,"no exact matching workload"
            for _ in range(2):
                for c in verified:
                    for n,e in engines.items():
                        r,_=e.call(c["args"]);assert r==expected_replies[c["name"]]
            for _ in range(WARM):
                sequence=verified.copy();RNG.shuffle(sequence)
                for c in sequence:
                    order=list(argv);RNG.shuffle(order)
                    for n in order:
                        r,t=engines[n].call(c["args"])
                        assert r==expected_replies[c["name"]],(n,c["name"],"warm output changed")
                        measurements[c["name"]][n]["warm"].append(t)
        finally:
            for e in engines.values():e.close()
        # All cold samples use distinct newly initialized process. Run in
        # shuffled paired order, no page-cache eviction / no assumed cold disk.
        for _ in range(COLD):
            sequence=verified.copy();RNG.shuffle(sequence)
            for c in sequence:
                order=list(argv);RNG.shuffle(order)
                for n in order:
                    e=Engine(n,argv[n],lab)
                    try:
                        r,t=e.call(c["args"])
                        assert r==expected_replies[c["name"]],(n,c["name"],"cold output changed")
                        measurements[c["name"]][n]["cold"].append(t)
                    finally:e.close()
        for f,meta in files.items():assert digest((root/f).read_bytes())==meta["sha256"],(f,"read changed fixture")
        summary={}
        for c in verified:
            n=c["name"];summary[n]={e:{phase:summarize(rows) for phase,rows in p.items()} for e,p in measurements[n].items()}
            print_json("BENCH",{"case":n,"response_bytes":len(json.dumps(expected_replies[n],ensure_ascii=False).encode()),
                                "statistics":summary[n]})
        print_json("MATCHED",{"cases":len(verified),"total_cases":len(cases),"cold":COLD,"warm":WARM,
                              "asserted_samples":len(verified)*len(argv)*(COLD+WARM)})
        output.write_text(json.dumps({"files":files,"correctness_only":correctness,"summary":summary,"raw":measurements,
                                       "cold_definition":"first call in fresh initialized process; OS cache not flushed",
                                       "warm_definition":"long-lived mixed-case process; interleaved engine order",
                                       "rss_definition":"main process VmRSS sampled after reply, lifetime VmHWM"},indent=2)+"\n")
if __name__=="__main__":main()
