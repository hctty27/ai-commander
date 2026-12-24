#!/usr/bin/env python3
"""Same-host mixed document read_multiple_files: synthetic fixture, direct handlers."""
import argparse
import base64
import binascii
import io
import json
import os
import pathlib
import random
import re
import statistics
import struct
import subprocess
import tempfile
import zipfile
import zlib
from performance_benchmark import (CLOCK, Pipe, env_for, group_rss, metadata,
                                   percentiles, require)

HERE = pathlib.Path(__file__).resolve().parent
N = 40
MODES = ("rust_executor", "original_handler")

def png_fixture(seed):
    rng = random.Random(seed)
    w = h = 128
    raw = b"".join(b"\0" + bytes(rng.randrange(256) for _ in range(w * 3))
                   for _ in range(h))
    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", binascii.crc32(name + data))
    return (b"\x89PNG\r\n\x1a\n" +
            chunk(b"IHDR", struct.pack(">IIBBBBB", w,h,8,2,0,0,0)) +
            chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))

def fixtures(root):
    root.mkdir()
    for d in ("notes","source","data","assets"):
        (root/d).mkdir()
    records = {}
    def text_file(rel, body):
        p = root/rel
        p.write_bytes(body.encode("utf-8"))
        records[p] = ("text/plain", body)
        return p
    def doc_lines(prefix, n):
        return "".join(f"{prefix} {i:04d} | 状态正常 | sample_\"{i:04d}\" | value={i*17:07d}\n"
                       for i in range(n))
    readme = text_file("notes/readme.md", doc_lines("### Changelog",420))
    log = text_file("notes/app.log", doc_lines("INFO task",600))
    config = text_file("data/settings.json", json.dumps(
        {f"module_{i:03d}": {"enabled":i%2==0,"name":f"测试-{i}","limit":i*3}
         for i in range(100)},ensure_ascii=False,indent=2)+"\n")
    source = text_file("source/data.rs", doc_lines("// Generated case",420))
    report = text_file("notes/report.txt", doc_lines("Completed item",500))
    index = text_file("data/index.csv", "id,name,description\n" +
                      "".join(f'{i},item_{i},"example value {i}, validation"\n' for i in range(500)))
    fixture = json.loads((HERE/"excel_read_fixture.json").read_text())
    initial = base64.b64decode(fixture["initial"])
    x1 = root/"data/source-a.xlsx"
    x1.write_bytes(initial)
    records[x1] = ("application/json", fixture["cases"][0]["expected"].replace("<FILE>",str(x1)))
    x2 = root/"data/source-b.xlsx"
    seen = 0
    with zipfile.ZipFile(io.BytesIO(initial)) as src, zipfile.ZipFile(x2,"w") as dst:
        for member in src.infolist():
            body = src.read(member)
            if member.filename.endswith(".xml"):
                count = body.count("你好".encode())
                seen += count
                body = body.replace("你好".encode(), "项目乙".encode())
            dst.writestr(member,body)
    require(seen>0, "Excel fixture replacement not applied")
    records[x2] = ("application/json", fixture["cases"][0]["expected"].replace("<FILE>",str(x2)).replace("你好","项目乙"))
    p1 = root/"assets/icon-a.png"
    p2 = root/"assets/icon-b.png"
    for seed,p in ((115,p1),(224,p2)):
        body=png_fixture(seed)
        p.write_bytes(body)
        records[p]=("image/png",body)
    paths = [readme,x1,p1,log,config,x2,source,p2,report,index]
    require(len(paths)==10 and sum(p.stat().st_size for p in paths)<500000,"fixture bound")
    for p in paths: p.read_bytes() # warm cache, outside timings
    return paths,records

class Batch:
    def __init__(self, mode, root, bin_dir, upstream, home):
        env = env_for(home)
        argv = ([bin_dir/"examples"/"performance_batch_driver",root]
                if mode == MODES[0] else
                ["node", HERE/"performance_batch_upstream.mjs",root,upstream])
        self.pipe = Pipe(argv,home,env)
        try:
            require(json.loads(self.pipe.line(75)) == {"ready":True},"invalid ready response")
        except BaseException:
            self.pipe.close()
            raise
    def call(self,paths):
        self.pipe.send({"name":"read_multiple_files","args":{"paths":[str(p) for p in paths]}})
        r=json.loads(self.pipe.line(timeout=30))
        return r["result"],r["service_ns"]
    def rss(self): return group_rss([self.pipe.pid])
    def close(self): self.pipe.close()

def validate(result, paths, records):
    require(not result.get("isError"),f"tool error: {str(result)[:300]}")
    items = result.get("content")
    require(isinstance(items,list),"missing content items")
    expected_summary = "\n".join(f"{p}: {records[p][0]} ({'image' if records[p][0].startswith('image/') else 'text'})" for p in paths)
    require(items[0] == {"type":"text","text":expected_summary},
            "summary parity/type/order mismatch: "+str(items[0])[:600])
    pos=1
    for p in paths:
        mime,body = records[p]
        header=f"\n--- {p} contents: ---\n"
        item=items[pos]
        require(item.get("type")=="text" and item.get("text","").startswith(header),
                f"missing file header/order: {p}")
        payload=item["text"][len(header):]
        pos+=1
        if mime == "image/png":
            require(not payload,"image header includes unrelated text")
            image=items[pos]; pos+=1
            require(image.get("type")=="image" and image.get("mimeType")==mime and
                    base64.b64decode(image.get("data",""),validate=True)==body,
                    f"image payload mismatch: {p}")
        elif mime == "application/json":
            require(payload==body,f"spreadsheet content mismatch {p}: {payload[:300]!r}")
        else:
            require(payload.rstrip("\n").endswith(body.rstrip("\n")),f"text truncated or changed: {p}")
            prefix=payload.rstrip("\n")[:-len(body.rstrip("\n"))]
            require(prefix.startswith("[Reading") and prefix.endswith("\n\n"),
                    f"unexpected text status header: {prefix[:200]!r}")
    require(pos==len(items),"extra/missing response items")
    return True

def short_diff(a,b):
    if a.keys()!=b.keys(): return f"response keys: {sorted(a)} != {sorted(b)}"
    ai,bi=a.get("content",[]),b.get("content",[])
    if len(ai)!=len(bi): return f"content length: {len(ai)} != {len(bi)}"
    for i,(x,y) in enumerate(zip(ai,bi)):
        if x!=y:
            # Synthetic data only; report bounded mismatch context.
            sx,sy=json.dumps(x,ensure_ascii=False),json.dumps(y,ensure_ascii=False)
            j=next((j for j,(c,d) in enumerate(zip(sx,sy)) if c!=d),min(len(sx),len(sy)))
            return f"item {i}, char {j}: {sx[max(0,j-60):j+120]!r} != {sy[max(0,j-60):j+120]!r}"
    return "other metadata differs"

def main():
    ap=argparse.ArgumentParser()
    for name in ("upstream","bin-dir","output"):
        ap.add_argument("--"+name,required=True,type=pathlib.Path)
    a=ap.parse_args()
    os.umask(0o077)
    require(os.geteuid()!=0,"unprivileged runner required")
    links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links)==1 and re.match(r"^\d+: lo:",links[0]),"isolated loopback namespace required")
    os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4])
    a.output.mkdir(parents=True,exist_ok=True)
    info=metadata()
    info.update({"workload":"10-file mixed batch: 6 text, 2 xlsx, 2 PNG","rounds":4,
                 "samples_per_launch":N,"measurement":"direct device Executor vs upstream handler, no WAN"})
    raw={mode:{"service_ns":[],"roundtrip_ns":[],"rss_settled_kib":[],"rss_sample_kib":[]}
         for mode in MODES}
    reference=None
    exact_parity=True
    mismatch=None
    with tempfile.TemporaryDirectory(prefix="aic-batch-profile-") as td:
        base=pathlib.Path(td)
        root=base/"fixture"
        paths,records=fixtures(root)
        info.update({"files":len(paths),"fixture_bytes":sum(p.stat().st_size for p in paths)})
        for round_no,order in enumerate((MODES,MODES[::-1],MODES,MODES[::-1]),1):
            for mode in order:
                target=Batch(mode,root,a.bin_dir.resolve(),a.upstream.resolve(),base/f"{round_no}-{mode}")
                try:
                    for _ in range(3):
                        result,_=target.call(paths)
                        validate(result,paths,records)
                        if reference is None:
                            reference=result
                            info["response_json_bytes"]=len(json.dumps(result,ensure_ascii=False,separators=(",",":")).encode())
                        elif result!=reference:
                            exact_parity=False
                            mismatch=mismatch or short_diff(reference,result)
                    data=raw[mode]
                    data["rss_settled_kib"].append(target.rss())
                    for i in range(N):
                        started=CLOCK()
                        result,service=target.call(paths)
                        elapsed=CLOCK()-started
                        validate(result,paths,records)
                        if result!=reference:
                            exact_parity=False
                            mismatch=mismatch or short_diff(reference,result)
                        require(isinstance(service,int) and service>=0,"invalid service timing")
                        data["service_ns"].append(service)
                        data["roundtrip_ns"].append(elapsed)
                        if i%5==4: data["rss_sample_kib"].append(target.rss())
                    print(f"round={round_no} {mode} service={percentiles(data['service_ns'][-N:])} "
                          f"roundtrip={percentiles(data['roundtrip_ns'][-N:])}",flush=True)
                finally:
                    target.close()
    summary={}
    for mode,data in raw.items():
        summary[mode] = {"service":percentiles(data["service_ns"]),
                         "roundtrip":percentiles(data["roundtrip_ns"]),
                         "settled_rss_mib_median":round(statistics.median(data["rss_settled_kib"])/1024,3),
                         "sample_rss_mib_median":round(statistics.median(data["rss_sample_kib"])/1024,3),
                         "sample_rss_mib_max":round(max(data["rss_sample_kib"])/1024,3)}
    info.update({"exact_response_parity":exact_parity,"first_difference":mismatch})
    (a.output/"raw.json").write_text(json.dumps({"metadata":info,"targets":raw},indent=2)+"\n")
    (a.output/"summary.json").write_text(json.dumps({"metadata":info,"targets":summary},indent=2)+"\n")
    print(json.dumps({"metadata":info,"targets":summary},ensure_ascii=False,indent=2),flush=True)
    if not exact_parity:
        print("NOTE: semantic checks passed but exact response parity failed: "+str(mismatch),flush=True)
    require(exact_parity,"full batch response discrepancy; do not claim matched performance")
if __name__=="__main__":
    main()
