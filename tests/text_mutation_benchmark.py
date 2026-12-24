#!/usr/bin/env python3
"""Paired text mutations, exact-byte parity, mode checks and read-only error probes."""
import argparse
import json
import os
import pathlib
import re
import statistics
import subprocess
import tempfile
from performance_benchmark import CLOCK,Pipe,env_for,group_rss,metadata,percentiles,require

HERE=pathlib.Path(__file__).resolve().parent
MODES=("rust_executor","original_handler")
N=32

class Writer:
    def __init__(self,mode,root,bin_dir,upstream,home):
        env=env_for(home)
        argv=([bin_dir/"examples"/"performance_write_driver",root] if mode==MODES[0]
              else ["node",HERE/"performance_write_upstream.mjs",root,upstream])
        self.pipe=Pipe(argv,home,env)
        try:
            require(json.loads(self.pipe.line(75))=={"ready":True},"invalid ready response")
        except BaseException:
            self.pipe.close()
            raise
    def call(self,name,args):
        self.pipe.send({"name":name,"args":args})
        r=json.loads(self.pipe.line(timeout=30))
        return r["result"],r["service_ns"]
    def rss(self): return group_rss([self.pipe.pid])
    def close(self): self.pipe.close()

def make_text(n,ending,tag):
    return "".join(f"line {i:05d}: {tag} | 状态正常 | file content | value={i*17:07d} | sample data 0123456789{ending}"
                   for i in range(n))

def reset(p,contents,mode=0o600):
    p.write_bytes(contents.encode("utf-8"))
    p.chmod(mode)

def actual_mode(p): return p.stat().st_mode & 0o777

def check(p,expected,permission=None):
    require(p.read_bytes()==expected.encode("utf-8"),f"byte mismatch: {p.name}")
    if permission is not None: require(actual_mode(p)==permission,f"unexpected mode: {p.name}: {actual_mode(p):o}")
    require(not list(p.parent.glob(".ai-commander-*.tmp")),"temporary mutation file leaked")

def response_ok(r,name):
    require(not r.get("isError"),"unexpected tool error "+str(r)[:300])
    items=r.get("content")
    require(isinstance(items,list) and len(items)==1 and items[0].get("type")=="text","invalid mutation response")
    t=items[0].get("text","")
    require(t.startswith("Successfully ") if name=="write_file" else t.startswith("[Reading "), "mutation completion not reported")

def workload(root):
    small=make_text(34,"\n","before")
    large=make_text(4500,"\r\n","before")
    small_out=make_text(36,"\n","after")
    large_out=make_text(4500,"\r\n","after")
    append=make_text(28,"\r\n","append")
    require(350000<len(large.encode())<800000 and len(large_out.encode())<800000,"large fixture size")
    old="UNIQUE 测试旧块\n保留上下文"
    new="UNIQUE 测试新块\n新增行\n保留上下文"
    p=root/"rewrite-small.txt"
    q=root/"rewrite-large.txt"
    a=root/"append-large.txt"
    s=root/"edit-small.txt"
    l=root/"edit-large.txt"
    small_edit=make_text(17,"\n","before")+old+"\n"+make_text(17,"\n","after")
    large_edit=make_text(2250,"\r\n","before")+old.replace("\n","\r\n")+"\r\n"+make_text(2250,"\r\n","after")
    def write(label,p,before,out,mode):
        expected=out if mode=="rewrite" else before+out
        return label,(p,before,"write_file",{"path":str(p),"mode":mode,"content":out},expected,
                      len(out.encode()),"logical new payload bytes")
    def edit(label,p,before,ending):
        expected=before.replace(old.replace("\n",ending),new.replace("\n",ending))
        require(expected!=before,"fixture edit did not change")
        return label,(p,before,"edit_block",{"file_path":str(p),"old_string":old,"new_string":new,"expected_replacements":1},expected,
                      len(before.encode()),"logical input file bytes")
    return dict((write("rewrite_small_lf",p,small,small_out,"rewrite"),
                 write("rewrite_large_crlf",q,large,large_out,"rewrite"),
                 write("append_large_crlf",a,large,append,"append"),
                 edit("edit_small_lf",s,small_edit,"\n"),
                 edit("edit_large_crlf",l,large_edit,"\r\n")))

def permission_probes(target,root,mode):
    out={}
    for op in ("rewrite","append","edit"):
        for before_mode in (0o640,0o600):
            label=f"{op}_{before_mode:o}"
            p=root/f"probe-{label}.txt"
            reset(p,"旧内容\r\nUNIQUE\r\n",before_mode)
            if op=="edit":
                name="edit_block"; args={"file_path":str(p),"old_string":"UNIQUE","new_string":"新内容","expected_replacements":1}
                expected="旧内容\r\n新内容\r\n"
            else:
                name="write_file"; args={"path":str(p),"mode":op,"content":"新内容\r\n"}
                expected="新内容\r\n" if op=="rewrite" else "旧内容\r\nUNIQUE\r\n新内容\r\n"
            r,_=target.call(name,args)
            response_ok(r,name)
            check(p,expected)
            out[label]={"before":f"{before_mode:o}","after":f"{actual_mode(p):o}",
                        "preserved":actual_mode(p)==before_mode}
    for op in ("rewrite","append"):
        p=root/f"new-{op}.txt"
        if p.exists(): p.unlink() # dedicated synthetic probe only
        r,_=target.call("write_file",{"path":str(p),"mode":op,"content":"新文件\n"})
        response_ok(r,"write_file")
        check(p,"新文件\n",0o600)
        out[f"new_{op}"]={"after":f"{actual_mode(p):o}","fixture_umask":"077"}
    # Rejected exact-count and omitted mode must not mutate contents/mode.
    # Legacy original signals mismatch as text rather than isError; do not
    # treat that differently formatted failure as a matching timing sample.
    for before_mode in (0o640,0o600):
        p=root/"rejected-edit.txt"
        source="same\r\nsame\r\n其他\r\n"
        reset(p,source,before_mode)
        r,_=target.call("edit_block",{"file_path":str(p),"old_string":"same","new_string":"改","expected_replacements":1})
        t=r["content"][0]["text"]
        require("Expected 1 occurrences but found 2" in t,"rejected edit not identified")
        check(p,source,before_mode)
        out[f"reject_count_{before_mode:o}"]={"unchanged":True,"isError":r.get("isError",False)}
        r,_=target.call("write_file",{"path":str(p),"content":"must not replace"})
        require("Write rejected to prevent accidental data loss" in r["content"][0]["text"],"implicit overwrite refusal missing")
        check(p,source,before_mode)
        out[f"reject_implicit_{before_mode:o}"]={"unchanged":True,"isError":r.get("isError",False)}
    return out

def rounded_rss(data):
    return {"median_mib":round(statistics.median(data)/1024,3),"max_sample_mib":round(max(data)/1024,3)}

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
    m=metadata()
    info={k:m[k] for k in ("kernel","machine","cpu_model","affinity","node","rust_target","cache")}
    info.update({"measurement":"local direct handlers; not WAN or equivalent durability",
                 "timed_file_mode":"0600, reset before each invocation",
                 "fixture_umask":"077",
                 "durability_caveat":"Rust atomically writes and sync_all then renames; original uses fs.writeFile/appendFile; identical bytes do not imply identical crash guarantees",
                 "rounds":4,"samples_per_workload_per_launch":N})
    raw={mode:{} for mode in MODES}
    refs={}
    probes={}
    with tempfile.TemporaryDirectory(prefix="aic-text-write-perf-") as td:
        base=pathlib.Path(td)
        root=base/"fixture"; root.mkdir()
        info["fixture_fs"]=subprocess.check_output(["findmnt","-T",str(root),"-n","-o","FSTYPE"],text=True).strip()
        cases=workload(root)
        info["cases"]={label:{"before_bytes":len(before.encode()),"after_bytes":len(expected.encode()),
                               "logical_bytes_per_operation":payload,"throughput_basis":basis}
                       for label,(p,before,name,args,expected,payload,basis) in cases.items()}
        for round_no,order in enumerate((MODES,MODES[::-1],MODES,MODES[::-1]),1):
            for mode in order:
                t=Writer(mode,root,a.bin_dir.resolve(),a.upstream.resolve(),base/f"{round_no}-{mode}")
                try:
                    p=permission_probes(t,root,mode)
                    if mode in probes: require(p==probes[mode],"unstable mode/exception behavior")
                    else: probes[mode]=p
                    for label,(path,before,name,args,expected,logical_size,_) in cases.items():
                        data=raw[mode].setdefault(label,{"service_ns":[],"roundtrip_ns":[],"rss_sample_kib":[]})
                        for i in range(3+N):
                            reset(path,before,0o600)
                            # Fixture setup, filesystem content validation and RSS sampling
                            # are deliberately outside both latency measurements.
                            started=CLOCK()
                            r,service=t.call(name,args)
                            elapsed=CLOCK()-started
                            response_ok(r,name)
                            check(path,expected,0o600)
                            if label in refs: require(r==refs[label],f"exact success response differs: {label}")
                            else: refs[label]=r
                            if i>=3:
                                data["service_ns"].append(service)
                                data["roundtrip_ns"].append(elapsed)
                                if (i-3)%4==3: data["rss_sample_kib"].append(t.rss())
                        print(f"round={round_no} {mode} {label}: {percentiles(data['service_ns'][-N:])}",flush=True)
                finally:
                    t.close()
    summary={}
    for mode,entries in raw.items():
        summary[mode]={}
        for label,data in entries.items():
            service=percentiles(data["service_ns"])
            logical_bytes=info["cases"][label]["logical_bytes_per_operation"]
            seconds=sum(data["service_ns"])/1e9
            n=len(data["service_ns"])
            summary[mode][label]={"service":service,"roundtrip":percentiles(data["roundtrip_ns"]),
                                  "sample_rss":rounded_rss(data["rss_sample_kib"]),
                                  "service_ops_per_second":round(n/seconds,2),
                                  "service_logical_mib_per_second":round(n*logical_bytes/seconds/1024**2,2)}
    info.update({"success_response_parity":True,"timed_bytes_and_permissions_equal":True,
                 "untimed_permission_and_rejection_probes":probes})
    a.output.mkdir(parents=True,exist_ok=True)
    result={"metadata":info,"targets":summary}
    (a.output/"summary.json").write_text(json.dumps(result,indent=2)+"\n")
    (a.output/"raw.json").write_text(json.dumps({"metadata":info,"targets":raw},indent=2)+"\n")
    print(json.dumps(result,ensure_ascii=False,indent=2),flush=True)
if __name__=="__main__":
    main()
