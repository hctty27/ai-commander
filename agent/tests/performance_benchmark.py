#!/usr/bin/env python3
"""Linux-only synthetic benchmark; no account, real device, or external relay."""
import argparse
import contextlib
import http.client
import json
import math
import os
import pathlib
import platform
import re
import secrets
import select
import signal
import statistics
import subprocess
import tempfile
import time

CLOCK=time.perf_counter_ns
CMD="printf 'AIC_BENCH_OK\\n'"
TOKEN="AIC_BENCH_NEEDLE_9271"
READ_COUNT=120
SEARCH_COUNT=12
SEARCH_CAPACITY_PROBES=6
TERMINAL_COUNT=30
FILE_COUNT=2000
PROTOCOL="2025-11-25"
MODES=("rust_core","upstream_handlers","rust_loopback_mcp","upstream_device_stdio")
HERE=pathlib.Path(__file__).resolve().parent

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def text_result(r):
    require(isinstance(r,dict),"invalid response")
    text="\n".join(x.get("text","") for x in r.get("content",[]) if x.get("type")=="text")
    require(not r.get("isError"),"tool error: "+text[:500])
    return text

def env_for(home):
    # Never inherit real credentials (including an Actions token or user's HOME).
    home.mkdir(mode=0o700)
    tmp=home/"tmp"
    tmp.mkdir(mode=0o700)
    return {
        "PATH":os.environ["PATH"],"HOME":str(home),"USERPROFILE":str(home),
        "TMPDIR":str(tmp),"XDG_CONFIG_HOME":str(home/"config"),
        "XDG_CACHE_HOME":str(home/"cache"),"LANG":"C.UTF-8","LC_ALL":"C.UTF-8",
        "DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
        "DC_FLAG_URL":"http://127.0.0.1:1/flags","PUPPETEER_SKIP_DOWNLOAD":"true",
    }

class Pipe:
    """Nonblocking line reads with an overall deadline; never silently retry a call."""
    def __init__(self,argv,home,env):
        self.buffer=b""
        self.log_path=home/"stderr.log"
        self.log=open(self.log_path,"wb")
        self.redactions=[v for k,v in env.items() if k=="AIC_TEST_OWNER_TOKEN"]
        self.p=subprocess.Popen([str(x) for x in argv],stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=self.log,env=env,cwd=home,
            bufsize=0,start_new_session=True)
    @property
    def pid(self): return self.p.pid
    def line(self,timeout=20):
        deadline=time.monotonic()+timeout
        fd=self.p.stdout.fileno()
        while b"\n" not in self.buffer:
            remaining=deadline-time.monotonic()
            if remaining<=0 or not select.select([fd],[],[],remaining)[0]:
                raise RuntimeError("process response deadline exceeded")
            chunk=os.read(fd,65536)
            if not chunk:
                status=self.p.wait(timeout=2)
                diagnostic=self.log_path.read_text(errors="replace")[-1500:]
                for secret in self.redactions: diagnostic=diagnostic.replace(secret,"[test-secret]")
                raise RuntimeError(f"process exited before response (status={status}): {diagnostic}")
            self.buffer+=chunk
            require(len(self.buffer)<=8*1024*1024,"response too large")
        line,self.buffer=self.buffer.split(b"\n",1)
        return line.decode("utf-8")
    def find(self,pattern,timeout=20):
        deadline=time.monotonic()+timeout
        while time.monotonic()<deadline:
            line=self.line(max(.01,deadline-time.monotonic()))
            if match:=re.search(pattern,line):
                return match.group(1)
        raise RuntimeError("startup marker absent")
    def send(self,payload):
        data=json.dumps(payload,ensure_ascii=False).encode()+b"\n"
        # Unbuffered Pipe writes are not guaranteed to consume an entire buffer.
        view=memoryview(data)
        while view:
            n=self.p.stdin.write(view)
            require(n and n>0,"benchmark pipe write failed")
            view=view[n:]
    def close(self):
        try:
            if self.p.stdin and not self.p.stdin.closed:
                self.p.stdin.close()
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError): os.killpg(self.pid,signal.SIGTERM)
            try: self.p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError): os.killpg(self.pid,signal.SIGKILL)
                self.p.wait(timeout=3)
        finally:
            # Clean up only this newly created isolated process group, including
            # the original stdio wrapper's child if its shutdown was interrupted.
            with contextlib.suppress(ProcessLookupError): os.killpg(self.pid,signal.SIGTERM)
            self.p.stdout.close()
            self.log.close()

class Direct:
    def __init__(self,mode,root,upstream,bin_dir,home,trace=None):
        self.name=mode
        self.clock=CLOCK()
        env=env_for(home)
        if mode in ("rust_core","rust_before"):
            argv=[bin_dir/"examples"/"performance_driver",root]
        else:
            argv=["node",HERE/"performance_upstream.mjs",root,upstream,
                "handlers" if mode=="upstream_handlers" else "wrapper"]
        if trace is not None:
            argv=["strace","-f","-c","-o",str(trace),"-e",
                "trace=read,openat,newfstatat,statx,fcntl,nanosleep,clock_nanosleep,poll,ppoll,futex,waitid",*argv]
        self.pipe=Pipe(argv,home,env)
        try:
            require(json.loads(self.pipe.line(75))=={"ready":True},"invalid ready response")
            self.ready_ns=CLOCK()-self.clock
        except BaseException:
            self.pipe.close()
            raise
        self.pids=[self.pipe.pid]
        self.last_service_ns=None
    def call(self,name,args):
        self.pipe.send({"name":name,"args":args})
        r=json.loads(self.pipe.line())
        self.last_service_ns=r["service_ns"]
        return r["result"]
    def close(self): self.pipe.close()

class Loopback:
    """Real agent + independent Rust MCP server, using synthetic auth only."""
    def __init__(self,root,bin_dir,home):
        self.name="rust_loopback_mcp"
        self.clock=CLOCK()
        env=env_for(home)
        self.secret=secrets.token_urlsafe(32)
        self.counter=0
        self.session=None
        self.protocol=PROTOCOL
        self.agent=None
        self.http=None
        self.server=Pipe([bin_dir/"server","127.0.0.1:0",home/"relay.db"],
                         home,{**env,"AIC_TEST_OWNER_TOKEN":self.secret})
        try:
            address=self.server.find(r"(127\.0\.0\.1:\d+)")
            self.server_ready_ns=CLOCK()-self.clock
            host,port=address.split(":")
            self.http=http.client.HTTPConnection(host,int(port),timeout=20)
            self.base="http://"+address
            ahome=home/"device"
            aenv=env_for(ahome)
            self.agent=Pipe([bin_dir/"agent",self.base,root,"synthetic-performance",
                "--state-dir",ahome/"state","--allow-command",CMD],ahome,aenv)
            code=self.agent.find(r"Pairing code: ([A-Z0-9]+)")
            self.request("/device/approve",{"user_code":code})
            self.agent.find(r"(Device ready)",30)
            _,res=self.request("/devices",None)
            device=next(x for x in res if x["device_name"]=="synthetic-performance")
            require(device["status"]=="online","synthetic device not online")
            self.device=device["id"]
            init=self.rpc("initialize",{"protocolVersion":PROTOCOL,"capabilities":{},
                "clientInfo":{"name":"synthetic-performance","version":"1.0"}})
            self.protocol=init["protocolVersion"]
            self.request("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            self.ready_ns=CLOCK()-self.clock
        except BaseException:
            self.close()
            raise
        self.pids=[self.server.pid,self.agent.pid]
        self.last_service_ns=None
    def request(self,path,data,mcp=False):
        headers={"Authorization":"Bearer "+self.secret,"Content-Type":"application/json"}
        if mcp:
            headers["Accept"]="application/json, text/event-stream"
            if self.session: headers["Mcp-Session-Id"]=self.session
            if data["method"]!="initialize": headers["MCP-Protocol-Version"]=self.protocol
        self.http.request("GET" if data is None else "POST",path,
            body=None if data is None else json.dumps(data).encode(),headers=headers)
        r=self.http.getresponse()
        raw=r.read(8*1024*1024+1).decode("utf-8")
        require(len(raw)<=8*1024*1024,"MCP response too large")
        require(200<=r.status<300,f"unexpected HTTP status {r.status}")
        if r.getheader("Mcp-Session-Id"): self.session=r.getheader("Mcp-Session-Id")
        if raw.startswith(("event:","data:")):
            events=[json.loads(line[5:].strip()) for line in raw.splitlines() if line.startswith("data:")]
            body=next((e for e in reversed(events) if "result" in e or "error" in e),{})
        else: body=json.loads(raw) if raw else {}
        return r.status,body
    def rpc(self,method,params):
        self.counter+=1
        _,b=self.request("/mcp",{"jsonrpc":"2.0","id":self.counter,"method":method,"params":params},mcp=True)
        require("result" in b,"MCP response did not include a result")
        return b["result"]
    def call(self,name,args):
        res=self.rpc("tools/call",{"name":name,"arguments":{**args,"deviceId":self.device}})
        meta=res.get("structuredContent") or {}
        if meta.get("call_id"):
            # Same original call_id, never retry a mutating operation.
            cid=meta["call_id"]
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                time.sleep(.01)
                check=self.rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":cid}})
                outcome=check.get("structuredContent") or {}
                if outcome.get("result") is not None:
                    return outcome["result"]
            raise RuntimeError("deferred call did not complete")
        return res
    def close(self):
        if self.http: self.http.close()
        if self.agent: self.agent.close()
        if self.server: self.server.close()

def group_rss(pids):
    """Sum live process tree RSS (shared mappings may be counted twice)."""
    known={}
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdecimal(): continue
        try:
            stat=(entry/"stat").read_text().rsplit(")",1)[1].split()
            ppid=int(stat[1])
            status=(entry/"status").read_text()
            match=re.search(r"^VmRSS:\s+(\d+)\s+kB",status,re.M)
            known[int(entry.name)]=(ppid,int(match.group(1)) if match else 0)
        except (OSError,ValueError,IndexError): continue
    members=set(pids)
    while True:
        children={p for p,(ppid,_) in known.items() if ppid in members}
        newly=children-members
        if not newly: break
        members|=newly
    return sum(known[p][1] for p in members if p in known)

def make_fixture(root):
    root.mkdir()
    corpus=root/"corpus"
    corpus.mkdir()
    payload=("ordinary synthetic line 0123456789\n"*96)
    expected=[]
    for i in range(FILE_COUNT):
        d=corpus/f"{i//100:02d}"
        d.mkdir(exist_ok=True)
        name="exact-benchmark-target.txt" if i==FILE_COUNT-1 else f"record-{i:04d}.txt"
        f=d/name
        body=payload
        if i%80==0:
            body+=TOKEN+"\n"
            expected.append(str(f))
        f.write_text(body)
    small=root/"small.txt"
    lines=[f"fixture line {i:03d} synthetic text" for i in range(64)]
    small.write_text("\n".join(lines)+"\n")
    # All cases are explicitly warm filesystem cache workloads. Fixture creation
    # and this read pass are excluded from execution/startup measurement.
    total=sum(len(f.read_bytes()) for f in corpus.rglob("*.txt"))
    exact=str(corpus/f"{(FILE_COUNT-1)//100:02d}"/"exact-benchmark-target.txt")
    return corpus,small,"\n".join(lines[:32]),exact,expected,total

def benchmark_cases(target,fixture):
    corpus,small,first32,exact,expected,_=fixture
    def rd():
        result=target.call("read_file",{"path":str(small),"offset":0,"length":32})
        t=text_result(result)
        require(t.rstrip("\r\n").endswith(first32),"read did not match the first 32 fixture lines")
    def search(kind):
        pattern=TOKEN if kind=="content" else pathlib.Path(exact).name
        paths=expected if kind=="content" else [exact]
        start=target.call("start_search",{"path":str(corpus),"pattern":pattern,
            "searchType":kind,"literalSearch":True,"ignoreCase":False,
            "includeHidden":False,"earlyTermination":False,"maxResults":128,
            "contextLines":0,"filePattern":"*.txt","timeout_ms":10000})
        started=text_result(start)
        meta=start.get("structuredContent")
        if meta is None and target.name=="upstream_device_stdio":
            # The pinned original's SDK stdio wrapper drops structuredContent.
            # Its original answer is still self-describing; parse the actual
            # session ID, and validate complete results and every row below.
            match=re.search(r"^Started (?:file|content) search session: ([^\r\n]+)$",started,re.M)
            require(match is not None,"original stdio missing search session")
            sid=match.group(1)
        else:
            sid=start["structuredContent"]["sessionId"]
        try:
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                page=target.call("get_more_search_results",{"sessionId":sid,"offset":0,"length":128})
                t=text_result(page)
                m=page.get("structuredContent")
                if m is None and target.name=="upstream_device_stdio":
                    require(f"Search session: {sid}" in t,"original stdio search session mismatch")
                    if "Status: COMPLETED" in t.splitlines():
                        require(t.rstrip().endswith("✅ Search completed."),"original stdio search did not scan completely")
                        match=re.search(r"^Total results: (\d+) match(?:es)?$",t,re.M)
                        require(match is not None and int(match.group(1))==len(paths),"original stdio total count mismatch")
                        require(f"Showing results 0-{len(paths)-1}" in t.splitlines(),"original stdio returned count mismatch")
                        rows=[line for line in t.splitlines() if line.startswith(("📄 ","📁 "))]
                        if kind=="content":
                            found=[line[2:].split(":",1)[0] for line in rows]
                            require(all(line.endswith(" - "+TOKEN) for line in rows),"original stdio content mismatch")
                        else:
                            found=[line[2:] for line in rows]
                        require(len(found)==len(paths) and sorted(found)==sorted(paths),"original stdio search result paths mismatch")
                        return
                    require("Status: IN PROGRESS" in t.splitlines(),"original stdio unexpected search status")
                    time.sleep(.003)
                    continue
                m=m or {}
                if m.get("isComplete"):
                    require(m.get("outcome")=="completed","search did not scan completely")
                    require(m.get("totalResults")==len(paths) and m.get("returnedCount")==len(paths),
                            f"search count mismatch: {m.get('totalResults')}/{m.get('returnedCount')} expected {len(paths)}")
                    for p in paths:
                        require(p in t,"search omitted expected fixture path")
                    return
                time.sleep(.003)
            raise RuntimeError("search did not finish")
        finally:
            text_result(target.call("stop_search",{"sessionId":sid}))
    def terminal():
        p=target.call("start_process",{"command":CMD,"shell":"/bin/sh","timeout_ms":1000})
        t=text_result(p)
        m=p.get("structuredContent")
        if m is None and target.name=="upstream_device_stdio":
            match=re.search(r"^Process started with PID (\d+) \(shell: [^\r\n]+\)$",t,re.M)
            require(match is not None,"original stdio missing terminal PID")
            pid=int(match.group(1))
            m={"pid":pid,"status":"finished" if f"✅ Process {pid} has finished execution" in t.splitlines() else "running"}
        m=m or {}
        pid=m.get("pid")
        require(isinstance(pid,int) and pid>0,"invalid terminal pid")
        # Require both a known output and finished status, including delayed
        # output when the tool returned before the child finished.
        if m.get("status")=="finished":
            require("AIC_BENCH_OK" in t,"terminal output missing")
            return
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            out=text_result(target.call("read_process_output",{"pid":pid,"offset":-4,"length":4,"timeout_ms":100}))
            if "AIC_BENCH_OK" in out and "exit code 0" in out:
                return
            time.sleep(.003)
        raise RuntimeError("terminal child not observed complete")
    return {"read_32_lines":(rd,READ_COUNT),"exact_filename_2000":(lambda:search("files"),SEARCH_COUNT),
            "content_search_2000":(lambda:search("content"),SEARCH_COUNT),
            "terminal_start_output":(terminal,TERMINAL_COUNT)}

def percentiles(xs):
    s=sorted(xs)
    def nearest(p): return s[max(0,math.ceil(p*len(s))-1)]
    return {"n":len(xs),"p50_ms":round(statistics.median(s)/1e6,4),
        "p95_ms":round(nearest(.95)/1e6,4),"min_ms":round(s[0]/1e6,4),
        "max_ms":round(s[-1]/1e6,4),"mean_ms":round(statistics.mean(s)/1e6,4)}

def metadata():
    cpu=next((l.split(":",1)[1].strip() for l in pathlib.Path("/proc/cpuinfo").read_text().splitlines()
              if l.startswith("model name")),"unknown")
    return {"kernel":platform.platform(),"machine":platform.machine(),"cpu_model":cpu,
        "affinity":sorted(os.sched_getaffinity(0)),
        "node":subprocess.check_output(["node","--version"],text=True).strip(),
        "ripgrep":subprocess.check_output(["rg","--version"],text=True).splitlines()[0],
        "rust_target":"x86_64-unknown-linux-musl release", "fixture_files":FILE_COUNT,
        "rounds":3,"search_latency_samples_per_launch":SEARCH_COUNT,"search_capacity_probes":SEARCH_CAPACITY_PROBES,"cache":"warm filesystem; no networking other than isolated loopback",
        "polling_ms":3,"deferred_polling_ms":10}

def profile_runtime(args,base,fixture):
    """Diagnostic-only syscall aggregates, never mix with latency benchmarks."""
    require(args.compare_bin_dir is not None,"profile needs before/after binaries")
    for mode,bindir in (("rust_before",args.compare_bin_dir),("rust_core",args.bin_dir)):
        for work,count in (("content_search_2000",8),("terminal_start_output",20)):
            trace=args.output/f"{mode}-{work}.txt"
            home=base/f"profile-{mode}-{work}"
            t=Direct(mode,fixture[0].parent,args.upstream,bindir,home,trace)
            try:
                case=benchmark_cases(t,fixture)[work][0]
                for _ in range(count): case()
            finally:
                t.close()
            require(trace.exists(),"missing syscall aggregate")
            print(f"PROFILE {mode} {work} calls={count}\n{trace.read_text()}",flush=True)
    # Reproduce only the failed isolated startup under the same UID/namespace.
    for variant,extra in (("exact",{}),("larger-worker-stack",{"RUST_MIN_STACK":"8388608"})):
        home=base/f"diagnostic-{variant}"
        env=env_for(home)
        env["AIC_TEST_OWNER_TOKEN"]=secrets.token_urlsafe(32)
        env.update(extra)
        trace=home/"server-syscalls.log"
        argv=["strace","-f","-s","0","-o",str(trace),"-e",
              "trace=%process,%memory,%network,prlimit64,rt_sigaction,rt_sigprocmask",
              args.bin_dir/"server","127.0.0.1:0",home/"relay.db"]
        pipe=Pipe(argv,home,env)
        try:
            pipe.find(r"(127\.0\.0\.1:\d+)",timeout=15)
            print(f"DIAGNOSTIC {variant}: relay ready under strace",flush=True)
        except RuntimeError as e:
            print(f"DIAGNOSTIC {variant}: {e}",flush=True)
        finally:
            pipe.close()
        # No auth values: strace -s 0 suppresses strings; no real account.
        tail=trace.read_text(errors="replace").splitlines()[-60:]
        redacted="\n".join(tail).replace(env["AIC_TEST_OWNER_TOKEN"],"[test-secret]")
        (args.output/f"server-{variant}-trace-tail.txt").write_text(redacted+"\n")
        print(f"DIAGNOSTIC TRACE {variant}\n{redacted}",flush=True)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--upstream",required=True,type=pathlib.Path)
    ap.add_argument("--bin-dir",required=True,type=pathlib.Path)
    ap.add_argument("--output",required=True,type=pathlib.Path)
    ap.add_argument("--group",choices=("direct","transport","all","profile"),default="all")
    ap.add_argument("--compare-bin-dir",type=pathlib.Path)
    args=ap.parse_args()
    os.umask(0o077)
    modes={"direct":MODES[:2],"transport":MODES[2:],"all":MODES,"profile":()}[args.group]
    if args.compare_bin_dir and args.group=="direct":
        modes=("rust_before",*modes)
    if args.compare_bin_dir: args.compare_bin_dir=args.compare_bin_dir.resolve()
    require(os.geteuid()!=0,"benchmark must execute as unprivileged user")
    links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links)==1 and re.match(r"^\d+: lo:",links[0]) is not None,
        "run within an isolated Linux network namespace with only loopback")
    cpus=sorted(os.sched_getaffinity(0))[:4]
    os.sched_setaffinity(0,cpus)
    args.upstream=args.upstream.resolve()
    args.bin_dir=args.bin_dir.resolve()
    require((args.upstream/"dist/index.js").exists(),"frozen original not compiled")
    args.output=args.output.resolve()
    args.output.mkdir(parents=True,exist_ok=True)
    results={"metadata":metadata(),"targets":{}}
    with tempfile.TemporaryDirectory(prefix="aic-performance-") as td:
        base=pathlib.Path(td)
        fixture=make_fixture(base/"fixture")
        if args.group=="profile":
            profile_runtime(args,base,fixture)
            return
        results["metadata"]["corpus_bytes"]=fixture[-1]
        results["metadata"]["content_matches"]=len(fixture[4])
        # Reverse and rotate ordering between rounds to reduce order/temperature
        # effects; each launch has its own fresh HOME and process.
        orders=[modes,tuple(reversed(modes)),modes[1:]+modes[:1]]
        for round_no,order in enumerate(orders,1):
            for mode in order:
                print(f"START {mode} round={round_no}",flush=True)
                home=base/f"{round_no}-{mode}"
                if mode=="rust_loopback_mcp":
                    t=Loopback(fixture[0].parent,args.bin_dir,home)
                else:
                    t=Direct(mode,fixture[0].parent,args.upstream,
                        args.compare_bin_dir if mode=="rust_before" else args.bin_dir,home)
                try:
                    cases=benchmark_cases(t,fixture)
                    cases["read_32_lines"][0]()
                    first_read_ns=CLOCK()-t.clock
                    entry=results["targets"].setdefault(mode,{"ready_ns":[],"first_read_ns":[],
                        "settled_rss_kib":[],"after_work_rss_kib":[],"operations":{},"direct_service_read_ns":[],
                        "search_capacity":[]})
                    entry["ready_ns"].append(t.ready_ns)
                    entry["first_read_ns"].append(first_read_ns)
                    if mode=="rust_loopback_mcp":
                        entry.setdefault("server_ready_ns",[]).append(t.server_ready_ns)
                    for name,(func,count) in cases.items():
                        # At least 3 invocations warmed for every category.
                        for _ in range(8 if name=="read_32_lines" else 3): func()
                    time.sleep(.25)
                    entry["settled_rss_kib"].append(group_rss(t.pids))
                    for name,(func,count) in cases.items():
                        seq=entry["operations"].setdefault(name,[])
                        for _ in range(count):
                            start=CLOCK()
                            func()
                            seq.append(CLOCK()-start)
                            if name=="read_32_lines" and t.last_service_ns is not None:
                                entry["direct_service_read_ns"].append(t.last_service_ns)
                    time.sleep(.1)
                    entry["after_work_rss_kib"].append(group_rss(t.pids))
                    # The first full stress run hit the Rust 32-retained-session
                    # cap. Compare latency within the shared supported bound,
                    # then measure sustained acceptance separately. Explicit
                    # refusals are counted, not retried or called successful.
                    completed=2*(3+SEARCH_COUNT)
                    accepted=0
                    refused=None
                    for _ in range(SEARCH_CAPACITY_PROBES):
                        try:
                            cases["exact_filename_2000"][0]()
                            accepted+=1
                        except RuntimeError as e:
                            if str(e) != "tool error: search session limit reached":
                                raise
                            refused=str(e)
                            break
                    cap={"completed_searches":completed+accepted,
                        "probe_accepted":accepted,"probe_attempted":accepted+int(refused is not None),
                        "refusal":refused}
                    entry["search_capacity"].append(cap)
                    print(f"CAPACITY {mode} round={round_no} {json.dumps(cap)}",flush=True)
                    print(f"PASS {mode} round={round_no}",flush=True)
                finally:
                    t.close()
    # Only publish measurements after every semantic validation passed.
    summary={"metadata":results["metadata"],"targets":{}}
    for mode,entry in results["targets"].items():
        metrics={name:percentiles(vals) for name,vals in entry["operations"].items()}
        metrics["content_search_2000"]["apparent_mib_per_s_at_median"]=round(
            results["metadata"]["corpus_bytes"]/(1024*1024)/(statistics.median(entry["operations"]["content_search_2000"])/1e9),2)
        out={"ready":percentiles(entry["ready_ns"]),"first_read":percentiles(entry["first_read_ns"]),
            "settled_tree_rss_mib":round(statistics.median(entry["settled_rss_kib"])/1024,2),
            "after_work_tree_rss_mib":round(statistics.median(entry["after_work_rss_kib"])/1024,2),
            "operations":metrics,"search_capacity":entry["search_capacity"]}
        if entry["direct_service_read_ns"]:
            out["read_service_only"]=percentiles(entry["direct_service_read_ns"])
        if entry.get("server_ready_ns"):out["server_ready"]=percentiles(entry["server_ready_ns"])
        summary["targets"][mode]=out
    (args.output/"raw.json").write_text(json.dumps(results,indent=2)+"\n")
    (args.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print("BENCHMARK SUMMARY "+json.dumps(summary,separators=(",",":")),flush=True)
    rows=["# Synthetic same-machine device benchmark","","No external vendor network. Direct and local transport paths are distinct.","",
        "| Target | Start→read p50 ms | Settled RSS MiB | Small read p50/p95 ms | Exact search p50/p95 ms | Content search p50/p95 ms | Terminal p50/p95 ms | Sustained searches accepted |",
        "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for mode in modes:
        r=summary["targets"][mode]
        cells=[mode,str(r["first_read"]["p50_ms"]),str(r["settled_tree_rss_mib"])]
        cells += [f"{r['operations'][n]['p50_ms']}/{r['operations'][n]['p95_ms']}" for n in
                ["read_32_lines","exact_filename_2000","content_search_2000","terminal_start_output"]]
        cells.append("/".join(str(x["completed_searches"])+("" if x["refusal"] else "+") for x in r["search_capacity"]))
        rows.append("| "+" | ".join(cells)+" |")
    rows += ["","Sustained counts include warmup/latency searches, then up to six additional verified searches. A + means no refusal reached. Refusals are separate from successful-latency samples."]
    (args.output/"summary.md").write_text("\n".join(rows)+"\n")

if __name__=="__main__":
    main()
