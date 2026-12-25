#!/usr/bin/env python3
"""Synthetic nonroot same-host Excel read attribution, without product instrumentation."""
import argparse, json, os, pathlib, random, statistics, tempfile, time
from excel_mcp_performance import Original, fixture, info_times, normalize, pairs, sha, warm_excel
from performance_benchmark import Loopback, Pipe, env_for, percentiles

CLOCK=time.perf_counter_ns
RNG=random.Random(20261226)
SAMPLES=24

class DirectExcel:
    def __init__(self, root, driver, home):
        self.pipe=Pipe([driver,root],home,env_for(home))
        try:
            assert json.loads(self.pipe.line(75))=={"ready":True}
        except BaseException:
            self.pipe.close()
            raise
        self.service_ns=None
    def call(self,name,args):
        self.pipe.send({"name":name,"args":args})
        response=json.loads(self.pipe.line())
        self.service_ns=response["service_ns"]
        assert isinstance(self.service_ns,int) and self.service_ns>=0
        return response["result"]
    def close(self): self.pipe.close()

class CountedRelay(Loopback):
    def __init__(self,*a):
        self.deferred=0
        self.polls=0
        super().__init__(*a)
    def request(self,path,data,mcp=False):
        status,body=super().request(path,data,mcp)
        if mcp and data and data.get("method")=="tools/call":
            name=data["params"]["name"]
            if name=="get_tool_result":
                self.polls+=1
            elif name in ("read_file","get_file_info"):
                meta=body.get("result",{}).get("structuredContent") or {}
                self.deferred+=int(bool(meta.get("call_id")))
        return status,body
    def call(self,name,args):
        self.deferred=0
        self.polls=0
        return super().call(name,args)

def observed(engine,tool,args):
    # Public content and verified timestamp normalization are shared with the
    # prior benchmark. For the two native paths also preserve all other fields.
    path=pathlib.Path(args["path"])
    before=info_times(path) if tool=="get_file_info" else {}
    start=CLOCK()
    raw=engine.call(tool,args)
    elapsed=CLOCK()-start
    after=info_times(path) if tool=="get_file_info" else {}
    response=normalize(raw,tool,before,after)
    extra={k:v for k,v in raw.items() if k not in ("content","isError")}
    return response,extra,elapsed

def main():
    assert os.geteuid()!=0,"must be nonroot"
    p=argparse.ArgumentParser()
    for name in ("bin","driver","upstream","out"):
        p.add_argument("--"+name,type=pathlib.Path,required=True)
    a=p.parse_args()
    bins=a.bin.resolve();driver=a.driver.resolve();up=a.upstream.resolve();out=a.out.resolve()
    result={"scope":"stage40 musl release direct Executor service + pipe wall vs actual stage40 musl relay MCP vs actual frozen stdio; no WAN; direct example separately linked, not the agent process",
            "samples_per_case":SAMPLES,"seed":20261226,"kernel":os.uname().release,
            "cpu":next((x for x in pathlib.Path("/proc/cpuinfo").read_text().splitlines() if x.startswith("model name")),"unknown"),
            "affinity":sorted(os.sched_getaffinity(0)),
            "sha256":{"agent":sha(bins/"agent"),"server":sha(bins/"server"),"driver":sha(driver)}}
    with tempfile.TemporaryDirectory(prefix="aic-excel-direct-diag-") as td:
        lab=pathlib.Path(td).resolve();root=lab/"allowed";fixture(root,up,lab)
        before={f.name:(sha(f),f.stat().st_mode,f.stat().st_mtime_ns) for f in root.iterdir()}
        engines={}
        try:
            engines["relay"]=CountedRelay(root,bins,lab/"relay-home")
            engines["direct"]=DirectExcel(root,driver,lab/"direct-home")
            engines["original"]=Original(root,up,lab/"original-home")
            warm_excel(root,engines["original"],engines["relay"])
            cases=pairs(root);oracles={}
            for name,(tool,args) in cases.items():
                observed_outputs={e:observed(t,tool,args) for e,t in engines.items()}
                outputs={e:obs[0] for e,obs in observed_outputs.items()}
                assert outputs["relay"]==outputs["direct"]==outputs["original"],(name,"baseline exact content mismatch",outputs)
                assert observed_outputs["relay"][1]==observed_outputs["direct"][1],(name,"native extra fields differ")
                assert not outputs["direct"]["isError"] and outputs["direct"]["content"],(name,"not successful")
                oracles[name]=(outputs["direct"],observed_outputs["direct"][1])
            assert len(oracles)==14
            print("DIRECT_DIAG_ELIGIBLE",json.dumps(list(oracles)),flush=True)
            rows={name:[] for name in oracles}
            for iteration in range(-2,SAMPLES):
                order=list(oracles);RNG.shuffle(order)
                for name in order:
                    tool,args=cases[name];es=list(engines);RNG.shuffle(es);row={}
                    for e in es:
                        response,extra,elapsed=observed(engines[e],tool,args)
                        assert response==oracles[name][0],(name,e,"content changed")
                        if e!="original": assert extra==oracles[name][1],(name,e,"native extra fields changed")
                        row[e+"_wall_ns"]=elapsed
                        if e=="direct":
                            row["direct_service_ns"]=engines[e].service_ns
                            assert row["direct_service_ns"]<=elapsed
                        elif e=="relay":
                            row["relay_deferred"]=engines[e].deferred
                            row["relay_polls"]=engines[e].polls
                            assert row["relay_deferred"] in (0,1)
                            assert bool(row["relay_polls"])==bool(row["relay_deferred"])
                    if iteration>=0: rows[name].append(row)
            result["measurements"]=rows;result["summary"]={}
            for name,samples in rows.items():
                summary={k:percentiles([r[k] for r in samples]) for k in ("direct_service_ns","direct_wall_ns","relay_wall_ns","original_wall_ns")}
                summary["median_relay_wall_over_direct_wall"]=statistics.median(r["relay_wall_ns"]/r["direct_wall_ns"] for r in samples)
                summary["median_direct_service_over_original_wall"]=statistics.median(r["direct_service_ns"]/r["original_wall_ns"] for r in samples)
                summary["median_relay_minus_direct_wall_ms"]=statistics.median((r["relay_wall_ns"]-r["direct_wall_ns"])/1e6 for r in samples)
                summary["deferred_calls"]=sum(r["relay_deferred"] for r in samples)
                summary["polls_total"]=sum(r["relay_polls"] for r in samples)
                summary["polls_max"]=max(r["relay_polls"] for r in samples)
                result["summary"][name]=summary
                print("DIRECT_DIAG",name,json.dumps(summary),flush=True)
        finally:
            for e in reversed(list(engines.values())): engines[e].close()
        assert before=={f.name:(sha(f),f.stat().st_mode,f.stat().st_mtime_ns) for f in root.iterdir()}
        result["fixture_integrity"]=True
        result["eligible"]=list(oracles)
        out.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
if __name__=="__main__":main()
