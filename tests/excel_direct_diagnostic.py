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

