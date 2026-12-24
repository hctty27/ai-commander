#!/usr/bin/env python3
"""Real local MCP transport regression and original direct safe-case comparison."""
import argparse
import http.client
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
from performance_benchmark import Loopback,Pipe,env_for,PROTOCOL,require
from text_mutation_benchmark import Writer,permission_probes,reset,check,actual_mode,response_ok

class McpWriter(Loopback):
    def __init__(self,root,bin_dir,home):
        # Same production test-token transport and real paired agent as the
        # existing smoke driver. Write is enabled only for this fixture root.
        self.secret=secrets.token_urlsafe(32)
        self.counter=0
        self.session=None
        self.protocol=PROTOCOL
        self.agent=None
        self.http=None
        self.server=Pipe([bin_dir/"server","127.0.0.1:0",home/"relay.db"],
                         home,{**env_for(home),"AIC_TEST_OWNER_TOKEN":self.secret})
        try:
            address=self.server.find(r"(127\.0\.0\.1:\d+)")
            host,port=address.split(":")
            self.http=http.client.HTTPConnection(host,int(port),timeout=20)
            self.base="http://"+address
            ahome=home/"device"
            self.agent=Pipe([bin_dir/"agent",self.base,root,"synthetic-text-mode",
                "--state-dir",ahome/"state","--allow-write"],ahome,env_for(ahome))
            code=self.agent.find(r"Pairing code: ([A-Z0-9]+)")
            self.request("/device/approve",{"user_code":code})
            self.agent.find(r"(Device ready)",30)
            _,devices=self.request("/devices",None)
            d=next(x for x in devices if x["device_name"]=="synthetic-text-mode")
            require(d["status"]=="online","synthetic agent not online")
            self.device=d["id"]
            init=self.rpc("initialize",{"protocolVersion":PROTOCOL,"capabilities":{},
                "clientInfo":{"name":"synthetic-text-mode","version":"1"}})
            self.protocol=init["protocolVersion"]
            self.request("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        except BaseException:
            self.close()
            raise
    def call(self,name,args): return super().call(name,args),None

def confirm_modes(probes,mode):
    for key in ("rewrite_640","rewrite_600","append_640","append_600","edit_640","edit_600"):
        require(probes[key]["preserved"],f"{mode} failed mode preservation: {key}")

def actual_mcp_cases(target,root,base):
    # Real transport only tests the stronger existing Rust policy separately;
    # never run unsafe alias/symlink writes against the original handler.
    for op,special in (("rewrite",0o4640),("append",0o2640)):
        p=root/f"{op}-special.txt"
        reset(p,"old",special)
        before=p.stat().st_mode & 0o7777
        require(before & 0o7000,f"test special bit was not set: {before:o}")
        r,_=target.call("write_file",{"path":str(p),"mode":op,"content":"新"})
        response_ok(r,"write_file")
        check(p,"新" if op=="rewrite" else "old新",0o640)
        require(p.stat().st_mode & 0o7000 == 0,"privilege bits propagated")
    # The historical atomic rename policy allows directory-entry replacement
    # with read-only source mode. Keep this behavior; don't claim that the
    # upstream's in-place write has identical permission policy.
    p=root/"readonly.txt"
    reset(p,"old",0o440)
    r,_=target.call("write_file",{"path":str(p),"mode":"rewrite","content":"new"})
    response_ok(r,"write_file")
    check(p,"new",0o440)
    outside=base/"outside.txt"
    reset(outside,"sentinel",0o640)
    for op in ("rewrite","append"):
        h=root/f"{op}-hard.txt"
        os.link(outside,h)
        r,_=target.call("write_file",{"path":str(h),"mode":op,"content":"new"})
        response_ok(r,"write_file")
        check(h,"new" if op=="rewrite" else "sentinelnew",0o640)
        check(outside,"sentinel",0o640)
        require(h.stat().st_ino!=outside.stat().st_ino,"hardlink alias was not detached")
    sym=root/"link.txt";sym.symlink_to(outside)
    for op in ("rewrite","append"):
        r,_=target.call("write_file",{"path":str(sym),"mode":op,"content":"bad"})
        require(r.get("isError") is True,"outside symlink should be rejected")
        require(sym.is_symlink(),"symlink replaced")
        check(outside,"sentinel",0o640)
    # Where runner has a supplementary group, exercise the ownership guard.
    # Do not escalate or change ownership of anything outside this fixture.
    group_result={"tested":False,"detail":"no usable secondary group"}
    p=root/"different-group.txt"
    reset(p,"old",0o640)
    original_gid=p.stat().st_gid
    for gid in os.getgroups():
        if gid==original_gid: continue
        try: os.chown(p,-1,gid)
        except PermissionError: continue
        p.chmod(0o640)
        r,_=target.call("write_file",{"path":str(p),"mode":"rewrite","content":"new"})
        response_ok(r,"write_file")
        require(p.stat().st_gid!=gid,"fixture did not create different-group replacement")
        check(p,"new",0o600)
        group_result={"tested":True,"before_gid":gid,"after_gid":p.stat().st_gid,"after_mode":"600"}
        break
    return {"special_bits_dropped":True,"readonly_atomic_policy_unchanged":True,
            "hardlink_other_names_unchanged":True,"symlink_rejected":True,
            "different_group_private":group_result}

def main():
    ap=argparse.ArgumentParser()
    for name in ("bin-dir","upstream","output"):ap.add_argument("--"+name,required=True,type=pathlib.Path)
    a=ap.parse_args()
    os.umask(0o077)
    require(os.geteuid()!=0,"unprivileged runner required")
    links=subprocess.check_output(["ip","-o","link","show"],text=True).splitlines()
    require(len(links)==1 and re.match(r"^\d+: lo:",links[0]),"isolated namespace required")
    data={}
    with tempfile.TemporaryDirectory(prefix="aic-text-mode-regression-") as td:
        base=pathlib.Path(td)
        for mode in ("rust_executor","original_handler","rust_mcp"):
            root=base/mode;root.mkdir()
            target=(McpWriter(root,a.bin_dir.resolve(),base/f"{mode}-home") if mode=="rust_mcp" else
                    Writer(mode,root,a.bin_dir.resolve(),a.upstream.resolve(),base/f"{mode}-home"))
            try:
                probes=permission_probes(target,root,mode)
                confirm_modes(probes,mode)
                data[mode]={"probes":probes}
                if mode=="rust_mcp": data[mode]["extra_safety"]=actual_mcp_cases(target,root,base)
            finally: target.close()
    a.output.mkdir(parents=True,exist_ok=True)
    (a.output/"summary.json").write_text(json.dumps(data,indent=2)+"\n")
    print(json.dumps(data,indent=2),flush=True)
if __name__=="__main__":main()
