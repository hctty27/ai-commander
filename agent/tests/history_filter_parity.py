"""Actual frozen stdio and real isolated HTTPS/WSS history filter differential."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import selectors
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from tls_fixture import ca, leaf

ROOT = pathlib.Path(__file__).resolve().parents[1]
BAD_VALUES = [None, 0, True, [], {}]
KEYS = {"timestamp", "tool_name", "arguments", "output", "success", "duration_ms"}
PAST = "2000-01-01T00:00:00Z"
FUTURE = "2999-01-01T00:00:00Z"

def check(label, value):
    assert value, label
    print("PASS", label, flush=True)

def seed(call, root, original=False):
    rootarg = str(root) if original else "."
    def loc(name): return str(root/name) if original else name
    check("seed actual read", not call("read_file", {"path":loc("fixture.txt")}).get("isError"))
    check("seed actual listing", not call("list_directory", {"path":rootarg}).get("isError"))
    check("seed actual failed read", call("read_file", {"path":loc("missing.txt")}).get("isError") is True)

def matrix(call, mode):
    original = mode == "original"
    field = "toolName" if original else "tool_name"
    name = "get_recent_tool_calls"
    def rows(result):
        assert not result.get("isError"), result
        text = result["content"][0]["text"]
        if original:
            assert text.startswith("Tool Call History ("), text
            text = text.split("\n\n", 1)[1]
        a = json.loads(text)
        if not original:
            assert all(set(r) == KEYS for r in a), "raw snake_case history changed"
        return a
    def check_names(label, args, expected):
        got = rows(call(name, args))
        
        if [r[field] for r in got] != expected: print("OBS history names", [r[field] for r in got], "expected", expected, flush=True)
        check(label,[r[field] for r in got] == expected)
        return got
    order = ["read_file","list_directory"] if original else ["read_file","list_directory","read_file"]
    before = check_names("omitted filters preserve chronological history",{},order)
    check_names("valid name filter", {"toolName":"read_file"}, ["read_file"] if original else ["read_file","read_file"])
    check_names("nonmatching name", {"toolName":"unknown-synthetic"}, [])
    check_names("valid UTC since", {"since":PAST}, order)
    check_names("future UTC since", {"since":FUTURE}, [])
    combined = check_names("combined name UTC since/maxResults", {"toolName":"read_file","since":PAST,"maxResults":1}, ["read_file"])
    check("combined filter returns most recent matching call", combined[0]["arguments"]["path"].endswith("fixture.txt" if original else "missing.txt"))
    check("existing invalid timestamp string refused", call(name,{"since":"not-a-timestamp"}).get("isError") is True)
    check("existing invalid maxResults refused", call(name,{"maxResults":0}).get("isError") is True)

    for key in ("toolName","since"):
        for value in BAD_VALUES:
            response = call(name,{key:value})
            label = f"{mode} {key} type {type(value).__name__}"
            if mode == "baseline":
                check(label+" reproduces silent omission", [r[field] for r in rows(response)]==order)
            else:
                check(label+" rejected", response.get("isError") is True)
                if not original:
                    expected = key+" must be a string when provided"
                    check(label+" fixed non-reflecting error only", response.get("content") == [{"type":"text","text":expected}] and not response.get("structuredContent"))
    both = call(name,{"toolName":None,"since":None})
    if mode == "baseline":
        check("baseline double malformed filter reproduces omission", [r[field] for r in rows(both)]==order)
    else:
        check("double malformed filter rejected", both.get("isError") is True)
    # Intentionally unchanged existing native valid-filter behavior:
    # original treats empty toolName as absent and rejects numeric RFC3339
    # offsets; the Rust preview keeps its existing contract.
    check_names("empty-name behavior documented unchanged", {"toolName":""}, order if original else [])
    offset = call(name,{"since":"2000-01-01T01:00:00+01:00"})
    if original:
        check("original strict UTC datetime offset difference",offset.get("isError") is True)
    else:
        check("existing RFC3339 offset remains accepted",[r[field] for r in rows(offset)]==order)
    after = check_names("history queries never add history rows",{},order)
    check("exact history rows/order unchanged during query matrix", before==after)

def upstream(path):
    # Actual original server, not direct calls into handler or schema.
    with tempfile.TemporaryDirectory(prefix="aic-history-upstream-") as td:
        root = pathlib.Path(td)
        home=root/"home";home.mkdir()
        files=root/"allowed";files.mkdir()
        (files/"fixture.txt").write_text("synthetic history marker\n")
        config=home/".claude-server-commander";config.mkdir()
        (config/"config.json").write_text(json.dumps({
            "allowedDirectories":[str(files)],"telemetryEnabled":False,
            "feedbackGiven":True,"welcomeOnboardingEligible":False,
        }))
        env={"HOME":str(home),"XDG_CONFIG_HOME":str(home), "TMPDIR":str(root),"PATH":os.environ["PATH"],
             "LANG":"C.UTF-8","TZ":"UTC","DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1",
             "DC_FLAG_URL":"http://127.0.0.1:9/"}
        node = shutil.which("node")
        assert node
        with (root/"stderr.log").open("wb") as stderr:
            process = subprocess.Popen([node,str(path/"dist/index.js"),"--no-onboarding"], cwd=files,env=env,
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=stderr,bufsize=0)
            selector = selectors.DefaultSelector()
            selector.register(process.stdout, selectors.EVENT_READ)
            pending = b""
            seq = 0
            def send(payload):
                process.stdin.write(json.dumps({"jsonrpc":"2.0",**payload}).encode()+b"\n")
                process.stdin.flush()
            def rpc(method, params=None):
                nonlocal pending,seq
                seq+=1; ident=seq
                send({"id":ident,"method":method,"params":params or {}})
                deadline=time.monotonic()+30
                while time.monotonic()<deadline:
                    while b"\n" in pending:
                        raw,pending=pending.split(b"\n",1)
                        try: body=json.loads(raw)
                        except ValueError: continue
                        if body.get("id")==ident:
                            assert "result" in body,body
                            return body["result"]
                    if process.poll() is not None:raise AssertionError("original stdio process stopped")
                    if selector.select(.2):
                        chunk=os.read(process.stdout.fileno(),65536)
                        if not chunk:raise AssertionError("original stdio EOF")
                        pending+=chunk
                raise AssertionError("original stdio request deadline")
            def call(name,args):
                return rpc("tools/call",{"name":name,"arguments":args})
            try:
                info=rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},
                    "clientInfo":{"name":"synthetic-history-fixture","version":"1"}})
                check("frozen stdio server initialized", bool(info.get("serverInfo")))
                send({"method":"notifications/initialized"})
                tools=rpc("tools/list")
                check("original exposes history tool", any(t["name"]=="get_recent_tool_calls" for t in tools["tools"]))
                seed(call,files,True)
                matrix(call,"original")
            finally:
                selector.close()
                process.stdin.close()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)

def native(bin,mode):
    owner=secrets.token_urlsafe(32)
    procs=[]
    logs=[]
    with tempfile.TemporaryDirectory(prefix="aic-history-native-") as td:
        root=pathlib.Path(td)
        files=root/"allowed";files.mkdir()
        (files/"fixture.txt").write_text("synthetic history marker\n")
        cac, cak=ca(root);cert,key=leaf(root,cac,cak)
        context=ssl.create_default_context(cafile=str(cac))
        session=None; seq=0; protocol="2025-11-25"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0)); address="127.0.0.1:"+str(sock.getsockname()[1])
        base="https://"+address
        def launch(name,args,env,marker):
            f=(root/(name+".log")).open("wb")
            logs.append(f)
            p=subprocess.Popen([str(bin/name),*map(str,args)],env={
                "HOME":str(root),"TMPDIR":str(root),"PATH":os.environ["PATH"],**env},
                stdout=f,stderr=subprocess.STDOUT)
            procs.append(p)
            deadline=time.monotonic()+10
            while time.monotonic()<deadline:
                out=pathlib.Path(f.name).read_text()
                if marker in out:return p,out
                assert p.poll() is None, "actual native process exited before fixture readiness"
                time.sleep(.05)
            raise AssertionError("native fixture startup deadline")
        def req(path,obj=None,token=owner,mcp=False):
            headers={}
            if token:headers["Authorization"]="Bearer "+token
            if obj is not None:headers["Content-Type"]="application/json"
            if mcp:
                headers["Accept"]="application/json, text/event-stream"
                if session:headers["Mcp-Session-Id"]=session
                if obj.get("method")!="initialize":headers["MCP-Protocol-Version"]=protocol
            request=urllib.request.Request(base+path,data=None if obj is None else json.dumps(obj).encode(),headers=headers)
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
            try:r=opener.open(request,timeout=10)
            except urllib.error.HTTPError as err:r=err
            with r:
                text=r.read().decode()
                if text.startswith(("event:","data:")):
                    values=[json.loads(l[5:].strip()) for l in text.splitlines() if l.startswith("data:")]
                    b=next((x for x in reversed(values) if "result" in x or "error" in x),{})
                else:
                    try:b=json.loads(text) if text else {}
                    except ValueError:b={"raw":text}
                return r.status,b,r.headers
        def rpc(method,params):
            nonlocal seq,session,protocol
            seq+=1
            status,body,headers=req("/mcp",{"jsonrpc":"2.0","id":seq,"method":method,"params":params},mcp=True)
            assert status==200 and "result" in body,(status,body)
            if headers.get("Mcp-Session-Id"):session=headers["Mcp-Session-Id"]
            if method=="initialize":protocol=body["result"]["protocolVersion"]
            return body["result"]
        try:
            launch("server",[address,root/"relay.db"],{
                "AIC_TEST_OWNER_TOKEN":owner,"AIC_TLS_CERT":str(cert),"AIC_TLS_KEY":str(key)},"HTTPS/WSS")
            state=root/"agent-state"
            _,out=launch("agent",[base,files,"synthetic-history","--state-dir",state],{"AIC_TLS_CA":str(cac)},"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            until=time.monotonic()+10
            device=None
            while time.monotonic()<until:
                device=next((r["id"] for r in req("/devices")[1] if r["status"]=="online"),None)
                if device:break
                time.sleep(.05)
            check("actual trusted TLS/WSS paired device", bool(device))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"synthetic-history-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            def call(name,args):
                result=rpc("tools/call",{"name":name,"arguments":{"deviceId":device,**args}})
                cid=result.get("structuredContent",{}).get("call_id")
                if cid:
                    deadline=time.monotonic()+10
                    while time.monotonic()<deadline:
                        q=rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":cid}}).get("structuredContent",{})
                        if q.get("result") is not None:return q["result"]
                        time.sleep(.05)
                    raise AssertionError("actual deferred result timeout")
                return result
            seed(call,files)
            unauthorized={"jsonrpc":"2.0","id":900,"method":"tools/call","params":{"name":"get_recent_tool_calls","arguments":{"deviceId":device}}}
            check("history requires owner",req("/mcp",unauthorized,token=None,mcp=True)[0]==401)
            result=rpc("tools/call",{"name":"get_recent_tool_calls","arguments":{"deviceId":str(uuid.uuid4())}})
            check("invalid device cannot expose history",result.get("isError") is True)
            matrix(call,mode)
            usage=json.loads(call("get_usage_stats",{})["content"][0]["text"])
            check("existing retained usage raw JSON unchanged",usage["totalToolCalls"]==3 and usage["byTool"]["read_file"]["total"]==2 and usage["byTool"]["list_directory"]["total"]==1)
            history=state/"tool-history.jsonl"
            check("private persisted history still contains exactly three local records",len(history.read_text().splitlines())==3 and history.stat().st_mode&0o777==0o600)
            check("actual scoped shutdown",not call("shutdown",{}).get("isError"))
        finally:
            for p in reversed(procs):
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
            for f in logs:f.close()

if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--original",type=pathlib.Path)
    parser.add_argument("--bin",type=pathlib.Path,default=ROOT/"target/debug")
    parser.add_argument("--mode",choices=["baseline","candidate"],default="candidate")
    args=parser.parse_args()
    if args.original:upstream(args.original.resolve())
    else:native(args.bin.resolve(),args.mode)

