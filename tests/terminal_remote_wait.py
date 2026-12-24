"""Exact frozen original and real MCP hosted 3s wait + interaction timing."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import sys
import urllib.error
import urllib.request

BIN = pathlib.Path(__file__).resolve().parents[1] / "target/debug"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
owner = secrets.token_urlsafe(32)
session = None
protocol = "2025-11-25"
seq = 0
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def poll(fn, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError("expected fixture state did not appear")


def req(path, body=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
    )
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in b, (st, b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def result_for(call_id):
    r = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
    return r.get("structuredContent", {}).get("result")


def call(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    call_id = r.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id and name != "get_tool_result" else r


def start(exe, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(exe), *map(str, args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    logs.append(f)
    procs.append(p)

    def ready():
        out = path.read_text()
        assert p.poll() is None, out
        return out if marker in out else None

    return p, poll(ready)


def run(exe, *args):
    return subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, timeout=90)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()




fixture_file = pathlib.Path(__file__).with_name("fixtures")/"terminal_remote_wait_cases.json"
rows = json.loads(fixture_file.read_text())
assert len(sys.argv)==2, "pass exact compiled original source root"

def timed(fn):
    begin=time.monotonic()
    r=fn()
    return {"r":r,"ms":1000*(time.monotonic()-begin)}

def normalize(r):
    text=r["content"][0]["text"]
    text=re.sub(r"(PID|Process|process) \d+",r"\1 N",text)
    text=re.sub(r"(Total Duration: |Time to First Output: |Output Window: |Timing: )\d+ms",r"\1Nms",text)
    text=re.sub(r"\+\d+ms \|","+Nms |",text)
    text=re.sub(r"runtime: \d+\.\d+s","runtime: Ns",text)
    # Hosted cap ends the local wait before the requested time; preserve the
    # candidate's more specific message instead of calling that user timeout.
    text=text.replace("(wait ceiling reached)","(timeout reached)")
    facts={k:v for k,v in r.get("structuredContent",{}).items() if k!="pid"}
    return [text,facts]

def bounded(label, result):
    check(label+": observed 3-second wait below relay ceiling",2700<=result["ms"]<6500)

with tempfile.TemporaryDirectory(prefix="aic-terminal-remote-wait-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    prefix=lab/"installed";installed=prefix/"agent"
    actual_path=lab/"original.json"
    original=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_terminal_remote_wait.mjs")),
        str(pathlib.Path(sys.argv[1]).resolve()),str(actual_path),str(fixture_file)],capture_output=True,text=True,timeout=60)
    assert original.returncode==0,original.stderr
    originals={x["id"]:x for x in json.loads(actual_path.read_text())}
    reviewed="printf 'review exact\\n' >> marker.txt; sleep 20"
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        args=["install","--prefix",prefix,"--sha256",sha(BIN/"agent"),"--relay",base,"--root",root,"--name","remote-wait-fixture","--review-command",reviewed]
        for row in rows: args+=["--allow-command",row["command"]]
        r=run(BIN/"agent",*args);assert r.returncode==0,r.stderr
        agent,out=start(installed,["remote"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1]
                                if d["device_name"]=="remote-wait-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"remote-wait-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        for row in rows:
            ident=row["id"]; cap=ident=="cap"
            started=timed(lambda:call("start_process",{"deviceId":device,"command":row["command"],"shell":"sh","timeout_ms":5000 if cap else 100,"verbose_timing":cap}))
            pid=started["r"]["structuredContent"]["pid"]
            try:
                interaction=timed(lambda:call("interact_with_process",{"deviceId":device,"pid":pid,"input":row["input"],"wait_for_prompt":row["wait"],"timeout_ms":row["timeout"],"verbose_timing":True}))
                read=timed(lambda:call("read_process_output",{"deviceId":device,"pid":pid,"offset":0,"length":100,"timeout_ms":5000 if cap else 500,"verbose_timing":True}))
                measured={"start":started,"interaction":interaction,"read":read}
                for key,r in measured.items():
                    old=originals[ident][key]
                    print("OBSERVED",ident,key,"original_ms",round(old["ms"],1),"rust_ms",round(r["ms"],1),flush=True)
                    assert not r["r"].get("isError"),r
                    a,b=normalize(r["r"]),normalize(old["r"])
                    # Verify all exact text and state fields except real time,
                    # PID and intentional cap message specificity.
                    assert a==b,(ident,key,a,b)
                    check(ident+":"+key+" exact original response with clocks/PID normalized",True)
                    if cap:
                        bounded("original "+key,old);bounded("real MCP "+key,r)
                        if key!="read":
                            facts=r["r"]["structuredContent"]
                            check(key+" capped, active, not falsely timed out",facts["status"]=="running" and facts["waitCapped"] is True and facts["waitLimitMs"]==3000)
            finally:
                call("force_terminate",{"deviceId":device,"pid":pid})
        bad=call("start_process",{"deviceId":device,"command":rows[-1]["command"],"shell":"/bin/bash","timeout_ms":0})
        check("shell choice cannot broaden prior exact command policy",bad.get("isError"))
        denied=call("start_process",{"deviceId":device,"command":"printf unapproved","verbose_timing":True})
        check("verbose diagnostics do not grant command authority",denied.get("isError"))
        args={"deviceId":device,"command":reviewed,"timeout_ms":5000,"verbose_timing":True}
        denied=call("start_process",args)
        check("review-only cap fixture did not run without approval",denied.get("isError") and not (root/"marker.txt").exists())
        review=call("review_device_call",{"tool_name":"start_process","arguments":args,"client_error":denied["content"][0]["text"],"summary":"Exact synthetic capped process"})
        rid=review["structuredContent"]["review_id"]
        pending=next(r for r in req("/review/pending")[1] if r["review_id"]==rid)
        check("review stores exact capped arguments",pending["arguments"]=={k:v for k,v in args.items() if k!="deviceId"})
        approval=timed(lambda:req("/review/decision",{"review_id":rid,"run":True}))
        assert approval["r"][0]==200,approval
        completed=poll(lambda:result_for(rid))
        check("owner review returned actual 3s capped process",completed["structuredContent"]["waitLimitMs"]==3000 and completed["structuredContent"]["waitCapped"] and completed["structuredContent"]["status"]=="running" and (root/"marker.txt").read_text()=="review exact\n")
        check("approval call returned below relay budget",approval["ms"]<8000)
        call("force_terminate",{"deviceId":device,"pid":completed["structuredContent"]["pid"]})
        check("review is not persistent",call("start_process",args).get("isError") and (root/"marker.txt").read_text()=="review exact\n")
    finally:
        for p in reversed(procs):p.terminate()
        for p in reversed(procs):
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
