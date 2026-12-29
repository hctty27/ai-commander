"""Owned start_process verbose timing: actual frozen-original fixtures and real MCP."""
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



fixture_file=pathlib.Path(__file__).with_name("fixtures")/"terminal_start_timing_cases.json"
rows=json.loads(fixture_file.read_text())
baseline="--baseline" in sys.argv
reference_arg=next((s for s in sys.argv[1:] if s!="--baseline"),None)
def normalize(result):
    text=result["content"][0]["text"]
    text=re.sub(r"(PID|Process|process) \d+",r"\1 N",text)
    # Scheduling and chunk arrival times vary; preserve actual reason, event
    # source/order, event length, output snippet and match marker, normalize
    # only the measured clock values.
    text=re.sub(r"(Total Duration: |Time to First Output: |Output Window: |Timing: )\d+ms",r"\1Nms",text)
    text=re.sub(r"\+\d+ms \|","+Nms |",text)
    fields={k:v for k,v in result["structuredContent"].items() if k!="pid"}
    return [text,fields]

with tempfile.TemporaryDirectory(prefix="aic-start-timing-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
    prefix=lab/"installed";installed=prefix/"agent"
    try:
        golden_path=fixture_file.parent/"upstream_terminal_start_timing_expected.json"
        if reference_arg:
            actual_path=lab/"original.json"
            result=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_terminal_start_timing.mjs")),
                str(pathlib.Path(reference_arg).resolve()),str(actual_path),str(fixture_file)],
                capture_output=True,text=True,timeout=30)
            assert result.returncode==0,result.stderr
            actual={x["id"]:normalize(x["response"]) for x in json.loads(actual_path.read_text())}
            if golden_path.exists():
                expected=json.loads(golden_path.read_text())
                assert expected["upstream"]=="f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
                assert actual==expected["results"],(actual,expected)
                check("actual original verbose timing matches frozen synthetic observations",True)
            else:
                assert baseline, "golden only initially generated from the actual original baseline comparison"
                expected={"upstream":"f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4","results":actual}
                golden_path.write_text(json.dumps(expected,ensure_ascii=False,indent=2)+"\n")
            expected=expected["results"]
        else:
            golden=json.loads(golden_path.read_text())
            assert golden["upstream"]=="f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
            expected=golden["results"]
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        args=["install","--prefix",prefix,"--sha256",sha(BIN/"agent"),"--relay",base,"--root",root,"--name","timing-fixture"]
        for row in rows:
            args+=["--allow-command",row["command"]]
        r=run(BIN/"agent",*args);assert r.returncode==0,r.stderr
        agent,out=start(installed,["remote"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1]
                                if d["device_name"]=="timing-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"timing-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        for row in rows:
            args={"deviceId":device,"command":row["command"],"shell":"/bin/sh","timeout_ms":row["timeout_ms"],"verbose_timing":True}
            response=call("start_process",args)
            assert not response.get("isError"),response
            pid=response["structuredContent"]["pid"]
            actual=normalize(response)
            if baseline:
                # Both raw initial output and machine-readable state should
                # match; the old preview omits original requested diagnostics.
                assert actual[0].split("\n\n📊 Timing:")[0]==expected[row["id"]][0].split("\n\n📊 Timing Information:")[0]
                assert actual[1]==expected[row["id"]][1]
                assert "📊 Timing: Nms" in actual[0] and "Exit Reason:" not in actual[0]
                check(row["id"]+": exact baseline lacks requested original timing diagnosis",True)
            else:
                assert actual==expected[row["id"]],(row["id"],actual,expected[row["id"]])
                check(row["id"]+": exact original timing response (clock values normalized) through MCP",True)
                if row["id"]=="stdout-prompt":
                    interacted=call("interact_with_process",{"deviceId":device,"pid":pid,"input":"value","timeout_ms":1000})
                    check("nonverbose subsequent interaction has no start trace",not interacted.get("isError") and "answer:value" in interacted["content"][0]["text"] and "Timing Information:" not in interacted["content"][0]["text"])
                    raw=call("read_process_output",{"deviceId":device,"pid":pid,"offset":0,"length":10,"timeout_ms":0})
                    check("raw owned transcript still has prompt and response, no diagnostic injection",not raw.get("isError") and ">>> " in raw["content"][0]["text"] and "answer:value" in raw["content"][0]["text"] and "Timing Information:" not in raw["content"][0]["text"])
            if response["structuredContent"]["status"]!="finished":
                call("force_terminate",{"deviceId":device,"pid":pid})
        if not baseline:
            row=rows[0]
            ordinary=call("start_process",{"deviceId":device,"command":row["command"],"shell":"/bin/sh","timeout_ms":row["timeout_ms"]})
            check("ordinary start remains timing-free",not ordinary.get("isError") and "📊" not in ordinary["content"][0]["text"] and "测试" in ordinary["content"][0]["text"])
            check("verbose timing does not grant unapproved command",call("start_process",{"deviceId":device,"command":"printf refused","shell":"/bin/sh","verbose_timing":True}).get("isError"))
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in reversed(procs):
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
