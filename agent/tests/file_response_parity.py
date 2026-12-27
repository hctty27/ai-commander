"""File responses against exact upstream handlers and real isolated MCP."""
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



mode = sys.argv[1]
assert mode in ("baseline","candidate")

def normalize(value, root):
    # Paths are observed, not guessed; compare exact responses after replacing
    # the independently allocated synthetic root only.
    return json.loads(json.dumps(value, ensure_ascii=False).replace(str(root), "<ROOT>"))

def seed(root):
    root.mkdir()
    (root/"short.txt").write_text("one\ntwo\nthree\nfour\n")
    (root/"long.txt").write_text("".join(f"line-{i}\n" for i in range(1003)))
    (root/"edit.txt").write_text("prefix\nold\nsuffix\n")
    (root/"edit.md").write_text("# Heading\nold\n")

with tempfile.TemporaryDirectory(prefix="aic-file-responses-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed";seed(root)
    outside=lab/"outside";outside.write_text("outside sentinel")
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        config=home/".claude-server-commander";config.mkdir()
        (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        out=lab/"upstream-response.json"
        rs=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_file_response_parity.mjs")),str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(out)],env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=45)
        assert rs.returncode==0,(rs.stdout,rs.stderr)
        expected=normalize(json.loads(out.read_text()),refroot)
        check("actual frozen upstream responses captured",True)
    else:
        expected=None
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"file-response-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="file-response-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"file-response-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        def set_limit(n):
            response=invoke("set_config_value",{"key":"fileReadLineLimit","value":n})
            assert not response.get("isError"), response
        def multi(path):
            return invoke("read_multiple_files",{"paths":[str(root/path)]})
        actual={}
        actual["default"]=multi("short.txt")
        set_limit(2)
        actual["low"]=multi("short.txt")
        check("single-file respects low config as control","[Reading 2 lines" in invoke("read_file",{"path":str(root/"short.txt")})["content"][0]["text"])
        set_limit(1002)
        actual["high"]=multi("long.txt")
        set_limit(None)
        actual["reset"]=multi("short.txt")
        actual["ui"]=invoke("edit_block",{"file_path":str(root/"edit.txt"),"old_string":"old","new_string":"updated","origin":"ui"})
        actual["llm"]=invoke("edit_block",{"file_path":str(root/"edit.md"),"old_string":"old","new_string":"updated","origin":"llm"})
        failed=invoke("edit_block",{"file_path":str(root/"edit.txt"),"old_string":"missing","new_string":"bad","origin":"ui"})
        check("failed UI edit has no save-success metadata",failed.get("isError") is True and "structuredContent" not in failed)
        check("only intended edits occur",(root/"edit.txt").read_text()=="prefix\nupdated\nsuffix\n" and (root/"edit.md").read_text()=="# Heading\nupdated\n")
        denied=invoke("edit_block",{"file_path":str(outside),"old_string":"outside","new_string":"bad","origin":"ui"})
        check("UI cannot gain write authority",denied.get("isError") is True and "structuredContent" not in denied and outside.read_text()=="outside sentinel")
        # Scope comparison to protocol content and widget result fields. A
        # relay may explicitly add isError=false, which is semantically absent.
        def compared(response):
            assert not response.get("isError"),response
            return {key:response[key] for key in ["content","structuredContent"] if key in response}
        actual=normalize({k:compared(v) for k,v in actual.items()},root)
        if expected:
            expected={k:compared(v) for k,v in expected.items()}
            for key in ["default","reset","llm"]:
                check("unchanged exact upstream "+key,actual[key]==expected[key])
            for key in ["low","high","ui"]:
                check(("baseline mismatch "+key) if mode=="baseline" else ("candidate exact upstream "+key),
                    (actual[key]!=expected[key]) if mode=="baseline" else (actual[key]==expected[key]))
        if mode=="candidate":
            check("low read config applied to multifile content","[Reading 2 lines from start (total: 4 lines, 2 remaining)]" in actual["low"]["content"][1]["text"] and "three" not in actual["low"]["content"][1]["text"])
            check("high bounded read config applied","[Reading 1002 lines from start (total: 1003 lines, 1 remaining)]" in actual["high"]["content"][1]["text"] and "line-1002" not in actual["high"]["content"][1]["text"])
            check("successful UI edit metadata",actual["ui"]["structuredContent"]=={"fileName":"edit.txt","filePath":"<ROOT>/edit.txt","fileType":"text"})
            check("LLM output has no widget metadata","structuredContent" not in actual["llm"])
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try: proc.wait(4)
            except subprocess.TimeoutExpired: proc.kill();proc.wait()
        for log in logs: log.close()
