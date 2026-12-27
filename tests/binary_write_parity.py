"""Existing-binary write refusal and intentional unsupported image-write preservation."""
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



import base64
import struct

mode=sys.argv[1]
assert mode in ("baseline","candidate")
# A valid 1x1 24-bit BMP (2 different pixel colors).
def bmp(pixel):
    return b"BM"+struct.pack("<IHHI",58,0,0,54)+struct.pack("<IiiHHIIiiII",40,1,1,1,24,0,4,0,0,0,0)+pixel+b"\0"
oldbmp=bmp(b"\x00\x00\xff")
newbmp=bmp(b"\xff\x00\x00")
png=base64.b64decode(json.loads(pathlib.Path(__file__).with_name("pdf_markdown_assets.json").read_text())["alpha_png"])
cases={
    "rewrite.dat":("replacement text","rewrite"),
    "append.dat":(" appended text","append"),
    "old.bmp":(base64.b64encode(newbmp).decode(),"rewrite"),
    "new.bmp":(base64.b64encode(newbmp).decode(),"rewrite"),
    "old.png":(base64.b64encode(png).decode(),"rewrite"),
    "utf8-rewrite.txt":("新内容😀","rewrite"),
    "utf8-append.txt":(" 新内容😀","append"),
    "utf16le.txt":("新内容😀","rewrite"),
    "utf16be.txt":("新内容😀","rewrite"),
    "utf16-append.txt":(" 新内容😀","append"),
}
initial={
    "rewrite.dat":b"\0binary sentinel\n",
    "append.dat":b"\0binary sentinel\n",
    "old.bmp":oldbmp,
    "old.png":png,
    "utf8-rewrite.txt":b"old text",
    "utf8-append.txt":b"old text",
    "utf16le.txt":b"\xff\xfe"+"原文".encode("utf-16-le"),
    "utf16be.txt":b"\xfe\xff"+"原文".encode("utf-16-be"),
    "utf16-append.txt":b"\xff\xfe"+"原文".encode("utf-16-le"),
}
def seed(root):
    root.mkdir()
    for name, data in initial.items():
        p=root/name;p.write_bytes(data);p.chmod(0o640)
def snapshot(root,name):
    file=root/name
    return file.read_bytes() if file.exists() else None
with tempfile.TemporaryDirectory(prefix="aic-binary-write-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";seed(root)
    outside=lab/"outside.dat";outside.write_bytes(initial["rewrite.dat"])
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        conf=home/".claude-server-commander";conf.mkdir()
        (conf/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileWriteLineLimit":50}))
        cases_file=lab/"cases.json";cases_file.write_text(json.dumps(cases))
        expected_path=lab/"reference.json"
        run_ref=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_binary_write_parity.mjs")),str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(cases_file),str(expected_path)],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=45)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected=json.loads(expected_path.read_text())
        for name in ("rewrite.dat","append.dat"):
            check("original refuses "+name,expected[name].get("isError") is True and "Cannot write binary files directly" in expected[name]["content"][0]["text"] and snapshot(refroot,name)==initial[name])
        for name in ("old.bmp","new.bmp"):
            check("original decodes actual BMP bytes "+name,not expected[name].get("isError") and snapshot(refroot,name)==newbmp)
        check("original supports PNG base64 distinct from text",not expected["old.png"].get("isError") and snapshot(refroot,"old.png")==png)
        for name in ("utf8-rewrite.txt","utf8-append.txt","utf16le.txt","utf16be.txt"):
            check("original ordinary text rewrite or append "+name,not expected[name].get("isError"))
        check("original appends UTF8 to existing UTF16 bytes (unsafe encoding mix, intentionally not adopted)",not expected["utf16-append.txt"].get("isError") and snapshot(refroot,"utf16-append.txt")==initial["utf16-append.txt"]+cases["utf16-append.txt"][0].encode())
    else:
        refroot=None
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"binary-write-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="binary-write-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"binary-write-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def write(name,content,mode=None):
            args={"deviceId":device,"path":str(name),"content":content}
            if mode is not None:args["mode"]=mode
            return call("write_file",args)
        omitted=write(root/"rewrite.dat","unsafe omitted mode")
        check("omitted-mode protection unchanged",omitted.get("isError") is True and snapshot(root,"rewrite.dat")==initial["rewrite.dat"])
        actual={name:write(root/name,*args) for name,args in cases.items()}
        for name in ("rewrite.dat","append.dat"):
            if mode=="baseline":
                check("baseline incorrectly permits "+name,not actual[name].get("isError") and snapshot(root,name)!=initial[name])
            else:
                check("candidate rejects binary text write "+name,actual[name].get("isError") is True and "Cannot write binary files directly" in actual[name]["content"][0]["text"] and snapshot(root,name)==initial[name])
        for name in ("old.bmp","new.bmp"):
            if mode=="baseline":
                check("baseline writes base64 text instead of BMP "+name,not actual[name].get("isError") and snapshot(root,name)==cases[name][0].encode() and snapshot(root,name)!=newbmp)
            else:
                check("validated BMP writer preserves exact bytes "+name,not actual[name].get("isError") and snapshot(root,name)==newbmp)
        if mode=="baseline":
            check("baseline PNG writer unsupported and original intact",actual["old.png"].get("isError") is True and snapshot(root,"old.png")==png)
        else:
            check("validated PNG writer preserves exact supplied bytes and mode",not actual["old.png"].get("isError") and snapshot(root,"old.png")==png and (root/"old.png").stat().st_mode&0o777==0o640)
        for name in ("utf8-rewrite.txt","utf8-append.txt","utf16le.txt","utf16be.txt"):
            content,write_mode=cases[name]
            expect=content.encode() if write_mode=="rewrite" else initial[name]+content.encode()
            check("ordinary text result and permission unchanged "+name,not actual[name].get("isError") and snapshot(root,name)==expect and (root/name).stat().st_mode&0o777==0o640)
            if refroot:
                check("ordinary text bytes exactly original "+name,snapshot(root,name)==snapshot(refroot,name))
        if mode=="baseline":
            check("historical baseline refuses existing UTF16 append",actual["utf16-append.txt"].get("isError") is True and snapshot(root,"utf16-append.txt")==initial["utf16-append.txt"])
        else:
            # Intentional improvement over the frozen original's unsafe mixed
            # encoding and the earlier preview's refusal. This fixture is
            # strictly valid BOM UTF-16LE, including the appended surrogate pair.
            name="utf16-append.txt"
            content=cases[name][0]
            expect=initial[name]+content.encode("utf-16-le")
            check("existing UTF16 append preserves exact encoded bytes and permission",
                  not actual[name].get("isError") and snapshot(root,name)==expect
                  and snapshot(root,name).decode("utf-16")=="原文"+content
                  and (root/name).stat().st_mode&0o777==0o640)
            if refroot:
                check("UTF16 append intentionally avoids original mixed encoding",snapshot(root,name)!=snapshot(refroot,name))
        escaped=write(outside,"wrong","rewrite")
        check("binary classification cannot expand path authority",escaped.get("isError") is True and outside.read_bytes()==initial["rewrite.dat"])
        check("no staged leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
