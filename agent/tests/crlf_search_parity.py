"""CRLF match semantics and zero-width raw-line rendering against the frozen original."""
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

BIN = pathlib.Path(os.environ.get("AIC_SEARCH_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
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
assert mode != "baseline" or len(sys.argv)>2, "baseline requires actual original oracle"
cases = {
    "crlf-anchor": ("^needle$", 1, False),
    "crlf-explicit-cr": ("^needle\\r$", 1, False),
    "crlf-literal": ("needle", 1, True),
    "lf-anchor": ("^needle$", 1, False),
    "lf-explicit-cr": ("^needle\\r$", 1, False),
    "mixed-anchor": ("^needle$", 1, False),
    "mixed-optional-cr": ("^needle\\r?$", 1, False),
    "crlf-cr": ("\\r", 0, False),
    "crlf-dot": ("^needle.$", 1, False),
    "lone-cr": ("^needle.$", 1, False),
    "utf16-le-crlf": ("^needle\\r$", 1, False),
    "utf16-be-crlf": ("^needle$", 1, False),
    "crlf-empty": ("^$", 1, False),
    "lf-empty": ("^$", 1, False),
    "crlf-zero-width": ("$", 1, False),
    "lf-zero-width": ("$", 1, False),
    "crlf-literal-cr": ("\r", 0, True),
    "crlf-unicode-context": ("^needle\\r$", 1, False),
    "crlf-unicode-literal": ("你好", 1, True),
    "empty-file": ("$", 1, False),
    "one-lf": ("^$", 1, False),
    "one-crlf": ("^$", 1, False),
    "lf-no-final": ("$", 1, False),
    "cr-only-zero": ("$", 1, False),
    "long-unicode-lf": ("$", 0, False),
    "long-unicode-no-lf": ("$", 0, False),
    "utf8-bom-crlf": ("^needle\\r$", 1, False),
    "crlf-cap-zero": ("$", 2, False, 1),
    "crlf-cap-literal": ("needle", 2, True, 1),
}
def seed(root):
    root.mkdir()
    for key in cases:
        if key=="empty-file":
            data=b""
        elif key=="one-lf":
            data=b"\n"
        elif key=="one-crlf":
            data=b"\r\n"
        elif key=="lf-no-final":
            data=b"before\nneedle"
        elif key=="cr-only-zero":
            data=b"needle\r"
        elif key=="long-unicode-lf":
            data=("😀"*50+"\n").encode()
        elif key=="long-unicode-no-lf":
            data=("😀"*50).encode()
        elif key=="utf8-bom-crlf":
            data=b"\xef\xbb\xbfneedle\r\nnext\r\n"
        elif key=="crlf-cap-literal":
            data=b"needle\r\nneedle\r\nafter\r\n"
        elif key.startswith("utf16"):
            enc="utf-16-le" if "le-" in key else "utf-16-be"
            data=(b"\xff\xfe" if "le-" in key else b"\xfe\xff")+"before\r\nneedle\r\nafter\r\n".encode(enc)
        elif key=="crlf-empty":
            data=b"before\r\n\r\nafter\r\n"
        elif key=="lf-empty":
            data=b"before\n\nafter\n"
        elif key=="crlf-unicode-context":
            data="\ufeffbefore\ufeff\r\nneedle\r\n\u0085after\u0085\r\n".encode()
        elif key=="crlf-unicode-literal":
            data="before\r\n你好😀\r\nafter\r\n".encode()
        elif key.startswith("crlf"):
            data=b"before\r\nneedle\r\nafter\r\n"
        elif key.startswith("lf"):
            data=b"before\nneedle\nafter\n"
        elif key.startswith("mixed"):
            data=b"needle\r\nneedle\nneedle\r"
        else:
            data=b"needle\r"
        (root/(key+".txt")).write_bytes(data)
def normalize(response,root):
    assert not response.get("isError"),response
    session_id=response["structuredContent"]["sessionId"]
    out={k:response[k] for k in ("content","structuredContent")}
    out=json.loads(json.dumps(out,ensure_ascii=False).replace(str(root),"<ROOT>").replace(session_id,"SID"))
    out["content"][0]["text"]=re.sub(r"Runtime: \d+s","Runtime: Ns",out["content"][0]["text"])
    return out
with tempfile.TemporaryDirectory(prefix="aic-crlf-search-") as td:
    lab=pathlib.Path(td); root=lab/"allowed"; seed(root)
    outside=lab/"outside.txt"; outside.write_bytes(b"\xef\xbb\xbfneedle outside private text")
    expected=None
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        conf=home/".claude-server-commander";conf.mkdir()
        (conf/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        expected_path=lab/"reference.json"
        run_ref=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_crlf_search_parity.mjs")),str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(expected_path),json.dumps(cases)],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=60)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected={key:normalize(resp,refroot) for key,resp in json.loads(expected_path.read_text()).items()}
        check("actual frozen original CRLF and zero-width search pages captured",True)
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"crlf-search-fixture","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="crlf-search-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"crlf-search-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        def search(file,pattern,context,literal,max_results=None):
            response=invoke("start_search",{"path":str(file),"pattern":pattern,"searchType":"content","literalSearch":literal,"contextLines":context,"earlyTermination":False,**({} if max_results is None else {"maxResults":max_results})})
            assert not response.get("isError"),response
            sid=response["structuredContent"]["sessionId"]
            def completed():
                r=invoke("get_more_search_results",{"sessionId":sid,"offset":0,"length":10})
                assert not r.get("isError"),r
                return r if r["structuredContent"]["isComplete"] else None
            return normalize(poll(completed),root)
        before={f.name:sha(f) for f in root.iterdir()}
        actual={key:search(root/(key+".txt"),*args) for key,args in cases.items()}
        unchanged={
            "cr-only-zero","crlf-cap-literal","crlf-literal","crlf-unicode-literal",
            "empty-file","lf-anchor","lf-explicit-cr","lone-cr","long-unicode-no-lf",
        }
        if expected:
            for key in sorted(actual):
                want=mode=="candidate" or key in unchanged
                assert (actual[key]==expected[key])==want,(key,actual[key],expected[key])
                check(("candidate exact " if mode=="candidate" else "baseline exact " if want else "baseline mismatch ")+key,True)
        if mode=="candidate":
            counts={
                "crlf-anchor":0,"crlf-explicit-cr":1,"crlf-literal":1,"lf-anchor":1,
                "lf-explicit-cr":0,"mixed-anchor":1,"mixed-optional-cr":3,"crlf-cr":3,
                "crlf-dot":1,"lone-cr":1,"utf16-le-crlf":1,"utf16-be-crlf":0,
                "crlf-empty":0,"lf-empty":1,"crlf-zero-width":3,"lf-zero-width":3,
                "crlf-literal-cr":3,"crlf-unicode-context":1,"crlf-unicode-literal":1,
                "empty-file":0,"one-lf":1,"one-crlf":0,"lf-no-final":2,"cr-only-zero":1,
                "long-unicode-lf":1,"long-unicode-no-lf":1,"utf8-bom-crlf":1,
                "crlf-cap-zero":1,"crlf-cap-literal":1,
            }
            for key,count in counts.items():
                check(key+" exact match count",actual[key]["structuredContent"]["totalMatches"]==count)
            def rendered(key): return actual[key]["content"][0]["text"]
            check("explicit CR exact matched substring",":2 - needle\r\n" in rendered("crlf-explicit-cr"))
            check("CRLF zero-width contains original CRLF",":1 - before\r\n\n" in rendered("crlf-zero-width"))
            check("LF zero-width includes original LF",":1 - before\n\n📄" in rendered("lf-zero-width"))
            check("unterminated last line does not add LF",":2 - needle\n\n✅" in rendered("lf-no-final") and ":2 - needle\n\n\n" not in rendered("lf-no-final"))
            check("CR-only last line retains CR without fake LF",":1 - needle\r\n\n✅" in rendered("cr-only-zero"))
            check("real LF at 100 UTF16 units triggers ellipsis",("😀"*50+"...") in rendered("long-unicode-lf"))
            check("no LF at 100 UTF16 units has no ellipsis",("😀"*50+"...") not in rendered("long-unicode-no-lf") and "😀"*50 in rendered("long-unicode-no-lf"))
            check("capped trailing matching line retains raw CRLF",":2 · needle\r\n\n" in rendered("crlf-cap-zero"))
            check("capped ordinary literal stays matched substring",":2 · needle\n" in rendered("crlf-cap-literal"))
            check("Unicode context trim still removes FEFF and retains NEL",":1 · before\n" in rendered("crlf-unicode-context") and ":3 · \u0085after\u0085" in rendered("crlf-unicode-context"))
        early_start=invoke("start_search",{"path":str(root),"pattern":"crlf-literal.txt","searchType":"files","earlyTermination":True})
        assert not early_start.get("isError"),early_start
        def early_completed():
            r=invoke("get_more_search_results",{"sessionId":early_start["structuredContent"]["sessionId"],"offset":0,"length":10})
            assert not r.get("isError"),r
            return r if r["structuredContent"]["isComplete"] else None
        early=normalize(poll(early_completed),root)
        early_rows=lambda r:[row for row in r["content"][0]["text"].split("\n") if row.startswith("📁 ")]
        check("ordinary exact filename early termination",early["structuredContent"]["totalMatches"]==1 and early_rows(early)==["📁 <ROOT>/crlf-literal.txt"])
        if expected:
            check("actual original exact filename early termination rows",expected["early"]["structuredContent"]["totalMatches"]==1 and early_rows(early)==early_rows(expected["early"]))
        read=invoke("read_file",{"path":str(root/"crlf-literal.txt")})
        check("read_file still uses normalized lines",not read.get("isError") and "before\nneedle\nafter" in read["content"][0]["text"] and "\r" not in read["content"][0]["text"])
        check("all file bytes unchanged",before=={f.name:sha(f) for f in root.iterdir()})
        denied=invoke("start_search",{"path":str(outside),"pattern":"needle","searchType":"content","literalSearch":True})
        check("outside path still refused",denied.get("isError") is True and "outside private text" not in str(denied))
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
