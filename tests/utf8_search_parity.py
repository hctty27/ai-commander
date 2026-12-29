"""UTF-8 BOM search and context rendering parity against the frozen original."""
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
    "bom-anchor": ("^needle", 1, False),
    "bom-chinese": ("^中文", 1, False),
    "plain-anchor": ("^needle", 1, False),
    "bom-literal": ("needle", 1, True),
    "bom-only": ("needle", 0, True),
    "internal-feff": ("^needle", 1, False),
    "literal-internal-feff": ("\ufeffneedle", 1, True),
    "unicode-context": ("needle", 2, True),
    "utf16-le": ("^needle", 1, False),
    "utf16-be": ("^needle", 1, False),
    "binary": ("needle", 0, True),
    "bom-binary": ("needle", 0, True),
    "invalid-utf8": ("needle", 0, True),
    "bom-invalid-utf8": ("needle", 0, True),
}
def seed(root):
    root.mkdir()
    files = {
        "bom-anchor": b"\xef\xbb\xbfneedle first\nnext\n",
        "bom-chinese": b"\xef\xbb\xbf"+"中文 first\nnext\n".encode(),
        "plain-anchor": b"needle first\nnext\n",
        "bom-literal": b"\xef\xbb\xbfneedle first\nnext\n",
        "bom-only": b"\xef\xbb\xbf",
        "internal-feff": "before\n\ufeffneedle\nlast\n".encode(),
        "literal-internal-feff": "before\n\ufeffneedle\nlast\n".encode(),
        "unicode-context": "  \ufeffalpha\ufeff \n\u0085beta\u0085\nneedle\n\u3000gamma\u3000\n\u00a0delta\u00a0\n".encode(),
        "utf16-le": b"\xff\xfe"+"needle first\nnext\n".encode("utf-16-le"),
        "utf16-be": b"\xfe\xff"+"needle first\nnext\n".encode("utf-16-be"),
        "binary": b"\0needle\xff",
        "bom-binary": b"\xef\xbb\xbf\0needle",
        "invalid-utf8": b"\xffneedle",
        "bom-invalid-utf8": b"\xef\xbb\xbf\xffneedle",
    }
    for key, data in files.items():
        (root/(key+".txt")).write_bytes(data)
    (root/"limit.txt").write_bytes(b"\xef\xbb\xbf"+b"x"*(1024*1024-3)+b"needle")
def normalize(response,root):
    assert not response.get("isError"),response
    session_id=response["structuredContent"]["sessionId"]
    out={k:response[k] for k in ("content","structuredContent")}
    out=json.loads(json.dumps(out,ensure_ascii=False).replace(str(root),"<ROOT>").replace(session_id,"SID"))
    out["content"][0]["text"]=re.sub(r"Runtime: \d+s","Runtime: Ns",out["content"][0]["text"])
    return out
with tempfile.TemporaryDirectory(prefix="aic-utf8-search-") as td:
    lab=pathlib.Path(td); root=lab/"allowed"; seed(root)
    outside=lab/"outside.txt"; outside.write_bytes(b"\xef\xbb\xbfneedle outside private text")
    controls={"binary","bom-binary","invalid-utf8","bom-invalid-utf8"}
    expected=None
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        conf=home/".claude-server-commander";conf.mkdir()
        (conf/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        expected_path=lab/"reference.json"
        run_ref=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_utf8_search_parity.mjs")),str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(expected_path),json.dumps(cases)],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=60)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected={key:normalize(resp,refroot) for key,resp in json.loads(expected_path.read_text()).items()}
        check("actual frozen original UTF8 BOM search pages captured",True)
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"utf8-search-fixture","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="utf8-search-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"utf8-search-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        def search(file,pattern,context,literal):
            response=invoke("start_search",{"path":str(file),"pattern":pattern,"searchType":"content","literalSearch":literal,"contextLines":context,"earlyTermination":False})
            assert not response.get("isError"),response
            sid=response["structuredContent"]["sessionId"]
            def completed():
                r=invoke("get_more_search_results",{"sessionId":sid,"offset":0,"length":10})
                assert not r.get("isError"),r
                return r if r["structuredContent"]["isComplete"] else None
            return normalize(poll(completed),root)
        before={f.name:sha(f) for f in root.iterdir()}
        actual={key:search(root/(key+".txt"),*args) for key,args in cases.items()}
        if expected:
            for key in sorted(actual):
                if key in controls:
                    check(key+" retains binary/invalid skip despite original hit",expected[key]["structuredContent"]["totalMatches"]==1 and actual[key]["structuredContent"]["totalMatches"]==0)
                    continue
                changed=key in {"bom-anchor","bom-chinese","unicode-context"}
                want=mode=="candidate" or not changed
                check(("candidate exact " if mode=="candidate" else "baseline exact " if want else "baseline mismatch ")+key,(actual[key]==expected[key])==want)
        for key in controls:
            check(key+" skipped",actual[key]["structuredContent"]["totalMatches"]==0)
        if mode=="candidate":
            for key in ("bom-anchor","bom-chinese","plain-anchor","bom-literal","utf16-le","utf16-be"):
                check(key+" one first-line match and context",actual[key]["structuredContent"]["totalMatches"]==1 and ":1 - "+("中文" if key=="bom-chinese" else "needle") in actual[key]["content"][0]["text"] and ":2 · next" in actual[key]["content"][0]["text"])
            for key in ("bom-only","internal-feff"):
                check(key+" no matches",actual[key]["structuredContent"]["totalMatches"]==0)
            check("interior FEFF remains searchable",":2 - \ufeffneedle" in actual["literal-internal-feff"]["content"][0]["text"])
            text=actual["unicode-context"]["content"][0]["text"]
            check("ECMAScript context trim matches FEFF, NEL, NBSP and ideographic space",all(v in text for v in [":1 · alpha",":2 · \u0085beta\u0085",":3 - needle",":4 · gamma",":5 · delta"]))
        # Search changes no file bytes, including the leading BOM.
        read=invoke("read_file",{"path":str(root/"bom-anchor.txt")})
        check("read_file still preserves UTF8 BOM",not read.get("isError") and "\ufeffneedle first" in read["content"][0]["text"])
        check("all file bytes unchanged",before=={f.name:sha(f) for f in root.iterdir()})
        denied=invoke("start_search",{"path":str(outside),"pattern":"needle","searchType":"content","literalSearch":True})
        check("BOM cannot expand path authority",denied.get("isError") is True and "outside private text" not in str(denied))
        bound=search(root/"limit.txt","needle",0,True)
        check("input size limit refuses before decoding",bound["structuredContent"]["outcome"]=="partial" and bound["structuredContent"]["totalMatches"]==0)
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
