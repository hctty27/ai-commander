"""Search pagination and UTF-16 snippet response parity (real MCP)."""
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



mode=sys.argv[1]
assert mode in ("baseline","candidate")
cases={
    "normal":("needle",1,[(0,2),(2,3),(-2,1),(9,1)]),
    "unicode":("😀"*60,0,[(0,1)]),
    "empty":("absent-marker",0,[(0,1)]),
}
def seed(root):
    root.mkdir()
    (root/"fixture.txt").write_text("context-before\nprefix needle suffix\ncontext middle\nprefix needle two\ncontext end\n"+"😀"*60+"\nafter\n")
def normalize(response,root):
    assert not response.get("isError"),response
    session_id=response["structuredContent"]["sessionId"]
    out={k:response[k] for k in ("content","structuredContent")}
    out=json.loads(json.dumps(out,ensure_ascii=False).replace(str(root),"<ROOT>").replace(session_id,"SID"))
    # Runtime legitimately depends on runner scheduling, not response semantics.
    out["content"][0]["text"]=re.sub(r"Runtime: \d+s","Runtime: Ns",out["content"][0]["text"])
    return out

with tempfile.TemporaryDirectory(prefix="aic-search-page-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";seed(root)
    outside=lab/"outside.txt";outside.write_text("never disclose sentinel")
    if len(sys.argv)>2:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        conf=home/".claude-server-commander";conf.mkdir()
        (conf/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        expected_path=lab/"reference.json"
        run_ref=subprocess.run(["node",str(pathlib.Path(__file__).with_name("upstream_search_page_parity.mjs")),str(pathlib.Path(sys.argv[2]).resolve()),str(refroot),str(expected_path)],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=45)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected={key:normalize(resp,refroot) for key,resp in json.loads(expected_path.read_text()).items()}
        check("actual frozen upstream search pages observed",True)
    else:
        expected=None
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"search-page-fixture","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="search-page-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"search-page-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        actual={}
        for key,(pattern,context,pages) in cases.items():
            response=invoke("start_search",{"path":str(root/"fixture.txt"),"pattern":pattern,"searchType":"content","literalSearch":True,"contextLines":context,"earlyTermination":False})
            assert not response.get("isError"),response
            sid=response["structuredContent"]["sessionId"]
            def page(offset,length):
                return invoke("get_more_search_results",{"sessionId":sid,"offset":offset,"length":length})
            def completed():
                r=page(0,10)
                assert not r.get("isError"),r
                return r if r["structuredContent"]["isComplete"] else None
            poll(completed)
            for i,(offset,length) in enumerate(pages):
                actual[key+str(i)]=normalize(page(offset,length),root)
        denied=invoke("start_search",{"path":str(outside),"pattern":"sentinel","searchType":"content","literalSearch":True})
        check("outside search still fails",denied.get("isError") is True and "never disclose sentinel" not in str(denied))
        invalid=invoke("start_search",{"path":str(root/"fixture.txt"),"pattern":"(","searchType":"content","literalSearch":False})
        check("invalid regex still rejects",invalid.get("isError") is True)
        if expected:
            for key in sorted(actual):
                # Existing middle-page, no-result, and out-of-range controls
                # should match exactly even before the display correction.
                match=actual[key]==expected[key]
                want=mode=="candidate" or key in ("normal0","normal3","empty0")
                assert match==want,(key,actual[key],expected[key])
                check(("candidate exact " if mode=="candidate" else "baseline match " if want else "baseline mismatch ")+key,True)
        if mode=="candidate":
            unicode=actual["unicode0"]["content"][0]["text"]
            check("emoji snippet 100 UTF16 units and ellipsis",("😀"*50+"...") in unicode and "😀"*51 not in unicode)
            check("last page blank separator matches original","\n\n✅ Search completed." in actual["normal1"]["content"][0]["text"])
            check("positive pagination counts and hasMore unchanged",actual["normal0"]["structuredContent"]["returnedCount"]==2 and actual["normal0"]["structuredContent"]["hasMoreResults"] is True)
            check("tail length ignored, no more",actual["normal2"]["structuredContent"]["returnedCount"]==2 and actual["normal2"]["structuredContent"]["hasMoreResults"] is False)
            check("empty result count",actual["empty0"]["structuredContent"]["totalResults"]==0)
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
