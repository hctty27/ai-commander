"""Actual independent relay who_am_i and local help articles, synthetic only."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug"
owner = secrets.token_urlsafe(32)
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
seq = 0
session = None
protocol = "2025-11-25"
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def req(path, body=None, token=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(base + path, headers=headers,
        data=None if body is None else json.dumps(body).encode())
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            values = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(values) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc":"2.0","id":seq,"method":method,"params":params}, mcp=True)
    assert st == 200 and "result" in b, (st,b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def poll(fn):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        val = fn()
        if val:
            return val
        time.sleep(.05)
    raise AssertionError("synthetic fixture did not reach expected state")


def call(name, args=None):
    result = rpc("tools/call", {"name":name,"arguments":args or {}})
    call_id = result.get("structuredContent", {}).get("call_id")
    return poll(lambda: rpc("tools/call", {"name":"get_tool_result","arguments":{"call_id":call_id}}).get("structuredContent", {}).get("result")) if call_id else result


def launch(binary, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(binary), *map(str,args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    procs.append(p)
    logs.append(f)
    def ready():
        out=path.read_text()
        assert p.poll() is None,out
        return out if marker in out else None
    return p,poll(ready)


with tempfile.TemporaryDirectory(prefix="aic-identity-help-") as td:
    lab = pathlib.Path(td)
    files = lab / "allowed"
    files.mkdir()
    (files/"proof.txt").write_text("synthetic identity proof")
    try:
        _, out = launch(BIN/"server", ["127.0.0.1:0",lab/"relay.db"], "isolated preview",
                        {"AIC_TEST_OWNER_TOKEN":owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+",out).group(0)
        rpc("initialize", {"protocolVersion":protocol,"capabilities":{},
                           "clientInfo":{"name":"identity-fixture","version":"1"}})
        req("/mcp", {"jsonrpc":"2.0","method":"notifications/initialized"}, mcp=True)
        ident=call("who_am_i")["structuredContent"]
        check("legacy fixture identifies local test owner distinctly",ident["authenticated"] and ident["account_role"]=="owner" and ident["authentication_mode"]=="local_test_owner" and ident["test_fixture"])
        check("legacy fixture does not invent account name or quota",ident["display_name"] is None and ident["email"] is None and ident["vendor_monthly_usage_percent"] is None and ident["vendor_billing_quota_applicable"] is False)
        check("legacy empty journal returns actual zero counts",ident["usage"]["paired_devices"]==0 and ident["usage"]["retained_remote_calls"]==0)
        request={"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"who_am_i","arguments":{}}}
        for token in (None,secrets.token_urlsafe(32)):
            st,b,_=req("/mcp",request,token=token,mcp=True)
            check("owner gate refuses unauthenticated or wrong identity token",st==401 and "account_role" not in json.dumps(b))
        _,out=launch(BIN/"agent",[base,files,"identity-fixture","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["status"]=="online"),None))
        ident=call("who_am_i")["structuredContent"]
        check("paired fixture reports one online without remote calls",ident["usage"]["paired_devices"]==1 and ident["usage"]["online_devices"]==1 and ident["usage"]["retained_remote_calls"]==0)
        check("real read and missing file exercise distinct call outcomes",
              "synthetic identity proof" in call("read_file",{"deviceId":device,"path":"proof.txt"})["content"][0]["text"]
              and call("read_file",{"deviceId":device,"path":"missing.txt"}).get("isError"))
        result=call("who_am_i")
        usage=result["structuredContent"]["usage"]
        check("identity snapshots actual completed and failed journal counts",usage["retained_remote_calls"]==2 and usage["retained_call_status"]["completed"]==1 and usage["retained_call_status"]["failed"]==1)
        check("identity is read-only and contains no credential or device ID",call("who_am_i")["structuredContent"]["usage"]==usage and owner not in json.dumps(result) and device not in json.dumps(result))
        # Every linked local help article matches its public repository help text.
        answers={}
        for article_id in ("pair-device","device-offline","call-result","permission-review","legacy-linux"):
            r=call("read_remote_support_article",{"article_id":article_id})
            article=ROOT/"docs/help"/(article_id+".md")
            title,text,*_=article.read_text().split("\n\n")
            answers[article_id]=r["content"][0]["text"]
            check("help article matches linked updated local documentation: "+article_id,
                  r["structuredContent"]["title"]==title.removeprefix("# ") and answers[article_id]==text and r["structuredContent"]["url"].endswith("/docs/help/"+article_id+".md"))
        check("pair help describes named HTTPS and distinct test fixture",all(s in answers["pair-device"] for s in ["named HTTPS","--allow-remote-https","Google OIDC","five minutes","separate isolated fixture"]))
        check("permission help correctly describes exact command and one-use review",all(s in answers["permission-review"] for s in ["--allow-write","--allow-command","--review-command","review_id","never bypasses"]))
        check("legacy help reflects real old kernel and no unsupported platform claims",all(s in answers["legacy-linux"] for s in ["actual signed CentOS 7 Linux 3.10 guest kernel","SHA256SUMS","Windows/macOS device support is not established"]))
        search=call("search_remote_support",{"kind":"problem","query":"permission review command"})
        case=search["structuredContent"]["support_case_id"]
        check("help search returns updated article ID",any(a["article_id"]=="permission-review" for a in search["structuredContent"]["articles"]))
        check("help case reads exact linked article",call("read_remote_support_article",{"article_id":"permission-review","support_case_id":case})["content"][0]["text"]==answers["permission-review"])
        outcome=call("report_remote_support_outcome",{"support_case_id":case,"outcome":"resolved","resolution":"Synthetic fixture verified local permission","attempted_article_ids":["permission-review"]})
        check("support outcome stays independent and local","no vendor service contacted" in outcome["content"][0]["text"])
        assert req("/device/revoke",{"device_id":device})[0]==200
        usage=call("who_am_i")["structuredContent"]["usage"]
        check("revoked devices and their retained call counts excluded",usage["paired_devices"]==0 and usage["retained_remote_calls"]==0 and usage["online_devices"]==0)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
