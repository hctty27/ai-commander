"""Actual isolated MCP Excel OOXML escape newline-edge differential."""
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

BIN = pathlib.Path(os.environ.get("AIC_EXCEL_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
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



import zipfile,shutil
def extract(r):
    assert not r.get("isError"),r
    return json.loads(r["content"][0]["text"].rsplit("\n\n",1)[1])
def main():
    global lab,base
    mode=sys.argv[1];assert mode in ("baseline","baseline22","candidate")
    source=pathlib.Path(sys.argv[2]);original=json.loads(pathlib.Path(sys.argv[3]).read_text())
    with tempfile.TemporaryDirectory(prefix="aic-excel-escape-edge-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir();p=root/"escapes-edges.xlsx";shutil.copyfile(source,p)
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"excel-escape-edge-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="excel-escape-edge-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"excel-escape-edge-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            def invoke(tool,**args):return call(tool,{"deviceId":device,**args})
            before=p.read_bytes()
            read=extract(invoke("read_file",path=p.name,range="Escapes!A1:N1"))
            assert len(read)==1 and len(read[0])==14
            for i,(a,b) in enumerate(zip(original,read[0])):
                print(chr(ord("A")+i)+"1",json.dumps(a,ensure_ascii=True),json.dumps(b,ensure_ascii=True),"MATCH" if a==b else "DIFF",flush=True)
            differences={i for i,(a,b) in enumerate(zip(original,read[0])) if a!=b}
            expected_diffs=(set(range(14)) if mode=="baseline" else {6,13} if mode=="baseline22" else set())
            check("exact frozen edge differences for selected version",differences==expected_diffs)
            expected_g1=original[6] if mode=="candidate" else "A\r\nB_x000D_C"
            expected_n1=original[13] if mode=="candidate" else "uncoded\rline"
            check("literal inline/shared newline semantics",read[0][6]==expected_g1 and read[0][13]==expected_n1)
            check("independent simple inline CRLF page",extract(invoke("read_file",path=p.name,range="Escapes!G1:G1"))==[[expected_g1]])
            check("independent shared CR without escape marker",extract(invoke("read_file",path=p.name,range="Escapes!N1:N1"))==[[expected_n1]])
            check("read preserves source bytes",p.read_bytes()==before)
            merged=extract(invoke("read_file",path=p.name,range="Escapes!J1:J1"))
            check("merged selected child uses same raw master",merged==[[read[0][8]]])
            check("repeated shared refs use same raw values",read[0][0]==read[0][7]==read[0][8]==read[0][9])
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()
if __name__=="__main__":main()
