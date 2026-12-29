"""Actual isolated MCP Excel OOXML escape differential."""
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
    with tempfile.TemporaryDirectory(prefix="aic-excel-escape-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir();p=root/"escapes.xlsx";shutil.copyfile(source,p)
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"excel-escape-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="excel-escape-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"excel-escape-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            def invoke(tool,**args): return call(tool,{"deviceId":device,**args})
            before=p.read_bytes()
            read=extract(invoke("read_file",path=p.name,range="Escapes!A1:S1"))
            assert len(read)==1 and len(read[0])==19
            actual=read[0]
            for i,(a,b) in enumerate(zip(original,actual)):
                print(chr(ord("A")+i)+"1",json.dumps(a,ensure_ascii=True),json.dumps(b,ensure_ascii=True),"MATCH" if a==b else "DIFF",flush=True)
            known_escape_diffs={0,1,6,7,13}
            differences={i for i,(a,b) in enumerate(zip(original,actual)) if a!=b}
            expected_diffs=({18}|known_escape_diffs if mode=="baseline" else {18} if mode=="baseline22" else set())
            check("exact frozen differences for selected version",differences==expected_diffs)
            expected_s1=None if mode=="candidate" else ""
            check("simple inline empty matches selected version",original[18] is None and actual[18]==expected_s1)
            check("independent simple inline empty page",extract(invoke("read_file",path=p.name,range="Escapes!S1:S1"))==[[expected_s1]])
            check("independent shared empty page stays literal empty",extract(invoke("read_file",path=p.name,range="Escapes!K1:K1"))==[[""]])
            check("normal marker-free page",extract(invoke("read_file",path=p.name,range="Escapes!J1:K1"))==[[" ordinary spaced ",""]])
            check("simple inline and split rich tokens remain literal",actual[2:6]==original[2:6])
            check("plain t=str and formula cache remain literal",actual[11:13]==original[11:13])
            check("read preserves source bytes",p.read_bytes()==before)
            with zipfile.ZipFile(p) as z: old={k:z.read(k) for k in z.namelist()}
            edit=invoke("edit_block",file_path=p.name,range="Escapes!P1",content=[[456]])
            assert not edit.get("isError"),edit
            with zipfile.ZipFile(p) as z: new={k:z.read(k) for k in z.namelist()}
            check("adjacent edit preserves shared strings and all unrelated ZIP entries",set(new)==set(old) and all(new[k]==old[k] for k in old if k!="xl/worksheets/sheet1.xml"))
            before_formula=re.search(rb'<c r="M1".*?</c>',old["xl/worksheets/sheet1.xml"]).group(0)
            after_formula=re.search(rb'<c r="M1".*?</c>',new["xl/worksheets/sheet1.xml"]).group(0)
            check("adjacent edit retains exact formula/cache XML",before_formula==after_formula)
            reread=extract(invoke("read_file",path=p.name,range="Escapes!A1:S1"))
            expected=actual[:];expected[15]=456
            check("only adjacent numeric cell value changed",reread==[expected])
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()
if __name__=="__main__":main()
