"""Actual isolated MCP DOCX BOM/ECMAScript whitespace differential."""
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

BIN = pathlib.Path(os.environ.get("AIC_DOCX_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug"))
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



import zipfile
import hashlib
import stat

# Frozen upstream actual DOCX write oracle: exact XML text fragments.
cases={
 "lf": ("# Heading one\nordinary text\n## Second heading\n",
           ["<w:t>Heading one</w:t>",'<w:t xml:space="preserve">ordinary text</w:t>',"<w:t>Second heading</w:t>"]),
 "crlf": ("# Heading one\r\nordinary text\r\n## Second heading\r\n",
           ["<w:t>Heading one</w:t>",'<w:t xml:space="preserve">ordinary text\r</w:t>',"<w:t>Second heading</w:t>"]),
 "interior": ("# Title\r ignored suffix\n# Title\u2028suffix\n# Title\u2029suffix\n",
              ["<w:t>Title</w:t>"]*3),
}
def parts(file):
    with zipfile.ZipFile(file) as z:return {n:z.read(n) for n in z.namelist()}
def test(root,device,baseline):
    for name,(text,expected) in cases.items():
        path=root/(name+".docx")
        def invoke(tool,**args): return call(tool,{"deviceId":device,**args})
        w=invoke("write_file",path=path.name,content=text,mode="rewrite")
        assert not w.get("isError"),w
        before=parts(path);xml=before["word/document.xml"].decode()
        fragments=re.findall(r"<w:t(?: [^>]*)?>[^<]*</w:t>",xml)
        print("CASE",name,json.dumps(fragments,ensure_ascii=True),flush=True)
        read=invoke("read_file",path=path.name);assert not read.get("isError"),read
        outline=read["content"][0]["text"]
        if name=="lf" or not baseline:
            check(name+" exact original fragments",fragments==expected)
            check(name+" original fragments displayed in outline",all(p in outline for p in expected))
        else:
            check(name+" baseline differs from original heading fragment",fragments!=expected)
            if name=="crlf":
                check("baseline CR inserted only into heading texts and ordinary body CR preserved",fragments==["<w:t>Heading one\r</w:t>",expected[1],"<w:t>Second heading\r</w:t>"])
            else:
                check("baseline headings retain CR/LS/PS suffix",fragments==["<w:t>Title\r ignored suffix</w:t>","<w:t>Title\u2028suffix</w:t>","<w:t>Title\u2029suffix</w:t>"])
        original=path.read_bytes();path.chmod(0o640)
        target=expected[0];replacement=target.replace("Heading one" if name!="interior" else "Title","Updated heading")
        occurrences=3 if name=="interior" else 1
        edit=invoke("edit_block",file_path=path.name,old_string=target,new_string=replacement,expected_replacements=occurrences)
        if baseline and name!="lf":
            check(name+" original clean XML edit fragment refused unchanged",edit.get("isError") is True and path.read_bytes()==original)
        else:
            check(name+" original XML edit fragment succeeded",not edit.get("isError"))
            after=parts(path)
            check(name+" unrelated ZIP parts preserved",set(after)==set(before) and all(after[k]==before[k] for k in before if k!="word/document.xml"))
            check(name+" edit updates heading text and preserves rest",after["word/document.xml"].decode()==xml.replace(target,replacement))
        check(name+" file permission preserved",stat.S_IMODE(path.stat().st_mode)==0o640)
        before_invalid=path.read_bytes()
        invalid=invoke("write_file",path=path.name,content="bad\x00text")
        check(name+" invalid XML data refusal unchanged",invalid.get("isError") is True and path.read_bytes()==before_invalid)
        append=invoke("write_file",path=path.name,content="extra",mode="append")
        check(name+" append refusal unchanged",append.get("isError") is True and path.read_bytes()==before_invalid)
    outside=root.parent/"outside.docx";outside.write_text("not authorized")
    (root/"blocked.docx").symlink_to(outside)
    check("outside symlink refusal unchanged",call("write_file",{"deviceId":device,"path":"blocked.docx","content":"bad"}).get("isError") is True and outside.read_text()=="not authorized")
    check("no stage leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))
def main():
    global lab,base
    mode=sys.argv[1];assert mode in ("baseline","candidate")
    with tempfile.TemporaryDirectory(prefix="aic-docx-heading-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"docx-heading-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="docx-heading-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"docx-heading-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            test(root,device,mode=="baseline")
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()
if __name__=="__main__": main()
