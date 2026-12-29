"""Structured edit widget response parity and unchanged document bytes."""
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
import shutil
import zipfile
import xml.etree.ElementTree as ET

mode=sys.argv[1]
assert mode in ("baseline","candidate")
digest_file=pathlib.Path(sys.argv[2])
fixture_dir=pathlib.Path(__file__).parent
xref=json.loads((fixture_dir/"excel_range_fixture.json").read_text())
pref=json.loads((fixture_dir/"pdf_page_fixture.json").read_text())
ns="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
main=f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>old XML</w:t></w:r></w:p></w:body></w:document>'
parts={"word/document.xml":main.encode(),"word/media/image.bin":b"\x00\xffsynthetic","word/styles.xml":b"<styles/>"}
def seed(root):
    root.mkdir()
    for variant in ("ui","llm"):
        d=root/(variant+".docx")
        with zipfile.ZipFile(d,"w",compression=zipfile.ZIP_DEFLATED) as z:
            for n,b in parts.items():
                z.writestr(zipfile.ZipInfo(n,date_time=(2020,1,1,0,0,0)),b)
        (root/(variant+".xlsx")).write_bytes(base64.b64decode(xref["initial"]))
        (root/(variant+".pdf")).write_bytes(base64.b64decode(pref["main"]))
        (root/(variant+"-inplace.pdf")).write_bytes(base64.b64decode(pref["main"]))
        (root/(variant+"-inplace.pdf")).chmod(0o640)
        for ext in ("docx","xlsx","pdf"):
            (root/(variant+"."+ext)).chmod(0o640)
def normalize(value, root):
    return json.loads(json.dumps(value,ensure_ascii=False).replace(str(root),"<ROOT>"))
def parts_of(p):
    with zipfile.ZipFile(p) as z:
        return {n:z.read(n) for n in z.namelist()}

with tempfile.TemporaryDirectory(prefix="aic-doc-response-") as td:
    lab=pathlib.Path(td);root=lab/"allowed";seed(root)
    outside=lab/"outside.pdf";outside.write_bytes(b"external sentinel")
    if len(sys.argv)>3:
        refroot=lab/"upstream-allowed";seed(refroot)
        home=lab/"upstream-home";home.mkdir()
        config=home/".claude-server-commander";config.mkdir()
        (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(refroot)],"telemetryEnabled":False,"fileReadLineLimit":1000,"fileWriteLineLimit":50}))
        out=lab/"reference.json"
        run_ref=subprocess.run(["node",str(fixture_dir/"upstream_document_response_parity.mjs"),str(pathlib.Path(sys.argv[3]).resolve()),str(refroot),str(out),str(fixture_dir/"excel_range_fixture.json")],
            env={**os.environ,"HOME":str(home),"DO_NOT_TRACK":"1"},capture_output=True,text=True,timeout=90)
        assert run_ref.returncode==0,(run_ref.stdout,run_ref.stderr)
        expected=normalize(json.loads(out.read_text()),refroot)
        check("actual frozen DOCX/XLSX/PDF handlers observed",True)
    else:
        expected=None
    try:
        server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent,out=start(BIN/"agent",[base,root,"document-response-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="document-response-fixture" and d["status"]=="online"),None))
        rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"document-response-fixture","version":"1"}})
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        def invoke(name,args):
            return call(name,{"deviceId":device,**args})
        def edit(path,**kw):
            return invoke("edit_block",{"file_path":str(path),**kw})
        actual={};digest={}
        for variant in ("ui","llm"):
            dp=root/(variant+".docx");xp=root/(variant+".xlsx");pp=root/(variant+".pdf");out=root/(variant+"-out.pdf")
            inplace=root/(variant+"-inplace.pdf")
            d0=parts_of(dp);x0=parts_of(xp);p0=sha(pp)
            actual[variant+"-docx"]=edit(dp,old_string="old XML",new_string="new XML",origin=variant)
            actual[variant+"-xlsx"]=edit(xp,**xref["edits"][0],origin=variant)
            actual[variant+"-pdf"]=edit(pp,range="pages",content=[{"type":"delete","pageIndexes":[1]}],options={"outputPath":str(out)},origin=variant)
            actual[variant+"-inplace"]=edit(inplace,range="pages",content=[{"type":"delete","pageIndexes":[1]}],origin=variant)
            for key in [variant+"-docx",variant+"-xlsx",variant+"-pdf",variant+"-inplace"]:
                assert not actual[key].get("isError"),(key,actual[key])
            d1=parts_of(dp);x1=parts_of(xp)
            check(variant+" DOCX content and unchanged members",d1["word/document.xml"]==d0["word/document.xml"].replace(b"old XML",b"new XML") and all(d1[k]==v for k,v in d0.items() if k!="word/document.xml") and set(d1)==set(d0) and dp.stat().st_mode&0o777==0o640)
            check(variant+" XLSX target sheet updated, other package members untouched",x1["xl/worksheets/sheet1.xml"]!=x0["xl/worksheets/sheet1.xml"] and all(x1[k]==v for k,v in x0.items() if k!="xl/worksheets/sheet1.xml") and set(x1)==set(x0) and xp.stat().st_mode&0o777==0o640)
            # Verify actual typed cell values, not just a changed archive.
            rr=invoke("read_file",{"path":str(xp),"sheet":"My Sheet","range":"B2:C3"})
            assert not rr.get("isError"),rr
            cells=json.loads(rr["content"][0]["text"].split("\n\n")[-1])
            check(variant+" XLSX intended typed cells",cells[0]==["新 & <",True])
            rr=invoke("read_file",{"path":str(out)})
            assert not rr.get("isError"),rr
            pages=[x["text"].split(" -->\n",1)[1].strip() for x in rr["content"][1:] if x["type"]=="text"]
            check(variant+" PDF output pages and source checksum",pages==["Alpha","Gamma"] and sha(pp)==p0)
            rr=invoke("read_file",{"path":str(inplace)})
            assert not rr.get("isError"),rr
            ipages=[x["text"].split(" -->\n",1)[1].strip() for x in rr["content"][1:] if x["type"]=="text"]
            check(variant+" PDF in-place edited and original mode retained",ipages==["Alpha","Gamma"] and inplace.stat().st_mode&0o777==0o640)
            for file in [dp,xp,pp,out,inplace]:
                digest[file.name]=sha(file)
            if variant=="ui":
                bad_doc=edit(dp,old_string="new XML",new_string="bad",expected_replacements=2,origin="ui")
                bad_excel=edit(xp,range="'My Sheet'!A1",content="not an array",origin="ui")
                bad_pdf=edit(pp,range="pages",content=[{"type":"delete","pageIndexes":[999]}],options={"outputPath":str(root/"bad.pdf")},origin="ui")
                escaped=edit(pp,range="pages",content=[{"type":"delete","pageIndexes":[0]}],options={"outputPath":str(outside)},origin="ui")
                check("failed and escaped UI edits emit no success metadata",all(r.get("isError") is True and "structuredContent" not in r for r in [bad_doc,bad_excel,bad_pdf,escaped]))
                check("failed/escaped attempts preserve existing checksums",all(sha(root/name)==digest[name] for name in [dp.name,xp.name,pp.name,out.name]) and not (root/"bad.pdf").exists() and outside.read_bytes()==b"external sentinel")
        def comparable(resp):
            assert not resp.get("isError"),resp
            return {k:resp[k] for k in ["content","structuredContent"] if k in resp}
        actual=normalize({k:comparable(v) for k,v in actual.items()},root)
        if expected:
            expected={k:comparable(v) for k,v in expected.items()}
            for key in sorted(actual):
                match=actual[key]==expected[key]
                # Separate-output PDF deliberately names and previews the actual
                # output instead of upstream's misleading input path.
                expect_match=(mode=="candidate" and not key.endswith("-pdf")) or key in ("llm-docx","llm-xlsx")
                label=("unchanged " if mode=="baseline" and expect_match else
                       "candidate exact " if mode=="candidate" and expect_match else
                       "intentional output-path difference " if mode=="candidate" else "baseline mismatch ")
                check(label+key,match==expect_match)
        if mode=="baseline":
            digest_file.write_text(json.dumps(digest))
        else:
            if digest_file.exists():
                check("candidate output bytes exactly match baseline for all 10 source/output files",digest==json.loads(digest_file.read_text()))
            for ext in ("docx","xlsx"):
                check("UI success metadata "+ext,actual["ui-"+ext]["structuredContent"]=={"fileName":"ui."+ext,"filePath":"<ROOT>/ui."+ext,"fileType":"unsupported"})
                check("LLM has no widget metadata "+ext,"structuredContent" not in actual["llm-"+ext])
            check("UI in-place PDF metadata",actual["ui-inplace"]["structuredContent"]=={"fileName":"ui-inplace.pdf","filePath":"<ROOT>/ui-inplace.pdf","fileType":"unsupported"})
            check("UI separate PDF metadata names actual output",actual["ui-pdf"]["structuredContent"]=={"fileName":"ui-out.pdf","filePath":"<ROOT>/ui-out.pdf","fileType":"unsupported"})
            for variant in ("ui","llm"):
                check("separate PDF reports actual output not changed input "+variant,actual[variant+"-pdf"]["content"][0]["text"]=="Successfully wrote PDF to <ROOT>/"+variant+"-out.pdf")
            check("LLM PDF has no widget metadata",all("structuredContent" not in actual[k] for k in ("llm-pdf","llm-inplace")))
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:proc.wait(4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
        for log in logs:log.close()
