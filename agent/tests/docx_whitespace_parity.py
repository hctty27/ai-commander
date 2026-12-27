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
from docx_metadata_parity import DOCX_KEYS, LEGACY_KEYS, public_info_fields, worker_metadata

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


def test(root, device, call, check, reference, baseline=False):
    target = root / "unicode.docx"
    parts = reference["parts"]

    def seed(path, values):
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, part in values.items():
                archive.writestr(name, part.encode("utf-8"))
        path.chmod(0o640)

    seed(target, parts)
    before = target.read_bytes()

    def invoke(tool, **args):
        return call(tool, {"deviceId": device, **args})

    def read(**args):
        r = invoke("read_file", path=target.name, **args)
        assert not r.get("isError"), r
        return r["content"][0]["text"]

    raw = read(offset=1, length=1000)
    check(("baseline mismatch" if baseline else "candidate exact") + " DOCX raw BOM prolog indentation", (raw == reference["raw"]) != baseline)
    outline_response=invoke("read_file", path=target.name)
    if baseline:
        check("baseline BOM outline fails on XML body slice despite valid package", outline_response.get("isError") is True and "invalid DOCX body" in outline_response["content"][0]["text"])
        check("baseline unexpectedly indents XML by two spaces", raw.split("\n")[1].startswith("  <w:document"))
    else:
        check("candidate exact BOM outline", not outline_response.get("isError") and outline_response["content"][0]["text"]==reference["outline"])
    no_bom=root/"no-bom.docx"
    seed(no_bom,{**parts,"word/document.xml":parts["word/document.xml"][1:]})
    no_bom_before=no_bom.read_bytes()
    r=invoke("read_file",path=no_bom.name)
    assert not r.get("isError"),r
    plain=r["content"][0]["text"]
    check(("baseline mismatch" if baseline else "candidate exact") + " DOCX no-BOM NEL/BOM outline paragraph/table/header/footer", (plain == reference["noBomOutline"]) != baseline)
    check("no-BOM document remains unchanged",no_bom.read_bytes()==no_bom_before)
    if baseline:
        check("baseline treats BOM as text and NEL as whitespace", "[1] w:p\n  <w:t xml:space=\"preserve\">\ufeff</w:t>" in plain and "[2] w:p (empty)" in plain)
    info = invoke("get_file_info", path=target.name)
    fields = public_info_fields(info, target, historical=baseline)
    if baseline:
        # This path remains reproducible for the historical whitespace baseline.
        check("historical public DOCX metadata exact raw counts", all(fields.get(k) == (str(v).lower() if type(v) is bool else str(v)) for k,v in reference["metadata"].items()))
    else:
        check("DOCX public info matches frozen legacy fields and omits internal counts",
              tuple(fields) == LEGACY_KEYS and not any(k in fields for k in DOCX_KEYS))
    check("DOCX internal metadata exact raw counts unchanged",
          worker_metadata(BIN/"agent", target) == {"status": "Ok", "result": reference["metadata"]})
    check("DOCX read-only and mode unchanged", target.read_bytes()==before and target.stat().st_mode&0o777==0o640)

    def edit(old, new, expected=1, path=target.name):
        return invoke("edit_block",file_path=path,old_string=old,new_string=new,expected_replacements=expected)

    edit_result = edit(reference["old"], reference["replacement"])
    if baseline:
        check("baseline original multiline edit string fails without rewriting", edit_result.get("isError") is True and target.read_bytes()==before)
        # Re-run simple XML fragment not affected by indentation; isolates the compaction discrepancy.
        simple=edit("<w:t>中文</w:t>", "<w:t>修改\n\u0085tail</w:t>")
        assert not simple.get("isError"), simple
        with zipfile.ZipFile(target) as a:
            updated = a.read("word/document.xml").decode("utf-8")
        check("baseline compaction loses NEL instead of original preservation", "<w:t>修改tail</w:t>" in updated and "<w:t>修改\u0085tail</w:t>" not in updated)
        return

    check("candidate original multiline edit string succeeds", not edit_result.get("isError"))
    with zipfile.ZipFile(target) as archive:
        actual = {name: archive.read(name).decode("utf-8") for name in archive.namelist()}
    check("candidate exact original compacted XML, BOM stripped and NEL retained, all unrelated parts unchanged", actual == reference["afterParts"])
    check("candidate exact post-edit outline", read() == reference["afterOutline"])
    check("candidate preserves ordinary existing mode", target.stat().st_mode&0o777==0o640)
    updated = target.read_bytes()
    invalid = edit("</w:body>", "</w:wrong>")
    check("invalid XML replacement rejected without mutation", invalid.get("isError") is True and target.read_bytes()==updated)
    missing = edit("no such fixture", "unused")
    check("nonmatching edit rejected without mutation", missing.get("isError") is True and target.read_bytes()==updated)
    ambiguous = edit("<w:t xml:space=\"preserve\">", "<w:t>", 1)
    check("ambiguous count refused without mutation", ambiguous.get("isError") is True and target.read_bytes()==updated)
    unsafe = root / "unsafe.docx"
    seed(unsafe,{**parts,"../outside-fixture.txt":"never extracted"})
    before_unsafe=unsafe.read_bytes()
    check("unsafe ZIP path rejected unchanged",edit("中文","different",path=unsafe.name).get("isError") is True and unsafe.read_bytes()==before_unsafe and not (root.parent/"outside-fixture.txt").exists())
    invalid_bom=root/"double-bom.docx"
    seed(invalid_bom,{**parts,"word/document.xml":"\ufeff"+parts["word/document.xml"]})
    invalid_bytes=invalid_bom.read_bytes()
    check("invalid extra BOM cannot bypass outline XML validation",invoke("read_file",path=invalid_bom.name).get("isError") is True and invalid_bom.read_bytes()==invalid_bytes)
    check("no stage leftovers",all(not p.name.startswith(".ai-commander-") for p in root.iterdir()))

def main():
    global lab, base
    mode=sys.argv[1]
    assert mode in ("baseline","candidate")
    reference=json.loads(pathlib.Path(sys.argv[2] if len(sys.argv)>2 else pathlib.Path(__file__).with_name("docx_whitespace_reference.json")).read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="aic-docx-whitespace-") as td:
        lab=pathlib.Path(td);root=lab/"allowed";root.mkdir()
        try:
            server,server_log=start(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{"AIC_TEST_OWNER_TOKEN":owner})
            base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
            agent,out=start(BIN/"agent",[base,root,"document-whitespace-fixture","--allow-write","--state-dir",lab/"agent-state"],"Pairing code:")
            code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
            assert req("/device/approve",{"user_code":code})[0]==200
            device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["device_name"]=="document-whitespace-fixture" and d["status"]=="online"),None))
            rpc("initialize",{"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"document-whitespace-fixture","version":"1"}})
            req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
            test(root,device,call,check,reference,mode=="baseline")
        finally:
            for proc in reversed(procs):
                proc.terminate()
                try:proc.wait(4)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
            for log in logs:log.close()

if __name__=="__main__":
    main()
