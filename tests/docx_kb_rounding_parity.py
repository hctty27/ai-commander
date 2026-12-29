"""Actual frozen DOCX outline one-decimal UTF-16 KB rounding parity. Synthetic only."""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import selectors
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zlib
from docx_metadata_parity import DOCX_KEYS, LEGACY_KEYS, public_info_fields, worker_metadata, run as metadata_regression

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
UPSTREAM = pathlib.Path(sys.argv[2]).resolve()
REPORT = pathlib.Path(sys.argv[3]).resolve() if len(sys.argv) > 3 else None

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
oseq = 0
original_pending = bytearray()
session = None
protocol = "2025-11-25"


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def start(args, **kwargs):
    p = subprocess.Popen([str(arg) for arg in args], **kwargs)
    procs.append(p)
    return p


def log(name):
    f = (lab / name).open("w")
    logs.append(f)
    return f


def req(path, data=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if data.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    q = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(), headers=headers)
    try:
        response = http.open(q, timeout=10)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            body = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            body = json.loads(raw) if raw else {}
        return response.status, body, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, body, headers = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in body, (st, body)
    session = headers.get("Mcp-Session-Id") or session
    if method == "initialize":
        protocol = body["result"]["protocolVersion"]
    return body["result"]


def orig_rpc(method, params=None, notification=False):
    global oseq
    oseq += 1
    msg = {"jsonrpc": "2.0", "method": method}
    if not notification:
        msg["id"] = oseq
    if params is not None:
        msg["params"] = params
    original.stdin.write((json.dumps(msg) + chr(10)).encode())
    original.stdin.flush()
    if notification:
        return None
    # Linux-only isolated harness. Bound real stdio even on pathological
    # synthetic paths, rather than blocking on an unbounded readline.
    deadline = time.monotonic() + 12
    with selectors.DefaultSelector() as sel:
        sel.register(original.stdout.fileno(), selectors.EVENT_READ)
        while True:
            while b"\n" in original_pending:
                raw, _, remain = original_pending.partition(b"\n")
                original_pending[:] = remain
                try:
                    response = json.loads(raw)
                except ValueError:
                    continue
                if response.get("id") == oseq:
                    assert "result" in response, response
                    return response["result"]
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not sel.select(remaining):
                raise TimeoutError("bounded actual original stdio RPC timed out: " + method)
            chunk = os.read(original.stdout.fileno(), 65536)
            assert chunk, "actual frozen stdio dispatcher exited"
            original_pending.extend(chunk)
            assert len(original_pending) <= 2 * 1024 * 1024, "original synthetic response exceeded bound"


def invoke(tool, args, original=False):
    if original:
        return orig_rpc("tools/call", {"name": tool, "arguments": args})
    r = rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})
    call_id = r.get("structuredContent", {}).get("call_id")
    if call_id:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            current = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
            result = current.get("structuredContent", {}).get("result")
            if result:
                return result
            time.sleep(.05)
        raise TimeoutError("synthetic native tool timeout")
    return r


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


MODE = sys.argv[1]
assert MODE in ("baseline", "candidate", "info-candidate")
assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"



def bounded_logs(exe, args, marker, env=None):
    f = log("proc-" + str(len(procs)) + ".log")
    p = start([exe, *args], env=env, stdout=f, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if p.poll() is not None:
            raise AssertionError("synthetic process exited before ready")
        data = pathlib.Path(f.name).read_text()
        if marker in data:
            return data
        time.sleep(.05)
    raise TimeoutError("synthetic process startup deadline")



import zipfile
import xml.etree.ElementTree as ET

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
OPEN = f'<w:document xmlns:w="{W}"><w:body>'
CLOSE = '</w:body></w:document>'
PARA = '<w:p><w:r><w:t>'
END_PARA = '</w:t></w:r></w:p>'

def units(s):
    return len(s.encode("utf-16-le")) // 2

def drawing(n):
    # Existing ordinary empty-drawing fixture, valid XML whitespace padding
    # inside the empty element's opening tag. No images or external targets.
    a = '<w:p><w:r><w:drawing'
    b = '/></w:r></w:p>'
    s = a + ' ' * (n - units(a+b)) + b
    assert units(s) == n
    return s

def xml_at(n, seed="A", child=""):
    fixed = OPEN + PARA + seed + END_PARA + child + CLOSE
    xml = OPEN + PARA + seed + "x" * (n-units(fixed)) + END_PARA + child + CLOSE
    assert units(xml) == n
    ET.fromstring(xml)
    return xml

# One-unit neighbors and opposite half tie, including a UTF-16 / UTF-8
# distinction and an independent child-label tie in an untied document.
CASES = {
    "below": (xml_at(1279), "1.2", "1.2", None),
    "tie": (xml_at(1280), "1.3", "1.2", None),
    "above": (xml_at(1281), "1.3", "1.3", None),
    "odd-tie": (xml_at(1792), "1.8", "1.8", None),
    "unicode-tie": (xml_at(1280, "中文🙂"), "1.3", "1.2", None),
    "child-tie": (xml_at(1281, "A", drawing(256)), "1.3", "1.3", ("0.3", "0.2")),
}
assert len(CASES["unicode-tie"][0].encode("utf-8")) != units(CASES["unicode-tie"][0])

def make(path, xml):
    parts = {
        "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": xml,
    }
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in parts.items():
            ET.fromstring(value)
            z.writestr(name, value.encode("utf-8"))
    path.chmod(0o640)
    os.utime(path, ns=(1600000000000000000, 1600000000000000000))

def fingerprint(p):
    return (hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns)

def success(r):
    assert not error(r), r
    return text(r)

def expected_docx_counts(child):
    return {"isDocx": True, "paragraphCount": 2 if child else 1,
            "tableCount": 0, "imageCount": 1 if child else 0, "wordCount": 1}


def read(p, orig=False, raw=False):
    args = {"path": str(p)}
    if raw:
        args.update(offset=1, length=100)
    return invoke("read_file", args, original=orig)

def info(p, orig=False):
    return invoke("get_file_info", {"path": str(p)}, original=orig)

def assert_outline_size(label, outline, size, child):
    assert re.search(r"\n\nRaw XML: \d+ lines, " + re.escape(size) + r"KB\.", outline), outline
    if child is not None:
        assert "[1] w:p [drawing/image, " + child + "KB]" in outline, outline
    check(label, True)

def baseline_outline(original, good, old, child):
    # Change precisely the observed decimal labels, never any other field.
    expect = original
    if good != old:
        expect, count = re.subn(r"(\n\nRaw XML: \d+ lines, )" + re.escape(good) + r"KB\.", lambda m: m.group(1)+old+"KB.", expect)
        assert count == 1
    if child:
        a = "[1] w:p [drawing/image, " + child[0] + "KB]"
        b = "[1] w:p [drawing/image, " + child[1] + "KB]"
        assert expect.count(a) == 1
        expect = expect.replace(a, b, 1)
    return expect

report = {"mode": MODE, "original_commit": sha, "original": {}, "native": {}}
with tempfile.TemporaryDirectory(prefix="aic-docx-kb-") as td:
    lab = pathlib.Path(td)
    root = lab/"allowed"
    root.mkdir()
    paths = {}
    for name, (xml, _, _, _) in CASES.items():
        p = root/(name+".docx")
        make(p, xml)
        paths[name] = p
    outsider = lab/"outside.docx"
    make(outsider, CASES["tie"][0])
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
           "DC_FLAG_URL":"http://127.0.0.1:1","NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:1",
           "HTTPS_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    home = lab/"reference-home"
    config = home/".claude-server-commander"
    config.mkdir(parents=True)
    (config/"config.json").write_text(json.dumps({"allowedDirectories":[str(root)],"telemetryEnabled":False,
        "pendingWelcomeOnboarding":False,"welcomeOnboardingEligible":False,"fileReadLineLimit":1000,
        "fileWriteLineLimit":50,"defaultShell":"/bin/sh","blockedCommands":["*"]}))
    init = {"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
        original = start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
            env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialized",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen synthetic root",str(root) in text(invoke("get_config",{},original=True)))
        warm_path = paths["below"]
        warm_before = fingerprint(warm_path)
        transient = ("Error: Can't read below.docx yet: Desktop Commander is still "
                     "loading its DOCX support (it starts right after launch). Try again in a few seconds.")
        deadline = time.monotonic()+30
        while True:
            warm = read(warm_path,True)
            if not error(warm):
                check("actual frozen DOCX support ready", "DOCX Outline:" in text(warm))
                break
            assert text(warm) == transient, warm
            assert time.monotonic() < deadline, "frozen DOCX readiness timed out"
            time.sleep(1)
        check("original readiness read preserves bytes mode mtime", fingerprint(warm_path)==warm_before)
        # Collect and verify every actual frozen response before native starts.
        for name, p in paths.items():
            _, good, old, child = CASES[name]
            before = fingerprint(p)
            outline = success(read(p,True))
            raw = success(read(p,True,True))
            meta = public_info_fields(info(p,True), p)
            assert_outline_size(name+" original exact decimal labels",outline,good,child[0] if child else None)
            check(name+" original outline body text count", "DOCX Outline: "+("2 body children, 2 paragraphs, 0 tables, 1 images" if child else "1 body children, 1 paragraphs, 0 tables, 0 images") in outline)
            check(name+" original raw XML contains unchanged paragraph and document tags","[DOCX XML:" in raw and "<w:t>" in raw and "</w:document>" in raw)
            check(name+" original legacy metadata exact expected and DOCX-specific fields absent",tuple(meta) == LEGACY_KEYS and all(k not in meta for k in DOCX_KEYS))
            check(name+" original read/info preserve bytes mode mtime",fingerprint(p)==before)
            report["original"][name]={"outline":outline,"raw":raw,"metadata":meta,"fingerprint":before}
        print("PASS all actual original-first gates",flush=True)
        server_log=bounded_logs(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",{**env,"AIC_TEST_OWNER_TOKEN":owner})
        base="http://"+re.search(r"127\.0\.0\.1:\d+",server_log).group(0)
        agent_log=bounded_logs(BIN/"agent",[base,root,"docx-kb","--state-dir",lab/"agent-state"],"Pairing code:",env)
        code=re.search(r"Pairing code: ([A-Z0-9]+)",agent_log).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        deadline=time.monotonic()+30
        device=None
        while time.monotonic()<deadline:
            device=next((d["id"] for d in req("/devices")[1] if d["device_name"]=="docx-kb" and d["status"]=="online"),None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize",init)
        req("/mcp",{"jsonrpc":"2.0","method":"notifications/initialized"},mcp=True)
        for name,p in paths.items():
            _,good,old,child=CASES[name]
            reference=report["original"][name]
            outline=success(read(p))
            raw=success(read(p,False,True))
            meta=public_info_fields(info(p), p, historical=MODE!="info-candidate")
            expected=baseline_outline(reference["outline"],good,old,child) if MODE=="baseline" else reference["outline"]
            check(name+" native exact selected outline",outline==expected)
            check(name+" native raw unchanged",raw==reference["raw"])
            check(name+" native legacy metadata matches original",
                  {k:meta[k] for k in LEGACY_KEYS}==reference["metadata"])
            if MODE == "info-candidate":
                check(name+" native exact public legacy metadata, no DOCX-only fields",
                      meta==reference["metadata"] and tuple(meta)==LEGACY_KEYS
                      and all(k not in meta for k in DOCX_KEYS))
            else:
                check(name+" historical native DOCX-only fields exactly differ from original",
                      {k:meta[k] for k in DOCX_KEYS}==
                      {k:(str(v).lower() if type(v) is bool else str(v)) for k,v in expected_docx_counts(child).items()}
                      and all(k not in reference["metadata"] for k in DOCX_KEYS))
            check(name+" native internal DOCX-specific counts exactly retained",
                  worker_metadata(BIN/"agent",p)=={"status":"Ok","result":expected_docx_counts(child)})
            check(name+" native reads preserve bytes mode mtime",fingerprint(p)==reference["fingerprint"])
            should_differ=MODE=="baseline" and (good!=old or child is not None)
            check(name+" native mismatch only expected decimal labels",(outline!=reference["outline"])==should_differ)
            report["native"][name]={"outline":outline,"raw":raw,"metadata":meta}
        if MODE == "info-candidate":
            # Existing smoke fixture tests retain every internal metadata
            # count/guard gate, plus public omission for each fixture.
            metadata_regression(root, device, invoke, check, agent=BIN/"agent")
        outside_before=fingerprint(outsider)
        check("native outside read denied",error(read(outsider)))
        check("native outside info denied",error(info(outsider)))
        check("outside fixture unchanged",fingerprint(outsider)==outside_before)
        check("native recovery after refusal",success(read(paths["below"]))==report["original"]["below"]["outline"])
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
        if REPORT:REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
