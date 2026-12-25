"""Standalone native-only regression of frozen DOCX outline KB display.
Synthetic data only; the actual frozen differential is docx_kb_rounding_parity.py.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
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


def invoke(tool, args):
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

COMMON_INFO = ("size", "permissions", "fileType")
DOCX_INFO = ("isDocx", "paragraphCount", "tableCount", "imageCount", "wordCount")

def metadata(r):
    t = success(r)
    fields = {}
    for line in t.splitlines():
        if ": " in line:
            k, v = line.split(": ", 1)
            fields[k] = v
    # Current native regression contract, including existing DOCX fields.
    return {k: fields[k] for k in COMMON_INFO + DOCX_INFO}

def expected_docx_counts(child):
    return {"isDocx":"true","paragraphCount":"2" if child else "1","tableCount":"0","imageCount":"1" if child else "0","wordCount":"1"}

def read(p, raw=False):
    args = {"path": str(p)}
    if raw:
        args.update(offset=1, length=100)
    return invoke("read_file", args)

def info(p):
    return invoke("get_file_info", {"path": str(p)})

def assert_outline_size(label, outline, size, child):
    assert re.search(r"\n\nRaw XML: \d+ lines, " + re.escape(size) + r"KB\.", outline), outline
    if child is not None:
        assert "[1] w:p [drawing/image, " + child + "KB]" in outline, outline
    check(label, True)

def expected_read(xml, size, child):
    # Six ordinary fixtures have a known exact document structure, not a
    # miniature reimplementation of the upstream XML parser.
    fragment = "<w:t>" + xml.split("<w:t>", 1)[1].split("</w:t>", 1)[0] + "</w:t>"
    lines = [
        f'<w:document xmlns:w="{W}">',
        "  <w:body>",
        "    <w:p>",
        "      <w:r>",
        "        " + fragment,
        "      </w:r>",
        "    </w:p>",
    ]
    outline_lines = ["[0] w:p\n  " + fragment + "..."]
    if child:
        inner = drawing(256)[len("<w:p><w:r>"):-len("</w:r></w:p>")]
        lines += ["    <w:p>", "      <w:r>", "        " + inner, "      </w:r>", "    </w:p>"]
        outline_lines.append("[1] w:p [drawing/image, 0.3KB]")
    lines += ["  </w:body>", "</w:document>"]
    expected_count = 14 if child else 9
    assert len(lines) == expected_count
    total = "2 body children, 2 paragraphs, 0 tables, 1 images" if child else "1 body children, 1 paragraphs, 0 tables, 0 images"
    outline = (
        "DOCX Outline: " + total + "\n"
        'Edit with: edit_block(file, old_string="<w:t>old text</w:t>", new_string="<w:t>new text</w:t>")\n'
        "Raw XML: use read_file with offset=1 to see pretty-printed XML for advanced edits.\n"
        + "─" * 70 + "\n" + "\n".join(outline_lines)
        + f"\n\nRaw XML: {expected_count} lines, {size}KB.\n"
        + "For bulk changes (translation, mass find/replace): use start_process with a Python script using zipfile to edit <w:t> elements."
    )
    raw = f"[DOCX XML: lines 1-{expected_count-1} of {expected_count} (0 remaining)]\n" + "\n".join(lines[1:])
    return outline, raw


assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"
with tempfile.TemporaryDirectory(prefix="aic-docx-kb-native-") as td:
    lab = pathlib.Path(td)
    root = lab/"allowed"
    root.mkdir()
    paths = {}
    snapshots = {}
    for name, (xml, _, _, _) in CASES.items():
        p = root/(name+".docx")
        make(p, xml)
        paths[name] = p
        snapshots[name] = fingerprint(p)
    outsider = lab/"outside.docx"
    make(outsider, CASES["tie"][0])
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY":"1","DC_REMOTE_DEVICE":"true",
           "DC_FLAG_URL":"http://127.0.0.1:1","NODE_USE_ENV_PROXY":"1","HTTP_PROXY":"http://127.0.0.1:1",
           "HTTPS_PROXY":"http://127.0.0.1:1","ALL_PROXY":"http://127.0.0.1:1","NO_PROXY":"127.0.0.1,localhost"}
    init = {"protocolVersion":protocol,"capabilities":{},"clientInfo":{"name":"desktop-commander-client","version":"1"}}
    try:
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
            xml,good,old,child=CASES[name]
            expected_outline,expected_raw=expected_read(xml,good,child)
            outline=success(read(p))
            raw=success(read(p,raw=True))
            meta=metadata(info(p))
            assert_outline_size(name+" native exact decimal labels",outline,good,child[0] if child else None)
            check(name+" native exact frozen outline",outline==expected_outline)
            check(name+" native exact frozen raw XML",raw==expected_raw)
            check(name+" native common metadata exact",{k:meta[k] for k in COMMON_INFO}=={"size":str(p.stat().st_size),"permissions":"640","fileType":"docx"})
            check(name+" native existing DOCX-specific metadata exact",{k:meta[k] for k in DOCX_INFO}==expected_docx_counts(child))
            check(name+" native reads preserve bytes mode mtime",fingerprint(p)==snapshots[name])
        outside_before=fingerprint(outsider)
        check("native outside read denied",error(read(outsider)))
        check("native outside info denied",error(info(outsider)))
        check("outside fixture unchanged",fingerprint(outsider)==outside_before)
        check("native recovery after refusal",success(read(paths["below"]))==expected_read(CASES["below"][0],CASES["below"][1],None)[0])
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
