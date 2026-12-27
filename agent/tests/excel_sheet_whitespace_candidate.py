"""Original-first actual worksheet-name whitespace display parity baseline.
Frozen DesktopCommanderMCP v0.3.9 and exact stage39 native binary.
Only self-contained synthetic regular XLSX/XLSM files; no product changes.
"""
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
import time
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ["AIC_BIN"]).resolve()
OLD_BIN = pathlib.Path(os.environ["AIC_OLD_BIN"]).resolve()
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
assert MODE == "candidate"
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



NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
STYLE = '<styleSheet xmlns="'+NS+'"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
SHEET = "xl/worksheets/sheet1.xml"
def sheet_xml(input_rows):
    rows = []
    for r, values in enumerate(input_rows, 1):
        cells = []
        for c, (kind, value) in enumerate(values):
            ref = chr(65 + c) + str(r)
            if kind == "s":
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{value}</t></is></c>')
            else:
                cells.append(f'<c r="{ref}"><v>{value}</v></c>')
        rows.append(f'<row r="{r}">' + ''.join(cells) + '</row>')
    return f'<worksheet xmlns="{NS}"><sheetData>' + ''.join(rows) + '</sheetData></worksheet>'


def zip_parts(path, parts):
    # All XML fixtures are ordinary self-contained documents, without external
    # relationships, embedded VBA, network resources, or live user material.
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in parts.items():
            ET.fromstring(value)
            z.writestr(name, value.encode("utf-8"))


def make_excel(path, input_rows, sheet, macro_enabled=False):
    prefix = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    workbook_type = "application/vnd.ms-excel.sheet.macroEnabled.main+xml" if macro_enabled else prefix + "sheet.main+xml"
    types = f'<Types xmlns="{TYPES}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    types += f'<Override PartName="/xl/workbook.xml" ContentType="{workbook_type}"/>'
    for name, typ in [(SHEET, "worksheet+xml"), ("xl/styles.xml", "styles+xml")]:
        types += f'<Override PartName="/{name}" ContentType="{prefix}{typ}"/>'
    # A macro-enabled package envelope only; no macros/code are embedded.
    zip_parts(path, {
        "[Content_Types].xml": types + "</Types>",
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets><sheet name="{sheet}" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{REL}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": STYLE,
        SHEET: sheet_xml(input_rows),
    })



def tblock(value):
    return {"type": "text", "text": value}


# Keep numeric lexemes as a distinct type. Reconstruct the entire raw
# payload and assert exact equality before comparing; numeric float parsing
# is used only to classify distinct wire representations, never for equality.
class Numeric(str):
    pass


def raw_token(value):
    if isinstance(value, Numeric):
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def payload(grid):
    return "[" + ",".join("[" + ",".join(raw_token(x) for x in row) + "]" for row in grid) + "]"


def page_prefix(path, sheet, example, pagination=""):
    return (f"[Sheet: '{sheet}' from {path}]{pagination}\n"
            f'[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {{range: "{example}!E5", content: [[newValue]]}}). read_file accepts the same range form, or pass sheet + range separately.]\n\n')


def result_for(path,sheet,example,body,ui=False,pagination=""):
    out={"content":[tblock(page_prefix(path,sheet,example,pagination)+body)]}
    if ui:
        out["structuredContent"]={"fileName":path.name,"filePath":str(path),"fileType":"unsupported"}
    return out


def compact_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode),
            path.stat().st_mtime_ns)


def info_view(result):
    assert not error(result) and len(result["content"]) == 1 and "structuredContent" not in result
    out = []
    for line in text(result).removesuffix("\n").split("\n"):
        if line.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = line.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z")
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            line = key + ": <ISO timestamp>"
        out.append(line)
    return out


def expected_info(path, inputs, sheet):
    return [f"size: {path.stat().st_size}", "created: <ISO timestamp>", "modified: <ISO timestamp>",
            "accessed: <ISO timestamp>", "isDirectory: false", "isFile: true", "permissions: 640",
            "fileType: excel", "sheets: ", f"  [0] {{ name: {sheet}, rowCount: {len(inputs)}, colCount: {len(inputs[0])} }}", "isExcelFile: true"]


def response_equal(actual, expected, label):
    if actual != expected:
        print("DIFFERENCE", label, json.dumps({
            "actual_prefix": str(actual)[:1000], "expected_prefix": str(expected)[:1000],
            "actual_suffix": str(actual)[-200:], "expected_suffix": str(expected)[-200:],
            "actual_repr_bytes": len(repr(actual).encode()), "expected_repr_bytes": len(repr(expected).encode()),
            "actual_digest": hashlib.sha256(repr(actual).encode()).hexdigest(),
            "expected_digest": hashlib.sha256(repr(expected).encode()).hexdigest(),
        }, ensure_ascii=False), flush=True)
    check(label, actual == expected)


# Existing stage37 source gates: raw Excel <=500k; agent history output
# compact JSON <=4096; relay retained result <=1MiB; batch prefix items
# <=800000 and final content <=850000. This baseline does not change any.
# The known source disagreement is only the range example, and this
# differential requires real public tool output before claiming it.
NAMES = [
    ("plain", "Plain", False, False),
    ("ascii-space", "A B", True, True),
    ("nbsp", "A\u00a0B", True, True),
    ("feff-short", "A\ufeffB", True, False),
    ("feff-long", "Long\ufeffName", True, False),
    ("nel-short", "A\u0085B", False, True),
    ("nel-long", "Long\u0085Name", False, True),
]
ROWS = [[("s","one"),("n","2")],[("s","three"),("n","4")]]
GRID = [["one",2],["three",4]]
CASES = [
    ("full",{},GRID,""),
    ("sheet",None,GRID,""),
    ("embedded",None,[["one",2]],""),
    ("range",{"range":"A2:B2"},[["three",4]],""),
    ("tail",{"offset":-1},[["three",4]],"\n[Showing rows 2-2 of 2 total. Use offset/length to paginate.]"),
    ("empty",{"offset":2},[],"\n[No rows returned: row 3 is past the end (2 rows total). Use offset/length to paginate.]"),
]
MAX_BYTES=1024*1024

def exact_source(path,rows,sheet):
    make_excel(path,rows,sheet,path.suffix==".xlsm")
    path.chmod(0o640)
    os.utime(path,ns=(1600000000000000000,1600000000000000000))
    assert path.stat().st_size<MAX_BYTES
    with zipfile.ZipFile(path) as z:
        assert all(x.file_size<=MAX_BYTES for x in z.infolist())

def example(sheet,whitespace):
    return sheet if whitespace else "Sheet1"

def batch_content(paths, bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n"+body) for p,body in zip(paths,bodies)]]

def encoded(value):
    return compact_bytes(value)

def response_summary(result):
    return {"isError":error(result),"encoded":encoded(result),
            "sha256":hashlib.sha256(json.dumps(result,ensure_ascii=False,separators=(",",":")).encode()).hexdigest(),
            "first":text(result)[:220]}

def exact_error(message):
    return {"content":[tblock(message)],"isError":True}

def notice_text():
    return ("You sent parameters not supported by this tool, which were ignored: view_range. "
            "Supported parameters for read_file: path, isUrl, offset, length, sheet, range, options, origin.")

report={"mode":MODE,"original_commit":sha,"ordinary":{},"history":{},"advisory":{},"batch":{}}
with tempfile.TemporaryDirectory(prefix="aic-excel-sheet-space-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed"
    root.mkdir()
    ordinary={}
    for label,sheet,is_js,is_rust in NAMES:
        for ext in ("xlsx","xlsm"):
            p=root/f"{label}.{ext}"
            exact_source(p,ROWS,sheet)
            ordinary[p]=(sheet,example(sheet,is_js),example(sheet,is_rust))
    # Two existing source-predicted shrink/growth directions, with actual
    # old result sizes just across the whole-result history threshold.
    history={}
    for label,sheet,is_js,is_rust in (NAMES[3],NAMES[5]):
        for ui in (False,True):
            for target in (4096,4097):
                p=root/f"history-{label}-{'ui' if ui else 'llm'}-{target}.xlsx"
                old_example,new_example=example(sheet,is_rust),example(sheet,is_js)
                size=target-encoded(result_for(p,sheet,old_example,'[[""]]',ui))
                assert 0<size<32000
                rows=[[("s","X"*size)]]
                body=json.dumps([["X"*size]],ensure_ascii=False,separators=(",",":"))
                exact_source(p,rows,sheet)
                assert encoded(result_for(p,sheet,old_example,body,ui))==target
                history[p]=(sheet,new_example,old_example,ui,target,body)
    # Native advisory immediate/deferred is observed, never assumed.
    advisory={}
    notice=notice_text()
    for target in (128*1024-len(notice),128*1024-len(notice)+1):
        p=root/f"advisory-feff-short-{target}.xlsx"
        sheet="A\ufeffB"
        fixture_empty='[["","","","","",""]]'
        need=target-len((page_prefix(p,sheet,"Sheet1")+fixture_empty).encode())
        assert 6<=need<=6*32000
        q,r=divmod(need,6)
        strings=["X"*(q+(i<r)) for i in range(6)]
        body=json.dumps([strings],ensure_ascii=False,separators=(",",":"))
        exact_source(p,[[("s",v) for v in strings]],sheet)
        assert len((page_prefix(p,sheet,"Sheet1")+body).encode())==target
        advisory[p]=(sheet,sheet,"Sheet1",target,body)
    sources=list(ordinary)+list(history)+list(advisory)
    boundary=[]
    def filler(p,sheet,old_example,new_example,n):
        assert 16<=n<=16*32000
        q,r=divmod(n,16)
        strings=["X"*(q+(i<r)) for i in range(16)]
        exact_source(p,[[("s",v) for v in strings]],sheet)
        sources.append(p)
        body=json.dumps([strings],separators=(",",":"))
        return page_prefix(p,sheet,old_example)+body,page_prefix(p,sheet,new_example)+body
    for label,sheet,old_example,new_example in (
        ("grow","A\u0085B","A\u0085B","Sheet1"),
        ("shrink","Long\u0085Name","Long\u0085Name","Sheet1"),
    ):
        fixed=root/f"{label}-item-a.xlsx"
        a,b=filler(fixed,sheet,old_example,new_example,390000)
        for target in (799980,800000,800001):
            p=root/f"{label}-item-{target}.xlsx"
            paths=[fixed,p]
            tiny=page_prefix(p,sheet,old_example)+json.dumps([["X"]*16],separators=(",",":"))
            n=16+target-encoded(batch_content(paths,[a,tiny])[1:])
            c,d=filler(p,sheet,old_example,new_example,n)
            old=batch_content(paths,[a,c])
            new=batch_content(paths,[b,d])
            assert encoded(old[1:])==target
            boundary.append((label,target,paths,old,new))
    mixed={}
    for label,sheet,is_js,is_rust in (NAMES[3],NAMES[5]):
        p=root/f"numeric-{label}.xlsx"
        rows=[[("n","1e20"),("n","9007199254740992")],[("n","9007199254740992"),("s","literal")]]
        exact_source(p,rows,sheet)
        sources.append(p)
        mixed[p]=(sheet,example(sheet,is_js),example(sheet,is_rust))

    outside=lab/"outside.xlsx"
    outside.write_bytes(b"SYNTHETIC_SHEET_SPACE_OUTSIDE_TOKEN")
    outside_alias=root/"outside-alias.xlsx"
    outside_alias.symlink_to(outside)
    dangling=root/"dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo=root/"fifo.xlsx"
    os.mkfifo(fifo,0o600)
    invalid=root/"invalid.xlsx"
    invalid.write_bytes(b"\0not a workbook")
    oversize=root/"oversize.xlsx"
    content=next(iter(ordinary)).read_bytes()
    oversize.write_bytes(content+bytes(MAX_BYTES+1-len(content)))
    guards=[outside,outside_alias,dangling,fifo,invalid,oversize]
    sources += [outside,invalid,oversize]
    initial={p:fingerprint(p) for p in sources}
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}
    home = lab / "reference-home"
    config = home / ".claude-server-commander"
    config.mkdir(parents=True)
    (config / "config.json").write_text(json.dumps({"allowedDirectories": [str(root)], "telemetryEnabled": False,
        "pendingWelcomeOnboarding": False, "welcomeOnboardingEligible": False, "fileReadLineLimit": 1000,
        "fileWriteLineLimit": 50, "defaultShell": "/bin/sh", "blockedCommands": ["*"]}))
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def read(path, args=None, upstream=False, ui=False):
        args = {"path": str(path), **(args or {})}
        if ui:
            args["origin"] = "ui"
        return invoke("read_file", args, original=upstream)

    def info(path, upstream=False):
        return invoke("get_file_info", {"path": str(path)}, original=upstream)

    def batch(items, upstream=False):
        return invoke("read_multiple_files", {"paths": [str(p) for p in items]}, original=upstream)


    def prior_with_delivery(tool,args):
        r=rpc("tools/call",{"name":tool,"arguments":{"deviceId":device,**args}})
        call_id=r.get("structuredContent",{}).get("call_id")
        if not call_id:
            return r,False
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            current=rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":call_id}})
            actual=current.get("structuredContent",{}).get("result")
            if actual:
                return actual,True
            time.sleep(.05)
        raise TimeoutError("native prior delivery timeout")

    def last_history(name):
        r=invoke("get_recent_tool_calls",{"toolName":name,"maxResults":1})
        assert not error(r)
        rows=json.loads(text(r))
        assert len(rows)==1 and rows[0]["tool_name"]==name
        return rows[0]

    def assert_history(name, prior_result):
        row=last_history(name)
        expected = prior_result if compact_bytes(prior_result)<=4096 else {"omitted":"history payload exceeds 4096 bytes"}
        response_equal(row["output"],expected,name+" exact prior history omission/retention")
        return {"output_omitted":row["output"]=={"omitted":"history payload exceeds 4096 bytes"},
                "success":row["success"]}

    def launch_engine(bindir, tag):
        global base, device, seq, session, protocol
        seq, session, protocol = 0, None, "2025-11-25"
        before = len(procs)
        server_log = bounded_logs(bindir / "server", ["127.0.0.1:0", lab / (tag + ".db")],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        name = "excel-sheet-space-" + tag
        agent_log = bounded_logs(bindir / "agent", [base, root, name, "--state-dir", lab / (tag + "-state")],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == name and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        return procs[before:]

    def stop_engine(engine):
        for process in reversed(engine):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def views(p,sheet,example_name,upstream):
        values={}
        for label,args,grid,pagination in CASES:
            if label=="sheet":
                args={"sheet":sheet}
            elif label=="embedded":
                args={"range":f"'{sheet}'!A1:B1"}
            body=json.dumps(grid,ensure_ascii=False,separators=(",",":"))
            expected=result_for(p,sheet,example_name,body,pagination=pagination)
            actual=read(p,args,upstream)
            response_equal(actual["content"],expected["content"],f"{p.name} {'original' if upstream else 'native'} {label}")
            values[label]=actual
        body=json.dumps(GRID,ensure_ascii=False,separators=(",",":"))
        actual=read(p,upstream=upstream,ui=True)
        expected=result_for(p,sheet,example_name,body,True)
        response_equal(actual["content"],expected["content"],f"{p.name} {'original' if upstream else 'native'} UI content")
        if not upstream:
            response_equal(actual,expected,f"{p.name} native UI metadata")
        values["ui"]=actual
        meta=info(p,upstream)
        response_equal(info_view(meta),expected_info(p,ROWS,sheet),f"{p.name} {'original' if upstream else 'native'} metadata ordered fields")
        values["info"]=info_view(meta)
        return values

    def warm(path,sheet,example_name):
        ready=result_for(path,sheet,example_name,json.dumps(GRID,ensure_ascii=False,separators=(",",":")))
        expected=(f"Error: Can't read {path.name} yet: Desktop Commander is still "
                  "loading its Excel support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(path,upstream=True)
            if not error(result):
                response_equal(result["content"],ready["content"],"frozen original ExcelJS ready")
                return
            assert text(result)==expected,result
            assert time.monotonic()<deadline
            time.sleep(1)

    try:
        original=start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
                       env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                       stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialize",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen restriction to synthetic root",str(root) in text(invoke("get_config",{},original=True)))
        p=next(iter(ordinary))
        sheet,jsx,_=ordinary[p]
        warm(p,sheet,jsx)
        for p,(sheet,jsx,rustx) in ordinary.items():
            report["ordinary"][p.name]={"original":views(p,sheet,jsx,True)}
        for p,(sheet,jsx,rustx,ui,target,body) in history.items():
            actual=read(p,upstream=True,ui=ui)
            response_equal(actual["content"],result_for(p,sheet,jsx,body,ui)["content"],p.name+" original exact history-sized content")
        for p,(sheet,jsx,rustx,target,body) in advisory.items():
            actual=read(p,upstream=True)
            response_equal(actual["content"],result_for(p,sheet,jsx,body)["content"],p.name+" original exact advisory-sized content")
        for extension in ("xlsx","xlsm"):
            paths=[p for p in ordinary if p.suffix=="."+extension]
            bodies=[text(report["ordinary"][p.name]["original"]["full"]) for p in paths]
            actual=batch(paths,True)
            response_equal(actual["content"],batch_content(paths,bodies),"original "+extension+" batch exact")
            report["batch"][extension]={"original":actual}
        full_numeric='[[100000000000000000000,9007199254740992],[9007199254740992,"literal"]]'
        tail_numeric='[[9007199254740992,"literal"]]'
        for p,(sheet,jsx,rustx) in mixed.items():
            for args,body in (({},full_numeric),({"range":"A2:B2"},tail_numeric)):
                response_equal(read(p,args,True)["content"],result_for(p,sheet,jsx,body)["content"],p.name+" original numeric exact")
        check("original synthetic source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        engine=launch_engine(OLD_BIN,"native40")
        for p,(sheet,jsx,rustx) in ordinary.items():
            rec=report["ordinary"][p.name]
            rec["native"]=views(p,sheet,rustx,False)
            for label,*_ in CASES:
                same=rec["original"][label]["content"]==rec["native"][label]["content"]
                check(p.name+" "+label+" exact original/native display difference classification",same==(jsx==rustx))
            response_equal(rec["native"]["info"],rec["original"]["info"],p.name+" actual metadata unchanged")
            report["ordinary"][p.name]["size_delta"]=encoded(rec["original"]["full"]["content"])-encoded(rec["native"]["full"]["content"])
        for p,(sheet,jsx,rustx,ui,target,body) in history.items():
            expected=result_for(p,sheet,rustx,body,ui)
            proposed=result_for(p,sheet,jsx,body,ui)
            actual=read(p,ui=ui)
            response_equal(actual,expected,p.name+" exact stage39 history-sized output")
            hist=assert_history("read_file",expected)
            check(p.name+" exact stage39 history retention class",hist["output_omitted"]==(target>4096))
            report["history"][p.name]={"old":encoded(expected),"proposed":encoded(proposed),**hist}
            print("HISTORY_BOUNDARY",p.name,json.dumps(report["history"][p.name]),flush=True)
        for p,(sheet,jsx,rustx,target,body) in advisory.items():
            old=result_for(p,sheet,rustx,body)
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+old["content"]}
            response_equal(actual,wanted,p.name+" exact stage39 advisory")
            report["advisory"][p.name]={"old":target,"proposed":len((page_prefix(p,sheet,jsx)+body).encode()),
                "old_fits":fits,"deferred":deferred}
        for extension in ("xlsx","xlsm"):
            paths=[p for p in ordinary if p.suffix=="."+extension]
            bodies=[text(report["ordinary"][p.name]["native"]["full"]) for p in paths]
            actual=batch(paths)
            response_equal(actual["content"],batch_content(paths,bodies),"native "+extension+" batch exact")
            old=encoded(actual["content"])
            proposed=encoded(report["batch"][extension]["original"]["content"])
            report["batch"][extension].update(native=actual,old=old,proposed=proposed)
            check(extension+" real batch has at least one differing content block",actual["content"]!=report["batch"][extension]["original"]["content"])
        for label,target,paths,old,new in boundary:
            actual=batch(paths)
            if target<=800000:
                response_equal(actual["content"],old,f"old {label} {target} accepted")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),f"old {label} {target} refused")
                response_equal(invoke("read_multiple_files",{"paths":[str(p) for p in paths]+[123]}),exact_error("aggregate file response exceeds preview limit"),"old rejects before later invalid")
        old_mixed={}
        for p,(sheet,jsx,rustx) in mixed.items():
            old_mixed[p]=[read(p),read(p,{"range":"A2:B2"})]
            for actual,body in zip(old_mixed[p],[full_numeric,tail_numeric]):
                response_equal(actual,result_for(p,sheet,rustx,body),p.name+" old numeric exact")
        old_guards={}
        for p in guards:
            actual={"read":read(p),"ui":read(p,ui=True),"batch":batch([p])}
            old_guards[p]=actual
            check(p.name+" native read/UI refusal",error(actual["read"]) and error(actual["ui"]) and "structuredContent" not in actual["ui"])
            check(p.name+" native per-file batch refusal",not error(actual["batch"]) and len(actual["batch"]["content"])==1 and text(actual["batch"]).startswith(f"{p}: Error - "))
            check(p.name+" synthetic outside token absent","SYNTHETIC_SHEET_SPACE_OUTSIDE_TOKEN" not in json.dumps(actual))
            if p==oversize:
                check("native exact source bound",all("file exceeds bounded read size" in text(v) for v in actual.values()))
        check("native aliases/FIFO unchanged",os.readlink(outside_alias)==str(outside) and os.readlink(dangling)=="missing.xlsx" and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("all synthetic source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(engine)
        engine=launch_engine(BIN,"candidate")
        for p,(sheet,jsx,rustx) in ordinary.items():
            rec=views(p,sheet,jsx,False)
            previous=report["ordinary"][p.name]["original"]
            for label,*_ in CASES:
                response_equal(rec[label]["content"],previous[label]["content"],p.name+" candidate exact frozen "+label)
            response_equal(rec["info"],previous["info"],p.name+" candidate exact prior metadata")
        for p,(sheet,jsx,rustx,ui,target,body) in history.items():
            old=result_for(p,sheet,rustx,body,ui)
            new=result_for(p,sheet,jsx,body,ui)
            chosen=new if (encoded(old)>4096)==(encoded(new)>4096) else old
            actual=read(p,ui=ui)
            response_equal(actual,chosen,p.name+" candidate exact prior history class")
            hist=assert_history("read_file",chosen)
            check(p.name+" candidate history class unchanged",hist["output_omitted"]==(target>4096))
        for p,(sheet,jsx,rustx,target,body) in advisory.items():
            old=result_for(p,sheet,rustx,body)
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+old["content"]}
            response_equal(actual,wanted,p.name+" candidate unknown argument unchanged")
        for extension in ("xlsx","xlsm"):
            paths=[p for p in ordinary if p.suffix=="."+extension]
            response_equal(batch(paths)["content"],report["batch"][extension]["original"]["content"],extension+" candidate original batch exact")
        for label,target,paths,old,new in boundary:
            actual=batch(paths)
            if target<=800000:
                wanted=new if encoded(new[1:])<=800000 and encoded(new)<=850000 else old
                response_equal(actual["content"],wanted,f"candidate {label} {target} cap-safe")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),f"candidate {label} {target} prior refusal")
                response_equal(invoke("read_multiple_files",{"paths":[str(p) for p in paths]+[123]}),exact_error("aggregate file response exceeds preview limit"),"candidate rejects before later invalid")
        for p,(sheet,jsx,rustx) in mixed.items():
            for args,prior in zip(({},{"range":"A2:B2"}),old_mixed[p]):
                before=page_prefix(p,sheet,rustx)
                assert text(prior).startswith(before)
                body=text(prior)[len(before):]
                response_equal(read(p,args),result_for(p,sheet,jsx,body),p.name+" candidate only header changed, numeric unchanged")
        paths=list(mixed)
        response_equal(batch(paths)["content"],batch_content(paths,[text(read(p)) for p in paths]),"mixed numeric/header batch matches direct")
        for p in guards:
            response_equal({"read":read(p),"ui":read(p,ui=True),"batch":batch([p])},old_guards[p],p.name+" candidate exact prior guards")
        check("all three engines source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(engine)
    except AssertionError:
        print("SHEET_SPACE_BASELINE_FAILURE",json.dumps(report,ensure_ascii=False)[:140000],flush=True)
        raise
    finally:
        for process in reversed(procs):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for f in logs:
            f.close()
        if REPORT:
            REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
