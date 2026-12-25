"""Permanent native-only regression from actual frozen v0.3.9 and stage40
three-way comparison, CI 51855850468. Only synthetic XLSX/XLSM fixtures.
Preserves previous limits and response classes while correcting examples.
"""
import datetime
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
import zipfile
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ["AIC_BIN"]).resolve()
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


assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"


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
# expectations were verified against real public tool output in focused CI.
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

def exact_error(message):
    return {"content":[tblock(message)],"isError":True}

def notice_text():
    return ("You sent parameters not supported by this tool, which were ignored: view_range. "
            "Supported parameters for read_file: path, isUrl, offset, length, sheet, range, options, origin.")

with tempfile.TemporaryDirectory(prefix="aic-excel-sheet-space-native-") as td:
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
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def read(path, args=None, ui=False):
        args = {"path": str(path), **(args or {})}
        if ui:
            args["origin"] = "ui"
        return invoke("read_file", args)

    def info(path):
        return invoke("get_file_info", {"path": str(path)})

    def batch(items):
        return invoke("read_multiple_files", {"paths": [str(p) for p in items]})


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

    def views(p,sheet,example_name):
        for label,args,grid,pagination in CASES:
            if label=="sheet":
                args={"sheet":sheet}
            elif label=="embedded":
                args={"range":f"'{sheet}'!A1:B1"}
            body=json.dumps(grid,ensure_ascii=False,separators=(",",":"))
            expected=result_for(p,sheet,example_name,body,pagination=pagination)
            actual=read(p,args)
            response_equal(actual["content"],expected["content"],f"{p.name} native {label}")
        body=json.dumps(GRID,ensure_ascii=False,separators=(",",":"))
        response_equal(read(p,ui=True),result_for(p,sheet,example_name,body,True),f"{p.name} native UI")
        response_equal(info_view(info(p)),expected_info(p,ROWS,sheet),f"{p.name} native metadata ordered fields")

    try:
        engine=launch_engine(BIN,"native")
        for p,(sheet,jsx,rustx) in ordinary.items():
            views(p,sheet,jsx)
        for p,(sheet,jsx,rustx,ui,target,body) in history.items():
            old=result_for(p,sheet,rustx,body,ui)
            new=result_for(p,sheet,jsx,body,ui)
            chosen=new if (encoded(old)>4096)==(encoded(new)>4096) else old
            actual=read(p,ui=ui)
            response_equal(actual,chosen,p.name+" native exact prior history class")
            hist=assert_history("read_file",chosen)
            check(p.name+" native history class unchanged",hist["output_omitted"]==(target>4096))
        for p,(sheet,jsx,rustx,target,body) in advisory.items():
            old=result_for(p,sheet,rustx,body)
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+old["content"]}
            response_equal(actual,wanted,p.name+" native unknown argument unchanged")
        for extension in ("xlsx","xlsm"):
            paths=[p for p in ordinary if p.suffix=="."+extension]
            bodies=[page_prefix(p,ordinary[p][0],ordinary[p][1])+json.dumps(GRID,ensure_ascii=False,separators=(",",":")) for p in paths]
            response_equal(batch(paths)["content"],batch_content(paths,bodies),extension+" native frozen batch exact")
        for label,target,paths,old,new in boundary:
            actual=batch(paths)
            if target<=800000:
                wanted=new if encoded(new[1:])<=800000 and encoded(new)<=850000 else old
                response_equal(actual["content"],wanted,f"native {label} {target} cap-safe")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),f"native {label} {target} prior refusal")
                response_equal(invoke("read_multiple_files",{"paths":[str(p) for p in paths]+[123]}),exact_error("aggregate file response exceeds preview limit"),"native rejects before later invalid")
        full_numeric='[[100000000000000000000,9007199254740992],[9007199254740992,"literal"]]'
        tail_numeric='[[9007199254740992,"literal"]]'
        for p,(sheet,jsx,rustx) in mixed.items():
            for args,body in (({},full_numeric),({"range":"A2:B2"},tail_numeric)):
                response_equal(read(p,args),result_for(p,sheet,jsx,body),p.name+" native exact corrected header and frozen numeric")
        paths=list(mixed)
        response_equal(batch(paths)["content"],batch_content(paths,[text(read(p)) for p in paths]),"mixed numeric/header batch matches direct")
        for p in guards:
            actual={"read":read(p),"ui":read(p,ui=True),"batch":batch([p])}
            check(p.name+" native read/UI refusal",error(actual["read"]) and error(actual["ui"]) and "structuredContent" not in actual["ui"])
            check(p.name+" native per-file batch refusal",not error(actual["batch"]) and len(actual["batch"]["content"])==1 and text(actual["batch"]).startswith(f"{p}: Error - "))
            check(p.name+" synthetic outside token absent","SYNTHETIC_SHEET_SPACE_OUTSIDE_TOKEN" not in json.dumps(actual))
            if p==oversize:
                check("native exact source bound",all("file exceeds bounded read size" in text(v) for v in actual.values()))
        check("native aliases/FIFO unchanged",os.readlink(outside_alias)==str(outside) and os.readlink(dangling)=="missing.xlsx" and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("all native synthetic source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(engine)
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
