"""Permanent native ISO typed-date regression. Ordinary gold captured from actual frozen v0.3.9, exact41 and candidate CI 51862593447, job 160340806410. Synthetic bounded fixtures only, no original runtime dependency."""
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
            elif kind == "d":
                cells.append(f'<c r="{ref}" t="d"><v>{value}</v></c>')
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


# ISO-8601 t="d" ordinary cells using the workbook's default style.
# Source-predicted original year extraction versus native full ISO text.
# Deliberately use the same value in a literal string companion cell:
# only typed OOXML d cells are predicted to differ.
NAMES = ("2026-12-25T20:10:30Z","1998-02-03T04:05:06.123Z","0001-01-01","9999-12-31")
ROWS = [[("d",v),("s",v),("n",str(int(v[:4])))] for v in NAMES]
ORIGINAL = [[int(v[:4]),v,int(v[:4])] for v in NAMES]
NATIVE = [[v,v,int(v[:4])] for v in NAMES]
MAX_BYTES=1024*1024
def exact_source(path,rows,sheet):
    make_excel(path,rows,sheet,path.suffix==".xlsm")
    path.chmod(0o640)
    os.utime(path,ns=(1600000000000000000,1600000000000000000))
    assert path.stat().st_size<MAX_BYTES
    with zipfile.ZipFile(path) as z:
        assert all(x.file_size<=MAX_BYTES for x in z.infolist())

def batch_content(paths,bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n"+body) for p,body in zip(paths,bodies)]]

def body(rows):
    return json.dumps(rows,ensure_ascii=False,separators=(",",":"))

with tempfile.TemporaryDirectory(prefix="aic-excel-iso-cell-") as td:
    lab=pathlib.Path(td)
    root=lab/"allowed"
    root.mkdir()
    sheets={}
    for ext in ("xlsx","xlsm"):
        p=root/f"iso-cell.{ext}"
        exact_source(p,ROWS,"Sheet1")
        sheets[p]=(ORIGINAL,NATIVE)
        p=root/f"literal-control.{ext}"
        controls=[[("s",v),("n",str(int(v[:4])))] for v in NAMES]
        plain=[[v,int(v[:4])] for v in NAMES]
        exact_source(p,controls,"Sheet1")
        sheets[p]=(plain,plain)
    history={}
    for target in (4095,4096,4097,4110):
        p=root/f"history-{target}.xlsx"
        seed=[[NAMES[0],""]]
        fixed=compact_bytes(result_for(p,"Sheet1","Sheet1",body(seed)))
        pad="x"*(target-fixed)
        exact_source(p,[[("d",NAMES[0]),("s",pad)]],"Sheet1")
        old=result_for(p,"Sheet1","Sheet1",body([[NAMES[0],pad]]))
        new=result_for(p,"Sheet1","Sheet1",body([[2026,pad]]))
        assert compact_bytes(old)==target
        history[p]=(old,new)
    controls=[]
    def rewrite(p, replacements):
        with zipfile.ZipFile(p) as z:
            parts={name:z.read(name).decode() for name in z.namelist()}
        for member,old,new in replacements:
            assert old in parts[member]
            parts[member]=parts[member].replace(old,new,1)
        zip_parts(p,parts)
        p.chmod(0o640)
        os.utime(p,ns=(1600000000000000000,1600000000000000000))
    for label,sheet,rows in [
        ("mixed-numeric","Sheet1",[[("d",NAMES[0]),("n","1e20")]]),
        ("mixed-header","A\ufeffB",[[("d",NAMES[0])]]),
        ("styled","Sheet1",[[("d",NAMES[0])]]),
    ]:
        p=root/f"{label}.xlsx"
        exact_source(p,rows,sheet)
        if label=="styled":
            rewrite(p,[(SHEET,'r="A1" t="d"','r="A1" t="d" s="0"')])
        controls.append(p)
    boundaries=[]
    def filler(p,n):
        assert 16<=n<=16*32000
        q,r=divmod(n,16)
        strings=["X"*(q+(i<r)) for i in range(16)]
        exact_source(p,[[("d",NAMES[0])]+[("s",v) for v in strings]],"Sheet1")
        return (page_prefix(p,"Sheet1","Sheet1")+body([[NAMES[0]]+strings]),
                page_prefix(p,"Sheet1","Sheet1")+body([[2026]+strings]))
    fixed=root/"batch-a.xlsx"
    a,b=filler(fixed,390000)
    for target in (799999,800000,800001):
        p=root/f"batch-{target}.xlsx"
        paths=[fixed,p]
        tiny=page_prefix(p,"Sheet1","Sheet1")+body([[NAMES[0]]+["X"]*16])
        n=16+target-compact_bytes(batch_content(paths,[a,tiny])[1:])
        c,d=filler(p,n)
        old,new=batch_content(paths,[a,c]),batch_content(paths,[b,d])
        assert compact_bytes(old[1:])==target
        boundaries.append((target,paths,old,new))
    outside=lab/"outside.xlsx"
    outside.write_bytes(b"SYNTHETIC_ISO_CELL_OUTSIDE_TOKEN")
    outside_alias=root/"outside-alias.xlsx"
    outside_alias.symlink_to(outside)
    dangling=root/"dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo=root/"fifo.xlsx"
    os.mkfifo(fifo,0o600)
    invalid=root/"invalid.xlsx"
    invalid.write_bytes(b"\0not a workbook")
    oversize=root/"oversize.xlsx"
    raw=next(iter(sheets)).read_bytes()
    oversize.write_bytes(raw+bytes(MAX_BYTES+1-len(raw)))
    guards=[outside,outside_alias,dangling,fifo,invalid,oversize]
    sources=list(sheets)+list(history)+controls+[fixed]+[paths[1] for _,paths,_,_ in boundaries]+[outside,invalid,oversize]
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


    def views(p,grid):
        rec={}
        for label,args,rows,pagination in [
            ("full",{},grid,""),
            ("sheet",{"sheet":"Sheet1"},grid,""),
            ("embedded",{"range":"Sheet1!A1:A2"},[[r[0]] for r in grid[:2]],""),
            ("range",{"range":"B1:C4" if len(grid[0])==3 else "B1:B4"},[r[1:] for r in grid],""),
            ("tail",{"offset":-1},grid[-1:],"\n[Showing rows 4-4 of 4 total. Use offset/length to paginate.]"),
            ("page",{"offset":1,"length":2},grid[1:3],"\n[Showing rows 2-3 of 4 total. Use offset/length to paginate.]"),
            ("empty",{"offset":4},[],"\n[No rows returned: row 5 is past the end (4 rows total). Use offset/length to paginate.]"),
        ]:
            actual=read(p,args)
            expected=result_for(p,"Sheet1","Sheet1",body(rows),pagination=pagination)
            response_equal(actual["content"],expected["content"],p.name+" native "+label)
            rec[label]=actual["content"]
        actual=read(p,ui=True)
        expected=result_for(p,"Sheet1","Sheet1",body(grid),True)
        response_equal(actual["content"],expected["content"],p.name+" exact UI content")
        response_equal(actual,expected,p.name+" native exact UI metadata")
        meta=info(p)
        response_equal(info_view(meta),expected_info(p,grid,"Sheet1"),p.name+" ordered metadata")
        rec["info"]=info_view(meta)
        return rec

    try:
        engine=launch_engine(BIN,"native42")
        for p,(orig,prior) in sheets.items():
            views(p,orig)
        paths=list(sheets)
        expected=batch_content(paths,[page_prefix(p,"Sheet1","Sheet1")+body(sheets[p][0]) for p in paths])
        response_equal(batch(paths)["content"],expected,"native mixed batch exact frozen")
        for p,(old,new) in history.items():
            expected=new if (compact_bytes(old)>4096)==(compact_bytes(new)>4096) else old
            response_equal(read(p),expected,p.name+" same exact 4096 history class")
            row=json.loads(text(invoke("get_recent_tool_calls",{"toolName":"read_file","maxResults":1})))[0]
            response_equal(row["output"],expected if compact_bytes(old)<=4096 else {"omitted":"history payload exceeds 4096 bytes"},p.name+" actual history class")
        for target,paths,old,new in boundaries:
            actual=batch(paths)
            if target<=800000:
                response_equal(actual["content"],new,"native prior item cap "+str(target))
            else:
                wanted={"content":[tblock("aggregate file response exceeds preview limit")],"isError":True}
                response_equal(actual,wanted,"native prior item cap refusal")
                response_equal(invoke("read_multiple_files",{"paths":[str(p) for p in paths]+[123]}),wanted,"prior overflow before invalid path")
        # Ordinary exact old lexemes already proven in prior numeric and sheet
        # regressions. Mixed ISO is deliberately left unmodified. Default-style,
        # formula and merged controls retain their exact three-way coverage;
        # no uncaptured expected wire values are manufactured here.
        known={
            "mixed-numeric.xlsx":("Sheet1","Sheet1",'[["'+NAMES[0]+'",100000000000000000000]]'),
            "mixed-header.xlsx":("A\ufeffB","A\ufeffB",body([[NAMES[0]]])),
            "styled.xlsx":("Sheet1","Sheet1",body([[NAMES[0]]]))
        }
        for p in controls:
            sheet,example,rows=known[p.name]
            expected=result_for(p,sheet,example,rows)
            response_equal(read(p),expected,p.name+" unmodified typed ISO control")
            response_equal(batch([p])["content"],batch_content([p],[text(expected)]),p.name+" batch exact prior typed ISO")
        notice=("You sent parameters not supported by this tool, which were ignored: view_range. Supported parameters for read_file: path, isUrl, offset, length, sheet, range, options, origin.")
        for p,(orig,old) in sheets.items():
            prior=result_for(p,"Sheet1","Sheet1",body(old))
            actual=read(p,{"view_range":"A1:A1"})
            # Relay can omit advisory on deferred reads, but cannot change
            # the old typed text or advisory when present.
            check(p.name+" unknown argument preserves prior text",actual==prior or actual=={"content":[tblock(notice)]+prior["content"]})
        for p in guards:
            actual={"read":read(p),"ui":read(p,ui=True),"batch":batch([p])}
            check(p.name+" native read/UI refusal",error(actual["read"]) and error(actual["ui"]) and "structuredContent" not in actual["ui"])
            check(p.name+" native per-file batch refusal",not error(actual["batch"]) and len(actual["batch"]["content"])==1 and text(actual["batch"]).startswith(f"{p}: Error - "))
            check(p.name+" synthetic outside token absent","SYNTHETIC_ISO_CELL_OUTSIDE_TOKEN" not in json.dumps(actual))
            if p==oversize:
                check("native exact source bound",all("file exceeds bounded read size" in text(v) for v in actual.values()))
        check("native aliases/FIFO unchanged",os.readlink(outside_alias)==str(outside) and os.readlink(dangling)=="missing.xlsx" and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("native preserves all synthetic source SHA/mode/mtime",all(fingerprint(p)==initial[p] for p in sources))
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
