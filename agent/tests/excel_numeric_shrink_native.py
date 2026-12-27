"""Native-only Excel shrink boundary regression.

Golden wire responses and exact old/new sizes were observed on frozen original,
exact stage37, and candidate in CI51848657646 job160296066672 (evidence
artifact17872707605, SHA256 78d1a20764550188e51a4ceaade46415f219927c8c83ad5411753f0698946e87).
Synthetic fixtures only; no Node, old runtime, original runtime, or user data.
Expected bytes are constructed from those fixed lexical tokens and current
temporary path strings, never by invoking the implementation under test.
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
import zipfile
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ["AIC_BIN"]).resolve()
REPORT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None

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
SMALL_INPUT = [
    [("n", raw) for raw in ["0", "-0", "1e-7", "1e-6"]],
    [("n", raw) for raw in ["-1e-6", "1e-5", "1e20", "-1e20"]],
    [("n", raw) for raw in ["1e21", "-1e21", "9007199254740992", "-9007199254740992"]],
    [("n", "1.25"), ("n", "-42.5"), ("s", "1e20"), ("s", "9007199254740992")],
]
SMALL_NATIVE = "[[0,0,1e-7,1e-6],[-1e-6,0.00001,1e+20,-1e+20],[1e+21,-1e+21,9007199254740992.0,-9007199254740992.0],[1.25,-42.5,\"1e20\",\"9007199254740992\"]]"

MAX_BYTES = 1024 * 1024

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


def make_excel(path, input_rows, macro_enabled=False):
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
        "xl/workbook.xml": f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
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


def page_prefix(path, pagination=""):
    return (f"[Sheet: 'Sheet1' from {path}]{pagination}\n"
            '[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: "Sheet1!E5", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n')


def compact_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode),
            path.stat().st_mtime_ns)


def batch_content(paths, bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n" + page_prefix(p) + body) for p, body in zip(paths, bodies)]]


def selected(grid, lo, hi, cols):
    a, b = cols if cols else (0, len(grid[0]))
    return [row[a:b] for row in grid[lo:hi]]


def golden_grid(body):
    grid = json.loads(body, parse_int=Numeric, parse_float=Numeric)
    assert payload(grid) == body
    return grid


def filler(target, raw, old_token, new_token):
    # 16 individually valid <=32000-character inline string cells, one
    # numeric cell, a single row; compressed package and individual XML
    # parts are verified below. Exact compact JSON payload target.
    empty = [Numeric(old_token)] + [""] * 16
    need = target - len(payload([empty]))
    assert 16 <= need <= 16 * 32000
    strings = []
    for i in range(16):
        # ExcelJS deliberately excludes trailing empty inline-string cells
        # from dataExtent (actual CI51835056925 omitted three at 399000).
        # Reserve one character for every remaining cell without changing
        # the exact compact payload byte target or the near500k fixtures.
        n = min(need - (15 - i), 32000)
        assert 1 <= n <= 32000
        strings.append("x" * n)
        need -= n
    assert need == 0 and all(strings)
    inp = [[("n", raw)] + [("s", x) for x in strings]]
    old = [[Numeric(old_token)] + strings]
    new = [[Numeric(new_token)] + strings]
    assert len(payload(old)) == target
    return inp, old, new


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
def result_for(path, body, ui=False):
    value = {"content":[tblock(page_prefix(path) + body)]}
    if ui:
        value["structuredContent"] = {"fileName": path.name, "filePath": str(path), "fileType":"unsupported"}
    return value


def sized_filler_for(path, target, measure):
    # Dynamic exact encoded target using prior unsafe-integral lexical
    # form. All 16 string cells nonempty, valid <=32000 per previous proof.
    _, tiny, _ = filler(1000, "9007199254740992", "9007199254740992.0", "9007199254740992")
    raw_target = 1000 + target - measure(path, payload(tiny))
    inp, old, new = filler(raw_target, "9007199254740992", "9007199254740992.0", "9007199254740992")
    assert measure(path, payload(old)) == target
    assert len(payload(old)) - len(payload(new)) == 2
    return inp, old, new


def exact_source(path, inputs):
    make_excel(path, inputs, macro_enabled=path.suffix == ".xlsm")
    assert path.stat().st_size < MAX_BYTES
    with zipfile.ZipFile(path) as z:
        assert all(x.file_size <= MAX_BYTES for x in z.infolist())
        assert sum(x.file_size for x in z.infolist()) < 32 * MAX_BYTES
    path.chmod(0o640)
    os.utime(path, ns=(1600000000000000000, 1600000000000000000))


def control_directory(root, absolute_length, basename):
    # Real valid Linux paths, not an artificially supplied display field:
    # permitted U+0001 filename bytes, components <=255, total <=4095.
    # Choose directory components of <=240 and reserve basename.
    assert 0 < len(basename) <= 255
    remain = absolute_length - len(str(root)) - len(basename) - 1
    assert remain > 0
    segments = []
    while remain:
        if remain == 1:
            # Transfer one character from preceding segment to consume
            # the final separator+one character without an empty part.
            assert segments and len(segments[-1]) > 1
            segments[-1] = segments[-1][:-1]
            remain += 1
        n = min(240, remain - 1)
        segments.append("\x01" * n)
        remain -= n + 1
    directory = root.joinpath(*segments)
    path = directory / basename
    assert len(str(path)) == absolute_length and all(0 < len(x.encode()) <= 255 for x in path.parts[1:])
    return directory, path


def long_ui_filler(path, target):
    # Use eight <=32000 backslash string cells plus one numeric. Backslash
    # contributes 2 raw JSON bytes, 4 bytes when the JSON is nested in MCP.
    token_old, token_new = Numeric("9007199254740992.0"), Numeric("9007199254740992")
    empty = [[token_old] + [""] * 8]
    fixed = compact_bytes(result_for(path, payload(empty), True))
    needed = target - fixed
    count, extra = divmod(needed, 4)
    assert 8 <= count <= 8 * 32000 - 3
    strings = []
    for i in range(8):
        take = min(32000, count - (7-i))
        assert 1 <= take <= 32000
        strings.append("\\" * take)
        count -= take
    assert count == 0
    strings[-1] += "x" * extra
    assert all(0 < len(v) <= 32000 for v in strings)
    inp = [[("n", "9007199254740992")] + [("s", v) for v in strings]]
    old, new = [[token_old] + strings], [[token_new] + strings]
    assert len(payload(old)) <= 500000 and len(payload(new)) <= 500000
    assert compact_bytes(result_for(path, payload(old), True)) == target
    assert compact_bytes(result_for(path, payload(new), True)) == target - 2
    return inp, old, new


def warning_text(tool, ignored):
    supported = ("path, isUrl, offset, length, sheet, range, options, origin"
                 if tool == "read_file" else "paths")
    return (f"You sent parameters not supported by this tool, which were ignored: {ignored}. "
            f"Supported parameters for {tool}: {supported}.")


def response_summary(result):
    return {"isError": error(result), "encoded": compact_bytes(result),
            "content_sha256": hashlib.sha256(json.dumps(result["content"], ensure_ascii=False,
                separators=(",", ":")).encode()).hexdigest(),
            "first": text(result)[:160], "last": text(result)[-160:]}


def exact_error(message):
    return {"content":[tblock(message)],"isError":True}


report = {"mode": "native", "golden_run": 51848657646, "raw_cap": {}, "history": {},
          "advisory": {}, "long_path": {}, "batch": {}}
with tempfile.TemporaryDirectory(prefix="aic-excel-shrink-boundary-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    sources = []
    small = root / "small.xlsx"
    exact_source(small, SMALL_INPUT)
    sources.append(small)

    # Actual old raw payload cap before any lexical shrink. Both source
    # packages use valid nonempty <=32000-string cells and one unsafe f64.
    raw_cap={}
    for target in (500000,500001):
        p=root/f"raw-cap-{target}.xlsx"
        inp,old,new=filler(target,"9007199254740992","9007199254740992.0","9007199254740992")
        exact_source(p,inp);sources.append(p)
        raw_cap[p]=(target,old,new)

    # Actual 4096 history output boundary, LLM and UI. The prior response
    # is stage37 old; hypothetical shrink by two would cross for 4097.
    history_cases = {}
    for ui in (False, True):
        for target in (4096,4097):
            p = root / f"history-{'ui' if ui else 'llm'}-{target}.xlsx"
            inp,old,new = sized_filler_for(p,target,lambda path,body: compact_bytes(result_for(path,body,ui)))
            exact_source(p,inp)
            history_cases[p] = (ui,target,old,new)
            sources.append(p)

    # Immediate advisory warning around its exact 128KiB text threshold.
    advisory_cases = {}
    notice = warning_text("read_file","view_range")
    for target in (128*1024-len(notice),128*1024-len(notice)+1):
        p = root / f"advisory-{target}.xlsx"
        inp,old,new = sized_filler_for(p,target,lambda path,body: len((page_prefix(path)+body).encode()))
        exact_source(p,inp)
        advisory_cases[p] = (target,old,new)
        sources.append(p)

    # Actual old UI result at and above the exact 1MiB retention gate.
    long_cases = {}
    for target in (1048576,1048577):
        directory,p = control_directory(root,4090,"\x01"*180+f"{target}.xlsx")
        directory.mkdir(parents=True,exist_ok=True)
        inp,old,new = long_ui_filler(p,target)
        exact_source(p,inp)
        long_cases[p]=(target,old,new)
        sources.append(p)

    # Old stage37 batch item prefix exactly 800k or 800001, with a pair of
    # shrink-only workbooks. Use compact serde-equivalent actual path/text
    # strings to choose body lengths before real stage37 MCP calls.
    def batch_size(paths, grids, whole=False):
        content = batch_content(paths,[payload(g) for g in grids])
        return compact_bytes(content if whole else content[1:])

    batch_cases = []
    p_a=root/"item-a.xlsx"
    inp_a,old_a,new_a=filler(399000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (800000,800001):
        p=root/f"item-{target}.xlsx"
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content([p_a,path],[payload(old_a),body])[1:]))
        exact_source(p,inp);sources.append(p)
        batch_cases.append(("items",target,[p_a,p],[old_a,old],[new_a,new]))

    # Mixed prior stage37 already-grown workbook + shrinking workbook.
    # Prior budget must not subtract growth normalized in stage37.
    grow_path=root/"mixed-growth.xlsx"
    grow_input,grow_old,grow_stage37=filler(399000,"1e20","1e+20","100000000000000000000")
    exact_source(grow_path,grow_input);sources.append(grow_path)
    for target in (800000,800001):
        p=root/f"mixed-item-{target}.xlsx"
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content([grow_path,path],[payload(grow_stage37),body])[1:]))
        exact_source(p,inp);sources.append(p)
        batch_cases.append(("mixed-items",target,[grow_path,p],[grow_stage37,old],[grow_stage37,new]))

    # Old exact final 850k: 5 repeated valid long paths + one adjustable
    # path. Summary path escapes add >50k, so old item prefix fits 800k
    # while total crosses independently. All 6 entries within max10.
    directory,p_a=control_directory(root,1700,"\x01"*100+"total-a.xlsx")
    directory.mkdir(parents=True,exist_ok=True)
    inp_a,old_a,new_a=filler(110000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (850000,850001):
        directory,p=control_directory(root,1700,"\x01"*100+f"total-{target}.xlsx")
        directory.mkdir(parents=True,exist_ok=True)
        paths=[p_a]*5+[p]
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content(paths,[payload(old_a)]*5+[body])))
        exact_source(p,inp);sources.append(p)
        old_grids=[old_a]*5+[old]
        new_grids=[new_a]*5+[new]
        assert batch_size(paths,old_grids,True)==target
        assert batch_size(paths,old_grids)<=800000
        assert batch_size(paths,new_grids,True)==target-12
        batch_cases.append(("total",target,paths,old_grids,new_grids))

    # Independent old whole batch history threshold, with same shrink
    # source twice; actual old wrapped result 4096/4097, new -4.
    history_batch={}
    p_a=root/"hist-batch-a.xlsx"
    inp_a,old_a,new_a=filler(1000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (4096,4097):
        p=root/f"hist-batch-{target}.xlsx"
        paths=[p_a,p]
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes({"content":batch_content(paths,[payload(old_a),body])}))
        exact_source(p,inp);sources.append(p)
        history_batch[target]=(paths,[old_a,old],[new_a,new])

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
        assert row["success"], row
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
        name = "excel-numeric-" + tag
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

    try:
        engine=launch_engine(BIN,"native")
        cand=report
        batch_notice=warning_text("read_multiple_files","offset")
        for p,(target,old,new) in raw_cap.items():
            assert len(payload(old))==target and len(payload(new))==target-2
            actual=read(p)
            if target<=500000:
                response_equal(actual,result_for(p,payload(new)),p.name+" native existing exact old-cap success shrinks")
            else:
                response_equal(actual,exact_error("Excel read response exceeds preview limit"),
                               p.name+" native old raw cap refusal preserved")
            cand["raw_cap"][p.name]=response_summary(actual)
        for p,(ui,target,old,new) in history_cases.items():
            actual=read(p,ui=ui)
            assert compact_bytes(result_for(p,payload(old),ui))==target
            assert compact_bytes(result_for(p,payload(new),ui))==target-2
            chosen=new if target==4096 else old
            expected=result_for(p,payload(chosen),ui)
            response_equal(actual,expected,p.name+" native exact history-class selected result")
            hist=assert_history("read_file",expected)
            cand["history"][p.name]={"actual":response_summary(actual),**hist}
            check(p.name+" native history class unchanged",hist["output_omitted"]==(target>4096))
        for target,(paths,old,new) in history_batch.items():
            actual=batch(paths)
            assert compact_bytes({"content":batch_content(paths,[payload(g) for g in old])})==target
            assert compact_bytes({"content":batch_content(paths,[payload(g) for g in new])})==target-4
            chosen=new if target==4096 else old
            expected={"content":batch_content(paths,[payload(g) for g in chosen])}
            response_equal(actual,expected,f"native batch history {target} exact prior omission class")
            hist=assert_history("read_multiple_files",expected)
            cand["history"][f"batch-{target}"]={"actual":response_summary(actual),**hist}
            check(f"native batch history {target} class unchanged",hist["output_omitted"]==(target>4096))

        # Unknown arguments remain exactly stage37 display and advice
        # policy, including immediate vs deferred timing-dependent delivery.
        for p,(target,old,new) in advisory_cases.items():
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            assert len((page_prefix(p)+payload(old)).encode())==target
            assert len((page_prefix(p)+payload(new)).encode())==target-2
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+result_for(p,payload(old))["content"]}
            response_equal(actual,wanted,p.name+" native unknown argument exact prior output/advisory")
            cand["advisory"][p.name]={"deferred":deferred,"actual":response_summary(actual)}
        paths,old,new=history_batch[4096]
        prior={"content":batch_content(paths,[payload(g) for g in old])}
        actual,deferred=prior_with_delivery("read_multiple_files",{"paths":[str(p) for p in paths],"offset":0})
        wanted={"content":([] if deferred else [tblock(batch_notice)])+prior["content"]}
        response_equal(actual,wanted,"native short shrink batch unknown argument exact prior")
        p=small
        body=payload(selected(golden_grid(SMALL_NATIVE),2,3,(2,4)))
        actual,deferred=prior_with_delivery("read_file",{"path":str(p),"range":"Sheet1!C3:D3","view_range":"ignored"})
        wanted={"content":([] if deferred else [tblock(notice)])+[tblock(page_prefix(p)+body)]}
        response_equal(actual,wanted,"native short pure-shrink unknown argument exact prior")

        for p,(target,old,new) in long_cases.items():
            assert compact_bytes(result_for(p,payload(old),True))==target
            assert compact_bytes(result_for(p,payload(new),True))==target-2
            actual=read(p,ui=True)
            cand["long_path"][str(target)]=response_summary(actual)
            if target==1048576:
                response_equal(actual,result_for(p,payload(new),True),"exact prior relay1MiB accepted, now smaller by two")
            else:
                response_equal(actual,exact_error("result exceeds preview retention bound; command was not repeated"),
                               "exact prior 1MiB+1 retention refusal preserved")
        for kind,target,paths,old,new in batch_cases:
            prior=batch_content(paths,[payload(g) for g in old])
            assert compact_bytes(prior if kind=="total" else prior[1:])==target
            actual=batch(paths)
            desired=batch_content(paths,[payload(g) for g in new])
            delta={"items":4,"mixed-items":2,"total":12}[kind]
            assert compact_bytes(desired if kind=="total" else desired[1:])==target-delta
            cand["batch"][f"{kind}-{target}"]=response_summary(actual)
            if target in (800000,850000):
                response_equal(actual["content"],desired,f"native {kind} prior exact {target} accepted with smaller payload")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),
                               f"native {kind} prior {target} refusal preserved despite smaller content")
                if kind=="items":
                    order=invoke("read_multiple_files",{"paths":[str(x) for x in paths]+[123]})
                    response_equal(order,exact_error("aggregate file response exceeds preview limit"),
                                   "native old prefix rejects before later invalid type")
        check("all native synthetic source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(engine)
    except AssertionError:
        print("SHRINK_NATIVE_FAILURE",json.dumps(report,ensure_ascii=False)[:140000],flush=True)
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
