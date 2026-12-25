"""Actual frozen Excel numeric formatting corpus, exact33 unchanged native.
Finite synthetic numeric cells only plus literal controls; no formulas/macros.
Raw JSON numeric tokens are preserved and compared, not parsed numeric equality.
This is observations only: no product formatting or cap changes.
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
assert MODE == "baseline"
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
# Fixed deterministic mantissas span exact boundaries, binary64 rounding
# neighbors, significant-digit/tie candidates, and ordinary decimals.
MANTISSAS = [
    "1", "1.0000000000000001", "1.0000000000000002", "1.0000000000000003",
    "1.000000000000001", "1.000000000000002", "1.2345678901234567",
    "1.2345678901234568", "1.2345678901234569", "1.234567890123457",
    "1.4999999999999999", "1.5", "1.5000000000000001", "2.2250738585072014",
    "2.5", "3.141592653589793", "4.9406564584124654", "5.5555555555555555",
    "6.02214076", "7.500000000000001", "8.8888888888888888",
    "9.999999999999996", "9.999999999999998", "9.999999999999999",
]
# Every row has eight cells. A fixed known historical anchor row, then
# 288 varied numeric values, then thresholds and controls. Tail isolates
# only the already characterized shrink-only unsafe integers.
WIDTH = 8
values = [("n", v) for v in ["0", "-0", "1e-7", "1e-6", "-1e-6", "1e-5", "1e20", "-1e20"]]
for exp in (-6, 16, 17, 18, 19, 20):
    for m in MANTISSAS:
        for sign in ("", "-"):
            values.append(("n", f"{sign}{m}e{exp}"))
for raw in [
    "9.999999999999999e-7", "1.0000000000000001e-7", "9.999999999999998e-6",
    "1.0000000000000001e-5", "9.999999999999999e15", "1.0000000000000001e16",
    "9.999999999999999e20", "1.0000000000000001e21",
    "-9.999999999999999e-7", "-1.0000000000000001e-7", "-9.999999999999998e-6",
    "-1.0000000000000001e-5", "-9.999999999999999e15", "-1.0000000000000001e16",
    "-9.999999999999999e20", "-1.0000000000000001e21",
    "9007199254740991", "9007199254740992", "9007199254740993", "9007199254740994",
    "9007199254740995", "9007199254740996", "9007199254740997", "9007199254740998",
    "-9007199254740991", "-9007199254740992", "-9007199254740993", "-9007199254740994",
    "-9007199254740995", "-9007199254740996", "-9007199254740997", "-9007199254740998",
    "1.25", "-42.5", "0.125", "-0.0625", "1e21", "-1e21", "1e-7", "-1e-7",
]:
    values.append(("n", raw))
values += [("s", s) for s in ["1e20", "9007199254740992.0", "0.000001", "-0",
                               "1.25", "1e-6", "e+20", "literal control"]]
assert len(values) % WIDTH == 0
values += [("n", raw) for raw in ["9007199254740992", "-9007199254740992"] * 4]
assert 200 <= len(values) <= 500 and len(values) % WIDTH == 0
INPUT = [values[i:i + WIDTH] for i in range(0, len(values), WIDTH)]
HEIGHT = len(INPUT)
assert HEIGHT == 44 and len(values) == 352
MAX_BYTES = 1024 * 1024


def sheet_xml():
    rows = []
    for r, values in enumerate(INPUT, 1):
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


def make_excel(path, macro_enabled=False):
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
        SHEET: sheet_xml(),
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


def grid_from_result(result, path, pagination, expected_rows):
    assert not error(result) and len(result["content"]) == 1, result
    raw = text(result)
    prefix = page_prefix(path, pagination)
    assert raw.startswith(prefix), raw
    body = raw[len(prefix):]
    grid = json.loads(body, parse_int=Numeric, parse_float=Numeric)
    assert isinstance(grid, list) and len(grid) == expected_rows
    assert all(isinstance(row, list) and len(row) == WIDTH for row in grid)
    assert payload(grid) == body, (body, payload(grid))
    return grid, body


def bits(token):
    return struct.pack(">d", float(token)).hex()


def proposed(token):
    # Only the source-derived initial tranche: scientific -6/16..20,
    # exact decimal placement without changing mantissa digits; terminal .0
    # only for unsafe integral old f64 display. No arbitrary substitutions.
    match = re.fullmatch(r"(-?)([0-9]+)(?:\.([0-9]+))?e([+-]?[0-9]+)", token)
    if match:
        sign, whole, frac, exp = match.groups()
        exp = int(exp)
        if exp == -6 or 16 <= exp <= 20:
            frac = frac or ""
            digits = whole + frac
            point = len(whole) + exp
            if point <= 0:
                value = sign + "0." + "0" * (-point) + digits
            elif point >= len(digits):
                value = sign + digits + "0" * (point - len(digits))
            else:
                value = sign + digits[:point] + "." + digits[point:]
            assert bits(value) == bits(token), (token, value)
            return Numeric(value), "scientific_decimal"
    if re.fullmatch(r"-?[0-9]+\.0", token) and abs(float(token)) > 9007199254740991:
        value = token[:-2]
        assert bits(value) == bits(token), (token, value)
        return Numeric(value), "unsafe_integral_dot_zero"
    return token, "unchanged"


def classify(original, native, raw_input):
    kind, raw = raw_input
    if kind == "s":
        assert type(original) == str and type(native) == str and original == native == raw
        return {"class": "literal_exact", "input": raw, "original": original, "native": native,
                "proposed": native, "transform": "unchanged"}
    assert isinstance(original, Numeric) and isinstance(native, Numeric), (raw_input, original, native)
    norm, change = proposed(native)
    if original == native:
        status = "already_exact"
    elif bits(original) != bits(native):
        status = "different_binary64"
    elif original == norm:
        status = "exact_after_" + change
    elif change == "unchanged":
        status = "unhandled_lexeme"
    else:
        status = "same_binary64_different_digits"
    if change != "unchanged" and original == native and norm != original:
        status = "would_regress_already_exact"
    return {"class": status, "input": raw, "original": original, "native": native, "proposed": norm,
            "transform": change, "original_bits": bits(original), "native_bits": bits(native),
            "proposed_bits": bits(norm), "proposed_minus_old_bytes": len(norm) - len(native)}


def compact_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def sizes_report(path, pagination, original_grid, native_grid):
    proposed_grid = [[proposed(x)[0] if isinstance(x, Numeric) else x for x in row] for row in native_grid]
    old, new, original = payload(native_grid), payload(proposed_grid), payload(original_grid)
    old_size, new_size = len(old.encode()), len(new.encode())
    # Measurements of actual old and proposed representations. This is not
    # an implementation or a gate that can change the native result.
    eligible = old_size <= 500000 and old_size <= new_size <= 500000
    old_page, new_page = page_prefix(path, pagination) + old, page_prefix(path, pagination) + new
    old_wire, new_wire = compact_bytes(tblock(old_page)), compact_bytes(tblock(new_page))
    assert new_wire - old_wire == new_size - old_size
    counts = {
        "old_payload_bytes": old_size, "proposed_payload_bytes": new_size,
        "original_payload_bytes": len(original.encode()), "proposed_minus_old_bytes": new_size - old_size,
        "old_text_block_json_bytes": old_wire, "proposed_text_block_json_bytes": new_wire,
        "initial_tranche_eligible_size_only": eligible,
        "exact_original_after_proposal": new == original,
        "exact_original_after_size_only_tranche": (new if eligible else old) == original,
    }
    return proposed_grid, counts


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode),
            path.stat().st_mtime_ns)


def info_view(result):
    assert not error(result) and len(result["content"]) == 1 and "structuredContent" not in result
    out = []
    for line in text(result).splitlines():
        if line.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = line.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z")
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            line = key + ": <ISO timestamp>"
        out.append(line)
    return out


def expected_info(path):
    return [f"size: {path.stat().st_size}", "created: <ISO timestamp>", "modified: <ISO timestamp>",
            "accessed: <ISO timestamp>", "isDirectory: false", "isFile: true", "permissions: 640",
            "fileType: excel", "sheets: ", f"  [0] {{ name: Sheet1, rowCount: {HEIGHT}, colCount: {WIDTH} }}", "isExcelFile: true"]


def batch_content(paths, bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n" + page_prefix(p) + body) for p, body in zip(paths, bodies)]]


# All views select complete eight-column rows. Known tail is shrink-only.
CASES = [
    ("full", {}, 0, HEIGHT, ""),
    ("anchor", {"length": 1}, 0, 1, f"\n[Showing rows 1-1 of {HEIGHT} total. Use offset/length to paginate.]"),
    ("mantissa-range", {"range": "Sheet1!A2:H13"}, 1, 13, ""),
    ("late-page", {"offset": HEIGHT - 5, "length": 3}, HEIGHT-5, HEIGHT-2,
     f"\n[Showing rows {HEIGHT-4}-{HEIGHT-2} of {HEIGHT} total. Use offset/length to paginate.]"),
    ("shrink-tail", {"offset": -1}, HEIGHT-1, HEIGHT,
     f"\n[Showing rows {HEIGHT}-{HEIGHT} of {HEIGHT} total. Use offset/length to paginate.]"),
    ("literal-row", {"range": f"Sheet1!A{HEIGHT-1}:H{HEIGHT-1}"}, HEIGHT-2, HEIGHT-1, ""),
    ("zero-length", {"length": 0}, 0, HEIGHT, ""),
]


report = {"mode": MODE, "original_commit": sha, "corpus_count": len(values), "ordinary": {}, "class_counts": {}}
with tempfile.TemporaryDirectory(prefix="aic-excel-lexeme-corpus-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    paths = [root / "corpus.xlsx", root / "corpus.xlsm"]
    for p in paths:
        make_excel(p, macro_enabled=p.suffix == ".xlsm")
        assert p.stat().st_size < MAX_BYTES
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    initial = {p: fingerprint(p) for p in paths}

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

    def actual_original_ui(paths):
        # The stdio result may suppress metadata. Observe the actual compiled
        # handler with the same frozen ExcelJS loader, in a separate process.
        code = """import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = n => import(pathToFileURL(path.join(process.argv[1], 'dist', n)).href);
await load('bootstrap.js');
const { configManager } = await load('config-manager.js');
const { handleReadFile } = await load('handlers/filesystem-handlers.js');
const { exceljsPackage } = await load('utils/files/excel.js');
await configManager.loadConfig();
await exceljsPackage.preload();
if(!exceljsPackage.loaded) throw new Error('frozen Excel UI support failed');
const paths=JSON.parse(process.argv[2]);const values=[];
for(const p of paths) values.push(await handleReadFile({path:p,origin:'ui'}));
await new Promise(resolve=>process.stdout.write('AIC_UI_RESULT '+JSON.stringify(values)+String.fromCharCode(10),resolve));
process.exit(0);
"""
        out = subprocess.run(["node", "--input-type=module", "-e", code, str(UPSTREAM),
                              json.dumps([str(p) for p in paths])],
                             env={**env, "HOME": str(home)}, check=True, timeout=60, capture_output=True, text=True)
        return json.loads(next(line[len("AIC_UI_RESULT "):] for line in out.stdout.splitlines()
                               if line.startswith("AIC_UI_RESULT ")))

    def warm(path):
        expected = (f"Error: Can't read {path.name} yet: Desktop Commander is still "
                    "loading its Excel support (it starts right after launch). Try again in a few seconds.")
        deadline = time.monotonic() + 30
        while True:
            result = read(path, upstream=True)
            if not error(result):
                grid, body = grid_from_result(result, path, "", HEIGHT)
                report["warm"] = {"actual": result, "raw_body": body}
                check("actual frozen ExcelJS ready with exact raw-token reconstruction", bool(grid))
                return
            assert text(result) == expected, result
            assert time.monotonic() < deadline, "frozen ExcelJS loading deadline"
            time.sleep(1)

    try:
        original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                         env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual original restricted to synthetic root", str(root) in text(invoke("get_config", {}, original=True)))
        warm(paths[0])
        compiled_ui = actual_original_ui(paths)
        check("actual frozen compiled UI result count", len(compiled_ui) == len(paths))
        original_full = {}
        for ix, p in enumerate(paths):
            record = report["ordinary"][p.name] = {}
            for name, args, lo, hi, pagination in CASES:
                actual = read(p, args, True)
                record[name] = {"original": actual}
                grid, body = grid_from_result(actual, p, pagination, hi-lo)
                record[name]["original_body"] = body
                check("actual frozen " + p.name + " " + name + " exact raw wire reconstruction",
                      "structuredContent" not in actual)
                if name == "full":
                    original_full[p.name] = grid
                    # Known early anchors prove the already-green small
                    # baseline and ordinary string type preservation.
                    check("actual frozen known anchors unchanged",
                          payload(grid[:1]) == "[[0,0,1e-7,0.000001,-0.000001,0.00001,100000000000000000000,-100000000000000000000]]")
                    for row, inputs in zip(grid, INPUT):
                        for value, (kind, raw) in zip(row, inputs):
                            if kind == "s":
                                assert type(value) == str and value == raw
                            else:
                                assert isinstance(value, Numeric)
                else:
                    check("actual frozen " + p.name + " " + name + " exact selected lexical slice",
                          body == payload(original_full[p.name][lo:hi]))
            ui, meta = read(p, upstream=True, ui=True), info(p, True)
            record["ui"], record["meta"] = {"original": ui, "compiled": compiled_ui[ix]}, {"original": meta}
            check("actual frozen UI and compiled exact full raw payload",
                  not error(ui) and not error(compiled_ui[ix]) and ui["content"] == record["full"]["original"]["content"] == compiled_ui[ix]["content"])
            check("actual frozen UI caller metadata",
                  compiled_ui[ix].get("structuredContent") == {"fileName": p.name, "filePath": str(p), "fileType": "unsupported"})
            check("actual frozen ordered corpus metadata", info_view(meta) == expected_info(p))
        original_batch = batch(paths, True)
        report["batch"] = {"original": original_batch}
        check("actual frozen batch exact both workbook raw JSON texts",
              not error(original_batch) and original_batch["content"] == batch_content(paths, [payload(original_full[p.name]) for p in paths]))
        check("actual frozen generated xlsx/xlsm corpus identical lexemes",
              payload(original_full[paths[0].name]) == payload(original_full[paths[1].name]))
        check("original synthetic source SHA/mode/mtime unchanged", all(fingerprint(p) == initial[p] for p in paths))

        # Only after successful actual original exposure; exact stage33.
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "excel-numeric-corpus-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "excel-numeric-corpus-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        native_full = {}
        proposed_full = {}
        for p in paths:
            record = report["ordinary"][p.name]
            all_classifications = []
            for name, args, lo, hi, pagination in CASES:
                actual = read(p, args)
                obs = record[name]
                obs["native"] = actual
                grid, body = grid_from_result(actual, p, pagination, hi-lo)
                obs["native_body"] = body
                old_grid = grid
                orig_grid = original_full[p.name][lo:hi]
                check("exact33 " + p.name + " " + name + " exact raw native reconstruction", "structuredContent" not in actual)
                if name == "full":
                    native_full[p.name] = grid
                    check("exact33 known numeric anchors unchanged",
                          payload(grid[:1]) == "[[0,0,1e-7,1e-6,-1e-6,0.00001,1e+20,-1e+20]]")
                else:
                    check("exact33 " + p.name + " " + name + " exact selected lexical slice",
                          body == payload(native_full[p.name][lo:hi]))
                proposal, sizing = sizes_report(p, pagination, orig_grid, old_grid)
                obs["sizes"] = sizing
                obs["proposed_body"] = payload(proposal)
                classes = [classify(o, n, source) for orow, nrow, source_row in zip(orig_grid, old_grid, INPUT[lo:hi])
                           for o, n, source in zip(orow, nrow, source_row)]
                obs["classifications"] = classes
                counts = {}
                for entry in classes:
                    cls = entry["class"]
                    counts[cls] = counts.get(cls, 0) + 1
                    if cls not in ("already_exact", "literal_exact", "exact_after_scientific_decimal", "exact_after_unsafe_integral_dot_zero"):
                        print("CORPUS_LEXEME_UNMATCHED", p.name, name, json.dumps(entry), flush=True)
                obs["class_counts"] = counts
                print("CORPUS_VIEW", p.name, name, json.dumps({"counts": counts, "sizes": sizing}), flush=True)
                if name == "full":
                    all_classifications = classes
                    proposed_full[p.name] = proposal
                    check("corpus full actual native and frozen result differs",
                          body != obs["original_body"])
                    check("corpus full size proposal nonshrinking",
                          sizing["initial_tranche_eligible_size_only"] and sizing["proposed_minus_old_bytes"] > 0)
                    check("corpus includes exact post-expansion and dot-zero lexical matches",
                          counts.get("exact_after_scientific_decimal", 0) > 0
                          and counts.get("exact_after_unsafe_integral_dot_zero", 0) > 0)
                if name == "shrink-tail":
                    check("shrink-only actual tail would reduce size and is ineligible",
                          sizing["proposed_minus_old_bytes"] < 0 and not sizing["initial_tranche_eligible_size_only"])
                if name == "literal-row":
                    check("literal-only actual raw view is unchanged",
                          obs["native_body"] == obs["original_body"] == obs["proposed_body"])
            assert len(all_classifications) == len(values)
            report["class_counts"][p.name] = record["full"]["class_counts"]
            ui, meta = read(p, ui=True), info(p)
            record["ui"]["native"], record["meta"]["native"] = ui, meta
            check("native UI exact old full wire and frozen caller metadata",
                  not error(ui) and ui["content"] == record["full"]["native"]["content"]
                  and ui.get("structuredContent") == record["ui"]["compiled"]["structuredContent"])
            check("native ordered corpus metadata unchanged", info_view(meta) == info_view(record["meta"]["original"]) == expected_info(p))
        native_batch = batch(paths)
        report["batch"]["native"] = native_batch
        check("exact33 batch exact both old numeric JSON texts",
              not error(native_batch) and native_batch["content"] == batch_content(paths, [payload(native_full[p.name]) for p in paths]))
        check("native xlsx/xlsm corpus identical lexemes",
              payload(native_full[paths[0].name]) == payload(native_full[paths[1].name]))
        proposal_batch = batch_content(paths, [payload(proposed_full[p.name]) for p in paths])
        report["batch"]["measured_sizes"] = {
            "old_items": compact_bytes(native_batch["content"][1:]),
            "proposed_items": compact_bytes(proposal_batch[1:]),
            "old_content": compact_bytes(native_batch["content"]),
            "proposed_content": compact_bytes(proposal_batch),
        }
        print("CORPUS_BATCH_SIZE", json.dumps(report["batch"]["measured_sizes"]), flush=True)
        check("actual corpus proposed batch dimensions nonshrinking and under unchanged caps",
              report["batch"]["measured_sizes"]["old_items"] <= report["batch"]["measured_sizes"]["proposed_items"] <= 800000
              and report["batch"]["measured_sizes"]["old_content"] <= report["batch"]["measured_sizes"]["proposed_content"] <= 850000)

        # Exact arithmetic using actual observed lexemes from the anchor
        # and shrink-only row. These are modeled dimensions, NOT live large
        # workbook results and do not change any cap. Replicate rows below
        # 100k cells into numbers near 500k; actual prior 97-PASS baseline
        # separately exercised the source/100k/500k refusal.
        def model(row, count):
            # Compact outer array brackets, per-row brackets, inter-row comma.
            old_row = payload([row])[1:-1]
            alt_row = payload([[proposed(x)[0] if isinstance(x, Numeric) else x for x in row]])[1:-1]
            return {"rows": count, "cells": WIDTH*count,
                    "old_payload_bytes": 1 + count * (len(old_row.encode())+1),
                    "proposed_payload_bytes": 1 + count * (len(alt_row.encode())+1)}
        growth = native_full[paths[0].name][0]
        shrink = native_full[paths[0].name][-1]
        g0 = model(growth, 1)
        s0 = model(shrink, 1)
        grow_rows = (500000-1)//(g0["proposed_payload_bytes"]-1)+1
        shrink_rows = (500000-1)//(s0["old_payload_bytes"]-1)+1
        g, s = model(growth, grow_rows), model(shrink, shrink_rows)
        report["modeled_near_cap_not_actual_io"] = {"growth": g, "shrink": s}
        print("MODELED_NEAR_CAP_NOT_ACTUAL_IO", json.dumps(report["modeled_near_cap_not_actual_io"]), flush=True)
        check("modeled old success/new over500k growth and <=100k cells",
              g["old_payload_bytes"] <= 500000 < g["proposed_payload_bytes"] and g["cells"] <= 100000)
        check("modeled old over500k/new success shrink is not authorized",
              s["proposed_payload_bytes"] <= 500000 < s["old_payload_bytes"] and s["cells"] <= 100000)
        check("all source SHA/mode/mtime preserved", all(fingerprint(p) == initial[p] for p in paths))
    except AssertionError:
        # Synthetic data only, exact observed tokens captured before failure.
        print("CORPUS_FAILURE", json.dumps(report, ensure_ascii=False)[:180000], flush=True)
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
            REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
