"""Actual frozen + exact34 old + candidate Excel numeric wire on same files.
Only synthetic XLSX/XLSM read-only capability; typed numeric normalization
must preserve old/new 500k and monotonic outer encoded response limits.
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


SMALL_INPUT = [
    [("n", raw) for raw in ["0", "-0", "1e-7", "1e-6"]],
    [("n", raw) for raw in ["-1e-6", "1e-5", "1e20", "-1e20"]],
    [("n", raw) for raw in ["1e21", "-1e21", "9007199254740992", "-9007199254740992"]],
    [("n", "1.25"), ("n", "-42.5"), ("s", "1e20"), ("s", "9007199254740992")],
]
SMALL_ORIGINAL = "[[0,0,1e-7,0.000001],[-0.000001,0.00001,100000000000000000000,-100000000000000000000],[1e+21,-1e+21,9007199254740992,-9007199254740992],[1.25,-42.5,\"1e20\",\"9007199254740992\"]]"
SMALL_NATIVE = "[[0,0,1e-7,1e-6],[-1e-6,0.00001,1e+20,-1e+20],[1e+21,-1e+21,9007199254740992.0,-9007199254740992.0],[1.25,-42.5,\"1e20\",\"9007199254740992\"]]"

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


def grid_from_result(result, path, pagination, expected_rows, width):
    assert not error(result) and len(result["content"]) == 1, result
    raw = text(result)
    prefix = page_prefix(path, pagination)
    assert raw.startswith(prefix), raw
    body = raw[len(prefix):]
    grid = json.loads(body, parse_int=Numeric, parse_float=Numeric)
    assert isinstance(grid, list) and len(grid) == expected_rows
    assert all(isinstance(row, list) and len(row) == width for row in grid)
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


def expected_info(path, inputs):
    return [f"size: {path.stat().st_size}", "created: <ISO timestamp>", "modified: <ISO timestamp>",
            "accessed: <ISO timestamp>", "isDirectory: false", "isFile: true", "permissions: 640",
            "fileType: excel", "sheets: ", f"  [0] {{ name: Sheet1, rowCount: {len(inputs)}, colCount: {len(inputs[0])} }}", "isExcelFile: true"]


def batch_content(paths, bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n" + page_prefix(p) + body) for p, body in zip(paths, bodies)]]


def selected(grid, lo, hi, cols):
    a, b = cols if cols else (0, len(grid[0]))
    return [row[a:b] for row in grid[lo:hi]]


def corpus_cases():
    return [
        ("full", {}, 0, HEIGHT, None, ""),
        ("anchor", {"length": 1}, 0, 1, None, f"\n[Showing rows 1-1 of {HEIGHT} total. Use offset/length to paginate.]"),
        ("mantissa-range", {"range": "Sheet1!A2:H13"}, 1, 13, None, ""),
        ("late-page", {"offset": HEIGHT-5, "length": 3}, HEIGHT-5, HEIGHT-2, None,
         f"\n[Showing rows {HEIGHT-4}-{HEIGHT-2} of {HEIGHT} total. Use offset/length to paginate.]"),
        ("shrink-tail", {"offset": -1}, HEIGHT-1, HEIGHT, None,
         f"\n[Showing rows {HEIGHT}-{HEIGHT} of {HEIGHT} total. Use offset/length to paginate.]"),
        ("literal-row", {"range": f"Sheet1!A{HEIGHT-1}:H{HEIGHT-1}"}, HEIGHT-2, HEIGHT-1, None, ""),
        ("zero-length", {"length": 0}, 0, HEIGHT, None, ""),
    ]


def small_cases():
    return [
        ("full", {}, 0, 4, None, ""),
        ("first-page", {"length": 1}, 0, 1, None, "\n[Showing rows 1-1 of 4 total. Use offset/length to paginate.]"),
        ("offset-page", {"offset": 1, "length": 2}, 1, 3, None, "\n[Showing rows 2-3 of 4 total. Use offset/length to paginate.]"),
        ("tail", {"offset": -1, "length": 1}, 3, 4, None, "\n[Showing rows 4-4 of 4 total. Use offset/length to paginate.]"),
        ("range", {"range": "Sheet1!C1:D3"}, 0, 3, (2, 4), ""),
        ("unsafe-integers", {"range": "Sheet1!C3:D3"}, 2, 3, (2, 4), ""),
        ("literal-controls", {"range": "Sheet1!C4:D4"}, 3, 4, (2, 4), ""),
        ("zero-length", {"length": 0}, 0, 4, None, ""),
        ("past-end", {"offset": 4}, 4, 4, None, "\n[No rows returned: row 5 is past the end (4 rows total). Use offset/length to paginate.]"),
    ]


def candidate_grid(old):
    proposed_grid = [[proposed(v)[0] if isinstance(v, Numeric) else v for v in row] for row in old]
    a, b = len(payload(old).encode()), len(payload(proposed_grid).encode())
    eligible = a <= 500000 and a <= b <= 500000
    return proposed_grid if eligible else old, a, b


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


report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "near_cap": {}, "batch_bounds": {}}
with tempfile.TemporaryDirectory(prefix="aic-excel-numeric-candidate-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    groups = {}
    all_paths = []
    for kind, inputs, cases in (("small", SMALL_INPUT, small_cases()), ("corpus", INPUT, corpus_cases())):
        for ext in ("xlsx", "xlsm"):
            p = root / f"{kind}.{ext}"
            groups[p] = (inputs, cases)
            make_excel(p, inputs, macro_enabled=(ext == "xlsm"))
            all_paths.append(p)

    near = {}
    # Actual new payload exactly500000, growth fallback (500001), old
    # exact500000 with growth fallback, and old500001 shrink refusal.
    for name, target, raw, old_token, new_token in (
        ("new-exact", 499984, "1e20", "1e+20", "100000000000000000000"),
        ("new-over", 499985, "1e20", "1e+20", "100000000000000000000"),
        ("old-exact", 500000, "1e20", "1e+20", "100000000000000000000"),
        ("old-over-shrink", 500001, "9007199254740992", "9007199254740992.0", "9007199254740992"),
    ):
        p = root / (name + ".xlsx")
        inp, old, new = filler(target, raw, old_token, new_token)
        make_excel(p, inp)
        near[p] = (inp, old, new)
        all_paths.append(p)

    # Actual aggregate item budget: dynamic synthetic path/text wrapper
    # sizes account for escaping, then choose exact 800000 and 800001.
    # Do not change existing 850000 total guard; separate exact unit probes
    # exercise it including summary and actual JsonArraySize.
    pair_a, pair_b, pair_c = [root / n for n in ("batch-a.xlsx", "batch-b.xlsx", "batch-c.xlsx")]
    inp_a, old_a, new_a = filler(399000, "1e20", "1e+20", "100000000000000000000")
    make_excel(pair_a, inp_a)
    near[pair_a] = (inp_a, old_a, new_a)
    all_paths.append(pair_a)
    for p, limit in ((pair_b, 800000), (pair_c, 800001)):
        _, _, tiny = filler(1000, "1e20", "1e+20", "100000000000000000000")
        current = compact_bytes(batch_content([pair_a, p], [payload(new_a), payload(tiny)])[1:])
        target = 1000 + limit - current
        inp, old, new = filler(target, "1e20", "1e+20", "100000000000000000000")
        assert compact_bytes(batch_content([pair_a, p], [payload(new_a), payload(new)])[1:]) == limit
        make_excel(p, inp)
        near[p] = (inp, old, new)
        all_paths.append(p)
    # Independent frozen date/cache/merge fixture read controls, not new
    # edits. The dedicated existing shared-formula and escape regressions
    # are also run by the isolated workflow against the candidate.
    regressions = {}
    date_fixture = json.loads(pathlib.Path(__file__).with_name("excel_date_fixture.json").read_text())
    for case in date_fixture:
        p = root / ("date-1904.xlsx" if case["date1904"] else "date-1900.xlsx")
        p.write_bytes(base64.b64decode(case["initial"]))
        regressions[p] = [{"range":"Dates!A1:X1","length":1},
                          {"range":"Dates!J1:P1","length":1}, {"range":"Other!A1:A1"}]
        all_paths.append(p)
    merged = json.loads(pathlib.Path(__file__).with_name("excel_merged_reference.json").read_text())
    p = root / "merged-control.xlsx"
    p.write_bytes(base64.b64decode(merged["initial"]))
    regressions[p] = [{"range":"Sheet1!A1:E5"}, {"range":"Untouched!A1:A1"}]
    all_paths.append(p)
    report["regressions"] = {}
    for p in all_paths:
        assert p.stat().st_size < MAX_BYTES
        with zipfile.ZipFile(p) as z:
            assert all(x.file_size <= MAX_BYTES for x in z.infolist())
            assert sum(x.file_size for x in z.infolist()) < 32 * MAX_BYTES
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    outside = lab / "outside.xlsx"
    outside.write_bytes(b"SYNTHETIC_NUMERIC_OUTSIDE_TOKEN_MUST_NOT_BE_RETURNED")
    outside_alias = root / "outside-alias.xlsx"
    outside_alias.symlink_to(outside)
    dangling = root / "dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo = root / "fifo.xlsx"
    os.mkfifo(fifo, 0o600)
    invalid = root / "invalid.xlsx"
    invalid.write_bytes(b"\0not a workbook")
    oversize = root / "oversize.xlsx"
    data = next(iter(groups)).read_bytes()
    oversize.write_bytes(data + bytes(MAX_BYTES + 1 - len(data)))
    sources = all_paths + [outside, invalid, oversize]
    initial = {p: fingerprint(p) for p in sources}
    guards = [outside, outside_alias, dangling, fifo, invalid, oversize]
    report["guards"] = {}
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

    def warm(path):
        expected = (f"Error: Can't read {path.name} yet: Desktop Commander is still "
                    "loading its Excel support (it starts right after launch). Try again in a few seconds.")
        deadline = time.monotonic() + 30
        while True:
            result = read(path, upstream=True)
            if not error(result):
                check("actual frozen small known exact wire", text(result) == page_prefix(path) + SMALL_ORIGINAL)
                return
            assert text(result) == expected, result
            assert time.monotonic() < deadline
            time.sleep(1)

    def summary(result):
        return {"error": error(result), "content_bytes": compact_bytes(result["content"]),
                "content_sha256": hashlib.sha256(json.dumps(result["content"], ensure_ascii=False,
                    separators=(",", ":")).encode()).hexdigest(),
                "prefix": text(result)[:200], "structuredContent": result.get("structuredContent")}

    try:
        original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                         env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual original allowed synthetic root", str(root) in text(invoke("get_config", {}, original=True)))
        warm(next(iter(groups)))
        compiled_ui = actual_original_ui(list(groups))
        orig_grids, old_grids, actual_candidate_grids = {}, {}, {}
        for ix, (p, (inputs, cases)) in enumerate(groups.items()):
            rec = report["ordinary"][p.name] = {}
            for name, args, lo, hi, cols, pagination in cases:
                actual = read(p, args, True)
                width = cols[1]-cols[0] if cols else len(inputs[0])
                grid, body = grid_from_result(actual, p, pagination, hi-lo, width)
                rec[name] = {"original": actual}
                if name == "full":
                    orig_grids[p] = grid
                    if len(inputs) == 4:
                        response_equal(body, SMALL_ORIGINAL, p.name + " original small exact")
                else:
                    response_equal(body, payload(selected(orig_grids[p], lo, hi, cols)), p.name + " original " + name + " exact slice")
            ui, meta = read(p, upstream=True, ui=True), info(p, True)
            rec["ui"], rec["meta"] = {"original": ui, "compiled": compiled_ui[ix]}, {"original": meta}
            response_equal(ui["content"], rec["full"]["original"]["content"], p.name + " original UI exact")
            response_equal(compiled_ui[ix]["content"], ui["content"], p.name + " original compiled UI exact")
            response_equal(info_view(meta), expected_info(p, inputs), p.name + " original ordered metadata")
        ordinary_paths = list(groups)
        actual = batch(ordinary_paths, True)
        response_equal(actual["content"], batch_content(ordinary_paths, [payload(orig_grids[p]) for p in ordinary_paths]),
                       "actual original small and corpus batch exact")
        report["ordinary_batch"] = {"original": actual}
        for p, (inp, old, new) in near.items():
            result = read(p, upstream=True)
            expected = [tblock(page_prefix(p) + payload(new))]
            response_equal(result["content"], expected, p.name + " original near/cap exact decimal text")
            report["near_cap"][p.name] = {"original": summary(result),
                                         "old_expected_bytes": len(payload(old)),
                                         "new_expected_bytes": len(payload(new))}
        for p in (pair_b, pair_c):
            actual = batch([pair_a, p], True)
            expected = batch_content([pair_a, p], [payload(near[pair_a][2]), payload(near[p][2])])
            response_equal(actual["content"], expected, p.name + " original near-batch exact")
            report["batch_bounds"][p.name] = {"original": summary(actual)}
        for p, args_list in regressions.items():
            actual = [read(p, args, True) for args in args_list]
            report["regressions"][p.name] = {"original": actual}
            check(p.name + " actual frozen date/merge controls succeed", all(not error(v) for v in actual))
        check("actual original source SHA/mode/mtime preserved", all(fingerprint(p) == initial[p] for p in sources))

        old_engine = launch_engine(OLD_BIN, "old")
        for p, (inputs, cases) in groups.items():
            rec = report["ordinary"][p.name]
            for name, args, lo, hi, cols, pagination in cases:
                actual = read(p, args)
                width = cols[1]-cols[0] if cols else len(inputs[0])
                grid, body = grid_from_result(actual, p, pagination, hi-lo, width)
                rec[name]["old"] = actual
                if name == "full":
                    old_grids[p] = grid
                    if len(inputs) == 4:
                        response_equal(body, SMALL_NATIVE, p.name + " old small exact")
                else:
                    response_equal(body, payload(selected(old_grids[p], lo, hi, cols)), p.name + " old " + name + " exact slice")
                reference = selected(orig_grids[p], lo, hi, cols)
                selected_input = selected(inputs, lo, hi, cols)
                classifications = [classify(o, n, source) for orow, nrow, srow in zip(reference, grid, selected_input)
                                   for o, n, source in zip(orow, nrow, srow)]
                check(p.name + " " + name + " old/frozen corpus classified with no unmatched digits",
                      all(e["class"] in ("already_exact", "literal_exact", "exact_after_scientific_decimal", "exact_after_unsafe_integral_dot_zero") for e in classifications))
            ui, meta = read(p, ui=True), info(p)
            rec["ui"]["old"], rec["meta"]["old"] = ui, meta
            response_equal(ui["content"], rec["full"]["old"]["content"], p.name + " old UI exact")
            response_equal(info_view(meta), info_view(rec["meta"]["original"]), p.name + " old metadata exact")
        actual = batch(ordinary_paths)
        response_equal(actual["content"], batch_content(ordinary_paths, [payload(old_grids[p]) for p in ordinary_paths]),
                       "old small and corpus batch exact")
        report["ordinary_batch"]["old"] = actual
        for p, (_, old, _) in near.items():
            actual = read(p)
            report["near_cap"][p.name]["old"] = summary(actual)
            if len(payload(old)) <= 500000:
                response_equal(actual["content"], [tblock(page_prefix(p) + payload(old))], p.name + " old near-cap exact")
            else:
                check(p.name + " old 500k refusal", error(actual) and "Excel read response exceeds preview limit" in text(actual))
                report["near_cap"][p.name]["old_error"] = actual
        for p in (pair_b, pair_c):
            actual = batch([pair_a, p])
            response_equal(actual["content"], batch_content([pair_a, p], [payload(near[pair_a][1]), payload(near[p][1])]), p.name + " old batch below 800k")
            report["batch_bounds"][p.name]["old"] = summary(actual)
        for p, args_list in regressions.items():
            actual = [read(p, args) for args in args_list]
            report["regressions"][p.name]["old"] = actual
            check(p.name + " old date/merge controls succeed", all(not error(v) for v in actual))
        old_cell_guard = read(next(iter(groups)), {"range":"A1:CV1001", "length":0})
        old_payload_guard = read(next(iter(groups)), {"range":"A1:CV1000"})
        check("old actual 100k cell limit", error(old_cell_guard) and "Excel read range exceeds preview cell limit" in text(old_cell_guard))
        check("old actual 500k null payload limit", error(old_payload_guard) and "Excel read response exceeds preview limit" in text(old_payload_guard))
        for p in guards:
            actual = {"read": read(p), "ui": read(p, ui=True), "batch": batch([p])}
            report["guards"][p.name] = {"old": actual}
            check(p.name + " old read/UI denied and no metadata",
                  error(actual["read"]) and error(actual["ui"]) and "structuredContent" not in actual["ui"])
            check(p.name + " old batch per-file error only",
                  not error(actual["batch"]) and len(actual["batch"]["content"]) == 1
                  and text(actual["batch"]).startswith(f"{p}: Error - "))
            check(p.name + " old outside token absent", "SYNTHETIC_NUMERIC_OUTSIDE_TOKEN_MUST_NOT_BE_RETURNED" not in json.dumps(actual))
            if p == oversize:
                check("old exact 1MiB source cap", all("file exceeds bounded read size" in text(v) for v in actual.values()))
        check("old source SHA/mode/mtime preserved", all(fingerprint(p) == initial[p] for p in sources))
        stop_engine(old_engine)

        candidate_engine = launch_engine(BIN, "candidate")
        for p, (inputs, cases) in groups.items():
            rec = report["ordinary"][p.name]
            for name, args, lo, hi, cols, pagination in cases:
                actual = read(p, args)
                width = cols[1]-cols[0] if cols else len(inputs[0])
                grid, body = grid_from_result(actual, p, pagination, hi-lo, width)
                rec[name]["candidate"] = actual
                old = selected(old_grids[p], lo, hi, cols)
                original_grid = selected(orig_grids[p], lo, hi, cols)
                wanted, a, b = candidate_grid(old)
                response_equal(body, payload(wanted), p.name + " " + name + " candidate exact cap-selected raw payload")
                check(p.name + " " + name + " candidate never shrinks serialized output",
                      compact_bytes(actual["content"]) >= compact_bytes(rec[name]["old"]["content"]))
                eligible = a <= b <= 500000
                check(p.name + " " + name + " candidate exact original or explicit old residual",
                      body == (payload(original_grid) if eligible else payload(old)))
                rec[name]["sizes"] = {"old": a, "proposed": b, "candidate": len(body), "eligible": eligible}
                print("CANDIDATE_VIEW", p.name, name, json.dumps(rec[name]["sizes"]), flush=True)
                if name == "full":
                    actual_candidate_grids[p] = grid
                if name in ("unsafe-integers", "shrink-tail", "late-page"):
                    check(p.name + " " + name + " verified pure/net-shrink residual retained", b < a and body == payload(old))
            ui, meta = read(p, ui=True), info(p)
            rec["ui"]["candidate"], rec["meta"]["candidate"] = ui, meta
            response_equal(ui["content"], rec["full"]["candidate"]["content"], p.name + " candidate UI payload")
            response_equal(ui.get("structuredContent"), rec["ui"]["compiled"].get("structuredContent"), p.name + " candidate UI metadata")
            response_equal(info_view(meta), info_view(rec["meta"]["original"]), p.name + " candidate ordered info")
        actual = batch(ordinary_paths)
        response_equal(actual["content"], report["ordinary_batch"]["original"]["content"], "candidate nonshrinking full mixed batch equals actual original")
        check("candidate small/corpus batch encoded bytes nonshrinking",
              compact_bytes(actual["content"]) >= compact_bytes(report["ordinary_batch"]["old"]["content"]))
        report["ordinary_batch"]["candidate"] = actual
        for p, (_, old, new) in near.items():
            actual = read(p)
            r = report["near_cap"][p.name]
            r["candidate"] = summary(actual)
            a, b = len(payload(old)), len(payload(new))
            if a > 500000:
                response_equal(actual, r["old_error"], p.name + " candidate exact old refusal (no shrink bypass)")
            else:
                expected = new if a <= b <= 500000 else old
                response_equal(actual["content"], [tblock(page_prefix(p) + payload(expected))], p.name + " candidate exact near-cap selected")
                check(p.name + " candidate actual output never smaller", r["candidate"]["content_bytes"] >= r["old"]["content_bytes"])
            print("NEAR_CAP_ACTUAL", p.name, json.dumps(r, ensure_ascii=False)[:1200], flush=True)
        for p, limit in ((pair_b, 800000), (pair_c, 800001)):
            actual = batch([pair_a, p])
            expected = batch_content([pair_a, p], [payload(near[pair_a][2]), payload(near[p][2])])
            assert compact_bytes(expected[1:]) == limit
            report["batch_bounds"][p.name]["candidate"] = summary(actual)
            if limit <= 800000:
                response_equal(actual["content"], expected, p.name + " actual exact800k item budget accept")
                check("actual exact800k items total still below850k", compact_bytes(actual["content"]) <= 850000)
            else:
                check("actual new 800001 item budget refusal",
                      error(actual) and "aggregate file response exceeds preview limit" in text(actual))
        for p, args_list in regressions.items():
            actual = [read(p, args) for args in args_list]
            report["regressions"][p.name]["candidate"] = actual
            response_equal(actual, report["regressions"][p.name]["old"], p.name + " candidate exact old date/merge read controls")
        cell_guard = read(next(iter(groups)), {"range":"A1:CV1001", "length":0})
        response_equal(cell_guard, old_cell_guard, "candidate exact old 100k cell refusal")
        response_equal(read(next(iter(groups)), {"range":"A1:CV1000"}), old_payload_guard, "candidate exact old 500k null payload refusal")
        for p in guards:
            actual = {"read": read(p), "ui": read(p, ui=True), "batch": batch([p])}
            report["guards"][p.name]["candidate"] = actual
            response_equal(actual, report["guards"][p.name]["old"], p.name + " candidate exact previous guard behavior")
        check("synthetic aliases and FIFO unchanged",
              os.readlink(outside_alias) == str(outside)
              and os.readlink(dangling) == "missing.xlsx"
              and not (root / "missing.xlsx").exists() and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("all three engines source SHA/mode/mtime preserved", all(fingerprint(p) == initial[p] for p in sources))
        stop_engine(candidate_engine)
    except AssertionError:
        print("NUMERIC_CANDIDATE_FAILURE", json.dumps(report, ensure_ascii=False)[:120000], flush=True)
        raise
    finally:
        stop_engine(procs)
        for f in logs:
            f.close()
        if REPORT:
            REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
