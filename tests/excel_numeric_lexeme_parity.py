"""Frozen v0.3.9 XLSX/XLSM numeric wire JSON lexeme differential.
Synthetic regular files only; actual upstream first, then exact33 native.
No formulas, macros, real data, mutation calls, or parser/policy changes.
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
# OOXML raw value lexemes; two string cells are controls, not numbers.
INPUT = [
    ["0", "-0", "1e-7", "1e-6"],
    ["-1e-6", "1e-5", "1e20", "-1e20"],
    ["1e21", "-1e21", "9007199254740992", "-9007199254740992"],
    ["1.25", "-42.5", "1e20", "9007199254740992"],
]
# Frozen JSON.stringify and exact33 serde_json/zmij source predictions:
# compare exact JSON text, NEVER json.loads equality of numbers.
ORIGINAL = [
    ["0", "0", "1e-7", "0.000001"],
    ["-0.000001", "0.00001", "100000000000000000000", "-100000000000000000000"],
    ["1e+21", "-1e+21", "9007199254740992", "-9007199254740992"],
    ["1.25", "-42.5", '"1e20"', '"9007199254740992"'],
]
NATIVE = [
    ["0", "0", "1e-7", "1e-6"],
    ["-1e-6", "0.00001", "1e+20", "-1e+20"],
    ["1e+21", "-1e+21", "9007199254740992.0", "-9007199254740992.0"],
    ["1.25", "-42.5", '"1e20"', '"9007199254740992"'],
]
OUTSIDE = b"SYNTHETIC_OUTSIDE_NUMERIC_TOKEN_MUST_NOT_BE_RETURNED\n"
MAX_BYTES = 1024 * 1024


def sheet_xml():
    rows = []
    for r, values in enumerate(INPUT, 1):
        cells = []
        for c, value in enumerate(values):
            ref = chr(65 + c) + str(r)
            if r == 4 and c >= 2:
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


def payload(grid):
    return "[" + ",".join("[" + ",".join(row) + "]" for row in grid) + "]"


def excel_page(path, grid, pagination=""):
    return (f"[Sheet: 'Sheet1' from {path}]{pagination}\n"
            '[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: "Sheet1!E5", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n'
            + payload(grid))


# Ordinary full/selected row, bounded range, one past end, negative offset,
# length=0 means no limit for original Excel. A string control is exact.
CASES = [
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


def selected(grid, start, end, cols):
    lo, hi = cols if cols else (0, 4)
    return [row[lo:hi] for row in grid[start:end]]


def utf8_bytes(s):
    return len(s.encode("utf-8"))


def json_bytes(value):
    # Exact UTF-8 compact serialization length for these ASCII result
    # objects/paths; the numeric payload is a string, not a JSON number.
    return utf8_bytes(json.dumps(value, ensure_ascii=False, separators=(",", ":")))


def sizes(original, native):
    return {"original_raw_bytes": utf8_bytes(original), "native_raw_bytes": utf8_bytes(native),
            "native_to_original_raw_delta": utf8_bytes(original) - utf8_bytes(native),
            "original_json_text_block_bytes": json_bytes(tblock(original)),
            "native_json_text_block_bytes": json_bytes(tblock(native)),
            "native_to_original_json_delta": json_bytes(tblock(original)) - json_bytes(tblock(native))}


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode),
            path.stat().st_mtime_ns)


def info_view(result):
    assert not error(result), result
    assert len(result["content"]) == 1 and result["content"][0]["type"] == "text", result
    assert "structuredContent" not in result, result
    out = []
    for line in text(result).splitlines():
        if line.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = line.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z"), (key, value)
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            line = key + ": <ISO timestamp>"
        out.append(line)
    return out


def expected_info(path):
    return [f"size: {path.stat().st_size}", "created: <ISO timestamp>", "modified: <ISO timestamp>",
            "accessed: <ISO timestamp>", "isDirectory: false", "isFile: true", "permissions: 640",
            "fileType: excel", "sheets: ", "  [0] { name: Sheet1, rowCount: 4, colCount: 4 }", "isExcelFile: true"]


def expected_batch(paths, grid):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n" + excel_page(p, grid)) for p in paths]]


report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "native_negative": {},
          "source_predicted_cell_lexemes": [
              {"row": r + 1, "column": c + 1, "original": o, "native": n,
               "native_to_original_raw_delta": utf8_bytes(o) - utf8_bytes(n)}
              for r, (orow, nrow) in enumerate(zip(ORIGINAL, NATIVE)) for c, (o, n) in enumerate(zip(orow, nrow))]}
with tempfile.TemporaryDirectory(prefix="aic-excel-numeric-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    paths = [root / "numeric.xlsx", root / "numeric.xlsm"]
    for p in paths:
        make_excel(p, macro_enabled=p.suffix == ".xlsm")
        assert p.stat().st_size < MAX_BYTES
    outside = lab / "outside.xlsx"
    outside.write_bytes(OUTSIDE)
    outside_alias = root / "outside.xlsx"
    outside_alias.symlink_to(outside)
    dangling = root / "dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo = root / "fifo.xlsx"
    os.mkfifo(fifo, 0o600)
    invalid = root / "invalid.xlsx"
    invalid.write_bytes(b"\0not a spreadsheet")
    large = root / "oversize.xlsx"
    data = paths[0].read_bytes()
    large.write_bytes(data + bytes(MAX_BYTES + 1 - len(data)))
    ordinary = paths + [outside, invalid, large]
    for p in ordinary:
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    initial = {p: fingerprint(p) for p in ordinary}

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
                wanted = [tblock(excel_page(path, ORIGINAL))]
                report["warm"] = {"actual": result, "expected": wanted}
                if result["content"] != wanted:
                    print("ORIGINAL_WARM_MISMATCH", json.dumps(report["warm"], ensure_ascii=False), flush=True)
                check("frozen ExcelJS ready and exact original numeric lexemes", result["content"] == wanted)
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
        for ix, p in enumerate(paths):
            record = report["ordinary"][p.name] = {}
            for name, args, lo, hi, cols, pagination in CASES:
                actual = read(p, args, True)
                expected = [tblock(excel_page(p, selected(ORIGINAL, lo, hi, cols), pagination))]
                record[name] = {"original": actual, "expected_original": expected}
                check("actual frozen " + p.name + " " + name + " exact numeric JSON",
                      not error(actual) and actual["content"] == expected and "structuredContent" not in actual)
            ui, meta = read(p, upstream=True, ui=True), info(p, True)
            record["ui"] = {"original": ui, "original_compiled": compiled_ui[ix]}
            record["meta"] = {"original": meta, "expected": expected_info(p)}
            ui_meta = {"fileName": p.name, "filePath": str(p), "fileType": "unsupported"}
            check("actual frozen UI wire payload", not error(ui) and ui["content"] == record["full"]["expected_original"])
            check("actual frozen compiled UI payload and metadata",
                  not error(compiled_ui[ix]) and compiled_ui[ix]["content"] == ui["content"]
                  and compiled_ui[ix].get("structuredContent") == ui_meta
                  and ("structuredContent" not in ui or ui["structuredContent"] == ui_meta))
            check("actual frozen ordered Excel metadata", info_view(meta) == expected_info(p))
        original_batch = batch(paths, True)
        report["batch"] = {"original": original_batch, "expected_original": expected_batch(paths, ORIGINAL)}
        check("actual frozen both workbook batch exact numeric JSON",
              not error(original_batch) and original_batch["content"] == expected_batch(paths, ORIGINAL))
        check("all original synthetic sources preserved", all(fingerprint(p) == initial[p] for p in ordinary))

        # Only after all actual original gates, launch unchanged exact33.
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "excel-numeric-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "excel-numeric-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        for p in paths:
            record = report["ordinary"][p.name]
            for name, args, lo, hi, cols, pagination in CASES:
                actual = read(p, args)
                expected = [tblock(excel_page(p, selected(NATIVE, lo, hi, cols), pagination))]
                observed = record[name]
                observed["native"] = actual
                observed["expected_native"] = expected
                # Diagnose any mistaken prediction without relaxing exact
                # original/native comparisons; actual text recorded first.
                if error(actual) or actual["content"] != expected:
                    print("NATIVE_LEXEME_MISMATCH", p.name, name, json.dumps(observed, ensure_ascii=False), flush=True)
                check("exact33 " + p.name + " " + name + " exact predicted native numeric JSON",
                      not error(actual) and actual["content"] == expected and "structuredContent" not in actual)
                difference = expected != observed["expected_original"]
                check("exact33 " + p.name + " " + name + " expected actual original equality/inequality",
                      (actual["content"] == observed["original"]["content"]) == (not difference))
                observed["sizes"] = sizes(text(observed["original"]), text(actual))
                print("WIRE_SIZE", p.name, name, json.dumps(observed["sizes"]), flush=True)
            ui, meta = read(p, ui=True), info(p)
            record["ui"]["native"], record["meta"]["native"] = ui, meta
            check("exact33 UI native numeric payload and original caller metadata",
                  not error(ui) and ui["content"] == record["full"]["expected_native"]
                  and ui.get("structuredContent") == record["ui"]["original_compiled"]["structuredContent"])
            check("exact33 ordered Excel metadata unchanged", info_view(meta) == info_view(record["meta"]["original"]) == expected_info(p))
        native_batch = batch(paths)
        batch_record = report["batch"]
        batch_record["native"] = native_batch
        batch_record["expected_native"] = expected_batch(paths, NATIVE)
        check("exact33 both workbook batch exact numeric JSON and observed original difference",
              not error(native_batch) and native_batch["content"] == batch_record["expected_native"]
              and native_batch["content"] != original_batch["content"])
        batch_record["budget"] = {"old_native_items_bytes": json_bytes(native_batch["content"][1:]),
                                  "desired_original_items_bytes": json_bytes(original_batch["content"][1:]),
                                  "old_native_content_bytes": json_bytes(native_batch["content"]),
                                  "desired_original_content_bytes": json_bytes(original_batch["content"])}
        for prefix in ("items", "content"):
            budget = batch_record["budget"]
            budget["native_to_original_" + prefix + "_delta"] = (budget["desired_original_" + prefix + "_bytes"]
                                                                  - budget["old_native_" + prefix + "_bytes"])
        print("BATCH_WIRE_SIZE", json.dumps(batch_record["budget"]), flush=True)
        check("batch item and total payload comfortably below unchanged 800000/850000 caps",
              max(batch_record["budget"]["old_native_items_bytes"], batch_record["budget"]["desired_original_items_bytes"]) <= 800000
              and max(batch_record["budget"]["old_native_content_bytes"], batch_record["budget"]["desired_original_content_bytes"]) <= 850000)
        cell_deltas = [v["native_to_original_raw_delta"] for v in report["source_predicted_cell_lexemes"]]
        check("numeric normalization may both shrink and grow; no budget weakening implied",
              min(cell_deltas) < 0 < max(cell_deltas))

        for label, p in (("outside-absolute", outside), ("outside-alias", outside_alias),
                         ("dangling", dangling), ("fifo", fifo), ("invalid", invalid), ("oversize", large)):
            result = {"read": read(p), "ui": read(p, ui=True), "batch": batch([p])}
            report["native_negative"][label] = result
            check("exact33 " + label + " read/UI denied and no UI metadata",
                  error(result["read"]) and error(result["ui"]) and "structuredContent" not in result["ui"])
            check("exact33 " + label + " batch per-file error only",
                  not error(result["batch"]) and len(result["batch"]["content"]) == 1
                  and text(result["batch"]).startswith(f"{p}: Error - "))
            raw = json.dumps(result, ensure_ascii=False)
            check("exact33 " + label + " outside private sentinel absent",
                  OUTSIDE.decode().strip() not in raw and base64.b64encode(OUTSIDE).decode() not in raw)
            if label == "oversize":
                check("exact33 1MiB bounded source read remains enforced",
                      all("file exceeds bounded read size" in text(v) for v in result.values()))
        for label, args, message in (
            ("cell-limit", {"range": "A1:CV1001", "length": 0}, "Excel read range exceeds preview cell limit"),
            ("payload-limit", {"range": "A1:CV1000"}, "Excel read response exceeds preview limit"),
        ):
            actual = read(paths[0], args)
            report["native_negative"][label] = actual
            check("exact33 " + label + " bounded refusal", error(actual) and message in text(actual))
        check("all native synthetic sources preserved", all(fingerprint(p) == initial[p] for p in ordinary))
        check("outside/dangling aliases and FIFO preserved",
              os.readlink(outside_alias) == str(outside) and os.readlink(dangling) == "missing.xlsx"
              and not (root / "missing.xlsx").exists() and stat.S_ISFIFO(fifo.lstat().st_mode))
    except AssertionError:
        print("SYNTHETIC_FAILURE_EVIDENCE", json.dumps(report, ensure_ascii=False), flush=True)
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
