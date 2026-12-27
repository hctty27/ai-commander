"""Frozen OSS direct hidden document suffix read/info/UI/batch differential.
Only synthetic regular files and read-only device capability; no writes via MCP.
Baseline explicitly witnesses hidden suffix misdispatch and the pre-existing PDF
metadata and markdown formatting differences. Candidate-dispatch retains these
independent residual differences; candidate-metadata fixes only the public
metadata residual; candidate requires fully exact public output.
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
assert MODE in ("baseline", "candidate-dispatch", "candidate-metadata", "candidate")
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



TEXT = b"dispatch control\nsecond line\n"
TEXT_PAGE = "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\ndispatch control\nsecond line"
BINARY_MESSAGE = ("Cannot read binary file as text: {name}\n\n"
                  "Use start_process + interact_with_process to analyze binary files with appropriate tools "
                  "(Node.js or Python libraries, command-line utilities, etc.).\n\n"
                  "The read_file tool only handles text files, images, and Excel files.")
OUTSIDE = b"SYNTHETIC_OUTSIDE_HIDDEN_DOCUMENT_MUST_NOT_BE_RETURNED\n"
MAX_BYTES = 1024 * 1024
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
DOC_XML = f'<w:document xmlns:w="{W}"><w:body><w:p><w:r><w:t>DOCX dispatch token</w:t></w:r></w:p></w:body></w:document>'
DOC_RAW_LINES = [f'<w:document xmlns:w="{W}">', "  <w:body>", "    <w:p>", "      <w:r>",
                 "        <w:t>DOCX dispatch token</w:t>", "      </w:r>", "    </w:p>",
                 "  </w:body>", "</w:document>"]
STYLE = '<styleSheet xmlns="'+NS+'"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
SHEET = "xl/worksheets/sheet1.xml"
ROWS = [["anchor", 42], ["tail", True]]
PDF_REF = json.loads(pathlib.Path(__file__).with_name("pdf_page_fixture.json").read_text())
assert PDF_REF["original"]["pages"] == ["Alpha", "Beta", "Gamma"]
assert PDF_REF["original"]["author"] == "Test Author" and PDF_REF["original"]["title"] == "Destination"
PDF_BYTES = base64.b64decode(PDF_REF["main"])


def zip_parts(path, parts):
    # All XML fixtures are ordinary self-contained documents, without external
    # relationships, embedded VBA, network resources, or live user material.
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in parts.items():
            ET.fromstring(value)
            z.writestr(name, value.encode("utf-8"))


def make_docx(path):
    zip_parts(path, {
        "[Content_Types].xml": f'<Types xmlns="{TYPES}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="word/document.xml"/></Relationships>',
        "word/document.xml": DOC_XML,
    })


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
        SHEET: f'<worksheet xmlns="{NS}"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>anchor</t></is></c><c r="B1"><v>42</v></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>tail</t></is></c><c r="B2" t="b"><v>1</v></c></row></sheetData></worksheet>',
    })


def tblock(value):
    return {"type": "text", "text": value}


def size_kb(value):
    tenths = (len(value.encode("utf-16-le")) // 2 * 10 + 512) // 1024
    return f"{tenths // 10}.{tenths % 10}"


def doc_outline():
    return (
        "DOCX Outline: 1 body children, 1 paragraphs, 0 tables, 0 images\n"
        'Edit with: edit_block(file, old_string="<w:t>old text</w:t>", new_string="<w:t>new text</w:t>")\n'
        "Raw XML: use read_file with offset=1 to see pretty-printed XML for advanced edits.\n"
        + "─" * 70 + "\n[0] w:p\n  <w:t>DOCX dispatch token</w:t>"
        + f"\n\nRaw XML: 9 lines, {size_kb(DOC_XML)}KB.\n"
        + "For bulk changes (translation, mass find/replace): use start_process with a Python script using zipfile to edit <w:t> elements."
    )


def excel_page(path, rows):
    return (f"[Sheet: 'Sheet1' from {path}]\n"
            '[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: "Sheet1!E5", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n'
            + json.dumps(rows, ensure_ascii=False, separators=(",", ":")))


def read_expected(path, kind, hidden_misdispatch=False, pdf_native_residual=False, limited=False, pdf_native_metadata=None):
    if hidden_misdispatch:
        return [tblock(BINARY_MESSAGE.format(name=path.name))]
    if kind == "docx":
        if limited:
            return [tblock("[DOCX XML: lines 1-3 of 9 (5 remaining)]\n" + "\n".join(DOC_RAW_LINES[1:4]))]
        return [tblock(doc_outline())]
    if kind in ("xlsx", "xlsm"):
        return [tblock(excel_page(path, ROWS[:1] if limited else ROWS))]
    if kind == "pdf":
        # CI 51809151564 / job 160169863682 captured actual frozen public
        # MCP output for all three names. The underlying fixture metadata
        # is not exposed by this original public adapter; markdown includes
        # a space and three terminal newlines. Exact29 native instead
        # includes author/title and has no terminal whitespace. The public
        # metadata candidate changes only the header, not the page body.
        if pdf_native_metadata is None:
            pdf_native_metadata = pdf_native_residual
        header = (f"PDF file: {path}, Author: Test Author, Title: Destination (3 pages) \n"
                  if pdf_native_metadata else f"PDF file: {path} (3 pages) \n")
        suffix = "" if pdf_native_residual else " \n\n\n"
        pages = [(2, "Beta")] if limited else [(1, "Alpha"), (2, "Beta"), (3, "Gamma")]
        return [tblock(header), *[tblock(f"<!-- Page: {n} -->\n{text}{suffix}") for n, text in pages]]
    assert kind == "text"
    return [tblock(TEXT_PAGE)]


def info_view(result):
    assert not error(result), result
    assert len(result["content"]) == 1 and result["content"][0]["type"] == "text", result
    assert "structuredContent" not in result, result
    lines = []
    for ln in text(result).splitlines():
        if ln.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = ln.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z"), (key, value)
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            ln = key + ": <ISO timestamp>"
        lines.append(ln)
    return lines


def expected_info(path, kind, hidden_misdispatch=False, pdf_native_residual=False):
    file_type = "binary" if hidden_misdispatch or kind == "pdf" else (
        "excel" if kind in ("xlsx", "xlsm") else kind)
    lines = [
        f"size: {path.stat().st_size}",
        "created: <ISO timestamp>", "modified: <ISO timestamp>", "accessed: <ISO timestamp>",
        "isDirectory: false", "isFile: true", "permissions: 640", "fileType: " + file_type,
    ]
    if hidden_misdispatch:
        return lines + ["isBinary: true"]
    if kind == "pdf":
        # Actual original public result omits these fields despite the
        # embedded fixture metadata. Preserve the native residual separately.
        return lines + ["isPdf: true", "totalPages: 3"] + (
            ["title: Destination", "author: Test Author"] if pdf_native_residual else [])
    if kind in ("xlsx", "xlsm"):
        return lines + ["sheets: ", "  [0] { name: Sheet1, rowCount: 2, colCount: 2 }", "isExcelFile: true"]
    if kind == "text":
        return lines + ["lineCount: 2", "lastLine: 1", "appendPosition: 2"]
    # The stage29 public DOCX contract has exactly eight legacy fields.
    return lines


def ui_meta(path, kind):
    return {"fileName": path.name, "filePath": str(path), "fileType": "text" if kind == "text" else "unsupported"}


def expected_batch(records, baseline=False, pdf_gap=False):
    summary, items = [], []
    for p, kind, hidden in records:
        wrong = baseline and hidden
        data = read_expected(p, kind, hidden_misdispatch=wrong, pdf_native_residual=pdf_gap)
        header = f"\n--- {p} contents: ---\n"
        if kind == "pdf" and not wrong:
            summary.append(f"{p}: PDF file with 3 pages")
            items.append(tblock(header))
            items += [tblock(b["text"].split(" -->\n", 1)[1]) for b in data[1:]]
        else:
            mime = "application/json" if kind in ("xlsx", "xlsm") and not wrong else "text/plain"
            summary.append(f"{p}: {mime} (text)")
            items.append(tblock(header + data[0]["text"]))
    return [tblock("\n".join(summary)), *items]


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(),
            stat.S_IMODE(path.stat().st_mode), path.stat().st_mtime_ns)


def internal_pdf_metadata(p):
    payload = {"op": "Metadata", "pdf": base64.b64encode(p.read_bytes()).decode("ascii")}
    child = subprocess.run([str(BIN / "agent"), "--internal-pdf-worker"],
                           input=json.dumps(payload).encode(), capture_output=True,
                           check=True, timeout=15, cwd="/", env={})
    assert len(child.stdout) <= 2 * 1024 * 1024
    response = json.loads(child.stdout)
    assert response.get("status") == "Ok", response
    return response["result"]


def sentinels_ok(result):
    raw = json.dumps(result, ensure_ascii=False)
    return OUTSIDE.decode().strip() not in raw and base64.b64encode(OUTSIDE).decode() not in raw


report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "native_negative": {}}
with tempfile.TemporaryDirectory(prefix="aic-hidden-document-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    records = []
    by_kind = {}
    for kind in ("docx", "xlsx", "xlsm", "pdf"):
        named = root / ("normal." + kind)
        if kind == "docx":
            make_docx(named)
        elif kind == "pdf":
            named.write_bytes(PDF_BYTES)
        else:
            make_excel(named, macro_enabled=(kind == "xlsm"))
        payload = named.read_bytes()
        assert len(payload) < MAX_BYTES
        hidden = root / ("." + kind)
        upper = root / ("." + kind.upper())
        hidden.write_bytes(payload)
        upper.write_bytes(payload)
        by_kind[kind] = [(named, kind, False), (hidden, kind, True), (upper, kind, True)]
        records += by_kind[kind]
    control = root / ".docx.txt"
    control.write_bytes(TEXT)
    control_record = (control, "text", False)
    records.append(control_record)
    batches = [
        ("normal-controls", [by_kind[k][0] for k in by_kind] + [control_record]),
        ("mixed-hidden", [by_kind["docx"][1], by_kind["xlsx"][2], by_kind["xlsm"][1], by_kind["pdf"][2], control_record]),
        ("other-case-hidden", [by_kind["docx"][2], by_kind["xlsx"][1], by_kind["xlsm"][2], by_kind["pdf"][1]]),
    ]

    outside = lab / "outside.pdf"
    outside.write_bytes(OUTSIDE)
    (root / "outside").mkdir()
    outside_alias = root / "outside" / ".pdf"
    outside_alias.symlink_to("../../outside.pdf")
    (root / "dangling").mkdir()
    dangling = root / "dangling" / ".xlsx"
    dangling.symlink_to("missing.xlsx")
    (root / "fifo").mkdir()
    fifo = root / "fifo" / ".docx"
    os.mkfifo(fifo, 0o600)
    (root / "alias").mkdir()
    internal_alias = root / "alias" / ".docx"
    internal_alias.symlink_to("../normal.docx")
    # Scope control: hidden document behind a parent directory symlink must
    # retain stage29's behavior; the correction only targets ordinary direct
    # regular files, not the independently unaligned document alias paths.
    (root / "parent-real").mkdir()
    parent_real = root / "parent-real" / ".docx"
    parent_real.write_bytes((root / "normal.docx").read_bytes())
    (root / "parent-link").symlink_to("parent-real", target_is_directory=True)
    parent_alias = root / "parent-link" / ".docx"

    guards = []
    for kind in ("docx", "xlsx", "xlsm", "pdf"):
        for label in ("invalid", "oversize"):
            folder = root / (label + "-" + kind)
            folder.mkdir()
            plain = folder / ("file." + kind)
            hidden = folder / ("." + kind)
            payload = b"\0invalid synthetic standard document" if label == "invalid" else by_kind[kind][0][0].read_bytes()
            if label == "oversize":
                payload += bytes(MAX_BYTES + 1 - len(payload))
            plain.write_bytes(payload)
            hidden.write_bytes(payload)
            guards += [(label, kind, plain, False), (label, kind, hidden, True)]
    ordinary_paths = [p for p, _, _ in records] + [outside, parent_real] + [p for _, _, p, _ in guards]
    for p in ordinary_paths:
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    initial = {p: fingerprint(p) for p in ordinary_paths}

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

    def read(path, ui=False, upstream=False, limited=False, metadata_only=False):
        args = {"path": str(path)}
        if ui:
            args["origin"] = "ui"
        if limited:
            ext = path.name.lower().rsplit(".", 1)[-1]
            if ext == "docx":
                args.update(offset=1, length=3)
            elif ext in ("xlsx", "xlsm"):
                args.update(range="Sheet1!A1:B1")
            elif ext == "pdf":
                args.update(offset=1, length=1)
        if metadata_only:
            args.update(length=0)
        return invoke("read_file", args, original=upstream)

    def info(path, upstream=False):
        return invoke("get_file_info", {"path": str(path)}, original=upstream)

    def batch(paths, upstream=False):
        return invoke("read_multiple_files", {"paths": [str(p) for p in paths]}, original=upstream)

    def actual_original_ui(paths):
        # Separate actual compiled handler observation; stdio transport can
        # suppress metadata. Explicitly initialize the same lazy packages
        # in this process, and fail if any genuine load fails.
        code = """import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = n => import(pathToFileURL(path.join(process.argv[1], 'dist', n)).href);
await load('bootstrap.js');
const { configManager } = await load('config-manager.js');
const { handleReadFile } = await load('handlers/filesystem-handlers.js');
const { pizzipPackage } = await load('utils/files/docx.js');
const { exceljsPackage } = await load('utils/files/excel.js');
const { pdf2mdPackage } = await load('tools/pdf/lib/pdf2md.js');
const { unpdfPackage } = await load('tools/pdf/extract-images.js');
await configManager.loadConfig();
for(const pkg of [pizzipPackage,exceljsPackage,pdf2mdPackage,unpdfPackage]) {
    await pkg.preload();
    if(!pkg.loaded) throw new Error('frozen UI support failed: '+pkg.name+' '+pkg.error);
}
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

    def warm(path, kind, support):
        # Only the exact transient asynchronous package loading response
        # is retried. A real read/parse error or a different message fails.
        expected = (f"Error: Can't read {path.name} yet: Desktop Commander is still "
                    f"loading its {support} (it starts right after launch). Try again in a few seconds.")
        deadline = time.monotonic() + 30
        while True:
            result = read(path, upstream=True)
            if not error(result):
                expected_content = read_expected(path, kind)
                if result["content"] != expected_content:
                    # Print the exact synthetic response before failing the
                    # unchanged gate: repr/JSON preserves terminal whitespace.
                    report["original_warm_mismatch"] = {
                        "kind": kind, "path": str(path), "actual": result,
                        "expected_content": expected_content,
                    }
                    print("ORIGINAL_WARM_MISMATCH", json.dumps(
                        report["original_warm_mismatch"], ensure_ascii=False), flush=True)
                    if kind == "pdf":
                        # Only the same allowed synthetic PDF files; collect
                        # ordinary original observations for diagnosis, not
                        # substitute expectations or start the native relay.
                        diagnostic = report["original_pdf_diagnostic"] = {}
                        for p, _, _ in by_kind["pdf"]:
                            probes = (
                                ("llm", lambda: read(p, upstream=True)),
                                ("ui_wire", lambda: read(p, True, True)),
                                ("info", lambda: info(p, True)),
                                ("limited", lambda: read(p, upstream=True, limited=True)),
                                ("metadata_only", lambda: read(p, upstream=True, metadata_only=True)),
                                ("batch", lambda: batch([p], True)),
                                ("ui_compiled", lambda: actual_original_ui([p])),
                            )
                            values = diagnostic[p.name] = {}
                            for label, probe in probes:
                                try:
                                    values[label] = probe()
                                except Exception as exc:
                                    values[label] = {"diagnostic_exception": repr(exc)}
                                print("ORIGINAL_PDF_DIAGNOSTIC", p.name, label,
                                      json.dumps(values[label], ensure_ascii=False), flush=True)
                            check("diagnostic PDF source unchanged: " + p.name,
                                  fingerprint(p) == initial[p])
                check(kind + " actual frozen package ready", result["content"] == expected_content)
                break
            assert text(result) == expected, result
            assert time.monotonic() < deadline, "frozen package loading deadline"
            time.sleep(1)
        check(kind + " original warm read preserves source", fingerprint(path) == initial[path])

    try:
        original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                         env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual original restricted to synthetic root", str(root) in text(invoke("get_config", {}, original=True)))
        for kind, support in (("docx", "DOCX support"), ("xlsx", "Excel support"), ("pdf", "PDF reading support")):
            warm(by_kind[kind][0][0], kind, support)
        original_ui = actual_original_ui([p for p, _, _ in records])
        check("actual frozen compiled handler returned every UI result", len(original_ui) == len(records))
        # Original-first acceptance. Every exact expected response is
        # established before the native relay/agent is even started.
        for ix, (p, kind, hidden) in enumerate(records):
            report["active_probe"] = p.name
            orig_llm, orig_ui_wire, orig_info = read(p, upstream=True), read(p, True, True), info(p, True)
            orig_ui = original_ui[ix]
            record = {"original": [orig_llm, orig_ui_wire, orig_ui, orig_info],
                      "expected_llm_ui": read_expected(p, kind),
                      "expected_info": expected_info(p, kind),
                      "expected_ui_meta": ui_meta(p, kind)}
            report["ordinary"][p.name] = record
            check("actual frozen " + p.name + " exact LLM payload",
                  not error(orig_llm) and orig_llm["content"] == read_expected(p, kind) and "structuredContent" not in orig_llm)
            check("actual frozen " + p.name + " exact UI payload",
                  not error(orig_ui_wire) and orig_ui_wire["content"] == read_expected(p, kind))
            check("actual frozen " + p.name + " exact compiled UI metadata",
                  not error(orig_ui) and orig_ui["content"] == read_expected(p, kind)
                  and orig_ui.get("structuredContent") == ui_meta(p, kind)
                  and ("structuredContent" not in orig_ui_wire or orig_ui_wire["structuredContent"] == orig_ui["structuredContent"]))
            check("actual frozen " + p.name + " exact ordered metadata",
                  info_view(orig_info) == expected_info(p, kind))
            if kind != "text":
                limited = read(p, upstream=True, limited=True)
                record["original_limited"] = limited
                record["expected_limited"] = read_expected(p, kind, limited=True)
                check("actual frozen " + p.name + " exact raw/range/page control",
                      not error(limited) and limited["content"] == record["expected_limited"])
            if kind == "pdf":
                only = read(p, upstream=True, metadata_only=True)
                record["original_metadata_only"] = only
                record["expected_metadata_only"] = read_expected(p, kind)[:1]
                check("actual frozen " + p.name + " exact zero-page metadata-only control",
                      not error(only) and only["content"] == record["expected_metadata_only"])
            report["ordinary"][p.name] = record

        for label, rs in batches:
            report["active_probe"] = "batch-" + label
            orig = batch([p for p, _, _ in rs], True)
            report["ordinary"]["batch-" + label] = {"original": orig, "expected": expected_batch(rs)}
            check("actual frozen " + label + " exact batch including original PDF markdown",
                  not error(orig) and orig["content"] == expected_batch(rs))
        check("original preserves every synthetic fixture",
              all(fingerprint(p) == initial[p] for p in ordinary_paths))

        # Actual static native relay/agent, read-only capability.
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "hidden-document-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "hidden-document-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        for p, kind, hidden in records:
            report["active_probe"] = p.name
            wrong = MODE == "baseline" and hidden
            pdf_gap = MODE != "candidate" and kind == "pdf" and not wrong
            metadata_gap = pdf_gap and MODE != "candidate-metadata"
            orig = report["ordinary"][p.name]
            llm, ui, meta = read(p), read(p, True), info(p)
            expected = read_expected(p, kind, wrong, pdf_gap, pdf_native_metadata=metadata_gap)
            orig["native"] = [llm, ui, meta]
            orig["expected_native_llm_ui"] = expected
            orig["expected_native_info"] = expected_info(p, kind, wrong, metadata_gap)
            label = "known hidden dispatch mismatch" if wrong else (
                "independent PDF metadata and markdown mismatch" if metadata_gap else (
                    "independent PDF markdown mismatch" if pdf_gap else "exact frozen"))
            check("native " + p.name + " " + label + " LLM",
                  not error(llm) and llm["content"] == expected and "structuredContent" not in llm)
            check("native " + p.name + " " + label + " UI payload and caller metadata",
                  not error(ui) and ui["content"] == expected and ui.get("structuredContent") == orig["original"][2]["structuredContent"])
            check("native " + p.name + " exact selected ordered metadata",
                  info_view(meta) == expected_info(p, kind, wrong, metadata_gap))
            check("native " + p.name + " expected original LLM equality",
                  (llm["content"] == orig["original"][0]["content"]) == (not wrong and not pdf_gap))
            check("native " + p.name + " expected original info equality",
                  (info_view(meta) == info_view(orig["original"][3])) == (not wrong and not metadata_gap))
            if kind != "text":
                limited = read(p, limited=True)
                orig["native_limited"] = limited
                orig["expected_native_limited"] = read_expected(p, kind, wrong, pdf_gap, limited=True, pdf_native_metadata=metadata_gap)
                check("native " + p.name + " " + label + " raw/range/page control",
                      not error(limited) and limited["content"] == orig["expected_native_limited"])
            if kind == "pdf":
                orig["native_embedded_metadata"] = internal_pdf_metadata(p)
                check("native " + p.name + " internal PDF Metadata retains original embedded title/author",
                      orig["native_embedded_metadata"] == {"isPdf": True, "totalPages": 3,
                          "title": PDF_REF["original"]["title"], "author": PDF_REF["original"]["author"]})
                only = read(p, metadata_only=True)
                zero_expected = read_expected(p, kind, wrong, pdf_gap, pdf_native_metadata=metadata_gap)[:1]
                orig["native_metadata_only"] = only
                orig["expected_native_metadata_only"] = zero_expected
                check("native " + p.name + " exact selected zero-page metadata-only control",
                      not error(only) and only["content"] == zero_expected)

        for label, rs in batches:
            report["active_probe"] = "batch-" + label
            nat = batch([p for p, _, _ in rs])
            report["ordinary"]["batch-" + label]["native"] = nat
            report["ordinary"]["batch-" + label]["expected_native"] = expected_batch(rs, baseline=MODE=="baseline", pdf_gap=MODE!="candidate")
            check("native " + label + " exact selected batch summary/payload",
                  not error(nat) and nat["content"] == expected_batch(rs, baseline=MODE=="baseline", pdf_gap=MODE!="candidate"))
            check("native " + label + " expected original batch equality",
                  (nat["content"] == report["ordinary"]["batch-" + label]["original"]["content"]) == (MODE=="candidate"))
            report["ordinary"]["batch-" + label]["native"] = nat

        for label, p in (("outside-alias", outside_alias), ("outside-absolute", outside), ("dangling", dangling), ("fifo", fifo)):
            results = {"read": read(p), "ui": read(p, True), "info": info(p), "batch": batch([p])}
            report["native_negative"][label] = results
            check("native " + label + " read and UI denied without payload",
                  error(results["read"]) and error(results["ui"]) and "structuredContent" not in results["ui"]
                  and all(sentinels_ok(v) for v in results.values()))
            check("native " + label + " batch only per-file error",
                  not error(results["batch"]) and len(results["batch"]["content"]) == 1
                  and text(results["batch"]).startswith(f"{p}: Error - "))
            if p == fifo:
                check("native FIFO metadata refusal or nonregular without payload",
                      error(results["info"]) or ("isFile: false" in text(results["info"]) and "isBinary: true" not in text(results["info"])))
            else:
                check("native " + label + " metadata denied", error(results["info"]))

        # Scope only: preserve the current document alias behavior for
        # authorized synthetic aliases, not assert original alias parity.
        for label, p in (("leaf-alias", internal_alias), ("parent-alias", parent_alias)):
            values = {"read": read(p), "ui": read(p, True), "info": info(p), "batch": batch([p])}
            advisory = [tblock(BINARY_MESSAGE.format(name=p.name))]
            check("native " + label + " document alias remains previous binary read/UI",
                  not error(values["read"]) and values["read"]["content"] == advisory
                  and not error(values["ui"]) and values["ui"]["content"] == advisory
                  and values["ui"].get("structuredContent") == ui_meta(p, "docx"))
            check("native " + label + " document alias remains previous metadata and batch",
                  info_view(values["info"]) == expected_info(p, "docx", True)
                  and not error(values["batch"])
                  and values["batch"]["content"] == [tblock(f"{p}: text/plain (text)"),
                      tblock(f"\n--- {p} contents: ---\n" + BINARY_MESSAGE.format(name=p.name))])
            report["native_negative"][label] = values

        for label, kind, p, hidden in guards:
            results = {"read": read(p), "ui": read(p, True), "batch": batch([p])}
            report["native_negative"][label + "-" + kind + ("-hidden" if hidden else "")] = results
            if MODE == "baseline" and hidden:
                advisory = BINARY_MESSAGE.format(name=p.name)
                check("baseline " + label + " hidden " + kind + " remains extensionless binary advisory",
                      not error(results["read"]) and results["read"]["content"] == [tblock(advisory)]
                      and not error(results["ui"]) and results["ui"]["content"] == [tblock(advisory)]
                      and results["ui"].get("structuredContent") == ui_meta(p, kind)
                      and not error(results["batch"])
                      and results["batch"]["content"] == [tblock(f"{p}: text/plain (text)"),
                           tblock(f"\n--- {p} contents: ---\n" + advisory)])
            else:
                check("native " + label + " " + kind + (" hidden" if hidden else " normal") + " retains parser/byte guard",
                      error(results["read"]) and error(results["ui"]) and "structuredContent" not in results["ui"]
                      and not error(results["batch"]) and len(results["batch"]["content"]) == 1
                      and text(results["batch"]).startswith(f"{p}: Error - "))
                if label == "oversize":
                    check("native " + kind + (" hidden" if hidden else " normal") + " exact 1MiB bounded-read refusal",
                          all("file exceeds bounded read size" in text(v) for v in results.values()))

        check("native all synthetic sources preserved",
              all(fingerprint(p) == initial[p] for p in ordinary_paths))
        check("dangling target not created; FIFO and all aliases unchanged",
              not (root / "dangling" / "missing.xlsx").exists()
              and stat.S_ISFIFO(fifo.lstat().st_mode)
              and os.readlink(outside_alias) == "../../outside.pdf"
              and os.readlink(dangling) == "missing.xlsx"
              and os.readlink(internal_alias) == "../normal.docx"
              and os.readlink(root / "parent-link") == "parent-real")
    except AssertionError:
        # The report is written regardless. Log the latest ordinary probe
        # before failing so the next correction can use actual evidence.
        if report["native_negative"]:
            last = next(reversed(report["native_negative"]))
            print("LATEST_NATIVE_NEGATIVE", last,
                  json.dumps(report["native_negative"][last], ensure_ascii=False), flush=True)
        if report["ordinary"]:
            last = report.get("active_probe")
            if last not in report["ordinary"]:
                last = next(reversed(report["ordinary"]))
            print("LATEST_ORDINARY", last,
                  json.dumps(report["ordinary"][last], ensure_ascii=False), flush=True)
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
