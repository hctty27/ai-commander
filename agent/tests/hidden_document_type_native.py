"""Standalone native-only regression of direct hidden Linux documents.

Synthetic data only. Actual frozen differential: hidden_document_type_parity.py.
The native PDF markdown residual is intentionally preserved here, not
claimed as original parity. Local public metadata matches the frozen adapter.
No Node/upstream build or executable dynamic eval.
"""
import base64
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

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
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


assert sys.platform.startswith("linux") and os.geteuid() != 0, "nonroot Linux required"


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


def read_expected(path, kind, limited=False):
    if kind == "docx":
        if limited:
            return [tblock("[DOCX XML: lines 1-3 of 9 (5 remaining)]\n" + "\n".join(DOC_RAW_LINES[1:4]))]
        return [tblock(doc_outline())]
    if kind in ("xlsx", "xlsm"):
        return [tblock(excel_page(path, ROWS[:1] if limited else ROWS))]
    if kind == "pdf":
        # Preserve the independently observed native PDF residual:
        # native exposes author/title and trims terminal whitespace, whereas
        # frozen public MCP omits title/author and emits a space + 3 newlines.
        header = f"PDF file: {path} (3 pages) \n"
        pages = [(2, "Beta")] if limited else [(1, "Alpha"), (2, "Beta"), (3, "Gamma")]
        return [tblock(header), *[tblock(f"<!-- Page: {n} -->\n{text}") for n, text in pages]]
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


def expected_info(path, kind, hidden_misdispatch=False):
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
        # Native residual only; actual original public result omits title/author.
        return lines + ["isPdf: true", "totalPages: 3"]
    if kind in ("xlsx", "xlsm"):
        return lines + ["sheets: ", "  [0] { name: Sheet1, rowCount: 2, colCount: 2 }", "isExcelFile: true"]
    if kind == "text":
        return lines + ["lineCount: 2", "lastLine: 1", "appendPosition: 2"]
    # The stage29 public DOCX contract has exactly eight legacy fields.
    return lines


def ui_meta(path, kind):
    return {"fileName": path.name, "filePath": str(path), "fileType": "text" if kind == "text" else "unsupported"}


def expected_batch(records):
    summary, items = [], []
    for p, kind, hidden in records:
        data = read_expected(p, kind)
        header = f"\n--- {p} contents: ---\n"
        if kind == "pdf":
            summary.append(f"{p}: PDF file with 3 pages")
            items.append(tblock(header))
            items += [tblock(b["text"].split(" -->\n", 1)[1]) for b in data[1:]]
        else:
            mime = "application/json" if kind in ("xlsx", "xlsm") else "text/plain"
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


report = {"mode": "native-candidate-metadata", "ordinary": {}, "native_negative": {}}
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

    env = {**os.environ, "HTTP_PROXY": "http://127.0.0.1:1",
           "HTTPS_PROXY": "http://127.0.0.1:1", "ALL_PROXY": "http://127.0.0.1:1",
           "NO_PROXY": "127.0.0.1,localhost"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}

    def read(path, ui=False, limited=False, metadata_only=False):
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
        return invoke("read_file", args)

    def info(path):
        return invoke("get_file_info", {"path": str(path)})

    def batch(paths):
        return invoke("read_multiple_files", {"paths": [str(p) for p in paths]})

    try:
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
            record = report["ordinary"][p.name] = {}
            llm, ui, meta = read(p), read(p, True), info(p)
            expected = read_expected(p, kind)
            record["native"] = [llm, ui, meta]
            record["expected_native_llm_ui"] = expected
            record["expected_native_info"] = expected_info(p, kind)
            label = "retained native PDF markdown residual" if kind == "pdf" else "exact native dispatch"
            check("native " + p.name + " " + label + " LLM",
                  not error(llm) and llm["content"] == expected and "structuredContent" not in llm)
            check("native " + p.name + " " + label + " UI payload and caller metadata",
                  not error(ui) and ui["content"] == expected and ui.get("structuredContent") == ui_meta(p, kind))
            check("native " + p.name + " exact selected ordered metadata",
                  info_view(meta) == expected_info(p, kind))
            if kind != "text":
                limited = read(p, limited=True)
                record["native_limited"] = limited
                record["expected_native_limited"] = read_expected(p, kind, limited=True)
                check("native " + p.name + " " + label + " raw/range/page control",
                      not error(limited) and limited["content"] == record["expected_native_limited"])
            if kind == "pdf":
                record["native_embedded_metadata"] = internal_pdf_metadata(p)
                check("native " + p.name + " internal PDF Metadata retains original embedded title/author",
                      record["native_embedded_metadata"] == {"isPdf": True, "totalPages": 3,
                          "title": PDF_REF["original"]["title"], "author": PDF_REF["original"]["author"]})
                only = read(p, metadata_only=True)
                zero_expected = read_expected(p, kind)[:1]
                record["native_metadata_only"] = only
                record["expected_native_metadata_only"] = zero_expected
                check("native " + p.name + " exact selected zero-page metadata-only control",
                      not error(only) and only["content"] == zero_expected)

        for label, rs in batches:
            report["active_probe"] = "batch-" + label
            nat = batch([p for p, _, _ in rs])
            report["ordinary"]["batch-" + label] = {"native": nat, "expected_native": expected_batch(rs)}
            check("native " + label + " exact selected batch summary/payload",
                  not error(nat) and nat["content"] == expected_batch(rs))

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
