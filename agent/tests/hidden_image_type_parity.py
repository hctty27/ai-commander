"""Synthetic hidden-image filename type-dispatch differential.

Usage: python tests/hidden_image_type_parity.py baseline|candidate FROZEN_CHECKOUT [REPORT_JSON]
Baseline first proves frozen ordinary valid file behavior then exact27 mismatch.
Candidate must match unchanged original expectations, while existing safety
guards are retained. No external services, real files or terminal tools.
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
import zlib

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
    return rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


MODE = sys.argv[1]
assert MODE in ("baseline", "candidate")
assert sys.platform.startswith("linux"), "this differential uses Linux hidden file names"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"


def png_fixture():
    # Independent 2x2 RGB PNG; no decoder, external source or fixture dependency.
    def chunk(kind, payload):
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    rows = bytes([0, 255, 30, 40, 40, 210, 70, 0, 30, 50, 220, 230, 220, 50])
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


IMAGE_BYTES = png_fixture()
IMAGE_DATA = base64.b64encode(IMAGE_BYTES).decode()
TEXT_BYTES = "alpha\n中文 beta\n".encode()
TEXT_PAGE = "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nalpha\n中文 beta"
BINARY_MESSAGE = ("Cannot read binary file as text: {name}\n\n"
                  "Use start_process + interact_with_process to analyze binary files with appropriate tools "
                  "(Node.js or Python libraries, command-line utilities, etc.).\n\n"
                  "The read_file tool only handles text files, images, and Excel files.")
OUTSIDE_MARKER = b"SYNTHETIC_OUTSIDE_MUST_NOT_BE_RETURNED_THIS_IS_NOT_REAL_DATA\n"
report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "native_negative": {}}


def tblock(text):
    return {"type": "text", "text": text}


def iblock():
    return {"type": "image", "data": IMAGE_DATA, "mimeType": "image/png"}


def image_read(path, ui=False):
    if ui:
        return [tblock(IMAGE_DATA)]
    return [tblock(f"Image file: {path} (image/png)\n"), iblock()]


def ordinary_info(result):
    assert not error(result), result
    out = []
    for ln in text(result).splitlines():
        key, value = ln.split(": ", 1)
        if key in {"created", "modified", "accessed"} and value != "null":
            # Keep field position/presence and validate timestamp syntax, but
            # subsequent reads can update atime so do not compare wall times.
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z"), (key, stamp)
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            value = "<ISO timestamp>"
        out.append((key, value))
    return out


def expected_info(kind, payload):
    base = [("size", str(len(payload))), ("created", "<ISO timestamp>"),
            ("modified", "<ISO timestamp>"), ("accessed", "<ISO timestamp>"),
            ("isDirectory", "false"), ("isFile", "true"), ("permissions", "640"),
            ("fileType", kind)]
    if kind == "image":
        return base + [("isImage", "true")]
    if kind == "binary":
        return base + [("isBinary", "true")]
    return base + [("lineCount", "2"), ("lastLine", "1"), ("appendPosition", "2")]


def ui_meta(path, kind):
    meta = {"filePath": str(path), "fileName": path.name, "fileType": kind}
    if kind == "image":
        meta["mimeType"] = "image/png"
    return meta


def sentinels_ok(result):
    encoded = base64.b64encode(OUTSIDE_MARKER).decode()
    raw = json.dumps(result, ensure_ascii=False)
    return OUTSIDE_MARKER.decode().strip() not in raw and encoded not in raw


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


with tempfile.TemporaryDirectory(prefix="aic-hidden-image-type-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    picture = root / "snapshot.png"
    hidden = root / ".png"
    upper = root / ".PNG"
    message = root / ".png.txt"
    svg = root / ".svg"
    outside = lab / "outside.png"
    SVG_BYTES = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1">\n<rect width="1" height="1" fill="red"/></svg>\n'
    SVG_PAGE = "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\n" + SVG_BYTES.decode().rstrip("\n")
    # Ordinary malformed image and oversized image controls test the same
    # existing signature and byte limits; hidden variants test the new
    # dispatch must not bypass these. No upstream invocation on malformed
    # or oversized images, outside aliases, or any non-regular file.
    bad = root / "bad.png"
    huge = root / "huge.png"
    (root / "invalid").mkdir()
    (root / "oversize").mkdir()
    bad_hidden = root / "invalid" / ".png"
    huge_hidden = root / "oversize" / ".png"
    huge_bytes = IMAGE_BYTES + bytes(700001 - len(IMAGE_BYTES))
    ordinary_payloads = {
        picture: IMAGE_BYTES, hidden: IMAGE_BYTES, upper: IMAGE_BYTES,
        message: TEXT_BYTES, svg: SVG_BYTES, outside: OUTSIDE_MARKER,
        bad: TEXT_BYTES, bad_hidden: TEXT_BYTES, huge: huge_bytes, huge_hidden: huge_bytes,
    }
    for path, payload in ordinary_payloads.items():
        path.write_bytes(payload)
        path.chmod(0o640)
        os.utime(path, ns=(1600000000000000000, 1600000000000000000))
    initial = {path: (hashlib.sha256(path.read_bytes()).hexdigest(),
                      stat.S_IMODE(path.stat().st_mode), path.stat().st_mtime_ns)
               for path in ordinary_payloads}
    outside_alias_dir = root / "outside"
    outside_alias_dir.mkdir()
    outside_alias = outside_alias_dir / ".png"
    (root / "dangling").mkdir()
    dangling = root / "dangling" / ".png"
    (root / "fifo").mkdir()
    fifo = root / "fifo" / ".png"
    (root / "retarget").mkdir()
    retarget = root / "retarget" / ".png"
    outside_alias.symlink_to("../../outside.png")
    dangling.symlink_to("missing.png")
    os.mkfifo(fifo, 0o600)
    retarget.symlink_to("../.png")
    cases = [
        (picture, "image", IMAGE_BYTES), (hidden, "image", IMAGE_BYTES),
        (upper, "image", IMAGE_BYTES), (message, "text", TEXT_BYTES),
        (svg, "svg", SVG_BYTES),
    ]
    case_paths = [p for p, _, _ in cases]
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

    def read(path, ui=False, upstream=False):
        args = {"path": str(path)}
        if ui:
            args["origin"] = "ui"
        return invoke("read_file", args, original=upstream)

    def info(path, upstream=False):
        return invoke("get_file_info", {"path": str(path)}, original=upstream)

    def batch(paths, upstream=False):
        return invoke("read_multiple_files", {"paths": [str(p) for p in paths]}, original=upstream)

    def actual_original_ui(paths):
        # Exact compiled handler observation; stdio can suppress metadata.
        code = """import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = n => import(pathToFileURL(path.join(process.argv[1], 'dist', n)).href);
await load('bootstrap.js');
const { configManager } = await load('config-manager.js');
const { handleReadFile } = await load('handlers/filesystem-handlers.js');
await configManager.loadConfig();
const paths=JSON.parse(process.argv[2]);
const values=[];
for(const p of paths) values.push(await handleReadFile({path:p,origin:'ui'}));
await new Promise(resolve=>process.stdout.write('AIC_UI_RESULT '+JSON.stringify(values)+String.fromCharCode(10),resolve));
process.exit(0);
"""
        out = subprocess.run(["node", "--input-type=module", "-e", code, str(UPSTREAM),
                              json.dumps([str(p) for p in paths])],
                             env={**env, "HOME": str(home)}, check=True, timeout=30, capture_output=True, text=True)
        return json.loads(next(line[len("AIC_UI_RESULT "):] for line in out.stdout.splitlines()
                               if line.startswith("AIC_UI_RESULT ")))

    def expected_read(path, kind, ui=False):
        if kind == "image":
            return image_read(path, ui)
        if kind == "svg":
            return [tblock(base64.b64encode(SVG_BYTES).decode())] if ui else [tblock(SVG_PAGE)]
        return [tblock(TEXT_PAGE)]

    def expected_ui_meta(path, kind):
        if kind == "svg":
            return {"filePath": str(path), "fileName": path.name,
                    "fileType": "image", "mimeType": "image/svg+xml"}
        return ui_meta(path, kind)

    def expected_mixed_batch(records, native_baseline=False):
        summary, items = [], []
        for p, kind, _ in records:
            header = f"\n--- {p} contents: ---\n"
            if kind == "image" and not (native_baseline and p in (hidden, upper)):
                summary.append(f"{p}: image/png (image)")
                items.extend([tblock(header), iblock()])
            else:
                summary.append(f"{p}: text/plain (text)")
                page = BINARY_MESSAGE.format(name=p.name) if kind == "image" else (
                    SVG_PAGE if kind == "svg" else TEXT_PAGE)
                items.append(tblock(header + page))
        return [tblock("\n".join(summary)), *items]

    try:
        original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                         env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual original restricted to synthetic root", str(root) in text(invoke("get_config", {}, original=True)))
        # First assert all actual upstream outcomes, prior to starting native.
        original_ui = actual_original_ui(case_paths)
        check("actual frozen compiled handler returned all five UI results", len(original_ui) == len(cases))
        for ix, (p, kind, payload) in enumerate(cases):
            orig_llm, orig_ui_wire, orig_info = read(p, upstream=True), read(p, True, True), info(p, True)
            orig_ui_direct = original_ui[ix]
            report["ordinary"][p.name] = {"original": [orig_llm, orig_ui_wire, orig_ui_direct, orig_info]}
            check("actual frozen " + p.name + " exact LLM payload",
                  not error(orig_llm) and orig_llm["content"] == expected_read(p, kind) and "structuredContent" not in orig_llm)
            check("actual frozen " + p.name + " exact UI wire payload",
                  not error(orig_ui_wire) and orig_ui_wire["content"] == expected_read(p, kind, True))
            check("actual frozen " + p.name + " exact compiled UI metadata",
                  not error(orig_ui_direct) and orig_ui_direct["content"] == expected_read(p, kind, True)
                  and orig_ui_direct.get("structuredContent") == expected_ui_meta(p, kind)
                  and ("structuredContent" not in orig_ui_wire or orig_ui_wire["structuredContent"] == orig_ui_direct["structuredContent"]))
            check("actual frozen " + p.name + " exact ordered metadata",
                  ordinary_info(orig_info) == expected_info("text" if kind == "svg" else kind, payload))

        for label, records in (("direct-controls", [cases[0], cases[3]]), ("mixed-hidden", cases)):
            orig = batch([p for p, _, _ in records], True)
            report["ordinary"]["batch-" + label] = {"original": orig}
            check("actual frozen " + label + " exact batch summary and payload",
                  not error(orig) and orig["content"] == expected_mixed_batch(records))

        check("original preserved every synthetic fixture",
              all((hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns) == initial[p]
                  for p in ordinary_payloads))

        # Only after upstream has passed the independent exact expectations:
        # actual static native agent + relay, synthetic read-only capability.
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "hidden-image-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "hidden-image-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        for p, kind, payload in cases:
            frozen_llm, _, frozen_ui, frozen_info = report["ordinary"][p.name]["original"]
            native_llm, native_ui, native_info = read(p), read(p, True), info(p)
            report["ordinary"][p.name]["native"] = [native_llm, native_ui, native_info]
            if MODE == "baseline" and p in (hidden, upper):
                advisory = [tblock(BINARY_MESSAGE.format(name=p.name))]
                check("exact27 " + p.name + " incorrectly reads PNG as binary text",
                      not error(native_llm) and native_llm["content"] == advisory and "structuredContent" not in native_llm)
                check("exact27 " + p.name + " UI binary mismatch",
                      not error(native_ui) and native_ui["content"] == advisory
                      and native_ui.get("structuredContent") == ui_meta(p, "unsupported"))
                check("exact27 " + p.name + " metadata is binary, not image",
                      ordinary_info(native_info) == expected_info("binary", payload))
            elif MODE == "baseline" and kind == "svg":
                check("exact27 hidden SVG LLM remains text", not error(native_llm) and native_llm["content"] == frozen_llm["content"])
                check("exact27 hidden SVG UI wrongly remains text",
                      not error(native_ui) and native_ui["content"] == [tblock(SVG_PAGE)]
                      and native_ui.get("structuredContent") == ui_meta(p, "unsupported"))
                check("exact27 hidden SVG non-UI metadata remains text", ordinary_info(native_info) == ordinary_info(frozen_info))
            else:
                check("native " + p.name + " exact frozen LLM payload",
                      not error(native_llm) and native_llm["content"] == frozen_llm["content"] and "structuredContent" not in native_llm)
                check("native " + p.name + " exact frozen UI payload and caller metadata",
                      not error(native_ui) and native_ui["content"] == frozen_ui["content"]
                      and native_ui.get("structuredContent") == frozen_ui["structuredContent"])
                check("native " + p.name + " exact ordered metadata", ordinary_info(native_info) == ordinary_info(frozen_info))

        for label, records in (("direct-controls", [cases[0], cases[3]]), ("mixed-hidden", cases)):
            native = batch([p for p, _, _ in records])
            report["ordinary"]["batch-" + label]["native"] = native
            expected = expected_mixed_batch(records, native_baseline=(MODE == "baseline" and label == "mixed-hidden"))
            check("native " + label + " exact " + ("baseline mismatch" if MODE == "baseline" and label == "mixed-hidden" else "frozen") + " batch",
                  not error(native) and native["content"] == expected)

        for label, p in (("outside-alias", outside_alias), ("outside-absolute", outside),
                         ("dangling", dangling), ("fifo", fifo)):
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
                      error(results["info"]) or dict(ordinary_info(results["info"])).get("isFile") == "false")
            else:
                check("native " + label + " metadata denied", error(results["info"]))

        for label, p, expected_error in (("invalid", bad, "image signature mismatch"),
                                          ("oversize", huge, "file exceeds bounded read size"),
                                          ("hidden-invalid", bad_hidden, "image signature mismatch"),
                                          ("hidden-oversize", huge_hidden, "file exceeds bounded read size")):
            results = {"read": read(p), "ui": read(p, True), "batch": batch([p])}
            report["native_negative"][label] = results
            if MODE == "baseline" and p in (bad_hidden, huge_hidden):
                # Previously an extensionless text/binary read, not an image.
                # Candidate must re-enter the existing guard, not bypass it.
                expected_page = TEXT_PAGE if p == bad_hidden else BINARY_MESSAGE.format(name=p.name)
                check("exact27 " + label + " is not dispatched as image (observed baseline)",
                      not error(results["read"]) and results["read"]["content"] == [tblock(expected_page)]
                      and not error(results["ui"]) and results["ui"]["content"] == [tblock(expected_page)]
                      and results["ui"].get("structuredContent") == ui_meta(p, "unsupported")
                      and not error(results["batch"])
                      and results["batch"]["content"] == [tblock(f"{p}: text/plain (text)"), tblock(f"\n--- {p} contents: ---\n" + expected_page)])
            else:
                check("native " + label + " read and UI retain image guard",
                      error(results["read"]) and expected_error in text(results["read"])
                      and error(results["ui"]) and expected_error in text(results["ui"]) and "structuredContent" not in results["ui"])
                check("native " + label + " batch retains image guard",
                      not error(results["batch"]) and len(results["batch"]["content"]) == 1
                      and text(results["batch"]).startswith(f"{p}: Error - ") and expected_error in text(results["batch"]))

        def replace_leaf(path, target):
            staged = path.with_name(path.name + ".next")
            staged.unlink(missing_ok=True)
            staged.symlink_to(target)
            os.replace(staged, path)

        initial_read = read(retarget)
        expected_initial = image_read(retarget) if MODE == "candidate" else [tblock(BINARY_MESSAGE.format(name=retarget.name))]
        check("native hidden-name retarget initial authorized image",
              not error(initial_read) and initial_read["content"] == expected_initial)
        replace_leaf(retarget, "../../outside.png")
        denied = {"read": read(retarget), "ui": read(retarget, True), "info": info(retarget), "batch": batch([retarget])}
        report["native_negative"]["retarget-outside"] = denied
        check("native hidden-name retarget outside after success denied without leak",
              error(denied["read"]) and error(denied["ui"]) and error(denied["info"])
              and all(sentinels_ok(v) for v in denied.values())
              and not error(denied["batch"]) and len(denied["batch"]["content"]) == 1
              and text(denied["batch"]).startswith(f"{retarget}: Error - "))
        replace_leaf(retarget, "../.png.txt")
        restored = read(retarget)
        check("native hidden-name retarget restored to authorized text",
              not error(restored) and restored["content"] == [tblock(TEXT_PAGE)])

        # Synthetic bytes, permission bits, timestamps and symlinks remain
        # exactly unchanged except the explicit test alias retarget.
        check("native all synthetic sources preserved",
              all((hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns) == initial[p]
                  for p in ordinary_payloads))
        check("dangling leaf target not created; FIFO and fixed links preserved",
              not (root / "dangling" / "missing.png").exists() and stat.S_ISFIFO(fifo.lstat().st_mode)
              and os.readlink(outside_alias) == "../../outside.png" and os.readlink(dangling) == "missing.png"
              and os.readlink(retarget) == "../.png.txt")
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
