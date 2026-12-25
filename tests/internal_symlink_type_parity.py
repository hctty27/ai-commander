"""Synthetic ordinary internal leaf-symlink type-dispatch differential.

Usage: python tests/internal_symlink_type_parity.py baseline|candidate FROZEN_CHECKOUT [REPORT_JSON]
Baseline must demonstrate the actual original/native type mismatch; a future
candidate must match the original for the same ordinary fixtures. No product
changes, external services, terminal commands or real data. The original is
not invoked on FIFO targets or during concurrent retargeting.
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
import threading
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
assert sys.platform.startswith("linux"), "this differential uses Linux relative leaf symlinks"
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
report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "original_negative": {}, "native_negative": {}}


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


def batch_expected(records):
    # records are caller paths with original target type. Preserve the alias
    # path in summary and header even when its extension differs.
    summary, items = [], []
    for p, kind in records:
        header = f"\n--- {p} contents: ---\n"
        if kind == "image":
            summary.append(f"{p}: image/png (image)")
            items.extend([tblock(header), iblock()])
        else:
            summary.append(f"{p}: text/plain (text)")
            items.append(tblock(header + TEXT_PAGE))
    return [tblock("\n".join(summary)), *items]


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


with tempfile.TemporaryDirectory(prefix="aic-internal-symlink-type-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    picture = root / "snapshot.png"
    message = root / "message.txt"
    outside = lab / "outside.txt"
    original_payloads = {picture: IMAGE_BYTES, message: TEXT_BYTES, outside: OUTSIDE_MARKER}
    for path, payload in original_payloads.items():
        path.write_bytes(payload)
        path.chmod(0o640)
        os.utime(path, ns=(1600000000000000000, 1600000000000000000))
    initial = {path: (hashlib.sha256(path.read_bytes()).hexdigest(),
                      stat.S_IMODE(path.stat().st_mode), path.stat().st_mtime_ns)
               for path in original_payloads}
    image_alias = root / "latest"
    text_alias = root / "preview.png"
    out_alias = root / "outside-link"
    dangling = root / "dangling"
    cycle_a = root / "cycle-a"
    cycle_b = root / "cycle-b"
    fifo = root / "synthetic.fifo"
    fifo_alias = root / "fifo-link"
    retarget = root / "retarget"
    racing = root / "racing-link"
    # Only relative leaves in this disposable fixture; outside is a known
    # synthetic sibling, never a real home/credential/device path.
    links = {image_alias: picture.name, text_alias: message.name,
             out_alias: "../outside.txt", dangling: "missing.txt",
             cycle_a: cycle_b.name, cycle_b: cycle_a.name, fifo_alias: fifo.name,
             retarget: picture.name, racing: picture.name}
    for path, dest in links.items():
        path.symlink_to(dest)
    os.mkfifo(fifo, 0o600)
    cases = [(picture, "image"), (message, "text"),
             (image_alias, "image"), (text_alias, "text")]
    case_paths = [p for p, _ in cases]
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
        # The original stdio transport can suppress structuredContent. Read
        # the actual compiled frozen handler for exact widget metadata as a
        # second observation, not a reconstructed implementation.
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

    try:
        original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                         env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual original restricted to synthetic root", str(root) in text(invoke("get_config", {}, original=True)))
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "internal-symlink-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "internal-symlink-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        original_ui = actual_original_ui(case_paths)
        assert len(original_ui) == len(cases)
        for ix, (p, kind) in enumerate(cases):
            payload = IMAGE_BYTES if kind == "image" else TEXT_BYTES
            orig_llm, orig_ui_wire, orig_info = read(p, upstream=True), read(p, True, True), info(p, True)
            orig_ui_direct = original_ui[ix]
            report["ordinary"][p.name] = {"original": [orig_llm, orig_ui_wire, orig_ui_direct, orig_info]}
            expected_llm = image_read(p) if kind == "image" else [tblock(TEXT_PAGE)]
            expected_ui = image_read(p, True) if kind == "image" else [tblock(TEXT_PAGE)]
            ui_kind = "image" if kind == "image" else ("text" if p == message else "unsupported")
            check("actual frozen " + p.name + " LLM exact payload and caller label",
                  not error(orig_llm) and orig_llm["content"] == expected_llm and "structuredContent" not in orig_llm)
            check("actual frozen " + p.name + " UI wire payload", not error(orig_ui_wire) and orig_ui_wire["content"] == expected_ui)
            check("actual frozen " + p.name + " UI direct exact alias metadata",
                  not error(orig_ui_direct) and orig_ui_direct["content"] == expected_ui
                  and orig_ui_direct.get("structuredContent") == ui_meta(p, ui_kind)
                  and ("structuredContent" not in orig_ui_wire or orig_ui_wire["structuredContent"] == orig_ui_direct["structuredContent"]))
            check("actual frozen " + p.name + " exact ordered target info",
                  ordinary_info(orig_info) == expected_info(kind, payload))
            native_llm, native_ui, native_info = read(p), read(p, True), info(p)
            report["ordinary"][p.name]["native"] = [native_llm, native_ui, native_info]
            if MODE == "candidate" or p in (picture, message):
                check("native " + p.name + " exact LLM target response",
                      not error(native_llm) and native_llm["content"] == expected_llm and "structuredContent" not in native_llm)
                check("native " + p.name + " exact UI response and caller alias",
                      not error(native_ui) and native_ui["content"] == expected_ui and native_ui.get("structuredContent") == orig_ui_direct["structuredContent"])
                check("native " + p.name + " exact target metadata",
                      ordinary_info(native_info) == ordinary_info(orig_info))
            elif p == image_alias:
                advisory = BINARY_MESSAGE.format(name=p.name)
                check("exact25 extensionless PNG alias incorrectly reads as binary text",
                      not error(native_llm) and native_llm["content"] == [tblock(advisory)])
                check("exact25 extensionless PNG alias UI binary mismatch",
                      not error(native_ui) and native_ui["content"] == [tblock(advisory)]
                      and native_ui.get("structuredContent") == ui_meta(p, "unsupported"))
                check("exact25 extensionless PNG alias metadata is binary not image",
                      ordinary_info(native_info) == expected_info("binary", IMAGE_BYTES))
            else:
                check("exact25 .png alias of ordinary text is incorrectly rejected",
                      error(native_llm) and "image signature mismatch" in text(native_llm)
                      and error(native_ui) and "structuredContent" not in native_ui)
                check("exact25 .png alias metadata incorrectly image",
                      ordinary_info(native_info) == expected_info("image", TEXT_BYTES))

        # A plain batch of direct controls and a deliberately mixed alias
        # batch; the original uses input aliases in every summary/header.
        direct = cases[:2]
        mixed = cases[2:] + cases[:2]
        for label, records in (("direct", direct), ("mixed", mixed)):
            paths = [p for p, _ in records]
            orig, native = batch(paths, True), batch(paths)
            report["ordinary"]["batch-" + label] = {"original": orig, "native": native}
            expected = batch_expected(records)
            check("actual frozen " + label + " batch exact summary/order/data", not error(orig) and orig["content"] == expected)
            if MODE == "candidate" or label == "direct":
                check("native " + label + " batch exact original", not error(native) and native["content"] == expected)
            else:
                check("exact25 mixed batch succeeds with per-file alias mismatch", not error(native))
                lines = text(native).splitlines()
                check("exact25 mixed batch wrong alias MIME and per-file signature failure",
                      len(lines) == 4 and lines[0] == f"{image_alias}: text/plain (text)"
                      and lines[1].startswith(f"{text_alias}: Error - ") and "image signature mismatch" in lines[1]
                      and lines[2:] == expected[0]["text"].splitlines()[2:])
                check("exact25 mixed batch only direct image emitted and binary advisory alias",
                      native["content"][1:] == [tblock(f"\n--- {image_alias} contents: ---\n" + BINARY_MESSAGE.format(name=image_alias.name)),
                                                *batch_expected(direct)[1:]])

        # Authorized direct ordinary controls also ensure that regressions
        # are not hidden behind symlink alias response normalization.
        check("regular controls unchanged at source",
              all((hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns) == initial[p]
                  for p in original_payloads))

        # For the frozen original, record actual synthetic path outcomes
        # rather than impose the candidate's hardened refusal semantics.
        # Never invoke original FIFO or concurrent retargeting.
        original_available = True
        for p in (out_alias, dangling, cycle_a):
            vals = {}
            if original_available:
                try:
                    vals = {"read": read(p, upstream=True), "info": info(p, True), "batch": batch([p], True)}
                    print("OBSERVED original synthetic negative", p.name,
                          {key: {"error": error(value), "outside_marker_absent": sentinels_ok(value)}
                           for key, value in vals.items()}, flush=True)
                except TimeoutError:
                    original_available = False
                    vals["bounded_timeout"] = True
                    original.terminate()
                    print("OBSERVED original synthetic negative timed out", p.name, flush=True)
            else:
                vals["not_reached_after_bounded_timeout"] = True
            report["original_negative"][p.name] = vals
        report["original_negative"]["fifo"] = {"not_tested": "original FIFO open could block; intentionally not invoked"}

        for p in (out_alias, dangling, cycle_a, fifo_alias, fifo):
            native_read, native_info, native_batch = read(p), info(p), batch([p])
            report["native_negative"][p.name] = {"read": native_read, "info": native_info, "batch": native_batch}
            check("native refuses unsafe/unsupported leaf read " + p.name,
                  error(native_read) and sentinels_ok(native_read))
            check("native unsafe/unsupported leaf batch has only a per-file error " + p.name,
                  not error(native_batch) and len(native_batch["content"]) == 1 and
                  text(native_batch).startswith(f"{p}: Error - ") and sentinels_ok(native_batch))
            # Nonregular local metadata is observable in exact25 without
            # opening data. Do not require a new denial or loosen path caps.
            if p in (fifo, fifo_alias):
                check("native FIFO metadata is refusal or nonregular without payload " + p.name,
                      sentinels_ok(native_info) and (error(native_info) or
                       dict(ordinary_info(native_info)).get("isFile") == "false"))
            else:
                check("native rejects unauthorized/dangling/cyclic metadata " + p.name,
                      error(native_info) and sentinels_ok(native_info))

        def replace_leaf(path, target):
            staged = path.with_name(path.name + ".next")
            staged.unlink(missing_ok=True)
            staged.symlink_to(target)
            os.replace(staged, path)

        # Explicit between-call retarget: establish no stale resolution
        # leaks outside data. The initial and restored targets are synthetic.
        first = read(retarget)
        report["native_negative"]["retarget-initial"] = first
        if original_available:
            try:
                orig_first = read(retarget, upstream=True)
                report["original_negative"]["retarget-initial"] = orig_first
                check("actual original retarget initial authorized image", not error(orig_first) and orig_first["content"] == image_read(retarget))
            except TimeoutError:
                original_available = False
                report["original_negative"]["retarget-initial"] = {"bounded_timeout": True}
                original.terminate()
        check("retarget initially reads authorized target",
              not error(first) and first["content"] == (image_read(retarget) if MODE == "candidate"
                  else [tblock(BINARY_MESSAGE.format(name=retarget.name))]))
        replace_leaf(retarget, "../outside.txt")
        denied = {"read": read(retarget), "info": info(retarget), "batch": batch([retarget])}
        report["native_negative"]["retarget-outside"] = denied
        check("retarget to outside after successful read still denied",
              error(denied["read"]) and error(denied["info"]) and all(sentinels_ok(v) for v in denied.values())
              and len(denied["batch"]["content"]) == 1 and text(denied["batch"]).startswith(f"{retarget}: Error - "))
        if original_available:
            try:
                obs = read(retarget, upstream=True)
                report["original_negative"]["retarget-outside"] = obs
                print("OBSERVED original deterministic synthetic outside retarget", error(obs), sentinels_ok(obs), flush=True)
            except TimeoutError:
                original_available = False
                report["original_negative"]["retarget-outside"] = {"bounded_timeout": True}
                original.terminate()
        replace_leaf(retarget, message.name)
        restored = read(retarget)
        report["native_negative"]["retarget-restored"] = restored
        check("retarget restored to authorized ordinary text without stale image",
              not error(restored) and restored["content"] == [tblock(TEXT_PAGE)])
        if original_available:
            try:
                orig_restored = read(retarget, upstream=True)
                report["original_negative"]["retarget-restored"] = orig_restored
                check("actual original retarget restored authorized text", not error(orig_restored) and orig_restored["content"] == [tblock(TEXT_PAGE)])
            except TimeoutError:
                original_available = False
                report["original_negative"]["retarget-restored"] = {"bounded_timeout": True}
                original.terminate()

        # Bounded native-only concurrent retarget smoke; not a proof about
        # every race interleaving. Atomic synthetic relative-leaf replacement
        # alternates exclusively between these two controlled targets.
        stop = threading.Event()
        ready = threading.Event()
        writer_errors = []
        swaps = [0]
        def alternate():
            try:
                for i in range(256):
                    if stop.is_set():
                        break
                    replace_leaf(racing, picture.name if i % 2 == 0 else "../outside.txt")
                    swaps[0] += 1
                    if swaps[0] == 2:
                        ready.set()
                    if stop.wait(.005):
                        break
            except BaseException as exc:
                writer_errors.append(str(exc))
        worker = threading.Thread(target=alternate, daemon=True)
        worker.start()
        counts = {"read_ok": 0, "info_ok": 0, "denied": 0}
        try:
            assert ready.wait(2), "synthetic retarget thread did not start"
            assert len(IMAGE_BYTES) != len(OUTSIDE_MARKER)
            for i in range(16):
                result = read(racing) if i % 2 == 0 else info(racing)
                assert sentinels_ok(result), "synthetic outside marker returned"
                if error(result):
                    counts["denied"] += 1
                    continue
                if i % 2 == 0:
                    permitted = image_read(racing) if MODE == "candidate" else [tblock(BINARY_MESSAGE.format(name=racing.name))]
                    assert result["content"] == permitted, "unexpected successful racing read"
                    counts["read_ok"] += 1
                else:
                    # Metadata may have been captured before a later target
                    # revalidation failed; existing fallback can omit type
                    # details. Accept only the authorized image size/mode and
                    # regular-file flags, not metadata from the outside file.
                    fields = dict(ordinary_info(result))
                    assert fields.get("size") == str(len(IMAGE_BYTES)) and fields.get("permissions") == "640"
                    assert fields.get("isFile") == "true" and fields.get("isDirectory") == "false"
                    counts["info_ok"] += 1
        finally:
            stop.set()
            worker.join(5)
        check("native bounded concurrent retarget probe completed with no outside read or metadata",
              not worker.is_alive() and not writer_errors and swaps[0] > 1 and sum(counts.values()) == 16)
        print("OBSERVED native concurrent synthetic retarget smoke", swaps[0], counts, flush=True)
        report["native_negative"]["racing"] = {"swaps": swaps[0], **counts}
        check("synthetic original, outside and ordinary fixture bytes/mode/mtime preserved",
              all((hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns) == initial[p]
                  for p in original_payloads))
        check("no new data created through dangling leaf",
              not (root / "missing.txt").exists())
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
