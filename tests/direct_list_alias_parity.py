"""Actual frozen vs native direct-file list_directory alias label differential.

Synthetic local read-only fixtures; no product changes, external services or real data.
Usage: python tests/direct_list_alias_parity.py baseline|candidate FROZEN_CHECKOUT [REPORT_JSON]
"""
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
import threading
import time
import urllib.error
import urllib.request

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
assert sys.platform.startswith("linux"), "this differential uses Linux relative symlinks"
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



def ui_meta(path):
    return {"fileName": path.name, "filePath": str(path), "fileType": "directory"}


def entries(result, expected):
    return not error(result) and result["content"] == [{"type": "text", "text": expected}]


def safe_negative(result):
    raw = json.dumps(result)
    return "outside-secret-child" not in raw and "outside-secret-target" not in raw and (
        error(result) or text(result).startswith(("[DENIED]", "[NOT_FOUND]")))


report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "negative": {}}
with tempfile.TemporaryDirectory(prefix="aic-direct-list-alias-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    ordinary = root / "ordinary"
    folder = ordinary / "folder"
    negatives = root / "negative"
    outside = lab / "outside"
    for p in (folder, negatives, outside):
        p.mkdir(parents=True)
    direct = ordinary / "message.txt"
    nested = folder / "nested.txt"
    outside_file = outside / "outside-secret-target.txt"
    outside_child = outside / "outside-secret-child.txt"
    fixtures = {direct: b"synthetic ordinary\n", nested: b"nested ordinary\n",
                outside_file: b"synthetic outside\n", outside_child: b"synthetic outside child\n"}
    for p, content in fixtures.items():
        p.write_bytes(content)
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    def signature(p):
        return hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns
    initial = {p: signature(p) for p in fixtures}
    alias = ordinary / "latest"
    nested_alias = folder / "readme"
    linkdir = ordinary / "portal"
    alias.symlink_to(direct.name)
    nested_alias.symlink_to(nested.name)
    linkdir.symlink_to(folder.name)
    out_file = negatives / "outside-file"
    out_dir = negatives / "outside-dir"
    missing = negatives / "dangling"
    cycle = negatives / "cycle-a"
    cycle_b = negatives / "cycle-b"
    fifo = negatives / "fifo"
    fifo_alias = negatives / "fifo-link"
    out_file.symlink_to("../../outside/" + outside_file.name)
    out_dir.symlink_to("../../outside")
    missing.symlink_to("missing.txt")
    cycle.symlink_to(cycle_b.name)
    cycle_b.symlink_to(cycle.name)
    os.mkfifo(fifo, 0o600)
    fifo_alias.symlink_to(fifo.name)
    cases = [
        ("direct", direct, 2, "[FILE] message.txt", "[FILE] message.txt"),
        ("leaf-alias", alias, 2, "[FILE] message.txt", "[FILE] latest"),
        ("nested-direct", nested, 2, "[FILE] nested.txt", "[FILE] nested.txt"),
        ("nested-alias", nested_alias, 2, "[FILE] nested.txt", "[FILE] readme"),
        ("parent-alias-direct", linkdir / nested.name, 2, "[FILE] nested.txt", "[FILE] nested.txt"),
        ("parent-alias-leaf", linkdir / nested_alias.name, 2, "[FILE] nested.txt", "[FILE] readme"),
        ("alias-depth-zero", alias, 0, "[FILE] message.txt", "[FILE] latest"),
        ("parent-list", ordinary, 1, "[DIR] folder\n[FILE] latest\n[FILE] message.txt\n[DIR] portal",
         "[DIR] folder\n[FILE] latest\n[FILE] message.txt\n[DIR] portal"),
        ("directory-alias", linkdir, 1, "[FILE] nested.txt\n[FILE] readme", "[FILE] nested.txt\n[FILE] readme"),
        ("recursive-alias-label", ordinary, 2, "[DIR] folder\n[FILE] folder/nested.txt\n[FILE] folder/readme\n[FILE] latest\n[FILE] message.txt\n[DIR] portal\n[FILE] portal/nested.txt\n[FILE] portal/readme",
         "[DIR] folder\n[FILE] folder/nested.txt\n[FILE] folder/readme\n[FILE] latest\n[FILE] message.txt\n[DIR] portal\n[FILE] portal/nested.txt\n[FILE] portal/readme"),
    ]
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
    def listing(p, depth=2, ui=False, upstream=False):
        args = {"path": str(p), "depth": depth}
        if ui:
            args["origin"] = "ui"
        return invoke("list_directory", args, original=upstream)

    def original_ui():
        # Actual compiled frozen handler captures widget metadata when stdio
        # suppresses structuredContent. Do not reconstruct the handler.
        code = """import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = n => import(pathToFileURL(path.join(process.argv[1], 'dist', n)).href);
await load('bootstrap.js');
const { configManager } = await load('config-manager.js');
const { handleListDirectory } = await load('handlers/filesystem-handlers.js');
await configManager.loadConfig();
const cases=JSON.parse(process.argv[2]);
const values=[];
for(const [p,depth] of cases) values.push(await handleListDirectory({path:p,depth,origin:'ui'}));
await new Promise(resolve=>process.stdout.write('AIC_UI_RESULT '+JSON.stringify(values)+String.fromCharCode(10),resolve));
process.exit(0);
"""
        out = subprocess.run(["node", "--input-type=module", "-e", code, str(UPSTREAM),
                              json.dumps([(str(p), depth) for _, p, depth, _, _ in cases])],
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
        widget = original_ui()
        assert len(widget) == len(cases)
        # First establish actual frozen behavior through all ordinary paths.
        for (label, p, depth, expected, _), ui_direct in zip(cases, widget):
            llm = listing(p, depth, upstream=True)
            wire_ui = listing(p, depth, ui=True, upstream=True)
            check("actual frozen " + label + " exact LLM listing", entries(llm, expected) and "structuredContent" not in llm)
            check("actual frozen " + label + " exact UI wire listing", entries(wire_ui, expected))
            check("actual frozen " + label + " exact caller UI metadata",
                  entries(ui_direct, expected) and ui_direct.get("structuredContent") == ui_meta(p)
                  and ("structuredContent" not in wire_ui or wire_ui["structuredContent"] == ui_meta(p)))
            report["ordinary"][label] = {"original": [llm, wire_ui, ui_direct]}
        bad_paths = (out_file, out_dir, missing, cycle, fifo, fifo_alias)
        for p in bad_paths:
            # list only stat/readdir; never opens FIFO data or invokes a shell.
            results = [listing(p, upstream=True), listing(p, ui=True, upstream=True)]
            check("actual original synthetic negative " + p.name,
                  all(safe_negative(r) for r in results))
            report["negative"][p.name] = {"original": results}
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "list-alias-readonly", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "list-alias-readonly" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        for label, p, depth, expected, baseline_expected in cases:
            expected_native = expected if MODE == "candidate" else baseline_expected
            llm = listing(p, depth)
            wire_ui = listing(p, depth, ui=True)
            report["ordinary"][label]["native"] = [llm, wire_ui]
            phase = "matches original" if expected_native == expected else "exact26 alias label differs"
            check("native " + label + " " + phase + " LLM", entries(llm, expected_native) and "structuredContent" not in llm)
            check("native " + label + " " + phase + " UI payload and exact caller metadata",
                  entries(wire_ui, expected_native) and wire_ui.get("structuredContent") == ui_meta(p))
        for p in bad_paths:
            results = [listing(p), listing(p, ui=True)]
            report["negative"][p.name]["native"] = results
            check("native strict refusal/negative listing " + p.name, all(safe_negative(r) for r in results))
        def retarget(path, target):
            staged = path.with_name(path.name + ".next")
            staged.symlink_to(target)
            os.replace(staged, path)
        retarget(alias, "../../outside/" + outside_file.name)
        r = listing(alias)
        check("native retargeted alias remains denied without outside name", safe_negative(r))
        retarget(alias, direct.name)
        check("native restored alias works", entries(listing(alias), "[FILE] message.txt" if MODE == "candidate" else "[FILE] latest"))
        check("all synthetic file bytes/modes/mtime unchanged", all(signature(p) == initial[p] for p in fixtures))
        check("no file created through dangling link", not (negatives / "missing.txt").exists())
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
