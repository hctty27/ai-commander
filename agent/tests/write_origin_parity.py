"""Write/edit origin selector parity through actual isolated loopback MCP.
Usage: python write_origin_parity.py candidate|baseline [frozen-upstream-dir]
With the frozen upstream, exercise its actual stdio dispatcher and real edit
handler. Only synthetic files inside an authorized temporary root are edited.
No terminal commands, external services, telemetry, or production data.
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
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
UPSTREAM = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None

owner = secrets.token_urlsafe(32)
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
procs = []
logs = []
seq = 0
oseq = 0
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
        response = http.open(q, timeout=15)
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
    original.stdin.write(json.dumps(msg) + "\n")
    original.stdin.flush()
    if notification:
        return None
    while True:
        line = original.stdout.readline()
        assert line, "actual frozen stdio dispatcher exited"
        try:
            result = json.loads(line)
        except ValueError:
            continue
        if result.get("id") == oseq:
            assert "result" in result, result
            return result["result"]


def invoke(tool, args, original=False):
    if original:
        return orig_rpc("tools/call", {"name": tool, "arguments": args})
    return rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


mode = sys.argv[1]
assert mode in ("baseline", "candidate")
if UPSTREAM:
    # Use the exact public original, not whichever checkout happens to exist.
    sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
    assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
    assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"

with tempfile.TemporaryDirectory(prefix="aic-write-origin-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    outside = lab / "outside.txt"
    (root / "escape.txt").symlink_to(outside)
    init = {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}

    def snapshot(path):
        if not path.exists():
            return None
        s = path.stat()
        return hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(s.st_mode), s.st_mtime_ns

    def fixture(path, payload):
        path.unlink(missing_ok=True)
        if payload is not None:
            path.write_bytes(payload)
            path.chmod(0o640)
            os.utime(path, ns=(1600000000000000000, 1600000000000000000))
        return snapshot(path)

    def assert_origin_schema(engine, tools, present):
        for name in ("write_file", "edit_block"):
            schema = next(t["inputSchema"] for t in tools if t["name"] == name)
            prop = schema["properties"].get("origin")
            check(f"{engine} {name} origin descriptor", (prop == {"type": "string", "enum": ["ui", "llm"]}) if present else prop is None)
            check(f"{engine} {name} origin is not required", "origin" not in schema.get("required", []))

    def assert_success(tool, res, path, variant, operation, payload, engine):
        blocks = [item.get("text") for item in res["content"] if item.get("type") == "text"]
        if tool == "write_file":
            verb = "appended to" if operation == "append-existing" else "wrote to"
            check(f"{engine} {operation} {variant} exact write success",
                  f"Successfully {verb} {path} (1 lines) " in blocks)
            check(f"{engine} {operation} {variant} no write UI metadata", "structuredContent" not in res)
        else:
            preview = "[Reading 1 lines from start (total: 1 lines, 0 remaining)]" + chr(10) * 2 + payload.decode()
            check(f"{engine} {operation} {variant} exact edit success", preview in blocks)
            if variant != "ui":
                check(f"{engine} {operation} {variant} no model UI metadata", "structuredContent" not in res)
            elif engine == "native":
                check(f"{engine} edit UI metadata exact", res.get("structuredContent") ==
                      {"fileName": path.name, "filePath": str(path), "fileType": "text"})
            elif "structuredContent" in res:
                check(f"{engine} edit UI metadata exact (if carried by stdio)", res["structuredContent"] ==
                      {"fileName": path.name, "filePath": str(path), "fileType": "text"})

    variants = [
        ("omitted", {}, True),
        ("ui", {"origin": "ui"}, True),
        ("llm", {"origin": "llm"}, True),
        ("invalid-string", {"origin": "preview"}, False),
        ("invalid-boolean", {"origin": True}, False),
        ("invalid-number", {"origin": 7}, False),
    ]
    operations = [
        ("rewrite-existing", "write_file", {"mode": "rewrite", "content": "new"},
         b"old", b"new"),
        ("append-existing", "write_file", {"mode": "append", "content": "new"},
         b"old", b"oldnew"),
        ("write-new", "write_file", {"content": "new"},
         None, b"new"),
        ("edit-existing", "edit_block", {"old_string": "old", "new_string": "new"},
         b"old", b"new"),
    ]

    def pair(name, writable):
        args = [BIN / "agent", base, root, name, "--state-dir", lab / name]
        if writable:
            args.append("--allow-write")
        agent = start(args, env=env, stdout=subprocess.PIPE, stderr=log(name + ".log"), text=True)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent.stdout.readline()).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        assert "Device ready" in agent.stdout.readline()
        return next(d["id"] for d in req("/devices")[1] if d["device_name"] == name and d["status"] == "online")

    def arguments(tool, path, fields):
        return {("file_path" if tool == "edit_block" else "path"): str(path), **fields}

    try:
        if UPSTREAM:
            home = lab / "reference-home"
            config = home / ".claude-server-commander"
            config.mkdir(parents=True)
            (config / "config.json").write_text(json.dumps({"allowedDirectories": [str(root)], "telemetryEnabled": False,
                "pendingWelcomeOnboarding": False, "welcomeOnboardingEligible": False, "fileReadLineLimit": 1000,
                "fileWriteLineLimit": 50, "defaultShell": "/bin/sh", "blockedCommands": ["*"]}))
            original = start(["node", pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"), UPSTREAM],
                             env={**env, "HOME": str(home)}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=log("original.log"), text=True, bufsize=1, umask=0o077)
            check("actual frozen MCP initialized", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
            orig_rpc("notifications/initialized", notification=True)
            check("actual original allowed root", str(root) in text(invoke("get_config", {}, original=True)))
            assert_origin_schema("original", orig_rpc("tools/list", {})["tools"], True)
        server = start([BIN / "server", "127.0.0.1:0", lab / "relay.db"], env={**env, "AIC_TEST_OWNER_TOKEN": owner},
                       stdout=subprocess.PIPE, stderr=log("server.log"), text=True)
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server.stdout.readline()).group(0)
        device = pair("writable-synthetic", True)
        readonly = pair("readonly-synthetic", False)
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        assert_origin_schema("native", rpc("tools/list", {})["tools"], mode == "candidate")
        for operation, tool, fields, initial, updated in operations:
            for variant, origin, valid in variants:
                path = root / f"{operation}-{variant}.txt"
                for engine in (["original", "native"] if UPSTREAM else ["native"]):
                    before = fixture(path, initial)
                    expected = valid or (engine == "native" and mode == "baseline")
                    res = invoke(tool, arguments(tool, path, {**fields, **origin}), original=engine == "original")
                    after = snapshot(path)
                    label = f"{engine} {operation} {variant}"
                    check(label + " status", (not error(res)) == expected)
                    if expected:
                        mode_expected = 0o600 if initial is None else before[1]
                        check(label + " exact SHA and mode", after is not None and
                              after[:2] == (hashlib.sha256(updated).hexdigest(), mode_expected))
                        assert_success(tool, res, path, variant, operation, updated, engine)
                    else:
                        check(label + " exact bytes/mode/mtime or absence", after == before)
                        check(label + " no save-success metadata", "structuredContent" not in res)
                    check(label + " no staged replacement residue", not list(root.glob(".ai-commander-*.tmp")))
        # Stdio transports may filter widget structuredContent. Compare the
        # actual upstream handler separately, importing its compiled frozen
        # implementation rather than copying its metadata generation.
        if UPSTREAM:
            direct = root / "direct-metadata.txt"
            before = fixture(direct, b"old")
            result = subprocess.run(["node", "--input-type=module", "-e",
                """import path from 'node:path';
import { pathToFileURL } from 'node:url';
const load = n => import(pathToFileURL(path.join(process.argv[1], 'dist', n)).href);
await load('bootstrap.js');
const { configManager } = await load('config-manager.js');
const { handleEditBlock } = await load('tools/edit.js');
await configManager.loadConfig();
const result = await handleEditBlock({file_path:process.argv[2],old_string:'old',new_string:'new',origin:'ui'});
await new Promise(resolve => process.stdout.write('AIC_DIRECT_RESULT '+JSON.stringify(result)+String.fromCharCode(10), resolve));
process.exit(0);
""", str(UPSTREAM), str(direct)],
                env={**env, "HOME": str(home)}, check=True, timeout=30, capture_output=True, text=True)
            value = json.loads(next(line[len("AIC_DIRECT_RESULT "):] for line in result.stdout.splitlines()
                                    if line.startswith("AIC_DIRECT_RESULT ")))
            check("actual original edit handler success metadata", not error(value) and
                  value.get("structuredContent") == {"fileName": direct.name, "filePath": str(direct), "fileType": "text"})
            check("actual original edit handler bytes and mode", snapshot(direct)[:2] ==
                  (hashlib.sha256(b"new").hexdigest(), before[1]))
        # Valid and invalid metadata selectors must not bypass the same
        # root, symlink, or read-only-device denials as existing calls.
        for tool, fields in [("write_file", {"content": "new", "mode": "rewrite"}),
                             ("edit_block", {"old_string": "old", "new_string": "new"})]:
            for name, p, target in [("outside", outside, device), ("readonly", root / "readonly.txt", readonly),
                                    ("symlink", root / "escape.txt", device)]:
                actual = outside if name == "symlink" else p
                for selected in ("ui", "preview"):
                    before = fixture(actual, b"old")
                    res = invoke(tool, arguments(tool, p, {**fields, "origin": selected, "deviceId": target}))
                    check(f"{name} {tool} {selected} native denial", error(res))
                    check(f"{name} {tool} {selected} exact SHA/mode/mtime", snapshot(actual) == before)
                    check(f"{name} {tool} {selected} no save-success metadata", "structuredContent" not in res)
        check("no staged replacement residue after all denials", not list(root.glob(".ai-commander-*.tmp")))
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
