"""Plain-text edit mutation intent regression via actual loopback MCP.
Optional frozen-upstream directory enables actual stdio dispatcher comparison.
Only explicitly writable synthetic fixture files are mutated. No commands,
external services, telemetry, or production data are used.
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


# Independently reset each synthetic fixture, then verify bytes, mode, and rejected mtime.
# Original actual stdio optional; mode baseline documents pre-fix write bugs.
mode = sys.argv[1]
assert mode in ("baseline", "candidate")
with tempfile.TemporaryDirectory(prefix="aic-edit-intent-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    outside = lab / "outside.txt"
    outside.write_text("old\n")
    (root / "escape.txt").symlink_to(outside)
    init = {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}
    def snapshot(path):
        s = path.stat()
        return hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(s.st_mode), s.st_mtime_ns

    def fixture(path, payload):
        path.write_bytes(payload)
        path.chmod(0o640)
        os.utime(path, ns=(1600000000000000000, 1600000000000000000))
        return snapshot(path)

    # expected original success, native baseline success, native candidate success
    cases = [
        ("omitted", {}, 1, True, True, True),
        ("explicit-one", {"expected_replacements": 1}, 1, True, True, True),
        ("explicit-two", {"expected_replacements": 2}, 2, True, True, True),
        ("explicit-null", {"expected_replacements": None}, 1, False, True, False),
        ("string", {"expected_replacements": "1"}, 1, False, False, False),
        ("boolean", {"expected_replacements": True}, 1, False, False, False),
        ("negative", {"expected_replacements": -1}, 1, False, False, False),
        ("zero", {"expected_replacements": 0}, 1, False, False, False),
        ("fraction", {"expected_replacements": 1.5}, 1, False, False, False),
        ("float-integral", {"expected_replacements": 1.0}, 1, True, False, False),
        ("count-mismatch", {"expected_replacements": 1}, 2, False, False, False),
        ("both-empty", {"range": "", "content": ""}, 1, True, True, True),
        ("range-empty", {"range": "", "content": ["a"]}, 1, True, True, True),
        ("content-empty", {"range": "A1", "content": ""}, 1, True, True, True),
        ("range-only", {"range": "A1"}, 1, True, True, True),
        ("content-only", {"content": ["a"]}, 1, True, True, True),
        ("content-only-null", {"content": None}, 1, True, True, True),
        ("range-and-text", {"range": "A1", "content": "new data"}, 1, False, True, False),
        ("range-and-array", {"range": "A1", "content": ["new data"]}, 1, False, True, False),
        ("range-and-null", {"range": "A1", "content": None}, 1, False, True, False),
        ("range-and-false", {"range": "A1", "content": False}, 1, False, True, False),
        ("range-and-zero", {"range": "A1", "content": 0}, 1, False, True, False),
        ("range-and-empty-array", {"range": "A1", "content": []}, 1, False, True, False),
        ("range-and-empty-object", {"range": "A1", "content": {}}, 1, False, True, False),
        ("space-range", {"range": " ", "content": "x"}, 1, False, True, False),
        ("null-range", {"range": None}, 1, False, True, False),
        ("boolean-range", {"range": False}, 1, False, True, False),
        ("numeric-range", {"range": 1}, 1, False, True, False),
        ("array-range", {"range": []}, 1, False, True, False),
    ]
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
                             stderr=log("original.log"), text=True, bufsize=1)
            check("actual frozen MCP initialized", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
            orig_rpc("notifications/initialized", notification=True)
            check("actual original allowed root", str(root) in text(invoke("get_config", {}, original=True)))
        server = start([BIN / "server", "127.0.0.1:0", lab / "relay.db"], env={**env, "AIC_TEST_OWNER_TOKEN": owner},
                       stdout=subprocess.PIPE, stderr=log("server.log"), text=True)
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server.stdout.readline()).group(0)
        def pair(name, writable):
            args = [BIN / "agent", base, root, name, "--state-dir", lab / name]
            if writable:
                args.append("--allow-write")
            agent = start(args, env=env, stdout=subprocess.PIPE, stderr=log(name + ".log"), text=True)
            code = re.search(r"Pairing code: ([A-Z0-9]+)", agent.stdout.readline()).group(1)
            assert req("/device/approve", {"user_code": code})[0] == 200
            assert "Device ready" in agent.stdout.readline()
            return next(d["id"] for d in req("/devices")[1] if d["device_name"] == name and d["status"] == "online")
        device = pair("writable-synthetic", True)
        readonly = pair("readonly-synthetic", False)
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        for ix, (name, arg, count, oracle, baseline, candidate) in enumerate(cases):
            for engine, expected in [("original", oracle), ("native", baseline if mode=="baseline" else candidate)]:
                if engine=="original" and not UPSTREAM:
                    continue
                p = root / f"{ix}-{engine}.txt"
                initial = b"old\n" * count
                before = fixture(p, initial)
                res = invoke("edit_block", {"file_path": str(p), "old_string": "old", "new_string": "new", **arg}, original=engine=="original")
                after = snapshot(p)
                # Frozen original returns a normal result containing a count diagnostic, not an MCP error.
                if engine == "original" and name in {"negative", "zero", "fraction", "count-mismatch"}:
                    check(f"{name} original unchanged diagnostic", not error(res) and "occurrences but found" in text(res))
                else:
                    check(f"{name} {engine} observed status {not error(res)}", not error(res)==expected)
                check(f"{name} {engine} exact SHA bytes", after[0]==hashlib.sha256(initial.replace(b"old", b"new") if expected else initial).hexdigest())
                check(f"{name} {engine} mode", after[1]==before[1])
                if not expected:
                    check(f"{name} {engine} mtime unchanged", before==after)
                    check(f"{name} {engine} no success metadata", "structuredContent" not in res)
        for name, p, target in [("outside", outside, device), ("readonly", root/"readonly.txt", readonly), ("symlink", root/"escape.txt",device)]:
            actual = outside if name=="symlink" else p
            before=fixture(actual,b"old\n")
            res = invoke("edit_block", {"deviceId": target, "file_path": str(p), "old_string": "old", "new_string": "new", "expected_replacements": None})
            check(name+" native denial", error(res))
            check(name+" exact SHA mode mtime", snapshot(actual)==before)
        check("invalid device refusal", error(invoke("edit_block", {"deviceId":"invalid", "file_path":str(root/"readonly.txt"),"old_string":"old","new_string":"new"})))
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
