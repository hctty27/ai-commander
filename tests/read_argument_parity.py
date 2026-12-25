"""Strict local optional read/history argument regression via real MCP.
Optional frozen-upstream directory enables actual stdio dispatcher comparison.
No commands, writes, external URLs, or production data are used.
"""
import base64
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
UPSTREAM = pathlib.Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
assert sys.argv[1] == "candidate"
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


with tempfile.TemporaryDirectory(prefix="aic-read-arguments-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    file = root / "fixture.txt"
    file.write_text("alpha\nbeta\ngamma\n")
    directory = root / "dir"
    directory.mkdir()
    (directory / "child.txt").write_text("nested\n")
    image = root / "pixel.png"
    image.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/b9sAAAAASUVORK5CYII="))
    outside = lab / "outside.txt"
    outside.write_text("outside synthetic marker")
    (root / "escape").symlink_to(outside)
    big = root / "big.txt"
    big.write_text("x" * 500000 + "\n")
    init = {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}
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
        agent = start([BIN / "agent", base, root, "read-argument-fixture", "--state-dir", lab / "state"],
                      env=env, stdout=subprocess.PIPE, stderr=log("agent.log"), text=True)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent.stdout.readline()).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        assert "Device ready" in agent.stdout.readline()
        device = next(d["id"] for d in req("/devices")[1] if d["device_name"] == "read-argument-fixture" and d["status"] == "online")
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        def paired(tool, args, label, expected_error, compare_original=True):
            native = invoke(tool, args)
            check(label + " native status", error(native) == expected_error)
            if UPSTREAM and compare_original:
                reference = invoke(tool, args, original=True)
                check(label + " original status", error(reference) == expected_error)
                if not expected_error:
                    check(label + " exact response", native == reference)
            return native

        for target in (file, directory, image):
            name = target.name
            common = {"path": str(target)}
            for params in ({}, {"isUrl": False}, {"offset": 1, "length": 0}, {"origin": "ui"}, {"origin": "llm"}, {"options": {"anything": 1}}):
                paired("read_file", {**common, **params}, f"{name} valid {params}", False)
            for key, vals in {"isUrl": [None, "1"], "offset": [None, True, "1"], "length": [None, True, "1"],
                              "origin": [None, True, "invalid"]}.items():
                for value in vals:
                    out = paired("read_file", {**common, key: value}, f"{name} malformed {key}={value!r}", True)
                    check("fixed safe error", text(out) in {"isUrl must be boolean", "offset must be integer",
                        "length must be a non-negative integer", "origin must be ui or llm"})
            if target != file:
                for params in ({"offset": -1.5}, {"length": -1}, {"length": 1.5}, {"offset": 1.0}):
                    paired("read_file", {**common, **params}, f"{name} retains ignored numeric {params}", False)
        for key in ("offset", "length"):
            for value in (1.0, 1.5):
                paired("read_file", {"path": str(file), key: value}, f"regular text keeps integer {key}", True, False)
        for params in ({}, {"depth": 0}, {"depth": 1}, {"origin": "ui"}, {"origin": "llm"}):
            paired("list_directory", {"path": str(directory), **params}, f"list valid {params}", False)
        for key, vals in {"depth": [None, True, "1"], "origin": [None, True, "invalid"]}.items():
            for value in vals:
                paired("list_directory", {"path": str(directory), key: value}, f"list malformed {key}={value!r}", True)
        for value in (1.0, 1.5, -1):
            paired("list_directory", {"path": str(directory), "depth": value}, "list keeps integer depth", True, False)
        # Unknown fields still ignored by candidate (warning parity is separate).
        check("unknown read field remains unchanged", invoke("read_file", {"path": str(file), "unknown": True}) == invoke("read_file", {"path": str(file)}))
        # Existing lexical and capability checks precede local selectors.
        out = invoke("read_file", {"path": str(outside), "origin": None})
        check("outside lexical refusal still first", error(out) and "outside allowedDirectories" in text(out))
        out = invoke("read_file", {"path": str(root / "escape"), "length": None})
        check("outside symlink refusal unchanged", error(out) and "outside synthetic marker" not in text(out) and text(out) != "length must be a non-negative integer")
        check("big response still refused", error(invoke("read_file", {"path": str(big), "length": 1})))
        check("true URL route still refuses local path", error(invoke("read_file", {"path": str(file), "isUrl": True})))
        check("unauthenticated MCP refused", req("/mcp", {"jsonrpc": "2.0", "id": 999, "method": "tools/call",
            "params": {"name": "read_file", "arguments": {"path": str(file), "origin": None}}}, auth=None, mcp=True)[0] == 401)
        check("invalid device selection remains refused", error(invoke("read_file", {"path": str(file), "deviceId": "invalid", "origin": None})))
        def history(args):
            result = invoke("get_recent_tool_calls", args)
            assert not error(result), result
            return json.loads(text(result))
        before = history({"maxResults": 1000})
        check("history retained actual read successes and failures", any(r["success"] for r in before) and any(not r["success"] for r in before))
        check("history default and boundaries unchanged", history({}) == before[-50:] and history({"maxResults": 1}) == before[-1:])
        for value in (0, 1001, -1, None, "1", True, 1.0, 1.5):
            out = invoke("get_recent_tool_calls", {"maxResults": value})
            check(f"history rejects {value!r} without returning rows", error(out) and text(out) == "maxResults must be an integer between 1 and 1000")
            if UPSTREAM and type(value) is not float:
                check("original invalid history refused", error(invoke("get_recent_tool_calls", {"maxResults": value}, original=True)))
        check("history invalid calls did not alter stored history", history({"maxResults": 1000}) == before)
        check("no outside data in retained history", "outside synthetic marker" not in json.dumps(before))
        check("all synthetic file bytes retained", file.read_text() == "alpha\nbeta\ngamma\n" and outside.read_text() == "outside synthetic marker")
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
