"""Bounded local read advisory regression via genuine MCP.
Optional frozen-upstream directory enables actual stdio dispatcher comparison.
No commands, writes, external URLs, or production data are used.
"""
import base64
import json
import os
import pathlib
import re
import secrets
import sqlite3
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


with tempfile.TemporaryDirectory(prefix="aic-read-advisory-") as td:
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
        agent = start([BIN / "agent", base, root, "read-advisory-fixture", "--state-dir", lab / "state"],
                      env=env, stdout=subprocess.PIPE, stderr=log("agent.log"), text=True)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent.stdout.readline()).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        assert "Device ready" in agent.stdout.readline()
        device = next(d["id"] for d in req("/devices")[1] if d["device_name"] == "read-advisory-fixture" and d["status"] == "online")
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)


        # Every shown key is a fixed public alias; no arbitrary key or value
        # can get injected into the message.
        supported = {
            "read_file": "path, isUrl, offset, length, sheet, range, options, origin",
            "get_file_info": "path",
            "list_directory": "path, depth, origin",
            "read_multiple_files": "paths",
        }

        def expected(tool, keys):
            return f"You sent parameters not supported by this tool, which were ignored: {', '.join(keys)}. Supported parameters for {tool}: {supported[tool]}."

        def strip_warning(response):
            return {**response, "content": response["content"][1:]}

        def stable_info(response):
            # Both real handlers may observe changing access timestamps.
            out = json.loads(json.dumps(response))
            for block in out["content"]:
                if block.get("type") == "text":
                    block["text"] = "\n".join(line for line in block["text"].splitlines()
                        if not line.startswith(("created:", "modified:", "accessed:")))
            return out

        def equivalent(tool, a, b):
            return stable_info(a) == stable_info(b) if tool == "get_file_info" else a == b

        marker = "SYNTHETIC_VALUE_NOT_REFLECTED"
        retained_expected = []
        file_args = {"path": str(file)}
        list_args = {"path": str(directory)}
        for tool, args, alias in [
            ("read_file", file_args, "view_range"),
            ("get_file_info", file_args, "includeHash"),
            ("list_directory", list_args, "recursive"),
            ("read_multiple_files", {"paths": [str(file), str(directory / "child.txt")]}, "length"),
        ]:
            normal = invoke(tool, args)
            advised = invoke(tool, {**args, alias: marker})
            check(f"{tool} ordinary immediate success", not error(advised))
            check(f"{tool} exact one-key advisory", advised["content"][0] == {"type": "text", "text": expected(tool, [alias])})
            check(f"{tool} unchanged ordinary payload", equivalent(tool, normal, strip_warning(advised)))
            check(f"{tool} no value reflection", marker not in json.dumps(advised))
            retained_expected.append(strip_warning(advised))
            if UPSTREAM:
                reference = invoke(tool, {**args, alias: marker}, original=True)
                check(f"{tool} actual frozen warning identical", reference["content"][0] == advised["content"][0])
                check(f"{tool} actual frozen full result identical", equivalent(tool, advised, reference))

        many = {"path": str(file), "recursive": True, "includeHash": False}
        actual = invoke("read_file", many)
        check("multiple keys stable sorted", text(actual) == expected("read_file", ["includeHash", "recursive"]))
        check("multiple keys unchanged read", strip_warning(actual) == invoke("read_file", file_args))
        if UPSTREAM:
            reference = invoke("read_file", many, original=True)
            check("actual original multiple keys retain caller order", text(reference) == expected("read_file", ["recursive", "includeHash"]))
            check("only advisory key order differs", strip_warning(actual) == strip_warning(reference))

        normal = invoke("read_file", file_args)
        for args in [
            {"options": {"view_range": marker, "private_key": marker}},
            {"view_range": marker, "secret": marker},
            {"view_range": marker, "arbitrary_unknown": marker},
            {"view_range": marker, "a" * 65: marker},
            {"view_range": marker, "bad\nkey": marker},
            {"view_range": marker, "中文": marker},
            {"view_range": marker, "Authorization": marker},
        ]:
            result = invoke("read_file", {**file_args, **args})
            check("unrecognized/suspicious/nested keys suppress advisory", result == normal)
        check("selected deviceId never advised", normal == invoke("read_file", {**file_args, "deviceId": device}))
        info_many = {"view_range": 1, "recursive": 1, "includeHash": 1, "isUrl": False, "offset": 1,
                     "length": 1, "sheet": 1, "range": 1, "options": 1}
        check("more than eight aliases suppressed", equivalent("get_file_info", invoke("get_file_info", file_args),
             invoke("get_file_info", {**file_args, **info_many})))
        ui = {**file_args, "origin": "ui"}
        ui_advised = invoke("read_file", {**ui, "view_range": marker})
        check("UI first block and structured metadata unchanged", ui_advised == invoke("read_file", ui))
        if UPSTREAM:
            reference = invoke("read_file", {**ui, "view_range": marker}, original=True)
            check("actual original UI warning differs intentionally", text(reference) == expected("read_file", ["view_range"]) and
                  strip_warning(reference) == ui_advised)
        ui_list = {**list_args, "origin":"ui"}
        check("UI list unchanged", invoke("list_directory", {**ui_list, "recursive": True}) == invoke("list_directory", ui_list))
        check("explicit LLM origin still advised", text(invoke("read_file", {**file_args, "origin":"llm", "view_range":1})) ==
              expected("read_file", ["view_range"]))
        check("URL local-path denial unchanged", invoke("read_file", {**file_args, "isUrl":True, "view_range":1}) ==
              invoke("read_file", {**file_args, "isUrl":True}))

        for tool, args, alias in [
            ("read_file", {"path":str(outside)}, "view_range"),
            ("read_file", {"path":str(root / "escape")}, "view_range"),
            ("read_file", {"path":str(root / "missing")}, "view_range"),
            ("read_file", {"path":str(root / "fixture.txt"), "length":None}, "view_range"),
            ("get_file_info", {"path":str(outside)}, "includeHash"),
            ("list_directory", {"path":str(lab)}, "recursive"),
            ("list_directory", {"path":str(root / "missing")}, "recursive"),
            ("read_multiple_files", {"paths":[str(file),str(outside)]}, "length"),
            ("read_multiple_files", {"paths":[str(file),str(root / "missing")]}, "length"),
            ("read_file", {"path":str(big)}, "view_range"),
        ]:
            normal = invoke(tool, args)
            guarded = invoke(tool, {**args, alias:marker})
            check(f"{tool} denial/partial/cap unchanged", normal == guarded and "outside synthetic marker" not in json.dumps(guarded))
        binary = root / "binary.bin"
        binary.write_bytes(b"\x00\xff\xfe")
        for path in (binary, image):
            args = {"path":str(path)}
            check(f"{path.name} binary/instruction result unchanged", invoke("read_file", {**args, "view_range":1}) == invoke("read_file", args))
        near = root / "near.txt"
        near.write_text("x" * (128 * 1024) + "\n")
        args = {"path":str(near)}
        before = invoke("read_file", args)
        check("normal near-limit text read succeeds", not error(before) and len(text(before).encode()) >= 128 * 1024)
        check("near-limit text skips advisory without truncation", before == invoke("read_file", {**args, "view_range":1}))
        batch = {"paths":[str(near)] * 7}
        before = invoke("read_multiple_files", batch)
        check("existing aggregate cap refusal unchanged", error(before) and before == invoke("read_multiple_files", {**batch, "length":1}))
        check("invalid selected device unchanged", invoke("read_file", {**file_args,"view_range":1,"deviceId":"invalid"}) ==
              invoke("read_file", {**file_args,"deviceId":"invalid"}))
        check("unauthenticated MCP still refused", req("/mcp", {"jsonrpc":"2.0","id":999,"method":"tools/call",
              "params":{"name":"read_file","arguments":{**file_args,"view_range":1}}}, auth=None,mcp=True)[0] == 401)
        # Inspect only this test's local synthetic relay records. The
        # presentation advice must not change any stored results, including
        # the original data of the actual advised calls.
        with sqlite3.connect(f"file:{lab / 'relay.db'}?mode=ro", uri=True) as db:
            records = [json.loads(row[0]) for row in db.execute("SELECT record_json FROM remote_calls")]
        stored = [row["result"] for row in records if row.get("result") is not None]
        check("relay retained all four original results", all(result in stored for result in retained_expected))
        check("relay retention has no new advisory", all("You sent parameters not supported by this tool" not in json.dumps(result) for result in stored))
        hist = invoke("get_recent_tool_calls", {"maxResults":1000})
        rows = json.loads(text(hist))
        check("native history contains actual original advised-call outputs", all(result in [r["output"] for r in rows] for result in retained_expected))
        check("agent history outputs unchanged", all("You sent parameters not supported by this tool" not in json.dumps(r["output"]) for r in rows))
        if UPSTREAM:
            history = invoke("get_recent_tool_calls", {"maxResults":1000}, original=True)
            rows = json.loads(text(history).split("\n\n",1)[1])
            check("actual upstream post-mutation history advisory differs intentionally", any(
                "You sent parameters not supported by this tool" in json.dumps(r["output"]) for r in rows))
        check("synthetic files unchanged", file.read_text() == "alpha\nbeta\ngamma\n" and outside.read_text() == "outside synthetic marker")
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
