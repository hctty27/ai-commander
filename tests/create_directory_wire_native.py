"""Permanent native Linux create_directory success-wire regression.
Frozen v0.3.9 actual golden from CI51884326373/job160410827092, and exact
prior refusal JSON from its SHA256-verified evidence artifact17886723462.
No upstream checkout or old binary needed. Synthetic isolated device only.
Usage: python3 tests/create_directory_wire_native.py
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
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()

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


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


def poll(fn, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError("bounded synthetic state wait expired")


def result_for(call_id):
    value = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
    return value.get("structuredContent", {}).get("result")


def native_call(name, args):
    value = rpc("tools/call", {"name": name, "arguments": {"deviceId": device, **args}})
    call_id = value.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id else value


def bounded_logs(exe, args, marker, env=None):
    f = log("proc-" + str(len(procs)) + ".log")
    p = start([exe, *args], env=env, umask=0o077, stdout=f, stderr=subprocess.STDOUT, text=True)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if p.poll() is not None:
            raise AssertionError("synthetic process exited before ready")
        data = pathlib.Path(f.name).read_text()
        if marker in data:
            return data
        time.sleep(.05)
    raise TimeoutError("synthetic process startup deadline")


assert sys.platform.startswith("linux") and os.geteuid() != 0

# Actual original response templates, normalized only by temporary path.
GOLDEN = {
    "absolute-nested": "Successfully created directory {corpus}/new/inner",
    "existing-directory": "Successfully created directory {corpus}/existing",
    "existing-new-directory": "Successfully created directory {corpus}/new/inner",
    "ordinary-relative": "Successfully created directory {engine}/./relative"
}
# Exact prior and candidate refusal JSON from the verified artifact.
REFUSALS = {
    "outside-absolute": {
        "content": [
            {
                "type": "text",
                "text": "path outside allowedDirectories: prefix not found"
            }
        ],
        "isError": True
    },
    "outside-alias": {
        "content": [
            {
                "type": "text",
                "text": "a path led outside of the filesystem"
            }
        ],
        "isError": True
    },
    "existing-regular-file": {
        "content": [
            {
                "type": "text",
                "text": "File exists (os error 17)"
            }
        ],
        "isError": True
    },
    "readonly-new": {
        "content": [
            {
                "type": "text",
                "text": "file modification not enabled on this device"
            }
        ],
        "isError": True
    }
}


def snapshot(path):
    st = path.lstat()
    return (st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)


def dir_shape(corpus):
    return {p.relative_to(corpus).as_posix(): stat.S_IMODE(p.lstat().st_mode)
            for p in corpus.rglob("*") if p.is_dir() and not p.is_symlink()}


with tempfile.TemporaryDirectory(prefix="aic-create-directory-wire-native-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost",
           "DO_NOT_TRACK": "1"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}

    def exercise(call, engine):
        corpus = root / engine
        corpus.mkdir(mode=0o750)
        corpus.chmod(0o750)
        existing = corpus / "existing"
        existing.mkdir(mode=0o750)
        existing.chmod(0o750)
        marker = existing / "unchanged.txt"
        marker.write_text("synthetic immutable marker\n", encoding="utf-8")
        marker.chmod(0o640)
        original_dir = snapshot(existing)
        original_file = snapshot(marker)
        cases = [
            ("absolute-nested", str(corpus / "new" / "inner")),
            ("existing-directory", str(existing)),
            ("existing-new-directory", str(corpus / "new" / "inner")),
            ("ordinary-relative", engine + "/./relative"),
        ]
        for label, path in cases:
            value = call("create_directory", {"path": path})
            expected = GOLDEN[label].format(corpus=corpus, engine=engine)
            print("OBSERVED", engine, label, json.dumps(value, ensure_ascii=False), flush=True)
            check(engine + " " + label + " exact actual frozen full success wire",
                  value == {"content": [{"type": "text", "text": expected}]})
        check(engine + " exact directory tree and new creation modes",
              dir_shape(corpus) == {"existing": 0o750, "new": 0o700, "new/inner": 0o700,
                                    "relative": 0o700})
        check(engine + " existing directory and source file identity/mode/mtime/bytes unchanged",
              snapshot(existing) == original_dir and snapshot(marker) == original_file)
        return corpus

    try:
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        def pair(name, writable):
            args = [base, root, name, "--state-dir", lab / name]
            if writable:
                args.append("--allow-write")
            agent_log = bounded_logs(BIN / "agent", args, "Pairing code:", env)
            code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
            assert req("/device/approve", {"user_code": code})[0] == 200
            return poll(lambda: next((d["id"] for d in req("/devices")[1]
                        if d["device_name"] == name and d["status"] == "online"), None))
        device = pair("mkdir-writable", True)
        readonly = pair("mkdir-readonly", False)
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        exercise(native_call, "native")
        # Native-only negative controls; all are separate artificial paths.
        strict = root / "strict"
        strict.mkdir()
        outside = lab / "outside"
        outside.mkdir(mode=0o750)
        outside.chmod(0o750)
        source = strict / "file.txt"
        source.write_text("unchanged native guard\n")
        source.chmod(0o640)
        alias = strict / "outside-alias"
        alias.symlink_to(outside, target_is_directory=True)
        outside_before = snapshot(outside)
        source_before = snapshot(source)
        alias_before = os.readlink(alias)
        negative = [
            ("outside-absolute", str(outside / "must-not-create"), device),
            ("outside-alias", str(alias / "must-not-create"), device),
            ("existing-regular-file", str(source), device),
            ("readonly-new", str(strict / "readonly-new"), readonly),
        ]
        for name, path, target in negative:
            value = rpc("tools/call", {"name": "create_directory", "arguments": {"deviceId": target, "path": path}})
            call_id = value.get("structuredContent", {}).get("call_id")
            if call_id:
                value = poll(lambda: result_for(call_id))
            check("native " + name + " exact actual prior refusal wire", value == REFUSALS[name])
        check("native refused paths absent and fixed source/alias unchanged",
              not list(outside.iterdir()) and not (strict / "readonly-new").exists()
              and snapshot(outside) == outside_before and snapshot(source) == source_before
              and alias.is_symlink() and os.readlink(alias) == alias_before)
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
