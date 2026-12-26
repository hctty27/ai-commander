"""Original-first isolated create_directory success-wire candidate.
Actual frozen v0.3.9 vs exact45 and candidate, new nested and existing paths. Native-only
strict refusal/alias controls with synthetic temporary files, no real data.
Usage: python3 tests/create_directory_wire_candidate.py candidate FROZEN_CHECKOUT REPORT_JSON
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
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
CANDIDATE = pathlib.Path(os.environ["AIC_CANDIDATE_BIN"]).resolve()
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


def original_call(name, args):
    return orig_rpc("tools/call", {"name": name, "arguments": args})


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


assert sys.argv[1] == "candidate"
assert sys.platform.startswith("linux") and os.geteuid() != 0
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"
report = {"original_commit": sha, "original": {}, "exact45": {}, "candidate": {}}


def snapshot(path):
    st = path.lstat()
    return (st.st_dev, st.st_ino, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None)


def dir_shape(corpus):
    return {p.relative_to(corpus).as_posix(): stat.S_IMODE(p.lstat().st_mode)
            for p in corpus.rglob("*") if p.is_dir() and not p.is_symlink()}


with tempfile.TemporaryDirectory(prefix="aic-create-directory-wire-") as td:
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
            report[engine][label] = value
            colon = ":" if engine == "exact45" else ""
            expected = f"Successfully created directory{colon} {path}"
            print("OBSERVED", engine, label, json.dumps(value, ensure_ascii=False), flush=True)
            check(engine + " " + label + " exact full success text and no error/structured result",
                  not error(value) and value["content"] == [{"type": "text", "text": expected}]
                  and "structuredContent" not in value)
        check(engine + " exact directory tree and new creation modes",
              dir_shape(corpus) == {"existing": 0o750, "new": 0o700, "new/inner": 0o700,
                                    "relative": 0o700})
        check(engine + " existing directory and source file identity/mode/mtime/bytes unchanged",
              snapshot(existing) == original_dir and snapshot(marker) == original_file)
        return corpus

    try:
        home = lab / "reference-home"
        conf = home / ".claude-server-commander"
        conf.mkdir(parents=True)
        (conf / "config.json").write_text(json.dumps({"allowedDirectories": [str(root)],
            "telemetryEnabled": False, "pendingWelcomeOnboarding": False,
            "welcomeOnboardingEligible": False, "fileReadLineLimit": 1000, "fileWriteLineLimit": 50,
            "defaultShell": "/bin/sh", "blockedCommands": ["*"]}))
        launcher = pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs").resolve()
        original = start(["node", launcher, UPSTREAM], cwd=root, env={**env, "HOME": str(home)},
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log("original.log"),
                         bufsize=0, umask=0o077)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual frozen synthetic root", str(root) in text(original_call("get_config", {})))
        original_corpus = exercise(original_call, "original")
        original.terminate()
        original.wait(timeout=5)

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
        for engine, binary in [("exact45", BIN), ("candidate", CANDIDATE)]:
            seq = 0
            session = None
            protocol = "2025-11-25"
            first_process = len(procs)
            server_log = bounded_logs(binary / "server", ["127.0.0.1:0", lab / (engine + "-relay.db")],
                                      "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
            base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
            def pair(name, writable):
                args = [base, root, name, "--state-dir", lab / (engine + "-" + name)]
                if writable:
                    args.append("--allow-write")
                agent_log = bounded_logs(binary / "agent", args, "Pairing code:", env)
                code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
                assert req("/device/approve", {"user_code": code})[0] == 200
                return poll(lambda: next((d["id"] for d in req("/devices")[1]
                            if d["device_name"] == name and d["status"] == "online"), None))
            device = pair("mkdir-writable", True)
            readonly = pair("mkdir-readonly", False)
            rpc("initialize", init)
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
            native_corpus = exercise(native_call, engine)
            check(engine + " actual native and frozen ordinary filesystem shape and modes identical",
                  dir_shape(native_corpus) == dir_shape(original_corpus))
            for label in report["original"]:
                left = text(report["original"][label]).replace(str(original_corpus), str(native_corpus))
                if label == "ordinary-relative":
                    left = left.replace("original/./", engine + "/./")
                if engine == "exact45":
                    check(label + " actual predicted colon-only difference",
                          text(report[engine][label]) == left.replace("Successfully created directory ",
                                                                  "Successfully created directory: ", 1))
                else:
                    check(label + " actual original full success wire exactly matched",
                          report[engine][label] == {"content": [{"type": "text", "text": left}]})
            negative = [
                ("outside-absolute", str(outside / "must-not-create"), device),
                ("outside-alias", str(alias / "must-not-create"), device),
                ("existing-regular-file", str(source), device),
                ("readonly-new", str(strict / "readonly-new"), readonly),
            ]
            report[engine]["negative"] = {}
            for name, path, target in negative:
                value = rpc("tools/call", {"name": "create_directory", "arguments": {"deviceId": target, "path": path}})
                call_id = value.get("structuredContent", {}).get("call_id")
                if call_id:
                    value = poll(lambda: result_for(call_id))
                report[engine]["negative"][name] = value
                if engine == "candidate":
                    check("candidate " + name + " exact prior refusal wire", value == report["exact45"]["negative"][name])
                check(engine + " " + name + " strict refusal", error(value))
            check(engine + " refused paths absent and fixed source/alias unchanged",
                  not list(outside.iterdir()) and not (strict / "readonly-new").exists()
                  and snapshot(outside) == outside_before and snapshot(source) == source_before
                  and alias.is_symlink() and os.readlink(alias) == alias_before)
            for process in reversed(procs[first_process:]):
                process.terminate()
                process.wait(timeout=5)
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
