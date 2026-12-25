"""Synthetic same-path regular-file move differential.

Usage: python tests/same_path_move_parity.py baseline|candidate FROZEN_CHECKOUT [REPORT_JSON]
Frozen actual original first on ordinary in-capability non-overwriting paths.
Native strict path/no-clobber controls only, no originals on unsafe mutations.
No real files or services, loopback-only disposable runner.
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


def poll(fn, seconds=30):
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


def native_move(source, destination):
    value = rpc("tools/call", {"name": "move_file", "arguments": {
        "deviceId": device, "source": source, "destination": destination}})
    call_id = value.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id else value


def original_move(source, destination):
    return orig_rpc("tools/call", {"name": "move_file", "arguments": {
        "source": source, "destination": destination}})


def expected(source, destination):
    return [{"type": "text", "text": f"Successfully moved {source} to {destination}"}]


def exact_success(value, source, destination):
    return not error(value) and value["content"] == expected(source, destination) and "structuredContent" not in value


def meta(path):
    # Do not open nonregular source objects. Atime is omitted because this
    # fixture's own read/list observations can change it.
    m = path.lstat()
    return (m.st_dev, m.st_ino, stat.S_IFMT(m.st_mode), stat.S_IMODE(m.st_mode),
            m.st_nlink, m.st_size, m.st_mtime_ns, m.st_ctime_ns)


def file_snapshot(path):
    assert stat.S_ISREG(path.lstat().st_mode), str(path)
    return (meta(path), hashlib.sha256(path.read_bytes()).hexdigest())


def dir_snapshot(path):
    assert stat.S_ISDIR(path.lstat().st_mode), str(path)
    return (meta(path), sorted(p.name for p in path.iterdir()))


def distinct_binding(path):
    # A genuine rename may update ctime. The actual same-path no-op must
    # retain it, but the distinct move control only compares the remaining
    # identity and source metadata plus exact byte digest.
    m, digest = file_snapshot(path)
    return (m[:-1], digest)


def unchanged(path, before, parent_before):
    return file_snapshot(path) == before and dir_snapshot(path.parent) == parent_before


def fixed_snapshot(files, dirs, entries):
    # Native-only refusal evidence includes all synthetic regular files
    # (including the outside sentinel) and every touched parent. Symlinks
    # and FIFO are inspected metadata-only; never open their targets.
    return {
        "files": {str(p): file_snapshot(p) for p in files},
        "dirs": {str(p): dir_snapshot(p) for p in dirs},
        "entries": {str(p): (meta(p), os.readlink(p) if p.is_symlink() else None) for p in entries},
    }


MODE = sys.argv[1]
assert MODE in ("baseline", "candidate")
assert sys.platform.startswith("linux"), "ordinary Linux move no-op differential"
assert os.geteuid() != 0, "isolated nonroot fixture required"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"
report = {"mode": MODE, "original_commit": sha, "original": {}, "native": {}, "negative": {}}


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


with tempfile.TemporaryDirectory(prefix="aic-identical-move-") as td:
    lab = pathlib.Path(td)
    fixture = lab / "fixture"
    fixture.mkdir()
    root = fixture / "allowed"
    root.mkdir()
    nested = root / "nested"
    nested.mkdir()
    folder = root / "directory"
    folder.mkdir()
    same = root / "ordinary.txt"
    relative = nested / "relative.txt"
    control = root / "move-source.txt"
    target = root / "move-target.txt"
    missing = root / "missing.txt"
    outside = fixture / "outside-synthetic.txt"
    distinct = root / "different-existing.txt"
    linked = root / "linked-original.txt"
    hard = root / "hardlink.txt"
    leaf_link = root / "leaf-link"
    parent_link = root / "parent-link"
    outside_link = root / "outside-link"
    dangling = root / "dangling-link"
    fifo = root / "synthetic.fifo"
    for file, content in {
        same: b"same-path ordinary file\n",
        relative: "相同路径 relative fixture\n".encode(),
        control: b"distinct rename control\n",
        outside: b"SYNTHETIC OUTSIDE MOVE CONTROL NO REAL DATA\n",
        distinct: b"distinct existing destination must remain unchanged\n",
        linked: b"hardlink identity control\n",
        folder / "child.txt": b"ordinary directory control\n",
    }.items():
        file.write_bytes(content)
        file.chmod(0o640)
        os.utime(file, ns=(1700000000123456789, 1700000000987654321))
    os.link(linked, hard)
    leaf_link.symlink_to(same.name)
    parent_link.symlink_to(nested.name)
    outside_link.symlink_to("../outside-synthetic.txt")
    dangling.symlink_to("missing-through-link.txt")
    os.mkfifo(fifo, 0o600)
    files = [same, relative, control, outside, distinct, linked, hard, folder / "child.txt"]
    dirs = [fixture, root, nested, folder]
    entries = [leaf_link, parent_link, outside_link, dangling, fifo]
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
    # Absolute exact path first; the original subprocess has the explicit
    # synthetic capability root as its CWD for the relative case.
    cases = [("absolute", same, str(same)), ("relative", relative, "nested/relative.txt")]

    def same_move(move, label, path, spelling, require_success):
        before, parent_before = file_snapshot(path), dir_snapshot(path.parent)
        value = move(spelling, spelling)
        check(label + " preserves regular source and parent identity/bytes/mode/mtime/ctime/entries",
              unchanged(path, before, parent_before))
        if require_success:
            check(label + " exact no-op success", exact_success(value, spelling, spelling))
        else:
            check(label + " exact33 same-path destination-exists mismatch",
                  error(value) and "destination exists; preview does not overwrite" in text(value)
                  and "structuredContent" not in value)
        return value

    def distinct_move_control(move, label):
        before = distinct_binding(control)
        before_names = sorted(p.name for p in root.iterdir())
        assert control.is_file() and not target.exists(), "control source must be unique"
        value = move(str(control), str(target))
        check(label + " exact ordinary distinct rename success",
              exact_success(value, str(control), str(target)))
        check(label + " distinct rename preserves source inode/bytes/mode/mtime",
              not control.exists() and distinct_binding(target) == before)
        # Reset the same physical entry for the native test by moving only
        # the known synthetic regular target back to the absent source.
        assert target.is_file() and not control.exists()
        os.rename(target, control)
        check(label + " same physical ordinary control safely restored",
              distinct_binding(control) == before and not target.exists()
              and sorted(p.name for p in root.iterdir()) == before_names)
        return value

    try:
        # Original only receives valid, ordinary in-root same-path calls and
        # one non-overwriting in-root distinct control. No original outside,
        # unsafe, absent, link, directory, hardlink or overwrite mutation.
        launcher = pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs").resolve()
        original = start(["node", launcher, UPSTREAM],
                         cwd=root, env={**env, "HOME": str(home)},
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual frozen restricted to synthetic root", str(root) in text(orig_rpc("tools/call", {
            "name": "get_config", "arguments": {}})))
        # All actual original assertions must pass before native is started.
        for label, path, spelling in cases:
            report["original"][label] = same_move(original_move, "original " + label, path, spelling, True)
        report["original"]["distinct"] = distinct_move_control(original_move, "original")
        original.terminate()
        original.wait(timeout=5)

        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "identical-move-write-fixture",
                                 "--allow-write", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                       if d["device_name"] == "identical-move-write-fixture" and d["status"] == "online"), None))
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        # Identical physical files, original left their entries untouched.
        for label, path, spelling in cases:
            report["native"][label] = same_move(native_move, "native " + label, path, spelling, MODE == "candidate")
        report["native"]["distinct"] = distinct_move_control(native_move, "native")

        # Strict native-only negative controls retain existing authority
        # and no-clobber behavior. Never run these mutations on the original.
        denied = [
            ("missing", str(missing), str(missing)),
            ("root", str(root), str(root)),
            ("outside", str(outside), str(outside)),
            ("parent-traversal", "../outside-synthetic.txt", "../outside-synthetic.txt"),
            ("external-link", str(outside_link), str(outside_link)),
            ("internal-leaf-link", str(leaf_link), str(leaf_link)),
            ("parent-link", str(parent_link / relative.name), str(parent_link / relative.name)),
            ("dangling-link", str(dangling), str(dangling)),
            ("hardlink", str(hard), str(hard)),
            ("distinct-hardlinks", str(hard), str(linked)),
            ("fifo", str(fifo), str(fifo)),
            ("directory", str(folder), str(folder)),
            ("distinct-exists", str(same), str(distinct)),
        ]
        for label, source, destination in denied:
            before = fixed_snapshot(files, dirs, entries)
            value = native_move(source, destination)
            report["negative"][label] = value
            check("native " + label + " strictly refused without success metadata",
                  error(value) and "structuredContent" not in value)
            check("native " + label + " leaves all controlled entries and parents unchanged",
                  fixed_snapshot(files, dirs, entries) == before
                  and not missing.exists() and not target.exists()
                  and not (root / "missing-through-link.txt").exists())
        check("native no staged move residue", not [p for parent in dirs for p in parent.glob(".*.moving")])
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
