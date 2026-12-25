"""Native-only regression for ordinary direct-file listing aliases.

The exact response expectations and synthetic negative/race behavior were
verified against the actual frozen v0.3.9 and native MCP in focused CI
51792079056. Direct differential and race evidence remain separately in
direct_list_alias_parity.py and direct_list_alias_race.py. Routine CI
reuses previously built binaries; no dynamic execution or upstream build.
No external services, real files outside disposable fixture, or commands.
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
import threading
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


def invoke(tool, args):
    return rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


assert sys.platform.startswith("linux"), "this regression uses Linux relative leaf symlinks"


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
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def listing(p, depth=2, ui=False):
        args = {"path": str(p), "depth": depth}
        if ui:
            args["origin"] = "ui"
        return invoke("list_directory", args)

    try:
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
        for label, p, depth, expected, _ in cases:
            llm = listing(p, depth)
            wire_ui = listing(p, depth, ui=True)
            check("native " + label + " exact frozen LLM listing", entries(llm, expected) and "structuredContent" not in llm)
            check("native " + label + " exact frozen UI listing and caller metadata",
                  entries(wire_ui, expected) and wire_ui.get("structuredContent") == ui_meta(p))
        bad_paths = (out_file, out_dir, missing, cycle, fifo, fifo_alias)
        for p in bad_paths:
            results = [listing(p), listing(p, ui=True)]
            check("native strict refusal/negative listing " + p.name, all(safe_negative(r) for r in results))

        def retarget(path, target):
            staged = path.with_name(path.name + ".next")
            staged.symlink_to(target)
            os.replace(staged, path)

        retarget(alias, "../../outside/" + outside_file.name)
        check("native retargeted alias remains denied without outside name", safe_negative(listing(alias)))
        retarget(alias, direct.name)
        check("native restored alias works", entries(listing(alias), "[FILE] message.txt"))

        # Bound native-only concurrent retarget to two authorized files and
        # one known synthetic outside target. No outside names/data may be
        # returned; any successful result must be an authorized basename.
        race = ordinary / "race"
        race.symlink_to(direct.name)
        counts = {"authorized": 0, "denied": 0, "swaps": 0}
        stop = threading.Event()
        ready = threading.Event()
        writer_errors = []
        targets = (direct.name, "../../outside/" + outside_file.name,
                   "folder/" + nested.name, "../../outside/" + outside_file.name)

        def writer():
            try:
                for i in range(256):
                    if stop.is_set():
                        break
                    retarget(race, targets[i % len(targets)])
                    counts["swaps"] += 1
                    if counts["swaps"] == 2:
                        ready.set()
                    if stop.wait(.005):
                        break
            except BaseException as e:
                writer_errors.append(str(e))

        check("race first authorized direct alias canonical basename", entries(listing(race), "[FILE] message.txt"))
        retarget(race, "../../outside/" + outside_file.name)
        check("race deterministic outside alias has no outside name", safe_negative(listing(race)))
        retarget(race, "folder/" + nested.name)
        r = listing(race, ui=True)
        check("race second authorized direct alias canonical basename",
              entries(r, "[FILE] nested.txt") and r.get("structuredContent") == ui_meta(race))
        worker = threading.Thread(target=writer, daemon=True)
        worker.start()
        try:
            assert ready.wait(2), "synthetic retarget thread did not start"
            for i in range(24):
                ui = i % 2 == 1
                result = listing(race, ui=ui)
                raw = json.dumps(result)
                assert outside_file.name not in raw and outside_child.name not in raw and "synthetic outside" not in raw
                if safe_negative(result):
                    counts["denied"] += 1
                else:
                    assert any(entries(result, "[FILE] " + p.name) for p in (direct, nested)), result
                    assert (result.get("structuredContent") == ui_meta(race) if ui
                            else "structuredContent" not in result), result
                    counts["authorized"] += 1
        finally:
            stop.set()
            worker.join(5)
        check("bounded concurrent alias retarget completed without outside name/data",
              not worker.is_alive() and not writer_errors and counts["swaps"] > 1
              and counts["denied"] + counts["authorized"] == 24)
        print("OBSERVED native concurrent retarget", counts, flush=True)
        retarget(race, direct.name)
        check("race restored alias remains exact", entries(listing(race), "[FILE] message.txt"))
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
