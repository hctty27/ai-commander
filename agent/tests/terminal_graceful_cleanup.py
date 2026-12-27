"""Owned terminal graceful termination comparison, actual MCP only."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import sys
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request

BIN = pathlib.Path(__file__).resolve().parents[1] / "target/debug"
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
owner = secrets.token_urlsafe(32)
session = None
protocol = "2025-11-25"
seq = 0
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def poll(fn, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = fn()
        if result:
            return result
        time.sleep(.05)
    raise AssertionError("expected fixture state did not appear")


def req(path, body=None, auth=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if auth:
        headers["Authorization"] = "Bearer " + auth
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(
        base + path,
        data=None if body is None else json.dumps(body).encode(),
        headers=headers,
    )
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
    assert st == 200 and "result" in b, (st, b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def result_for(call_id):
    r = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
    return r.get("structuredContent", {}).get("result")


def call(name, args):
    r = rpc("tools/call", {"name": name, "arguments": args})
    call_id = r.get("structuredContent", {}).get("call_id")
    return poll(lambda: result_for(call_id)) if call_id and name != "get_tool_result" else r


def start(exe, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(exe), *map(str, args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    logs.append(f)
    procs.append(p)

    def ready():
        out = path.read_text()
        assert p.poll() is None, out
        return out if marker in out else None

    return p, poll(ready)


def run(exe, *args):
    return subprocess.run([str(exe), *map(str, args)], capture_output=True, text=True, timeout=90)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()



fixtures = json.loads((pathlib.Path(__file__).with_name("fixtures") / "terminal_graceful_cleanup.json").read_text())
baseline = "--baseline" in sys.argv
with tempfile.TemporaryDirectory(prefix="aic-graceful-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    prefix = lab / "installed"
    installed = prefix / "agent"
    try:
        server, server_log = start(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                   "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
        addr = re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        base = "http://" + addr
        install_args = ["install", "--prefix", prefix, "--sha256", sha(BIN / "agent"),
                        "--relay", base, "--root", root, "--name", "grace-fixture"]
        for cmd in fixtures.values():
            install_args += ["--allow-command", cmd]
        r = run(BIN / "agent", *install_args)
        assert r.returncode == 0, r.stderr
        agent, out = start(installed, ["remote"], "Pairing code:")
        code = re.search(r"Pairing code: ([A-Z0-9]+)", out).group(1)
        assert req("/device/approve", {"user_code":code})[0] == 200
        device = poll(lambda:next((d["id"] for d in req("/devices")[1]
                                   if d["device_name"] == "grace-fixture" and d["status"] == "online"), None))
        rpc("initialize", {"protocolVersion":protocol,"capabilities":{},
                           "clientInfo":{"name":"terminal-grace-fixture","version":"1"}})
        req("/mcp", {"jsonrpc":"2.0","method":"notifications/initialized"}, mcp=True)
        def launch(key):
            r = call("start_process", {"deviceId":device,"command":fixtures[key],"shell":"/bin/sh","timeout_ms":100})
            assert not r.get("isError"), r
            return {"deviceId":device,"pid":r["structuredContent"]["pid"]}
        def terminate(args):
            begin = time.monotonic()
            r = call("force_terminate", args)
            return r, time.monotonic()-begin
        def ok_termination(result):
            return not result.get("isError") and "Successfully initiated termination" in result["content"][0]["text"]
        def wait_ready(path):
            poll(lambda:(root/path).exists(),5)
        args = launch("graceful")
        wait_ready("graceful.ready")
        ended, elapsed = terminate(args)
        check("owned graceful root reports termination",ok_termination(ended))
        marker = root/"graceful.done"
        if baseline:
            # Wait longer than the fixture's .35s cleanup, to prove it was
            # killed rather than merely acknowledged too early.
            time.sleep(.65)
            check("baseline loses graceful cleanup even after handler deadline",not marker.exists())
            print("BASELINE graceful cleanup marker:",marker.exists(),"termination seconds:",round(elapsed,3),flush=True)
        else:
            check("child TERM handler completed its real cleanup",marker.read_text()=="cleaned")
            check("graceful termination stays below relay deadline",elapsed<3)
            print("Graceful child termination seconds:",round(elapsed,3),flush=True)
            args = launch("stubborn")
            wait_ready("stubborn.ready")
            poll(lambda:(root/"stubborn.heartbeat").exists(),5)
            with ThreadPoolExecutor(max_workers=3) as pool:
                a = pool.submit(terminate,args)
                time.sleep(.05)
                b = pool.submit(terminate,args)
                raw = pool.submit(call,"read_process_output",{**args,"offset":0,"length":20,"timeout_ms":0})
                first, first_time = a.result(timeout=8)
                second, second_time = b.result(timeout=8)
                read = raw.result(timeout=8)
            check("two termination calls report only one successful stop",
                  sum(ok_termination(x) for x in [first,second])==1
                  and all(not x.get("isError") for x in [first,second]))
            check("concurrent owned raw read remains available",
                  not read.get("isError"))
            check("concurrent owned stop and raw read stay bounded",first_time<3 and second_time<3)
            count = (root/"stubborn.heartbeat").stat().st_size
            time.sleep(.3)
            check("TERM-ignoring owned group stopped, no later heartbeat",
                  (root/"stubborn.heartbeat").stat().st_size==count)
            if pathlib.Path("/usr/bin/setsid").exists() or pathlib.Path("/bin/setsid").exists():
                args = launch("escaped")
                wait_ready("escaped.pid")
                poll(lambda:(root/"escaped.heartbeat").exists(),5)
                escaped_pid = int((root/"escaped.pid").read_text())
                stat = pathlib.Path(f"/proc/{escaped_pid}/stat").read_text().rsplit(")",1)[1].split()
                assert int(stat[2])==escaped_pid and escaped_pid!=args["pid"], stat
                ended, elapsed = terminate(args)
                check("owned root terminated without granting escaped group authority",ok_termination(ended))
                count = (root/"escaped.heartbeat").stat().st_size
                time.sleep(.2)
                check("separate synthetic escaped group is intentionally not signaled",
                      (root/"escaped.heartbeat").stat().st_size>count)
                # The explicitly bounded fixture exits on its own; do not target its PID.
                def escaped_exited():
                    try:
                        return pathlib.Path(f"/proc/{escaped_pid}/stat").read_text().rsplit(")",1)[1].split()[0]=="Z"
                    except FileNotFoundError:
                        return True
                poll(escaped_exited,7)
            args = launch("simple")
            ended,elapsed=terminate(args)
            check("normal owned process termination stays bounded",ok_termination(ended) and elapsed<3)
            print("Normal owned process termination seconds:",round(elapsed,3),flush=True)
            check("arbitrary PID termination still refused",call("kill_process",{"deviceId":device,"pid":1}).get("isError"))
            check("unapproved start still refused",call("start_process",{"deviceId":device,"command":"printf unapproved","shell":"/bin/sh"}).get("isError"))
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in reversed(procs):
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:
            f.close()
