"""Remote owner-approved terminal review through a real relay + installed device.
Synthetic fixtures only; no external service or production credentials."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import subprocess
import tempfile
import time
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


def target_online(device):
    st, body, _ = req("/devices")
    return st == 200 and any(d["id"] == device and d["status"] == "online" for d in body)


def prepare(args, error):
    r = call("review_device_call", {
        "tool_name": "start_process", "arguments": args,
        "client_error": error, "summary": "Run exact synthetic approved command",
    })
    assert not r.get("isError") and r["structuredContent"]["status"] == "awaiting_user", r
    return r["structuredContent"]["review_id"]



# A diagnostic baseline can advertise timeout as required while accepting omission.
# Candidate must advertise optional, with the existing default and policy unchanged.
baseline = "--baseline" in __import__("sys").argv
with tempfile.TemporaryDirectory(prefix="aic-terminal-default-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    prefix = lab / "installed"
    direct = "sleep 0.15; printf 'optional timeout fixture\\n'"
    delayed = "sleep 1.4; printf 'late timeout fixture\\n'"
    reviewed = "printf 'review fixture\\n' >> marker.txt"
    blocked = "printf 'blocked fixture\\n' > blocked.txt"
    installed = prefix / "agent"
    try:
        server, server_log = start(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                   "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        r = run(BIN/"agent", "install", "--prefix", prefix, "--sha256", sha(BIN/"agent"),
                "--relay", base, "--root", root, "--name", "timeout-fixture",
                "--allow-command", direct, "--allow-command", delayed, "--review-command", reviewed)
        assert r.returncode == 0, r.stderr
        agent, out = start(installed, ["remote"], "Pairing code:")
        code = re.search(r"Pairing code: ([A-Z0-9]+)", out).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                                    if d["device_name"] == "timeout-fixture"
                                    and d["status"] == "online"), None))
        rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                           "clientInfo": {"name": "terminal-default-fixture", "version": "1"}})
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        declarations = {t["name"]: t for t in rpc("tools/list", {})["tools"]}
        start_schema = declarations["start_process"]["inputSchema"]
        review_schema = declarations["review_device_call"]["inputSchema"]
        print("SCHEMA start_process:", json.dumps(start_schema, sort_keys=True))
        print("SCHEMA review_device_call:", json.dumps(review_schema, sort_keys=True))
        check("command remains required; timeout required only on old advertised schema",
              set(start_schema["required"]) == ({"command","timeout_ms"} if baseline else {"command"})
              and start_schema["properties"]["timeout_ms"]["minimum"] == 0)
        check("review still requires original client_error and exact arguments",
              {"tool_name","arguments","summary","client_error"} == set(review_schema["required"]))
        args = {"deviceId":device,"command":direct,"shell":"/bin/sh","verbose_timing":True}
        for timeout in ({}, {"timeout_ms":1000}):
            result = call("start_process", {**args, **timeout})
            print("SHORT", timeout, result["structuredContent"], result["content"][0]["text"])
            check("short synthetic direct command finishes (" + str(timeout) + ")",
                  result["structuredContent"]["status"] == "finished"
                  and "optional timeout fixture" in result["content"][0]["text"]
                  and "process_exit" in result["content"][0]["text"])
        # The unchanged 1000ms default gives a running session for a 1.4-second
        # command, just like explicit 1000ms; 2000 waits to completion.
        for timeout in ({}, {"timeout_ms":1000}, {"timeout_ms":2000}):
            result = call("start_process",{**args,"command":delayed,**timeout})
            facts = result["structuredContent"]
            text = result["content"][0]["text"]
            print("DELAYED", timeout, facts, text)
            finished = timeout.get("timeout_ms") == 2000
            check("delayed command uses unchanged initial wait ("+str(timeout)+")",
                  facts["status"] == ("finished" if finished else "running")
                  and ("process_exit" if finished else "timeout") in text
                  and ("late timeout fixture" in text) == finished)
            if not finished:
                call("force_terminate", {"deviceId":device,"pid":facts["pid"]})
        allowed = {"deviceId":device,"command":reviewed}
        denied = call("start_process", allowed)
        check("omitting timeout still refuses ordinary review-only command",
              denied.get("isError") and denied["structuredContent"]["review_required"] is True
              and not (root/"marker.txt").exists())
        bad = call("start_process", {"deviceId":device,"command":blocked})
        check("omitting timeout still denies unapproved command",
              bad.get("isError") and not (root/"blocked.txt").exists())
        bad_review = call("review_device_call", {"tool_name":"start_process","arguments":allowed,
                    "summary":"Synthetic missing block message"})
        check("omitting client_error cannot create review",
              bad_review.get("isError") and not req("/review/pending")[1])
        rid = prepare(allowed, denied["content"][0]["text"])
        pending = next(row for row in req("/review/pending")[1] if row["review_id"]==rid)
        check("review retains omitted timeout exactly with nothing executed",
              pending["arguments"]=={"command":reviewed} and not (root/"marker.txt").exists())
        assert req("/review/decision", {"review_id":rid,"run":True})[0]==200
        approved=poll(lambda:result_for(rid))
        check("owner-approved exact omitted-timeout call executes once",
              approved["structuredContent"]["status"]=="finished"
              and (root/"marker.txt").read_text()=="review fixture\n")
        again=call("start_process", allowed)
        check("approval is not persistent and direct retry remains denied",
              again.get("isError") and (root/"marker.txt").read_text()=="review fixture\n")
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try: p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for f in logs:
            f.close()
