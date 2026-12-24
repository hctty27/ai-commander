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


with tempfile.TemporaryDirectory(prefix="aic-terminal-review-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    counter = root / "review-count.txt"
    not_allowed = root / "not-allowed.txt"
    reviewed = "printf 'one\\n' >> review-count.txt; printf 'review proof\\n'"
    direct = "printf 'direct proof\\n'"
    outside_policy = "printf 'unexpected' > not-allowed.txt"
    prefix = lab / "installed"
    installed = prefix / "agent"
    launch = prefix / "launch.json"

    try:
        server, server_log = start(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                   "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
        addr = re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        base = "http://" + addr
        digest = sha(BIN / "agent")
        install_args = ["install", "--prefix", prefix, "--sha256", digest,
                        "--relay", base, "--root", root, "--name", "review-fixture",
                        "--allow-command", direct, "--review-command", reviewed]
        r = run(BIN / "agent", *install_args, "--allow-command", reviewed)
        check("overlapping direct and review-only policy refused before install",
              r.returncode != 0 and not prefix.exists())
        r = run(BIN / "agent", *install_args)
        check("review-only option installed without starting or pairing",
              r.returncode == 0 and not (prefix / "state/credential.json").exists())
        cfg = json.loads(launch.read_text())
        check("review-only option persisted separately from direct commands",
              cfg["review_commands"] == [reviewed] and cfg["commands"] == [direct]
              and not cfg["allow_write"])
        agent, out = start(installed, ["remote"], "Pairing code:")
        code = re.search(r"Pairing code: ([A-Z0-9]+)", out).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                                    if d["device_name"] == "review-fixture"
                                    and d["status"] == "online"), None))
        rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                           "clientInfo": {"name": "terminal-review-fixture", "version": "1"}})
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        args = {"deviceId": device, "command": reviewed, "timeout_ms": 1000, "shell": "/bin/sh"}
        direct_result = call("start_process", {**args, "command": direct})
        check("preapproved direct command still executes without review",
              "direct proof" in direct_result["content"][0]["text"] and not counter.exists())
        invalid = call("start_process", {**args, "shell": "unsupported-shell"})
        check("unsupported execution settings fail before offering review",
              invalid.get("isError") and not invalid.get("structuredContent", {}).get("review_required")
              and not counter.exists())
        denied = call("start_process", args)
        check("review-only command refuses ordinary execution and explains review",
              denied.get("isError") and denied["structuredContent"]["review_required"] is True
              and not counter.exists())
        st, forged_response, _ = req("/mcp", {
            "jsonrpc": "2.0", "id": 98765, "method": "tools/call",
            "params": {"name": "start_process", "arguments": {**args, "review_once": True}}
        }, mcp=True)
        check("caller-supplied provenance cannot grant review-only command",
              (st != 200 or "error" in forged_response
               or forged_response.get("result", {}).get("isError")) and not counter.exists())
        denied_setting = call("set_config_value", {
            "deviceId": device, "key": "review_commands", "value": [outside_policy],
        })
        check("MCP config cannot alter terminal review policy", denied_setting.get("isError"))

        rid = prepare(args, denied["content"][0]["text"])
        pending = next(r for r in req("/review/pending")[1] if r["review_id"] == rid)
        expected_args = {k: v for k, v in args.items() if k != "deviceId"}
        check("review displays exact terminal args and device without execution",
              pending["arguments"] == expected_args and pending["device_id"] == device
              and not counter.exists()
              and call("get_tool_result", {"call_id":rid}).get("isError"))
        decision = {"review_id": rid, "run": True}
        device_token = json.loads((prefix / "state/credential.json").read_text())["device_token"]
        check("unauthenticated and device credentials cannot approve owner review",
              req("/review/decision", decision, auth=None)[0] == 401
              and req("/review/decision", decision, auth=device_token)[0] == 401
              and not counter.exists())
        st, _, _ = req("/review/decision", {
            **decision, "arguments": {**args, "command": outside_policy}
        })
        check("owner decision dispatches stored exact arguments", st == 200)
        completed = poll(lambda: result_for(rid))
        check("approved review executes once and reports outcome via exact review call ID",
              not completed.get("isError") and "review proof" in completed["content"][0]["text"]
              and counter.read_text() == "one\n" and not not_allowed.exists())
        check("replay rejected; no lasting command approval",
              req("/review/decision", decision)[0] == 404
              and call("start_process", args).get("isError")
              and counter.read_text() == "one\n")

        cancel_id = prepare(args, "Command requires approval")
        check("cancel consumes review without dispatching",
              req("/review/decision", {"review_id": cancel_id, "run": False})[0] == 200
              and req("/review/decision", {"review_id": cancel_id, "run": True})[0] == 404
              and counter.read_text() == "one\n")
        bad_id = prepare({**args, "command": outside_policy}, "Command blocked")
        assert req("/review/decision", {"review_id":bad_id,"run":True})[0] == 200
        check("approval does not bypass absent device-local authorization",
              poll(lambda: result_for(bad_id)).get("isError") and not not_allowed.exists())

        stale_id = prepare(args, "Command requires approval")
        agent.terminate()
        agent.wait(timeout=15)
        poll(lambda: not target_online(device))
        # Actual upgrade of a verified separately identified fixture binary,
        # preserving credentials and the exact device-local launch policy.
        new_artifact = lab / "new-agent"
        shutil.copyfile(BIN / "agent", new_artifact)
        new_artifact.chmod(0o700)
        with new_artifact.open("ab") as f:
            f.write(b"synthetic terminal review upgrade identity")
        new_digest = sha(new_artifact)
        r = run(new_artifact, "upgrade", "--prefix", prefix, "--sha256", new_digest)
        check("verified upgrade preserves both exact terminal policy lists",
              r.returncode == 0 and json.loads(launch.read_text()) == {**cfg, "sha256": new_digest})
        agent, out = start(installed, ["remote"], "Device ready")
        poll(lambda: target_online(device))
        check("reconnect cannot approve stale terminal review",
              all(r["review_id"] != stale_id for r in req("/review/pending")[1])
              and req("/review/decision", {"review_id": stale_id, "run": True})[0] == 409
              and counter.read_text() == "one\n")
        check("upgraded device still requires review for each launch",
              "Pairing code:" not in out and call("start_process", args)["structuredContent"]["review_required"])
        new_id = prepare(args, "Command requires approval")
        assert req("/review/decision", {"review_id":new_id,"run":True})[0] == 200
        check("fresh separate approval works after reconnect and upgrade",
              "review proof" in poll(lambda: result_for(new_id))["content"][0]["text"]
              and counter.read_text() == "one\none\n")
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
        for log in logs:
            log.close()
