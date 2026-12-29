"""Actual original and Rust prompt/echo interaction results via MCP.
Synthetic localhost relay and device only, approved exact command fixtures."""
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


fixture_file = pathlib.Path(__file__).with_name("fixtures") / "terminal_prompt_mcp_cases.json"
cases = json.loads(fixture_file.read_text())
assert len(sys.argv) <= 2, "usage: python3 tests/terminal_prompt_parity.py [compiled frozen upstream]"
def normalized(result):
    text = result["content"][0]["text"]
    text = re.sub(r"(PID|process|Process|session) \d+", r"\1 N", text)
    text = re.sub(r"runtime: \d+\.\d+s", "runtime: Xs", text)
    structured = result.get("structuredContent")
    if structured is not None:
        structured = {k:v for k,v in structured.items() if k != "pid"}
    return text,structured

with tempfile.TemporaryDirectory(prefix="aic-terminal-prompt-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    prefix = lab / "installed"
    installed = prefix / "agent"
    try:
        golden = json.loads((fixture_file.parent / "upstream_terminal_prompt_mcp_expected.json").read_text())
        assert golden["upstream"] == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4"
        expected = golden["results"]
        if len(sys.argv) == 2:
            reference_path = lab / "original.json"
            original = subprocess.run(["node", str(pathlib.Path(__file__).with_name("upstream_terminal_prompt_mcp_reference.mjs")),
                                       str(pathlib.Path(sys.argv[1]).resolve()), str(reference_path), str(fixture_file)],
                                      capture_output=True, text=True, timeout=45)
            assert original.returncode == 0, original.stderr
            current = {row["id"]:{k:list(normalized(row[k])) for k in ("start","interact","read","terminate")}
                       for row in json.loads(reference_path.read_text())}
            assert current == expected, (current,expected)
            check("actual pinned original reproduces golden MCP fixture responses",True)
        server, server_log = start(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                   "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
        addr = re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        base = "http://" + addr
        install_args = ["install", "--prefix", prefix, "--sha256", sha(BIN / "agent"),
                        "--relay", base, "--root", root, "--name", "prompt-fixture"]
        for row in cases:
            install_args += ["--allow-command", row["command"]]
        r = run(BIN / "agent", *install_args)
        assert r.returncode == 0, r.stderr
        agent, out = start(installed, ["remote"], "Pairing code:")
        code = re.search(r"Pairing code: ([A-Z0-9]+)", out).group(1)
        assert req("/device/approve", {"user_code":code})[0] == 200
        device = poll(lambda:next((d["id"] for d in req("/devices")[1]
                                   if d["device_name"] == "prompt-fixture" and d["status"] == "online"), None))
        rpc("initialize", {"protocolVersion":protocol, "capabilities":{},
                           "clientInfo":{"name":"terminal-prompt-fixture","version":"1"}})
        req("/mcp", {"jsonrpc":"2.0","method":"notifications/initialized"}, mcp=True)
        for row in cases:
            began=call("start_process", {"deviceId":device, "command":row["command"],"shell":"/bin/sh",
                                        "timeout_ms":row["startTimeout"]})
            assert not began.get("isError"), began
            pid=began["structuredContent"]["pid"]
            args={"deviceId":device,"pid":pid}
            interacted=call("interact_with_process",{**args,"input":row["input"],"timeout_ms":row["interactTimeout"]})
            read=call("read_process_output",{**args,"offset":0,"length":20,"timeout_ms":0})
            terminated=call("force_terminate",args)
            for key,actual in [("start",began),("interact",interacted),("read",read),("terminate",terminated)]:
                assert list(normalized(actual))==expected[row["id"]][key], (row["id"],key,actual,expected[row["id"]][key])
                check(f'{row["id"]}: exact original {key} through MCP',True)
            check(f'{row["id"]}: raw transcript still includes input/response',row["input"] in read["content"][0]["text"])
        check("unowned PID raw read is refused",call("read_process_output",{"deviceId":device,"pid":1,"timeout_ms":0}).get("isError"))
        check("unowned PID interaction is refused",call("interact_with_process",{"deviceId":device,"pid":1,"input":"synthetic","wait_for_prompt":False}).get("isError"))
        check("unapproved command still refused",call("start_process",{"deviceId":device,"command":"printf unexpected","shell":"/bin/sh"}).get("isError"))
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in reversed(procs):
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:
            f.close()
