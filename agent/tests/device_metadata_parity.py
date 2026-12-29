"""Real MCP device metadata, recorded audit facts, and configuration parity."""
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = ROOT / "target/debug"
owner = secrets.token_urlsafe(32)
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
seq = 0
session = None
protocol = "2025-11-25"
procs = []
logs = []


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def req(path, body=None, token=owner, mcp=False):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if mcp:
        headers["Accept"] = "application/json, text/event-stream"
        if session:
            headers["Mcp-Session-Id"] = session
        if body.get("method") != "initialize":
            headers["MCP-Protocol-Version"] = protocol
    request = urllib.request.Request(base + path, headers=headers,
        data=None if body is None else json.dumps(body).encode())
    try:
        response = HTTP.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        response = e
    with response:
        raw = response.read().decode()
        if raw.startswith(("event:", "data:")):
            values = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
            parsed = next((v for v in reversed(values) if "result" in v or "error" in v), {})
        else:
            try:
                parsed = json.loads(raw) if raw else {}
            except ValueError:
                parsed = {"text": raw}
        return response.status, parsed, response.headers


def rpc(method, params):
    global seq, session, protocol
    seq += 1
    st, b, h = req("/mcp", {"jsonrpc":"2.0","id":seq,"method":method,"params":params}, mcp=True)
    assert st == 200 and "result" in b, (st,b)
    if h.get("Mcp-Session-Id"):
        session = h["Mcp-Session-Id"]
    if method == "initialize":
        protocol = b["result"]["protocolVersion"]
    return b["result"]


def poll(fn):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        val = fn()
        if val:
            return val
        time.sleep(.05)
    raise AssertionError("synthetic fixture did not reach expected state")


def call(name, args=None):
    result = rpc("tools/call", {"name":name,"arguments":args or {}})
    call_id = result.get("structuredContent", {}).get("call_id")
    return poll(lambda: rpc("tools/call", {"name":"get_tool_result","arguments":{"call_id":call_id}}).get("structuredContent", {}).get("result")) if call_id else result


def launch(binary, args, marker, env=None):
    path = lab / ("proc-" + str(len(procs)) + ".log")
    f = path.open("w")
    p = subprocess.Popen([str(binary), *map(str,args)], stdout=f, stderr=subprocess.STDOUT,
                         env={**os.environ, **(env or {})})
    procs.append(p)
    logs.append(f)
    def ready():
        out=path.read_text()
        assert p.poll() is None,out
        return out if marker in out else None
    return p,poll(ready)


def initialize():
    global session
    session = None
    rpc("initialize", {"protocolVersion":protocol,"capabilities":{},
                       "clientInfo":{"name":"metadata-fixture","version":"1"}})
    req("/mcp", {"jsonrpc":"2.0","method":"notifications/initialized"}, mcp=True)


def listed():
    return json.loads(call("list_devices")["content"][0]["text"])


def launch_server():
    global base
    p,out=launch(BIN/"server",["127.0.0.1:0",lab/"relay.db"],"isolated preview",
                 {"AIC_TEST_OWNER_TOKEN":owner})
    base="http://"+re.search(r"127\.0\.0\.1:\d+",out).group(0)
    initialize()
    return p


with tempfile.TemporaryDirectory(prefix="aic-device-metadata-") as td:
    lab=pathlib.Path(td)
    files=lab/"allowed"
    files.mkdir()
    try:
        server=launch_server()
        check("existing MCP JSON array stays empty",listed()==[])
        check("REST dashboard remains empty",req("/devices")[1]==[])
        _,out=launch(BIN/"agent",[base,files,"metadata-fixture","--state-dir",lab/"agent-state"],"Pairing code:")
        agent=procs[-1]
        code=re.search(r"Pairing code: ([A-Z0-9]+)",out).group(1)
        assert req("/device/approve",{"user_code":code})[0]==200
        device=poll(lambda:next((d["id"] for d in req("/devices")[1] if d["status"]=="online"),None))
        # The current agent actually reports its compiled OS platform in an
        # authenticated ready connection, even in an unstamped debug build.
        # Old clients without the header are covered by the raw WS regression
        # authenticated_device_platform_retains_only_valid_ready_claims.
        actual_platform={"linux":"linux","win32":"windows"}[sys.platform]
        expected_online={"id":device,"device_name":"metadata-fixture","status":"online","platform":actual_platform}
        dashboard=req("/devices")[1][0]
        check("REST legacy fields and actual reported platform only",dashboard==expected_online)
        row=listed()[0]
        check("MCP legacy identity/status and actual platform unchanged",all(row[k]==v for k,v in expected_online.items()))
        audit=req("/audit")[1]
        event=next(e for e in reversed(audit) if e["device"]==device and e["event"]=="agent_connection")
        check("actual retained online connection observation",row["last_connection_event"]=="online" and row["last_connection_event_at_unix_seconds"]==event["time"])
        check("no fabricated last-seen heartbeat or app version",row["app_version"] is None and "last_seen" not in row)
        check("metadata contains no bearer or private device token",owner not in json.dumps(row) and "token" not in json.dumps(row))
        request={"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}
        for token in (None,secrets.token_urlsafe(32)):
            st,b,_=req("/mcp",request,token=token,mcp=True)
            check("list metadata still requires owner",st==401 and device not in json.dumps(b))
        cfg=call("get_config",{"deviceId":device})["structuredContent"]["config"]
        expected=re.search(r'^version = "([^"]+)"', (ROOT/"Cargo.toml").read_text(),re.M).group(1)
        check("device reports its actual compiled package version",cfg["version"]==expected)
        check("config does not invent current client/history or Node identity",cfg["currentClient"] is None and "clientHistory" not in cfg and "clientId" not in cfg and "nodeInfo" not in cfg["systemInfo"])
        check("version is not remotely mutable",call("set_config_value",{"deviceId":device,"key":"version","value":"999"}).get("isError"))
        check("configuration policies not remotely mutable",call("set_config_value",{"deviceId":device,"key":"allowedDirectories","value":[]}).get("isError"))
        check("config continues to report true authorized scope",call("get_config",{"deviceId":device})["structuredContent"]["config"]["allowedDirectories"]==[str(files)])
        agent.terminate()
        agent.wait(timeout=5)
        offline=poll(lambda:next((d for d in listed() if d["status"]=="offline" and d["last_connection_event"]=="offline"),None))
        audit=req("/audit")[1]
        last=next(e for e in reversed(audit) if e["device"]==device and e["event"]=="agent_connection")
        check("offline observation is exact actual audit timestamp",offline["last_connection_event_at_unix_seconds"]==last["time"] and last["outcome"]=="offline")
        expected_offline={**expected_online,"status":"offline","last_connection_event_at_unix_seconds":last["time"]}
        check("REST legacy fields, actual platform and observed connection time survive offline",req("/devices")[1]==[expected_offline])
        check("MCP retains platform from authenticated agent after offline",offline["platform"]==actual_platform)
        server.terminate()
        server.wait(timeout=5)
        server=launch_server()
        check("retained offline connection observation restored from durable audit",listed()==[offline])
        check("REST retained platform and connection time restored from durable metadata",req("/devices")[1]==[expected_offline])
        assert req("/device/revoke",{"device_id":device})[0]==200
        check("revoked device metadata excluded from both surfaces",listed()==[] and req("/devices")[1]==[])
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=5)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
