"""Actual frozen original + exact37 old + conservative Excel shrink candidate.

Synthetic regular files only, same physical source files across engines.
Exact prior single/history/advisory and prefix/final batch limits retained.
No wire sidecar or source mutations via MCP.
"""
import base64
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import selectors
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ["AIC_BIN"]).resolve()
OLD_BIN = pathlib.Path(os.environ["AIC_OLD_BIN"]).resolve()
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


def invoke(tool, args, original=False):
    if original:
        return orig_rpc("tools/call", {"name": tool, "arguments": args})
    r = rpc("tools/call", {"name": tool, "arguments": {"deviceId": device, **args}})
    call_id = r.get("structuredContent", {}).get("call_id")
    if call_id:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            current = rpc("tools/call", {"name": "get_tool_result", "arguments": {"call_id": call_id}})
            result = current.get("structuredContent", {}).get("result")
            if result:
                return result
            time.sleep(.05)
        raise TimeoutError("synthetic native tool timeout")
    return r


def text(result):
    return result["content"][0]["text"]


def error(result):
    return result.get("isError", False) is True


MODE = sys.argv[1]
assert MODE == "candidate"
assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated nonroot Linux required"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"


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



NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG = "http://schemas.openxmlformats.org/package/2006/relationships"
TYPES = "http://schemas.openxmlformats.org/package/2006/content-types"
STYLE = '<styleSheet xmlns="'+NS+'"><fonts count="1"><font><sz val="11"/><name val="Calibri"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'
SHEET = "xl/worksheets/sheet1.xml"
# Fixed deterministic mantissas span exact boundaries, binary64 rounding
# neighbors, significant-digit/tie candidates, and ordinary decimals.
MANTISSAS = [
    "1", "1.0000000000000001", "1.0000000000000002", "1.0000000000000003",
    "1.000000000000001", "1.000000000000002", "1.2345678901234567",
    "1.2345678901234568", "1.2345678901234569", "1.234567890123457",
    "1.4999999999999999", "1.5", "1.5000000000000001", "2.2250738585072014",
    "2.5", "3.141592653589793", "4.9406564584124654", "5.5555555555555555",
    "6.02214076", "7.500000000000001", "8.8888888888888888",
    "9.999999999999996", "9.999999999999998", "9.999999999999999",
]
# Every row has eight cells. A fixed known historical anchor row, then
# 288 varied numeric values, then thresholds and controls. Tail isolates
# only the already characterized shrink-only unsafe integers.
WIDTH = 8
values = [("n", v) for v in ["0", "-0", "1e-7", "1e-6", "-1e-6", "1e-5", "1e20", "-1e20"]]
for exp in (-6, 16, 17, 18, 19, 20):
    for m in MANTISSAS:
        for sign in ("", "-"):
            values.append(("n", f"{sign}{m}e{exp}"))
for raw in [
    "9.999999999999999e-7", "1.0000000000000001e-7", "9.999999999999998e-6",
    "1.0000000000000001e-5", "9.999999999999999e15", "1.0000000000000001e16",
    "9.999999999999999e20", "1.0000000000000001e21",
    "-9.999999999999999e-7", "-1.0000000000000001e-7", "-9.999999999999998e-6",
    "-1.0000000000000001e-5", "-9.999999999999999e15", "-1.0000000000000001e16",
    "-9.999999999999999e20", "-1.0000000000000001e21",
    "9007199254740991", "9007199254740992", "9007199254740993", "9007199254740994",
    "9007199254740995", "9007199254740996", "9007199254740997", "9007199254740998",
    "-9007199254740991", "-9007199254740992", "-9007199254740993", "-9007199254740994",
    "-9007199254740995", "-9007199254740996", "-9007199254740997", "-9007199254740998",
    "1.25", "-42.5", "0.125", "-0.0625", "1e21", "-1e21", "1e-7", "-1e-7",
]:
    values.append(("n", raw))
values += [("s", s) for s in ["1e20", "9007199254740992.0", "0.000001", "-0",
                               "1.25", "1e-6", "e+20", "literal control"]]
assert len(values) % WIDTH == 0
values += [("n", raw) for raw in ["9007199254740992", "-9007199254740992"] * 4]
assert 200 <= len(values) <= 500 and len(values) % WIDTH == 0
INPUT = [values[i:i + WIDTH] for i in range(0, len(values), WIDTH)]
HEIGHT = len(INPUT)
assert HEIGHT == 44 and len(values) == 352
MAX_BYTES = 1024 * 1024


SMALL_INPUT = [
    [("n", raw) for raw in ["0", "-0", "1e-7", "1e-6"]],
    [("n", raw) for raw in ["-1e-6", "1e-5", "1e20", "-1e20"]],
    [("n", raw) for raw in ["1e21", "-1e21", "9007199254740992", "-9007199254740992"]],
    [("n", "1.25"), ("n", "-42.5"), ("s", "1e20"), ("s", "9007199254740992")],
]
SMALL_ORIGINAL = "[[0,0,1e-7,0.000001],[-0.000001,0.00001,100000000000000000000,-100000000000000000000],[1e+21,-1e+21,9007199254740992,-9007199254740992],[1.25,-42.5,\"1e20\",\"9007199254740992\"]]"
SMALL_NATIVE = "[[0,0,1e-7,1e-6],[-1e-6,0.00001,1e+20,-1e+20],[1e+21,-1e+21,9007199254740992.0,-9007199254740992.0],[1.25,-42.5,\"1e20\",\"9007199254740992\"]]"

# Exact raw numeric JSON tokens verified in the successful real triple
# differential, not recreated by a runtime JS or Python float formatter.
CORPUS_ORIGINAL = "[[0,0,1e-7,0.000001,-0.000001,0.00001,100000000000000000000,-100000000000000000000],[0.000001,-0.000001,0.0000010000000000000002,-0.0000010000000000000002,0.0000010000000000000002,-0.0000010000000000000002,0.0000010000000000000004,-0.0000010000000000000004],[0.000001000000000000001,-0.000001000000000000001,0.000001000000000000002,-0.000001000000000000002,0.0000012345678901234567,-0.0000012345678901234567,0.0000012345678901234567,-0.0000012345678901234567],[0.000001234567890123457,-0.000001234567890123457,0.000001234567890123457,-0.000001234567890123457,0.0000014999999999999998,-0.0000014999999999999998,0.0000015,-0.0000015],[0.0000015,-0.0000015,0.0000022250738585072016,-0.0000022250738585072016,0.0000025,-0.0000025,0.000003141592653589793,-0.000003141592653589793],[0.0000049406564584124654,-0.0000049406564584124654,0.000005555555555555556,-0.000005555555555555556,0.00000602214076,-0.00000602214076,0.000007500000000000001,-0.000007500000000000001],[0.000008888888888888888,-0.000008888888888888888,0.000009999999999999996,-0.000009999999999999996,0.000009999999999999997,-0.000009999999999999997,0.000009999999999999999,-0.000009999999999999999],[10000000000000000,-10000000000000000,10000000000000000,-10000000000000000,10000000000000002,-10000000000000002,10000000000000004,-10000000000000004],[10000000000000010,-10000000000000010,10000000000000020,-10000000000000020,12345678901234568,-12345678901234568,12345678901234568,-12345678901234568],[12345678901234568,-12345678901234568,12345678901234570,-12345678901234570,15000000000000000,-15000000000000000,15000000000000000,-15000000000000000],[15000000000000000,-15000000000000000,22250738585072016,-22250738585072016,25000000000000000,-25000000000000000,31415926535897930,-31415926535897930],[49406564584124660,-49406564584124660,55555555555555550,-55555555555555550,60221407600000000,-60221407600000000,75000000000000020,-75000000000000020],[88888888888888900,-88888888888888900,99999999999999970,-99999999999999970,99999999999999980,-99999999999999980,99999999999999980,-99999999999999980],[100000000000000000,-100000000000000000,100000000000000020,-100000000000000020,100000000000000020,-100000000000000020,100000000000000030,-100000000000000030],[100000000000000100,-100000000000000100,100000000000000200,-100000000000000200,123456789012345660,-123456789012345660,123456789012345680,-123456789012345680],[123456789012345700,-123456789012345700,123456789012345700,-123456789012345700,150000000000000000,-150000000000000000,150000000000000000,-150000000000000000],[150000000000000000,-150000000000000000,222507385850720130,-222507385850720130,250000000000000000,-250000000000000000,314159265358979300,-314159265358979300],[494065645841246500,-494065645841246500,555555555555555500,-555555555555555500,602214076000000000,-602214076000000000,750000000000000100,-750000000000000100],[888888888888888800,-888888888888888800,999999999999999600,-999999999999999600,999999999999999700,-999999999999999700,999999999999999900,-999999999999999900],[1000000000000000000,-1000000000000000000,1000000000000000100,-1000000000000000100,1000000000000000300,-1000000000000000300,1000000000000000300,-1000000000000000300],[1000000000000001000,-1000000000000001000,1000000000000002000,-1000000000000002000,1234567890123456800,-1234567890123456800,1234567890123456800,-1234567890123456800],[1234567890123457000,-1234567890123457000,1234567890123457000,-1234567890123457000,1500000000000000000,-1500000000000000000,1500000000000000000,-1500000000000000000],[1500000000000000000,-1500000000000000000,2225073858507201300,-2225073858507201300,2500000000000000000,-2500000000000000000,3141592653589793000,-3141592653589793000],[4940656458412465000,-4940656458412465000,5555555555555555000,-5555555555555555000,6022140760000000000,-6022140760000000000,7500000000000001000,-7500000000000001000],[8888888888888888000,-8888888888888888000,9999999999999996000,-9999999999999996000,9999999999999998000,-9999999999999998000,10000000000000000000,-10000000000000000000],[10000000000000000000,-10000000000000000000,10000000000000000000,-10000000000000000000,10000000000000002000,-10000000000000002000,10000000000000002000,-10000000000000002000],[10000000000000010000,-10000000000000010000,10000000000000020000,-10000000000000020000,12345678901234567000,-12345678901234567000,12345678901234567000,-12345678901234567000],[12345678901234570000,-12345678901234570000,12345678901234570000,-12345678901234570000,15000000000000000000,-15000000000000000000,15000000000000000000,-15000000000000000000],[15000000000000000000,-15000000000000000000,22250738585072013000,-22250738585072013000,25000000000000000000,-25000000000000000000,31415926535897930000,-31415926535897930000],[49406564584124650000,-49406564584124650000,55555555555555560000,-55555555555555560000,60221407600000000000,-60221407600000000000,75000000000000020000,-75000000000000020000],[88888888888888890000,-88888888888888890000,99999999999999970000,-99999999999999970000,99999999999999980000,-99999999999999980000,99999999999999980000,-99999999999999980000],[100000000000000000000,-100000000000000000000,100000000000000020000,-100000000000000020000,100000000000000020000,-100000000000000020000,100000000000000030000,-100000000000000030000],[100000000000000100000,-100000000000000100000,100000000000000200000,-100000000000000200000,123456789012345670000,-123456789012345670000,123456789012345680000,-123456789012345680000],[123456789012345680000,-123456789012345680000,123456789012345700000,-123456789012345700000,150000000000000000000,-150000000000000000000,150000000000000000000,-150000000000000000000],[150000000000000000000,-150000000000000000000,222507385850720120000,-222507385850720120000,250000000000000000000,-250000000000000000000,314159265358979300000,-314159265358979300000],[494065645841246500000,-494065645841246500000,555555555555555540000,-555555555555555540000,602214076000000000000,-602214076000000000000,750000000000000100000,-750000000000000100000],[888888888888888900000,-888888888888888900000,999999999999999600000,-999999999999999600000,999999999999999700000,-999999999999999700000,999999999999999900000,-999999999999999900000],[0.000001,1.0000000000000001e-7,0.000009999999999999997,0.00001,10000000000000000,10000000000000000,999999999999999900000,1.0000000000000001e+21],[-0.000001,-1.0000000000000001e-7,-0.000009999999999999997,-0.00001,-10000000000000000,-10000000000000000,-999999999999999900000,-1.0000000000000001e+21],[9007199254740991,9007199254740992,9007199254740992,9007199254740994,9007199254740996,9007199254740996,9007199254740996,9007199254740998],[-9007199254740991,-9007199254740992,-9007199254740992,-9007199254740994,-9007199254740996,-9007199254740996,-9007199254740996,-9007199254740998],[1.25,-42.5,0.125,-0.0625,1e+21,-1e+21,1e-7,-1e-7],[\"1e20\",\"9007199254740992.0\",\"0.000001\",\"-0\",\"1.25\",\"1e-6\",\"e+20\",\"literal control\"],[9007199254740992,-9007199254740992,9007199254740992,-9007199254740992,9007199254740992,-9007199254740992,9007199254740992,-9007199254740992]]"
CORPUS_OLD = "[[0,0,1e-7,1e-6,-1e-6,0.00001,1e+20,-1e+20],[1e-6,-1e-6,1.0000000000000002e-6,-1.0000000000000002e-6,1.0000000000000002e-6,-1.0000000000000002e-6,1.0000000000000004e-6,-1.0000000000000004e-6],[1.000000000000001e-6,-1.000000000000001e-6,1.000000000000002e-6,-1.000000000000002e-6,1.2345678901234567e-6,-1.2345678901234567e-6,1.2345678901234567e-6,-1.2345678901234567e-6],[1.234567890123457e-6,-1.234567890123457e-6,1.234567890123457e-6,-1.234567890123457e-6,1.4999999999999998e-6,-1.4999999999999998e-6,1.5e-6,-1.5e-6],[1.5e-6,-1.5e-6,2.2250738585072016e-6,-2.2250738585072016e-6,2.5e-6,-2.5e-6,3.141592653589793e-6,-3.141592653589793e-6],[4.9406564584124654e-6,-4.9406564584124654e-6,5.555555555555556e-6,-5.555555555555556e-6,6.02214076e-6,-6.02214076e-6,7.500000000000001e-6,-7.500000000000001e-6],[8.888888888888888e-6,-8.888888888888888e-6,9.999999999999996e-6,-9.999999999999996e-6,9.999999999999997e-6,-9.999999999999997e-6,9.999999999999999e-6,-9.999999999999999e-6],[1e+16,-1e+16,1e+16,-1e+16,1.0000000000000002e+16,-1.0000000000000002e+16,1.0000000000000004e+16,-1.0000000000000004e+16],[1.000000000000001e+16,-1.000000000000001e+16,1.000000000000002e+16,-1.000000000000002e+16,1.2345678901234568e+16,-1.2345678901234568e+16,1.2345678901234568e+16,-1.2345678901234568e+16],[1.2345678901234568e+16,-1.2345678901234568e+16,1.234567890123457e+16,-1.234567890123457e+16,1.5e+16,-1.5e+16,1.5e+16,-1.5e+16],[1.5e+16,-1.5e+16,2.2250738585072016e+16,-2.2250738585072016e+16,2.5e+16,-2.5e+16,3.141592653589793e+16,-3.141592653589793e+16],[4.940656458412466e+16,-4.940656458412466e+16,5.555555555555555e+16,-5.555555555555555e+16,6.02214076e+16,-6.02214076e+16,7.500000000000002e+16,-7.500000000000002e+16],[8.88888888888889e+16,-8.88888888888889e+16,9.999999999999997e+16,-9.999999999999997e+16,9.999999999999998e+16,-9.999999999999998e+16,9.999999999999998e+16,-9.999999999999998e+16],[1e+17,-1e+17,1.0000000000000002e+17,-1.0000000000000002e+17,1.0000000000000002e+17,-1.0000000000000002e+17,1.0000000000000003e+17,-1.0000000000000003e+17],[1.000000000000001e+17,-1.000000000000001e+17,1.000000000000002e+17,-1.000000000000002e+17,1.2345678901234566e+17,-1.2345678901234566e+17,1.2345678901234568e+17,-1.2345678901234568e+17],[1.234567890123457e+17,-1.234567890123457e+17,1.234567890123457e+17,-1.234567890123457e+17,1.5e+17,-1.5e+17,1.5e+17,-1.5e+17],[1.5e+17,-1.5e+17,2.2250738585072013e+17,-2.2250738585072013e+17,2.5e+17,-2.5e+17,3.141592653589793e+17,-3.141592653589793e+17],[4.940656458412465e+17,-4.940656458412465e+17,5.555555555555555e+17,-5.555555555555555e+17,6.02214076e+17,-6.02214076e+17,7.500000000000001e+17,-7.500000000000001e+17],[8.888888888888888e+17,-8.888888888888888e+17,9.999999999999996e+17,-9.999999999999996e+17,9.999999999999997e+17,-9.999999999999997e+17,9.999999999999999e+17,-9.999999999999999e+17],[1e+18,-1e+18,1.0000000000000001e+18,-1.0000000000000001e+18,1.0000000000000003e+18,-1.0000000000000003e+18,1.0000000000000003e+18,-1.0000000000000003e+18],[1.000000000000001e+18,-1.000000000000001e+18,1.000000000000002e+18,-1.000000000000002e+18,1.2345678901234568e+18,-1.2345678901234568e+18,1.2345678901234568e+18,-1.2345678901234568e+18],[1.234567890123457e+18,-1.234567890123457e+18,1.234567890123457e+18,-1.234567890123457e+18,1.5e+18,-1.5e+18,1.5e+18,-1.5e+18],[1.5e+18,-1.5e+18,2.2250738585072013e+18,-2.2250738585072013e+18,2.5e+18,-2.5e+18,3.141592653589793e+18,-3.141592653589793e+18],[4.940656458412465e+18,-4.940656458412465e+18,5.555555555555555e+18,-5.555555555555555e+18,6.02214076e+18,-6.02214076e+18,7.500000000000001e+18,-7.500000000000001e+18],[8.888888888888888e+18,-8.888888888888888e+18,9.999999999999996e+18,-9.999999999999996e+18,9.999999999999998e+18,-9.999999999999998e+18,1e+19,-1e+19],[1e+19,-1e+19,1e+19,-1e+19,1.0000000000000002e+19,-1.0000000000000002e+19,1.0000000000000002e+19,-1.0000000000000002e+19],[1.000000000000001e+19,-1.000000000000001e+19,1.000000000000002e+19,-1.000000000000002e+19,1.2345678901234567e+19,-1.2345678901234567e+19,1.2345678901234567e+19,-1.2345678901234567e+19],[1.234567890123457e+19,-1.234567890123457e+19,1.234567890123457e+19,-1.234567890123457e+19,1.5e+19,-1.5e+19,1.5e+19,-1.5e+19],[1.5e+19,-1.5e+19,2.2250738585072013e+19,-2.2250738585072013e+19,2.5e+19,-2.5e+19,3.141592653589793e+19,-3.141592653589793e+19],[4.940656458412465e+19,-4.940656458412465e+19,5.555555555555556e+19,-5.555555555555556e+19,6.02214076e+19,-6.02214076e+19,7.500000000000002e+19,-7.500000000000002e+19],[8.888888888888889e+19,-8.888888888888889e+19,9.999999999999997e+19,-9.999999999999997e+19,9.999999999999998e+19,-9.999999999999998e+19,9.999999999999998e+19,-9.999999999999998e+19],[1e+20,-1e+20,1.0000000000000002e+20,-1.0000000000000002e+20,1.0000000000000002e+20,-1.0000000000000002e+20,1.0000000000000003e+20,-1.0000000000000003e+20],[1.000000000000001e+20,-1.000000000000001e+20,1.000000000000002e+20,-1.000000000000002e+20,1.2345678901234567e+20,-1.2345678901234567e+20,1.2345678901234568e+20,-1.2345678901234568e+20],[1.2345678901234568e+20,-1.2345678901234568e+20,1.234567890123457e+20,-1.234567890123457e+20,1.5e+20,-1.5e+20,1.5e+20,-1.5e+20],[1.5e+20,-1.5e+20,2.2250738585072012e+20,-2.2250738585072012e+20,2.5e+20,-2.5e+20,3.141592653589793e+20,-3.141592653589793e+20],[4.940656458412465e+20,-4.940656458412465e+20,5.5555555555555554e+20,-5.5555555555555554e+20,6.02214076e+20,-6.02214076e+20,7.500000000000001e+20,-7.500000000000001e+20],[8.888888888888889e+20,-8.888888888888889e+20,9.999999999999996e+20,-9.999999999999996e+20,9.999999999999997e+20,-9.999999999999997e+20,9.999999999999999e+20,-9.999999999999999e+20],[1e-6,1.0000000000000001e-7,9.999999999999997e-6,0.00001,1e+16,1e+16,9.999999999999999e+20,1.0000000000000001e+21],[-1e-6,-1.0000000000000001e-7,-9.999999999999997e-6,-0.00001,-1e+16,-1e+16,-9.999999999999999e+20,-1.0000000000000001e+21],[9007199254740991,9007199254740992.0,9007199254740992.0,9007199254740994.0,9007199254740996.0,9007199254740996.0,9007199254740996.0,9007199254740998.0],[-9007199254740991,-9007199254740992.0,-9007199254740992.0,-9007199254740994.0,-9007199254740996.0,-9007199254740996.0,-9007199254740996.0,-9007199254740998.0],[1.25,-42.5,0.125,-0.0625,1e+21,-1e+21,1e-7,-1e-7],[\"1e20\",\"9007199254740992.0\",\"0.000001\",\"-0\",\"1.25\",\"1e-6\",\"e+20\",\"literal control\"],[9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0]]"
CORPUS_LATE_OLD = "[[9007199254740991,9007199254740992.0,9007199254740992.0,9007199254740994.0,9007199254740996.0,9007199254740996.0,9007199254740996.0,9007199254740998.0],[-9007199254740991,-9007199254740992.0,-9007199254740992.0,-9007199254740994.0,-9007199254740996.0,-9007199254740996.0,-9007199254740996.0,-9007199254740998.0],[1.25,-42.5,0.125,-0.0625,1e+21,-1e+21,1e-7,-1e-7]]"
CORPUS_TAIL_OLD = "[[9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0,9007199254740992.0,-9007199254740992.0]]"

# Exact old/candidate date-cache and merged control raw lexical bodies.
def sheet_xml(input_rows):
    rows = []
    for r, values in enumerate(input_rows, 1):
        cells = []
        for c, (kind, value) in enumerate(values):
            ref = chr(65 + c) + str(r)
            if kind == "s":
                cells.append(f'<c r="{ref}" t="inlineStr"><is><t>{value}</t></is></c>')
            else:
                cells.append(f'<c r="{ref}"><v>{value}</v></c>')
        rows.append(f'<row r="{r}">' + ''.join(cells) + '</row>')
    return f'<worksheet xmlns="{NS}"><sheetData>' + ''.join(rows) + '</sheetData></worksheet>'


def zip_parts(path, parts):
    # All XML fixtures are ordinary self-contained documents, without external
    # relationships, embedded VBA, network resources, or live user material.
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in parts.items():
            ET.fromstring(value)
            z.writestr(name, value.encode("utf-8"))


def make_excel(path, input_rows, macro_enabled=False):
    prefix = "application/vnd.openxmlformats-officedocument.spreadsheetml."
    workbook_type = "application/vnd.ms-excel.sheet.macroEnabled.main+xml" if macro_enabled else prefix + "sheet.main+xml"
    types = f'<Types xmlns="{TYPES}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
    types += f'<Override PartName="/xl/workbook.xml" ContentType="{workbook_type}"/>'
    for name, typ in [(SHEET, "worksheet+xml"), ("xl/styles.xml", "styles+xml")]:
        types += f'<Override PartName="/{name}" ContentType="{prefix}{typ}"/>'
    # A macro-enabled package envelope only; no macros/code are embedded.
    zip_parts(path, {
        "[Content_Types].xml": types + "</Types>",
        "_rels/.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": f'<workbook xmlns="{NS}" xmlns:r="{REL}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": f'<Relationships xmlns="{PKG}"><Relationship Id="rId1" Type="{REL}/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="{REL}/styles" Target="styles.xml"/></Relationships>',
        "xl/styles.xml": STYLE,
        SHEET: sheet_xml(input_rows),
    })



def tblock(value):
    return {"type": "text", "text": value}


# Keep numeric lexemes as a distinct type. Reconstruct the entire raw
# payload and assert exact equality before comparing; numeric float parsing
# is used only to classify distinct wire representations, never for equality.
class Numeric(str):
    pass


def raw_token(value):
    if isinstance(value, Numeric):
        return str(value)
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def payload(grid):
    return "[" + ",".join("[" + ",".join(raw_token(x) for x in row) + "]" for row in grid) + "]"


def page_prefix(path, pagination=""):
    return (f"[Sheet: 'Sheet1' from {path}]{pagination}\n"
            '[To MODIFY cells: use edit_block with range param, e.g., edit_block(path, {range: "Sheet1!E5", content: [[newValue]]}). read_file accepts the same range form, or pass sheet + range separately.]\n\n')


def grid_from_result(result, path, pagination, expected_rows, width):
    assert not error(result) and len(result["content"]) == 1, result
    raw = text(result)
    prefix = page_prefix(path, pagination)
    assert raw.startswith(prefix), raw
    body = raw[len(prefix):]
    grid = json.loads(body, parse_int=Numeric, parse_float=Numeric)
    assert isinstance(grid, list) and len(grid) == expected_rows
    assert all(isinstance(row, list) and len(row) == width for row in grid)
    assert payload(grid) == body, (body, payload(grid))
    return grid, body


def compact_bytes(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def fingerprint(path):
    return (hashlib.sha256(path.read_bytes()).hexdigest(), stat.S_IMODE(path.stat().st_mode),
            path.stat().st_mtime_ns)


def info_view(result):
    assert not error(result) and len(result["content"]) == 1 and "structuredContent" not in result
    out = []
    for line in text(result).splitlines():
        if line.startswith(("created: ", "modified: ", "accessed: ")):
            key, value = line.split(": ", 1)
            stamp = json.loads(value)
            assert isinstance(stamp, str) and stamp.endswith("Z")
            datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            line = key + ": <ISO timestamp>"
        out.append(line)
    return out


def expected_info(path, inputs):
    return [f"size: {path.stat().st_size}", "created: <ISO timestamp>", "modified: <ISO timestamp>",
            "accessed: <ISO timestamp>", "isDirectory: false", "isFile: true", "permissions: 640",
            "fileType: excel", "sheets: ", f"  [0] {{ name: Sheet1, rowCount: {len(inputs)}, colCount: {len(inputs[0])} }}", "isExcelFile: true"]


def batch_content(paths, bodies):
    return [tblock("\n".join(f"{p}: application/json (text)" for p in paths)),
            *[tblock(f"\n--- {p} contents: ---\n" + page_prefix(p) + body) for p, body in zip(paths, bodies)]]


def selected(grid, lo, hi, cols):
    a, b = cols if cols else (0, len(grid[0]))
    return [row[a:b] for row in grid[lo:hi]]


def corpus_cases():
    return [
        ("full", {}, 0, HEIGHT, None, ""),
        ("anchor", {"length": 1}, 0, 1, None, f"\n[Showing rows 1-1 of {HEIGHT} total. Use offset/length to paginate.]"),
        ("mantissa-range", {"range": "Sheet1!A2:H13"}, 1, 13, None, ""),
        ("late-page", {"offset": HEIGHT-5, "length": 3}, HEIGHT-5, HEIGHT-2, None,
         f"\n[Showing rows {HEIGHT-4}-{HEIGHT-2} of {HEIGHT} total. Use offset/length to paginate.]"),
        ("shrink-tail", {"offset": -1}, HEIGHT-1, HEIGHT, None,
         f"\n[Showing rows {HEIGHT}-{HEIGHT} of {HEIGHT} total. Use offset/length to paginate.]"),
        ("literal-row", {"range": f"Sheet1!A{HEIGHT-1}:H{HEIGHT-1}"}, HEIGHT-2, HEIGHT-1, None, ""),
        ("zero-length", {"length": 0}, 0, HEIGHT, None, ""),
    ]


def small_cases():
    return [
        ("full", {}, 0, 4, None, ""),
        ("first-page", {"length": 1}, 0, 1, None, "\n[Showing rows 1-1 of 4 total. Use offset/length to paginate.]"),
        ("offset-page", {"offset": 1, "length": 2}, 1, 3, None, "\n[Showing rows 2-3 of 4 total. Use offset/length to paginate.]"),
        ("tail", {"offset": -1, "length": 1}, 3, 4, None, "\n[Showing rows 4-4 of 4 total. Use offset/length to paginate.]"),
        ("range", {"range": "Sheet1!C1:D3"}, 0, 3, (2, 4), ""),
        ("unsafe-integers", {"range": "Sheet1!C3:D3"}, 2, 3, (2, 4), ""),
        ("literal-controls", {"range": "Sheet1!C4:D4"}, 3, 4, (2, 4), ""),
        ("zero-length", {"length": 0}, 0, 4, None, ""),
        ("past-end", {"offset": 4}, 4, 4, None, "\n[No rows returned: row 5 is past the end (4 rows total). Use offset/length to paginate.]"),
    ]


def golden_grid(body):
    grid = json.loads(body, parse_int=Numeric, parse_float=Numeric)
    assert payload(grid) == body
    return grid


def expected_grid(original, old):
    # Exact captured old and original lexical bytes; no generic formatter
    # mirrored here. This deliberately keeps old output on shrink-only
    # views, as required by the current nonshrinking budget contract.
    a, b = len(payload(old).encode()), len(payload(original).encode())
    return (original if a <= b <= 500000 else old), a, b


def filler(target, raw, old_token, new_token):
    # 16 individually valid <=32000-character inline string cells, one
    # numeric cell, a single row; compressed package and individual XML
    # parts are verified below. Exact compact JSON payload target.
    empty = [Numeric(old_token)] + [""] * 16
    need = target - len(payload([empty]))
    assert 16 <= need <= 16 * 32000
    strings = []
    for i in range(16):
        # ExcelJS deliberately excludes trailing empty inline-string cells
        # from dataExtent (actual CI51835056925 omitted three at 399000).
        # Reserve one character for every remaining cell without changing
        # the exact compact payload byte target or the near500k fixtures.
        n = min(need - (15 - i), 32000)
        assert 1 <= n <= 32000
        strings.append("x" * n)
        need -= n
    assert need == 0 and all(strings)
    inp = [[("n", raw)] + [("s", x) for x in strings]]
    old = [[Numeric(old_token)] + strings]
    new = [[Numeric(new_token)] + strings]
    assert len(payload(old)) == target
    return inp, old, new


def response_equal(actual, expected, label):
    if actual != expected:
        print("DIFFERENCE", label, json.dumps({
            "actual_prefix": str(actual)[:1000], "expected_prefix": str(expected)[:1000],
            "actual_suffix": str(actual)[-200:], "expected_suffix": str(expected)[-200:],
            "actual_repr_bytes": len(repr(actual).encode()), "expected_repr_bytes": len(repr(expected).encode()),
            "actual_digest": hashlib.sha256(repr(actual).encode()).hexdigest(),
            "expected_digest": hashlib.sha256(repr(expected).encode()).hexdigest(),
        }, ensure_ascii=False), flush=True)
    check(label, actual == expected)


# Existing stage37 source gates: raw Excel <=500k; agent history output
# compact JSON <=4096; relay retained result <=1MiB; batch prefix items
# <=800000 and final content <=850000. This baseline does not change any.
def result_for(path, body, ui=False):
    value = {"content":[tblock(page_prefix(path) + body)]}
    if ui:
        value["structuredContent"] = {"fileName": path.name, "filePath": str(path), "fileType":"unsupported"}
    return value


def sized_filler_for(path, target, measure):
    # Dynamic exact encoded target using prior unsafe-integral lexical
    # form. All 16 string cells nonempty, valid <=32000 per previous proof.
    _, tiny, _ = filler(1000, "9007199254740992", "9007199254740992.0", "9007199254740992")
    raw_target = 1000 + target - measure(path, payload(tiny))
    inp, old, new = filler(raw_target, "9007199254740992", "9007199254740992.0", "9007199254740992")
    assert measure(path, payload(old)) == target
    assert len(payload(old)) - len(payload(new)) == 2
    return inp, old, new


def exact_source(path, inputs):
    make_excel(path, inputs, macro_enabled=path.suffix == ".xlsm")
    assert path.stat().st_size < MAX_BYTES
    with zipfile.ZipFile(path) as z:
        assert all(x.file_size <= MAX_BYTES for x in z.infolist())
        assert sum(x.file_size for x in z.infolist()) < 32 * MAX_BYTES
    path.chmod(0o640)
    os.utime(path, ns=(1600000000000000000, 1600000000000000000))


def control_directory(root, absolute_length, basename):
    # Real valid Linux paths, not an artificially supplied display field:
    # permitted U+0001 filename bytes, components <=255, total <=4095.
    # Choose directory components of <=240 and reserve basename.
    assert 0 < len(basename) <= 255
    remain = absolute_length - len(str(root)) - len(basename) - 1
    assert remain > 0
    segments = []
    while remain:
        if remain == 1:
            # Transfer one character from preceding segment to consume
            # the final separator+one character without an empty part.
            assert segments and len(segments[-1]) > 1
            segments[-1] = segments[-1][:-1]
            remain += 1
        n = min(240, remain - 1)
        segments.append("\x01" * n)
        remain -= n + 1
    directory = root.joinpath(*segments)
    path = directory / basename
    assert len(str(path)) == absolute_length and all(0 < len(x.encode()) <= 255 for x in path.parts[1:])
    return directory, path


def long_ui_filler(path, target):
    # Use eight <=32000 backslash string cells plus one numeric. Backslash
    # contributes 2 raw JSON bytes, 4 bytes when the JSON is nested in MCP.
    token_old, token_new = Numeric("9007199254740992.0"), Numeric("9007199254740992")
    empty = [[token_old] + [""] * 8]
    fixed = compact_bytes(result_for(path, payload(empty), True))
    needed = target - fixed
    count, extra = divmod(needed, 4)
    assert 8 <= count <= 8 * 32000 - 3
    strings = []
    for i in range(8):
        take = min(32000, count - (7-i))
        assert 1 <= take <= 32000
        strings.append("\\" * take)
        count -= take
    assert count == 0
    strings[-1] += "x" * extra
    assert all(0 < len(v) <= 32000 for v in strings)
    inp = [[("n", "9007199254740992")] + [("s", v) for v in strings]]
    old, new = [[token_old] + strings], [[token_new] + strings]
    assert len(payload(old)) <= 500000 and len(payload(new)) <= 500000
    assert compact_bytes(result_for(path, payload(old), True)) == target
    assert compact_bytes(result_for(path, payload(new), True)) == target - 2
    return inp, old, new


def warning_text(tool, ignored):
    supported = ("path, isUrl, offset, length, sheet, range, options, origin"
                 if tool == "read_file" else "paths")
    return (f"You sent parameters not supported by this tool, which were ignored: {ignored}. "
            f"Supported parameters for {tool}: {supported}.")


def response_summary(result):
    return {"isError": error(result), "encoded": compact_bytes(result),
            "content_sha256": hashlib.sha256(json.dumps(result["content"], ensure_ascii=False,
                separators=(",", ":")).encode()).hexdigest(),
            "first": text(result)[:160], "last": text(result)[-160:]}


def exact_error(message):
    return {"content":[tblock(message)],"isError":True}


report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "history": {},
          "advisory": {}, "single": {}, "batch": {}, "long_path": {}}
with tempfile.TemporaryDirectory(prefix="aic-excel-shrink-boundary-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    ordinary = {}
    sources = []
    for kind, inputs, cases, original_body, old_body in (
        ("small", SMALL_INPUT, small_cases(), SMALL_ORIGINAL, SMALL_NATIVE),
        ("corpus", INPUT, corpus_cases(), CORPUS_ORIGINAL, CORPUS_OLD),
    ):
        for ext in ("xlsx", "xlsm"):
            p = root / f"{kind}.{ext}"
            exact_source(p, inputs)
            ordinary[p] = (inputs,cases,golden_grid(original_body),golden_grid(old_body))
            sources.append(p)

    # Actual old raw payload cap before any lexical shrink. Both source
    # packages use valid nonempty <=32000-string cells and one unsafe f64.
    raw_cap={}
    for target in (500000,500001):
        p=root/f"raw-cap-{target}.xlsx"
        inp,old,new=filler(target,"9007199254740992","9007199254740992.0","9007199254740992")
        exact_source(p,inp);sources.append(p)
        raw_cap[p]=(target,old,new)

    # Actual 4096 history output boundary, LLM and UI. The prior response
    # is stage37 old; hypothetical shrink by two would cross for 4097.
    history_cases = {}
    for ui in (False, True):
        for target in (4096,4097):
            p = root / f"history-{'ui' if ui else 'llm'}-{target}.xlsx"
            inp,old,new = sized_filler_for(p,target,lambda path,body: compact_bytes(result_for(path,body,ui)))
            exact_source(p,inp)
            history_cases[p] = (ui,target,old,new)
            sources.append(p)

    # Immediate advisory warning around its exact 128KiB text threshold.
    advisory_cases = {}
    notice = warning_text("read_file","view_range")
    for target in (128*1024-len(notice),128*1024-len(notice)+1):
        p = root / f"advisory-{target}.xlsx"
        inp,old,new = sized_filler_for(p,target,lambda path,body: len((page_prefix(path)+body).encode()))
        exact_source(p,inp)
        advisory_cases[p] = (target,old,new)
        sources.append(p)

    # Construct actual valid long paths to probe old direct UI 1MiB relay
    # retention. If the filesystem rejects the intended valid path before
    # dispatch, record that earlier gate, never rewrite or relax a limit.
    long_cases = {}
    try:
        for target in (1048576,1048577):
            directory,p = control_directory(root,4090,"\x01"*180+f"{target}.xlsx")
            directory.mkdir(parents=True,exist_ok=True)
            inp,old,new = long_ui_filler(p,target)
            exact_source(p,inp)
            long_cases[p]=(target,old,new)
            sources.append(p)
    except OSError as e:
        if e.errno not in (22,36):
            raise
        report["long_path"]["creation_gate"]={"errno": e.errno,"message": str(e)[:256]}
        print("LONG_PATH_FILESYSTEM_GATE",json.dumps(report["long_path"]["creation_gate"]),flush=True)

    # Old stage37 batch item prefix exactly 800k or 800001, with a pair of
    # shrink-only workbooks. Use compact serde-equivalent actual path/text
    # strings to choose body lengths before real stage37 MCP calls.
    def batch_size(paths, grids, whole=False):
        content = batch_content(paths,[payload(g) for g in grids])
        return compact_bytes(content if whole else content[1:])

    batch_cases = []
    p_a=root/"item-a.xlsx"
    inp_a,old_a,new_a=filler(399000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (800000,800001):
        p=root/f"item-{target}.xlsx"
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content([p_a,path],[payload(old_a),body])[1:]))
        exact_source(p,inp);sources.append(p)
        batch_cases.append(("items",target,[p_a,p],[old_a,old],[new_a,new]))

    # Mixed prior stage37 already-grown workbook + shrinking workbook.
    # Prior budget must not subtract growth normalized in stage37.
    grow_path=root/"mixed-growth.xlsx"
    grow_input,grow_old,grow_stage37=filler(399000,"1e20","1e+20","100000000000000000000")
    exact_source(grow_path,grow_input);sources.append(grow_path)
    for target in (800000,800001):
        p=root/f"mixed-item-{target}.xlsx"
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content([grow_path,path],[payload(grow_stage37),body])[1:]))
        exact_source(p,inp);sources.append(p)
        batch_cases.append(("mixed-items",target,[grow_path,p],[grow_stage37,old],[grow_stage37,new]))

    # Mix ordinary non-Excel files with an already-grown and shrink-only
    # workbook; existing text, image and PDF output must remain byte exact.
    mixed_shrink=root/"small-mixed-shrink.xlsx"
    mixed_input,mixed_old,mixed_new=filler(1000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(mixed_shrink,mixed_input);sources.append(mixed_shrink)
    mixed_text=root/"mixed.txt"
    mixed_text.write_text("ordinary text control\nsecond line\n",encoding="utf-8")
    mixed_png=root/"mixed.png"
    mixed_png.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X2ioAAAAASUVORK5CYII="))
    mixed_pdf=root/"mixed.pdf"
    pdf_fixture=json.loads(pathlib.Path(__file__).with_name("pdf_page_fixture.json").read_text())
    mixed_pdf.write_bytes(base64.b64decode(pdf_fixture["main"]))
    for p in (mixed_text,mixed_png,mixed_pdf):
        p.chmod(0o640)
        os.utime(p,ns=(1600000000000000000,1600000000000000000))
        sources.append(p)
    mixed_paths=[mixed_text,next(iter(ordinary)),mixed_png,mixed_shrink,mixed_pdf]

    # Old exact final 850k: 5 repeated valid long paths + one adjustable
    # path. Summary path escapes add >50k, so old item prefix fits 800k
    # while total crosses independently. All 6 entries within max10.
    directory,p_a=control_directory(root,1700,"\x01"*100+"total-a.xlsx")
    directory.mkdir(parents=True,exist_ok=True)
    inp_a,old_a,new_a=filler(110000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (850000,850001):
        directory,p=control_directory(root,1700,"\x01"*100+f"total-{target}.xlsx")
        directory.mkdir(parents=True,exist_ok=True)
        paths=[p_a]*5+[p]
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes(batch_content(paths,[payload(old_a)]*5+[body])))
        exact_source(p,inp);sources.append(p)
        old_grids=[old_a]*5+[old]
        new_grids=[new_a]*5+[new]
        assert batch_size(paths,old_grids,True)==target
        assert batch_size(paths,old_grids)<=800000
        assert batch_size(paths,new_grids,True)==target-12
        batch_cases.append(("total",target,paths,old_grids,new_grids))

    # Independent old whole batch history threshold, with same shrink
    # source twice; actual old wrapped result 4096/4097, new -4.
    history_batch={}
    p_a=root/"hist-batch-a.xlsx"
    inp_a,old_a,new_a=filler(1000,"9007199254740992","9007199254740992.0","9007199254740992")
    exact_source(p_a,inp_a);sources.append(p_a)
    for target in (4096,4097):
        p=root/f"hist-batch-{target}.xlsx"
        paths=[p_a,p]
        inp,old,new=sized_filler_for(p,target,lambda path,body:
            compact_bytes({"content":batch_content(paths,[payload(old_a),body])}))
        exact_source(p,inp);sources.append(p)
        history_batch[target]=(paths,[old_a,old],[new_a,new])

    # Prior read-only date/cache and merged control fixtures, with same
    # physical bytes under the old and candidate engines.
    regressions={}
    date_fixture=json.loads(pathlib.Path(__file__).with_name("excel_date_fixture.json").read_text())
    for case in date_fixture:
        p=root/("date-1904.xlsx" if case["date1904"] else "date-1900.xlsx")
        p.write_bytes(base64.b64decode(case["initial"]))
        regressions[p]=[{"range":"Dates!A1:X1","length":1},{"range":"Dates!J1:P1","length":1},{"range":"Other!A1:A1"}]
        sources.append(p)
    merged=json.loads(pathlib.Path(__file__).with_name("excel_merged_reference.json").read_text())
    p=root/"merged-control.xlsx"
    p.write_bytes(base64.b64decode(merged["initial"]))
    regressions[p]=[{"range":"Sheet1!A1:E5"},{"range":"Untouched!A1:A1"}]
    sources.append(p)
    for p in regressions:
        p.chmod(0o640)
        os.utime(p,ns=(1600000000000000000,1600000000000000000))
    outside=lab/"outside.xlsx"
    outside.write_bytes(b"SYNTHETIC_SHRINK_OUTSIDE_TOKEN_MUST_NOT_BE_RETURNED")
    outside_alias=root/"outside-alias.xlsx"
    outside_alias.symlink_to(outside)
    dangling=root/"dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo=root/"fifo.xlsx"
    os.mkfifo(fifo,0o600)
    invalid=root/"invalid.xlsx"
    invalid.write_bytes(b"\0not a workbook")
    oversize=root/"oversize.xlsx"
    content=next(iter(ordinary)).read_bytes()
    oversize.write_bytes(content+bytes(MAX_BYTES+1-len(content)))
    guards=[outside,outside_alias,dangling,fifo,invalid,oversize]
    sources += [outside,invalid,oversize]
    initial={p:fingerprint(p) for p in sources}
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
    def read(path, args=None, upstream=False, ui=False):
        args = {"path": str(path), **(args or {})}
        if ui:
            args["origin"] = "ui"
        return invoke("read_file", args, original=upstream)

    def info(path, upstream=False):
        return invoke("get_file_info", {"path": str(path)}, original=upstream)

    def batch(items, upstream=False):
        return invoke("read_multiple_files", {"paths": [str(p) for p in items]}, original=upstream)


    def prior_with_delivery(tool,args):
        r=rpc("tools/call",{"name":tool,"arguments":{"deviceId":device,**args}})
        call_id=r.get("structuredContent",{}).get("call_id")
        if not call_id:
            return r,False
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            current=rpc("tools/call",{"name":"get_tool_result","arguments":{"call_id":call_id}})
            actual=current.get("structuredContent",{}).get("result")
            if actual:
                return actual,True
            time.sleep(.05)
        raise TimeoutError("native prior delivery timeout")

    def last_history(name):
        r=invoke("get_recent_tool_calls",{"toolName":name,"maxResults":1})
        assert not error(r)
        rows=json.loads(text(r))
        assert len(rows)==1 and rows[0]["tool_name"]==name
        return rows[0]

    def assert_history(name, prior_result):
        row=last_history(name)
        expected = prior_result if compact_bytes(prior_result)<=4096 else {"omitted":"history payload exceeds 4096 bytes"}
        response_equal(row["output"],expected,name+" exact prior history omission/retention")
        return {"output_omitted":row["output"]=={"omitted":"history payload exceeds 4096 bytes"},
                "success":row["success"]}

    def launch_engine(bindir, tag):
        global base, device, seq, session, protocol
        seq, session, protocol = 0, None, "2025-11-25"
        before = len(procs)
        server_log = bounded_logs(bindir / "server", ["127.0.0.1:0", lab / (tag + ".db")],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        name = "excel-numeric-" + tag
        agent_log = bounded_logs(bindir / "agent", [base, root, name, "--state-dir", lab / (tag + "-state")],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == name and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        return procs[before:]

    def stop_engine(engine):
        for process in reversed(engine):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

    def warm(path):
        expected=(f"Error: Can't read {path.name} yet: Desktop Commander is still "
                  "loading its Excel support (it starts right after launch). Try again in a few seconds.")
        deadline=time.monotonic()+30
        while True:
            result=read(path,upstream=True)
            if not error(result):
                response_equal(result["content"],[tblock(page_prefix(path)+SMALL_ORIGINAL)],"frozen original ExcelJS ready")
                return
            assert text(result)==expected,result
            assert time.monotonic()<deadline
            time.sleep(1)

    try:
        original=start(["node",pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs"),UPSTREAM],
                       env={**env,"HOME":str(home)},stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                       stderr=log("original.log"),bufsize=0)
        check("actual frozen MCP initialize",orig_rpc("initialize",init)["serverInfo"]["version"]=="0.3.9")
        orig_rpc("notifications/initialized",notification=True)
        check("actual frozen restriction to synthetic root",str(root) in text(invoke("get_config",{},original=True)))
        warm(next(iter(ordinary)))
        for p,(inputs,cases,original_grid,prior_grid) in ordinary.items():
            rec=report["ordinary"][p.name]={}
            for name,args,lo,hi,cols,pagination in cases:
                actual=read(p,args,True)
                expected=page_prefix(p,pagination)+payload(selected(original_grid,lo,hi,cols))
                response_equal(actual["content"],[tblock(expected)],p.name+" original "+name+" exact raw lexical text")
                rec[name]={"original":actual}
        for p,(ui,target,old,new) in history_cases.items():
            actual=read(p,upstream=True,ui=ui)
            expected=[tblock(page_prefix(p)+payload(new))]
            response_equal(actual["content"],expected,p.name+" original history-sized workbook exact lexical text")
        for p,(target,old,new) in advisory_cases.items():
            actual=read(p,upstream=True)
            response_equal(actual["content"],[tblock(page_prefix(p)+payload(new))],p.name+" original advisory-sized known args exact")
        check("actual frozen source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))

        # Exact native stage37, then candidate on the same physical files.
        old_engine=launch_engine(OLD_BIN,"old37")

        for p,(inputs,cases,original_grid,prior_grid) in ordinary.items():
            rec=report["ordinary"][p.name]
            for name,args,lo,hi,cols,pagination in cases:
                old=selected(prior_grid,lo,hi,cols)
                desired=selected(original_grid,lo,hi,cols)
                expected,a,b=expected_grid(desired,old)
                actual=read(p,args)
                response_equal(actual["content"],[tblock(page_prefix(p,pagination)+payload(expected))],
                               p.name+" stage37 "+name+" exact prior wire")
                rec[name]["native"]=actual
                rec[name]["sizes"]={"raw_old":a,"raw_original":b,"raw_current":len(payload(expected))}
                if name in ("unsafe-integers","late-page","shrink-tail"):
                    check(p.name+" "+name+" actual shrink residual not yet original",
                          b<a and actual["content"]!=rec[name]["original"]["content"])
        report["raw_cap"]={}
        for p,(target,old,new) in raw_cap.items():
            actual=read(p)
            assert len(payload(old))==target and len(payload(new))==target-2
            if target<=500000:
                response_equal(actual,result_for(p,payload(old)),p.name+" exact old raw500k accepted")
            else:
                response_equal(actual,exact_error("Excel read response exceeds preview limit"),
                               p.name+" exact old raw500001 refusal though shrink fits")
            report["raw_cap"][p.name]={"old":target,"proposed":target-2,"actual":response_summary(actual)}
        for p,(ui,target,old,new) in history_cases.items():
            actual=read(p,ui=ui)
            expected=result_for(p,payload(old),ui)
            assert compact_bytes(expected)==target
            assert compact_bytes(result_for(p,payload(new),ui))==target-2
            response_equal(actual,expected,p.name+" exact prior result at history threshold")
            hist=assert_history("read_file",expected)
            report["history"][p.name]={"old":target,"proposed":target-2,**hist}
            print("HISTORY_BOUNDARY",p.name,json.dumps(report["history"][p.name]),flush=True)
        for target,(paths,old,new) in history_batch.items():
            expected={"content":batch_content(paths,[payload(g) for g in old])}
            candidate={"content":batch_content(paths,[payload(g) for g in new])}
            assert compact_bytes(expected)==target and compact_bytes(candidate)==target-4
            actual=batch(paths)
            response_equal(actual,expected,f"batch history {target} exact prior")
            hist=assert_history("read_multiple_files",expected)
            report["history"][f"batch-{target}"]={"old":target,"proposed":target-4,**hist}
            print("BATCH_HISTORY_BOUNDARY",target,json.dumps(report["history"][f"batch-{target}"]),flush=True)

        for p,(target,old,new) in advisory_cases.items():
            plain=result_for(p,payload(old))
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            # Actual relay returns optional warning only immediate, and the
            # old exact text threshold/warning string must hold.
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+plain["content"]}
            response_equal(actual,wanted,p.name+" prior unknown argument advisory exact delivery")
            proposed_fits=target-2+len(notice)<=128*1024
            report["advisory"][p.name]={"old_text":target,"proposed_text":target-2,
                "warning_text":len(notice),"old_fits":fits,"proposed_fits":proposed_fits,"deferred":deferred}
            print("ADVISORY_BOUNDARY",p.name,json.dumps(report["advisory"][p.name]),flush=True)
        # Batch unknown argument advice also applies only to immediate
        # returned results; capture its actual old behavior in a shrink view.
        paths,old,new=history_batch[4096]
        prior={"content":batch_content(paths,[payload(g) for g in old])}
        batch_notice=warning_text("read_multiple_files","offset")
        actual,deferred=prior_with_delivery("read_multiple_files",{"paths":[str(p) for p in paths],"offset":0})
        wanted={"content":([] if deferred else [tblock(batch_notice)])+prior["content"]}
        response_equal(actual,wanted,"prior shrink batch unknown argument exact delivery")
        report["advisory"]["batch-short"]={"deferred":deferred,"actual":response_summary(actual)}

        # Also verify known short pure-shrink result with ignored argument,
        # not a metadata/guard change. Delivery is observed, not assumed.
        p=next(iter(ordinary))
        _,_,original_grid,prior_grid=ordinary[p]
        body=payload(selected(prior_grid,2,3,(2,4)))
        actual,deferred=prior_with_delivery("read_file",{"path":str(p),"range":"Sheet1!C3:D3","view_range":"ignored"})
        wanted={"content":([] if deferred else [tblock(notice)])+[tblock(page_prefix(p)+body)]}
        response_equal(actual,wanted,"prior short shrink unknown argument exact delivery")

        for p,(target,old,new) in long_cases.items():
            actual=read(p,ui=True)
            expected=result_for(p,payload(old),True)
            proposed_size=compact_bytes(result_for(p,payload(new),True))
            assert compact_bytes(expected)==target and proposed_size==target-2
            boundary_info={"modeled_old_encoded":target,"modeled_proposed_encoded":proposed_size,"actual":response_summary(actual)}
            report["long_path"][str(target)]=boundary_info
            if error(actual) and "File name too long" in text(actual):
                # An earlier actual path cap is a blocker, not a license
                # to change it or claim the relay threshold was reached.
                boundary_info["observed_gate"]="earlier path length"
                print("LONG_PATH_EARLIER_NATIVE_GATE",json.dumps(boundary_info,ensure_ascii=False),flush=True)
            elif target==1048576:
                response_equal(actual,expected,"actual old UI exact1MiB relay result accepted")
                boundary_info["observed_gate"]="exact retention boundary"
            else:
                response_equal(actual,exact_error("result exceeds preview retention bound; command was not repeated"),
                               "actual old UI 1MiB+1 retention refusal")
                boundary_info["observed_gate"]="retention refusal"
            print("SINGLE_UI_BOUNDARY",target,json.dumps(boundary_info,ensure_ascii=False),flush=True)

        for kind,target,paths,old,new in batch_cases:
            prior=batch_content(paths,[payload(g) for g in old])
            proposed_content=batch_content(paths,[payload(g) for g in new])
            sizes={"old_items":compact_bytes(prior[1:]),"old_total":compact_bytes(prior),
                   "proposed_items":compact_bytes(proposed_content[1:]),"proposed_total":compact_bytes(proposed_content)}
            actual=batch(paths)
            report["batch"][f"{kind}-{target}"]={"sizes":sizes,"actual":response_summary(actual)}
            if target in (800000,850000):
                response_equal(actual["content"],prior,f"old actual {kind} exact {target} accepted")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),
                               f"old actual {kind} {target} rejected though shrink would fit")
                # Put invalid type after the over-limit prefix, not before.
                # Existing read_multi must fail at its first reached bound.
                if kind=="items":
                    order=invoke("read_multiple_files",{"paths":[str(x) for x in paths]+[123]})
                    report["batch"][f"{kind}-{target}"]["earliest"]=order
                    response_equal(order,exact_error("aggregate file response exceeds preview limit"),
                                   "old 800k prefix rejects before later invalid path type")
            print("ACTUAL_BATCH_BOUNDARY",kind,target,json.dumps(sizes),flush=True)
        old_other={}
        for p in (mixed_text,mixed_png,mixed_pdf):
            old_other[p]=read(p)
            check(p.name+" prior standalone control succeeds",not error(old_other[p]))
        old_mixed=batch(mixed_paths)
        check("old mixed growth/shrink/text/image/PDF batch succeeds",not error(old_mixed))
        report["old_mixed"]={"actual":response_summary(old_mixed)}
        old_guards={}
        for p in guards:
            result={"read":read(p),"ui":read(p,ui=True),"batch":batch([p])}
            old_guards[p]=result
            check(p.name+" prior read/UI denied",error(result["read"]) and error(result["ui"]) and "structuredContent" not in result["ui"])
            check(p.name+" prior batch per-file error only",not error(result["batch"]) and len(result["batch"]["content"])==1 and text(result["batch"]).startswith(f"{p}: Error - "))
            check(p.name+" synthetic outside token absent","SYNTHETIC_SHRINK_OUTSIDE_TOKEN_MUST_NOT_BE_RETURNED" not in json.dumps(result))
            if p==oversize:
                check("prior exact bounded source1MiB guard",all("file exceeds bounded read size" in text(v) for v in result.values()))
        old_cell_guard=read(next(iter(ordinary)),{"range":"A1:CV1001","length":0})
        old_payload_guard=read(next(iter(ordinary)),{"range":"A1:CV1000"})
        response_equal(old_cell_guard,exact_error("Excel read range exceeds preview cell limit; use pagination"),"prior 100k cell bound")
        response_equal(old_payload_guard,exact_error("Excel read response exceeds preview limit"),"prior 500k null payload bound")
        old_meta={p:info_view(info(p)) for p in ordinary}
        old_regressions={}
        for p,queries in regressions.items():
            old_regressions[p]=[read(p,args) for args in queries]
            check(p.name+" prior date/merge control reads succeed",all(not error(v) for v in old_regressions[p]))
        check("old native source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(old_engine)

        candidate_engine=launch_engine(BIN,"candidate")
        report["candidate"]={"ordinary":{},"history":{},"advisory":{},"raw_cap":{},"long_path":{},"batch":{}}
        cand=report["candidate"]
        for p,(inputs,cases,original_grid,prior_grid) in ordinary.items():
            rec=cand["ordinary"][p.name]={}
            for name,args,lo,hi,cols,pagination in cases:
                desired=selected(original_grid,lo,hi,cols)
                actual=read(p,args)
                expected=[tblock(page_prefix(p,pagination)+payload(desired))]
                response_equal(actual["content"],expected,p.name+" candidate "+name+" equals actual original exact lexical text")
                rec[name]={"actual":actual,"original":report["ordinary"][p.name][name]["original"]}
                if name in ("unsafe-integers","late-page","shrink-tail"):
                    check(p.name+" "+name+" candidate now corrects actual prior shrink residual",
                          actual["content"]!=report["ordinary"][p.name][name]["native"]["content"])
            # UI and ordered metadata unchanged apart from selected Excel
            # lexical text. Pure shrink UI exercised independently below.
            value=read(p,ui=True)
            response_equal(value,result_for(p,payload(original_grid),True),p.name+" candidate UI exact frozen payload/caller metadata")
            response_equal(info_view(info(p)),old_meta[p],p.name+" candidate exact prior metadata")
        for p,(target,old,new) in raw_cap.items():
            actual=read(p)
            if target<=500000:
                response_equal(actual,result_for(p,payload(new)),p.name+" candidate existing exact old-cap success shrinks")
            else:
                response_equal(actual,exact_error("Excel read response exceeds preview limit"),
                               p.name+" candidate old raw cap refusal preserved")
            cand["raw_cap"][p.name]=response_summary(actual)
        for p,(ui,target,old,new) in history_cases.items():
            actual=read(p,ui=ui)
            chosen=new if target==4096 else old
            expected=result_for(p,payload(chosen),ui)
            response_equal(actual,expected,p.name+" candidate exact history-class selected result")
            hist=assert_history("read_file",expected)
            cand["history"][p.name]={"actual":response_summary(actual),**hist}
            check(p.name+" candidate history class unchanged",hist["output_omitted"]==(target>4096))
        for target,(paths,old,new) in history_batch.items():
            actual=batch(paths)
            chosen=new if target==4096 else old
            expected={"content":batch_content(paths,[payload(g) for g in chosen])}
            response_equal(actual,expected,f"candidate batch history {target} exact prior omission class")
            hist=assert_history("read_multiple_files",expected)
            cand["history"][f"batch-{target}"]={"actual":response_summary(actual),**hist}
            check(f"candidate batch history {target} class unchanged",hist["output_omitted"]==(target>4096))

        # Unknown arguments remain exactly stage37 display and advice
        # policy, including immediate vs deferred timing-dependent delivery.
        for p,(target,old,new) in advisory_cases.items():
            actual,deferred=prior_with_delivery("read_file",{"path":str(p),"view_range":"ignored"})
            fits=target+len(notice)<=128*1024
            wanted={"content":([tblock(notice)] if fits and not deferred else [])+result_for(p,payload(old))["content"]}
            response_equal(actual,wanted,p.name+" candidate unknown argument exact prior output/advisory")
            cand["advisory"][p.name]={"deferred":deferred,"actual":response_summary(actual)}
        paths,old,new=history_batch[4096]
        prior={"content":batch_content(paths,[payload(g) for g in old])}
        actual,deferred=prior_with_delivery("read_multiple_files",{"paths":[str(p) for p in paths],"offset":0})
        wanted={"content":([] if deferred else [tblock(batch_notice)])+prior["content"]}
        response_equal(actual,wanted,"candidate short shrink batch unknown argument exact prior")
        p=next(iter(ordinary))
        _,_,original_grid,prior_grid=ordinary[p]
        body=payload(selected(prior_grid,2,3,(2,4)))
        actual,deferred=prior_with_delivery("read_file",{"path":str(p),"range":"Sheet1!C3:D3","view_range":"ignored"})
        wanted={"content":([] if deferred else [tblock(notice)])+[tblock(page_prefix(p)+body)]}
        response_equal(actual,wanted,"candidate short pure-shrink unknown argument exact prior")

        for p,(target,old,new) in long_cases.items():
            actual=read(p,ui=True)
            previous=report["long_path"][str(target)]
            cand["long_path"][str(target)]=response_summary(actual)
            if previous.get("observed_gate")=="earlier path length":
                response_equal(response_summary(actual),previous["actual"],"candidate preserves earlier actual long-path gate")
            elif target==1048576:
                response_equal(actual,result_for(p,payload(new),True),"candidate old relay1MiB accepted, now smaller by two")
            else:
                response_equal(actual,exact_error("result exceeds preview retention bound; command was not repeated"),
                               "candidate exact old 1MiB+1 retention refusal preserved")
        for kind,target,paths,old,new in batch_cases:
            actual=batch(paths)
            desired=batch_content(paths,[payload(g) for g in new])
            cand["batch"][f"{kind}-{target}"]=response_summary(actual)
            if target in (800000,850000):
                response_equal(actual["content"],desired,f"candidate {kind} prior exact {target} accepted with smaller payload")
            else:
                response_equal(actual,exact_error("aggregate file response exceeds preview limit"),
                               f"candidate {kind} prior {target} refusal preserved despite smaller content")
                if kind=="items":
                    order=invoke("read_multiple_files",{"paths":[str(x) for x in paths]+[123]})
                    response_equal(order,exact_error("aggregate file response exceeds preview limit"),
                                   "candidate old prefix rejects before later invalid type")
        # Standalone other formats exact prior; mixed batch differs solely
        # in the known shrinking synthetic Excel text item. PDF display
        # remains the independently verified stage37 behavior.
        for p in (mixed_text,mixed_png,mixed_pdf):
            response_equal(read(p),old_other[p],p.name+" candidate standalone exact prior")
        actual=batch(mixed_paths)
        prior=old_mixed["content"]
        expected=list(prior)
        previous=tblock(f"\n--- {mixed_shrink} contents: ---\n"+page_prefix(mixed_shrink)+payload(mixed_old))
        wanted=tblock(f"\n--- {mixed_shrink} contents: ---\n"+page_prefix(mixed_shrink)+payload(mixed_new))
        assert expected.count(previous)==1
        expected[expected.index(previous)]=wanted
        response_equal(actual["content"],expected,"candidate mixed batch changes only shrink Excel; growth/text/image/PDF exact prior")
        check("mixed batch actual prior size two bytes larger",compact_bytes(prior)==compact_bytes(expected)+2)
        cand["mixed"]=response_summary(actual)
        for p,queries in regressions.items():
            response_equal([read(p,args) for args in queries],old_regressions[p],p.name+" candidate exact prior date/merge controls")
        for p in guards:
            result={"read":read(p),"ui":read(p,ui=True),"batch":batch([p])}
            response_equal(result,old_guards[p],p.name+" candidate exact prior guard")
        response_equal(read(next(iter(ordinary)),{"range":"A1:CV1001","length":0}),old_cell_guard,"candidate exact prior100k cell refusal")
        response_equal(read(next(iter(ordinary)),{"range":"A1:CV1000"}),old_payload_guard,"candidate exact prior500k null payload refusal")
        check("synthetic aliases and FIFO unchanged",os.readlink(outside_alias)==str(outside) and os.readlink(dangling)=="missing.xlsx" and not (root/"missing.xlsx").exists() and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("all three engines source SHA/mode/mtime preserved",all(fingerprint(p)==initial[p] for p in sources))
        stop_engine(candidate_engine)
    except AssertionError:
        print("SHRINK_BOUNDARY_FAILURE",json.dumps(report,ensure_ascii=False)[:140000],flush=True)
        raise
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
            REPORT.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
