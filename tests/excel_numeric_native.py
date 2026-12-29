"""Standalone native regression: bounded Excel numeric wire.

Synthetic source only. Golden lexical arrays captured from real original
and stage34 old/candidate CI51838415557 (artifact17869146610, verified outer
SHA256 56ade5bfc6bf84567339a90bb80f1b9b303de6affa0a2fc760b8abc4f55a6ba4).
Ordinary pure/net-shrink views now match frozen raw tokens (verified actual\nCI51848657646); prior refusals remain exact. Whole-result boundary cases\nare covered separately by excel_numeric_shrink_native.py.
No Node, upstream runtime, dynamic eval, or real user data.
"""
import base64
import datetime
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
import zipfile
import xml.etree.ElementTree as ET

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
REPORT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None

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


assert sys.platform.startswith("linux") and os.geteuid() != 0, "nonroot Linux required"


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
REGRESSION_GOLD = {"date-1900.xlsx":[{"sheet":"Dates","body":"[[\"1899-12-31T12:00:00.000Z\",1.5,1.5,1.5,\"1899-12-30T12:00:00.000Z\",\"1899-12-30T00:00:00.000Z\",\"1899-12-31T00:00:00.000Z\",\"1900-02-27T00:00:00.000Z\",\"1900-02-28T00:00:00.000Z\",\"1899-12-31T12:00:00.000Z\",\"1899-12-30T00:00:00.000Z\",1.5,\"1899-12-30T02:57:46.667Z\",\"1899-12-28T18:00:00.000Z\",\"1899-12-28T12:00:00.000Z\",\"1899-12-30T00:00:00.000Z\",1.5,1.5,0,\"1900-03-01T00:00:00.000Z\",\"1899-12-30T12:00:00.000Z\",\"1899-12-30T12:00:00.000Z\",\"ordinary text\",true]]"},{"sheet":"Dates","body":"[[\"1899-12-31T12:00:00.000Z\",\"1899-12-30T00:00:00.000Z\",1.5,\"1899-12-30T02:57:46.667Z\",\"1899-12-28T18:00:00.000Z\",\"1899-12-28T12:00:00.000Z\",\"1899-12-30T00:00:00.000Z\"]]"},{"sheet":"Other","body":"[[\"unchanged\"]]"}],"date-1904.xlsx":[{"sheet":"Dates","body":"[[\"1904-01-02T12:00:00.000Z\",1.5,1.5,1.5,\"1904-01-01T12:00:00.000Z\",\"1904-01-01T00:00:00.000Z\",\"1904-01-02T00:00:00.000Z\",\"1904-02-29T00:00:00.000Z\",\"1904-03-01T00:00:00.000Z\",\"1904-01-02T12:00:00.000Z\",\"1904-01-01T00:00:00.000Z\",1.5,\"1904-01-01T02:57:46.667Z\",\"1903-12-30T18:00:00.000Z\",\"1903-12-30T12:00:00.000Z\",\"1904-01-01T00:00:00.000Z\",1.5,1.5,0,\"1904-03-02T00:00:00.000Z\",\"1904-01-01T12:00:00.000Z\",\"1904-01-01T12:00:00.000Z\",\"ordinary text\",true]]"},{"sheet":"Dates","body":"[[\"1904-01-02T12:00:00.000Z\",\"1904-01-01T00:00:00.000Z\",1.5,\"1904-01-01T02:57:46.667Z\",\"1903-12-30T18:00:00.000Z\",\"1903-12-30T12:00:00.000Z\",\"1904-01-01T00:00:00.000Z\"]]"},{"sheet":"Other","body":"[[\"unchanged\"]]"}],"merged-control.xlsx":[{"sheet":"Sheet1","body":"[[\"original merge\",\"original merge\",\"outside C1\",null,null],[\"original merge\",\"original merge\",\"outside C2\",null,null],[null,null,null,null,null],[null,null,null,\"second merge\",\"second merge\"],[null,null,null,null,null]]"},{"sheet":"Untouched","body":"[[\"Other worksheet unchanged\"]]"}]}
GUARD_TEXT = {"outside.xlsx":"path outside allowedDirectories: prefix not found","outside-alias.xlsx":"a path led outside of the filesystem","dangling.xlsx":"No such file or directory (os error 2)","fifo.xlsx":"requires a regular file","invalid.xlsx":"invalid Zip archive: Could not find EOCD","oversize.xlsx":"file exceeds bounded read size"}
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
    # mirrored here. Ordinary known-argument fixtures are well below
    # prior caps and remain in the same history class.
    a, b = len(payload(old).encode()), len(payload(original).encode())
    return (original if max(a, b) <= 500000 else old), a, b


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


report = {"mode": "native", "golden_run": 51838415557, "shrink_golden_run": 51848657646, "ordinary": {}, "near_cap": {}, "batch_bounds": {}}
with tempfile.TemporaryDirectory(prefix="aic-excel-numeric-candidate-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    groups = {}
    all_paths = []
    for kind, inputs, cases in (("small", SMALL_INPUT, small_cases()), ("corpus", INPUT, corpus_cases())):
        for ext in ("xlsx", "xlsm"):
            p = root / f"{kind}.{ext}"
            groups[p] = (inputs, cases)
            make_excel(p, inputs, macro_enabled=(ext == "xlsm"))
            all_paths.append(p)

    near = {}
    # Actual new payload exactly500000, growth fallback (500001), old
    # exact500000 with growth fallback, and old500001 shrink refusal.
    for name, target, raw, old_token, new_token in (
        ("new-exact", 499984, "1e20", "1e+20", "100000000000000000000"),
        ("new-over", 499985, "1e20", "1e+20", "100000000000000000000"),
        ("old-exact", 500000, "1e20", "1e+20", "100000000000000000000"),
        ("old-over-shrink", 500001, "9007199254740992", "9007199254740992.0", "9007199254740992"),
    ):
        p = root / (name + ".xlsx")
        inp, old, new = filler(target, raw, old_token, new_token)
        make_excel(p, inp)
        near[p] = (inp, old, new)
        all_paths.append(p)

    # Actual aggregate item budget: dynamic synthetic path/text wrapper
    # sizes account for escaping, then choose exact 800000 and 800001.
    # Do not change existing 850000 total guard; separate exact unit probes
    # exercise it including summary and actual JsonArraySize.
    pair_a, pair_b, pair_c = [root / n for n in ("batch-a.xlsx", "batch-b.xlsx", "batch-c.xlsx")]
    inp_a, old_a, new_a = filler(399000, "1e20", "1e+20", "100000000000000000000")
    make_excel(pair_a, inp_a)
    near[pair_a] = (inp_a, old_a, new_a)
    all_paths.append(pair_a)
    for p, limit in ((pair_b, 800000), (pair_c, 800001)):
        _, _, tiny = filler(1000, "1e20", "1e+20", "100000000000000000000")
        current = compact_bytes(batch_content([pair_a, p], [payload(new_a), payload(tiny)])[1:])
        target = 1000 + limit - current
        inp, old, new = filler(target, "1e20", "1e+20", "100000000000000000000")
        assert compact_bytes(batch_content([pair_a, p], [payload(new_a), payload(new)])[1:]) == limit
        make_excel(p, inp)
        near[p] = (inp, old, new)
        all_paths.append(p)
    # Independent frozen date/cache/merge fixture read controls, not new
    # edits. The dedicated existing shared-formula and escape regressions
    # are also run by the isolated workflow against the candidate.
    regressions = {}
    date_fixture = json.loads(pathlib.Path(__file__).with_name("excel_date_fixture.json").read_text())
    for case in date_fixture:
        p = root / ("date-1904.xlsx" if case["date1904"] else "date-1900.xlsx")
        p.write_bytes(base64.b64decode(case["initial"]))
        regressions[p] = [{"range":"Dates!A1:X1","length":1},
                          {"range":"Dates!J1:P1","length":1}, {"range":"Other!A1:A1"}]
        all_paths.append(p)
    merged = json.loads(pathlib.Path(__file__).with_name("excel_merged_reference.json").read_text())
    p = root / "merged-control.xlsx"
    p.write_bytes(base64.b64decode(merged["initial"]))
    regressions[p] = [{"range":"Sheet1!A1:E5"}, {"range":"Untouched!A1:A1"}]
    all_paths.append(p)
    report["regressions"] = {}
    for p in all_paths:
        assert p.stat().st_size < MAX_BYTES
        with zipfile.ZipFile(p) as z:
            assert all(x.file_size <= MAX_BYTES for x in z.infolist())
            assert sum(x.file_size for x in z.infolist()) < 32 * MAX_BYTES
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    outside = lab / "outside.xlsx"
    outside.write_bytes(b"SYNTHETIC_NUMERIC_OUTSIDE_TOKEN_MUST_NOT_BE_RETURNED")
    outside_alias = root / "outside-alias.xlsx"
    outside_alias.symlink_to(outside)
    dangling = root / "dangling.xlsx"
    dangling.symlink_to("missing.xlsx")
    fifo = root / "fifo.xlsx"
    os.mkfifo(fifo, 0o600)
    invalid = root / "invalid.xlsx"
    invalid.write_bytes(b"\0not a workbook")
    oversize = root / "oversize.xlsx"
    data = next(iter(groups)).read_bytes()
    oversize.write_bytes(data + bytes(MAX_BYTES + 1 - len(data)))
    sources = all_paths + [outside, invalid, oversize]
    initial = {p: fingerprint(p) for p in sources}
    guards = [outside, outside_alias, dangling, fifo, invalid, oversize]
    report["guards"] = {}
    env = {**os.environ, "HTTP_PROXY": "http://127.0.0.1:1",
           "HTTPS_PROXY": "http://127.0.0.1:1", "ALL_PROXY": "http://127.0.0.1:1",
           "NO_PROXY": "127.0.0.1,localhost"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def read(path, args=None, ui=False):
        args = {"path": str(path), **(args or {})}
        if ui:
            args["origin"] = "ui"
        return invoke("read_file", args)

    def info(path):
        return invoke("get_file_info", {"path": str(path)})

    def batch(items):
        return invoke("read_multiple_files", {"paths": [str(p) for p in items]})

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

    def summary(result):
        return {"error": error(result), "content_bytes": compact_bytes(result["content"]),
                "content_sha256": hashlib.sha256(json.dumps(result["content"], ensure_ascii=False,
                    separators=(",", ":")).encode()).hexdigest(),
                "prefix": text(result)[:200], "structuredContent": result.get("structuredContent")}

    try:
        launch_engine(BIN, "native")
        actual_grids = {}
        originals = {"small": golden_grid(SMALL_ORIGINAL), "corpus": golden_grid(CORPUS_ORIGINAL)}
        olds = {"small": golden_grid(SMALL_NATIVE), "corpus": golden_grid(CORPUS_OLD)}
        assert len(originals["corpus"]) == len(olds["corpus"]) == 44
        assert len(CORPUS_ORIGINAL) == 7004 and len(CORPUS_OLD) == 6452
        assert payload(olds["corpus"][HEIGHT-5:HEIGHT-2]) == CORPUS_LATE_OLD
        assert payload(olds["corpus"][-1:]) == CORPUS_TAIL_OLD
        for p, (inputs, cases) in groups.items():
            kind = "small" if len(inputs) == 4 else "corpus"
            rec = report["ordinary"][p.name] = {}
            for name, args, lo, hi, cols, pagination in cases:
                actual = read(p, args)
                width = cols[1]-cols[0] if cols else len(inputs[0])
                grid, body = grid_from_result(actual, p, pagination, hi-lo, width)
                rec[name] = {"native": actual}
                old = selected(olds[kind], lo, hi, cols)
                original = selected(originals[kind], lo, hi, cols)
                wanted, a, b = expected_grid(original, old)
                response_equal(body, payload(wanted), p.name + " " + name + " exact captured cap-selected lexical output")
                old_content = [tblock(page_prefix(p, pagination) + payload(old))]
                expected_content = [tblock(page_prefix(p, pagination) + payload(wanted))]
                check(p.name + " " + name + " exact captured encoded size",
                      compact_bytes(actual["content"]) == compact_bytes(expected_content))
                eligible = max(a, b) <= 500000
                rec[name]["sizes"] = {"old": a, "original": b, "native": len(body), "eligible": eligible}
                if name == "full":
                    actual_grids[p] = grid
                if name in ("unsafe-integers", "shrink-tail", "late-page"):
                    check(p.name + " " + name + " matches exact frozen shrink output",
                          b < a and body == payload(original) and
                          compact_bytes(actual["content"]) < compact_bytes(old_content))
            ui, meta = read(p, ui=True), info(p)
            rec["ui"], rec["meta"] = ui, meta
            response_equal(ui["content"], rec["full"]["native"]["content"], p.name + " native UI payload")
            response_equal(ui.get("structuredContent"), {"fileName": p.name, "filePath": str(p), "fileType": "unsupported"},
                           p.name + " exact UI caller metadata")
            response_equal(info_view(meta), expected_info(p, inputs), p.name + " ordered metadata")
        ordinary_paths = list(groups)
        actual = batch(ordinary_paths)
        expected = batch_content(ordinary_paths, [payload(originals["small" if len(groups[p][0])==4 else "corpus"]) for p in ordinary_paths])
        response_equal(actual["content"], expected, "native full mixed batch exact captured frozen")
        previous = batch_content(ordinary_paths, [payload(olds["small" if len(groups[p][0])==4 else "corpus"]) for p in ordinary_paths])
        check("native mixed batch serialized bytes nonshrinking", compact_bytes(actual["content"]) >= compact_bytes(previous))
        report["ordinary_batch"] = actual
        for p, (_, old, new) in near.items():
            actual = read(p)
            r = report["near_cap"][p.name] = summary(actual)
            a, b = len(payload(old)), len(payload(new))
            if a > 500000:
                response_equal(actual, {"content":[tblock("Excel read response exceeds preview limit")],"isError":True},
                               p.name + " exact captured old refusal (no shrink bypass)")
            else:
                expected = new if a <= b <= 500000 else old
                response_equal(actual["content"], [tblock(page_prefix(p) + payload(expected))], p.name + " exact native near-cap selected")
                check(p.name + " actual encoded output never smaller than old",
                      r["content_bytes"] >= compact_bytes([tblock(page_prefix(p) + payload(old))]))
                if p.name == "new-exact.xlsx":
                    check("new exact 500000 payload accepted", len(payload(expected)) == 500000)
                elif p.name == "new-over.xlsx":
                    check("new 500001 retains exact old accepted payload", b == 500001 and expected == old)
        for p, limit in ((pair_b, 800000), (pair_c, 800001)):
            actual = batch([pair_a, p])
            expected = batch_content([pair_a, p], [payload(near[pair_a][2]), payload(near[p][2])])
            assert compact_bytes(expected[1:]) == limit
            report["batch_bounds"][p.name] = summary(actual)
            if limit <= 800000:
                response_equal(actual["content"], expected, p.name + " exact800k item budget accept")
                check("actual exact800k items total still below850k", compact_bytes(actual["content"]) <= 850000)
            else:
                response_equal(actual, {"content":[tblock("aggregate file response exceeds preview limit")],"isError":True},
                               "actual new 800001 item budget exact refusal")
        for p, args_list in regressions.items():
            actual = [read(p, args) for args in args_list]
            report["regressions"][p.name] = actual
            expected = [{"content":[tblock(page_prefix(p).replace("[Sheet: 'Sheet1'", "[Sheet: '"+g["sheet"]+"'", 1) + g["body"])]}
                        for g in REGRESSION_GOLD[p.name]]
            response_equal(actual, expected, p.name + " exact captured date/merge controls")
        response_equal(read(next(iter(groups)), {"range":"A1:CV1001", "length":0}),
                       {"content":[tblock("Excel read range exceeds preview cell limit; use pagination")],"isError":True},
                       "native exact 100k cell refusal")
        response_equal(read(next(iter(groups)), {"range":"A1:CV1000"}),
                       {"content":[tblock("Excel read response exceeds preview limit")],"isError":True},
                       "native exact 500k null payload refusal")
        for p in guards:
            actual = {"read": read(p), "ui": read(p, ui=True), "batch": batch([p])}
            report["guards"][p.name] = actual
            error_text = GUARD_TEXT[p.name]
            expected = {"read":{"content":[tblock(error_text)],"isError":True},
                        "ui":{"content":[tblock(error_text)],"isError":True},
                        "batch":{"content":[tblock(f"{p}: Error - {error_text}")]}}
            response_equal(actual, expected, p.name + " exact captured previous guard behavior")
        check("synthetic aliases and FIFO unchanged",
              os.readlink(outside_alias) == str(outside)
              and os.readlink(dangling) == "missing.xlsx"
              and not (root / "missing.xlsx").exists() and stat.S_ISFIFO(fifo.lstat().st_mode))
        check("all native synthetic source SHA/mode/mtime preserved", all(fingerprint(p) == initial[p] for p in sources))
    except AssertionError:
        print("NUMERIC_NATIVE_FAILURE", json.dumps(report, ensure_ascii=False)[:120000], flush=True)
        raise
    finally:
        stop_engine(procs)
        for f in logs:
            f.close()
        if REPORT:
            REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
