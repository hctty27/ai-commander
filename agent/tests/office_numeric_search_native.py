"""Permanent native MCP regression from actual stage58 CI52026410762/job160862324535.
The synthetic workbook bytes are pinned to the actual captured evidence.
Corrects 10 original numerical search differences, retains 19 native controls.
Intentional improvement: cached formula zero remains searchable rather than
being silently discarded by the original falsy-result branch. No Node needed.
"""
import base64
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


def exact_snapshot(paths):
    # Source mode, identity, size, mtime, bytes; atime deliberately omitted.
    return {str(p): (p.stat().st_dev, p.stat().st_ino, stat.S_IMODE(p.stat().st_mode),
                     p.stat().st_size, p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
            for p in paths}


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





GOLD = json.loads(r'''{"cases":[{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"1e-7"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"sensor alpha 1e-7 volts"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"sensor beta -1e-8 volts"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"sensor normal 0.000001 volts"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"large alpha 1e+21 units"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"large beta -1e+22 units"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"large ordinary 100000000000000000000 units"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"fraction 1234.56789 units"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"ordinary integer 42 units"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"tiny formula 1e-7 calculated"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"large formula 1e+21 calculated"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"formula zero 0 calculated"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"0.0000001"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"literal exponent 1e-7 text"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"literal decimal 0.0000001 text"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"Needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"sensor second 2.5e-9 volts"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"ordinary second 0.25 volts"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"missing needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"a.b"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"axb"},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"needle","ignoreCase":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"a.b","literalSearch":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"1E-7","ignoreCase":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/numbers.xlsx","pattern":"1E-7","ignoreCase":true},{"searchType":"content","contextLines":0,"path":"ROOT/files/broken.xlsx","pattern":"1e-7"},{"searchType":"content","contextLines":0,"path":"ROOT/files/ordinary.txt","pattern":"1e-7"},{"searchType":"content","contextLines":0,"path":"ROOT/files/row-cap.xlsx","pattern":"never-match-cap-control"}],"gold":[[["📄 ROOT/files/numbers.xlsx:Samples!Row1:1 - sensor alpha 1e-7 volts","📄 ROOT/files/numbers.xlsx:Samples!Row9:9 - tiny formula 1e-7 calculated","📄 ROOT/files/numbers.xlsx:Samples!Row12:12 - literal exponent 1e-7 text"],{"isComplete":true,"outcome":"completed","totalResults":3,"totalMatches":3,"returnedCount":3,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row1:1 - sensor alpha 1e-7 volts"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row2:2 - sensor beta -1e-8 volts"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row3:3 - sensor normal 0.000001 volts"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row4:4 - large alpha 1e+21 units"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row5:5 - large beta -1e+22 units"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row6:6 - large ordinary 100000000000000000000 units"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row7:7 - fraction 1234.56789 units"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row8:8 - ordinary integer 42 units"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row9:9 - tiny formula 1e-7 calculated"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row10:10 - large formula 1e+21 calculated"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row11:11 - formula zero 0 calculated"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row13:13 - literal decimal 0.0000001 text"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row12:12 - literal exponent 1e-7 text"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row13:13 - literal decimal 0.0000001 text"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row14:14 - ordinary string Needle plain"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row14:14 - ordinary string Needle plain"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Second!Row1:1 - sensor second 2.5e-9 volts"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Second!Row2:2 - ordinary second 0.25 volts"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row15:15 - literal regex a.b plain"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row16:16 - different axb plain"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row15:15 - literal regex a.b plain"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["📄 ROOT/files/numbers.xlsx:Samples!Row1:1 - sensor alpha 1e-7 volts","📄 ROOT/files/numbers.xlsx:Samples!Row9:9 - tiny formula 1e-7 calculated","📄 ROOT/files/numbers.xlsx:Samples!Row12:12 - literal exponent 1e-7 text"],{"isComplete":true,"outcome":"completed","totalResults":3,"totalMatches":3,"returnedCount":3,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"partial","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["📄 ROOT/files/ordinary.txt:1 - 1e-7"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"partial","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}]],"hashes":{"numbers.xlsx":"03064bff8425f509f12cf3ba8da47d8bbe353865fa849e65ffe9beb921002294","broken.xlsx":"054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8","ordinary.txt":"c05fa6d6f4903cdf7d631f796605382ccd62888faa5dd126e9d8e455336c005c","row-cap.xlsx":"79f5b54ddfca0d63ab8fd9c4e0890a52a9fdc654d1c8c6eab2df293fcee9ad1a"}}''')
WORKBOOKS = {
    "numbers.xlsx": (
        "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"
    ),
    "row-cap.xlsx": (
        "UEsDBAoAAAAIACq+ml3h/jHDSAEAAGgEAAATAAAAW0NvbnRlbnRfVHlwZXNdLnhtbK1UyU7DMBC98xWRr1XilgNCqEkPFI7Q"
        "Q/kAY08aq97kcbe/Z+IWkFAXofYSK5m3zcT2eLK1plhDRO1dzUbVkBXgpFfaLWr2MX8tH1mBSTgljHdQsx0gmzR34/kuABZE"
        "dlizLqXwxDnKDqzAygdwVGl9tCLRa1zwIORSLIDfD4cPXHqXwKUy9RqsGU+hFSuTipctfd4HiWCQFc97YO9VMxGC0VIkqvO1"
        "U39cyoNDRcyMwU4HHBCA8aMOfeW0wYH3TpOJWkExEzG9CUsovjV84+Py0/tldV7kSErftlqC8nJliVJhiCAUdgDJmiqvlRXa"
        "DS77ZzDyvIxuHORH/0KORP8b9s/rI2SZC4aYdgbw1mPPome2yvpKO+JPo9jQkTrVGkFn0QekoxHh/+197/2eXQYSgpj0b0tn"
        "HUn66nlCPysF6og3zxdF8wVQSwMECgAAAAAAKr6aXQAAAAAAAAAAAAAAAAYAAABfcmVscy9QSwMECgAAAAgAKr6aXfKfSdrp"
        "AAAASwIAAAsAAABfcmVscy8ucmVsc62SwU7DMAxA73xF5PuabkgIoaW7IKTdJjQ+wCRuG7WNo8SD7u+JkEAMjWkHjnHs52fL"
        "6808jeqNUvYcDCyrGhQFy86HzsDL/mlxDyoLBocjBzJwpAyb5mb9TCNKqcm9j1kVSMgGepH4oHW2PU2YK44Uyk/LaUIpz9Tp"
        "iHbAjvSqru90+smA5oSpts5A2rolqP0x0jVsbltv6ZHtYaIgZ1r8yihkTB2JgXnU75yGV+ahKlDQ511W17v8PaeeSNChoLac"
        "aBFTqU7iy1q/dRzbXQnnz4xLQrf/uRyahYIjd1kJY/wy0ic30HwAUEsDBAoAAAAAACq+ml0AAAAAAAAAAAAAAAADAAAAeGwv"
        "UEsDBAoAAAAAACq+ml0AAAAAAAAAAAAAAAAJAAAAeGwvX3JlbHMvUEsDBAoAAAAIACq+ml1O42461wAAACwCAAAaAAAAeGwv"
        "X3JlbHMvd29ya2Jvb2sueG1sLnJlbHOtkU2LwjAQhu/+ijB3m1ZhWRZTLyL0Kt0fENLpB22TkBl1++83WtAVZPHgKbwT5nkf"
        "ks32ZxzECQN1zirIkhQEWuOqzjYKvsv98hMEsbaVHpxFBRMSbPPF5oCD5rhDbedJRIglBS2z/5KSTIujpsR5tPGmdmHUHGNo"
        "pNem1w3KVZp+yPCXAfkDUxSVglBUGYhy8vgK29V1Z3DnzHFEy08qJPE0RH9R6tAgK5hzEjkgn9ev3lnPcRfv7dc4D7P/HNbv"
        "dDi70FOLyHeP2yg+0OW4yciHT85/AVBLAwQKAAAAAAAqvppdAAAAAAAAAAAAAAAADgAAAHhsL3dvcmtzaGVldHMvUEsDBAoA"
        "AAAIACq+ml2YBW8bSgYAAEY0AAAYAAAAeGwvd29ya3NoZWV0cy9zaGVldDEueG1sjdtdc5s4GIbh8/0VDOeN7TRpNxk7HSEh"
        "xLfcj+3unlFbjpnaxgMkaffXL3Gazu603NMTD+IxLwKu8WCQ5m++7HfevWu7ujks/NnZ1PfcYdWs68Ptwv/wXr/43fe6vjqs"
        "q11zcAv/q+v8Nze/zR+a9nO3da73hgKHbuFv+/54PZl0q63bV91Zc3SHIdk07b7qh2Z7O+mOravWp432u8n5dPpqsq/qg/9U"
        "4br9lRrNZlOvnGpWd3t36J+KtG5X9UP3u2197J6r7Ve/Um5ftZ/vji9Wzf44lPhU7+r+66mo7+1X1/HtoWmrT7vhsL/MLqrV"
        "c+1T44fy+3rVNl2z6c+Gct86+uMxX02uJkOlm/m6Ho7g8ax7rdssfDG7XpqZP7mZn76sT520rbd2m+pu179tHoyrb7f9cI0u"
        "fa+563f1wWXu3u2GaOFP/79ONrvTulNPr9dfletWw/la+JeX33ehqr66mbfNgzec+dlwlY/V43WcXV9c/mzL6dn55dDt1eO3"
        "xWxYur+ZuRcvp9P55P5mPll9i4LxSI5HajwKxyM9HkXjkRmP4vEoGY/S8Sgbj/LxqBiPyvHIjkfL8ejtePRuPHo/Hn0Yj/4Y"
        "jz6OR3+OR3+NR3+PRwL4CvArALAAwQIICzAsALEAxQIYC3AsALIAyQIoC7AsALMAzQI4C/AsALQA0QJICzAtALUA1QJYC3Ad"
        "0M8yuA7AdQCuA3AdgOsAXAfgOgDXAbgOwHUArgNwHYDrAFwH4DoA1wG4DsB1AK4DcB2A6wBcB+A6ANcBuJbgWtL9BriW4FqC"
        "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"
    ),
}
CORRECTED = {0, 1, 2, 4, 5, 9, 10, 12, 17, 25}
KEYS = ("isComplete", "outcome", "totalResults", "totalMatches", "returnedCount", "hasMoreResults")


def measured(result):
    rows = [line.replace(str(lab), "ROOT") for line in text(result).splitlines()
            if line.startswith("📄 ")]
    sc = result["structuredContent"]
    return [rows, {k: sc[k] for k in KEYS}]


with tempfile.TemporaryDirectory(prefix="aic-office-numeric-native-") as td:
    lab = pathlib.Path(td)
    root = lab / "files"
    root.mkdir()
    for name, data in WORKBOOKS.items():
        (root / name).write_bytes(base64.b64decode(data, validate=True))
    (root / "broken.xlsx").write_bytes(bytes([0, 1, 2, 3]))
    (root / "ordinary.txt").write_bytes(b"ordinary number 1e-7\n")
    paths = [root / name for name in GOLD["hashes"]]
    for p in paths:
        p.chmod(0o640)
    check("all four fixture hashes from actual three-way evidence",
          all(hashlib.sha256(p.read_bytes()).hexdigest() == GOLD["hashes"][p.name] for p in paths))
    initial = exact_snapshot(paths)
    env = {**os.environ, "TZ": "UTC"}
    try:
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "office-numeric-readonly",
                                 "--state-dir", lab / "agent-state"], "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                      if d["device_name"] == "office-numeric-readonly" and d["status"] == "online"), None))
        rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                          "clientInfo": {"name": "desktop-commander-client", "version": "1"}})
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        seen = set()
        for index, (args, expected) in enumerate(zip(GOLD["cases"], GOLD["gold"])):
            args = {**args, "path": args["path"].replace("ROOT", str(lab))}
            started = native_call("start_search", args)
            assert not error(started), started
            sid = started["structuredContent"]["sessionId"]
            def completed():
                result = native_call("get_more_search_results",
                                     {"sessionId": sid, "offset": 0, "length": 100})
                assert not error(result), result
                return result if result["structuredContent"]["isComplete"] else None
            actual = poll(completed, 30)
            check(f"case {index} exact " + ("original corrected" if index in CORRECTED else "old-native control"),
                  measured(actual) == expected and actual["structuredContent"]["sessionId"] == sid)
            stopped = native_call("stop_search", {"sessionId": sid})
            assert not error(stopped), stopped
            seen.add(index)
        check("all 29 measured cases exercised, including cached zero and old row cap",
              len(GOLD["cases"]) == len(GOLD["gold"]) == 29 and seen == set(range(29))
              and len(CORRECTED) == 10 and GOLD["gold"][11][1]["totalMatches"] == 1
              and GOLD["gold"][28][1]["outcome"] == "partial")
        check("all fixture bytes, inode, mode, size, mtime unchanged", exact_snapshot(paths) == initial)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for f in logs:
            f.close()
