"""Permanent native MCP regression from actual stage59 CI52033721915/job160886029862.
The synthetic DOCX bytes are pinned to the actual captured evidence.
12 intentional visible-text improvements over both original and old native.
28 old-native controls retain raw matches first, no recursive expansion,
malformed-file partial outcome, literal matching, and pre-existing run scope.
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





GOLD = json.loads(r'''{"cases":[{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"R&D"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"R&amp;D"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"A < B > C"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"A &lt; B &gt; C"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"\u5f20\u4e09 & \u674e\u56db"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"\u5f20\u4e09 &amp; \u674e\u56db"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"\"quoted\""},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"&quot;quoted&quot;"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"'apostrophe'"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"&apos;apostrophe&apos;"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Numeric \u4e2d \u6587"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Numeric &#x4E2D; &#25991;"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Literal &amp; token"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Literal &amp;amp; token"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Literal & token"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Header sales & marketing"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Header sales &amp; marketing"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Footer \u00a9 <draft>"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Footer \u00a9 &lt;draft&gt;"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"both & and &"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"both &amp; and &amp;"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"a.b"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"axb"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"after"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Split Run"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Split"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Run"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Already &lt; final"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"Already < final"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"literal text \uff06 symbol"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"missing needle"},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"needle","ignoreCase":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"a.b","literalSearch":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"r&d","ignoreCase":true},{"searchType":"content","contextLines":0,"path":"ROOT/files/visible.docx","pattern":"r&d","ignoreCase":false},{"searchType":"content","contextLines":0,"path":"ROOT/files/broken.docx","pattern":"R&D"},{"searchType":"content","contextLines":0,"path":"ROOT/files/ordinary.txt","pattern":"R&D"},{"searchType":"content","contextLines":0,"path":"ROOT/files/malformed.docx","pattern":"Team R&bogus;D"}],"gold":[[["\ud83d\udcc4 ROOT/files/visible.docx:1 - Team R&D"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:1 - Team R&amp;D"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:2 - Range A < B > C"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:2 - Range A &lt; B &gt; C"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:3 - \u5f20\u4e09 & \u674e\u56db"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:3 - \u5f20\u4e09 &amp; \u674e\u56db"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:4 - Code \"quoted\" 'apostrophe'"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:4 - Code &quot;quoted&quot; &apos;apostrophe&apos;"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:4 - Code \"quoted\" 'apostrophe'"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:4 - Code &quot;quoted&quot; &apos;apostrophe&apos;"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:5 - Numeric \u4e2d \u6587"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:5 - Numeric &#x4E2D; &#25991;"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:6 - Literal &amp; token"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:6 - Literal &amp;amp; token"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:header1.xml:1 - Header sales & marketing"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:header1.xml:1 - Header sales &amp; marketing"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:footer1.xml:1 - Footer \u00a9 <draft>"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:footer1.xml:1 - Footer \u00a9 &lt;draft&gt;"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:10 - both & and &"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:10 - both &amp; and &amp;"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:7 - Ordinary Needle"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:7 - Ordinary Needle"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:8 - a.b"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:9 - axb"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:11 -   after  "],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:12 - Split "],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:13 - Run"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:14 - Already &lt; final"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:15 - literal text \uff06 symbol"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:8 - a.b"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/visible.docx:1 - Team R&D"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"completed","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"partial","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}],[["\ud83d\udcc4 ROOT/files/ordinary.txt:1 - R&D"],{"isComplete":true,"outcome":"completed","totalResults":1,"totalMatches":1,"returnedCount":1,"hasMoreResults":false}],[[],{"isComplete":true,"outcome":"partial","totalResults":0,"totalMatches":0,"returnedCount":0,"hasMoreResults":false}]],"hashes":{"visible.docx":"057f08f5c72e1d4319abf522523ff365ff6a124abfa87bbb13dfd52cb943d60c","broken.docx":"054edec1d0211f624fed0cbca9d4f9400b0e491c43742af2c5b0abebf0c990d8","ordinary.txt":"dd6693ce142f4ab5e862eb59549650047d4cac2035a3a0b0afc9fce6bba3a1cd","malformed.docx":"0480798d6d9859e3b3e799b082b0900755f50fdf6f7870de1a4d6763d04c5462"}}''')
WORKBOOKS = {
    "visible.docx": (
        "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"
        "SwUGAAAAAAYABgB/AQAAqAYAAAAA"
    ),
    "malformed.docx": (
        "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"
        "eG1sUEsFBgAAAAAGAAYAfwEAAKwGAAAAAA=="
    ),
}
CORRECTED = {0, 2, 4, 6, 8, 10, 12, 15, 17, 19, 29, 35}
KEYS = ("isComplete", "outcome", "totalResults", "totalMatches", "returnedCount", "hasMoreResults")


def measured(result):
    rows = [line.replace(str(lab), "ROOT") for line in text(result).splitlines()
            if line.startswith("📄 ")]
    sc = result["structuredContent"]
    return [rows, {k: sc[k] for k in KEYS}]


with tempfile.TemporaryDirectory(prefix="aic-docx-entity-native-") as td:
    lab = pathlib.Path(td)
    root = lab / "files"
    root.mkdir()
    for name, data in WORKBOOKS.items():
        (root / name).write_bytes(base64.b64decode(data, validate=True))
    (root / "broken.docx").write_bytes(bytes([0, 1, 2, 3]))
    (root / "ordinary.txt").write_bytes(b"Team R&D\n")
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
        agent_log = bounded_logs(BIN / "agent", [base, root, "docx-entity-readonly",
                                 "--state-dir", lab / "agent-state"], "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                      if d["device_name"] == "docx-entity-readonly" and d["status"] == "online"), None))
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
            check(f"case {index} exact " + ("intentional visible improvement" if index in CORRECTED else "old-native control"),
                  measured(actual) == expected and actual["structuredContent"]["sessionId"] == sid)
            stopped = native_call("stop_search", {"sessionId": sid})
            assert not error(stopped), stopped
            seen.add(index)
        check("all 40 measured cases exercised, including raw, recursive and malformed controls",
              len(GOLD["cases"]) == len(GOLD["gold"]) == 40 and seen == set(range(40))
              and len(CORRECTED) == 12 and GOLD["gold"][1][1]["totalMatches"] == 1
              and GOLD["gold"][14][1]["totalMatches"] == 0 and GOLD["gold"][30][1]["totalMatches"] == 0
              and GOLD["gold"][39][1]["outcome"] == "partial")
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
