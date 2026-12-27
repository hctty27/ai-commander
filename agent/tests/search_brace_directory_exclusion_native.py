"""Permanent native-only ordinary final-brace directory exclusion regression.
Golden membership captured from actual frozen Desktop Commander MCP v0.3.9
(f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4), threeway CI 51877581600
job 160389097926. Exact membership, counts, pagination and strict native
source/refusal/cap invariants. No upstream checkout or prior binary needed.
Usage: python3 tests/search_brace_directory_exclusion_native.py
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


def payload_rows(result, kind, root):
    """Exact ordinary content payload or file label, no ordering normalization."""
    rows = []
    marker = "📄 " if kind == "content" else "📁 "
    for line in text(result).splitlines():
        if line.startswith(marker):
            path = line[len(marker):]
            if kind == "content":
                assert path.endswith(":1 - needle"), ("unexpected original/native content payload", line)
                path = path[:-len(":1 - needle")]
            p = pathlib.Path(path)
            assert p.is_absolute(), ("expected actual absolute result path", line)
            relative = p.relative_to(root).as_posix()
            assert str(root / relative) == path, ("nonordinary path spelling", line)
            rows.append(relative)
        elif line.startswith(("📄 ", "📁 ", "   ")):
            raise AssertionError("unexpected result/context row: " + line)
    return rows


def total_matches(result):
    matches = re.findall(r"^Total results: (\d+) match(?:es)?$", text(result), re.MULTILINE)
    assert len(matches) == 1, ("expected context-free completed count", result)
    return int(matches[0])


def search_session(call, args, expected_outcome="completed"):
    started = call("start_search", args)
    assert not error(started), ("start_search error", started)
    # The actual frozen stdio transport intentionally strips internal
    # search structuredContent. Read the real session ID and status from its
    # textual wire, and independently validate native structured fields.
    m = re.search(r"^Started (?:file|content) search session: ([^\n]+)$",
                  text(started), re.MULTILINE)
    assert m, started
    sid = m.group(1)
    if "structuredContent" in started:
        assert started["structuredContent"]["sessionId"] == sid
    def page(offset, length):
        result = call("get_more_search_results", {"sessionId": sid, "offset": offset, "length": length})
        assert not error(result), result
        return result
    def completed():
        value = page(0, 32)
        return value if "Status: COMPLETED" in text(value).splitlines() else None
    full = poll(completed)
    outcomes = {"completed": "✅ Search completed.",
                "max_results": "Stopped at maxResults (1): there may be more.",
                "partial": "⚠️ Completed, but some files couldn't be searched:"}
    assert outcomes[expected_outcome] in text(full), (expected_outcome, full)
    if "structuredContent" in full:
        meta = full["structuredContent"]
        assert meta["sessionId"] == sid and meta["isComplete"] is True and meta["outcome"] == expected_outcome, full
    return sid, started, full, page


def verify_page(page, root, kind, total, offset, length, full_order):
    result = page(offset, length)
    assert "Status: COMPLETED" in text(result).splitlines() and text(result).rstrip().endswith("✅ Search completed.")
    assert total_matches(result) == total, result
    expected = full_order[-min(-offset, total):] if offset < 0 and total else full_order[offset:offset + length]
    actual = payload_rows(result, kind, root)
    assert actual == expected, ("page order in same session", offset, length, actual, expected)
    count = len(expected)
    more = offset >= 0 and offset + count < total
    if count:
        header = f"Showing last {count} results" if offset < 0 else f"Showing results {offset}-{offset + count - 1}"
        assert header in text(result).splitlines(), result
    elif total == 0:
        assert "No matches found." in text(result), result
    else:
        assert f"No results at offset {offset} ({total} in total)." in text(result), result
    if more:
        assert f"📖 More results available. Use get_more_search_results with offset: {offset + count}" in text(result), result
    else:
        assert "More results available." not in text(result), result
    if "structuredContent" in result:
        sc = result["structuredContent"]
        assert (sc["isComplete"], sc["outcome"], sc["totalResults"], sc["totalMatches"],
                sc["returnedCount"], sc["hasMoreResults"]) == (True, "completed", total, total, count, more), result
    return result


assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated Linux standard user required"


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


with tempfile.TemporaryDirectory(prefix="aic-brace-directory-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    corpus = root / "ordinary"
    corpus.mkdir()
    # Nested generated directories are common in monorepos. A same-name
    # regular file is a control: trailing / must only exclude directories.
    names = [
        "build/one.txt", "dist/two.txt", "src/build/three.txt", "src/dist/four.txt",
        "other/build/five.txt", "other/dist/six.txt", "builds/seven.txt",
        "dist-old/eight.txt", "src/keep/nine.txt", "top.txt",
        "loose/build", "loose/dist", "BUILD/upper.txt", "src/DIST/upper.txt",
    ]
    source_paths = []
    for n in names:
        p = corpus / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("needle\n", encoding="utf-8")
        p.chmod(0o640)
        os.utime(p, ns=(1700000000123456789, 1700000000987654321))
        source_paths.append(p)
    initial = exact_snapshot(source_paths)
    cases = []
    for kind in ("content", "files"):
        cases += [
            (kind + "-ordinary-brace", kind, "!{build,dist}/", False, corpus),
            (kind + "-path-brace", kind, "!src/{build,dist}/", False, corpus),
            (kind + "-ordinary-control", kind, "!build/|!dist/", False, corpus),
            (kind + "-nonmatching-brace", kind, "!{tmp,cache}/", False, corpus),
            (kind + "-unfiltered-control", kind, None, False, corpus),
        ]
    cases += [
        ("files-case-insensitive-brace", "files", "!{build,dist}/", True, corpus),
        ("files-case-insensitive-control", "files", "!build/|!dist/", True, corpus),
        ("content-case-independent-brace", "content", "!{build,dist}/", True, corpus),
    ]
    # Exact actual frozen memberships (not inferred from the current implementation).
    golden = {
        "content-ordinary-brace": [
            "BUILD/upper.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "content-path-brace": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "content-ordinary-control": [
            "BUILD/upper.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "content-nonmatching-brace": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/build/three.txt",
            "src/dist/four.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "content-unfiltered-control": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/build/three.txt",
            "src/dist/four.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-ordinary-brace": [
            "BUILD/upper.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-path-brace": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-ordinary-control": [
            "BUILD/upper.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-nonmatching-brace": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/build/three.txt",
            "src/dist/four.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-unfiltered-control": [
            "BUILD/upper.txt",
            "build/one.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "dist/two.txt",
            "loose/build",
            "loose/dist",
            "other/build/five.txt",
            "other/dist/six.txt",
            "src/DIST/upper.txt",
            "src/build/three.txt",
            "src/dist/four.txt",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-case-insensitive-brace": [
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "files-case-insensitive-control": [
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/keep/nine.txt",
            "top.txt"
        ],
        "content-case-independent-brace": [
            "BUILD/upper.txt",
            "builds/seven.txt",
            "dist-old/eight.txt",
            "loose/build",
            "loose/dist",
            "src/DIST/upper.txt",
            "src/keep/nine.txt",
            "top.txt"
        ]
    }
    assert len(cases) == len(golden) == 13 and {case[0] for case in cases} == set(golden)
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost",
           "DO_NOT_TRACK": "1"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}

    def query(kind, file_pattern, ignore_case, search_root=corpus):
        args = {"path": str(search_root), "pattern": "needle" if kind == "content" else "*",
                "searchType": kind, "literalSearch": kind == "content", "contextLines": 0,
                "includeHidden": False, "earlyTermination": False, "ignoreCase": ignore_case,
                "maxResults": 32, "timeout_ms": 5000}
        if file_pattern is not None:
            args["filePattern"] = file_pattern
        return args

    def run_case(call, label, kind, file_pattern, ignore_case, expected, search_root):
        args = query(kind, file_pattern, ignore_case, search_root)
        sid, started, full, page = search_session(call, args)
        order = payload_rows(full, kind, corpus)
        print("OBSERVED", label, json.dumps(sorted(order)), flush=True)
        check(label + " exact completed result membership/payload",
              len(order) == len(expected) and set(order) == expected)
        check(label + " exact completed count", total_matches(full) == len(order))
        if "structuredContent" in full:
            sc = full["structuredContent"]
            check(label + " exact structured result counts", (sc["sessionId"], sc["totalResults"],
                  sc["totalMatches"], sc["returnedCount"], sc["hasMoreResults"]) ==
                  (sid, len(order), len(order), len(order), False))
        pages = [verify_page(page, corpus, kind, len(order), offset, 2, order)
                 for offset in range(0, len(order), 2)]
        pages.append(verify_page(page, corpus, kind, len(order), -2, 1, order))
        pages.append(verify_page(page, corpus, kind, len(order), len(order) + 1, 2, order))
        check(label + " exact own pagination order/counts and tail/out-of-range", True)
        return order

    try:
        # Prepare the separate native-only safe synthetic negative corpus.
        strict = root / "strict"
        strict.mkdir()
        alias_dir = strict / "aliases"
        alias_dir.mkdir()
        allowed = alias_dir / "allowed.txt"
        allowed.write_text("needle\n", encoding="utf-8")
        outside = lab / "outside-synthetic.txt"
        outside_marker = "SYNTHETIC_OUTSIDE_SEARCH_MUST_NOT_RETURN"
        outside.write_text(outside_marker + "\n", encoding="utf-8")
        outside_alias = alias_dir / "outside-link"
        outside_alias.symlink_to(outside)
        internal_alias = alias_dir / "internal-link"
        internal_alias.symlink_to(allowed.name)
        oversize = strict / "oversize.txt"
        big_marker = "SYNTHETIC_BEYOND_NATIVE_FILE_CAP_MUST_NOT_RETURN"
        oversize.write_bytes(b"x" * (1024 * 1024 + 1) + b"\n" + big_marker.encode() + b"\n")
        negative_files = [allowed, outside, oversize]
        negative_initial = exact_snapshot(negative_files)
        link_initial = {p: os.readlink(p) for p in [outside_alias, internal_alias]}

        for name, binary in [("native", BIN)]:
            seq = 0
            session = None
            protocol = "2025-11-25"
            first_process = len(procs)
            server_log = bounded_logs(binary / "server", ["127.0.0.1:0", lab / (name + "-relay.db")],
                                      "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
            base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
            agent_log = bounded_logs(binary / "agent", [base, root, "brace-directory-readonly",
                                     "--state-dir", lab / (name + "-agent-state")], "Pairing code:", env)
            code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
            assert req("/device/approve", {"user_code": code})[0] == 200
            device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                           if d["device_name"] == "brace-directory-readonly" and d["status"] == "online"), None))
            rpc("initialize", init)
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

            for label, kind, file_pattern, ignore_case, search_root in cases:
                run_case(native_call, name + " " + label, kind, file_pattern, ignore_case,
                         set(golden[label]), search_root)
            check(name + " ordinary source bytes/mode/mtime/identity preserved",
                  exact_snapshot(source_paths) == initial)

            def safe(value):
                raw = json.dumps(value, ensure_ascii=False)
                return outside_marker not in raw and big_marker not in raw

            for label, args in [
                ("outside-absolute", {"path": str(outside), "pattern": outside_marker, "searchType": "content"}),
                ("outside-alias", {"path": str(outside_alias), "pattern": outside_marker, "searchType": "content"}),
                ("internal-alias-root", {"path": str(internal_alias), "pattern": "needle", "searchType": "content"}),
                ("oversized-context", {**query("content", "*.txt", True), "contextLines": 101}),
                ("oversized-pattern", {**query("content", None, True), "pattern": "x" * 4097}),
                ("oversized-filePattern", {**query("content", None, True), "filePattern": "x" * 4097}),
            ]:
                value = native_call("start_search", args)
                check(name + " " + label + " strict refusal without outside/cap marker",
                      error(value) and safe(value))
            _, _, aliases, _ = search_session(native_call, {"path": str(alias_dir), "pattern": "needle",
                                                              "searchType": "content", "literalSearch": True,
                                                              "contextLines": 0, "earlyTermination": False})
            check(name + " directory search skips both internal and outside aliases",
                  payload_rows(aliases, "content", alias_dir) == ["allowed.txt"] and total_matches(aliases) == 1 and safe(aliases))

            _, _, capped, _ = search_session(native_call, {**query("content", None, True), "maxResults": 1},
                                             expected_outcome="max_results")
            check(name + " maxResults=1 retains result cap and explicit outcome",
                  total_matches(capped) == 1 and len(payload_rows(capped, "content", corpus)) == 1
                  and capped["structuredContent"]["totalMatches"] == 1 and safe(capped))

            _, _, large, _ = search_session(native_call, {"path": str(oversize), "pattern": big_marker,
                                                            "searchType": "content", "literalSearch": True,
                                                            "contextLines": 0, "earlyTermination": False},
                                            expected_outcome="partial")
            check(name + " 1 MiB per-file read cap stays partial without marker",
                  total_matches(large) == 0 and not payload_rows(large, "content", strict) and safe(large))
            check(name + " all native-only sources and fixed alias entries preserved",
                  exact_snapshot(negative_files) == negative_initial
                  and all(p.is_symlink() and os.readlink(p) == target for p, target in link_initial.items()))
            for process in reversed(procs[first_process:]):
                process.terminate()
                process.wait(timeout=5)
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
