"""Permanent native-only ordinary wildcard directory-exclusion parity regression.

Frozen DesktopCommanderMCP v0.3.9 f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4,
bundled ripgrep 15.0.0 rev 3a612f88b8, actual original-first baseline
CI 51846215064/job 160288235692 and candidate CI 51848941468/job 160296979547.
All 28 observed query memberships, same-name regular files and exact
context-free rows are pinned, with own ordering/pagination/counts, strict
path/cap behavior and source preservation. No Node or frozen checkout.
Usage: python3 tests/search_wildcard_directory_exclusion_native.py
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import stat
import subprocess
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
    # Native text and structured fields must both identify the session.
    m = re.search(r"^Started (?:file|content) search session: ([^\n]+)$",
                  text(started), re.MULTILINE)
    assert m, started
    sid = m.group(1)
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
    sc = result["structuredContent"]
    assert (sc["isComplete"], sc["outcome"], sc["totalResults"], sc["totalMatches"],
            sc["returnedCount"], sc["hasMoreResults"]) == (True, "completed", total, total, count, more), result
    return result


assert os.name != "nt" and os.uname().sysname == "Linux" and os.geteuid() != 0, "isolated Linux standard user required"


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


with tempfile.TemporaryDirectory(prefix="aic-wildcard-directory-exclusion-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    corpus = root / "ordinary"
    corpus.mkdir()
    paths = [
        "root.txt", "node_modules/root.txt", "src/node_modules/nested.txt",
        "src/deeper/node_modules/deep.txt", "other/Node_Modules/upper.txt",
        "other/node_modules/nested-other.txt", "keep/node_modules",
        "build/out.txt", "build-cache/out.txt", "src/build-debug/out.txt",
        "src/build/out.txt", "BuildRelease/out.txt", "rebuild/out.txt",
        "keep/build-cache", "src/keep.txt", "keep/visible.txt",
    ]
    for name in paths:
        path = corpus / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("needle\n", encoding="utf-8")
        path.chmod(0o640)
        os.utime(path, ns=(1700000000123456789, 1700000000987654321))
    source_paths = [corpus / name for name in paths]
    initial = exact_snapshot(source_paths)
    all_names = set(paths)
    txt = {p for p in all_names if p.endswith(".txt")}
    build_dirs = {"build/out.txt", "build-cache/out.txt", "src/build-debug/out.txt", "src/build/out.txt"}
    build_root = {"build/out.txt", "build-cache/out.txt"}
    build_upper = {"BuildRelease/out.txt"}
    modules_dirs = {"node_modules/root.txt", "src/node_modules/nested.txt",
                    "src/deeper/node_modules/deep.txt", "other/node_modules/nested-other.txt"}
    modules_src = {"src/node_modules/nested.txt", "src/deeper/node_modules/deep.txt"}
    modules_upper = {"other/Node_Modules/upper.txt"}
    regular_build = {"keep/build-cache"}
    regular_modules = {"keep/node_modules"}

    # (label, search type, filter, ignoreCase, exact actual frozen membership).
    cases = [
        ("content-all", "content", None, True,
         all_names),
        ("content-build-star", "content", "!build*/", True,
         all_names - build_dirs),
        ("content-build-root", "content", "!/build*/", True,
         all_names - build_root),
        ("content-modules-globstar", "content", "!**/node_modules/", True,
         all_names - modules_dirs),
        ("content-modules-nested", "content", "!src/**/node_modules/", True,
         all_names - modules_src),
        ("content-positive-before", "content", "*.txt|!build*/", True,
         txt - build_dirs),
        ("content-positive-after", "content", "!build*/|*.txt", True,
         txt - build_dirs),
        ("content-modules-positive-after", "content", "!**/node_modules/|*.txt", True,
         txt - modules_dirs),
        ("content-later-descendant", "content", "!**/node_modules/|src/node_modules/nested.txt", True,
         set()),
        ("files-all", "files", None, False,
         all_names),
        ("files-build-star", "files", "!build*/", False,
         all_names - build_dirs),
        ("files-build-ignore-case", "files", "!build*/", True,
         all_names - build_dirs - build_upper),
        ("files-build-root", "files", "!/build*/", False,
         all_names - build_root),
        ("files-build-root-ignore-case", "files", "!/build*/", True,
         all_names - build_root - build_upper),
        ("files-modules-globstar", "files", "!**/node_modules/", False,
         all_names - modules_dirs),
        ("files-modules-ignore-case", "files", "!**/node_modules/", True,
         all_names - modules_dirs - modules_upper),
        ("files-modules-nested", "files", "!src/**/node_modules/", False,
         all_names - modules_src),
        ("files-positive-before", "files", "*.txt|!build*/", False,
         txt - build_dirs),
        ("files-positive-after", "files", "!build*/|*.txt", False,
         txt - build_dirs),
        ("files-later-descendant", "files", "!**/node_modules/|src/node_modules/nested.txt", False,
         set()),
        ("content-build-no-slash", "content", "!build*", True,
         all_names - build_dirs - regular_build),
        ("content-modules-no-slash", "content", "!**/node_modules", True,
         all_names - modules_dirs - regular_modules),
        ("content-build-positive-dir", "content", "build*/", True,
         set()),
        ("content-modules-positive-dir", "content", "**/node_modules/", True,
         set()),
        ("files-build-no-slash", "files", "!build*", False,
         all_names - build_dirs - regular_build),
        ("files-modules-no-slash", "files", "!**/node_modules", False,
         all_names - modules_dirs - regular_modules),
        ("files-build-positive-dir", "files", "build*/", False,
         set()),
        ("files-modules-positive-dir", "files", "**/node_modules/", False,
         set()),
    ]
    assert len(cases) == 28

    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost",
           "DO_NOT_TRACK": "1"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}

    def query(kind, file_pattern, ignore_case):
        args = {"path": str(corpus), "pattern": "needle" if kind == "content" else "*",
                "searchType": kind, "literalSearch": kind == "content", "contextLines": 0,
                "includeHidden": False, "earlyTermination": False, "ignoreCase": ignore_case,
                "maxResults": 32, "timeout_ms": 5000}
        if file_pattern is not None:
            args["filePattern"] = file_pattern
        return args

    def run_case(call, label, kind, pattern, ignore_case, expected):
        sid, started, full, page = search_session(call, query(kind, pattern, ignore_case))
        order = payload_rows(full, kind, corpus)
        # Exact frozen membership, without depending on traversal order.
        check(label + " exact completed result membership/payload",
              len(order) == len(expected) and set(order) == expected)
        check(label + " exact completed count", total_matches(full) == len(order))
        sc = full["structuredContent"]
        check(label + " exact structured result counts", (sc["sessionId"], sc["totalResults"],
              sc["totalMatches"], sc["returnedCount"], sc["hasMoreResults"]) ==
              (sid, len(order), len(order), len(order), False))
        # Collect the whole session in 2-row pages and verify the exact same
        # engine's full ordering and terminal page, then tail/out-of-range.
        pages = []
        for offset in range(0, len(order), 2):
            pages.append(verify_page(page, corpus, kind, len(order), offset, 2, order))
        pages.append(verify_page(page, corpus, kind, len(order), -2, 1, order))
        pages.append(verify_page(page, corpus, kind, len(order), len(order) + 1, 2, order))
        check(label + " exact own pagination order/counts and tail/out-of-range", True)
        return order

    try:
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

        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "wildcard-directory-exclusion-readonly",
                                 "--state-dir", lab / "agent-state"], "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                       if d["device_name"] == "wildcard-directory-exclusion-readonly" and d["status"] == "online"), None))
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

        for label, kind, pattern, case, expected in cases:
            run_case(native_call, "native " + label, kind, pattern, case, expected)
        check("native ordinary corpus source bytes/mode/mtime/identity preserved",
              exact_snapshot(source_paths) == initial)

        def safe(value):
            raw = json.dumps(value, ensure_ascii=False)
            return outside_marker not in raw and big_marker not in raw

        for label, args in [
            ("outside-absolute", {"path": str(outside), "pattern": outside_marker, "searchType": "content"}),
            ("outside-alias", {"path": str(outside_alias), "pattern": outside_marker, "searchType": "content"}),
            ("internal-alias-root", {"path": str(internal_alias), "pattern": "needle", "searchType": "content"}),
            ("oversized-context", {**query("content", "!build*/", True), "contextLines": 101}),
            ("oversized-pattern", {**query("content", None, True), "pattern": "x" * 4097}),
            ("oversized-filePattern", {**query("content", None, True), "filePattern": "x" * 4097}),
        ]:
            value = native_call("start_search", args)
            check("native " + label + " strict refusal without outside/cap marker",
                  error(value) and safe(value))
        _, _, aliases, _ = search_session(native_call, {"path": str(alias_dir), "pattern": "needle",
                                                          "searchType": "content", "literalSearch": True,
                                                          "contextLines": 0, "earlyTermination": False})
        check("native directory search skips both internal and outside aliases",
              payload_rows(aliases, "content", alias_dir) == ["allowed.txt"] and total_matches(aliases) == 1 and safe(aliases))

        _, _, capped, _ = search_session(native_call, {**query("content", None, True), "maxResults": 1},
                                         expected_outcome="max_results")
        check("native maxResults=1 retains result cap and explicit outcome",
              total_matches(capped) == 1 and len(payload_rows(capped, "content", corpus)) == 1
              and capped["structuredContent"]["totalMatches"] == 1 and safe(capped))

        _, _, large, _ = search_session(native_call, {"path": str(oversize), "pattern": big_marker,
                                                        "searchType": "content", "literalSearch": True,
                                                        "contextLines": 0, "earlyTermination": False},
                                        expected_outcome="partial")
        check("native 1 MiB per-file read cap stays partial without marker",
              total_matches(large) == 0 and not payload_rows(large, "content", strict) and safe(large))
        check("native all native-only sources and fixed alias entries preserved",
              exact_snapshot(negative_files) == negative_initial
              and all(p.is_symlink() and os.readlink(p) == target for p, target in link_initial.items()))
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
