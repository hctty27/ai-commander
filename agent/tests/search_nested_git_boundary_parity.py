"""Original-first ordinary nested Git repository ignore-boundary differential.

Usage: python tests/search_nested_git_boundary_parity.py threeway FROZEN_CHECKOUT [REPORT_JSON]
Actual frozen original MCP stdio on a finite ordinary synthetic repository,
then exact40 and candidate actual native MCP on the same physical paths. No Git commands
that mutate fixtures or external services. Compare path/match sets and each
session's own exact pagination/counts; native-only aliases, outside paths
and limits checked after original exits. All source bytes remain unchanged.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import selectors
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN = pathlib.Path(os.environ.get("AIC_BIN", pathlib.Path(__file__).resolve().parents[1] / "target/debug")).resolve()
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


def original_call(name, args):
    return orig_rpc("tools/call", {"name": name, "arguments": args})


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


MODE = sys.argv[1]
assert MODE == "threeway"
assert sys.platform.startswith("linux") and os.geteuid() != 0, "isolated Linux standard user required"
sha = subprocess.check_output(["git", "-C", str(UPSTREAM), "rev-parse", "HEAD"], text=True).strip()
assert sha == "f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4", sha
assert json.loads((UPSTREAM / "package.json").read_text())["version"] == "0.3.9"
report = {"mode": MODE, "original_commit": sha, "original": {}, "exact40": {}, "candidate": {}}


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


with tempfile.TemporaryDirectory(prefix="aic-nested-git-boundary-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    corpus = root / "ordinary"
    corpus.mkdir()
    paths = [
        "root.log", "outer-only.txt", "visible.txt", "ignore-all.txt", "rg-skip.txt",
        "regular/visible.log", "regular/hidden.log", "regular/visible.txt",
        "regular/outer-only.txt", "regular/ignore-all.txt", "regular/rg-skip.txt",
        "nested/inner.log", "nested/outer-only.txt", "nested/inner-only.txt",
        "nested/inner.tmp", "nested/keep.txt", "nested/ignore-all.txt", "nested/rg-skip.txt",
        "nested/deep/deeper.log", "nested/deep/outer-only.txt", "nested/deep/inner-only.txt",
        "nested/deep/inner.tmp", "nested/deep/keep.txt", "nested/deep/ignore-all.txt",
        "nested/deep/rg-skip.txt",
    ]
    meta_contents = {
        ".git/HEAD": "ref: refs/heads/main\n",
        ".gitignore": "*.log\nouter-only.txt\n",
        ".ignore": "ignore-all.txt\n",
        ".rgignore": "rg-skip.txt\n",
        "regular/.gitignore": "!visible.log\n",
        "nested/.git/HEAD": "ref: refs/heads/main\n",
        "nested/.gitignore": "inner-only.txt\n*.tmp\n",
    }
    for name, body in [(name, "needle\n") for name in paths] + list(meta_contents.items()):
        path = corpus / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        path.chmod(0o640)
        os.utime(path, ns=(1700000000123456789, 1700000000987654321))
    source_paths = [corpus / name for name in [*paths, *meta_contents]]
    initial = exact_snapshot(source_paths)
    # Assert ordinary markers (no symlinks, gitdir pointers, or worktree redirection).
    markers = [corpus / ".git", corpus / "nested" / ".git"]
    assert all(p.is_dir() and not p.is_symlink() for p in markers)
    marker_initial = {str(p): (p.stat().st_dev, p.stat().st_ino, stat.S_IMODE(p.stat().st_mode),
                               p.stat().st_mtime_ns) for p in markers}

    def marker_snapshot():
        return {str(p): (p.stat().st_dev, p.stat().st_ino, stat.S_IMODE(p.stat().st_mode),
                         p.stat().st_mtime_ns) for p in markers}

    roots = {"all": corpus, "nested": corpus / "nested", "deep": corpus / "nested" / "deep",
             "regular": corpus / "regular"}

    def below(key, names):
        root_rel = roots[key].relative_to(corpus)
        return {pathlib.Path(name).relative_to(root_rel).as_posix() for name in names
                if pathlib.Path(name).is_relative_to(root_rel)}

    current = {"visible.txt", "regular/visible.log", "regular/visible.txt",
               "nested/keep.txt", "nested/deep/keep.txt"}
    missing = {"nested/inner.log", "nested/outer-only.txt",
               "nested/deep/deeper.log", "nested/deep/outer-only.txt"}
    reference = current | missing
    all_txt = {name for name in paths if name.endswith(".txt")}
    all_log = {name for name in paths if name.endswith(".log")}

    # Original ignores stop inheriting .gitignore at the nearest repository,
    # but .ignore/.rgignore continue. Exact source dir.rs 435–470, 503–530.
    # Existing native ordinary scan retains ancestor priority-0 matchers.
    # The first four unfiltered content queries have explicit expected sets;
    # the next positive controls verify that glob overrides are untouched.
    # File search main glob is a positive rg override: characterize real
    # behavior rather than assume a directory-wide include policy.
    cases = [
        ("content-all", "content", "all", "needle", None, reference, current),
        ("content-nested-root", "content", "nested", "needle", None,
         below("nested", reference), below("nested", current)),
        ("content-deep-root", "content", "deep", "needle", None,
         below("deep", reference), below("deep", current)),
        ("content-regular-root", "content", "regular", "needle", None,
         below("regular", reference), below("regular", current)),
        ("content-positive-txt-all", "content", "all", "needle", "*.txt", all_txt, all_txt),
        ("content-positive-txt-nested", "content", "nested", "needle", "*.txt",
         below("nested", all_txt), below("nested", all_txt)),
        ("content-positive-log-deep", "content", "deep", "needle", "*.log",
         below("deep", all_log), below("deep", all_log)),
        ("content-negative-outer-only", "content", "all", "needle", "!outer-only.txt",
         reference - {"nested/outer-only.txt", "nested/deep/outer-only.txt"}, current),
    ]
    controls = [
        ("files-txt-all", "files", "all", "*.txt", None, None, None),
        ("files-txt-nested", "files", "nested", "*.txt", None, None, None),
        ("files-txt-deep", "files", "deep", "*.txt", None, None, None),
        ("files-log-all", "files", "all", "*.log", None, None, None),
        ("files-log-nested", "files", "nested", "*.log", None, None, None),
        ("files-log-deep", "files", "deep", "*.log", None, None, None),
        ("files-log-regular", "files", "regular", "*.log", None, None, None),
        ("files-negative-outer-only", "files", "all", "*.txt", "!outer-only.txt", None, None),
    ]
    cases.extend(controls)
    controls_labels = {case[0] for case in controls}
    report["controls"] = {}

    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1", "DC_REMOTE_DEVICE": "true",
           "DC_FLAG_URL": "http://127.0.0.1:1", "NODE_USE_ENV_PROXY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost",
           "DO_NOT_TRACK": "1"}
    home = lab / "reference-home"
    conf = home / ".claude-server-commander"
    conf.mkdir(parents=True)
    (conf / "config.json").write_text(json.dumps({"allowedDirectories": [str(root)], "telemetryEnabled": False,
        "pendingWelcomeOnboarding": False, "welcomeOnboardingEligible": False, "fileReadLineLimit": 1000,
        "fileWriteLineLimit": 50, "defaultShell": "/bin/sh", "blockedCommands": ["*"]}))
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}

    def query(kind, key, pattern, file_pattern):
        args = {"path": str(roots[key]), "pattern": pattern,
                "searchType": kind, "literalSearch": kind == "content", "contextLines": 0,
                "includeHidden": False, "earlyTermination": False, "ignoreCase": False,
                "maxResults": 32, "timeout_ms": 5000}
        if file_pattern is not None:
            args["filePattern"] = file_pattern
        return args

    def run_case(call, label, kind, key, pattern, file_pattern, expected, sink):
        args = query(kind, key, pattern, file_pattern)
        sid, started, full, page = search_session(call, args)
        result_root = roots[key]
        order = payload_rows(full, kind, result_root)
        sink[label] = {"args": args, "started": started, "full": full, "rows": order, "pages": []}
        if expected is None:
            check(label + " characterized bounded duplicate-free corpus membership/payload",
                  len(order) == len(set(order)) and set(order) <= below(key, paths))
            print("OBSERVED", label, json.dumps(sorted(order)), flush=True)
        else:
            check(label + " exact completed result membership/payload",
                  len(order) == len(expected) and set(order) == expected)
        check(label + " exact completed count", total_matches(full) == len(order))
        if "structuredContent" in full:
            sc = full["structuredContent"]
            check(label + " exact structured result counts", (sc["sessionId"], sc["totalResults"],
                  sc["totalMatches"], sc["returnedCount"], sc["hasMoreResults"]) ==
                  (sid, len(order), len(order), len(order), False))
        pages = [verify_page(page, result_root, kind, len(order), offset, 2, order)
                 for offset in range(0, len(order), 2)]
        pages.append(verify_page(page, result_root, kind, len(order), -2, 1, order))
        pages.append(verify_page(page, result_root, kind, len(order), len(order) + 1, 2, order))
        sink[label]["pages"] = pages
        check(label + " exact own pagination order/counts and tail/out-of-range", True)
        return order

    try:
        # Actual lockfile-selected original resolver must use the bundled
        # platform ripgrep package 1.18.0, not a silent system fallback.
        resolve_code = """const { getRipgrepPath } = await import(process.argv[1]);
const resolved = await getRipgrepPath();
await new Promise(resolve => process.stdout.write('AIC_RG_PATH '+resolved+String.fromCharCode(10),resolve));
process.exit(0);
"""
        result = subprocess.run(["node", "--input-type=module", "-e", resolve_code,
                                 (UPSTREAM / "dist/utils/ripgrep-resolver.js").as_uri()],
                                env={**env, "HOME": str(home)}, cwd=UPSTREAM,
                                capture_output=True, text=True, check=True, timeout=15)
        resolved = pathlib.Path(next(line[len("AIC_RG_PATH "):] for line in result.stdout.splitlines()
                                     if line.startswith("AIC_RG_PATH "))).resolve()
        locked_rg = (UPSTREAM / "node_modules/@vscode/ripgrep-linux-x64/bin/rg").resolve()
        check("actual frozen resolver selected exact lockfile platform binary", resolved == locked_rg and resolved.is_file())
        version = subprocess.check_output([str(resolved), "--version"], text=True, timeout=10)
        report["original_ripgrep"] = {"version": version, "sha256": hashlib.sha256(resolved.read_bytes()).hexdigest()}
        print("OBSERVED frozen ripgrep", repr(version), report["original_ripgrep"]["sha256"], flush=True)
        check("actual frozen ripgrep 15.0.0 revision and executable SHA match previous evidence",
              version.splitlines()[0] == "ripgrep 15.0.0 (rev 3a612f88b8)"
              and report["original_ripgrep"]["sha256"] ==
              "193906679498de4d939345b937fa24e0e69a03c244bd70c859f5e41232713f21")

        launcher = pathlib.Path(__file__).with_name("upstream_read_argument_parity.mjs").resolve()
        original = start(["node", launcher, UPSTREAM], cwd=corpus, env={**env, "HOME": str(home)},
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log("original.log"), bufsize=0)
        check("actual frozen MCP initialize", orig_rpc("initialize", init)["serverInfo"]["version"] == "0.3.9")
        orig_rpc("notifications/initialized", notification=True)
        check("actual frozen restricted to synthetic root", str(root) in text(original_call("get_config", {})))
        for label, kind, key, pattern, file_pattern, wanted, _ in cases:
            found = run_case(original_call, "original " + label, kind, key, pattern, file_pattern,
                             wanted, report["original"])
            if label == "content-all":
                check("actual original nested repository releases ancestor Git-only ignores",
                      missing <= set(found))
                check("actual original inherited .ignore/.rgignore and local .gitignore all retained",
                      not any(path.endswith(("ignore-all.txt", "rg-skip.txt", "inner-only.txt", "inner.tmp"))
                              for path in found))
        check("actual frozen ordinary and metadata source bytes/mode/mtime/identity preserved",
              exact_snapshot(source_paths) == initial and marker_snapshot() == marker_initial)
        original.terminate()
        original.wait(timeout=5)

        # Only after every original ordinary case passed: prepare the
        # separate native-only safe synthetic negative corpus.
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

        for name, binary in [("exact40", OLD_BIN), ("candidate", BIN)]:
            seq = 0
            session = None
            protocol = "2025-11-25"
            first_process = len(procs)
            native_results = report[name]["ordinary"] = {}
            negative_results = report[name]["negative"] = {}
            server_log = bounded_logs(binary / "server", ["127.0.0.1:0", lab / (name + "-relay.db")],
                                      "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
            base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
            agent_log = bounded_logs(binary / "agent", [base, root, "nested-git-boundary-readonly",
                                     "--state-dir", lab / (name + "-agent-state")], "Pairing code:", env)
            code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
            assert req("/device/approve", {"user_code": code})[0] == 200
            device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                           if d["device_name"] == "nested-git-boundary-readonly" and d["status"] == "online"), None))
            rpc("initialize", init)
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)

            for label, kind, key, pattern, file_pattern, original_expected, baseline_expected in cases:
                found = run_case(native_call, name + " " + label, kind, key, pattern, file_pattern,
                                 baseline_expected if name == "exact40" else original_expected, native_results)
                if label in controls_labels:
                    actual_original = sorted(report["original"]["original " + label]["rows"])
                    actual_native = sorted(found)
                    entry = report["controls"].setdefault(label, {"original": actual_original})
                    entry[name] = actual_native
                    check(name + " " + label + " exact unchanged file glob control membership",
                          actual_original == actual_native)
                    print("OBSERVED control", label, json.dumps(entry, sort_keys=True), flush=True)
                elif name == "exact40" and original_expected != baseline_expected:
                    check("exact40 " + label + " ancestor Git ignore mismatch proved",
                          set(found) != original_expected and set(found) < original_expected)
                else:
                    check(name + " " + label + " exact original membership", set(found) == original_expected)
            check(name + " ordinary and metadata source bytes/mode/mtime/identity preserved",
                  exact_snapshot(source_paths) == initial and marker_snapshot() == marker_initial)

            def safe(value):
                raw = json.dumps(value, ensure_ascii=False)
                return outside_marker not in raw and big_marker not in raw

            for label, args in [
                ("outside-absolute", {"path": str(outside), "pattern": outside_marker, "searchType": "content"}),
                ("outside-alias", {"path": str(outside_alias), "pattern": outside_marker, "searchType": "content"}),
                ("internal-alias-root", {"path": str(internal_alias), "pattern": "needle", "searchType": "content"}),
                ("oversized-context", {**query("content", "all", "needle", "!outer-only.txt"), "contextLines": 101}),
                ("oversized-pattern", {**query("content", "all", "needle", None), "pattern": "x" * 4097}),
                ("oversized-filePattern", {**query("content", "all", "needle", None), "filePattern": "x" * 4097}),
            ]:
                value = native_call("start_search", args)
                negative_results[label] = value
                check(name + " " + label + " strict refusal without outside/cap marker",
                      error(value) and safe(value))
                if name == "candidate":
                    check("candidate " + label + " exact old refusal wire", value == report["exact40"]["negative"][label])
            _, _, aliases, _ = search_session(native_call, {"path": str(alias_dir), "pattern": "needle",
                                                              "searchType": "content", "literalSearch": True,
                                                              "contextLines": 0, "earlyTermination": False})
            negative_results["alias-directory"] = aliases
            check(name + " directory search skips both internal and outside aliases",
                  payload_rows(aliases, "content", alias_dir) == ["allowed.txt"] and total_matches(aliases) == 1 and safe(aliases))

            _, _, capped, _ = search_session(native_call, {**query("content", "all", "needle", None), "maxResults": 1},
                                             expected_outcome="max_results")
            negative_results["max-results"] = capped
            check(name + " maxResults=1 retains result cap and explicit outcome",
                  total_matches(capped) == 1 and len(payload_rows(capped, "content", corpus)) == 1
                  and capped["structuredContent"]["totalMatches"] == 1 and safe(capped))

            _, _, large, _ = search_session(native_call, {"path": str(oversize), "pattern": big_marker,
                                                            "searchType": "content", "literalSearch": True,
                                                            "contextLines": 0, "earlyTermination": False},
                                            expected_outcome="partial")
            negative_results["oversized-file"] = large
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
        if REPORT:
            REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
