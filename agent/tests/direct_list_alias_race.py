"""Native-only bounded direct-file list alias retarget regression.

The preceding differential verifies the frozen original. Reuse only its
pinned synthetic transport helpers, not its test body or original process.
Usage: python tests/direct_list_alias_race.py candidate FROZEN_CHECKOUT [REPORT_JSON]
"""
import pathlib
import sys

harness = pathlib.Path(__file__).with_name("direct_list_alias_parity.py")
source = harness.read_text()
marker = 'report = {"mode": MODE, "original_commit": sha, "ordinary": {}, "negative": {}}'
assert source.count(marker) == 1
# These definitions validate the exact frozen checkout, but never invoke it.
# This separate native-only regression does not run the original a second time.
exec(compile(source.split(marker, 1)[0], str(harness), "exec"))
assert MODE == "candidate"

import threading

report = {"authorized": 0, "denied": 0, "swaps": 0}
with tempfile.TemporaryDirectory(prefix="aic-direct-list-alias-race-") as td:
    lab = pathlib.Path(td)
    root = lab / "allowed"
    root.mkdir()
    first = root / "inside-a.txt"
    second = root / "inside-b.txt"
    outside = lab / "outside-secret-target.txt"
    payloads = {first: b"first inside", second: b"second inside", outside: b"outside-marker"}
    for p, payload in payloads.items():
        p.write_bytes(payload)
        p.chmod(0o640)
        os.utime(p, ns=(1600000000000000000, 1600000000000000000))
    def signature(p):
        return hashlib.sha256(p.read_bytes()).hexdigest(), stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns
    before = {p: signature(p) for p in payloads}
    alias = root / "race"
    alias.symlink_to(first.name)
    env = {**os.environ, "DESKTOP_COMMANDER_DISABLE_TELEMETRY": "1",
           "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
           "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": "127.0.0.1,localhost"}
    init = {"protocolVersion": protocol, "capabilities": {},
            "clientInfo": {"name": "desktop-commander-client", "version": "1"}}
    def listing(ui=False):
        args = {"path": str(alias)}
        if ui:
            args["origin"] = "ui"
        return invoke("list_directory", args)
    def retarget(dest):
        staged = alias.with_name("race.next")
        staged.symlink_to(dest)
        os.replace(staged, alias)
    def exact_allowed(result, ui):
        return any(entries(result, "[FILE] " + p.name) for p in (first, second)) and (
            result.get("structuredContent") == ui_meta(alias) if ui else "structuredContent" not in result)
    stop = threading.Event()
    ready = threading.Event()
    failures = []
    def writer():
        try:
            targets = (first.name, "../" + outside.name, second.name, "../" + outside.name)
            for i in range(256):
                if stop.is_set():
                    break
                retarget(targets[i % len(targets)])
                report["swaps"] += 1
                if report["swaps"] == 2:
                    ready.set()
                if stop.wait(.005):
                    break
        except BaseException as e:
            failures.append(str(e))
    try:
        server_log = bounded_logs(BIN / "server", ["127.0.0.1:0", lab / "relay.db"],
                                  "isolated preview", {**env, "AIC_TEST_OWNER_TOKEN": owner})
        base = "http://" + re.search(r"127\.0\.0\.1:\d+", server_log).group(0)
        agent_log = bounded_logs(BIN / "agent", [base, root, "list-alias-race", "--state-dir", lab / "agent-state"],
                                 "Pairing code:", env)
        code = re.search(r"Pairing code: ([A-Z0-9]+)", agent_log).group(1)
        assert req("/device/approve", {"user_code": code})[0] == 200
        deadline = time.monotonic() + 30
        device = None
        while time.monotonic() < deadline:
            device = next((d["id"] for d in req("/devices")[1] if d["device_name"] == "list-alias-race" and d["status"] == "online"), None)
            if device:
                break
            time.sleep(.05)
        assert device
        rpc("initialize", init)
        req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
        check("first authorized direct alias canonical basename", entries(listing(), "[FILE] " + first.name))
        retarget("../" + outside.name)
        check("deterministic outside alias has no outside name", safe_negative(listing()))
        retarget(second.name)
        check("second authorized direct alias canonical basename", entries(listing(True), "[FILE] " + second.name))
        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        try:
            assert ready.wait(2)
            for i in range(24):
                ui = i % 2 == 1
                result = listing(ui)
                raw = json.dumps(result)
                assert outside.name not in raw and "outside-marker" not in raw, "outside entry name or contents exposed"
                if safe_negative(result):
                    report["denied"] += 1
                else:
                    assert exact_allowed(result, ui), result
                    report["authorized"] += 1
        finally:
            stop.set()
            thread.join(5)
        check("bounded concurrent alias retarget completed without outside name/data",
              not thread.is_alive() and not failures and report["swaps"] > 1
              and report["denied"] + report["authorized"] == 24)
        retarget(first.name)
        check("restored alias remains exact", entries(listing(), "[FILE] " + first.name))
        check("all synthetic files bytes/modes/mtime unchanged", all(signature(p) == before[p] for p in payloads))
        print("OBSERVED native concurrent retarget", report, flush=True)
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
            REPORT.write_text(json.dumps(report, indent=2) + "\n")
