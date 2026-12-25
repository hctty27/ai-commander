"""Stable original color-key reference plus exact Flate control.

The previous full-reader oracle remains unchanged as historical evidence.
Reuse its exact normal/zero fixtures and native positive/negative checks.
Add only the independently verified Flate control to the same isolated
baseline/candidate session. The control has the same samples, geometry,
Decode, color-key mask, paint order and expected RGBA as normal.
"""
import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from pdf_color_key_parity import fixed, fixture, run as prior_run, validate, check


def stable_records():
    normal, zero = fixed()
    control = json.loads((pathlib.Path(__file__).parent / "pdf_color_key_stable_control.json").read_text())
    assert control["name"] == "flate_control"
    data = base64.b64decode(control["initial"], validate=True)
    assert hashlib.sha256(data).hexdigest() == control["sha256"] == "a10583d50e06c8a5a97bb56938781182ace8ac8fb8e0ef629c94702df6400732"
    assert control["pages"] == normal["pages"]
    return [normal, control, zero]


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    records = stable_records()
    for record in records:
        (out / (record["name"] + ".pdf")).write_bytes(base64.b64decode(record["initial"]))
    (out / "expected.json").write_text(json.dumps(records, indent=2) + "\n")
    print("Prepared exact independent normal, Flate-control and zero fixtures")


def run(root, device, call, baseline=False, output=None):
    # Preserve every prior new color-key test, including exact24 old zero
    # omission, candidate zero success, 18 negative shapes, and recovery.
    prior_run(root, device, call, baseline, output)
    record = stable_records()[1]
    pages = record["pages"]
    control = root / "color-key-flate-control.pdf"
    initial = base64.b64decode(record["initial"])
    control.write_bytes(initial)
    control.chmod(0o640)
    before = control.stat().st_mtime_ns
    for i, (args, expected) in enumerate((
        ({}, pages),
        ({"offset": 1, "length": 1}, pages[1:]),
        ({"offset": 0, "length": 1}, pages[:1]),
    )):
        result = call("read_file", {"deviceId": device, "path": control.name, **args})
        validate(result, expected, baseline)
        check(f"Flate control {'exact24 baseline omissions' if baseline else 'candidate'} case {i}", True)
        if output:
            (output / f"flate_control-{i}.json").write_text(json.dumps(result))
    check("Flate control read preserves bytes, mode and mtime",
          control.read_bytes() == initial and control.stat().st_mode & 0o777 == 0o640
          and control.stat().st_mtime_ns == before)


def isolated(bin_dir, baseline, output):
    """Actual pair, relay and MCP calls using fresh synthetic temporary roots."""
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    owner = secrets.token_urlsafe(32)
    protocol, session, seq = "2025-11-25", None, 0
    processes, logs = [], []
    def poll(fn):
        end = time.monotonic() + 30
        while time.monotonic() < end:
            result = fn()
            if result:
                return result
            time.sleep(.05)
        raise AssertionError("expected fixture state did not appear")
    def req(path, body=None, mcp=False):
        headers = {"Content-Type": "application/json", "Authorization": "Bearer " + owner}
        if mcp:
            headers["Accept"] = "application/json, text/event-stream"
            if session:
                headers["Mcp-Session-Id"] = session
            if body.get("method") != "initialize":
                headers["MCP-Protocol-Version"] = protocol
        request = urllib.request.Request(base + path,
            data=None if body is None else json.dumps(body).encode(), headers=headers)
        try:
            resp = http.open(request, timeout=10)
        except urllib.error.HTTPError as e:
            resp = e
        with resp:
            raw = resp.read().decode()
            if raw.startswith(("event:", "data:")):
                vals = [json.loads(v[5:].strip()) for v in raw.splitlines() if v.startswith("data:")]
                parsed = next((v for v in reversed(vals) if "result" in v or "error" in v), {})
            else:
                try:
                    parsed = json.loads(raw) if raw else {}
                except ValueError:
                    parsed = {"text": raw}
            return resp.status, parsed, resp.headers
    def rpc(method, params):
        nonlocal seq, session, protocol
        seq += 1
        st, obj, headers = req("/mcp",
            {"jsonrpc": "2.0", "id": seq, "method": method, "params": params}, mcp=True)
        assert st == 200 and "result" in obj, (st, obj)
        if headers.get("Mcp-Session-Id"):
            session = headers["Mcp-Session-Id"]
        if method == "initialize":
            protocol = obj["result"]["protocolVersion"]
        return obj["result"]
    def call(name, args):
        r = rpc("tools/call", {"name": name, "arguments": args})
        call_id = r.get("structuredContent", {}).get("call_id")
        if call_id:
            return poll(lambda: rpc("tools/call", {"name": "get_tool_result", "arguments":
                {"call_id": call_id}}).get("structuredContent", {}).get("result"))
        return r
    def start(exe, args, marker, env=None):
        path = lab / ("proc-" + str(len(processes)) + ".log")
        log = path.open("w")
        proc = subprocess.Popen([str(exe), *map(str, args)], stdout=log, stderr=subprocess.STDOUT,
                                env={**os.environ, **(env or {})})
        processes.append(proc)
        logs.append(log)
        def ready():
            text = path.read_text()
            assert proc.poll() is None, text
            return text if marker in text else None
        return poll(ready)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aic-pdf-color-key-stable-") as td:
        lab = pathlib.Path(td)
        root = lab / "allowed"
        root.mkdir()
        outside = lab / "outside.pdf"
        outside.write_bytes(fixture()[0])
        before = hashlib.sha256(outside.read_bytes()).digest()
        try:
            log = start(bin_dir / "server", ["127.0.0.1:0", lab / "relay.db"],
                        "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
            base = "http://" + re.search(r"127\.0\.0\.1:\d+", log).group(0)
            log = start(bin_dir / "agent", [base, root, "pdf-color-key-stable-fixture",
                        "--state-dir", lab / "agent-state"], "Pairing code:")
            assert req("/device/approve", {"user_code": re.search(r"Pairing code: ([A-Z0-9]+)", log).group(1)})[0] == 200
            device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                          if d["device_name"] == "pdf-color-key-stable-fixture" and d["status"] == "online"), None))
            rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                "clientInfo": {"name": "pdf-color-key-stable-fixture", "version": "1"}})
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
            run(root, device, call, baseline, output)
            result = call("read_file", {"deviceId": device, "path": "../outside.pdf"})
            check("outside stable color-key PDF remains inaccessible and unchanged",
                  result.get("isError") is True and hashlib.sha256(outside.read_bytes()).digest() == before)
        finally:
            for proc in reversed(processes):
                proc.terminate()
                try:
                    proc.wait(4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            for log in logs:
                log.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("mode", choices=("fixture", "baseline", "candidate"))
    p.add_argument("output", type=pathlib.Path)
    p.add_argument("--bin", type=pathlib.Path,
                   default=pathlib.Path(__file__).resolve().parents[1] / "target/debug")
    args = p.parse_args()
    if args.mode == "fixture":
        generate(args.output)
    else:
        isolated(args.bin.resolve(), args.mode == "baseline", args.output)
