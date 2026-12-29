"""Ordinary PDF RGB/Gray color-key masks, independent synthetic expectations.

Generate exact fixture bytes and reference expectations without a PDF
decoder. Run the actual frozen raw/WebP oracle before testing either
native binary. Reuse the old valid all-zero RGB mask fixture unchanged.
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
import zlib

from pdf_explicit_mask_parity import stream, serialize, zero_color_key_fixture, dimensions

# Independent input samples and expected *post-Decode* output colors/alpha.
# RGB's key includes both endpoint bands and excludes the three one-channel
# out-of-range bands. Mixed Decode flips red and blue, not green. Gray uses
# an inverse Decode and includes the exact two endpoints 64/96.
SPECS = {
    "A": (8, 65, 24, 3,
          [(30, 200, 70), (40, 220, 90), (29, 210, 80), (35, 221, 80), (35, 210, 91)],
          [(225, 200, 185, 0), (215, 220, 165, 0), (226, 210, 175, 255),
           (220, 221, 175, 255), (220, 210, 164, 255)]),
    "B": (9, 67, 26, 1, [(63,), (64,), (96,), (97,)],
          [(192, 192, 192, 255), (191, 191, 191, 0),
           (159, 159, 159, 0), (158, 158, 158, 255)]),
    "C": (10, 31, 18, 3, [(80, 180, 60)], [(80, 180, 60, 255)]),
}
BAD = {
    "count": "invalid PDF color-key mask range count",
    "negative": "invalid PDF color-key mask bounds",
    "too_high": "invalid PDF color-key mask bounds",
    "descending": "invalid PDF color-key mask bounds",
    "float": "invalid PDF color-key mask bounds",
    "nested": "invalid PDF color-key mask bounds",
    "indirect": "invalid PDF color-key mask bounds",
    "null": "invalid PDF color-key mask bounds",
    "decode": "unsupported PDF image decode array",
    "none_conflict": "unsupported PDF image color-key/explicit mask",
    "soft_conflict": "unsupported PDF image color-key/explicit mask",
    "soft_nested": "unsupported PDF image color-key/explicit mask",
    "predictor": "unsupported PDF explicit mask parameters",
    "other_filter": "unsupported PDF explicit mask filter",
    "short": "invalid uncompressed image samples",
    "expansion": "PDF image/content expansion limit",
    "indexed": "unsupported PDF image color-key/explicit mask",
    "packed_gray": "unsupported PDF image color-key/explicit mask",
}


def image(name, mode):
    oid, w, h, n, inputs, outputs = SPECS[name]
    source = bytearray()
    expected = bytearray()
    for y in range(h):
        for x in range(w):
            band = x * len(inputs) // w
            source.extend(inputs[band])
            expected.extend(outputs[band])
    cs = "/DeviceRGB" if n == 3 else "/DeviceGray"
    bits = 8
    extra = {
        "A": "/Mask [30 40 200 220 70 90] /Decode [1 0 0 1 1 0]",
        "B": "/Mask [64 96] /Decode [1 0] /Filter /FlateDecode",
        "C": "",
    }[name]
    if name == "B":
        source = zlib.compress(source)
    if name == "A":
        invalid_bounds = {
            "count": "[30 40 200 220]",
            "negative": "[-1 40 200 220 70 90]",
            "too_high": "[30 256 200 220 70 90]",
            "descending": "[40 30 200 220 70 90]",
            "float": "[30.5 40 200 220 70 90]",
            "nested": "[[30 40] 40 200 220 70 90]",
            "indirect": "[11 0 R 40 200 220 70 90]",
            "null": "[null 40 200 220 70 90]",
        }
        if mode in invalid_bounds:
            extra = "/Mask " + invalid_bounds[mode] + " /Decode [1 0 0 1 1 0]"
        elif mode == "decode":
            extra = "/Mask [30 40 200 220 70 90] /Decode [0.2 1 0 1 1 0]"
        elif mode == "none_conflict":
            extra += " /SMask /None"
        elif mode == "soft_conflict":
            extra += " /SMask 12 0 R"
        elif mode == "soft_nested":
            extra = "/SMask 12 0 R"
        elif mode == "predictor":
            source = zlib.compress(source)
            extra += " /Filter /FlateDecode /DecodeParms << /Predictor 1 >>"
        elif mode == "other_filter":
            source = source.hex().encode() + b">"
            extra += " /Filter /ASCIIHexDecode"
        elif mode == "short":
            source = source[:-1]
        elif mode == "expansion":
            source = zlib.compress(source + b"\x00")
            extra += " /Filter /FlateDecode"
        elif mode == "indexed":
            cs = "[/Indexed /DeviceRGB 1 <000000ffffff>]"
            extra = "/Mask [0 0]"
            source = bytes((i % 2 for i in range(w * h)))
        elif mode == "packed_gray":
            cs = "/DeviceGray"
            bits = 4
            extra = "/Mask [0 0]"
            source = bytes([0x12]) * (((w * bits + 7) // 8) * h)
    return (
        stream(f"/Type /XObject /Subtype /Image /Width {w} /Height {h} "
               f"/ColorSpace {cs} /BitsPerComponent {bits} {extra}", source),
        {"id": oid, "name": name, "width": w, "height": h,
         "mime": "image/webp", "color_key": name != "C",
         "rgba": name != "C", "raw": base64.b64encode(expected).decode()},
    )


def fixture(mode="good"):
    res = ("/Resources << /Font << /F1 5 0 R >> "
           "/XObject << /A 8 0 R /B 9 0 R /C 10 0 R >> >>")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 500 500] >>",
        f"<< /Type /Page /Parent 2 0 R /Contents 6 0 R {res} >>".encode(),
        f"<< /Type /Page /Parent 2 0 R /Contents 7 0 R {res} >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        stream("", b"BT /F1 12 Tf 20 400 Td (Color key page one) Tj ET\n"
                   b"q 100 0 0 35 20 100 cm /A Do Q\n"
                   b"q 110 0 0 50 150 100 cm /B Do Q\n"
                   b"q 60 0 0 40 300 100 cm /C Do Q"),
        stream("", b"BT /F1 12 Tf 20 400 Td (Color key page two) Tj ET\n"
                   b"q 105 0 0 55 20 100 cm /B Do Q\n"
                   b"q 115 0 0 45 150 100 cm /A Do Q\n"
                   b"q 65 0 0 35 20 200 cm /C Do Q"),
    ]
    meta = {}
    for name, (oid, *_rest) in SPECS.items():
        assert len(objects) + 1 == oid
        obj, expected = image(name, mode)
        objects.append(obj)
        meta[name] = expected
    # Negative-only objects. A direct integer bound is required (not a ref),
    # and a soft mask's own color key must never be accepted through recursion.
    objects.append(b"30")
    objects.append(stream("/Type /XObject /Subtype /Image /ColorSpace /DeviceGray "
                          "/Width 65 /Height 24 /BitsPerComponent 8 /Mask [64 96]",
                          bytes([80]) * (65 * 24)))
    pages = [
        {"page": 1, "text": "Color key page one", "images": [meta[x] for x in ("A", "B", "C")]},
        {"page": 2, "text": "Color key page two", "images": [meta[x] for x in ("B", "A", "C")]},
    ]
    return serialize(objects), pages


def zero():
    data, pages = zero_color_key_fixture()
    for page in pages:
        for im in page["images"]:
            im["id"] = {"A": 8, "B": 10, "C": 12, "D": 14}[im["name"]]
            im["color_key"] = im["name"] == "A"
            im["rgba"] = im["color_key"] or im["masked"]
    return data, pages


def fixed():
    # Expectation regeneration checks explicit independent hard-coded samples,
    # while fixtures pin exact bytes across zlib library versions.
    saved = json.loads((pathlib.Path(__file__).parent / "pdf_color_key_fixture.json").read_text())
    assert [x["name"] for x in saved] == ["normal", "zero"]
    hashes = {
        "normal": "7178eb0c83a57a25d49b880baaaadda88eef2f87b450ad3d9b584a5003d6c1ed",
        "zero": "603dc3a10ec7d2acfb9f98c793d78c181a4a17b426159d7aac6e7f853bcf7403",
    }
    for record, generated in zip(saved, [fixture(), zero()]):
        initial = base64.b64decode(record["initial"], validate=True)
        assert hashlib.sha256(initial).hexdigest() == record["sha256"] == hashes[record["name"]]
        assert record["pages"] == generated[1]
    return saved


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    saved = fixed()
    for record in saved:
        (out / (record["name"] + ".pdf")).write_bytes(base64.b64decode(record["initial"]))
    (out / "expected.json").write_text(json.dumps(saved, indent=2) + "\n")
    for name in BAD:
        (out / (name + ".pdf")).write_bytes(fixture(name)[0])
    print("Generated independent synthetic color-key fixtures")


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def validate(res, pages, baseline):
    assert not res.get("isError"), res
    idx = 1
    for page in pages:
        for im in page["images"]:
            if baseline and im["color_key"]:
                continue
            block = res["content"][idx]
            assert block["type"] == "image" and block["mimeType"] == im["mime"], block
            assert dimensions(block["data"]) == (im["width"], im["height"]), block
            idx += 1
        block = res["content"][idx]
        assert block["type"] == "text", block
        expected = f"<!-- Page: {page['page']} -->\n{page['text']}"
        if baseline:
            assert expected in block["text"], block
            assert "PDF image extraction incomplete" in block["text"], block
            assert "unsupported PDF image color-key/explicit mask" in block["text"], block
        else:
            assert block["text"].strip() == expected, block
        idx += 1
    assert idx == len(res["content"]), res


def run(root, device, call, baseline=False, output=None):
    def read(file, **args):
        return call("read_file", {"deviceId": device, "path": file.name, **args})
    saved = fixed()
    for record in saved:
        name, pages = record["name"], record["pages"]
        good = root / f"color-key-{name}.pdf"
        initial = base64.b64decode(record["initial"])
        good.write_bytes(initial)
        good.chmod(0o640)
        before = good.stat().st_mtime_ns
        for i, (args, expected) in enumerate((
            ({}, pages),
            ({"offset": 1, "length": 1}, pages[1:]),
            ({"offset": 0, "length": 1}, pages[:1]),
        )):
            result = read(good, **args)
            validate(result, expected, baseline)
            check(f"color key {'exact24 baseline omissions' if baseline else 'candidate'} {name} case {i}", True)
            if output:
                (output / f"{name}-{i}.json").write_text(json.dumps(result))
        check(f"{name} color-key read preserves bytes, mode and mtime",
              good.read_bytes() == initial and good.stat().st_mode & 0o777 == 0o640
              and good.stat().st_mtime_ns == before)
    if not baseline:
        for name, reason in BAD.items():
            bad = root / f"color-key-{name}.pdf"
            initial, _ = fixture(name)
            bad.write_bytes(initial)
            bad.chmod(0o640)
            before = bad.stat().st_mtime_ns
            result = read(bad, offset=0, length=1)
            images = [x for x in result.get("content", []) if x["type"] == "image"]
            texts = "\n".join(x.get("text", "") for x in result.get("content", []))
            check("bounded color-key refusal " + name,
                  not result.get("isError") and len(images) == 2
                  and [dimensions(x["data"]) for x in images] == [(67, 26), (31, 18)]
                  and "Color key page one" in texts and "PDF image extraction incomplete" in texts
                  and reason in texts and bad.read_bytes() == initial
                  and bad.stat().st_mode & 0o777 == 0o640 and bad.stat().st_mtime_ns == before)
        validate(read(root / "color-key-normal.pdf", offset=0, length=1), saved[0]["pages"][:1], False)
        check("valid color-key remains readable after denials", True)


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
    with tempfile.TemporaryDirectory(prefix="aic-pdf-color-key-") as td:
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
            log = start(bin_dir / "agent", [base, root, "pdf-color-key-fixture",
                        "--state-dir", lab / "agent-state"], "Pairing code:")
            assert req("/device/approve", {"user_code": re.search(r"Pairing code: ([A-Z0-9]+)", log).group(1)})[0] == 200
            device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                          if d["device_name"] == "pdf-color-key-fixture" and d["status"] == "online"), None))
            rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                "clientInfo": {"name": "pdf-color-key-fixture", "version": "1"}})
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
            run(root, device, call, baseline, output)
            result = call("read_file", {"deviceId": device, "path": "../outside.pdf"})
            check("outside color-key PDF remains inaccessible and unchanged",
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
