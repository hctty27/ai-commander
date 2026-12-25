"""Synthetic ordinary same-size 1-bit PDF explicit mask differential.

Generate the PDF bytes and independent pixel expectations without any PDF
parser or the candidate. Use the frozen upstream oracle before testing the
native baseline or candidate. No external files, images, or credentials.
"""
import argparse
import base64
import hashlib
import json
import pathlib
import os
import re
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zlib

RGB = ((235, 30, 45), (30, 215, 80), (35, 75, 210))
GRAY = (40, 110, 200)
# Base images are constant RGB/gray bands. The stencil is an independent
# two-dimensional bit pattern; its padding bits alternate at every row.
SPECS = (
    ("A", 65, 24, 3, False, False, None),
    ("B", 67, 26, 1, True, True, "1 0"),
    ("C", 69, 22, 3, False, True, "0 1"),
    ("D", 31, 18, 3, False, False, None),
)
IDS = {"A": 8, "B": 10, "C": 12, "D": 14}
BAD = {
    "geometry": "unsupported PDF explicit mask geometry",
    "subtype": "unsupported PDF explicit mask subtype or flag",
    "flag_false": "unsupported PDF explicit mask subtype or flag",
    "flag_number": "unsupported PDF explicit mask subtype or flag",
    "bit_depth": "unsupported PDF explicit mask bit depth",
    "color_space": "unsupported PDF explicit mask nesting or color space",
    "nested": "unsupported PDF explicit mask nesting or color space",
    "matte": "unsupported PDF explicit mask nesting or color space",
    "decode": "unsupported PDF explicit mask decode array",
    "predictor": "unsupported PDF explicit mask parameters",
    "short": "PDF explicit mask sample length mismatch",
    "raw_long": "PDF content expansion limit",
    "flate_expansion": "PDF image/content expansion limit",
    "other_filter": "unsupported PDF explicit mask filter",
    "color_key": "unsupported PDF image color-key/explicit mask",
    "none_conflict": "unsupported PDF image color-key/explicit mask",
    "soft_conflict": "unsupported PDF image color-key/explicit mask",
    "soft_nested": "unsupported PDF image color-key/explicit mask",
    "packed_gray_base": "unsupported PDF image color-key/explicit mask",
    "standalone_stencil": None,
}


def stream(dictionary, data):
    return (f"<< /Length {len(data)} {dictionary} >>\nstream\n".encode()
            + data + b"\nendstream")


def serialize(objects):
    out = bytearray(b"%PDF-1.5\n%\x81\x81\x81\x81\n")
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode())
    out.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\n"
               f"startxref\n{xref}\n%%EOF\n".encode())
    return bytes(out)


def expected_samples(w, h, n, masked, reverse):
    samples, raw = bytearray(), bytearray()
    for y in range(h):
        for x in range(w):
            band = x * 3 // w
            rgb = RGB[band] if n == 3 else (GRAY[band],) * 3
            samples.extend(rgb[:n])
            # The expected alpha comes from the geometric region, not from
            # decoding the generated packed bytes or any implementation.
            transparent = masked and bool((band + y * 2 // h) % 2) != reverse
            raw.extend((*rgb, 0 if transparent else 255))
    return bytes(samples), bytes(raw)


def stencil_bytes(w, h):
    row = (w + 7) // 8
    buf = bytearray()
    for y in range(h):
        bits = bytearray([255 if y % 2 == 0 else 0] * row)
        for x in range(w):
            flag = 1 << (7 - x % 8)
            if (x * 3 // w + y * 2 // h) % 2:
                bits[x // 8] |= flag
            else:
                bits[x // 8] &= 255 ^ flag
        buf.extend(bits)
    return bytes(buf)


def image(name, w, h, n, reverse, compressed, decode, mode):
    masked = name != "D"
    samples, expected = expected_samples(w, h, n, masked, reverse)
    image_cs = "DeviceRGB" if n == 3 else "DeviceGray"
    base_bits = 8
    base_extra = f"/Mask {IDS[name] + 1} 0 R" if masked else ""
    if name == "A":
        if mode == "color_key":
            base_extra = "/Mask [0 0 0 0 0 0]"
        elif mode == "none_conflict":
            base_extra += " /SMask /None"
        elif mode == "soft_conflict":
            base_extra += " /SMask 15 0 R"
        elif mode == "soft_nested":
            base_extra = "/SMask 15 0 R"
        elif mode == "packed_gray_base":
            base_bits = 2
            image_cs = "DeviceGray"
    if compressed:
        samples = zlib.compress(samples)
        base_extra += " /Filter /FlateDecode"
    base = stream(f"/Type /XObject /Subtype /Image /Width {w} /Height {h} "
                  f"/ColorSpace /{image_cs} /BitsPerComponent {base_bits} {base_extra}", samples)
    meta = {"name": name, "width": w, "height": h, "mime": "image/webp",
            "masked": masked, "raw": base64.b64encode(expected).decode()}
    if not masked:
        return base, meta, None
    packed = stencil_bytes(w, h)
    mw, subtype, flag = w, "Image", "true"
    bpc = "" if name == "B" else "/BitsPerComponent 1"
    extra = f"/Decode [{decode}]" if decode is not None else ""
    if name == "A":
        if mode == "geometry":
            mw -= 1
        elif mode == "subtype":
            subtype = "Form"
        elif mode == "flag_false":
            flag = "false"
        elif mode == "flag_number":
            flag = "1"
        elif mode == "bit_depth":
            bpc = "/BitsPerComponent 2"
        elif mode == "color_space":
            extra += " /ColorSpace /DeviceGray"
        elif mode == "nested":
            extra += " /Mask 9 0 R"
        elif mode == "matte":
            extra += " /Matte [0]"
        elif mode == "decode":
            extra += " /Decode [0 0]"
        elif mode == "predictor":
            extra += " /DecodeParms << /Predictor 1 >>"
        elif mode == "short":
            packed = packed[:-1]
        elif mode in ("raw_long", "flate_expansion"):
            packed += b"\x00"
        elif mode == "other_filter":
            extra += " /Filter /ASCIIHexDecode"
    if compressed or (name == "A" and mode == "flate_expansion"):
        packed = zlib.compress(packed)
        extra += " /Filter /FlateDecode"
    mask = stream(f"/Type /XObject /Subtype /{subtype} /ImageMask {flag} "
                  f"/Width {mw} /Height {h} {bpc} {extra}", packed)
    return base, meta, mask


def fixture(mode="good"):
    # Two pages, common XObjects painted in different orders and transforms,
    # one unmasked control on each page. Masks are never painted separately
    # except the explicit negative standalone_stencil case.
    res = "/Resources << /Font << /F1 5 0 R >> /XObject << " + (
        " ".join(f"/{name} {i} 0 R" for name, i in IDS.items())
        + " /Stencil 9 0 R >> >>"
    )
    first = "Stencil" if mode == "standalone_stencil" else "A"
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 500 500] >>",
        f"<< /Type /Page /Parent 2 0 R /Contents 6 0 R {res} >>".encode(),
        f"<< /Type /Page /Parent 2 0 R /Contents 7 0 R {res} >>".encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        stream("", f"BT /F1 12 Tf 20 400 Td (Mask page one) Tj ET\n"
                   f"q 100 0 0 35 20 100 cm /{first} Do Q\n"
                   "q 110 0 0 50 150 100 cm /B Do Q\n"
                   "q 60 0 0 40 300 100 cm /D Do Q".encode()),
        stream("", b"BT /F1 12 Tf 20 400 Td (Mask page two) Tj ET\n"
                   b"q 90 0 0 30 10 100 cm /C Do Q\n"
                   b"q 115 0 0 45 150 100 cm /A Do Q\n"
                   b"q 105 0 0 55 300 100 cm /B Do Q\n"
                   b"q 65 0 0 35 20 200 cm /D Do Q"),
    ]
    expected = {}
    for spec in SPECS:
        base, meta, mask = image(*spec, mode)
        assert len(objects) + 1 == IDS[spec[0]]
        objects.append(base)
        expected[spec[0]] = meta
        if mask is not None:
            objects.append(mask)
    # A valid-looking 8-bit grayscale soft mask that has its own explicit
    # mask. The candidate must not make this formerly forbidden nesting valid.
    assert len(objects) + 1 == 15
    objects.append(stream("/Type /XObject /Subtype /Image /ColorSpace /DeviceGray "
                          "/Width 65 /Height 24 /BitsPerComponent 8 /Mask 9 0 R",
                          bytes([120]) * (65 * 24)))
    pages = [
        {"page": 1, "text": "Mask page one",
         "images": [expected[x] for x in ("A", "B", "D")]},
        {"page": 2, "text": "Mask page two",
         "images": [expected[x] for x in ("C", "A", "B", "D")]},
    ]
    return serialize(objects), pages


def zero_color_key_fixture():
    # This was previously a deliberately unsupported *valid* array. Its
    # all-zero RGB key matches none of A's nonblack samples, so A is opaque.
    # Keep the original synthetic PDF bytes and explicitly change only the
    # expected alpha; leave B/C's established stencil behavior untouched.
    data, pages = fixture("color_key")
    for page in pages:
        for img in page["images"]:
            if img["name"] == "A":
                _, raw = expected_samples(img["width"], img["height"], 3, False, False)
                img["masked"] = False
                img["raw"] = base64.b64encode(raw).decode()
    return data, pages


def good_fixture():
    # The checked-in bytes are fixed across different zlib builds. The
    # independently generated expectations must still agree in every pixel.
    saved = json.loads((pathlib.Path(__file__).parent / "pdf_mask_fixture.json").read_text())
    initial = base64.b64decode(saved["initial"], validate=True)
    assert hashlib.sha256(initial).hexdigest() == saved["sha256"] == "f7be9ccdc77617ad2379c1ba3ee2aaa98b00b1fee8310d2af466efc14b5ddae6"
    assert saved["pages"] == fixture()[1]
    return initial, saved["pages"]


def generate(out):
    out.mkdir(parents=True, exist_ok=True)
    pdf, pages = good_fixture()
    (out / "good.pdf").write_bytes(pdf)
    (out / "expected.json").write_text(json.dumps(pages, indent=2) + "\n")
    for name in BAD:
        (out / f"{name}.pdf").write_bytes(fixture(name)[0])
    print("Generated independent synthetic explicit-mask fixtures")


def dimensions(data):
    b = base64.b64decode(data, validate=True)
    assert b[:4] == b"RIFF" and b[8:12] == b"WEBP"
    off = 12
    while off + 8 <= len(b):
        typ = b[off:off + 4]
        n = int.from_bytes(b[off + 4:off + 8], "little")
        d = b[off + 8:off + 8 + n]
        assert len(d) == n
        if typ == b"VP8X":
            return (int.from_bytes(d[4:7], "little") + 1,
                    int.from_bytes(d[7:10], "little") + 1)
        if typ == b"VP8 " and d[3:6] == b"\x9d\x01\x2a":
            return (int.from_bytes(d[6:8], "little") & 0x3fff,
                    int.from_bytes(d[8:10], "little") & 0x3fff)
        if typ == b"VP8L" and d[0] == 0x2f:
            bits = int.from_bytes(d[1:5], "little")
            return ((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1)
        off += 8 + n + (n & 1)
    raise AssertionError("missing WebP image bitstream")


def check(label, condition):
    assert condition, label
    print("PASS", label, flush=True)


def validate_good(res, pages, baseline=False):
    assert not res.get("isError"), res
    idx = 1
    saw_note = False
    for page in pages:
        for im in page["images"]:
            if baseline and im["masked"]:
                continue
            block = res["content"][idx]
            assert block["type"] == "image" and block["mimeType"] == im["mime"], block
            assert dimensions(block["data"]) == (im["width"], im["height"]), block
            idx += 1
        block = res["content"][idx]
        assert block["type"] == "text", block
        expected_text = f"<!-- Page: {page['page']} -->\n{page['text']}"
        if baseline:
            assert expected_text in block["text"], block
            saw_note |= "PDF image extraction incomplete" in block["text"]
        else:
            assert block["text"].strip() == expected_text, block
        idx += 1
    assert idx == len(res["content"]), res
    if baseline:
        assert saw_note and any("unsupported PDF image color-key/explicit mask" in x.get("text", "")
                               for x in res["content"]), res


def run(root, device, call, baseline=False, output=None):
    source, pages = good_fixture()
    good = root / "explicit-mask-good.pdf"
    good.write_bytes(source)
    good.chmod(0o640)
    def read(file, **args):
        return call("read_file", {"deviceId": device, "path": file.name, **args})
    for i, (args, expected) in enumerate((
        ({}, pages),
        ({"offset": 1, "length": 1}, pages[1:]),
        ({"offset": 0, "length": 1}, pages[:1]),
    )):
        result = read(good, **args)
        validate_good(result, expected, baseline)
        check(f"explicit mask {'baseline omissions' if baseline else 'candidate'} page order case {i}", True)
        if output:
            (output / f"case-{i}.json").write_text(json.dumps(result))
    check("good explicit-mask PDF read preserves exact bytes and mode",
          good.read_bytes() == source and good.stat().st_mode & 0o777 == 0o640)
    if not baseline:
        for name, reason in BAD.items():
            bad = root / f"explicit-mask-{name}.pdf"
            if name == "color_key":
                data, expected_color_key = zero_color_key_fixture()
            else:
                data, _ = fixture(name)
            bad.write_bytes(data)
            bad.chmod(0o640)
            result = read(bad, offset=0, length=1)
            if name == "color_key":
                # The exact24 refusal remains covered by the separate color-key
                # baseline differential; this one legal case now succeeds.
                validate_good(result, expected_color_key[:1])
                check("valid zero-range RGB color key succeeds and preserves bytes and mode",
                      bad.read_bytes() == data and bad.stat().st_mode & 0o777 == 0o640)
                continue
            images = [x for x in result.get("content", []) if x["type"] == "image"]
            texts = "\n".join(x.get("text", "") for x in result.get("content", []))
            check("bounded explicit mask refusal " + name,
                  not result.get("isError") and len(images) == 2
                  and [dimensions(x["data"]) for x in images] == [(67, 26), (31, 18)]
                  and "Mask page one" in texts and "PDF image extraction incomplete" in texts
                  and (reason is None or reason in texts)
                  and bad.read_bytes() == data and bad.stat().st_mode & 0o777 == 0o640)
        validate_good(read(good, offset=0, length=1), pages[:1])
        check("valid explicit mask remains readable after refusals", True)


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
    with tempfile.TemporaryDirectory(prefix="aic-pdf-explicit-mask-") as td:
        lab = pathlib.Path(td)
        root = lab / "allowed"
        root.mkdir()
        outside = lab / "outside.pdf"
        outside.write_bytes(good_fixture()[0])
        before = hashlib.sha256(outside.read_bytes()).digest()
        try:
            log = start(bin_dir / "server", ["127.0.0.1:0", lab / "relay.db"],
                        "isolated preview", {"AIC_TEST_OWNER_TOKEN": owner})
            base = "http://" + re.search(r"127\.0\.0\.1:\d+", log).group(0)
            log = start(bin_dir / "agent", [base, root, "pdf-explicit-mask-fixture",
                        "--state-dir", lab / "agent-state"], "Pairing code:")
            assert req("/device/approve", {"user_code": re.search(r"Pairing code: ([A-Z0-9]+)", log).group(1)})[0] == 200
            device = poll(lambda: next((d["id"] for d in req("/devices")[1]
                          if d["device_name"] == "pdf-explicit-mask-fixture" and d["status"] == "online"), None))
            rpc("initialize", {"protocolVersion": protocol, "capabilities": {},
                "clientInfo": {"name": "pdf-explicit-mask-fixture", "version": "1"}})
            req("/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"}, mcp=True)
            run(root, device, call, baseline, output)
            result = call("read_file", {"deviceId": device, "path": "../outside.pdf"})
            check("outside explicit-mask PDF remains inaccessible and unchanged",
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
