"""Native-only stage51 metadata count regression. No timing or Node dependency.
Run in generic Linux CI on freshly built file_view_reference; when stage52 is
integrated, select --rounded-timestamps explicitly (not auto-detected).
The fixture bytes are the exact independently verified focused stage51 corpus.
"""
import argparse
import datetime
import json
import math
import os
import pathlib
import re
import subprocess
import tempfile
from text_metadata_count_probe import LIMIT, seed, fingerprint

def checked(label, condition, details=None):
    assert condition, (label, details)
    print("PASS", label, flush=True)

def stamp(ns, rounded):
    if rounded:
        ms = float(ns // 1_000_000_000) * 1000 + float(ns % 1_000_000_000) / 1_000_000
        ms = math.floor(ms) + (ms - math.floor(ms) >= 0.5)
    else:
        ms = ns // 1_000_000
    utc = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    return json.dumps((utc + datetime.timedelta(milliseconds=ms)).isoformat(timespec="milliseconds").replace("+00:00", "Z"))

def birth_ns(p):
    # GNU stat retrieves the filesystem birth time without opening the content.
    sec, display = subprocess.check_output(["stat", "-c", "%W %w", str(p)], text=True).strip().split(" ", 1)
    fraction = re.search(r"\.([0-9]{9}) ", display)
    assert int(sec) > 0 and fraction, (p.name, sec, display)
    return int(sec) * 1_000_000_000 + int(fraction.group(1))

def expected(p, rounded):
    st = p.stat()
    body = (f"size: {st.st_size}\ncreated: {stamp(birth_ns(p), rounded)}"
            f"\nmodified: {stamp(st.st_mtime_ns, rounded)}\naccessed: {stamp(st.st_atime_ns, rounded)}"
            "\nisDirectory: false\nisFile: true\npermissions: 600")
    if p.name == "binary-control.txt":
        body += "\nfileType: binary\nisBinary: true"
    else:
        body += "\nfileType: text"
        if st.st_size < LIMIT:
            data = p.read_bytes()
            if data.startswith(b"\xff\xfe"):
                data = data[2:]
                decoded = data[:len(data)//2*2].decode("utf-16-le", errors="replace")
            else:
                decoded = data.decode("utf-8", errors="replace")
            # Independent decoded regex split, not the raw candidate scan.
            # A terminal break ends the last line; empty input has zero lines.
            n = len(re.split(r"\r\n|\r|\n", decoded)) if decoded else 0
            if decoded.endswith(("\n", "\r")):
                n -= 1
            body += f"\nlineCount: {n}\nlastLine: {n-1}\nappendPosition: {n}"
    return {"content": [{"type": "text", "text": body}]}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", type=pathlib.Path, required=True)
    parser.add_argument("--rounded-timestamps", action="store_true")
    args = parser.parse_args()
    assert os.geteuid() != 0
    with tempfile.TemporaryDirectory(prefix="aic-meta-native-") as tmp:
        lab = pathlib.Path(tmp)
        root = lab / "allowed"
        paths = seed(root)
        assert len(paths) == 22
        outside = lab / "outside.txt"
        outside.write_text("SYNTHETIC_OUTSIDE_TOKEN")
        alias = root / "outside-link.txt"
        alias.symlink_to(outside)
        before = {p: fingerprint(p) for p in [*paths, outside]}
        gold = [expected(p, args.rounded_timestamps) for p in paths]
        # Explicit count sanity gates: no expectation from running candidate.
        by_name = dict(zip((p.name for p in paths), gold))
        for name in ("at-limit.txt", "over-limit.txt", "binary-control.txt"):
            assert "lineCount:" not in by_name[name]["content"][0]["text"]
        assert "\nlineCount: 0\nlastLine: -1\nappendPosition: 0" in by_name["empty.txt"]["content"][0]["text"]
        calls = [{"name": "get_file_info", "args": {"path": str(p)}} for p in [*paths, outside, alias, paths[0]]]
        res = subprocess.run([str(args.reference.resolve()), str(root)], input=json.dumps(calls), capture_output=True, text=True, timeout=120, check=True)
        rows = json.loads(res.stdout)
        assert len(rows) == len(calls)
        for p, want, got in zip(paths, gold, rows):
            checked(p.name + " exact complete native count metadata wire", got == want, (got, want))
        for name, row in zip(("outside", "alias"), rows[-3:-1]):
            checked(name + " strict refusal", row.get("isError") is True and "SYNTHETIC_OUTSIDE_TOKEN" not in json.dumps(row), row)
        checked("recovery after refusals", rows[-1] == gold[0])
        checked("source bytes, inode, mode, mtime and alias unchanged", all(fingerprint(p) == v for p, v in before.items()) and alias.readlink() == outside)

if __name__ == "__main__":
    main()
