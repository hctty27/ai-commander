"""Native Linux timestamp regression: frozen original vs candidate CI51936186170.
GNU stat birthtime provides independent same-inode nanosecond provenance.
Compare the entire native wire; do not normalize the reported dates.
"""
import datetime
import json
import math
import os
import pathlib
import re
import subprocess
import tempfile

EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
BIN = pathlib.Path(os.environ.get("AIC_FILE_VIEW_REFERENCE",
    pathlib.Path(__file__).resolve().parents[1] / "target/debug/examples/file_view_reference")).resolve()


def stamp(ns):
    sec, nano = divmod(ns, 1_000_000_000)
    ms = float(sec) * 1000.0 + float(nano) / 1_000_000.0
    low = math.floor(ms)
    rounded = low + int(ms - low >= 0.5)
    return (EPOCH + datetime.timedelta(milliseconds=rounded)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def snapshot(p):
    before = p.stat()
    raw = subprocess.check_output(["stat", "--format=%d:%i:%w", "--", str(p)],
                                  text=True, env={**os.environ, "TZ": "UTC", "LC_ALL": "C"}).strip()
    dev, ino, birth = raw.split(":", 2)
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.(\d{9}) \+0000", birth)
    assert match, ("fixture filesystem must expose nanosecond birthtime", p, birth)
    dt = datetime.datetime.strptime(match[1], "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    delta = dt - EPOCH
    bns = (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int(match[2])
    after = p.stat()
    keys = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_atime_ns)
    assert keys(before) == keys(after) and (int(dev), int(ino)) == (after.st_dev, after.st_ino)
    return after, bns


def put_times(p, m, a):
    os.utime(p, ns=(a, m))
    st = p.stat()
    assert (st.st_mtime_ns, st.st_atime_ns) == (m, a), (p, m, a)


def full_wire(p, st, birth):
    directory = p.is_dir()
    text = (f"size: {st.st_size}\ncreated: {json.dumps(stamp(birth))}\n"
            f"modified: {json.dumps(stamp(st.st_mtime_ns))}\naccessed: {json.dumps(stamp(st.st_atime_ns))}\n"
            f"isDirectory: {str(directory).lower()}\nisFile: {str(not directory).lower()}\n"
            f"permissions: {st.st_mode & 0o777:03o}\nfileType: {'directory' if directory else 'text'}")
    if not directory:
        text += "\nlineCount: 2\nlastLine: 1\nappendPosition: 2"
    return {"content": [{"type": "text", "text": text}]}


def main():
    with tempfile.TemporaryDirectory(prefix="aic-file-date-native-") as td:
        lab = pathlib.Path(td)
        root = lab / "allowed"
        root.mkdir()
        fixtures = []
        offsets = [0,100_000,400_000,499_800,499_999,500_000,500_001,600_000,
                   999_000,999_400,999_499,999_500,999_600,999_400_000,
                   999_499_999,999_500_000,999_600_000]
        for i, off in enumerate(offsets):
            p = root / f"positive-{i}.txt"
            p.write_bytes(b"alpha\nbeta\n")
            p.chmod(0o600)
            put_times(p, 1_800_000_000_000_000_000 + off,
                      1_900_000_000_000_000_000 + offsets[-1-i])
            fixtures.append(p)
        for i, (m, a) in enumerate([(-1_600_000,-500_000),(-1_500_000,-1_400_000),
                  (-600_000,-1_500_000),(-500_000,-600_000),(-400_000,-400_000),
                  (-999_600_000,-999_500_000),(500_000,600_000)]):
            p = root / f"epoch-{i}"
            p.mkdir()
            p.chmod(0o700)
            put_times(p,m,a)
            fixtures.append(p)
        outside = lab / "outside.txt"
        outside.write_bytes(b"SYNTHETIC_OUTSIDE_TOKEN")
        alias = root / "outside-link"
        alias.symlink_to(outside)
        original = [snapshot(p) for p in fixtures]
        requests = [{"name": "get_file_info", "args": {"path": str(p)}} for p in fixtures + [outside,alias]]
        result = subprocess.run([str(BIN), str(root)], input=json.dumps(requests), text=True,
                                capture_output=True, check=True, timeout=60)
        wires = json.loads(result.stdout)
        assert len(wires) == len(requests)
        for i,p in enumerate(fixtures):
            st, birth = original[i]
            expected = full_wire(p, st, birth)
            assert wires[i] == expected, (p.name, wires[i], expected)
            new, actual_birth = snapshot(p)
            assert actual_birth == birth and (new.st_dev,new.st_ino,new.st_size,new.st_mode,new.st_mtime_ns,new.st_atime_ns) == (st.st_dev,st.st_ino,st.st_size,st.st_mode,st.st_mtime_ns,st.st_atime_ns)
            print("PASS complete file-info timestamp wire",p.name,flush=True)
        for denied in wires[-2:]:
            assert denied.get("isError") is True and "SYNTHETIC_OUTSIDE_TOKEN" not in json.dumps(denied)
        assert outside.read_bytes() == b"SYNTHETIC_OUTSIDE_TOKEN" and alias.readlink() == outside
        assert all(p.read_bytes() == b"alpha\nbeta\n" for p in fixtures if p.is_file())
        print("PASS strict outside/alias denial and exact unchanged source bytes",flush=True)


if __name__ == "__main__":
    main()
