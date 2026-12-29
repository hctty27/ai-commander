"""One-shot same-profile direct Executor benchmark for ordinary dense XLSX reads.

Run the exact baseline and candidate performance_driver builds on one Linux
runner. Fixtures are synthetic and contain no marker escapes or literal CR.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import select
import statistics
import subprocess
import sys
import tempfile
import zipfile

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
ROUNDS = 3
SAMPLES = 40
WARMUPS = 5


def col(n):
    result = ""
    while n:
        n, rem = divmod(n - 1, 26)
        result = chr(65 + rem) + result
    return result


def value_at(kind, r, c):
    v = (r + c) % 8
    return "" if kind == "shared" and v == 7 else f"plain {v}"


def fixture(base, out, kind, rows, cols):
    data = []
    for r in range(1, rows + 1):
        cells = []
        for c in range(1, cols + 1):
            pos = f"{col(c)}{r}"
            if kind == "shared":
                cells.append(f'<c r="{pos}" t="s"><v>{(r+c)%8}</v></c>')
            else:
                cells.append(f'<c r="{pos}" t="inlineStr"><is><t>{value_at(kind,r,c)}</t></is></c>')
        data.append(f'<row r="{r}">' + "".join(cells) + "</row>")
    sheet = (
        f'<worksheet xmlns="{NS}"><dimension ref="A1:{col(cols)}{rows}"/>'
        "<sheetData>" + "".join(data) + "</sheetData></worksheet>"
    ).encode("utf-8")
    assert len(sheet) <= 1024 * 1024 and rows * cols <= 100000
    if kind == "shared":
        parts = [f"<si><t>plain {i}</t></si>" for i in range(7)] + ["<si><t/></si>"]
        shared = (
            f'<sst xmlns="{NS}" count="{rows*cols}" uniqueCount="8">'
            + "".join(parts) + "</sst>"
        ).encode("utf-8")
    else:
        # Keep the harmless existing sharedStrings relationship but no entries:
        # this worksheet uses only inline strings.
        shared = f'<sst xmlns="{NS}" count="0" uniqueCount="0"></sst>'.encode("utf-8")
    with zipfile.ZipFile(base) as old, zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as new:
        for name in old.namelist():
            if name == "xl/worksheets/sheet1.xml":
                raw = sheet
            elif name == "xl/sharedStrings.xml":
                raw = shared
            else:
                raw = old.read(name)
            new.writestr(name, raw)
    assert out.stat().st_size <= 1024 * 1024, "compressed XLSX exceeds read_file limit"
    with zipfile.ZipFile(out) as package:
        assert len(package.infolist()) <= 512
        assert sum(p.file_size for p in package.infolist()) <= 32 * 1024 * 1024
    print("FIXTURE", kind, rows, cols, len(sheet), out.stat().st_size,
          hashlib.sha256(out.read_bytes()).hexdigest(), flush=True)


class Driver:
    def __init__(self, binary, root):
        self.log = tempfile.TemporaryFile(mode="w+b")
        self.proc = subprocess.Popen(
            [str(binary), str(root)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
            text=True, bufsize=1,
        )
        if hasattr(os, "sched_setaffinity"):
            try:
                os.sched_setaffinity(self.proc.pid, {min(os.sched_getaffinity(0))})
            except OSError as exc:
                print("CPU affinity unavailable:", exc, flush=True)
        try:
            assert self.recv() == {"ready": True}
        except Exception:
            self.close()
            raise

    def recv(self):
        assert select.select([self.proc.stdout], [], [], 30)[0], "driver timed out"
        line = self.proc.stdout.readline()
        if not line:
            self.log.seek(0)
            raise AssertionError(self.log.read().decode("utf-8", "replace")[-4000:])
        return json.loads(line)

    def invoke(self, args):
        self.proc.stdin.write(json.dumps({"name": "read_file", "args": args}) + "\n")
        self.proc.stdin.flush()
        answer = self.recv()
        assert answer["service_ns"] > 0
        result = answer["result"]
        assert not result.get("isError"), result
        return result, answer["service_ns"] / 1e6

    def hwm_kib(self):
        s = Path(f"/proc/{self.proc.pid}/status").read_text()
        return int(re.search(r"^VmHWM:\s+(\d+)\s+kB$", s, re.MULTILINE).group(1))

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        self.log.close()


def stats(samples):
    ordered = sorted(samples)
    return {
        "p50_ms": statistics.median(ordered),
        "p95_ms": ordered[math.ceil(len(ordered) * .95) - 1],
    }


def run_scenario(root, binaries, kind, cols, range_start, range_end, offset, length):
    # Keep even the unpaginated requested range inside the conservative
    # 10,000-cell budget. The physical sheet still approaches one MiB.
    assert 1 <= range_start <= range_end <= 1250
    range_rows = range_end - range_start + 1
    assert range_rows * cols <= 10000
    assert 0 <= offset and 0 < length <= range_rows - offset
    args = {
        "path": f"dense_{kind}.xlsx",
        "range": f"Escapes!A{range_start}:{col(cols)}{range_end}",
        "offset": offset, "length": length,
    }
    drivers = {}
    rows = []
    expected_result = None
    randomizer = random.Random(20261225 + range_start + offset + cols)
    try:
        for name, binary in binaries.items():
            drivers[name] = Driver(binary, root)
        first = range_start + offset
        expected_rows = [
            [value_at(kind, r, c) for c in range(1, cols + 1)]
            for r in range(first, first + length)
        ]
        expected_payload = json.dumps(expected_rows, separators=(",", ":")).encode("utf-8")
        assert len(expected_payload) <= 500000, "expected XLSX payload exceeds response cap"
        for round_no in range(ROUNDS):
            times = {name: [] for name in drivers}
            for i in range(WARMUPS + SAMPLES):
                order = list(drivers)
                randomizer.shuffle(order)
                for name in order:
                    result, elapsed = drivers[name].invoke(args)
                    if expected_result is None:
                        actual_rows = json.loads(result["content"][0]["text"].rsplit("\n\n", 1)[1])
                        assert actual_rows == expected_rows, "unexpected fixture values or extent"
                        expected_result = result
                    else:
                        assert result == expected_result, "exact result changed"
                    if i >= WARMUPS:
                        times[name].append(elapsed)
            summary = {name: stats(v) for name, v in times.items()}
            ratio = {
                metric: summary["candidate"][metric] / summary["baseline"][metric]
                for metric in ("p50_ms", "p95_ms")
            }
            row = {"round": round_no + 1, "stats": summary, "ratio": ratio, "samples_ms": times}
            rows.append(row)
            print("ROUND", kind, offset, length, json.dumps({k:v for k,v in row.items() if k!="samples_ms"}), flush=True)
        hwm = {name: driver.hwm_kib() for name, driver in drivers.items()}
        # Two of three independent interleaved blocks must show an actual
        # >5% regression for the ordinary-page timing gate to fail.
        regression = any(
            sum(r["ratio"][metric] > 1.05 for r in rows) >= 2
            for metric in ("p50_ms", "p95_ms")
        )
        memory_delta = hwm["candidate"] - hwm["baseline"]
        report = {
            "kind": kind, "range_start": range_start, "range_end": range_end,
            "offset": offset, "length": length, "columns": cols,
            "exact_response_parity": True, "rounds": rows, "VmHWM_KiB": hwm,
            "VmHWM_delta_KiB": memory_delta, "timing_gate_failed": regression,
            "memory_review_needed": memory_delta > 1024,
        }
        print("SCENARIO", json.dumps({k:v for k,v in report.items() if k!="rounds"}), flush=True)
        return report
    finally:
        for driver in drivers.values():
            driver.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("baseline_driver", type=Path)
    parser.add_argument("candidate_driver", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    binaries = {
        "baseline": args.baseline_driver.resolve(strict=True),
        "candidate": args.candidate_driver.resolve(strict=True),
    }
    for name, binary in binaries.items():
        print("DRIVER", name, hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
    print("CPU", Path("/proc/cpuinfo").read_text().split("model name\t: ",1)[-1].splitlines()[0], flush=True)
    with tempfile.TemporaryDirectory(prefix="aic-excel-read-bench-") as temp:
        root = Path(temp)
        base = root / "base.xlsx"
        generator = Path(__file__).resolve().with_name("excel_escape_fixture.py")
        subprocess.run([sys.executable, str(generator), str(base)], check=True)
        fixture(base, root / "dense_shared.xlsx", "shared", 1250, 25)
        fixture(base, root / "dense_inline.xlsx", "inline", 1250, 15)
        reports = [
            run_scenario(root, binaries, kind, cols, start, end, offset, length)
            for kind, cols in (("shared", 25), ("inline", 15))
            for start, end, offset, length in (
                (1, 10000 // cols, 0, 10000 // cols),
                (601, 1000, 13, 20),
            )
        ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(reports, indent=2) + "\n")
    # Memory is surfaced explicitly; allocator/OS variation needs independent
    # review. No measured >5% timing regression is silently accepted.
    if any(r["timing_gate_failed"] for r in reports):
        raise SystemExit("ordinary XLSX timing gate failed; do not promote")
    print("PASS all ordinary XLSX timing gates; review measured memory before promotion", flush=True)


if __name__ == "__main__":
    main()
