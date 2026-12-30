"""Windows release stdio benchmark. Redirect stdout to retain the raw JSON samples."""
import argparse
import ctypes
from ctypes import wintypes
import json
import math
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def fixture(root):
    files = root / 'files'
    files.mkdir(exist_ok=True)
    paths = [files / f'item{i:03}.txt' for i in range(100)]
    texts = ['\n'.join(f'file{i} line{n}' for n in range(40)) for i in range(100)]
    for path, text in zip(paths, texts):
        path.write_bytes(text.encode())
    mixed = root / "mixed"
    mixed.mkdir(exist_ok=True)
    # Alternate bounded sizes to exercise growth of reused read buffers; the
    # common needle is unique and whole result verification remains mandatory.
    for i, size in enumerate((4096, 6144, 8192, 12288, 65536, 98304, 262144, 393216) * 4):
        (mixed / f"mixed{i:03}.txt").write_bytes((b"x" * 79 + b"\n") * (size // 80))
    (mixed / "needle.txt").write_bytes(b"AIC_NATIVE_MIXED_UNIQUE_27391\n")
    return files, paths, texts, mixed


def process_cpu_ms(proc):
    if os.name == "posix":
        # /proc/PID/stat fields 14/15, after the executable name (may contain spaces).
        fields = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) * 1000 / os.sysconf("SC_CLK_TCK")
    get_times = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    get_times.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    get_times.restype = wintypes.BOOL
    created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
    if not get_times(int(proc._handle), *(ctypes.byref(t) for t in (created, exited, kernel, user))):
        raise ctypes.WinError(ctypes.get_last_error())
    ticks = lambda t: (t.dwHighDateTime << 32) | t.dwLowDateTime
    return (ticks(kernel) + ticks(user)) / 10000


def measure(exe, root, rounds):
    files, paths, texts, mixed = fixture(root.resolve(strict=True))
    start = time.perf_counter_ns()
    with subprocess.Popen([exe, 'mcp', '--confirm-local-os-user-access', '--cwd', root,
                           '--allow-dir', root], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        counter = 0

        def rpc(method, params):
            nonlocal counter
            counter += 1
            msg = dict(jsonrpc='2.0', method=method, params=params)
            if method != 'notifications/initialized':
                msg['id'] = counter
            proc.stdin.write(json.dumps(msg).encode() + b'\n')
            proc.stdin.flush()
            if 'id' in msg:
                reply = json.loads(proc.stdout.readline())
                assert reply['id'] == counter and 'result' in reply, reply
                assert not reply['result'].get('isError'), reply
                return reply['result']

        info = rpc('initialize', dict(protocolVersion='2025-11-25', capabilities={},
                                      clientInfo=dict(name='windows-bench', version='1')))
        result = dict(version=info['serverInfo']['version'], startup_ms=(time.perf_counter_ns()-start)/1e6)
        rpc('notifications/initialized', {})
        cases = [
            ('read_file', dict(path=str(paths[0]), length=32)),
            ('read_multiple_files', dict(paths=list(map(str, paths[:10])))),
            ('list_directory', dict(path=str(files), depth=1)),
        ]
        search_cases = [
            ('exact_filename_search', 'files', paths[42].name, paths[42].name),
            ('exact_content_search', 'content', 'file42 line19', paths[42].name),
        ]
        samples = {name: [] for name, _ in cases}
        samples.update({name: [] for name, *_ in search_cases})
        samples.update({"mixed_content_search": [], "terminal_short": []})
        first_read = rpc("tools/call", dict(name=cases[0][0], arguments=cases[0][1]))
        assert len(first_read["content"]) == 1
        assert first_read["content"][0]["text"].split("\n\n", 1)[1] == "\n".join(texts[0].splitlines()[:32])
        result["first_read_ms"] = (time.perf_counter_ns() - start) / 1e6
        # Sample the process itself, excluding terminal children. Keep idle
        # start/end separate from the actual measured tool workloads.
        cpu_start = process_cpu_ms(proc)
        idle_start = time.monotonic()
        time.sleep(1)
        result["idle_cpu_ms"] = process_cpu_ms(proc) - cpu_start
        result["idle_wall_ms"] = (time.monotonic() - idle_start) * 1000
        workload_cpu = process_cpu_ms(proc)
        for i in range(rounds + 1):
            for name, args in cases:
                before = time.perf_counter_ns()
                value = rpc('tools/call', dict(name=name, arguments=args))
                ms = (time.perf_counter_ns() - before) / 1e6
                parts = [c['text'] for c in value['content']]
                if name == 'read_file':
                    assert len(parts) == 1 and parts[0].split('\n\n', 1)[1] == '\n'.join(texts[0].splitlines()[:32])
                elif name == 'read_multiple_files':
                    assert len(parts) == 11
                    for j, part in enumerate(parts[1:]):
                        assert str(paths[j]) in part and part.split('\n\n', 1)[1] == texts[j]
                else:
                    assert sorted('\n'.join(parts).splitlines()) == [f'[FILE] {p.name}' for p in paths]
                if i:
                    samples[name].append(ms)
            cases_this_round = [(name, kind, pattern, expected, files)
                                for name, kind, pattern, expected in search_cases]
            if i == 0 or i % 2 == 1:
                cases_this_round.append(("mixed_content_search", "content",
                                         "AIC_NATIVE_MIXED_UNIQUE_27391", "needle.txt", mixed))
            for name, kind, pattern, expected, directory in cases_this_round:
                before = time.perf_counter_ns()
                first = rpc('tools/call', dict(name='start_search', arguments=dict(
                    path=str(directory), searchType=kind, pattern=pattern,
                    literalSearch=True, earlyTermination=False, contextLines=0)))
                session = first['structuredContent']['sessionId']
                deadline = time.monotonic() + 10
                while True:
                    page = rpc('tools/call', dict(name='get_more_search_results',
                                                  arguments=dict(sessionId=session)))
                    data = page['structuredContent']
                    if data['isComplete']:
                        break
                    assert time.monotonic() < deadline, 'search completion timed out'
                    time.sleep(.001)
                assert data['outcome'] == 'completed' and data['totalMatches'] == 1, page
                assert expected in json.dumps(page), page
                rpc('tools/call', dict(name='stop_search', arguments=dict(sessionId=session)))
                ms = (time.perf_counter_ns() - before) / 1e6
                if i:
                    samples[name].append(ms)
            # A known benign short process in this synthetic, ordinary-account
            # MCP fixture. Do not infer process success from the start response.
            before = time.perf_counter_ns()
            command = "Write-Output 'AIC_NATIVE_TERMINAL_OK'" if os.name == "nt" else "printf 'AIC_NATIVE_TERMINAL_OK\\n'"
            args = dict(command=command, timeout_ms=1000)
            if os.name == "posix":
                args["shell"] = "/bin/sh"
            first = rpc("tools/call", dict(name="start_process", arguments=args))
            pid = first["structuredContent"]["pid"]
            output = "\n".join(c["text"] for c in first["content"])
            # A slow default shell may outlive the initial bounded wait.
            # Poll the same PID to verified completion; never replay a command.
            deadline = time.monotonic() + 10
            while True:
                page = rpc("tools/call", dict(name="read_process_output",
                           arguments=dict(pid=pid, timeout_ms=1000, offset=-10, length=10)))
                observed = "\n".join(c["text"] for c in page["content"])
                if "AIC_NATIVE_TERMINAL_OK" in (output + observed) and "exit code 0" in observed:
                    break
                assert time.monotonic() < deadline, (output, observed)
                time.sleep(.003)
            ms = (time.perf_counter_ns() - before) / 1e6
            if i:
                samples["terminal_short"].append(ms)
        result["workload_cpu_ms"] = process_cpu_ms(proc) - workload_cpu
        # Query the exact child handle directly, without another process or
        # relying on inherited PATH (ordinary-account fixtures isolate it).
        if os.name == "posix":
            fields = {}
            for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in ("VmRSS", "VmHWM"):
                    fields[key] = int(value.split()[0]) * 1024
            result["working_set_bytes"] = fields["VmRSS"]
            result["peak_working_set_bytes"] = fields["VmHWM"]
        else:
            class Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            query = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
            query.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
            query.restype = wintypes.BOOL
            if not query(int(proc._handle), ctypes.byref(counters), counters.cb):
                raise ctypes.WinError(ctypes.get_last_error())
            result["working_set_bytes"] = counters.WorkingSetSize
            result["peak_working_set_bytes"] = counters.PeakWorkingSetSize
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    result['samples_ms'] = samples
    result['median_ms'] = {k: statistics.median(v) for k, v in samples.items()}
    result['p95_ms'] = {k: sorted(v)[math.ceil(len(v)*0.95)-1] for k, v in samples.items()}
    return result


def compare(baseline, candidate, root, rounds, launches, baseline_version, candidate_version):
    # Both binaries run under the same ordinary Windows token and exact files.
    # Alternate launch order each pair; no fixed machine-dependent latency limit.
    reports = {"baseline": [], "candidate": []}
    exes = {"baseline": baseline, "candidate": candidate}
    for i in range(launches):
        order = ("baseline", "candidate") if i % 2 == 0 else ("candidate", "baseline")
        for key in order:
            reports[key].append(measure(exes[key], root, rounds))
    summary = {}
    for key, runs in reports.items():
        assert len({r["version"] for r in runs}) == 1
        samples = {case: [x for run in runs for x in run["samples_ms"][case]]
                   for case in runs[0]["samples_ms"]}
        summary[key] = {
            "version": runs[0]["version"],
            "p50_ms": {case: statistics.median(v) for case, v in samples.items()},
            "p95_ms": {case: sorted(v)[math.ceil(len(v)*.95)-1] for case, v in samples.items()},
            "startup_ms": statistics.median(r["startup_ms"] for r in runs),
            "first_read_ms": statistics.median(r["first_read_ms"] for r in runs),
            "working_set_bytes": statistics.median(r["working_set_bytes"] for r in runs),
            "peak_working_set_bytes": statistics.median(r["peak_working_set_bytes"] for r in runs),
            "idle_cpu_ms": statistics.median(r["idle_cpu_ms"] for r in runs),
            "idle_wall_ms": statistics.median(r["idle_wall_ms"] for r in runs),
            "workload_cpu_ms": statistics.median(r["workload_cpu_ms"] for r in runs),
        }
    assert summary["baseline"]["version"].lstrip("v") == baseline_version.lstrip("v"), summary
    assert summary["candidate"]["version"].lstrip("v") == candidate_version.lstrip("v"), summary
    return {"host": platform.platform(), "cpu_count": os.cpu_count(),
            "rounds_per_launch": rounds, "launches_per_version": launches,
            "summary": summary, "raw": reports}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, default=Path(__file__).resolve().parents[1] / 'target/release/agent.exe')
    parser.add_argument('--rounds', type=int, default=5)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-version", default="v0.3.10")
    parser.add_argument("--candidate-version", default="v0.3.11")
    parser.add_argument("--launches", type=int, default=3)
    parser.add_argument("--output", type=Path)
    parser.add_argument('--check', action='store_true', help='Fail above the first Windows latency targets')
    args = parser.parse_args()
    if not __debug__ or args.rounds < 1 or args.launches < 1:
        parser.error('Requires enabled assertions and at least one timed round')
    with tempfile.TemporaryDirectory() as tmp:
        if args.baseline:
            report = compare(args.baseline.resolve(strict=True), args.exe.resolve(strict=True), Path(tmp), args.rounds, args.launches, args.baseline_version, args.candidate_version)
        else:
            report = measure(args.exe.resolve(strict=True), Path(tmp), args.rounds)
    payload = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(payload, encoding="utf8")
        print(("WINDOWS_BENCHMARK_SUMMARY " if os.name == "nt" else "LINUX_BENCHMARK_SUMMARY ") + json.dumps(report["summary"], separators=(",", ":")))
    else:
        print(payload)
    if args.check and not args.baseline:
        for key, limit in [('read_file', 3), ('read_multiple_files', 10), ('list_directory', 20)]:
            assert report['median_ms'][key] < limit, f'{key} median must be below {limit} ms'
