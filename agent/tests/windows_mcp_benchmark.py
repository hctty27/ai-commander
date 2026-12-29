"""Windows release stdio benchmark. Redirect stdout to retain the raw JSON samples."""
import argparse
import json
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def measure(exe, root, rounds):
    files = root / 'files'
    files.mkdir()
    paths = [files / f'item{i:03}.txt' for i in range(100)]
    texts = ['\n'.join(f'file{i} line{n}' for n in range(40)) for i in range(100)]
    for path, text in zip(paths, texts):
        path.write_bytes(text.encode())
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
        samples = {name: [] for name, _ in cases}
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
        result['peak_working_set_bytes'] = int(subprocess.check_output([
            'powershell.exe', '-NoProfile', '-Command', f'(Get-Process -Id {proc.pid}).PeakWorkingSet64']))
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
    result['samples_ms'] = samples
    result['median_ms'] = {k: statistics.median(v) for k, v in samples.items()}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--exe', type=Path, default=Path(__file__).resolve().parents[1] / 'target/release/agent.exe')
    parser.add_argument('--rounds', type=int, default=5)
    parser.add_argument('--check', action='store_true', help='Fail above the first Windows latency targets')
    args = parser.parse_args()
    if not __debug__ or args.rounds < 1:
        parser.error('Requires enabled assertions and at least one timed round')
    with tempfile.TemporaryDirectory() as tmp:
        report = measure(args.exe.resolve(strict=True), Path(tmp), args.rounds)
    print(json.dumps(report, indent=2))
    if args.check:
        for key, limit in [('read_file', 3), ('read_multiple_files', 10), ('list_directory', 20)]:
            assert report['median_ms'][key] < limit, f'{key} median must be below {limit} ms'
