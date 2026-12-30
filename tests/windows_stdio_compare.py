"""Compare release Agent and built DesktopCommander over local stdio on Windows x64.
Run with python -I; uses synthetic inputs, no setup, pairing or URL calls.
"""
import argparse
import base64
import ctypes as C
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import random
import re
import shutil
import statistics
import subprocess
import tempfile
import threading
import time
import zipfile

HERE = Path(__file__).resolve().parent
CLOCK = time.perf_counter_ns
MIB = 1024 ** 2


def fixture(name):
    return json.loads((HERE / (name + '_fixture.json')).read_text(encoding='utf8'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inputs(root, large):
    files = root / 'files'
    files.mkdir()
    small = {}
    for i in range(100):
        path = files / f'item{i:03}.txt'
        small[path] = '\n'.join(f'file{i} line{j}' for j in range(40))
        path.write_bytes(small[path].encode())
    for n in (1000, 10000) if large else (1000,):
        folder = root / str(n)
        folder.mkdir()
        for i in range(n):
            (folder / f'{i:05}.txt').touch()
    for size in (1, 10, 100):
        with (root / f'{size}MiB.txt').open('wb') as out:
            for _ in range(size):
                out.write((b'X' * 63 + b'\n') * 16384)
    matches = []
    for i in range(2000):
        path = root / 'corpus' / f'{i//100:02}' / f'file{i:04}.txt'
        if i % 100 == 0:
            path.parent.mkdir(parents=True)
        line = b'ordinary line 0123456789\n' * 80
        if i % 80 == 0:
            line += b'STDIO_NEEDLE_9271\n'
            matches.append(path)
        path.write_bytes(line)
    (root / 'sheet.xlsx').write_bytes(base64.b64decode(fixture('excel_read')['initial']))
    (root / 'pages.pdf').write_bytes(base64.b64decode(fixture('pdf_page')['main']))
    with zipfile.ZipFile(root / 'text.docx', 'w', zipfile.ZIP_DEFLATED) as out:
        for name, xml in fixture('docx_outline')['createdParts'].items():
            out.writestr(name, xml)
    return small, matches


class Resources:
    # x64 Windows Job accounting includes exited ripgrep, shell and document workers.
    def __init__(self, proc):
        self.kernel = C.WinDLL('kernel32', use_last_error=True)
        self.kernel.CreateJobObjectW.restype = C.c_void_p
        self.job = C.c_void_p(self.kernel.CreateJobObjectW(None, None))
        self.handle = C.c_void_p(int(proc._handle))
        if not self.job or not self.kernel.AssignProcessToJobObject(self.job, self.handle):
            raise C.WinError(C.get_last_error())

    def snapshot(self):
        accounting = (C.c_uint64 * 6)()
        limits = (C.c_uint64 * 18)()
        for kind, buf in [(1, accounting), (9, limits)]:
            if not self.kernel.QueryInformationJobObject(self.job, kind, buf, C.sizeof(buf), None):
                raise C.WinError(C.get_last_error())
        counters = (C.c_size_t * 9)()
        counters[0] = C.sizeof(counters)
        if not C.WinDLL('psapi', use_last_error=True).GetProcessMemoryInfo(self.handle, counters, C.sizeof(counters)):
            raise C.WinError(C.get_last_error())
        return dict(cpu_tree_ms=(accounting[0]+accounting[1])/10000,
                    peak_commit_tree_mib=limits[-1]/MIB, peak_ws_main_mib=counters[1]/MIB,
                    ws_main_mib=counters[2]/MIB)

    def close(self):
        self.kernel.CloseHandle(self.job)


def start(engine, root, home, opts):
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        'SYSTEMROOT', 'COMSPEC', 'WINDIR', 'PATH', 'PATHEXT', 'SYSTEMDRIVE',
        'PROGRAMFILES', 'PROGRAMFILES(X86)', 'PROGRAMW6432', 'NUMBER_OF_PROCESSORS',
        'PROCESSOR_ARCHITECTURE', 'PSMODULEPATH', 'PROGRAMDATA'}}
    for key in ['APPDATA', 'LOCALAPPDATA', 'TEMP']:
        (home / key).mkdir(parents=True)
        env[key] = str(home / key)
    env.update(TMP=env['TEMP'], HOME=str(home), USERPROFILE=str(home))
    if engine == 'rust':
        cmd = [opts.agent, 'mcp', '--confirm-local-os-user-access', '--cwd', root, '--allow-dir', root]
    else:
        config = home / '.claude-server-commander'
        config.mkdir()
        (config / 'config.json').write_text(json.dumps(dict(allowedDirectories=[str(root)],
            telemetryEnabled=False, fileReadLineLimit=1000, fileWriteLineLimit=50)), encoding='utf8')
        env.update(DESKTOP_COMMANDER_DISABLE_TELEMETRY='1', PUPPETEER_SKIP_DOWNLOAD='true')
        cmd = [opts.node, '--permission', '--allow-fs-read=*', f'--allow-fs-write={home}',
               f'--allow-fs-write={root}', '--allow-child-process', '--allow-addons', '--allow-worker',
               opts.upstream / 'dist/index.js', '--no-onboarding']
    return cmd, env


class Stdio:
    def __init__(self, proc):
        self.proc = proc
        self.seq = self.rx = 0
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.proc.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def rpc(self, method, params):
        ids = {}
        for p in params:
            self.seq += 1
            ids[self.seq] = None
            self.proc.stdin.write(json.dumps(dict(jsonrpc='2.0', id=self.seq, method=method, params=p),
                                             separators=(',', ':')).encode()+b'\n')
        self.proc.stdin.flush()
        deadline = time.monotonic() + 30
        left = len(ids)
        while left:
            line = self.lines.get(timeout=max(0, deadline-time.monotonic()))
            if not line:
                raise RuntimeError(f'unexpected process exit: {self.proc.poll()}')
            self.rx += len(line)
            msg = json.loads(line)
            if 'id' not in msg:
                assert 'method' in msg
                continue
            key = msg['id']
            assert key in ids and ids[key] is None, 'unexpected response ID'
            ids[key] = msg
            left -= 1
        for msg in ids.values():
            if 'error' in msg or msg['result'].get('isError'):
                raise ValueError(str(msg)[:350])
        return [m['result'] for m in ids.values()]

    def call(self, name, **args):
        return self.rpc('tools/call', [dict(name=name, arguments=args)])[0]


def text(r):
    return '\n'.join(v['text'] for v in r['content'] if v['type'] == 'text')


def search(c, root, matches, case):
    files = case == 'find_name'
    token = 'STDIO_NEEDLE_9271'
    pattern = {'find_name': 'file1999.txt', 'find_regex': '^'+token+'$',
               'find_none': 'MISSING_9271', 'find_text': token}[case]
    expected = [root/'corpus/19/file1999.txt'] if files else ([] if case == 'find_none' else matches)
    r = c.call('start_search', path=str(root/'corpus'), pattern=pattern,
               searchType='files' if files else 'content', ignoreCase=False, filePattern='*.txt',
               earlyTermination=False, literalSearch=case != 'find_regex', contextLines=0,
               includeHidden=False, maxResults=128, timeout_ms=10000)
    sid = r.get('structuredContent', {}).get('sessionId') or re.search(r'search_\w+', text(r))[0]
    try:
        end = time.monotonic()+15
        while True:
            r = c.call('get_more_search_results', sessionId=sid, offset=0, length=128)
            m, t = r.get('structuredContent', {}), text(r)
            if m.get('isComplete') or 'Status: COMPLETED' in t.splitlines():
                break
            assert time.monotonic() < end, 'search timeout'
            time.sleep(.002)
        if m:
            assert m.get('outcome') == 'completed' and m['totalMatches'] == len(expected), str(m)[:200]
        else:
            assert 'Search completed.' in t and f'Total results: {len(expected)} ' in t, t[:200]
        rows = [x[2:] for x in t.splitlines() if x.startswith(('📄 ', '📁 '))]
        wanted = [str(p) + ('' if files else ':81 - '+token) for p in expected]
        assert sorted(rows) == sorted(wanted), (t[:300], wanted[:1])
    finally:
        c.call('stop_search', sessionId=sid)


def directory(c, folder, n, stream):
    args = dict(path=str(folder), depth=1)
    if stream:
        args.update(streaming=True, length=128)
    rows = []
    # The service may close a page early when its time budget expires.
    for _ in range(n + 1):
        r = c.call('list_directory', **args)
        if not stream:
            rows = text(r).splitlines()
            break
        page = r['content'][1]['text'].splitlines()
        m = r['structuredContent']
        assert m['firstOffset'] == len(rows) and m['returnedCount'] == len(page)
        rows.extend(page)
        assert m['nextOffset'] == len(rows) and not m['skippedUnverifiable']
        if m['isComplete']:
            assert m['outcome'] == 'completed'
            break
        args['cursor'] = m['nextCursor']
    else:
        raise AssertionError('listing never completed')
    return rows


def batch_reason(message):
    for token, category in [('control tree changed during snapshot', 'snapshot'),
                            ('control watch wait failed', 'watch_wait'),
                            ('control watch arm failed', 'watch_arm'),
                            ('unexpected control watch status', 'watch_status'),
                            ('os error 2)', 'missing'), ('ENOENT', 'missing'),
                            ('os error 5)', 'denied'), ('EACCES', 'denied')]:
        if token in message:
            return category
    return 'other'


def check_batch(group, small, content):
    # Both servers omit failed operands from the bodies, not from the summary.
    assert content and all(isinstance(part, dict) and part.get('type') == 'text'
                           and isinstance(part.get('text'), str) for part in content), 'invalid batch response'
    lines = content[0]['text'].splitlines()
    assert len(lines) == len(group), 'batch summary count mismatch'
    successes, failures = [], []
    for i, (p, line) in enumerate(zip(group, lines, strict=True)):
        prefix = f'{p}: '
        if line == prefix + 'text/plain (text)':
            successes.append((i, p))
        elif line.startswith(prefix + 'Error - '):
            failures.append(f'{i}={batch_reason(line[len(prefix):])}')
        else:
            raise AssertionError(f'batch summary mismatch at index {i}')
    assert len(content) == len(successes) + 1, 'batch body count mismatch'
    for (i, p), part in zip(successes, content[1:], strict=True):
        header, sep, body = part['text'].partition('\n\n')
        assert header.startswith(f'\n--- {p} contents: ---\n') and sep and body == small[p], \
            f'batch body mismatch at index {i}'
    if failures:
        raise AssertionError('batch failures: ' + ', '.join(failures))


def run_case(c, name, engine, root, small, matches):
    paths = list(small)
    target = root / 'edit.txt'
    old = b'a'*(192*1024) + b'UNIQUE_MARKER' + b'b'*(192*1024)
    if name in ('append', 'edit', 'rewrite'):
        target.write_bytes(old)
    if name.startswith('list_'):
        n = int(name.split('_')[1])
        folder = root / ('files' if n == 100 else str(n))
        names = [p.name for p in paths] if n == 100 else [f'{i:05}.txt' for i in range(n)]
    before, seq, rx = CLOCK(), c.seq, c.rx
    if name.startswith('read_'):
        size = int(name.split('_')[1])
        p = root/f'{size}MiB.txt' if size else paths[0]
        r = c.call('read_file', path=str(p), length=32)
    elif name.startswith('parallel_'):
        group = paths[:int(name.split('_')[1])]
        replies = c.rpc('tools/call', [dict(name='read_file', arguments=dict(path=str(p), length=32)) for p in group])
    elif name.startswith('batch_'):
        group = paths[:int(name.split('_')[1])]
        try:
            r = c.call('read_multiple_files', paths=list(map(str, group)))
        except ValueError as error:
            raise AssertionError('batch request failed: ' + batch_reason(str(error))) from None
    elif name.startswith('list_'):
        rows = directory(c, folder, n, n == 10000 and engine == 'rust')
    elif name.startswith('find_'):
        search(c, root, matches, name)
    elif name == 'edit':
        c.call('edit_block', file_path=str(target), old_string='UNIQUE_MARKER', new_string='EDITED')
    elif name in ('rewrite', 'append'):
        c.call('write_file', path=str(target), mode=name, content='test-output')
    elif name == 'cmd':
        r = c.call('start_process', shell='cmd.exe', command='ver', timeout_ms=1500)
        output = text(r)
        pid = int(re.search(r'PID (\d+)', output)[1])
        if r.get('structuredContent', {}).get('status') != 'finished' and 'has finished execution' not in output:
            r = c.call('read_process_output', pid=pid, offset=-8, length=8, timeout_ms=1000)
            output += '\n'+text(r)
            assert 'exit code 0' in output or 'has finished execution' in output, output[:300]
    else:
        r = c.call('read_file', path=str(root/name))
    elapsed = (CLOCK()-before)/1e6
    if name.startswith('read_'):
        expected = ['X'*63]*32 if size else small[p].splitlines()[:32]
        assert text(r).split('\n\n', 1)[-1].splitlines() == expected, text(r)[:180]
    elif name.startswith('parallel_'):
        for p, reply in zip(group, replies, strict=True):
            assert text(reply).split('\n\n', 1)[-1].splitlines() == small[p].splitlines()[:32]
    elif name.startswith('batch_'):
        check_batch(group, small, r['content'])
    elif name.startswith('list_'):
        assert sorted(rows) == ['[FILE] '+s for s in names], (len(rows), rows[:1], rows[-1:])
    elif name in ('append', 'edit', 'rewrite'):
        expected = {'append': old+b'test-output', 'edit': old.replace(b'UNIQUE_MARKER', b'EDITED'), 'rewrite': b'test-output'}
        assert target.read_bytes() == expected[name], 'wrong output bytes'
    elif name == 'cmd':
        assert 'Windows' in output and '10.0.' in output, output[:200]
    elif name == 'sheet.xlsx':
        assert text(r).endswith(fixture('excel_read')['cases'][0]['expected'].split('\n\n')[-1]), text(r)[:200]
    elif name == 'text.docx':
        assert text(r).strip() == fixture('docx_outline')['createdOutline'].strip(), text(r)[:180]
    elif name == 'pages.pdf':
        assert re.findall(r'Alpha|Beta|Gamma', text(r)) == ['Alpha','Beta','Gamma'], text(r)[:200]
    return dict(ms=elapsed, calls=c.seq-seq, response_bytes=c.rx-rx)


CASES = ('read_0 read_1 read_10 read_100 batch_10 batch_32 parallel_4 parallel_16 list_100 '
         'list_1000 find_name find_text find_regex find_none edit rewrite append cmd '
         'sheet.xlsx text.docx pages.pdf').split()


def launch(opts, pair, engine, root, home, small, matches):
    cmd, env = start(engine, root, home, opts)
    run = dict(engine=engine, pair=pair, samples=[], warmup=[], errors=[])
    with (home/'stderr.log').open('wb') as log:
        t0 = CLOCK()
        proc = subprocess.Popen(cmd, env=env, cwd=root, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=log)
        job = None
        try:
            job = Resources(proc)
            c = Stdio(proc)
            info = c.rpc('initialize', [dict(protocolVersion='2025-11-25', capabilities={},
                        clientInfo=dict(name='local-benchmark',version='1'))])[0]
            run['init_ms'] = (CLOCK()-t0)/1e6
            run['server'] = info['serverInfo']
            assert run['server']['version'] == (opts.agent_version if engine=='rust' else '0.3.9'), run['server']
            proc.stdin.write(b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n')
            run_case(c, 'read_0', engine, root, small, matches)
            run['first_ms'] = (CLOCK()-t0)/1e6
            tools = c.rpc('tools/list', [{}])[0]['tools']
            run['tools'] = len(tools)
            run['tools_bytes'] = len(json.dumps(tools, ensure_ascii=False, separators=(',', ':')).encode())
            time.sleep(1.5)
            run['idle'] = job.snapshot()
            print(pair, engine, run['server'], round(run['first_ms'],2), 'ms first read', flush=True)
            for i in range(opts.rounds+1):
                names = CASES.copy()
                random.Random(20261230+100*pair+i).shuffle(names)
                for name in names:
                    try:
                        sample = run_case(c, name, engine, root, small, matches)
                        run['samples' if i else 'warmup'].append(dict(case=name, round=i, **sample))
                    except (ValueError, AssertionError, KeyError, TypeError, IndexError) as e:
                        if name.startswith('batch_'):
                            msg = str(e) if isinstance(e, AssertionError) else 'invalid batch response'
                        else:
                            msg = ascii(e).replace(ascii(str(root.parent))[1:-1], '<temp>')[:420]
                        if not any(x['case'] == name for x in run['errors']):
                            print(f'pair={pair} round={i}', engine, name, msg, flush=True)
                        run['errors'].append(dict(case=name, round=i, error=msg))
                    except BaseException as error:
                        print(f'interrupted: pair={pair} round={i}', engine, name, type(error).__name__, flush=True)
                        raise
                if i == 0:
                    run['warm'] = job.snapshot()
            run['after'] = job.snapshot()
            if opts.large:
                run['large'] = run_case(c, 'list_10000', engine, root, small, matches)
                print('10000 entries:', run['large'], flush=True)
            proc.stdin.close()
            run['exit_code'] = proc.wait(timeout=10)
            assert run['exit_code'] == 0
        except BaseException:
            print((home/'stderr.log').read_bytes()[-1200:], flush=True)
            raise
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if job:
                job.close()
            proc.stdout.close()
    return run


def stats(values):
    v = sorted(values)
    return dict(n=len(v), p50=statistics.median(v), p95=v[math.ceil(.95*len(v))-1],
                p99=v[math.ceil(.99*len(v))-1], maximum=v[-1])


def summarize(runs):
    summary = {}
    for engine in ('rust', 'node'):
        group = [r for r in runs if r['engine']==engine]
        if not group:
            continue
        s = {key: stats([r[key] for r in group]) for key in ('init_ms','first_ms')}
        for case in CASES:
            samples = [x for r in group for x in r['samples'] if x['case']==case]
            errors = sum(x['case']==case and x['round']>0 for r in group for x in r['errors'])
            s[case] = dict(errors=errors, n=0)
            if samples:
                s[case].update(stats([x['ms'] for x in samples]),
                               bytes_median=statistics.median(x['response_bytes'] for x in samples))
        if 'large' in group[0]:
            s['list_10000'] = stats([r['large']['ms'] for r in group])
        summary[engine] = s
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--agent-version', default='0.4.3')
    parser.add_argument('--agent', type=Path, default=HERE.parent/'target/release/agent.exe')
    parser.add_argument('--upstream', type=Path, default=HERE.parents[1]/'DesktopCommander')
    parser.add_argument('--pairs', type=int, default=4)
    parser.add_argument('--rounds', type=int, default=6)
    parser.add_argument('--large', action='store_true', help='Also time complete 10000-entry listings once per launch')
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    if not __debug__ or os.name!='nt' or C.sizeof(C.c_void_p)!=8 or min(opts.rounds,opts.pairs)<1:
        parser.error('Requires x64 Windows, assertions, positive rounds and pairs')
    opts.node = shutil.which('node.exe')
    opts.agent = opts.agent.resolve(strict=True)
    opts.upstream = opts.upstream.resolve(strict=True)
    assert opts.node and (opts.upstream/'dist/index.js').is_file()
    report = dict(platform=platform.platform(), cpus=os.cpu_count(), python=platform.python_version(),
                  node=subprocess.check_output([opts.node,'-v'], text=True).strip(),
                  agent_sha256=digest(opts.agent), node_entry_sha256=digest(opts.upstream/'dist/index.js'),
                  lock_sha256=digest(opts.upstream/'package-lock.json'), pairs=opts.pairs, rounds=opts.rounds, runs=[])
    with opts.output.open('x', encoding='utf8') as out, tempfile.TemporaryDirectory(prefix='stdio-pair-') as tmp:
        root = Path(tmp).resolve()/'data'
        root.mkdir()
        small, matches = inputs(root, opts.large)
        for pair in range(opts.pairs):
            for engine in (('rust','node') if pair%2==0 else ('node','rust')):
                run = launch(opts, pair, engine, root, root.parent/f'{pair}-{engine}', small, matches)
                report['runs'].append(run)
                report['summary'] = summarize(report['runs'])
                out.seek(0)
                json.dump(report, out, indent=2)
                out.truncate()
                out.flush()
    if any(r['errors'] for r in report['runs']):
        raise SystemExit('Validation errors recorded; do not rank affected workloads.')


if __name__ == '__main__':
    main()
