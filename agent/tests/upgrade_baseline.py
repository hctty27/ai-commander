"""Optional cross-build acceptance: verified prior CI agent -> current agent.

Only pass independently verified artifacts and a synthetic local server binary.
No production credentials, paths or network services are used.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument('old', type=pathlib.Path)
parser.add_argument('old_sha256')
parser.add_argument('new', type=pathlib.Path)
parser.add_argument('new_sha256')
parser.add_argument('server', type=pathlib.Path)
args = parser.parse_args()
args.old = args.old.resolve()
args.new = args.new.resolve()
args.server = args.server.resolve()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(label, condition):
    assert condition, label
    print('PASS', label, flush=True)


check('independently supplied checksums match different actual executables',
      sha(args.old) == args.old_sha256 and sha(args.new) == args.new_sha256
      and args.old_sha256 != args.new_sha256)


def wait(f, seconds=45):
    end = time.monotonic()+seconds
    while time.monotonic() < end:
        value = f()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError('expected process state did not appear')


with tempfile.TemporaryDirectory(prefix='aic-cross-version-') as td:
    root = pathlib.Path(td)
    allowed = root/'allowed'
    allowed.mkdir()
    (allowed/'proof.txt').write_text('cross-build fixture')
    install = root/'installed'
    cred = install/'state'/'credential.json'
    launch = install/'launch.json'
    owner = secrets.token_urlsafe(32)
    procs, logs = [], []
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        addr = '127.0.0.1:'+str(sock.getsockname()[1])
    base = 'http://'+addr
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    session = None
    seq = 0

    def start(exe, params, marker, env=None):
        log = root/('process-'+str(len(procs))+'.log')
        f = log.open('w')
        p = subprocess.Popen([str(exe), *params], env={**os.environ, **(env or {})},
                             stdout=f, stderr=subprocess.STDOUT)
        procs.append(p)
        logs.append(f)
        def ready():
            text = log.read_text()
            assert p.poll() is None, text
            return text if marker in text else None
        return p, wait(ready), log

    def request(path, body=None, mcp=False):
        headers = {'Authorization': 'Bearer '+owner, 'Content-Type': 'application/json'}
        if mcp:
            headers.update({'Accept': 'application/json, text/event-stream',
                            'MCP-Protocol-Version': '2025-11-25'})
            if session:
                headers['Mcp-Session-Id'] = session
        r = urllib.request.Request(base+path, data=None if body is None else json.dumps(body).encode(),
                                   headers=headers)
        try:
            response = opener.open(r, timeout=10)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read().decode()
            if raw.startswith(('data:', 'event:')):
                values = [json.loads(x[5:]) for x in raw.splitlines() if x.startswith('data:')]
                result = next((x for x in reversed(values) if 'result' in x or 'error' in x), {})
            else:
                result = json.loads(raw) if raw else {}
            return response.status, result, response.headers

    def rpc(method, params):
        global seq, session
        seq += 1
        status, res, headers = request('/mcp', {'jsonrpc': '2.0', 'id': seq,
                                                 'method': method, 'params': params}, True)
        assert status == 200 and 'result' in res, (status, res)
        if headers.get('Mcp-Session-Id'):
            session = headers['Mcp-Session-Id']
        return res['result']

    def call(name, params):
        result = rpc('tools/call', {'name': name, 'arguments': params})
        cid = result.get('structuredContent', {}).get('call_id')
        if cid:
            return wait(lambda: rpc('tools/call', {'name': 'get_tool_result',
                                                    'arguments': {'call_id': cid}})['structuredContent'].get('result'))
        return result

    def online(device):
        status, devices, _ = request('/devices')
        return status == 200 and any(d['id'] == device and d['status'] == 'online' for d in devices)

    try:
        server, _, _ = start(args.server, [addr, str(root/'relay.db')],
                             'isolated preview', {'AIC_TEST_OWNER_TOKEN': owner})
        result = subprocess.run([str(args.old), 'install', '--prefix', str(install),
                                 '--sha256', args.old_sha256, '--relay', base, '--root',
                                 str(allowed), '--name', 'prior-ci-device'],
                                capture_output=True, timeout=60)
        check('prior real build installs exact verified older executable',
              result.returncode == 0 and sha(install/'agent') == args.old_sha256)
        installed = install/'agent'
        old, text, log = start(installed, ['remote'], 'Pairing code:', {'PATH': '/nonexistent'})
        pair = re.search(r'Pairing code: ([A-Z0-9]+)', text).group(1)
        assert request('/device/approve', {'user_code': pair})[0] == 200
        wait(lambda: 'Device ready' in log.read_text())
        device = next(d['id'] for d in request('/devices')[1] if d['device_name'] == 'prior-ci-device')
        wait(lambda: online(device))
        rpc('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                           'clientInfo': {'name': 'cross-build-fixture', 'version': '1'}})
        request('/mcp', {'jsonrpc': '2.0', 'method': 'notifications/initialized'}, True)
        check('prior build reads actual synthetic file through current relay',
              'cross-build fixture' in call('read_file', {'deviceId': device, 'path': 'proof.txt'})['content'][0]['text'])
        old.terminate()
        old.wait(timeout=15)
        wait(lambda: not online(device))
        credential = cred.read_bytes()
        old_policy = json.loads(launch.read_text())
        expected = {**old_policy, 'sha256': args.new_sha256}
        result = subprocess.run([str(args.new), 'upgrade', '--prefix', str(install),
                                 '--sha256', args.new_sha256], capture_output=True, timeout=60)
        check('actual later build upgrades prior CI version without policy or credential change',
              result.returncode == 0 and sha(installed) == args.new_sha256
              and json.loads(launch.read_text()) == expected
              and credential == cred.read_bytes() and not (install/'.upgrade.json').exists())
        new, _, log = start(installed, ['remote'], 'Device ready', {'PATH': '/nonexistent'})
        wait(lambda: online(device))
        check('later actual binary reconnects exact prior device without re-pairing',
              'Pairing code:' not in log.read_text())
        check('later actual binary reads same file and retains read-only policy',
              'cross-build fixture' in call('read_file', {'deviceId': device, 'path': 'proof.txt'})['content'][0]['text']
              and call('write_file', {'deviceId': device, 'path': 'denied', 'content': 'bad'}).get('isError')
              and not (allowed/'denied').exists())
        new.terminate()
        new.wait(timeout=15)
        check('later actual upgraded binary exits cleanly and preserves credential', new.returncode == 0 and cred.read_bytes() == credential)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        for f in logs:
            f.close()
