#!/usr/bin/env python3
"""Actual nonactivating OS-user CLI refusal; synthetic nonroot Linux only."""
import hashlib, os, pathlib, socket, subprocess, sys, tempfile
assert os.geteuid()!=0
agent=pathlib.Path(sys.argv[1]).resolve()
digest=hashlib.sha256(agent.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory(prefix='aic-os-user-cli-') as td, socket.socket() as listener:
    lab=pathlib.Path(td)
    root=lab/'allowed';root.mkdir()
    sentinel=root/'sentinel.txt';sentinel.write_text('unchanged')
    state=lab/'absent-state';prefix=lab/'absent-prefix'
    listener.bind(('127.0.0.1',0));listener.listen();listener.setblocking(False)
    origin=f'http://127.0.0.1:{listener.getsockname()[1]}/'
    pair=['--access-mode','os-user','--confirm-os-user-access']
    install=['install','--prefix',str(prefix),'--sha256',digest,'--relay',origin,'--root',str(root),'--name','synthetic']
    run=[origin,str(root),'synthetic','--state-dir',str(state)]
    logout=['logout',origin,str(root),'--state-dir',str(state)]
    for command in (install,run,logout):
        for extra,message in [
            (pair,'OS-user access is not enabled'),
            (pair+['--allow-write'],'must not be combined'),
            (pair+['--allow-command','echo synthetic'],'must not be combined'),
            (pair+['--review-command','echo synthetic'],'must not be combined'),
            (pair+['--allow-root-read',str(root)],'must not be combined'),
            (pair+['--allow-root-write',str(root)],'must not be combined'),
            (['--access-mode','os-user'],'must be supplied together'),
            (['--confirm-os-user-access'],'must be supplied together'),
            (['--access-mode','unknown','--confirm-os-user-access'],'requires exactly os-user'),
        ]:
            p=subprocess.run([str(agent),*command,*extra],capture_output=True,text=True,timeout=5)
            assert p.returncode!=0 and message in p.stderr,(command[0],extra,p.returncode,p.stderr)
            assert not state.exists() and not prefix.exists()
            try:
                conn,_=listener.accept()
                conn.close()
                raise AssertionError('unexpected relay connection')
            except BlockingIOError: pass
            assert sentinel.read_text()=='unchanged'
            print('PASS',command[0],message,flush=True)
    assert hashlib.sha256(agent.read_bytes()).hexdigest()==digest
print('PASS all 27 genuine CLI refusals before filesystem mutation or loopback connect')
