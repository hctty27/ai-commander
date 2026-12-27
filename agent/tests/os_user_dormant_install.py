#!/usr/bin/env python3
"""Actual nonroot dormant v3 local install, no pairing; synthetic only."""
import hashlib, json, os, pathlib, socket, stat, subprocess, sys, tempfile
assert os.geteuid()!=0
agent=pathlib.Path(sys.argv[1]).resolve()
digest=hashlib.sha256(agent.read_bytes()).hexdigest()
with tempfile.TemporaryDirectory(prefix='aic-dormant-v3-') as td, socket.socket() as listener:
    lab=pathlib.Path(td);root=lab/'cwd';root.mkdir()
    sentinel=root/'sentinel.txt';sentinel.write_text('unchanged')
    prefix=root/'private-install';state=lab/'absent-state'
    listener.bind(('127.0.0.1',0));listener.listen();listener.setblocking(False)
    origin=f'http://127.0.0.1:{listener.getsockname()[1]}/'
    pair=['--access-mode','os-user','--confirm-os-user-access']
    install=['install','--prefix',str(prefix),'--sha256',digest,'--relay',origin,'--root',str(root),'--name','synthetic']
    def call(binary,args,success,marker=None):
        p=subprocess.run([str(binary),*args],capture_output=True,text=True,timeout=6)
        assert (p.returncode==0)==success,(args,p.returncode,p.stdout,p.stderr)
        if marker:assert marker in p.stdout+p.stderr,(args,p.stdout,p.stderr)
        try:
            conn,_=listener.accept();conn.close()
            raise AssertionError('unexpected relay connection')
        except BlockingIOError:pass
        assert sentinel.read_text()=='unchanged'
        return p
    for extra,marker in [
        (['--access-mode','os-user'],'must be supplied together'),
        (['--confirm-os-user-access'],'must be supplied together'),
        (pair+['--allow-write'],'must not be combined'),
        (pair+['--allow-command','echo synthetic'],'must not be combined'),
        (pair+['--reinstall'],'fresh installation'),
    ]:
        call(agent,install+extra,False,marker);assert not prefix.exists()
    wrong=install.copy();wrong[4]='0'*64
    call(agent,wrong+pair,False,'artifact checksum mismatch');assert not prefix.exists()
    call(agent,install+pair,True,'Verified dormant OS-user installation')
    binary=prefix/'agent';launch=prefix/'launch.json'
    assert set(x.name for x in prefix.iterdir())=={'agent','launch.json'}
    assert stat.S_IMODE(prefix.stat().st_mode)==0o700 and stat.S_IMODE(launch.stat().st_mode)==0o600 and stat.S_IMODE(binary.stat().st_mode)==0o700
    assert all(p.stat().st_uid==os.geteuid() for p in [prefix,launch,binary])
    assert hashlib.sha256(binary.read_bytes()).hexdigest()==digest
    raw=launch.read_bytes();receipt=json.loads(raw)
    assert receipt=={'version':3,'relay':origin,'root':str(root.resolve()),'name':'synthetic','sha256':digest,
                     'allow_write':False,'allow_remote_https':False,'commands':[],
                     'os_user_grant':{'access_mode':'os-user','consent_version':1,'consent_subject':f'uid:{os.geteuid()}','cwd':str(root.resolve()),'relay_origin':origin.rstrip('/')}}
    for args in [
        ['remote','--prefix',str(prefix)],['remote','--resume-only','--prefix',str(prefix)],
        ['remote','--logout','--prefix',str(prefix)],['service','--prefix',str(prefix)],
        ['upgrade','--prefix',str(prefix),'--sha256',digest],
        ['uninstall','--prefix',str(prefix)]
    ]:
        call(binary if args[0] in ('remote','service') else agent,args,False,'OS-user launch is dormant')
        assert launch.read_bytes()==raw and not (prefix/'state').exists()
    call(agent,install+pair,False,'installation prefix must not already exist')
    assert launch.read_bytes()==raw and hashlib.sha256(binary.read_bytes()).hexdigest()==digest
    call(agent,[origin,str(root),'synthetic','--state-dir',str(state)]+pair,False,'OS-user access is not enabled')
    call(agent,['logout',origin,str(root),'--state-dir',str(state)]+pair,False,'OS-user access is not enabled')
    assert not state.exists()
    # Legacy prefix/root separation is still required.
    legacy=lab/'legacy-root';legacy.mkdir();additional=lab/'legacy-additional';additional.mkdir()
    for version,extra in [(1,[]),(2,['--allow-root-read',str(additional)])]:
        dest=lab/f'legacy-v{version}'
        args=['install','--prefix',str(dest),'--sha256',digest,'--relay',origin,'--root',str(legacy),'--name','legacy']
        call(agent,args+extra,True,'Verified agent installed')
        cfg=json.loads((dest/'launch.json').read_bytes())
        assert cfg['version']==version and 'os_user_grant' not in cfg and (dest/'state').is_dir()
        assert hashlib.sha256((dest/'agent').read_bytes()).hexdigest()==digest
    print('PASS actual Linux ordinary UID dormant receipt/binary private, anchor contains prefix, lifecycle refuses without state/network; legacy v1/v2 unchanged')
