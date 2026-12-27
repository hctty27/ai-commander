#!/usr/bin/env python3
"""Actual installed Linux ordinary account; simulator only, no real pairing authority."""
import hashlib, json, os, pathlib, stat, subprocess, sys, tempfile, time
assert os.geteuid()!=0
verify=len(sys.argv)==3 and sys.argv[2]=='verify'
verify_cases=['good','legacy-ready','wrong-grant','wrong-client-nonce','invalid-server-nonce','extra-field','wrong-final-nonce','wrong-final-status','close-before-final','forbidden-upgrade','binary-challenge','oversize-challenge']
agent=pathlib.Path(sys.argv[1]).resolve();digest=hashlib.sha256(agent.read_bytes()).hexdigest()
here=pathlib.Path(__file__).resolve().parent
cases={'good':True,'old-start':False,'old-poll':False,'bad-grant':False,'bad-mode':False,
       'bad-start-code':False,'unexpected-409':False,'reject-poll':False,'oversize-start':False,'redirect-start':False}
with tempfile.TemporaryDirectory(prefix='aic-dormant-pair-') as td:
    lab=pathlib.Path(td);root=lab/'cwd';root.mkdir();mock=lab/'mock'
    sentinel=root/'sentinel.txt';sentinel.write_text('unchanged')
    proc=subprocess.Popen([sys.executable,str(here/'os_user_pair_mock.py'),str(mock)]+(['verify'] if verify else []))
    try:
        ready_path=mock/'ready.json';deadline=time.monotonic()+15
        while not ready_path.exists():
            assert proc.poll() is None and time.monotonic()<deadline
            time.sleep(.05)
        ready=json.loads(ready_path.read_text());origin=ready['origin']
        pair=['--access-mode','os-user','--confirm-os-user-access']
        def call(binary,args,success,marker=None):
            p=subprocess.run([str(binary),*args],capture_output=True,text=True,timeout=20)
            assert (p.returncode==0)==success,(args,p.returncode)
            if marker:assert marker in p.stdout+p.stderr,(args,'missing expected marker')
            assert sentinel.read_text()=='unchanged'
            return p
        for name,success in cases.items():
            prefix=root/name
            install=['install','--prefix',str(prefix),'--sha256',digest,'--relay',origin,'--root',str(root),'--name',name]
            call(agent,install+pair,True,'Verified dormant OS-user installation')
            binary=prefix/'agent';launch=prefix/'launch.json';record=prefix/'os-user-pair.json';raw=launch.read_bytes()
            # Separate identical artifact must not impersonate the installed executable.
            if name=='good':
                call(agent,['remote','--pair-os-user','--prefix',str(prefix)],False,'actual installed executable')
            out=call(binary,['remote','--pair-os-user','--prefix',str(prefix)],success)
            assert ('Pairing code:' in out.stdout)==(name not in {'old-start','bad-mode','bad-start-code','oversize-start','redirect-start'}),(name,'unexpected code display')
            assert launch.read_bytes()==raw and not (prefix/'state').exists()
            if success:
                assert record.is_file() and stat.S_IMODE(record.stat().st_mode)==0o600 and record.stat().st_nlink==1 and record.stat().st_uid==os.geteuid()
                saved=json.loads(record.read_bytes())
                assert set(saved)=={'version','local_receipt','device_id','device_token','access_grant'}
                assert saved['version']==1 and saved['local_receipt']==json.loads(raw)['os_user_grant']
                assert saved['device_id']==ready['device_id'] and saved['access_grant']==ready['grant']
                assert hashlib.sha256(saved['device_token'].encode()).hexdigest()==ready['token_sha256']
                assert saved['device_token'] not in out.stdout+out.stderr
                pair_raw=record.read_bytes()
                call(binary,['remote','--pair-os-user','--prefix',str(prefix)],False,'fresh dormant pairing')
                call(binary,['remote','--prefix',str(prefix)],False,'OS-user launch is dormant')
                assert record.read_bytes()==pair_raw and not (prefix/'state').exists()
                if verify:
                    oldstat=record.stat()
                    call(agent,['remote','--verify-os-user','--prefix',str(prefix)],False,'actual installed executable')
                    for scenario in verify_cases:
                        result=call(binary,['remote','--verify-os-user','--prefix',str(prefix)],scenario=='good')
                        assert ('Dormant grant verified.' in result.stdout)==(scenario=='good')
                        assert saved['device_token'] not in result.stdout+result.stderr
                        assert record.read_bytes()==pair_raw and launch.read_bytes()==raw
                        current=record.stat()
                        assert (current.st_ino,current.st_dev,current.st_mode,current.st_mtime_ns)==(oldstat.st_ino,oldstat.st_dev,oldstat.st_mode,oldstat.st_mtime_ns)
                        assert not (prefix/'state').exists() and set(p.name for p in prefix.iterdir())=={'agent','launch.json','os-user-pair.json'}
                        print('PASS actual Linux dormant WSS negotiation',scenario,flush=True)
                    call(binary,['remote','--prefix',str(prefix)],False,'OS-user launch is dormant')
            else:
                assert not record.exists()
                if verify:call(binary,['remote','--verify-os-user','--prefix',str(prefix)],False)
            assert set(p.name for p in prefix.iterdir())==({'agent','launch.json','os-user-pair.json'} if success else {'agent','launch.json'})
            assert hashlib.sha256(binary.read_bytes()).hexdigest()==digest
            print('PASS actual Linux installed dormant pairing',name,'accepted' if success else 'refused',flush=True)
        stats=json.loads((mock/'stats.json').read_text())
        if verify:
            expected=[{'name':n,'hello':int(n!='forbidden-upgrade'),'confirm':int(n in {'good','wrong-final-nonce','wrong-final-status','close-before-final'})} for n in verify_cases]
            assert stats.pop('verify')==expected
            print('PASS exact dormant handshake frame counts and no tool dispatch; existing receipt unchanged',flush=True)
        assert stats=={'start':{n:1 for n in cases},'poll':{'good':2,'old-poll':1,'bad-grant':1,'unexpected-409':1,'reject-poll':1},'unexpected':0},stats
        print('PASS exact start/poll/PKCE counts, no WSS/redirect/network fallback; one private dormant receipt only',flush=True)
    finally:
        proc.terminate()
        try:proc.wait(5)
        except subprocess.TimeoutExpired:proc.kill();proc.wait(5)
