"""Real local installation and installed agent lifecycle; synthetic files only."""
import hashlib, json, os, pathlib, re, secrets, shutil, socket, subprocess, tempfile, time, urllib.error, urllib.request
BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
SOURCE=BIN/'agent'
owner=secrets.token_urlsafe(32)
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
session=None;protocol='2025-11-25';seq=0
procs=[];logs=[]
def check(label,condition):
    assert condition,label
    print('PASS',label,flush=True)
def poll(f,timeout=60):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r=f()
        if r:return r
        time.sleep(.05)
    raise AssertionError('expected state did not appear')
def req(path,body=None,auth=owner,mcp=False):
    headers={'Content-Type':'application/json'}
    if auth:headers['Authorization']='Bearer '+auth
    if mcp:
        headers['Accept']='application/json, text/event-stream'
        if session:headers['Mcp-Session-Id']=session
        if body.get('method')!='initialize':headers['MCP-Protocol-Version']=protocol
    request=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
    try:r=http.open(request,timeout=10)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode();h=r.headers
        if raw.startswith(('event:','data:')):
            vals=[json.loads(x[5:].strip()) for x in raw.splitlines() if x.startswith('data:')]
            b=next((v for v in reversed(vals) if 'result' in v or 'error' in v),{})
        else:
            try:b=json.loads(raw) if raw else {}
            except ValueError:b={'text':raw}
        return r.status,b,h
def rpc(method,params):
    global seq,session,protocol
    seq+=1;st,b,h=req('/mcp',{'jsonrpc':'2.0','id':seq,'method':method,'params':params},mcp=True)
    assert st==200 and 'result' in b,(st,b)
    if h.get('Mcp-Session-Id'):session=h['Mcp-Session-Id']
    if method=='initialize':protocol=b['result']['protocolVersion']
    return b['result']
def init():
    global session,protocol
    session=None;protocol='2025-11-25'
    rpc('initialize',{'protocolVersion':protocol,'capabilities':{},'clientInfo':{'name':'install-fixture','version':'1'}})
    req('/mcp',{'jsonrpc':'2.0','method':'notifications/initialized'},mcp=True)
def call(name,args):
    r=rpc('tools/call',{'name':name,'arguments':args})
    cid=r.get('structuredContent',{}).get('call_id')
    if cid and name!='get_tool_result':
        return poll(lambda:rpc('tools/call',{'name':'get_tool_result','arguments':{'call_id':cid}})['structuredContent'].get('result'))
    return r
def device_online(id):
    st,b,_=req('/devices')
    return st==200 and any(d['id']==id and d['status']=='online' for d in b)
def start(exe,args,marker,env={}):
    pth=lab/('proc-'+str(len(procs))+'.log')
    f=pth.open('w');p=subprocess.Popen([str(exe),*args],stdout=f,stderr=subprocess.STDOUT,text=True,env={**os.environ,**env})
    procs.append(p);logs.append(f)
    def ready():
        text=pth.read_text();assert p.poll() is None,text
        return text if marker in text else None
    return p,pth,poll(ready)
def run(exe,*args):
    return subprocess.run([str(exe),*args],capture_output=True,text=True,timeout=90)
def sha(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
with tempfile.TemporaryDirectory(prefix='aic-install-') as td:
    lab=pathlib.Path(td);root=lab/'allowed';root.mkdir();(root/'fixture.txt').write_text('one\ntwo\n')
    # Exercise spaces and systemd escaping; command flags are values, never re-parsed.
    prefix=lab/'device %$ "quoted"';installed=prefix/'agent';state=prefix/'state'
    digest=sha(SOURCE);name='installed-device';command="printf 'installed proof\\n'"
    with socket.socket() as s:s.bind(('127.0.0.1',0));addr='127.0.0.1:'+str(s.getsockname()[1])
    base='http://'+addr
    def install_args(p=prefix,d=digest,root_path=root,extra=[]):
        return ['install','--prefix',str(p),'--sha256',d,'--relay',base,'--root',str(root_path),'--name',name,'--allow-command',command,'--allow-command','--allow-write',*extra]
    try:
        wrong=lab/'wrong-digest'
        r=run(SOURCE,*install_args(wrong,'0'*64))
        check('wrong independently supplied checksum refuses before directory creation',r.returncode!=0 and 'checksum mismatch' in r.stderr and not wrong.exists())
        overlapping=root/'inside'
        r=run(SOURCE,*install_args(overlapping))
        check('installation cannot overlap authorized files',r.returncode!=0 and 'must not overlap' in r.stderr and not overlapping.exists())
        existing=lab/'existing';existing.mkdir();sentinel=existing/'keep.txt';sentinel.write_text('untouched')
        r=run(SOURCE,*install_args(existing))
        check('existing unrelated prefix never overwritten',r.returncode!=0 and sentinel.read_text()=='untouched' and list(existing.iterdir())==[sentinel])
        alias=lab/'alias';alias.symlink_to(existing,target_is_directory=True)
        r=run(SOURCE,*install_args(alias))
        check('symlink prefix is not followed or clobbered',r.returncode!=0 and alias.is_symlink() and sentinel.read_text()=='untouched')
        r=run(SOURCE,*install_args())
        check('actual verified installation succeeds without starting or pairing',r.returncode==0 and 'No device was started' in r.stdout and not (state/'credential.json').exists())
        check('exact binary installed with private directory and modes',sha(installed)==digest and prefix.stat().st_mode&0o777==0o700 and installed.stat().st_mode&0o777==0o700 and (prefix/'launch.json').stat().st_mode&0o777==0o600 and state.stat().st_mode&0o777==0o700)
        config=json.loads((prefix/'launch.json').read_text())
        check('exact command argument is not interpreted as permission',config['commands']==[command,'--allow-write'] and config['allow_write'] is False)
        check('local install defaults remote HTTPS opt-in off',config['allow_remote_https'] is False)
        legacy=config.copy();legacy.pop('allow_remote_https');(prefix/'launch.json').write_text(json.dumps(legacy))
        r=run(installed,'service')
        check('unsafe systemd executable path refuses unit but leaves foreground installation intact',r.returncode!=0 and 'service-safe prefix' in r.stderr and installed.exists())
        service_prefix=lab/'service safe'
        r=run(SOURCE,*install_args(service_prefix))
        check('separate service-safe installation succeeds without starting',r.returncode==0)
        r=run(service_prefix/'agent','service')
        check('systemd unit text quotes executable path and does not auto restart revoked process',r.returncode==0 and ('ExecStart="'+str(service_prefix/'agent')+'" remote --prefix "'+str(service_prefix)+'"') in r.stdout and 'Restart=no' in r.stdout and 'NoNewPrivileges=true' in r.stdout and 'KillMode=control-group' in r.stdout)
        check('service-safe fixture can be removed locally',run(service_prefix/'agent','uninstall').returncode==0)
        named_prefix=lab/'named-prefix'
        named_args=install_args(named_prefix)
        named_args[named_args.index('--relay')+1]='https://localhost:8443'
        r=run(SOURCE,*named_args)
        check('named installer refuses before creation without opt-in',r.returncode!=0 and not named_prefix.exists())
        r=run(SOURCE,*named_args,'--allow-remote-https')
        named_cfg=json.loads((named_prefix/'launch.json').read_text())
        check('named installer persists explicitly opted-in HTTPS origin without pairing',r.returncode==0 and named_cfg['allow_remote_https'] is True and named_cfg['relay']=='https://localhost:8443/' and not (named_prefix/'state'/'credential.json').exists())
        check('named HTTPS installation can be removed without network',run(named_prefix/'agent','uninstall').returncode==0)
        r=run(SOURCE,'remote','--prefix',str(prefix))
        check('remote requires actual installed executable inode',r.returncode!=0 and 'installed executable' in r.stderr and not (state/'credential.json').exists())
        launch=prefix/'launch.json';launch.chmod(0o644)
        r=run(installed,'remote');launch.chmod(0o600)
        check('public launch config refuses safely before pairing',r.returncode!=0 and not (state/'credential.json').exists())
        saved=prefix/'saved.json';launch.rename(saved);launch.symlink_to(sentinel)
        r=run(installed,'remote');launch.unlink();saved.rename(launch)
        check('launch configuration symlink denied',r.returncode!=0 and sentinel.read_text()=='untouched')
        server,_,_=start(BIN/'server',[addr,str(lab/'relay.db')],'isolated preview',{'AIC_TEST_OWNER_TOKEN':owner})
        # No PATH executable (including Node) is available during the device launch.
        agent,alog,text=start(installed,['remote'],'Pairing code:',{'PATH':'/nonexistent'})
        pair=re.search(r'Pairing code: ([A-Z0-9]+)',text).group(1)
        check('installed agent uses actual pairing only when remote starts',req('/device/approve',{'user_code':pair})[0]==200)
        poll(lambda:'Device ready' in alog.read_text());device=next(d['id'] for d in req('/devices')[1] if d['device_name']==name)
        check('installed agent online with private persistent credential',device_online(device) and (state/'credential.json').stat().st_mode&0o777==0o600)
        init()
        check('installed actual MCP read works with no Node in PATH',call('read_file',{'deviceId':device,'path':'fixture.txt'})['content'][0]['text']=='[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\none\ntwo')
        result=call('start_process',{'deviceId':device,'command':command,'timeout_ms':1000})
        check('only individually approved command executes',not result.get('isError') and 'installed proof' in result['content'][0]['text'])
        check('default read-only installed capability cannot write',call('write_file',{'deviceId':device,'path':'denied.txt','content':'bad'}).get('isError') and not (root/'denied.txt').exists())
        check('default command policy denies unapproved command',call('start_process',{'deviceId':device,'command':'echo denied'}).get('isError'))
        upgraded=lab/'new-static-artifact';shutil.copyfile(SOURCE,upgraded);upgraded.chmod(0o700)
        # ELF loader ignores trailing fixture bytes. Different verified binary identity, same test implementation.
        with upgraded.open('ab') as f:f.write(b'AI Commander synthetic upgrade identity')
        upgrade_digest=sha(upgraded)
        def upgrade(exe=upgraded,d=upgrade_digest,*extra):return run(exe,'upgrade','--prefix',str(prefix),'--sha256',d,*extra)
        r=upgrade()
        check('upgrade refuses during running device state lock',r.returncode!=0 and 'another process' in r.stderr and sha(installed)==digest and not (prefix/'.upgrade.json').exists())
        r=run(SOURCE,'uninstall','--prefix',str(prefix))
        check('uninstall refuses during running device state lock',r.returncode!=0 and 'another process' in r.stderr and installed.exists())
        agent.terminate();agent.wait(timeout=10);poll(lambda:not device_online(device))
        check('local stop keeps credential and authorization',agent.returncode==0 and (state/'credential.json').exists() and any(d['id']==device for d in req('/devices')[1]))
        agent,alog,_=start(installed,['remote'],'Device ready',{'PATH':'/nonexistent'})
        poll(lambda:device_online(device))
        check('installed remote restart reuses same paired identity','Pairing code:' not in alog.read_text())
        check('explicit dashboard disconnect retained',req('/device/disconnect',{'device_id':device})[0]==200)
        agent.wait(timeout=15);check('dashboard disconnect stopped installed remote',agent.returncode==0 and not device_online(device))
        keep=prefix/'user-note';keep.write_text('untouched')
        cred=(state/'credential.json').read_bytes()
        journal=prefix/'.upgrade.json'
        def persisted():return {p.name:p.read_bytes() for p in state.iterdir() if p.is_file()}
        before=persisted()
        old_cfg=json.loads(launch.read_text());old_cfg.setdefault('allow_remote_https',False)
        new_cfg={**old_cfg,'sha256':upgrade_digest}
        def write_journal(old,new):
            journal.write_text(json.dumps({'old':old,'new_sha256':new}));journal.chmod(0o600)
        def set_binary(src):
            temp=prefix/'fixture-replacement';shutil.copyfile(src,temp);temp.chmod(0o700);temp.replace(installed)
        r=upgrade(upgraded,upgrade_digest,'--from-sha256','0'*64)
        check('stale expected executable digest refuses before journal under lock',r.returncode!=0 and 'changed since upgrade confirmation' in r.stderr and not journal.exists() and sha(installed)==digest and persisted()==before)
        r=upgrade(upgraded,'0'*64)
        check('upgrade requires independent new artifact checksum before changing state',r.returncode!=0 and not journal.exists() and sha(installed)==digest and persisted()==before)
        check('upgrade does not allow new permission flags',upgrade(upgraded,upgrade_digest,'--allow-write').returncode!=0 and sha(installed)==digest)
        link=prefix/'hardlink-fixture';os.link(installed,link)
        check('upgrade refuses multiply linked installed executable',upgrade().returncode!=0 and sha(installed)==digest and not journal.exists());link.unlink()
        journal.symlink_to(keep)
        check('upgrade refuses symlink journal without changing target',upgrade().returncode!=0 and keep.read_text()=='untouched');journal.unlink()
        r=upgrade(upgraded,upgrade_digest,'--from-sha256',digest)
        check('actual stopped upgrade only changes verified executable and launch checksum',r.returncode==0 and sha(installed)==upgrade_digest and json.loads(launch.read_text())==new_cfg and persisted()==before and keep.read_text()=='untouched' and not journal.exists() and not device_online(device))
        check('verified upgraded artifacts retain private modes',installed.stat().st_mode&0o777==0o700 and launch.stat().st_mode&0o777==0o600)
        r=upgrade()
        check('same verified artifact upgrade is idempotent',r.returncode==0 and 'already' in r.stdout and persisted()==before)
        agent,alog,_=start(installed,['remote'],'Device ready',{'PATH':'/nonexistent'});poll(lambda:device_online(device))
        check('upgraded agent reconnects same identity and reads same real file','Pairing code:' not in alog.read_text() and call('read_file',{'deviceId':device,'path':'fixture.txt'})['content'][0]['text'].endswith('one\ntwo'))
        check('upgraded read-only and command gates remain unchanged',call('write_file',{'deviceId':device,'path':'denied.txt','content':'bad'}).get('isError') and call('start_process',{'deviceId':device,'command':'echo denied'}).get('isError'))
        agent.terminate();agent.wait(timeout=10);poll(lambda:not device_online(device));before=persisted()
        # Model the durable states left after power loss between fsynced renames.
        # No fake server/state or results: the next upgrade really completes each one.
        write_journal(new_cfg,digest)
        check('journal blocks ordinary installed lifecycle before recovery',all(run(installed,*args).returncode!=0 for args in [('remote',),('remote','--logout'),('uninstall',),('service',)]) and persisted()==before)
        check('interrupted upgrade requires same verified target',upgrade().returncode!=0 and journal.exists() and sha(installed)==upgrade_digest)
        r=upgrade(SOURCE,digest)
        check('journal-only interrupted state resumes to verified target',r.returncode==0 and sha(installed)==digest and json.loads(launch.read_text())==old_cfg and not journal.exists() and persisted()==before)
        write_journal(old_cfg,upgrade_digest);set_binary(upgraded)
        receipt=journal.read_bytes()
        r=upgrade(upgraded,upgrade_digest,'--from-sha256',digest)
        check('recovery stale expected binary leaves receipt and state untouched',r.returncode!=0 and 'changed since upgrade confirmation' in r.stderr and journal.read_bytes()==receipt and persisted()==before)
        r=upgrade(upgraded,upgrade_digest,'--from-sha256',upgrade_digest)
        check('interruption after binary replacement resumes config update',r.returncode==0 and sha(installed)==upgrade_digest and json.loads(launch.read_text())==new_cfg and not journal.exists() and persisted()==before)
        write_journal(new_cfg,digest);set_binary(SOURCE);launch.write_text(json.dumps(old_cfg))
        r=upgrade(SOURCE,digest)
        check('interruption after both replacements completes journal cleanup',r.returncode==0 and sha(installed)==digest and json.loads(launch.read_text())==old_cfg and not journal.exists() and persisted()==before)
        write_journal({**old_cfg,'allow_write':True},upgrade_digest)
        check('edited recovery policy cannot expand local authorization',upgrade().returncode!=0 and sha(installed)==digest and json.loads(launch.read_text())==old_cfg and journal.exists());journal.unlink()
        write_journal(old_cfg,upgrade_digest);launch.write_text(json.dumps(new_cfg))
        check('out-of-order state refuses rather than trusts inconsistent checksum',upgrade().returncode!=0 and sha(installed)==digest and journal.exists());launch.write_text(json.dumps(old_cfg));journal.unlink()
        check('all recovery tests preserved original credential and unrelated file',(state/'credential.json').read_bytes()==cred and persisted()==before and keep.read_text()=='untouched')
        r=run(installed,'uninstall')
        check('uninstall removes only verified executable and keeps state/authorization',r.returncode==0 and not installed.exists() and keep.read_text()=='untouched' and launch.exists() and (state/'credential.json').read_bytes()==cred and any(d['id']==device for d in req('/devices')[1]))
        r=run(SOURCE,*install_args(extra=['--reinstall','--allow-write']))
        check('reinstall rejects changed privileges while preserving existing credential',r.returncode!=0 and not installed.exists() and (state/'credential.json').read_bytes()==cred)
        r=run(SOURCE,*install_args(extra=['--reinstall']))
        check('explicit identical reinstall recovers verified artifact without destroying state',r.returncode==0 and sha(installed)==digest and (state/'credential.json').read_bytes()==cred)
        agent,alog,_=start(installed,['remote'],'Device ready',{'PATH':'/nonexistent'});poll(lambda:device_online(device))
        check('reinstalled device reconnects same identity without pairing','Pairing code:' not in alog.read_text())
        check('owner may still revoke installed device',req('/device/revoke',{'device_id':device})[0]==200)
        agent.wait(timeout=15)
        check('revoked installed device exits permanently and cannot reconnect',agent.returncode==0 and run(installed,'remote').returncode!=0)
        check('uninstall after revocation remains local only',run(installed,'uninstall').returncode==0 and not installed.exists() and (state/'credential.json').read_bytes()==cred)
        installed.write_text('not installed binary');installed.chmod(0o700)
        r=run(SOURCE,'uninstall','--prefix',str(prefix))
        check('uninstall refuses unexpected executable without deleting it',r.returncode!=0 and installed.read_text()=='not installed binary')
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
