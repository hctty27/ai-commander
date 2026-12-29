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

import pty, select, signal
WRAPPER=pathlib.Path(__file__).resolve().parents[1]/'scripts/install-linux.sh'
def interactive(args, response, timeout=30, wrapper=WRAPPER):
    pid,fd=pty.fork()
    if pid==0:
        os.execv('/bin/sh',['sh',str(wrapper),*args])
    output=b''; sent=False; deadline=time.monotonic()+timeout
    try:
        while time.monotonic()<deadline:
            if fd not in select.select([fd],[],[],.25)[0]:continue
            try:chunk=os.read(fd,65536)
            except OSError as e:
                if e.errno==5: break
                raise
            if not chunk:break
            output+=chunk
            if not sent and b'to continue:' in output:
                os.write(fd,(response+'\n').encode());sent=True
        else:
            os.kill(pid,signal.SIGKILL)
            raise AssertionError('interactive wrapper timeout')
    finally:
        os.close(fd)
        _,status=os.waitpid(pid,0)
    return os.waitstatus_to_exitcode(status),output.decode(errors='replace')
with tempfile.TemporaryDirectory(prefix='aic-system-service-preflight-') as td:
    lab=pathlib.Path(td)
    root=lab/'allowed';root.mkdir();(root/'fixture.txt').write_text('one\ntwo\n')
    prefix=lab/'service safe';installed=prefix/'agent';state=prefix/'state';credential=state/'credential.json'
    digest=sha(SOURCE);name='service-safe-device'
    with socket.socket() as guard:
        guard.bind(('127.0.0.1',0));guard.listen(10)
        addr='127.0.0.1:'+str(guard.getsockname()[1]);base='http://'+addr
        args=['install','--prefix',str(prefix),'--sha256',digest,'--relay',base,'--root',str(root),'--name',name]
        check('verified nonroot installation',run(SOURCE,*args).returncode==0)
        check('system unit requires foreground pairing',run(installed,'service','--system').returncode!=0)
        before=(prefix/'launch.json').read_bytes()
        def no_network(label, diagnostic):
            r=run(installed,'remote','--resume-only')
            check(label,r.returncode!=0 and diagnostic in r.stderr and 'Pairing code:' not in r.stdout and guard not in select.select([guard],[],[],.25)[0] and (prefix/'launch.json').read_bytes()==before)
        no_network('absent credential fails before any TCP connection','resume-only requires an existing valid device credential')
        credential.write_text('not a credential');credential.chmod(0o600)
        bad=credential.read_bytes();no_network('invalid credential fails before any TCP connection','invalid stored credential')
        check('invalid credential unchanged',credential.read_bytes()==bad)
        credential.write_text(json.dumps({'relay':'http://127.0.0.1:1/','device_id':'d95cf63e-9f3a-4b6b-a990-6ae4649d1f17','device_token':'a'*43}))
        bad=credential.read_bytes();no_network('wrong-origin credential fails before any TCP connection','credential bound to another relay')
        check('wrong-origin credential unchanged',credential.read_bytes()==bad)
        credential.unlink()
        check('guard never received a request',guard not in select.select([guard],[],[],.25)[0])
    try:
        server,_,_=start(BIN/'server',[addr,str(lab/'relay.db')],'isolated preview',{'AIC_TEST_OWNER_TOKEN':owner})
        agent,alog,t=start(installed,['remote'],'Pairing code:',{'PATH':'/nonexistent'})
        pair=re.search(r'Pairing code: ([A-Z0-9]+)',t).group(1)
        check('normal foreground still pairs explicitly',req('/device/approve',{'user_code':pair})[0]==200)
        poll(lambda:'Device ready' in alog.read_text());device=next(d['id'] for d in req('/devices')[1] if d['device_name']==name)
        cred=credential.read_bytes()
        check('staging while running refuses lock',run(installed,'service','--system').returncode!=0)
        agent.terminate();agent.wait(timeout=10);poll(lambda:not device_online(device))
        r=run(installed,'service','--system')
        expected=f'[Unit]\nDescription=AI Commander independent device agent\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=simple\nUser={os.geteuid()}\nGroup={os.getegid()}\nExecStart="{installed}" remote --resume-only --prefix "{prefix}"\nRestart=no\nUMask=0077\nNoNewPrivileges=true\nKillMode=control-group\nTimeoutStopSec=30\n\n[Install]\nWantedBy=multi-user.target\n'
        check('exact stopped system unit contains fixed nonroot account and no secrets',r.returncode==0 and r.stdout==expected and os.geteuid()!=0 and os.getegid()!=0 and credential.read_bytes()==cred)
        out=lab/'ai-commander.service';out.write_text('unrelated')
        r=run('/bin/sh',str(WRAPPER),'stage-system-unit',str(prefix),str(out))
        check('stage refuses unrelated exact output no overwrite',r.returncode!=0 and out.read_text()=='unrelated')
        out.unlink();out.symlink_to(root/'fixture.txt')
        r=run('/bin/sh',str(WRAPPER),'stage-system-unit',str(prefix),str(out))
        check('stage refuses symlink output without altering fixture',r.returncode!=0 and out.is_symlink() and (root/'fixture.txt').read_text()=='one\ntwo\n')
        out.unlink()
        rc,msg=interactive(['stage-system-unit',str(prefix),str(out)],'cancel')
        check('explicit stage refusal has no output',rc!=0 and not out.exists())
        rc,msg=interactive(['stage-system-unit',str(prefix),str(out)],'stage')
        check('exact atomic nonroot staged bytes mode0600, no service started',rc==0 and out.read_text()==expected and out.stat().st_mode&0o777==0o600 and not device_online(device) and credential.read_bytes()==cred)
        # The wrapper install validates the artifact before execution and
        # requires explicit terminal confirmation. Use a private copied package.
        package=lab/'package';package.mkdir()
        shutil.copy2(SOURCE,package/'agent');shutil.copy2(WRAPPER,package/'install-linux.sh')
        other=lab/'wrapper-install'
        wrapperargs=['install','--sha256','0'*64,'--prefix',str(other),'--relay',base,'--root',str(root),'--name','wrapper']
        r=run('/bin/sh',str(package/'install-linux.sh'),*wrapperargs)
        check('wrapper wrong checksum refuses before install or consent',r.returncode!=0 and 'checksum mismatch' in r.stderr and not other.exists())
        wrapperargs[2]=digest
        rc,msg=interactive(wrapperargs,'cancel',wrapper=package/'install-linux.sh')
        check('wrapper explicit install refusal leaves no prefix',rc!=0 and not other.exists())
        rc,msg=interactive(wrapperargs,'install',wrapper=package/'install-linux.sh')
        check('wrapper exact verified consent installs without starting or pairing',rc==0 and sha(other/'agent')==digest and not (other/'state'/'credential.json').exists())
        root_check=run('sudo','-n',str(installed),'service','--system')
        check('root execution refuses before reading state',root_check.returncode!=0 and 'dedicated non-root' in root_check.stderr)
        agent,alog,_=start(installed,['remote','--resume-only'],'Device ready',{'PATH':'/nonexistent'})
        poll(lambda:device_online(device));init()
        check('resume-only reconnects same identity without pairing and real MCP read', 'Pairing code:' not in alog.read_text() and call('read_file',{'deviceId':device,'path':'fixture.txt'})['content'][0]['text'].endswith('one\ntwo'))
        check('resume-only retains local file/command restrictions',call('write_file',{'deviceId':device,'path':'denied.txt','content':'bad'}).get('isError') and not (root/'denied.txt').exists() and call('start_process',{'deviceId':device,'command':'echo denied'}).get('isError'))
        check('owner revokes existing credential',req('/device/revoke',{'device_id':device})[0]==200)
        agent.wait(timeout=15);poll(lambda:not device_online(device))
        r=run(installed,'remote','--resume-only')
        check('revoked resume-only cannot connect or pair and keeps credential',r.returncode!=0 and 'Pairing code:' not in r.stdout and credential.read_bytes()==cred and not device_online(device))
        if shutil.which('systemd-analyze'):
            r=run('systemd-analyze','verify',str(out))
            check('systemd actual unit parser preflight, not activation',r.returncode==0)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
        for f in logs:f.close()
