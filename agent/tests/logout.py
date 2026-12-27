"""Actual installed and foreground logout, durable server receipt and fail-closed tests."""
import hashlib,http.server,json,os,pathlib,re,secrets,socket,sqlite3,subprocess,tempfile,threading,time,urllib.error,urllib.request,uuid
BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
AGENT=BIN/'agent'
owner=secrets.token_urlsafe(32)
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def run(*args,env=None):
    return subprocess.run([str(AGENT),*map(str,args)],capture_output=True,text=True,timeout=90,env={**os.environ,**(env or {})})
def launch(exe,args,marker,env=None):
    p=subprocess.Popen([str(exe),*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env={**os.environ,**(env or {})});procs.append(p)
    line=p.stdout.readline();assert marker in line,line
    return p,line
def stop(p):
    if p.poll() is None:p.terminate();p.wait(timeout=10)
def req(path,obj=None,token=owner,base=None):
    url=(base or origin)+path
    h={'Content-Type':'application/json'}
    if token:h['Authorization']='Bearer '+token
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a,**k):return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    try:r=opener.open(urllib.request.Request(url,data=None if obj is None else json.dumps(obj).encode(),headers=h),timeout=8)
    except urllib.error.HTTPError as e:r=e
    with r:return r.status,json.loads(r.read()),r.headers
def pair(args,state):
    p,line=launch(AGENT,args,'Pairing code:')
    code=re.search(r'Pairing code: ([A-Z0-9]+)',line).group(1)
    assert req('/device/approve',{'user_code':code})[0]==200
    assert 'Device ready' in p.stdout.readline()
    c=json.loads((state/'credential.json').read_text())
    return p,c
def installed_pair(exe,state):
    p,line=launch(exe,['remote'],'Pairing code:')
    assert req('/device/approve',{'user_code':re.search(r'Pairing code: ([A-Z0-9]+)',line).group(1)})[0]==200
    assert 'Device ready' in p.stdout.readline()
    return p,json.loads((state/'credential.json').read_text())
def online(c):
    return any(x['id']==c['device_id'] and x['status']=='online' for x in req('/devices')[1])
def payload(c):return {'device_id':c['device_id'],'request_id':str(uuid.uuid4())}
def wait_for(f):
    for _ in range(200):
        if f():return True
        time.sleep(.05)
    return False

procs=[]
with tempfile.TemporaryDirectory(prefix='aic-logout-') as td:
    lab=pathlib.Path(td);root=lab/'files';root.mkdir();(root/'proof.txt').write_text('logout fixture')
    origin='http://127.0.0.1:'+str(port());addr=origin.removeprefix('http://')
    db=lab/'relay.db';prefix=lab/'installed';state=prefix/'state';installed=prefix/'agent'
    digest=hashlib.sha256(AGENT.read_bytes()).hexdigest()
    installed_args=['install','--prefix',prefix,'--sha256',digest,'--relay',origin,'--root',root,'--name','installed-logout']
    assert run(*installed_args).returncode==0
    def ilog():return subprocess.run([str(installed),'remote','--logout'],capture_output=True,text=True,timeout=90)
    check('unpaired installed logout performs no request or pairing with no server',ilog().returncode==0 and not (state/'credential.json').exists())
    def server():return launch(BIN/'server',[addr,db],'isolated preview',{'AIC_TEST_OWNER_TOKEN':owner})[0]
    try:
        srv=server();a,ca=installed_pair(installed,state)
        state2=lab/'second-state';bargs=[origin,root,'second','--state-dir',state2]
        b,cb=pair(bargs,state2)
        p=payload(ca)
        check('owner bearer cannot impersonate device self-revoke',req('/device/self-revoke',p,owner)[0]==401)
        check('second device bearer cannot revoke first device',req('/device/self-revoke',p,cb['device_token'])[0]==401 and online(ca) and online(cb))
        check('unknown and malformed token cannot confirm arbitrary revocation',req('/device/self-revoke',p,secrets.token_urlsafe(32))[0]==401 and req('/device/self-revoke',p,'bad')[0]==401)
        check('running installed logout refuses exclusive state lock',ilog().returncode!=0 and online(ca))
        stop(a)
        original=(state/'credential.json').read_bytes()
        (state/'preferences.json').write_text('{"fileReadLineLimit":1234,"fileWriteLineLimit":56}');(state/'preferences.json').chmod(0o600)
        history=state/'tool-history.jsonl'
        if not history.exists():history.write_text('');history.chmod(0o600)
        history_before=history.read_bytes();prefs_before=(state/'preferences.json').read_bytes()
        # Invalid local target must never be sent to relay.
        (state/'credential.json').chmod(0o644)
        check('public local credential rejects logout and is retained',ilog().returncode!=0 and (state/'credential.json').read_bytes()==original)
        (state/'credential.json').chmod(0o600)
        credential=state/'credential.json';saved=state/'saved';credential.rename(saved);credential.symlink_to(saved)
        check('symlink local credential rejected without removing target',ilog().returncode!=0 and credential.is_symlink() and saved.read_bytes()==original)
        credential.unlink();saved.rename(credential)
        alias=state/'alias';os.link(credential,alias)
        check('hardlinked local credential refused without modifying either link',ilog().returncode!=0 and alias.read_bytes()==original)
        alias.unlink()
        check('mismatched exact relay origin rejected before sending credential',run('logout','http://127.0.0.1:'+str(port()),root,'--state-dir',state).returncode!=0 and credential.read_bytes()==original)
        stop(srv)
        check('offline installed logout retains original local credential',ilog().returncode!=0 and credential.read_bytes()==original)
        srv=server();assert wait_for(lambda:online(cb))
        result=ilog()
        check('confirmed installed remote --logout revokes exactly its own device and removes credential',result.returncode==0 and not credential.exists() and not any(x['id']==ca['device_id'] for x in req('/devices')[1]) and online(cb))
        check('logout retains private preferences history launch executable and other files',(state/'preferences.json').read_bytes()==prefs_before and history.read_bytes()==history_before and (prefix/'launch.json').exists() and installed.exists())
        p=payload(ca);st,receipt,h=req('/device/self-revoke',p,ca['device_token'])
        check('exact revoked credential receives idempotent matching receipt',st==200 and receipt=={**p,'revoked':True} and h['Cache-Control']=='no-store')
        stop(srv);srv=server()
        p=payload(ca);st,receipt,_=req('/device/self-revoke',p,ca['device_token'])
        check('idempotent receipt remains available after durable restart',st==200 and receipt=={**p,'revoked':True})
        check('first self revocation audit is recorded once without secrets',sum(x['event']=='device_self_revoke' and x['device']==ca['device_id'] for x in req('/audit')[1])==1 and ca['device_token'] not in json.dumps(req('/audit')[1]))
        stale=lab/'stale';stale.mkdir(mode=0o700);(stale/'credential.json').write_bytes(original);(stale/'credential.json').chmod(0o600)
        old=run(origin,root,'stale','--state-dir',stale)
        check('revoked saved token cannot connect or automatically pair',old.returncode!=0 and 'Pairing code' not in old.stdout)
        check('repeat local logout without credential is harmless',ilog().returncode==0 and not credential.exists())
        a,ca2=installed_pair(installed,state)
        check('explicit next start pairs a new identity and preserves preferences',ca2['device_id']!=ca['device_id'] and online(ca2) and (state/'preferences.json').read_bytes()==prefs_before)
        stop(a)
        # Fail the first audit insert. Revocation and audit must roll back,
        # and the device retains credentials, even if server must restart.
        with sqlite3.connect(db) as conn:
            conn.execute("CREATE TRIGGER fail_logout BEFORE INSERT ON audit WHEN json_extract(NEW.event_json,'$.event')='device_self_revoke' BEGIN SELECT RAISE(ABORT,'fixture failure'); END")
        current=credential.read_bytes()
        check('durable audit failure cannot acknowledge logout or remove credential',ilog().returncode!=0 and credential.read_bytes()==current)
        with sqlite3.connect(db) as conn:
            check('failed self-revoke transaction leaves old authorization unmodified',conn.execute('SELECT revoked FROM devices WHERE id=?',(ca2['device_id'],)).fetchone()==(0,))
            conn.execute("DROP TRIGGER fail_logout")
        stop(srv);srv=server()
        check('retry after storage recovery durably revokes and clears credential',ilog().returncode==0 and not credential.exists())
        assert wait_for(lambda:online(cb))
        # The dedicated endpoint closes a live device; installed CLI requires
        # its own local lock and cannot race a local running instance.
        p=payload(cb);st,receipt,_=req('/device/self-revoke',p,cb['device_token'])
        check('direct authenticated self-revoke closes actual live WSS agent',st==200 and receipt=={**p,'revoked':True} and b.wait(timeout=10)==0 and not online(cb))
        result=run('logout',origin,root,'--state-dir',state2)
        check('foreground logout acknowledges prior same-device revocation',result.returncode==0 and not (state2/'credential.json').exists())
        # Ephemeral preview must not claim durable revocation.
        eaddr='127.0.0.1:'+str(port());eorigin='http://'+eaddr
        ep,_=launch(BIN/'server',[eaddr],'isolated preview',{'AIC_TEST_OWNER_TOKEN':owner})
        v=secrets.token_urlsafe(32);challenge=__import__('base64').urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip('=')
        _,x,_=req('/device/start',{'name':'ephemeral','code_challenge':challenge},None,eorigin)
        assert req('/device/approve',{'user_code':x['user_code']},owner,eorigin)[0]==200
        _,ecred,_=req('/device/poll',{'device_code':x['device_code'],'code_verifier':v},None,eorigin)
        check('ephemeral relay refuses durable self-logout confirmation',req('/device/self-revoke',payload(ecred),ecred['device_token'],eorigin)[0]==503)
        stop(ep)
        # Forged synthetic receipts test bounded local response handling,
        # without using any real account or remote endpoint.
        mode='wrong-id';hits=[]
        class Fake(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                hits.append(self.path);j=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                data={**j,'revoked':True}
                if mode=='redirect':
                    self.send_response(307);self.send_header('Location','/target');self.end_headers();return
                if mode=='wrong-id':data['device_id']=str(uuid.uuid4())
                if mode=='wrong-request':data['request_id']=str(uuid.uuid4())
                if mode=='false':data['revoked']=False
                if mode=='unknown':data['extra']='bad'
                raw=b'{' if mode=='malformed' else (b'x'*4097 if mode=='large' else json.dumps(data).encode())
                self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers()
                try:self.wfile.write(raw)
                except BrokenPipeError:pass
        mock=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fake);thread=threading.Thread(target=mock.serve_forever,daemon=True);thread.start()
        try:
            mbase=f'http://127.0.0.1:{mock.server_port}';mstate=lab/'mock-state';mstate.mkdir(mode=0o700)
            mfile=mstate/'credential.json';mfile.write_text(json.dumps({'relay':mbase+'/','device_id':str(uuid.uuid4()),'device_token':secrets.token_urlsafe(32)}));mfile.chmod(0o600)
            before=mfile.read_bytes()
            for mode in ['wrong-id','wrong-request','false','unknown','malformed','large','redirect']:
                result=run('logout',mbase,root,'--state-dir',mstate)
                check('forged or unconfirmed receipt retained credential: '+mode,result.returncode!=0 and mfile.read_bytes()==before)
            check('logout never follows a response redirect','/target' not in hits)
        finally:
            mock.shutdown();mock.server_close()
    finally:
        for p in reversed(procs):stop(p)
