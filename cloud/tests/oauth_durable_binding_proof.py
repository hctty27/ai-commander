"""Dormant durable trusted binding; offline disposable DB seeding, actual restricted agents only."""
from mcp_result import completed
import base64, hashlib, http.server, http.client, json, os, pathlib, re, secrets, subprocess, threading, time, tempfile
import urllib.parse, urllib.request, urllib.error

owner=secrets.token_urlsafe(32)
secret=secrets.token_urlsafe(32)
client_id='fixture-resource'
owner_subject='fixture-owner'
accepted=secrets.token_urlsafe(32)
second=secrets.token_urlsafe(32)
legacy=secrets.token_urlsafe(32)
revoked=False
requests=[]
resource=''
issuer=''
server=None
agent=None
fixture=None
redirect_hits=0

class Identity(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_POST(self):
        global redirect_hits
        if self.path=='/unexpected':
            redirect_hits+=1; self.send_error(500); return
        if self.path!='/introspect':
            self.send_error(404); return
        auth=self.headers.get('Authorization')
        if auth!='Basic '+base64.b64encode((client_id+':'+secret).encode()).decode():
            self.send_error(401); return
        form=urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        token=form['token'][0]
        requests.append(token)
        if token=='redirect':
            self.send_response(307);self.send_header('Location',issuer+'/unexpected');self.end_headers();return
        if token=='unavailable':
            self.send_error(503);return
        now=int(time.time())
        result={'active':True,'iss':issuer,'sub':owner_subject,'aud':resource,'scope':'mcp:access','exp':now+60,'token_type':'Bearer'}
        if token==accepted and revoked:result={'active':False}
        elif token=='wrong-audience':result['aud']='https://other.invalid/mcp'
        elif token=='multi-audience':result['aud']=[resource,'https://other.invalid/mcp']
        elif token=='wrong-issuer':result['iss']='https://other.invalid'
        elif token=='wrong-owner':result['sub']='other-user'
        elif token=='expired':result['exp']=now-1
        elif token=='future':result['nbf']=now+60
        elif token=='missing-exp':del result['exp']
        elif token=='id-token':result['token_type']='ID'
        elif token=='bad-scope':result['scope']='mcp:access.other'
        elif token=='huge':result['padding']='x'*40000
        elif token=='array-aud':result['aud']=[resource]
        elif token not in (accepted,second,legacy):result={'active':False}
        if result.get('active') and token in (accepted,second): result['client_id']='proof-client-a' if token==accepted else 'proof-client-b'
        body=json.dumps(result).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)

def check(label,test):
    assert test,label
    print('PASS',label,flush=True)

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def req(path,token=None,data=None,session=None,extra=None):
    headers={'Accept':'application/json, text/event-stream'}
    if token is not None:headers['Authorization']='Bearer '+token
    if data is not None:headers['Content-Type']='application/json'
    if session:headers['Mcp-Session-Id']=session
    if data is not None and path=='/mcp' and data.get('method')!='initialize':headers['MCP-Protocol-Version']='2025-11-25'
    headers.update(extra or {})
    request=urllib.request.Request(resource.removesuffix('/mcp')+path,data=None if data is None else json.dumps(data).encode(),headers=headers)
    try:r=opener.open(request,timeout=12)
    except urllib.error.HTTPError as e:r=e
    with r:
        body=r.read().decode()
        if body.startswith('event:') or body.startswith('data:'):
            vals=[json.loads(line[5:].strip()) for line in body.splitlines() if line.startswith('data:')]
            obj=next((v for v in reversed(vals) if 'result' in v or 'error' in v),{})
        else:
            try: obj=json.loads(body) if body else {}
            except ValueError:obj={'raw':body}
        return r.status,obj,r.headers

def init(token):
    return req('/mcp',token,{'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'oauth-fixture','version':'1.0'}}})


def session(token):
    st,obj,headers=init(token); assert st==200 and 'result' in obj
    sid=headers.get('Mcp-Session-Id');check('current configured stateless MCP omits session ID',sid is None)
    assert req('/mcp',token,{'jsonrpc':'2.0','method':'notifications/initialized'},sid)[0] in (200,202,204)
    return sid
counter=10
def call(token,sid,name,args=None,extra=None):
    global counter
    counter+=1
    return req('/mcp',token,{'jsonrpc':'2.0','id':counter,'method':'tools/call','params':{'name':name,'arguments':args or {}}},sid,extra)
def rendered(x): return x[1]['result']['content'][0]['text']
def denied(x): return x[0] in (401,403,404) or x[1].get('result',{}).get('isError') is True or 'error' in x[1]
def read(t,sid,device):
    return completed(call(t,sid,'read_file',{'deviceId':device,'path':'proof.txt'}),lambda cid:call(t,sid,'get_tool_result',{'call_id':cid}))
children=[]
def launch(binary,args,env,marker,lab):
    log=lab/f'proc-{len(children)}.log'
    f=log.open('w');p=subprocess.Popen([str(binary),*map(str,args)],env=env,stdout=f,stderr=subprocess.STDOUT)
    children.append((p,f))
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        assert p.poll() is None,'fixture process stopped'
        m=re.search(marker,log.read_text())
        if m:return m
        time.sleep(.05)
    raise AssertionError('fixture readiness timeout')
def wait_device(name):
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        rows=req('/devices',owner)[1]
        m=next((x for x in rows if x['device_name']==name and x['status']=='online'),None)
        if m:return m['id']
        time.sleep(.05)
    raise AssertionError('device did not connect')

import sqlite3, uuid
def stop_all():
    for p,f in reversed(children):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=5)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        f.close()
    children.clear()
def read_rows(db,device):
    with sqlite3.connect(f'file:{db}?mode=ro',uri=True) as con:
        rows=[json.loads(row[0]) for row in con.execute('SELECT record_json FROM remote_calls')]
    return [r for r in rows if r['device']==device and r['tool']=='read_file']
def result(t,sid,ident): return call(t,sid,'get_tool_result',{'call_id':ident})
def list_calls(t,sid):return json.loads(rendered(call(t,sid,'list_remote_tool_calls')))
def visible(t,sid):return {r['id'] for r in json.loads(rendered(call(t,sid,'list_devices')))}
httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Identity)
issuer='http://127.0.0.1:'+str(httpd.server_port)
threading.Thread(target=httpd.serve_forever,daemon=True).start()
with tempfile.TemporaryDirectory(prefix='aic-durable-binding-') as td:
    lab=pathlib.Path(td)
    try:
        import socket
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        resource=f'http://127.0.0.1:{port}/mcp'
        env={**os.environ,'AIC_TEST_OWNER_TOKEN':owner,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':client_id,'AIC_OAUTH_CLIENT_SECRET':secret,'AIC_OAUTH_OWNER_SUBJECT':owner_subject,'AIC_OAUTH_MOCK_LOOPBACK':'1'}
        binary=pathlib.Path(__file__).resolve().parents[1]/'target/debug/server'
        db=lab/'relay.db'
        roots=('synthetic-proof-bound-a','synthetic-proof-legacy')
        for name in roots:
            root=lab/name;root.mkdir();(root/'proof.txt').write_text(name)
        def server_up():
            launch(binary,[f'127.0.0.1:{port}',db],env,r'isolated preview',lab)
        def agents_up(names,first=False):
            ids={}
            for name in names:
                marker=r'Pairing code: ([A-Z0-9]+)' if first else r'Device ready'
                m=launch(binary.with_name('agent'),[resource.removesuffix('/mcp'),lab/name,name,'--state-dir',lab/(name+'-state')],os.environ,marker,lab)
                if first: assert req('/device/approve',owner,{'user_code':m.group(1)})[0]==200
                else: assert 'Pairing code:' not in pathlib.Path(children[-1][1].name).read_text()
                ids[name]=wait_device(name)
            return ids
        def sessions():return session(accepted),session(second),session(legacy)
        server_up();ids=agents_up(roots,True);chosen,ordinary=(ids[n] for n in roots)
        sa,sb,sl=sessions()
        check('unchanged pre-binding restricted clients all see both actual devices',all(visible(t,sid)=={chosen,ordinary} for t,sid in ((accepted,sa),(second,sb),(legacy,sl))))
        check('pre-binding legacy access remains allowed','synthetic-proof-bound-a' in rendered(read(second,sb,chosen)))
        stop_all()
        old=read_rows(db,chosen)
        assert len(old)==1 and old[0].get('binding_stamp') is None
        old_id=old[0]['id']
        grant=str(uuid.uuid4())
        # This historical fixture previously used a seeded nonpending binding
        # and a legacy restricted transport to test result stamps. Now a
        # bound device must never use that legacy protocol, irrespective of
        # the persisted marker. Retain the pre-binding real read and seed one
        # explicitly synthetic stamped old record to exercise fail-closed
        # history and epoch handling without claiming execution.
        cred_path=lab/(roots[0]+'-state')/'credential.json'
        cred_bytes=cred_path.read_bytes()
        device_token=json.loads(cred_bytes)['device_token']
        new=dict(old[0])
        new_id=str(uuid.uuid4())
        new.update(id=new_id,deferred=True,binding_stamp={'grant_id':grant,'epoch':1,
                    'client_id_digest':list(hashlib.sha256(b'proof-client-a').digest())})
        with sqlite3.connect(db) as con:
            con.execute('INSERT INTO device_bindings(device_id,client_id,grant_id,epoch,wire_pending) VALUES(?,?,?,?,0)',(chosen,'proof-client-a',grant,1))
            con.execute('INSERT INTO remote_calls(id,created,status,record_json) VALUES(?,?,?,?)',
                        (new_id,new['created'],new['status'],json.dumps(new)))
        def bound_wire_status(runtime=False):
            conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
            h={'Authorization':'Bearer '+device_token,'Connection':'Upgrade','Upgrade':'websocket',
               'Sec-WebSocket-Version':'13','Sec-WebSocket-Key':base64.b64encode(os.urandom(16)).decode()}
            if runtime:h['X-Aic-Handshake']='full_grant_runtime_v1'
            try:
                conn.request('GET','/agent',headers=h)
                return conn.getresponse().status
            finally:conn.close()
        def bound_offline():
            return any(r['id']==chosen and r['status']=='offline' for r in req('/devices',owner)[1])
        def legacy_only():
            return agents_up((roots[1],))=={roots[1]:ordinary}
        server_up()
        check('original unbound credential resumes after binding DB restart',legacy_only())
        check('stored false pending marker cannot enable bound legacy WSS or unsigned runtime',
              bound_wire_status()==403 and bound_wire_status(True)==403 and bound_offline() and cred_path.read_bytes()==cred_bytes)
        sa,sb,sl=sessions()
        check('selected authenticated A sees both devices',visible(accepted,sa)=={chosen,ordinary})
        for token,sid in ((second,sb),(legacy,sl)):
            check('unbound client sees only unchanged legacy device',visible(token,sid)=={ordinary})
            check('unbound raw MCP explicit bound UUID denied',denied(call(token,sid,'read_file',{'deviceId':chosen,'path':'proof.txt'})))
            check('legacy ordinary read still works','synthetic-proof-legacy' in rendered(read(token,sid,ordinary)))
            check('unbound caller cannot query pre-binding call result',denied(result(token,sid,old_id)))
        check('pre-binding retained result hidden even from selected client A',denied(result(accepted,sa,old_id)))
        check('trusted principal is not caller meta or header',denied(call(second,sb,'read_file',{'deviceId':chosen,'path':'proof.txt','client_id':'proof-client-a'},extra={'X-Aic-Client-Id':'proof-client-a'})))
        check('selected A cannot dispatch bound native read without activated runtime',denied(read(accepted,sa,chosen)))
        check('bound native history refused until grant-scoped migration',denied(call(accepted,sa,'get_recent_tool_calls',{'deviceId':chosen})))
        check('no executable records added to bound device',len(read_rows(db,chosen))==2)
        for token,sid in ((accepted,sa),(second,sb),(legacy,sl)):
            check('synthetic same-epoch history hidden without native readiness',denied(result(token,sid,new_id)) and all(r['call_id']!=new_id for r in list_calls(token,sid)))
        stop_all()
        server_up()
        check('binding and legacy credential survive second restart without activating bound transport',legacy_only() and bound_wire_status()==403 and bound_offline() and cred_path.read_bytes()==cred_bytes)
        sa,sb,sl=sessions()
        for token,sid in ((accepted,sa),(second,sb),(legacy,sl)):
            check('bound retained history still denied after restart',all(r['call_id']!=new_id for r in list_calls(token,sid)) and denied(result(token,sid,new_id)))
        stop_all()
        with sqlite3.connect(db) as con:
            con.execute('UPDATE device_bindings SET epoch=2 WHERE device_id=?',(chosen,))
        server_up()
        check('synthetic epoch rollover does not unlock bound legacy WSS',legacy_only() and bound_wire_status()==403 and bound_offline())
        sa,sb,sl=sessions()
        check('old grant epoch result and deferred listing invalidated',denied(result(accepted,sa,new_id)) and all(r['call_id']!=new_id for r in list_calls(accepted,sa)))
        check('new epoch preserves selected visibility only and cannot dispatch',visible(accepted,sa)=={chosen,ordinary} and visible(second,sb)=={ordinary} and denied(read(accepted,sa,chosen)) and denied(call(second,sb,'read_file',{'deviceId':chosen,'path':'proof.txt'})))
        # MCP bearer is not an owner browser/admin credential.
        check('client cannot invoke owner revoke route',req('/device/revoke',accepted,{'device_id':chosen})[0]==401)
        check('owner revokes device',req('/device/revoke',owner,{'device_id':chosen})[0]==200)
        check('revoked bound device hidden from selected A',visible(accepted,sa)=={ordinary})
        stop_all();server_up();check('unaffected legacy device resumes after bound revoke',agents_up((roots[1],))=={roots[1]:ordinary})
        sa,sb,sl=sessions()
        check('durably revoked bound device remains absent for all clients',all(visible(t,sid)=={ordinary} for t,sid in ((accepted,sa),(second,sb),(legacy,sl))))
        check('revoked grant result remains denied',denied(result(accepted,sa,new_id)))
        revoked=True
        check('OAuth revocation denies next request',call(accepted,sa,'list_devices')[0]==401)
        stop_all()
        with sqlite3.connect(db) as con:
            con.execute('UPDATE device_bindings SET client_id=? WHERE device_id=?',('bad\nclient',chosen))
        p=subprocess.run([str(binary),f'127.0.0.1:{port}',str(db)],env=env,capture_output=True,text=True,timeout=8)
        check('malformed durable binding fails startup closed',p.returncode!=0 and 'invalid durable client identity' in p.stderr)
    finally:
        stop_all()
        httpd.shutdown();httpd.server_close()
print('PASS dormant durable binding, actual unbound WSS, bound legacy downgrade refused and DB restart; no full-mode activated',flush=True)
