"""Real HTTP protected-resource tests; mock authorization server only."""
from mcp_result import completed
import base64, hashlib, http.server, http.client, json, os, pathlib, re, secrets, subprocess, threading, time, tempfile
import urllib.parse, urllib.request, urllib.error

owner=secrets.token_urlsafe(32)
secret=secrets.token_urlsafe(32)
client_id='fixture-resource'
owner_subject='fixture-owner'
accepted=secrets.token_urlsafe(32)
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
        elif token!=accepted:result={'active':False}
        body=json.dumps(result).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)

def check(label,test):
    assert test,label
    print('PASS',label,flush=True)

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def req(path,token=None,data=None,session=None):
    headers={'Accept':'application/json, text/event-stream'}
    if token is not None:headers['Authorization']='Bearer '+token
    if data is not None:headers['Content-Type']='application/json'
    if session:headers['Mcp-Session-Id']=session
    if data is not None and path=='/mcp' and data.get('method')!='initialize':headers['MCP-Protocol-Version']='2025-11-25'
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

httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Identity)
issuer='http://127.0.0.1:'+str(httpd.server_port)
thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
try:
    # Reserve an available local port before starting the relay.
    import socket
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    resource=f'http://127.0.0.1:{port}/mcp'
    env={**os.environ,'AIC_TEST_OWNER_TOKEN':owner,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':client_id,'AIC_OAUTH_CLIENT_SECRET':secret,'AIC_OAUTH_OWNER_SUBJECT':owner_subject,'AIC_OAUTH_MOCK_LOOPBACK':'1'}
    binary=pathlib.Path(__file__).resolve().parents[1]/'target/debug/server'
    # HTTP OAuth outside the explicit mock setting fails at startup.
    nonmock=env.copy();nonmock.pop('AIC_OAUTH_MOCK_LOOPBACK')
    r=subprocess.run([str(binary),'127.0.0.1:0'],env=nonmock,capture_output=True,text=True,timeout=5)
    check('production resource configuration rejects plaintext URLs',r.returncode!=0 and 'HTTPS' in r.stderr)
    badmock={**env,'AIC_OAUTH_INTROSPECTION_URL':'http://192.0.2.1/introspect'}
    r=subprocess.run([str(binary),'127.0.0.1:0'],env=badmock,capture_output=True,text=True,timeout=5)
    check('test-only introspection cannot target external host',r.returncode!=0 and 'loopback' in r.stderr)
    partial=env.copy();partial.pop('AIC_OAUTH_OWNER_SUBJECT')
    r=subprocess.run([str(binary),'127.0.0.1:0'],env=partial,capture_output=True,text=True,timeout=5)
    check('partial configuration fails closed',r.returncode!=0)
    server=subprocess.Popen([str(binary),f'127.0.0.1:{port}'],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=server.stdout.readline();assert 'isolated preview' in line,line
    st,m,h=req('/.well-known/oauth-protected-resource/mcp')
    check('public resource metadata exact resource issuer scopes',st==200 and m=={'resource':resource,'authorization_servers':[issuer],'bearer_methods_supported':['header'],'scopes_supported':['mcp:access']} and secret not in json.dumps(m))
    st,b,h=init(None)
    check('missing OAuth access token discovers exact metadata URL',st==401 and ('resource_metadata="'+resource.removesuffix('/mcp')+'/.well-known/oauth-protected-resource/mcp"') in h.get('WWW-Authenticate',''))
    check('mock mode rejects static owner credential on MCP',init(owner)[0]==401 and owner not in requests)
    check('valid access token cannot authorize dashboard API',req('/devices',accepted)[0]==401 and accepted not in requests)
    check('local test owner retains separate dashboard access',req('/devices',owner)[0]==200)
    verifier=secrets.token_urlsafe(32)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    st,pair,_=req('/device/start',data={'name':'oauth-fixture','code_challenge':challenge});assert st==200
    assert req('/device/approve',owner,{'user_code':pair['user_code']})[0]==200
    st,dev,_=req('/device/poll',data={'device_code':pair['device_code'],'code_verifier':verifier});assert st==200
    device_token=dev['device_token']
    check('device credential never forwarded to authorization server',init(device_token)[0]==401 and device_token not in requests)
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
    conn.putrequest('POST','/mcp')
    conn.putheader('Authorization','Bearer '+accepted)
    conn.putheader('Authorization','Bearer '+owner)
    conn.putheader('Content-Length','0')
    conn.endheaders()
    response=conn.getresponse(); response.read(); conn.close()
    check('ambiguous duplicate authorization headers denied',response.status==401 and accepted not in requests)

    for token in ['unknown','wrong-audience','multi-audience','wrong-issuer','wrong-owner','expired','future','missing-exp','id-token']:
        st,b,h=init(token)
        check('deny OAuth token: '+token,st==401 and 'invalid_token' in h.get('WWW-Authenticate',''))
    st,b,h=init('bad-scope')
    check('deny insufficient scope',st==403 and 'insufficient_scope' in h.get('WWW-Authenticate',''))
    check('redirect is not followed',init('redirect')[0]==503 and redirect_hits==0)
    check('identity provider outage fails closed',init('unavailable')[0]==503)
    check('oversized introspection response fails closed',init('huge')[0]==503)
    check('single-element audience array accepted',init('array-aud')[0]==200)
    st,b,h=init(accepted);sid=h.get('Mcp-Session-Id')
    check('valid OAuth token initializes actual MCP',st==200 and 'result' in b)
    st,b,h=req('/mcp',accepted,{'jsonrpc':'2.0','method':'notifications/initialized'},sid)
    check('initialize notification with OAuth accepted',st in (200,202,204))
    st,b,_=req('/mcp',accepted,{'jsonrpc':'2.0','id':2,'method':'tools/list'},sid)
    check('actual MCP list uses OAuth resource access',st==200 and len(b['result']['tools'])==34)
    fixture=tempfile.TemporaryDirectory(prefix="aic-oauth-fixture-")
    root=pathlib.Path(fixture.name)/'files';root.mkdir()
    (root/'proof.txt').write_text('OAuth synthetic file')
    agent=subprocess.Popen([str(binary.with_name('agent')),resource.removesuffix('/mcp'),str(root),'oauth-real-agent','--state-dir',str(pathlib.Path(fixture.name)/'state')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    line=agent.stdout.readline();match=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert match,line
    assert req('/device/approve',owner,{'user_code':match.group(1)})[0]==200
    line=agent.stdout.readline();assert 'Device ready' in line,line
    devices=req('/devices',owner)[1]
    device=next(x for x in devices if x['device_name']=='oauth-real-agent')
    st,b,_=req('/mcp',accepted,{'jsonrpc':'2.0','id':4,'method':'tools/call','params':{'name':'read_file','arguments':{'deviceId':device['id'],'path':'proof.txt'}}},sid)
    st,b,_=completed((st,b,_),lambda cid:req('/mcp',accepted,{'jsonrpc':'2.0','id':5,'method':'tools/call','params':{'name':'get_tool_result','arguments':{'call_id':cid}}},sid))
    check('OAuth caller reads actual synthetic file through paired Rust agent',st==200 and b['result']['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nOAuth synthetic file')
    revoked=True
    st,b,h=req('/mcp',accepted,{'jsonrpc':'2.0','id':3,'method':'tools/list'},sid)
    check('token revocation blocks previously initialized MCP client next request',st==401 and 'invalid_token' in h.get('WWW-Authenticate',''))
    check('access token never grants owner API access',req('/review/pending',accepted)[0]==401)
    check('metadata never exposes introspection secret or owner token',secret not in json.dumps(req('/.well-known/oauth-protected-resource')[1]) and owner not in json.dumps(req('/.well-known/oauth-protected-resource')[1]))
finally:
    if agent is not None:
        agent.terminate();agent.wait(timeout=5)
    if fixture is not None:fixture.cleanup()
    if server is not None:
        server.terminate();server.wait(timeout=5)
    httpd.shutdown();httpd.server_close()
