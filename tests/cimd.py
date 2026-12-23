"""CIMD local-only mock document retrieval, identity binding and SSRF boundaries."""
import base64,hashlib,http.server,json,os,pathlib,secrets,socket,subprocess,tempfile,threading,urllib.error,urllib.parse,urllib.request

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
issuer=f'http://127.0.0.1:{port()}';relay=f'http://127.0.0.1:{port()}';resource=relay+'/mcp'
redirect=f'http://127.0.0.1:{port()}/callback';alternate=f'http://127.0.0.1:{port()}/alternate'
owner=secrets.token_urlsafe(32);admin=secrets.token_urlsafe(32);secret=secrets.token_urlsafe(32)
hits=[];mode={};procs=[]
class DocumentServer(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        hits.append(self.path)
        case=mode.get(self.path,'valid')
        if case=='outage':self.send_error(503);return
        if case=='redirect':
            self.send_response(302);self.send_header('Location',provider+'/target');self.end_headers();return
        id=provider+self.path
        data={'client_id':id,'client_name':'Metadata client '+self.path,'redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code'],'scope':'mcp:access','logo_uri':provider+'/target','jwks_uri':provider+'/target'}
        if case=='mismatch':data['client_id']=provider+'/foreign.json'
        if case=='changed':data['redirect_uris']=[alternate]
        if case=='changed-name':data['client_name']='Different client name'
        if case=='unsupported-auth':data['token_endpoint_auth_method']='private_key_jwt'
        if case=='unsafe-callback':data['redirect_uris']=['http://example.invalid/cb']
        if case=='too-large':data['padding']='x'*40000
        body=b'{bad json' if case=='malformed' else json.dumps(data).encode()
        self.send_response(200);self.send_header('Content-Type','text/html' if case=='wrong-content' else 'application/json');self.send_header('Content-Length',str(len(body)));self.end_headers()
        try:self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError):pass
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def req(url,*,form=None,obj=None,headers=None):
    h=dict(headers or {})
    if form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
    elif obj is not None:h['Content-Type']='application/json';data=json.dumps(obj).encode()
    else:data=None
    try:r=opener.open(urllib.request.Request(url,data=data,headers=h),timeout=12)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode()
        try:b=json.loads(raw) if raw else {}
        except ValueError:b={'raw':raw}
        return r.status,b,r.headers
def launch(name,args,env,marker):
    p=subprocess.Popen([str(BIN/name),*args],env={**os.environ,**env},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(p)
    line=p.stdout.readline();assert marker in line,line
    return p
def params(client,callback=redirect):
    verifier=secrets.token_urlsafe(32)
    p={'response_type':'code','client_id':client,'redirect_uri':callback,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')}
    return p,verifier
def begin(p,html=False):
    return req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Accept':'text/html'} if html else {})
def decide(consent):
    return req(issuer+'/authorize/decision',obj={'consent_id':consent,'allow':True},headers={'Authorization':'Bearer '+owner})
def code_for(client,callback=redirect):
    p,v=params(client,callback);st,b,h=begin(p);assert st==200,b
    st,b,h=decide(b['consent_id']);assert st in (302,303),(st,b)
    target=urllib.parse.urlparse(h['Location']);q=urllib.parse.parse_qs(target.query)
    assert target.scheme+'://'+target.netloc+target.path==callback and q['state']==[p['state']] and q['iss']==[issuer]
    return q['code'][0],v
def exchange(client,code,v,callback=redirect):
    return req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':callback,'resource':resource,'code':code,'code_verifier':v})
def issue(client):
    code,v=code_for(client);st,b,_=exchange(client,code,v);assert st==200,b
    return b['access_token'],b['refresh_token']
def refresh(client,token):
    return req(issuer+'/token',form={'grant_type':'refresh_token','client_id':client,'resource':resource,'refresh_token':token})
def introspect(token):
    auth='Basic '+base64.b64encode(('introspector:'+secret).encode()).decode()
    return req(issuer+'/introspect',form={'token':token},headers={'Authorization':auth})[1]
def mcp(token):
    return req(resource,obj={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'cimd-fixture','version':'1'}}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream'})[0]

httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),DocumentServer);provider=f'http://127.0.0.1:{httpd.server_port}'
thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
paths=['/a.json','/b.json','/redirect.json','/bad.json','/malformed.json','/large.json','/content.json','/auth.json','/unsafe.json']
a,b=[provider+p for p in paths[:2]]
mode.update({'/redirect.json':'redirect','/bad.json':'mismatch','/malformed.json':'malformed','/large.json':'too-large','/content.json':'wrong-content','/auth.json':'unsupported-auth','/unsafe.json':'unsafe-callback'})
with tempfile.TemporaryDirectory(prefix='aic-cimd-') as td:
    env={'AIC_AUTH_SERVER_LOCAL_PREVIEW':'1','AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':'static-fixture','AIC_AUTH_REDIRECT':redirect,'AIC_AUTH_OWNER_SUBJECT':'fixture-owner','AIC_AUTH_TEST_OWNER_TOKEN':owner,'AIC_AUTH_INTROSPECTION_ID':'introspector','AIC_AUTH_INTROSPECTION_SECRET':secret,'AIC_AUTH_DB':str(pathlib.Path(td)/'issuer.db'),'AIC_AUTH_CIMD_MOCK_URLS':json.dumps([provider+x for x in paths])}
    try:
        public={k:v for k,v in env.items() if k!='AIC_AUTH_CIMD_MOCK_URLS'}
        public['AIC_AUTH_CIMD_URLS']=json.dumps(['https://127.0.0.1/client.json'])
        r=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**public},capture_output=True,timeout=8)
        check('public CIMD refuses IP-literal identifier',r.returncode!=0)
        wrong={**env,'AIC_AUTH_CIMD_MOCK_URLS':json.dumps(['http://127.0.0.2:9999/client.json'])}
        r=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**wrong},capture_output=True,timeout=8)
        check('test CIMD cannot target different loopback interface',r.returncode!=0)
        proc=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        launch('server',[relay.removeprefix('http://')],{'AIC_TEST_OWNER_TOKEN':admin,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':'introspector','AIC_OAUTH_CLIENT_SECRET':secret,'AIC_OAUTH_OWNER_SUBJECT':'fixture-owner','AIC_OAUTH_MOCK_LOOPBACK':'1'},'isolated preview')
        st,meta,h=req(issuer+'/.well-known/oauth-authorization-server')
        check('only enabled CIMD advertises metadata documents',st==200 and meta['client_id_metadata_document_supported'] and 'registration_endpoint' not in meta)
        count=len(hits);p,v=params(provider+'/not-allowlisted')
        st,body,h=begin(p)
        check('unknown metadata URL rejected before any request',st==400 and len(hits)==count and 'Location' not in h)
        for path in paths[2:]:
            p,v=params(provider+path);st,body,h=begin(p)
            check('reject invalid metadata '+path,st==400 and 'Location' not in h)
        check('metadata redirects and referenced logo/JWKS never fetched','/target' not in hits)
        p,v=params(a,alternate);st,body,h=begin(p)
        check('metadata client cannot use undeclared callback',st==400 and 'Location' not in h)
        p,v=params(a);st,body,h=begin(p,True);html=body['raw']
        check('CIMD consent shows full identifier and exact callback',st==200 and a in html and redirect in html)
        a_access,a_refresh=issue(a);b_access,b_refresh=issue(b)
        check('metadata URLs act as distinct client IDs not generated DCR IDs',introspect(a_access)['client_id']==a and introspect(b_access)['client_id']==b and mcp(a_access)==200 and mcp(b_access)==200)
        check('CIMD cross-client refresh rejected',refresh(b,a_refresh)[0]==400 and introspect(a_access)['active'])
        # HTTP transient failure must stop the exchange but not invalidate grants.
        mode['/a.json']='outage'
        st,body,h=refresh(a,a_refresh)
        check('metadata outage fails closed without silently invalidating token',st==503 and introspect(a_access)['active'])
        mode['/a.json']='valid'
        st,body,h=refresh(a,a_refresh);assert st==200,body
        a2,r2=body['access_token'],body['refresh_token']
        proc.terminate();proc.wait(timeout=5)
        proc=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        check('metadata client identity and issued grants persist on restart',introspect(a2)['client_id']==a and introspect(b_access)['client_id']==b)
        st,body,h=refresh(a,r2);assert st==200,body
        a3,r3=body['access_token'],body['refresh_token']
        mode['/a.json']='mismatch';st,body,h=refresh(a,r3)
        check('client_id mismatch revokes only affected metadata client',st==400 and not introspect(a3)['active'] and introspect(b_access)['active'])
        mode['/a.json']='valid'
        a4,r4=issue(a)
        p,v=params(a);st,body,h=begin(p);assert st==200
        pending=body['consent_id'];mode['/a.json']='changed-name'
        st,body,h=decide(pending)
        check('changed metadata between consent and approval refuses redirect and revokes grant',st==400 and 'Location' not in h and not introspect(a4)['active'])
        mode['/a.json']='valid'
        a5,r5=issue(a);mode['/a.json']='changed'
        p,v=params(a,alternate);st,body,h=begin(p)
        check('changed callback requires explicit re-onboarding, no silent grant expansion',st==400 and 'Location' not in h and not introspect(a5)['active'])
        check('unrelated client grant remains active',introspect(b_access)['active'])
        proc.terminate();proc.wait(timeout=5)
        proc=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        check('invalidated CIMD grants remain revoked across restart',not introspect(a5)['active'] and introspect(b_access)['active'])

        check('document fetch never follows ancillary or redirect addresses','/target' not in hits)
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=5)
        httpd.shutdown();httpd.server_close()
