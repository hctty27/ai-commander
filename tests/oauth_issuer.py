"""Actual Rust issuer + relay + agent; all identities and files synthetic."""
import base64,hashlib,json,os,pathlib,re,secrets,socket,subprocess,tempfile,urllib.error,urllib.parse,urllib.request

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
issuer=f'http://127.0.0.1:{port()}'
relay=f'http://127.0.0.1:{port()}'
resource=relay+'/mcp'
redirect=f'http://127.0.0.1:{port()}/callback'
owner=secrets.token_urlsafe(32)
admin=secrets.token_urlsafe(32)
shared=secrets.token_urlsafe(32)
client='fixture-client'
subject='fixture-owner'
basic='Basic '+base64.b64encode(('relay-introspector:'+shared).encode()).decode()
procs=[]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
http=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def req(url,*,form=None,obj=None,auth=None,mcp=False):
    h={}
    if auth:h['Authorization']=auth
    if mcp:h['Accept']='application/json, text/event-stream'
    if form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
    elif obj is not None:
        h['Content-Type']='application/json';data=json.dumps(obj).encode()
        if mcp and obj.get('method')!='initialize':h['MCP-Protocol-Version']='2025-11-25'
    else:data=None
    try:r=http.open(urllib.request.Request(url,data=data,headers=h),timeout=12)
    except urllib.error.HTTPError as e:r=e
    with r:
        raw=r.read().decode()
        if raw.startswith('event:') or raw.startswith('data:'):
            values=[json.loads(x[5:].strip()) for x in raw.splitlines() if x.startswith('data:')]
            b=next((v for v in reversed(values) if 'result' in v or 'error' in v),{})
        else:
            try:b=json.loads(raw) if raw else {}
            except ValueError:b={'raw':raw}
        return r.status,b,r.headers
def launch(name,args,env,marker):
    p=subprocess.Popen([str(BIN/name),*args],env={**os.environ,**env},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(p)
    line=p.stdout.readline();assert marker in line,line
    return p
def request_params():
    verifier=secrets.token_urlsafe(32)
    p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')}
    return p,verifier
def authorize(p):
    return req(issuer+'/authorize?'+urllib.parse.urlencode(p))
def make_code(p,allow=True):
    st,b,_=authorize(p);assert st==200,b
    consent=b['consent_id']
    st,b,h=req(issuer+'/authorize/decision',obj={'consent_id':consent,'allow':allow},auth='Bearer '+owner)
    assert st in (302,303),(st,b)
    target=urllib.parse.urlparse(h['Location'])
    assert target.scheme+'://'+target.netloc+target.path==redirect
    q=urllib.parse.parse_qs(target.query)
    assert q['state']==[p['state']],q
    return q
def exchange(code,verifier,**overrides):
    return req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'resource':resource,'redirect_uri':redirect,'code':code,'code_verifier':verifier,**overrides})
def refresh(token,**overrides):
    return req(issuer+'/token',form={'grant_type':'refresh_token','client_id':client,'resource':resource,'refresh_token':token,**overrides})
def inspect(token,auth=basic):
    return req(issuer+'/introspect',form={'token':token,'token_type_hint':'access_token'},auth=auth)
def mcp(token,method,id=1,params=None):
    p={'jsonrpc':'2.0','method':method}
    if id is not None:p['id']=id
    if params is not None:p['params']=params
    return req(resource,obj=p,auth='Bearer '+token,mcp=True)
def init(token):
    return mcp(token,'initialize',params={'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'issuer-fixture','version':'1'}})
env={'AIC_AUTH_SERVER_LOCAL_PREVIEW':'1','AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':client,'AIC_AUTH_REDIRECT':redirect,'AIC_AUTH_OWNER_SUBJECT':subject,'AIC_AUTH_TEST_OWNER_TOKEN':owner,'AIC_AUTH_INTROSPECTION_ID':'relay-introspector','AIC_AUTH_INTROSPECTION_SECRET':shared}
try:
    no_preview={**os.environ,**env};no_preview.pop('AIC_AUTH_SERVER_LOCAL_PREVIEW',None)
    r=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env=no_preview,capture_output=True,timeout=5)
    check('authorization server refuses non-preview startup',r.returncode!=0)
    auth_process=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
    launch('server',[relay.removeprefix('http://')],{'AIC_TEST_OWNER_TOKEN':admin,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':'relay-introspector','AIC_OAUTH_CLIENT_SECRET':shared,'AIC_OAUTH_OWNER_SUBJECT':subject,'AIC_OAUTH_MOCK_LOOPBACK':'1'},'isolated preview')
    st,b,h=req(issuer+'/.well-known/oauth-authorization-server')
    check('actual issuer metadata discovery',st==200 and b['issuer']==issuer and b['token_endpoint']==issuer+'/token' and b['code_challenge_methods_supported']==['S256'])
    p,verifier=request_params()
    for k,v in [('redirect_uri','http://127.0.0.1:9/wrong'),('client_id','unknown'),('resource','http://127.0.0.1:9/mcp'),('scope','mcp:admin'),('response_type','token'),('state',''),('code_challenge_method','plain'),('code_challenge','short')]:
        st,b,h=authorize({**p,k:v});check('no redirect on invalid authorization '+k,st==400 and h.get('Location') is None)
    st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p)+'&client_id=duplicate')
    check('duplicate authorization parameters rejected',st==400)
    st,b,h=authorize(p);consent=b['consent_id']
    check('authorization consent is pending, never auto issues code',st==200 and b['resource']==resource and b['redirect_uri']==redirect and b['requires_owner_consent'] and 'code' not in b)
    check('untrusted client cannot approve owner consent',req(issuer+'/authorize/decision',obj={'consent_id':consent,'allow':True})[0]==401)
    st,b,h=req(issuer+'/authorize/decision',obj={'consent_id':consent,'allow':False},auth='Bearer '+owner)
    check('owner denies and state preserved',st in (302,303) and 'error=access_denied' in h['Location'] and urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['state']==[p['state']])
    check('consent cannot be replayed',req(issuer+'/authorize/decision',obj={'consent_id':consent,'allow':True},auth='Bearer '+owner)[0]==400)
    p,v=request_params();code=make_code(p)['code'][0]
    check('wrong resource rejected at token endpoint',exchange(code,v,resource='wrong')[0]==400)
    check('wrong redirect rejected at token endpoint',exchange(code,v,redirect_uri='http://127.0.0.1:9/callback')[0]==400)
    check('wrong valid-length PKCE fails',exchange(code,secrets.token_urlsafe(32))[0]==400)
    # Correct exchange after rejected verifier MUST be denied (consumed code).
    check('failed PKCE consumes one-time grant',exchange(code,v)[0]==400)
    p,v=request_params();code=make_code(p)['code'][0]
    st,b,h=exchange(code,v)
    check('actual Oxide Auth code exchange',st==200 and b.get('access_token') and b.get('refresh_token') and b['token_type'].lower()=='bearer' and 0<b['expires_in']<=300 and h['Cache-Control']=='no-store')
    access=b['access_token'];rt=b['refresh_token']
    check('authorization code replay rejected',exchange(code,v)[0]==400)
    check('introspection requires confidential resource credential',inspect(access,None)[0]==401)
    st,b,_=inspect(access)
    check('introspection returns exact audience, owner and scope',st==200 and b['active'] and b['aud']==resource and b['sub']==subject and b['scope']=='mcp:access')
    check('refresh credential never valid for MCP',not inspect(rt)[1]['active'] and init(rt)[0]==401)
    st,b,_=init(access)
    check('actual issued access token initializes remote MCP',st==200 and 'result' in b)
    mcp(access,'notifications/initialized',id=None)
    check('actual issued access token lists 34 original tools',len(mcp(access,'tools/list')[1]['result']['tools'])==34)
    with tempfile.TemporaryDirectory(prefix='aic-issuer-') as td:
        root=pathlib.Path(td)/'files';root.mkdir();(root/'fixture.txt').write_text('independent authorization fixture')
        agent=subprocess.Popen([str(BIN/'agent'),relay,str(root),'issuer-agent','--state-dir',str(pathlib.Path(td)/'private')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(agent)
        line=agent.stdout.readline();match=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert match,line
        assert req(relay+'/device/approve',obj={'user_code':match.group(1)},auth='Bearer '+admin)[0]==200
        line=agent.stdout.readline();assert 'Device ready' in line,line
        d=next(d for d in req(relay+'/devices',auth='Bearer '+admin)[1] if d['device_name']=='issuer-agent')
        st,b,_=mcp(access,'tools/call',params={'name':'read_file','arguments':{'deviceId':d['id'],'path':'fixture.txt'}})
        check('end-to-end issued token reads file through real paired Rust agent',st==200 and b['result']['content'][0]['text']=='independent authorization fixture')
        check('access token denied dashboard owner endpoint',req(relay+'/devices',auth='Bearer '+access)[0]==401)
        check('refresh cannot expand scope',refresh(rt,scope='mcp:admin')[0]==400)
        check('refresh cannot change audience',refresh(rt,resource='wrong')[0]==400)
        st,b,_=refresh(rt)
        check('refresh rotates both token types',st==200 and b['access_token']!=access and b['refresh_token']!=rt)
        access2,rt2=b['access_token'],b['refresh_token']
        check('old access revoked immediately after rotation',init(access)[0]==401)
        check('new access authorizes actual MCP',init(access2)[0]==200)
        check('replayed refresh refused',refresh(rt)[0]==400)
        check('refresh replay revokes family including new access and refresh',init(access2)[0]==401 and refresh(rt2)[0]==400)
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        access3,rt3=b['access_token'],b['refresh_token']
        check('revoking current access removes whole grant family',req(issuer+'/revoke',form={'client_id':client,'token':access3})[0]==200 and init(access3)[0]==401 and refresh(rt3)[0]==400)
        from concurrent.futures import ThreadPoolExecutor
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        current=b['refresh_token']
        with ThreadPoolExecutor(max_workers=2) as executor:
            results=list(executor.map(lambda _:refresh(current),range(2)))
        check('concurrent refresh has exactly one successful exchange',sorted(r[0] for r in results)==[200,400])
        winner=next(r[1] for r in results if r[0]==200)
        check('concurrent replay invalidates winning token family',init(winner['access_token'])[0]==401 and refresh(winner['refresh_token'])[0]==400)
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        old_access,old_refresh=b['access_token'],b['refresh_token']
        auth_process.terminate();auth_process.wait(timeout=5)
        check('real authorization outage fails closed',init(old_access)[0]==503)
        auth_process=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        check('preview restart revokes in-memory grants',init(old_access)[0]==401 and refresh(old_refresh)[0]==400)
        agent.terminate();agent.wait(timeout=5)
finally:
    for p in reversed(procs):
        if p.poll() is None:p.terminate();p.wait(timeout=5)
