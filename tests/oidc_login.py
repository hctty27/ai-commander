"""Synthetic OIDC provider with real RSA signatures; Rust RP + issuer + relay."""
from mcp_result import completed
import base64,hashlib,http.server,json,os,pathlib,re,secrets,socket,ssl,subprocess,tempfile,threading,time,urllib.error,urllib.parse,urllib.request
from tls_fixture import ca,leaf

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
def pkce(s):return b64(hashlib.sha256(s.encode()).digest())
issuer=f'http://127.0.0.1:{port()}';relay=f'http://127.0.0.1:{port()}';resource=relay+'/mcp'
redirect=f'http://127.0.0.1:{port()}/callback'
owner=secrets.token_urlsafe(32);admin=secrets.token_urlsafe(32);introspection=secrets.token_urlsafe(32)
client='mcp-client';oidc_client='synthetic-oidc';oidc_secret=secrets.token_urlsafe(32);oidc_subject='verified-owner-id'
requests={};exchanges=0;mode='valid';procs=[]
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def send_json(self,data,status=200):
        raw=json.dumps(data).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(raw)
    def do_GET(self):
        if self.path=='/.well-known/openid-configuration':
            self.send_json({'issuer':provider,'authorization_endpoint':provider+'/auth','token_endpoint':provider+'/token','jwks_uri':('http://127.0.0.1:9/jwks' if mode=='bad-discovery' else provider+'/jwks'),'response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'token_endpoint_auth_methods_supported':['client_secret_basic'],'scopes_supported':['openid'],'code_challenge_methods_supported':['S256']})
        elif self.path=='/jwks':
            self.send_json({'keys':[{'kty':'RSA','kid':'fixture','use':'sig','alg':'RS256','n':b64(modulus),'e':'AQAB'}]})
        else:self.send_error(404)
    def do_POST(self):
        global exchanges
        if self.path!='/token':self.send_error(404);return
        exchanges+=1
        auth='Basic '+base64.b64encode((oidc_client+':'+oidc_secret).encode()).decode()
        if self.headers.get('Authorization')!=auth:self.send_json({'error':'invalid_client'},401);return
        p=urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        code=p.get('code',[''])[0];r=requests.pop(code,None)
        if not r or p.get('grant_type')!=['authorization_code'] or p.get('redirect_uri')!=[issuer+'/signin/callback'] or pkce(p.get('code_verifier',[''])[0])!=r['code_challenge']:
            self.send_json({'error':'invalid_grant'},400);return
        t=int(time.time());access=secrets.token_urlsafe(32)
        claims={'iss':provider,'sub':oidc_subject,'aud':oidc_client,'iat':t,'exp':t+300,'nonce':r['nonce'],'at_hash':b64(hashlib.sha256(access.encode()).digest()[:16])}
        if mode=='wrong-sub':claims['sub']='stranger'
        if mode=='wrong-aud':claims['aud']='other-client'
        if mode=='wrong-issuer':claims['iss']='http://127.0.0.1:1'
        if mode=='wrong-nonce':claims['nonce']='other'
        if mode=='expired':claims['exp']=t-10
        if mode=='old-iat':claims['iat']=t-3600
        if mode=='wrong-at-hash':claims['at_hash']='wrong'
        jwt=b64(json.dumps({'alg':'RS256','typ':'JWT','kid':'fixture'}).encode())+'.'+b64(json.dumps(claims).encode())
        sig=subprocess.check_output(['openssl','dgst','-sha256','-sign',str(key)],input=jwt.encode())
        if mode=='wrong-signature':sig=bytes([sig[0]^1])+sig[1:]
        self.send_json({'access_token':access,'token_type':'Bearer','expires_in':300,'id_token':jwt+'.'+b64(sig)})
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def req(url,*,form=None,obj=None,headers=None):
    h=dict(headers or {})
    if form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
    elif obj is not None:h['Content-Type']='application/json';data=json.dumps(obj).encode()
    else:data=None
    try:r=opener.open(urllib.request.Request(url,data=data,headers=h),timeout=15)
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
def new_consent():
    verifier=secrets.token_urlsafe(32)
    p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(verifier)}
    st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Accept':'text/html'});assert st==200,b
    html=b['raw'];id=re.search(r'consent_id=([A-Za-z0-9_-]+)',html).group(1)
    return id,p,verifier,html
def start(id,cookie=None):
    st,b,h=req(issuer+'/signin/start?'+urllib.parse.urlencode({'consent_id':id}),headers={'Cookie':cookie} if cookie else {})
    assert st==303,(st,b)
    target=urllib.parse.urlparse(h['Location']);assert target.scheme+'://'+target.netloc+target.path==provider+'/auth'
    params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
    flow=h['Set-Cookie'].split(';')[0]
    code=secrets.token_urlsafe(32);requests[code]=params
    callback=issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code})
    return callback,flow,params,h
def callback(cb,cookie):return req(cb,headers={'Cookie':cookie} if cookie else {})
def resume(loc,cookie):
    return req(issuer+loc,headers={'Cookie':cookie,'Accept':'text/html'})
def session_cookie(h):
    return next(v.split(';')[0] for v in h.get_all('Set-Cookie') if v.startswith(('aic_oidc_session=','__Host-aic_oidc_session=')))
def csrf_for(html):
    return re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',html).group(1)
def decide(id,csrf,cookie,origin=None):
    return req(issuer+'/authorize/browser-decision',form={'consent_id':id,'csrf':csrf,'decision':'allow'},headers={'Cookie':cookie,'Origin':origin or issuer})
def mcp(token):
    return req(resource,obj={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'oidc-fixture','version':'1'}}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream'})

with tempfile.TemporaryDirectory(prefix='aic-oidc-') as td:
    key=pathlib.Path(td)/'fixture.pem'
    subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True)
    modulus=bytes.fromhex(subprocess.check_output(['openssl','rsa','-in',str(key),'-noout','-modulus'],stderr=subprocess.DEVNULL).decode().strip().split('=')[1])
    httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);provider=f'http://127.0.0.1:{httpd.server_port}'
    t=threading.Thread(target=httpd.serve_forever,daemon=True);t.start()
    env={'AIC_AUTH_SERVER_LOCAL_PREVIEW':'1','AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':client,'AIC_AUTH_REDIRECT':redirect,'AIC_AUTH_OWNER_SUBJECT':'local-owner','AIC_AUTH_TEST_OWNER_TOKEN':owner,'AIC_AUTH_INTROSPECTION_ID':'relay-introspector','AIC_AUTH_INTROSPECTION_SECRET':introspection,'AIC_OIDC_ISSUER':provider,'AIC_OIDC_CLIENT_ID':oidc_client,'AIC_OIDC_CLIENT_SECRET':oidc_secret,'AIC_OIDC_OWNER_SUBJECT':oidc_subject,'AIC_OIDC_MOCK_LOOPBACK':'1'}
    try:
        unsafe=env.copy();unsafe.pop('AIC_OIDC_MOCK_LOOPBACK')
        r=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**unsafe},capture_output=True,timeout=8)
        check('OIDC refuses unapproved plaintext provider without mock mode',r.returncode!=0)
        mode='bad-discovery'
        r=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**env},capture_output=True,timeout=8)
        check('OIDC discovery cannot redirect key retrieval to another origin',r.returncode!=0 and b'OIDC discovery failed' in r.stderr)
        mode='valid'
        launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        launch('server',[relay.removeprefix('http://')],{'AIC_TEST_OWNER_TOKEN':admin,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':'relay-introspector','AIC_OAUTH_CLIENT_SECRET':introspection,'AIC_OAUTH_OWNER_SUBJECT':'local-owner','AIC_OAUTH_MOCK_LOOPBACK':'1'},'isolated preview')
        id,p,v,html=new_consent()
        check('OIDC consent requires identity login and no test password field','Sign in with test identity provider' in html and 'name="credential"' not in html)
        check('configured OIDC disables legacy test owner approval API',req(issuer+'/authorize/decision',obj={'consent_id':id,'allow':True},headers={'Authorization':'Bearer '+owner})[0]==401)
        check('configured OIDC disables old browser credential approval',req(issuer+'/authorize/browser-decision',form={'consent_id':id,'credential':owner,'decision':'allow'},headers={'Origin':issuer})[0]==403)
        cb,flow,params,h=start(id)
        check('OIDC request uses S256 challenge, state, nonce and openid scope',params['code_challenge_method']=='S256' and 'openid' in params['scope'] and len(params['state'])>16 and len(params['nonce'])>16)
        check('login flow cookie is HttpOnly and SameSite Lax','HttpOnly' in h['Set-Cookie'] and 'SameSite=Lax' in h['Set-Cookie'] and 'Path=/signin' in h['Set-Cookie'])
        count=exchanges
        bad_cb=cb.replace(params['state'],secrets.token_urlsafe(32))
        check('callback state mismatch never exchanges provider code',callback(bad_cb,flow)[0]==401 and exchanges==count)
        check('callback without matching browser cookie cannot exchange code',callback(cb,None)[0]==401 and exchanges==count)
        check('wrong browser cookie rejected',callback(cb,'aic_oidc_flow='+secrets.token_urlsafe(32))[0]==401 and exchanges==count)
        st,b,h=callback(cb,flow)
        check('real signed provider ID token yields browser session',st==303 and 'aic_oidc_session=' in ''.join(h.get_all('Set-Cookie')))
        sess=session_cookie(h);location=h['Location']
        check('callback replay cannot create another session',callback(cb,flow)[0]==401)
        st,b,h=resume(location,sess);csrf=csrf_for(b['raw'])
        check('verified owner sees explicit consent without test credential',st==200 and 'Verified owner account' in b['raw'] and 'name="credential"' not in b['raw'])
        check('OIDC session cannot approve without CSRF',decide(id,'bad',sess)[0]==403)
        check('OIDC session cannot approve cross-origin',decide(id,csrf,sess,'http://127.0.0.1:1')[0]==403)
        st,b,h=decide(id,csrf,sess);q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        check('identity-verified explicit authorization returns exact original state',st in (302,303) and q['state']==[p['state']])
        st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':q['code'][0],'code_verifier':v})
        access=b['access_token']
        check('real MCP accepts own issued access token after OIDC login',st==200 and mcp(access)[0]==200)
        check('browser session cookie is not an MCP credential',mcp(sess.split('=',1)[1])[0]==401)
        for mode in ['wrong-sub','wrong-aud','wrong-issuer','wrong-nonce','expired','old-iat','wrong-signature','wrong-at-hash']:
            id2,_,_,_=new_consent();cb2,flow2,_,_=start(id2)
            check('reject ID token '+mode,callback(cb2,flow2)[0]==401)
        mode='valid'
        id3,_,_,_=new_consent();st,b,h=resume('/authorize/resume?consent_id='+id3,sess);csrf=csrf_for(b['raw'])
        check('logout requires CSRF',req(issuer+'/signin/logout',form={'consent_id':id3,'csrf':'wrong'},headers={'Cookie':sess,'Origin':issuer})[0]==403)
        st,b,h=req(issuer+'/signin/logout',form={'consent_id':id3,'csrf':csrf},headers={'Cookie':sess,'Origin':issuer})
        check('logout removes browser session',st==303 and 'Max-Age=0' in h['Set-Cookie'] and decide(id3,csrf,sess)[0]==403)
        check('browser logout does not disclose or forward provider token',mcp(access)[0]==200)
        # Combined single-origin management and authorization. One verified
        # browser session must handle both admin and MCP consent, while the
        # MCP bearer token can never act as a management credential.
        for proc in reversed(procs):
            if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
        issuer=f'http://127.0.0.1:{port()}';relay=issuer;resource=issuer+'/mcp'
        combined_env={**env,'AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_TEST_OWNER_TOKEN':admin,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':'relay-introspector','AIC_OAUTH_CLIENT_SECRET':introspection,'AIC_OAUTH_OWNER_SUBJECT':'local-owner','AIC_OAUTH_MOCK_LOOPBACK':'1','AIC_COMBINED_LOCAL_PREVIEW':'1'}
        wrong={**combined_env,'AIC_OAUTH_OWNER_SUBJECT':'wrong-owner'}
        r=subprocess.run([str(BIN/'server'),issuer.removeprefix('http://')],env={**os.environ,**wrong},capture_output=True,timeout=10)
        check('combined mode refuses mismatched issuer and relay identity',r.returncode!=0 and b'configuration mismatch' in r.stderr)
        missing={k:v for k,v in combined_env.items() if not k.startswith('AIC_OIDC_')}
        r=subprocess.run([str(BIN/'server'),issuer.removeprefix('http://')],env={**os.environ,**missing},capture_output=True,timeout=10)
        check('combined mode refuses missing verified login configuration',r.returncode!=0 and b'requires verified OIDC' in r.stderr)
        launch('server',[issuer.removeprefix('http://')],combined_env,'isolated preview')
        st,b,h=req(issuer+'/admin/session')
        check('combined dashboard reports signed-out identity mode',st==200 and b=={'mode':'oidc','authenticated':False,'mock':True} and h['Cache-Control']=='no-store')
        check('combined relay rejects foreign host',req(issuer+'/admin/session',headers={'Host':'untrusted.invalid'})[0]==400)
        check('combined management denies anonymous and old test bearer',req(issuer+'/devices')[0]==401 and req(issuer+'/devices',headers={'Authorization':'Bearer '+admin})[0]==401)
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0]
        code=secrets.token_urlsafe(32);requests[code]=params
        cb=issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code})
        st,b,h=callback(cb,flow);sess=session_cookie(h)
        check('dashboard login redirects to same-origin management UI',st==303 and h['Location']=='/')
        st,b,h=req(issuer+'/admin/session',headers={'Cookie':sess});csrf=b['csrf']
        check('same verified cookie authenticates management session',st==200 and b['authenticated'] and csrf)
        check('verified cookie can read management devices',req(issuer+'/devices',headers={'Cookie':sess})[0]==200)
        check('verified browser session cookie alone cannot use MCP',req(resource,obj={'jsonrpc':'2.0','id':1,'method':'tools/list'},headers={'Cookie':sess,'Accept':'application/json, text/event-stream'})[0]==401)
        check('browser session ID rejected as MCP Bearer credential',mcp(sess.split('=',1)[1])[0]==401)
        root=pathlib.Path(td)/'combined-fixtures';root.mkdir();(root/'fixture.txt').write_text('single origin fixture')
        device=subprocess.Popen([str(BIN/'agent'),issuer,str(root),'combined-agent','--allow-write','--state-dir',str(pathlib.Path(td)/'agent-state')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(device)
        line=device.stdout.readline();match=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert match,line
        pair_code=match.group(1)
        cookie_headers={'Cookie':sess}
        admin_headers={**cookie_headers,'Origin':issuer,'X-AIC-CSRF':csrf}
        check('cookie alone cannot approve device pairing',req(issuer+'/device/approve',obj={'user_code':pair_code},headers=cookie_headers)[0]==401)
        check('wrong CSRF cannot verify or approve pairing',req(issuer+'/device/verify',obj={'user_code':pair_code},headers={**admin_headers,'X-AIC-CSRF':'wrong'})[0]==401)
        check('cross-origin pairing denied even with correct CSRF',req(issuer+'/device/approve',obj={'user_code':pair_code},headers={**admin_headers,'Origin':'http://127.0.0.1:1'})[0]==401)
        st,b,h=req(issuer+'/device/verify',obj={'user_code':pair_code},headers=admin_headers)
        check('verified dashboard displays exact device identity',st==200 and b['device_name']=='combined-agent')
        check('verified dashboard approves device pairing',req(issuer+'/device/approve',obj={'user_code':pair_code},headers=admin_headers)[0]==200)
        line=device.stdout.readline();assert 'Device ready' in line,line
        d=next(d for d in req(issuer+'/devices',headers=cookie_headers)[1] if d['device_name']=='combined-agent')
        check('actual device appears online under same dashboard session',d['status']=='online')
        v=secrets.token_urlsafe(32);p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)}
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={**cookie_headers,'Accept':'text/html'})
        consent=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        check('same dashboard session authorizes client without another sign-in',st==200 and 'Verified owner account' in b['raw'] and csrf_for(b['raw'])==csrf)
        st,b,h=decide(consent,csrf,sess)
        q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query);assert q['state']==[p['state']]
        st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':q['code'][0],'code_verifier':v})
        access=b['access_token'];assert st==200
        check('single-origin issuer token initializes protected MCP',mcp(access)[0]==200)
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        check('MCP access token cannot read management device list',req(issuer+'/devices',headers={'Authorization':'Bearer '+access})[0]==401)
        def call(name,args,id=3):
            return req(resource,obj={'jsonrpc':'2.0','id':id,'method':'tools/call','params':{'name':name,'arguments':args}},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        st,b,h=call('read_file',{'deviceId':d['id'],'path':'fixture.txt'})
        st,b,h=completed((st,b,h),lambda cid:call('get_tool_result',{'call_id':cid},id=4))
        check('single-origin OAuth token reads actual paired device file',st==200 and b['result']['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nsingle origin fixture')
        st,b,h=call('review_device_call',{'tool_name':'write_file','arguments':{'deviceId':d['id'],'path':'reviewed.txt','content':'approved once'},'client_error':'blocked in fixture','summary':'write test fixture'})
        review=b['result']['structuredContent']['review_id']
        check('dashboard sees pending review from authenticated MCP call',any(x['review_id']==review for x in req(issuer+'/review/pending',headers=cookie_headers)[1]))
        check('MCP token cannot approve its own review',req(issuer+'/review/decision',obj={'review_id':review,'run':True},headers={'Authorization':'Bearer '+access})[0]==401 and not (root/'reviewed.txt').exists())
        check('verified dashboard approves exact review via CSRF',req(issuer+'/review/decision',obj={'review_id':review,'run':True},headers=admin_headers)[0]==200 and (root/'reviewed.txt').read_text()=='approved once')
        check('dashboard revoke requires CSRF',req(issuer+'/device/revoke',obj={'device_id':d['id']},headers=cookie_headers)[0]==401)
        check('verified dashboard can revoke paired device',req(issuer+'/device/revoke',obj={'device_id':d['id']},headers=admin_headers)[0]==200)
        st,b,h=req(issuer+'/signin/logout',form={'csrf':csrf,'consent_id':''},headers={**cookie_headers,'Origin':issuer})
        check('single logout invalidates management cookie',st==204 and req(issuer+'/devices',headers=cookie_headers)[0]==401 and not req(issuer+'/admin/session',headers=cookie_headers)[1]['authenticated'])
        # TLS combined mode: secure browser cookies and actual RFC7662
        # backchannel over HTTPS, still with isolated test OIDC provider.
        for proc in reversed(procs):
            if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
        issuer=f'https://127.0.0.1:{port()}';relay=issuer;resource=issuer+'/mcp'
        ca_cert,ca_key=ca(pathlib.Path(td),'oidc-ca')
        cert,tls_key=leaf(pathlib.Path(td),ca_cert,ca_key,'oidc-leaf')
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_cert))))
        tls_env={**combined_env,'AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_TLS_CERT':str(cert),'AIC_TLS_KEY':str(tls_key),'AIC_TLS_CA':str(ca_cert)}
        tls_env.pop('AIC_OAUTH_MOCK_LOOPBACK')
        plaintext={k:v for k,v in tls_env.items() if not k.startswith('AIC_TLS_')}
        r=subprocess.run([str(BIN/'server'),issuer.removeprefix('https://')],env={**os.environ,**plaintext},capture_output=True,timeout=10)
        check('HTTPS combined issuer cannot start with plaintext listener',r.returncode!=0)
        tls_process=launch('server',[issuer.removeprefix('https://')],tls_env,'HTTPS/WSS')
        st,b,h=req(issuer+'/.well-known/oauth-protected-resource/mcp')
        check('combined TLS discovery advertises HTTPS resource and issuer',st==200 and b['resource']==resource and b['authorization_servers']==[issuer])
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0]
        check('TLS login flow cookie uses Secure prefix and flag',flow.startswith('__Secure-aic_oidc_flow=') and '; Secure' in h['Set-Cookie'] and 'HttpOnly' in h['Set-Cookie'])
        code=secrets.token_urlsafe(32);requests[code]=params
        cb=issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code})
        check('OIDC callback URI is HTTPS',params['redirect_uri']==issuer+'/signin/callback')
        st,b,h=callback(cb,flow);assert st==303,(st,b);sess=session_cookie(h);session_header=next(v for v in h.get_all('Set-Cookie') if v.startswith('__Host-aic_oidc_session='))
        check('HTTPS verified browser session is Host-prefixed Secure HttpOnly',st==303 and sess.startswith('__Host-') and '; Secure' in session_header and 'HttpOnly' in session_header and 'Path=/' in session_header and 'Domain=' not in session_header)
        old_name='aic_oidc_session='+sess.split('=',1)[1]
        check('plaintext-mode cookie name does not authenticate TLS management',req(issuer+'/devices',headers={'Cookie':old_name})[0]==401)
        st,b,h=req(issuer+'/admin/session',headers={'Cookie':sess});csrf=b['csrf']
        check('TLS browser cookie authenticates same-origin management',st==200 and b['authenticated'])
        p,v=(lambda verifier:({'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(verifier)},verifier))(secrets.token_urlsafe(32))
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Cookie':sess,'Accept':'text/html'})
        consent=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        st,b,h=decide(consent,csrf,sess);q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        check('HTTPS authorization redirect binds trusted HTTPS issuer',st in (302,303) and q['iss']==[issuer] and q['state']==[p['state']])
        st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':q['code'][0],'code_verifier':v})
        check('issued OAuth token uses encrypted MCP and HTTPS introspection',st==200 and mcp(b['access_token'])[0]==200)
        st,b,h=req(issuer+'/signin/logout',form={'csrf':csrf,'consent_id':''},headers={'Cookie':sess,'Origin':issuer})
        check('TLS logout clears Secure session and invalidates cookie',st==204 and '__Host-aic_oidc_session=' in h['Set-Cookie'] and '; Secure' in h['Set-Cookie'] and 'Max-Age=0' in h['Set-Cookie'] and req(issuer+'/devices',headers={'Cookie':sess})[0]==401)
        # A named combined TLS fixture exercises the new no-test-bearer
        # routing path. No live provider or public listening is involved.
        for proc in reversed(procs):
            if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
        named_port=port();issuer=f'https://localhost:{named_port}';resource=issuer+'/mcp';relay=issuer
        named_addr=f'127.0.0.1:{named_port}'
        named_cert,named_key=leaf(pathlib.Path(td),ca_cert,ca_key,'named-leaf',san='DNS:localhost')
        named_db=pathlib.Path(td)/'named-relay.db';named_auth=pathlib.Path(td)/'named-auth.db'
        named_env={**tls_env,'AIC_NAMED_HTTPS_MODE':'fixture','AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,
            'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect',
            'AIC_TLS_CERT':str(named_cert),'AIC_TLS_KEY':str(named_key),'AIC_AUTH_DB':str(named_auth),
            'AIC_AUTH_OWNER_SUBJECT':oidc_subject,'AIC_OAUTH_OWNER_SUBJECT':oidc_subject}
        for var in ['AIC_AUTH_SERVER_LOCAL_PREVIEW','AIC_COMBINED_LOCAL_PREVIEW','AIC_AUTH_TEST_OWNER_TOKEN','AIC_TEST_OWNER_TOKEN']:
            named_env.pop(var,None)
        def rejected(env,addr=named_addr,db=named_db,part=b''):
            r=subprocess.run([str(BIN/'server'),addr,str(db)],env={**os.environ,**env},capture_output=True,timeout=10)
            return r.returncode!=0 and part in r.stderr
        for var in ['AIC_AUTH_TEST_OWNER_TOKEN','AIC_TEST_OWNER_TOKEN','AIC_OAUTH_MOCK_LOOPBACK','AIC_AUTH_SERVER_LOCAL_PREVIEW','AIC_COMBINED_LOCAL_PREVIEW','AIC_AUTH_CIMD_MOCK_URLS','AIC_AUTH_DCR_LOCAL_PREVIEW']:
            check('named mode refuses legacy/test config '+var,rejected({**named_env,var:'1'},part=var.encode()) and not named_db.exists())
        check('named mode refuses non-loopback listener',rejected(named_env,addr=f'0.0.0.0:{named_port}',part=b'loopback listener'))
        check('named mode refuses listener port mismatch',rejected(named_env,addr=f'127.0.0.1:{port()}',part=b'matching listener port'))
        check('named mode refuses plaintext listener',rejected({k:v for k,v in named_env.items() if k not in ['AIC_TLS_CERT','AIC_TLS_KEY']},part=b'requires TLS'))
        check('named mode refuses resource mismatch',rejected({**named_env,'AIC_OAUTH_RESOURCE':issuer+'/other'},part=b'same-origin'))
        check('named mode refuses owner mismatch',rejected({**named_env,'AIC_OAUTH_OWNER_SUBJECT':'other'},part=b'same verified owner'))
        check('named mode refuses introspection mismatch',rejected({**named_env,'AIC_OAUTH_CLIENT_SECRET':'not-the-same'},part=b'matching internal'))
        check('named mode requires both persistent databases',rejected({k:v for k,v in named_env.items() if k!='AIC_AUTH_DB'},part=b'AIC_AUTH_DB'))
        check('named mode rejects shared database path',rejected({**named_env,'AIC_AUTH_DB':str(named_db)},part=b'must be separate'))
        check('production candidate refuses test OIDC even with valid fixture settings',rejected({**named_env,'AIC_NAMED_HTTPS_MODE':'production-candidate'},part=b'AIC_OIDC_MOCK_LOOPBACK'))
        nonmock={k:v for k,v in named_env.items() if k not in ['AIC_OIDC_MOCK_LOOPBACK','AIC_TLS_CA']}
        check('production candidate rejects localhost name and non-Google provider',rejected({**nonmock,'AIC_NAMED_HTTPS_MODE':'production-candidate'},part=b'Google OIDC'))
        public_named={**nonmock,'AIC_NAMED_HTTPS_MODE':'production-candidate','AIC_AUTH_ISSUER':issuer.replace('localhost','candidate.example')}
        check('production candidate rejects arbitrary provider for named origin',rejected(public_named,part=b'Google OIDC'))
        check('production candidate refuses explicit test CA',rejected({**public_named,'AIC_OIDC_ISSUER':'https://accounts.google.com','AIC_TLS_CA':str(ca_cert)},part=b'AIC_TLS_CA'))
        check('invalid named mode cannot fall through to test server',rejected({**named_env,'AIC_NAMED_HTTPS_MODE':'unknown'},part=b'invalid AIC_NAMED_HTTPS_MODE'))

        check('named fixture refuses non-local DNS name',rejected({**named_env,'AIC_AUTH_ISSUER':issuer.replace('localhost','fixture.invalid')},part=b'fixture requires localhost'))
        check('named config failures leave no databases',not named_db.exists() and not named_auth.exists())
        named_proc=launch('server',[named_addr,str(named_db)],named_env,'named HTTPS loopback candidate')
        check('named server exposes exactly configured issuer metadata',req(issuer+'/.well-known/oauth-authorization-server')[1]['issuer']==issuer and req(issuer+'/.well-known/oauth-protected-resource/mcp')[1]['resource']==resource)
        check('named server refuses foreign Host even with trusted TLS',req(issuer+'/admin/session',headers={'Host':'127.0.0.1:'+str(named_port)})[0]==400)
        check('named mode rejects prior owner bearers for admin and MCP',all(req(issuer+'/devices',headers={'Authorization':'Bearer '+token})[0]==401 and mcp(token)[0]==401 for token in [owner,admin]))
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0]
        check('named browser redirect uses configured HTTPS origin and Secure flow cookie',params['redirect_uri']==issuer+'/signin/callback' and '; Secure' in h['Set-Cookie'])
        code=secrets.token_urlsafe(32);requests[code]=params
        cb=issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code})
        st,b,h=callback(cb,flow);assert st==303,(st,b);sess=session_cookie(h)
        check('named signed owner session securely authenticates management',req(issuer+'/admin/session',headers={'Cookie':sess})[1]['authenticated'] and sess.startswith('__Host-'))
        csrf=req(issuer+'/admin/session',headers={'Cookie':sess})[1]['csrf']
        named_files=pathlib.Path(td)/'named-files';named_files.mkdir();(named_files/'proof.txt').write_text('named secure fixture')
        nstate=pathlib.Path(td)/'named-agent-state'
        device=subprocess.Popen([str(BIN/'agent'),issuer,str(named_files),'named-secure-agent','--state-dir',str(nstate),'--allow-remote-https'],env={**os.environ,'AIC_TLS_CA':str(ca_cert)},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(device)
        line=device.stdout.readline();pair=re.search(r'Pairing code: ([A-Z0-9]+)',line).group(1)
        headers={'Cookie':sess,'Origin':issuer,'X-AIC-CSRF':csrf}
        check('named OIDC pairing denies CSRF forgery and cross-origin',req(issuer+'/device/approve',obj={'user_code':pair},headers={**headers,'X-AIC-CSRF':'wrong'})[0]==401 and req(issuer+'/device/approve',obj={'user_code':pair},headers={**headers,'Origin':'https://foreign.invalid'})[0]==401)
        check('named signed owner approves exact device pairing',req(issuer+'/device/approve',obj={'user_code':pair},headers=headers)[0]==200)
        assert 'Device ready' in device.stdout.readline()
        d=next(x for x in req(issuer+'/devices',headers={'Cookie':sess})[1] if x['device_name']=='named-secure-agent')
        check('named agent online via real WSS',d['status']=='online')
        v=secrets.token_urlsafe(32);p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)}
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Cookie':sess,'Accept':'text/html'})
        consent=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        st,b,h=decide(consent,csrf,sess);q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':q['code'][0],'code_verifier':v})
        access=b['access_token']
        check('named actual issued token initializes MCP using pinned HTTPS introspection',st==200 and mcp(access)[0]==200)
        check('named issued token cannot use owner management',req(issuer+'/devices',headers={'Authorization':'Bearer '+access})[0]==401)
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'}),lambda cid:call('get_tool_result',{'call_id':cid},id=5))
        check('named signed OAuth token reads actual paired synthetic file',st==200 and 'named secure fixture' in b['result']['content'][0]['text'])
        check('private named databases have owner-only mode',all(p.stat().st_mode&0o777==0o600 for p in [named_db,named_auth]))
        check('concurrent named authority cannot open same private state',rejected(named_env,part=b'already used'))
        device.terminate();device.wait(timeout=5);named_proc.terminate();named_proc.wait(timeout=5)
        check('legacy test-owner server cannot reuse bound named relay database',rejected({'AIC_TEST_OWNER_TOKEN':admin},db=named_db,part=b'named relay database'))
        alternate_auth=pathlib.Path(td)/'alternate-auth.db'
        alternate_owner={**named_env,'AIC_AUTH_DB':str(alternate_auth),'AIC_AUTH_OWNER_SUBJECT':'another-owner','AIC_OAUTH_OWNER_SUBJECT':'another-owner','AIC_OIDC_OWNER_SUBJECT':'another-owner'}
        check('named relay DB cannot be adopted by a changed owner even with fresh OAuth DB',rejected(alternate_owner,part=b'bound to a different named identity'))
        legacy_db=pathlib.Path(td)/'populated-preview.db'
        legacy_port=port()
        legacy=launch('server',[f'127.0.0.1:{legacy_port}',str(legacy_db)],{'AIC_TEST_OWNER_TOKEN':admin},'isolated preview')
        import sqlite3
        # Use a synthetic preexisting audit record to test rejecting an
        # unbound preview DB without adopting any data into named mode.
        legacy.terminate();legacy.wait(timeout=5)
        with sqlite3.connect(legacy_db) as con:
            con.execute('INSERT INTO audit(event_json) VALUES (?)', ('{"event":"synthetic-unbound-preview"}',))
        check('named relay cannot silently adopt populated unbound preview database',rejected({**named_env,'AIC_AUTH_DB':str(pathlib.Path(td)/'legacy-attempt-auth.db')},db=legacy_db,part=b'cannot adopt populated'))
        with sqlite3.connect(legacy_db) as con:
            check('unbound preview audit retained and not assigned named identity',con.execute('SELECT count(*) FROM audit').fetchone()[0]==1 and con.execute('SELECT count(*) FROM relay_identity').fetchone()[0]==0)

        named_proc=launch('server',[named_addr,str(named_db)],named_env,'named HTTPS loopback candidate')
        check('named issued OAuth grant survives authority restart',mcp(access)[0]==200)
        check('named browser session invalidated on restart',req(issuer+'/devices',headers={'Cookie':sess})[0]==401)
        device=launch('agent',[issuer,str(named_files),'named-secure-agent','--state-dir',str(nstate),'--allow-remote-https'],{'AIC_TLS_CA':str(ca_cert)},'Device ready')
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'},id=6),lambda cid:call('get_tool_result',{'call_id':cid},id=7))
        check('named persisted device reconnects and retains exact identity',st==200 and 'named secure fixture' in b['result']['content'][0]['text'])
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=5)
        httpd.shutdown();httpd.server_close()
