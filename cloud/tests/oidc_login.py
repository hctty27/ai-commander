"""Synthetic OIDC provider with real RSA signatures; Rust RP + issuer + relay."""
from mcp_result import completed
import uuid
import base64,hashlib,http.server,json,os,pathlib,re,secrets,socket,sqlite3,ssl,subprocess,tempfile,threading,time,urllib.error,urllib.parse,urllib.request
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
requests={};exchanges=0;mode='valid';procs=[];cimd_hits=[];cimd_mode='valid'
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def send_json(self,data,status=200):
        raw=json.dumps(data).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(raw)
    def do_GET(self):
        if self.path=='/.well-known/openid-configuration':
            self.send_json({'issuer':provider,'authorization_endpoint':provider+'/auth','token_endpoint':provider+'/token','jwks_uri':('http://127.0.0.1:9/jwks' if mode=='bad-discovery' else provider+'/jwks'),'response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'token_endpoint_auth_methods_supported':['client_secret_basic'],'scopes_supported':['openid'],'code_challenge_methods_supported':['S256']})
        elif self.path in ['/client.json','/redirect-client.json','/unlisted.json','/metadata-target']:
            cimd_hits.append(self.path)
            if self.path=='/redirect-client.json':
                self.send_response(302);self.send_header('Location',provider+'/metadata-target');self.end_headers();return
            doc={'client_id':provider+self.path,'client_name':'Synthetic metadata client','application_type':'native',
                'redirect_uris':[redirect],'token_endpoint_auth_method':'private_key_jwt',
                'token_endpoint_auth_methods_supported':['none','private_key_jwt'],
                'grant_types':['authorization_code','refresh_token','urn:ietf:params:oauth:grant-type:jwt-bearer'],
                'response_types':['code'],'jwks_uri':provider+'/metadata-target'}
            if cimd_mode=='changed':doc['redirect_uris']=[redirect+'/changed']
            if cimd_mode=='unsupported':doc['token_endpoint_auth_methods_supported']=['private_key_jwt']
            self.send_json(doc)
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
    browser_callback=None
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
        check('nonpersistent preview cookie retains thirty-minute lifetime',any('Max-Age=1800' in v for v in h.get_all('Set-Cookie') if v.startswith('aic_oidc_session=')))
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
        # Standalone loopback OAuth resource is distinct from the test owner
        # bearer and the combined signed OIDC dashboard.
        oauth_headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'}
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers=oauth_headers)
        st,b,h=req(resource,obj={'jsonrpc':'2.0','id':80,'method':'tools/call','params':{'name':'who_am_i','arguments':{}}},headers=oauth_headers)
        identity=b['result']['structuredContent']
        check('standalone OAuth identity distinguishes isolated mock and owner role',st==200 and identity['authentication_mode']=='oauth_resource_fixture' and identity['account_role']=='owner' and identity['test_fixture'] and identity['email'] is None and identity['vendor_monthly_usage_percent'] is None)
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
        review=b['result']
        check('authenticated MCP review cannot create pending request or execute',review.get('isError') is True and review['structuredContent']['status']=='review_unavailable' and 'review_id' not in review['structuredContent'] and req(issuer+'/review/pending',headers=cookie_headers)[1]==[] and not (root/'reviewed.txt').exists())
        missing=str(uuid.uuid4())
        check('MCP token still cannot approve legacy review',req(issuer+'/review/decision',obj={'review_id':missing,'run':True},headers={'Authorization':'Bearer '+access})[0]==401)
        check('legacy owner decision still requires CSRF',req(issuer+'/review/decision',obj={'review_id':missing,'run':True},headers=cookie_headers)[0]==401)
        check('verified owner cannot approve nonexistent review',req(issuer+'/review/decision',obj={'review_id':missing,'run':True},headers=admin_headers)[0]==404 and not (root/'reviewed.txt').exists())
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

        # Private proxy is an explicit production-only listener mode. These
        # early validation fixtures never bind a non-loopback address or
        # contact a live identity provider.
        private_origin='https://candidate.example'
        private_addr='172.19.77.7:8765'
        private_named={**public_named,'AIC_AUTH_ISSUER':private_origin,
            'AIC_OIDC_ISSUER':'https://accounts.google.com','AIC_NAMED_PRIVATE_PROXY':'1'}
        check('named fixture refuses private proxy opt-in',rejected({**named_env,'AIC_NAMED_PRIVATE_PROXY':'1'},part=b'production-candidate only'))
        check('named private proxy flag must be explicit 1',rejected({**private_named,'AIC_NAMED_PRIVATE_PROXY':'0'},addr=private_addr,part=b'invalid named private proxy'))
        check('legacy loopback and private proxy modes are exclusive',rejected({**private_named,'AIC_NAMED_LOOPBACK_PROXY':'1'},addr=private_addr,part=b'mutually exclusive'))
        without_private={k:v for k,v in private_named.items() if k!='AIC_NAMED_PRIVATE_PROXY'}
        check('production private listener refused without opt-in',rejected(without_private,addr=private_addr,part=b'loopback listener'))
        check('legacy loopback proxy opt-in cannot enable private listener',rejected({**without_private,'AIC_NAMED_LOOPBACK_PROXY':'1'},addr=private_addr,part=b'loopback listener'))
        for bad in ['0.0.0.0:8765','127.0.0.1:8765','8.8.8.8:8765','172.15.1.2:8765','172.32.1.2:8765',
                    '169.254.1.2:8765','100.64.1.2:8765','[::]:8765','[::1]:8765','[fd00::1]:8765',
                    '[::ffff:172.19.77.7]:8765','172.19.77.7:0']:
            check('private proxy rejects non-RFC1918 or non-fixed listener '+bad,rejected(private_named,addr=bad,part=b'fixed RFC1918 IPv4 listener'))
        check('private proxy requires TLS',rejected({k:v for k,v in private_named.items() if k not in ['AIC_TLS_CERT','AIC_TLS_KEY']},addr=private_addr,part=b'requires TLS'))
        check('private proxy refuses test credential',rejected({**private_named,'AIC_TEST_OWNER_TOKEN':'x'},addr=private_addr,part=b'AIC_TEST_OWNER_TOKEN'))
        check('private proxy refuses mock provider',rejected({**private_named,'AIC_OIDC_MOCK_LOOPBACK':'1'},addr=private_addr,part=b'AIC_OIDC_MOCK_LOOPBACK'))
        check('private proxy refuses non-Google provider',rejected({**private_named,'AIC_OIDC_ISSUER':'https://other.example'},addr=private_addr,part=b'Google OIDC'))
        check('private proxy refuses explicit fixture CA',rejected({**private_named,'AIC_TLS_CA':str(ca_cert)},addr=private_addr,part=b'AIC_TLS_CA'))
        check('private proxy refuses fixture CIMD',rejected({**private_named,'AIC_NAMED_CIMD_FIXTURE_URLS':'["http://127.0.0.1:1/client.json"]'},addr=private_addr,part=b'production candidate refuses fixture CIMD'))
        check('private proxy permits fixed RFC1918 plus canonical HTTPS port mismatch but enforces matching resource',rejected(private_named,addr=private_addr,part=b'same-origin'))
        private_resource=private_origin+'/mcp'
        private_matched={**private_named,'AIC_AUTH_RESOURCE':private_resource,'AIC_OAUTH_RESOURCE':private_resource,
            'AIC_OAUTH_ISSUER':private_origin,'AIC_OAUTH_INTROSPECTION_URL':private_origin+'/introspect'}
        check('private proxy retains exact owner identity guard',rejected({**private_matched,'AIC_OAUTH_OWNER_SUBJECT':'other'},addr=private_addr,part=b'same verified owner'))
        check('private proxy retains exact introspection credentials',rejected({**private_matched,'AIC_OAUTH_CLIENT_SECRET':'other'},addr=private_addr,part=b'matching internal'))
        check('private proxy retains canonical HTTPS origin',rejected({**private_matched,'AIC_AUTH_ISSUER':private_origin+'/'},addr=private_addr,part=b'exact canonical origin'))
        check('private proxy cannot enable non-named test bearer listener',rejected({'AIC_TEST_OWNER_TOKEN':owner,'AIC_NAMED_PRIVATE_PROXY':'1'},addr=private_addr,part=b'loopback-only'))
        check('private proxy validation failures leave no persistent state',not named_db.exists() and not named_auth.exists())

        check('named fixture refuses non-local DNS name',rejected({**named_env,'AIC_AUTH_ISSUER':issuer.replace('localhost','fixture.invalid')},part=b'fixture requires localhost'))
        check('named DCR callbacks without switch rejected',rejected({**named_env,'AIC_NAMED_DCR_HTTPS_REDIRECTS':'["https://client.example/cb"]'},part=b'require explicit named DCR'))
        check('named DCR refuses unsafe HTTP callback allowlist',rejected({**named_env,'AIC_NAMED_DCR':'1','AIC_NAMED_DCR_HTTPS_REDIRECTS':'["http://client.example/cb"]'},part=b'invalid named DCR'))
        check('named fixture refuses public CIMD configuration',rejected({**named_env,'AIC_NAMED_CIMD_URLS':'["https://client.example/doc.json"]'},part=b'fixture refuses public CIMD'))
        check('production candidate refuses fixture CIMD before any provider discovery',rejected({**public_named,'AIC_OIDC_ISSUER':'https://accounts.google.com','AIC_NAMED_CIMD_FIXTURE_URLS':json.dumps([provider+'/client.json'])},part=b'production candidate refuses fixture CIMD'))
        check('named fixture rejects remote or different-loopback CIMD document',rejected({**named_env,'AIC_NAMED_CIMD_FIXTURE_URLS':'["http://127.0.0.2:5555/doc.json"]'},part=b'invalid CIMD allowlisted URL'))
        check('named config failures leave no databases',not named_db.exists() and not named_auth.exists())
        named_proc=launch('server',[named_addr,str(named_db)],named_env,'named HTTPS loopback candidate')
        check('named server exposes exactly configured issuer metadata',req(issuer+'/.well-known/oauth-authorization-server')[1]['issuer']==issuer and req(issuer+'/.well-known/oauth-protected-resource/mcp')[1]['resource']==resource)
        check('named mode registration mechanisms disabled by default','registration_endpoint' not in req(issuer+'/.well-known/oauth-authorization-server')[1] and 'client_id_metadata_document_supported' not in req(issuer+'/.well-known/oauth-authorization-server')[1] and req(issuer+'/register',obj={'redirect_uris':[redirect]})[0]==404)
        check('named server refuses foreign Host even with trusted TLS',req(issuer+'/admin/session',headers={'Host':'127.0.0.1:'+str(named_port)})[0]==400)
        def http2_status(host=None):
            cmd=['curl','--http2','--noproxy','*','--cacert',str(ca_cert),'-sS','-o','/dev/null','-w','%{http_code} %{http_version}']
            if host:cmd+=['-H','Host: '+host]
            return subprocess.check_output(cmd+[issuer+'/.well-known/oauth-authorization-server'],text=True).strip()
        check('HTTP2 with exact TLS authority succeeds',http2_status()=='200 2')
        check('HTTP2 foreign authority is rejected',http2_status('foreign.invalid')=='400 2')

        check('named mode rejects prior owner bearers for admin and MCP',all(req(issuer+'/devices',headers={'Authorization':'Bearer '+token})[0]==401 and mcp(token)[0]==401 for token in [owner,admin]))
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0]
        check('named browser redirect uses configured HTTPS origin and Secure flow cookie',params['redirect_uri']==issuer+'/signin/callback' and '; Secure' in h['Set-Cookie'])
        code=secrets.token_urlsafe(32);requests[code]=params
        cb=issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code})
        st,b,h=callback(cb,flow);assert st==303,(st,b);sess=session_cookie(h)
        session_header=next(v for v in h.get_all('Set-Cookie') if v.startswith('__Host-aic_oidc_session='))
        check('persistent browser cookie fixed seven-day lifetime and security flags', 'Max-Age=604800' in session_header and 'HttpOnly' in session_header and 'SameSite=Lax' in session_header and '; Secure' in session_header and 'Path=/' in session_header and 'Domain=' not in session_header)
        check('named signed owner session securely authenticates management',req(issuer+'/admin/session',headers={'Cookie':sess})[1]['authenticated'] and sess.startswith('__Host-'))
        csrf=req(issuer+'/admin/session',headers={'Cookie':sess})[1]['csrf']
        named_files=pathlib.Path(td)/'named-files';named_files.mkdir();(named_files/'proof.txt').write_text('named secure fixture')
        nstate=pathlib.Path(td)/'named-agent-state'
        device=subprocess.Popen([str(BIN/'agent'),issuer,str(named_files),'named-secure-agent','--state-dir',str(nstate),'--allow-remote-https'],env={**os.environ,'AIC_TLS_CA':str(ca_cert)},stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(device)
        line=device.stdout.readline();pair=re.search(r'Pairing code: ([A-Z0-9]+)',line).group(1)
        headers={'Cookie':sess,'Origin':issuer,'X-AIC-CSRF':csrf}
        check('named OIDC pairing denies CSRF forgery and cross-origin',req(issuer+'/device/approve',obj={'user_code':pair},headers={**headers,'X-AIC-CSRF':'wrong'})[0]==401 and req(issuer+'/device/approve',obj={'user_code':pair},headers={**headers,'Origin':'https://foreign.invalid'})[0]==401)
        check('legacy verify wire remains exact',req(issuer+'/device/verify',obj={'user_code':pair},headers=headers)[1]=={'device_name':'named-secure-agent','user_code':pair})
        st,b,h=req(issuer+'/device/approve',obj={'user_code':pair},headers=headers)
        check('named signed owner approves exact legacy device pairing',st==200 and b=={'approved':True})
        assert 'Device ready' in device.stdout.readline()
        d=next(x for x in req(issuer+'/devices',headers={'Cookie':sess})[1] if x['device_name']=='named-secure-agent')
        check('named agent online via real WSS',d['status']=='online')
        mode='full_current_account_v1'
        def full_start(name):
            verifier=secrets.token_urlsafe(32)
            st,result,_=req(issuer+'/device/start',obj={'name':name,'code_challenge':pkce(verifier),'requested_access':mode})
            check('full start echoes exact typed mode and original fields',st==200 and set(result)=={'device_code','user_code','expires_in','interval','requested_access'} and result['requested_access']==mode and result['expires_in']==300 and result['interval']==2)
            return result,verifier
        no_grant,no_v=full_start('synthetic-full-no-authorized-client')
        st,opts,_=req(issuer+'/device/verify',obj={'user_code':no_grant['user_code']},headers=headers)
        check('full owner pairing without OAuth grant needs no client selection',st==200 and opts['requested_access']==mode and 'eligible_clients' not in opts and 'selected_client_id' not in opts)
        check('full approve rejects client selection field',req(issuer+'/device/approve',obj={'user_code':no_grant['user_code'],'selected_client_id':client},headers=headers)[0]==400)
        check('unapproved full poll returns pending without credential',req(issuer+'/device/poll',obj={'device_code':no_grant['device_code'],'code_verifier':no_v,'requested_access':mode})[:2]==(409,{'error':'authorization_pending'}))
        st,no_grant_approved,_=req(issuer+'/device/approve',obj={'user_code':no_grant['user_code']},headers=headers)
        check('full owner pairing approves cleanly before any OAuth client exists',st==200 and no_grant_approved=={'approved':True,'requested_access':mode})
        st,no_grant_ack,_=req(issuer+'/device/poll',obj={'device_code':no_grant['device_code'],'code_verifier':no_v,'requested_access':mode})
        check('full poll completes without any OAuth client using account-wide binding',st==200 and no_grant_ack['access_grant']['client_id_digest']==hashlib.sha256(b'*').hexdigest())
        check('revoke early no-client paired device',req(issuer+'/device/revoke',obj={'device_id':no_grant_ack['device_id']},headers=headers)[0]==200)
        check('full start rejects untrusted caller-supplied client id',req(issuer+'/device/start',obj={'name':'bad-full','code_challenge':pkce(no_v),'requested_access':mode,'client_id':client})[0]==400)
        v=secrets.token_urlsafe(32);p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)}
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Cookie':sess,'Accept':'text/html'})
        consent=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        check('consent form offers customizable 1-90 day duration', 'name="grant_days"' in b['raw'] and 'max="90"' in b['raw'])
        check('consent rejects out-of-range grant_days (0 and 91)',
              req(issuer+'/authorize/browser-decision',form={'consent_id':consent,'csrf':csrf,'decision':'allow','grant_days':'0'},headers={'Cookie':sess,'Origin':issuer})[0]==400
              and req(issuer+'/authorize/browser-decision',form={'consent_id':consent,'csrf':csrf,'decision':'allow','grant_days':'91'},headers={'Cookie':sess,'Origin':issuer})[0]==400)
        st,b,h=req(issuer+'/authorize/browser-decision',form={'consent_id':consent,'csrf':csrf,'decision':'allow','grant_days':'45'},headers={'Cookie':sess,'Origin':issuer})
        q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':q['code'][0],'code_verifier':v})
        access,owner_refresh=b['access_token'],b['refresh_token']
        with sqlite3.connect(named_auth) as con:
            refresh_exp=con.execute('SELECT expires FROM auth_tokens WHERE kind=? AND hash=?',(1,hashlib.sha256(owner_refresh.encode()).digest())).fetchone()[0]
        check('custom 45-day grant duration persisted on refresh family',44*86400<=refresh_exp-int(time.time())<=46*86400)
        check('named actual issued token initializes MCP using pinned HTTPS introspection',st==200 and mcp(access)[0]==200)
        check('named issued token cannot use owner management',req(issuer+'/devices',headers={'Authorization':'Bearer '+access})[0]==401)
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'}),lambda cid:call('get_tool_result',{'call_id':cid},id=5))
        check('named signed OAuth token reads actual paired synthetic file',st==200 and 'named secure fixture' in b['result']['content'][0]['text'])
        st,b,h=call('who_am_i',{},id=81)
        identity=b['result']['structuredContent']
        check('named signed identity reports exact verified owner role and labeled mock mode',st==200 and identity['authenticated'] and identity['account_role']=='owner' and identity['authentication_mode']=='oidc_oauth_fixture' and identity['identity_provider']=='signed_mock_oidc' and identity['test_fixture'])
        check('named identity does not fabricate name email or vendor billing metrics',identity['display_name'] is None and identity['email'] is None and identity['vendor_monthly_usage_percent'] is None and identity['vendor_billing_quota_applicable'] is False)
        check('named identity reports actual retained call and device counts',identity['usage']=={'available':True,'scope':'retained_remote_calls_for_non_revoked_devices','paired_devices':1,'online_devices':1,'offline_devices':0,'retained_remote_calls':1,'retained_call_status':{'pending':0,'executing':0,'completed':1,'failed':0,'interrupted':0,'other':0}})
        serialized=json.dumps(b)
        check('named identity does not reveal opaque identity or credential material',all(x not in serialized for x in [oidc_subject,oidc_client,oidc_secret,introspection,access,sess,d['id']]))
        identity_request={'jsonrpc':'2.0','id':82,'method':'tools/call','params':{'name':'who_am_i','arguments':{}}}
        for label,auth in [('anonymous', {}),('browser cookie',{'Cookie':sess}),('legacy bearer',{'Authorization':'Bearer '+admin})]:
            st,b,h=req(resource,obj=identity_request,headers={**auth,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
            check('named who_am_i denies '+label,st==401 and 'account_role' not in json.dumps(b))
        check('private named databases have owner-only mode',all(p.stat().st_mode&0o777==0o600 for p in [named_db,named_auth]))
        check('concurrent named authority cannot open same private state',rejected(named_env,part=b'already used'))
        # Issue independent session for expiry test, without replacing original.
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0];code=secrets.token_urlsafe(32);requests[code]=params
        st,b,h=callback(issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code}),flow);assert st==303
        expired_sess=session_cookie(h)
        check('second independent browser session issued',expired_sess!=sess)
        device.terminate();device.wait(timeout=5);named_proc.terminate();named_proc.wait(timeout=5)
        import sqlite3
        with sqlite3.connect(named_auth) as con:
            digest0=hashlib.sha256(sess.split('=',1)[1].encode()).digest()
            digest1=hashlib.sha256(expired_sess.split('=',1)[1].encode()).digest()
            rows=con.execute('SELECT hash,binding,csrf,expires FROM browser_sessions').fetchall()
            check('only browser digest, binding, csrf and absolute expiry stored',len(rows)==2 and {r[0] for r in rows}=={digest0,digest1} and all(len(r[1])==32 and len(r[2])==43 and int(time.time())+604770<=r[3]<=int(time.time())+604800 for r in rows))
            con.execute('UPDATE browser_sessions SET expires=? WHERE hash=?',(int(time.time())-1,digest1))
        file_bytes=named_auth.read_bytes()
        check('SQLite excludes raw browser bearer and Google credentials',all(x.encode() not in file_bytes for x in [sess.split('=',1)[1],expired_sess.split('=',1)[1],oidc_secret]))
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
        st,b,h=req(issuer+'/admin/session',headers={'Cookie':sess})
        check('named browser session and csrf persist across actual authority restart',st==200 and b['authenticated'] and b['csrf']==csrf and req(issuer+'/devices',headers={'Cookie':sess})[0]==200)
        check('expired browser session rejected across restart',not req(issuer+'/admin/session',headers={'Cookie':expired_sess})[1]['authenticated'] and req(issuer+'/devices',headers={'Cookie':expired_sess})[0]==401)
        raw=sess.split('=',1)[1];tampered=sess.split('=',1)[0]+'='+('A' if raw[0]!='A' else 'B')+raw[1:]
        check('tampered browser session rejected across restart',req(issuer+'/devices',headers={'Cookie':tampered})[0]==401)
        check('persistent browser token remains invalid MCP bearer',mcp(raw)[0]==401 and mcp(access)[0]==200)
        check('persistent logout rejects wrong csrf',req(issuer+'/signin/logout',form={'csrf':'wrong','consent_id':''},headers={'Cookie':sess,'Origin':issuer})[0]==403 and req(issuer+'/devices',headers={'Cookie':sess})[0]==200)
        st,b,h=req(issuer+'/signin/logout',form={'csrf':csrf,'consent_id':''},headers={'Cookie':sess,'Origin':issuer})
        check('persistent logout durably invalidates cookie',st==204 and 'Max-Age=0' in h['Set-Cookie'] and req(issuer+'/devices',headers={'Cookie':sess})[0]==401)
        device=launch('agent',[issuer,str(named_files),'named-secure-agent','--state-dir',str(nstate),'--allow-remote-https'],{'AIC_TLS_CA':str(ca_cert)},'Device ready')
        req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'},id=6),lambda cid:call('get_tool_result',{'call_id':cid},id=7))
        check('named persisted device reconnects and retains exact identity',st==200 and 'named secure fixture' in b['result']['content'][0]['text'])
        st,b,h=call('who_am_i',{},id=83)
        identity=b['result']['structuredContent']
        check('named OAuth grant and retained counts survive relay restart',st==200 and identity['account_role']=='owner' and identity['authentication_mode']=='oidc_oauth_fixture' and identity['usage']['retained_remote_calls']==2 and identity['usage']['retained_call_status']['completed']==2 and identity['usage']['online_devices']==1)
        # Explicit named DCR and fixture-only CIMD, with a new browser
        # session after restart. Existing grant and paired identity remain.
        device.terminate();device.wait(timeout=5);named_proc.terminate();named_proc.wait(timeout=5)
        # Real, separate loopback HTTPS client callback. Playwright routing
        # cannot reliably intercept every redirected navigation; exercise a
        # real receiver rather than a fabricated DNS name.
        callback_hits=[]
        class BrowserCallback(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                target=urllib.parse.urlparse(self.path)
                if target.path!='/cb':
                    self.send_error(404);return
                callback_hits.append((urllib.parse.parse_qs(target.query),self.headers.get('Referer')))
                body=b'synthetic OAuth callback received'
                self.send_response(200)
                self.send_header('Content-Type','text/plain')
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        browser_callback=http.server.ThreadingHTTPServer(('127.0.0.1',0),BrowserCallback)
        callback_tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        callback_cert,callback_key=leaf(pathlib.Path(td),ca_cert,ca_key,'callback-leaf',san='DNS:client.example')
        callback_tls.load_cert_chain(str(callback_cert),str(callback_key))
        browser_callback.socket=callback_tls.wrap_socket(browser_callback.socket,server_side=True)
        threading.Thread(target=browser_callback.serve_forever,daemon=True).start()
        # The real production policy requires a dotted DNS hostname. Map
        # this reserved test-only domain to the local callback in Chrome.
        web_cb=f'https://client.example:{browser_callback.server_port}/cb'
        dynamic_env={**named_env,'AIC_NAMED_DCR':'1','AIC_NAMED_DCR_HTTPS_REDIRECTS':json.dumps([web_cb]),
            'AIC_NAMED_CIMD_FIXTURE_URLS':json.dumps([provider+'/client.json',provider+'/redirect-client.json'])}
        named_proc=launch('server',[named_addr,str(named_db)],dynamic_env,'named HTTPS loopback candidate')
        meta=req(issuer+'/.well-known/oauth-authorization-server')[1]
        check('named registration and metadata advertised only by explicit opt-in',meta['registration_endpoint']==issuer+'/register' and meta['client_id_metadata_document_supported'] is True and meta['token_endpoint_auth_methods_supported']==['none'])
        check('existing scoped named grant survives enabling registration',mcp(access)[0]==200)
        check('logout remains invalid across a second actual restart',req(issuer+'/devices',headers={'Cookie':sess})[0]==401 and not req(issuer+'/admin/session',headers={'Cookie':sess})[1]['authenticated'])
        st,b,h=req(issuer+'/signin/dashboard')
        target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        flow=h['Set-Cookie'].split(';')[0];code=secrets.token_urlsafe(32);requests[code]=params
        st,b,h=callback(issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code}),flow);assert st==303
        sess=session_cookie(h);csrf=req(issuer+'/admin/session',headers={'Cookie':sess})[1]['csrf']
        def register(callback,**kw):
            return req(issuer+'/register',obj={'redirect_uris':[callback],'token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code'],**kw})
        st,b,h=register(web_cb)
        check('named DCR web callback accepts exact allowlisted URI without application_type',st==201 and b['redirect_uris']==[web_cb] and b['application_type']=='web' and 'client_secret' not in b)
        dynamic=b['client_id']
        st,b,h=register('http://localhost:'+str(port())+'/callback',application_type='native')
        check('named DCR native localhost exact callback accepts public client',st==201 and b['application_type']=='native')
        other=b['client_id']
        check('named DCR rejects nonallowlisted or altered web callbacks',register(web_cb+'/altered')[0]==400 and register('https://foreign.invalid/cb')[0]==400)
        check('named DCR rejects external plaintext callbacks and confidential client mode',register('http://external.example/cb')[0]==400 and register(web_cb,token_endpoint_auth_method='private_key_jwt')[0]==400)
        def dynamic_params(cid,cb):
            v=secrets.token_urlsafe(32)
            return {'response_type':'code','client_id':cid,'redirect_uri':cb,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(v)},v
        def prepare(p):
            return req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Cookie':sess,'Accept':'text/html'})
        def dynamic_issue(cid,cb):
            p,v=dynamic_params(cid,cb);st,b,h=prepare(p);assert st==200,(st,b)
            consent=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
            st,b,h=decide(consent,csrf,sess);assert st in (302,303),(st,b)
            q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
            assert h['Location'].split('?')[0]==cb and q['state']==[p['state']] and q['iss']==[issuer]
            st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':cid,'redirect_uri':cb,'resource':resource,'code':q['code'][0],'code_verifier':v})
            assert st==200,(st,b)
            return b['access_token'],b['refresh_token']
        def dynamic_refresh(cid,rt):
            return req(issuer+'/token',form={'grant_type':'refresh_token','client_id':cid,'resource':resource,'refresh_token':rt})
        p,v=dynamic_params(dynamic,web_cb+'/altered')
        st,b,h=prepare(p);check('named DCR cannot authorize altered registered redirect',st==400 and 'Location' not in h)
        if os.environ.get('AIC_RUN_SDK_OAUTH')=='1':
            # Real Chromium navigation submits the form with browser-generated
            # Origin, not a test client pretending to be a browser. All cookies,
            # keys, client identities and callback destinations are fixtures.
            import shutil
            from playwright.sync_api import sync_playwright
            chrome=shutil.which('google-chrome') or shutil.which('chromium') or shutil.which('chromium-browser')
            assert chrome,'Chromium/Chrome required for real browser OAuth regression'
            bp,bv=dynamic_params(dynamic,web_cb)
            bp['ui_locales']='zh-CN'
            with sync_playwright() as pw:
                browser=pw.chromium.launch(executable_path=chrome,headless=True,args=['--no-proxy-server','--host-resolver-rules=MAP client.example 127.0.0.1, EXCLUDE localhost'])
                try:
                    # This is a local TLS fixture signed by the synthetic CA.
                    context=browser.new_context(ignore_https_errors=True)
                    name,value=sess.split('=',1)
                    context.add_cookies([{'name':name,'value':value,'url':issuer+'/','secure':True,'httpOnly':True,'sameSite':'Lax'}])
                    page=context.new_page()
                    callback_pattern=re.compile('^'+re.escape(web_cb)+r'\?')
                    resp=page.goto(issuer+'/authorize?'+urllib.parse.urlencode(bp),wait_until='domcontentloaded')
                    print('Browser consent status:',resp.status,'referrer policy:',resp.header_value('referrer-policy'),flush=True)
                    if resp.status!=200:
                        print('Browser consent error:',resp.text()[:200],flush=True)
                    check('real HTTPS browser sees same-origin consent policy',resp.status==200 and resp.header_value('referrer-policy')=='same-origin')
                    assert page.locator('text=Verified owner account').is_visible()
                    browser_nonce=page.locator('form[action="/authorize/browser-decision"] input[name="consent_id"]').input_value()
                    check('verified browser consent still rejects opaque Origin',decide(browser_nonce,csrf,sess,'null')[0]==403)
                    with page.expect_response(lambda r:r.url==issuer+'/authorize/browser-decision' and r.request.method=='POST') as posted:
                        page.locator('button[name="decision"][value="allow"]').click()
                    actual=posted.value
                    print('Browser decision status:',actual.status,'origin matches:',actual.request.header_value('origin')==issuer,flush=True)
                    if actual.status not in (302,303):
                        print('Browser decision error:',actual.text()[:200],flush=True)
                    # Oxide Auth uses 302 for authorization redirects; either
                    # 302 or 303 legitimately turns the approval POST into GET.
                    check('real HTTPS browser submits exact origin and receives redirect',actual.request.header_value('origin')==issuer and actual.status in (302,303))
                    page.wait_for_url(callback_pattern)
                    returned=urllib.parse.parse_qs(urllib.parse.urlparse(page.url).query)
                    check('real loopback HTTPS callback received authorization GET without referrer',len(callback_hits)==1 and callback_hits[0]==(returned,None) and page.locator('body').inner_text()=='synthetic OAuth callback received')
                    check('real browser callback preserves OAuth state and issuer',returned['state']==[bp['state']] and returned['iss']==[issuer] and len(returned['code'])==1)
                    st,b,h=req(issuer+'/token',form={'grant_type':'authorization_code','client_id':dynamic,'redirect_uri':web_cb,'resource':resource,'code':returned['code'][0],'code_verifier':bv})
                    check('real browser grant exchanges to working scoped MCP token',st==200 and mcp(b['access_token'])[0]==200)
                    check('browser grant revocation remains effective',req(issuer+'/revoke',form={'client_id':dynamic,'token':b['access_token']})[0]==200 and mcp(b['access_token'])[0]==401)
                finally:
                    browser.close()
        dyn_access,dyn_refresh=dynamic_issue(dynamic,web_cb)
        check('named DCR explicit signed owner consent produces scoped working MCP token',mcp(dyn_access)[0]==200 and req(issuer+'/devices',headers={'Authorization':'Bearer '+dyn_access})[0]==401)
        check('named DCR different client cannot refresh grant',dynamic_refresh(other,dyn_refresh)[0]==400 and mcp(dyn_access)[0]==200)
        st,b,h=dynamic_refresh(dynamic,dyn_refresh);dyn2,rt2=b['access_token'],b['refresh_token']
        check('named DCR rotates refresh and invalidates old access token',st==200 and mcp(dyn_access)[0]==401 and mcp(dyn2)[0]==200)
        # Dormant pair authorization using actual signed owner session and
        # actual registered OAuth clients. No agent full mode is activated.
        full_headers={'Cookie':sess,'Origin':issuer,'X-AIC-CSRF':csrf}
        full_pair,full_v=full_start('synthetic-full-bound-client')
        fcode=full_pair['user_code']
        fbody={'device_code':full_pair['device_code'],'code_verifier':full_v,'requested_access':mode}
        st,opts,_=req(issuer+'/device/verify',obj={'user_code':fcode},headers=full_headers)
        check('verified owner full options return typed scope without client selection',st==200 and set(opts)=={'device_name','user_code','requested_access'} and opts['requested_access']==mode)
        check('full verify and approval reject untrusted cookie or CSRF',req(issuer+'/device/verify',obj={'user_code':fcode},headers={'Cookie':sess})[0]==401 and req(issuer+'/device/approve',obj={'user_code':fcode},headers={**full_headers,'X-AIC-CSRF':'invalid'})[0]==401)
        check('OAuth MCP access token cannot approve owner full device pairing',req(issuer+'/device/approve',obj={'user_code':fcode},headers={'Authorization':'Bearer '+dyn2})[0]==401)
        check('full approve rejects client selection field',req(issuer+'/device/approve',obj={'user_code':fcode,'selected_client_id':dynamic},headers=full_headers)[0]==400)
        st,b,_=req(issuer+'/device/approve',obj={'user_code':fcode},headers=full_headers)
        check('existing signed owner approve authorizes account-wide full pairing',st==200 and b=={'approved':True,'requested_access':mode})
        check('repeat full approval is idempotent',req(issuer+'/device/approve',obj={'user_code':fcode},headers=full_headers)[:2]==(200,{'approved':True,'requested_access':mode}))
        check('wrong PKCE or legacy mode cannot consume approved full pairing',req(issuer+'/device/poll',obj={**fbody,'code_verifier':secrets.token_urlsafe(32)})[0]==403 and req(issuer+'/device/poll',obj={k:v for k,v in fbody.items() if k!='requested_access'})[0]==403)
        check('poll cannot supply a client identity',req(issuer+'/device/poll',obj={**fbody,'client_id':client})[0]==400)
        st,full_ack,_=req(issuer+'/device/poll',obj=fbody)
        full_id=full_ack['device_id'];full_token=full_ack['device_token'];grant=full_ack['access_grant']
        account_wide_digest=hashlib.sha256(b'*').hexdigest()
        check('full poll exact typed grant acknowledgement uses account-wide binding',st==200 and set(full_ack)=={'device_id','device_token','access_grant'} and set(grant)=={'mode','grant_id','epoch','client_id_digest'} and grant['mode']==mode and grant['epoch']==1 and grant['client_id_digest']==account_wide_digest)
        check('approved full pairing cannot issue twice',req(issuer+'/device/poll',obj=fbody)[0]==404)
        with sqlite3.connect(named_db) as con:
            row=con.execute('SELECT d.token_hash,d.revoked,b.client_id,b.grant_id,b.epoch,b.wire_pending FROM devices d JOIN device_bindings b ON d.id=b.device_id WHERE d.id=?',(full_id,)).fetchone()
        check('durable account-wide binding+grant+pending marker created; token only hashed',row==(hashlib.sha256(full_token.encode()).digest(),0,'*',grant['grant_id'],1,1))
        def full_ws():
            import http.client
            origin=urllib.parse.urlparse(issuer)
            conn=http.client.HTTPSConnection(origin.hostname,origin.port,context=ssl.create_default_context(cafile=str(ca_cert)),timeout=8)
            try:
                conn.request('GET','/agent',headers={'Authorization':'Bearer '+full_token,'Connection':'Upgrade','Upgrade':'websocket','Sec-WebSocket-Version':'13','Sec-WebSocket-Key':base64.b64encode(os.urandom(16)).decode()})
                response=conn.getresponse()
                return response.status
            finally:
                conn.close()
        def client_tool(token,name,args=None):
            return req(resource,obj={'jsonrpc':'2.0','id':905,'method':'tools/call','params':{'name':name,'arguments':args or {}}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        def ids_for(token):
            st,b,_=client_tool(token,'list_devices');assert st==200
            return {x['id'] for x in json.loads(b['result']['content'][0]['text'])}
        check('pending full grant refuses legacy WSS despite valid device token',full_ws()==403)
        check('all authorized clients on the same account see pending full device',full_id in ids_for(dyn2) and full_id in ids_for(access))
        st,b,_=client_tool(dyn2,'read_file',{'deviceId':full_id,'path':'proof.txt'})
        check('authorized client cannot operate pending full device',st==200 and b['result']['isError'] is True)
        st,b,_=client_tool(access,'who_am_i')
        check('same-account client usage aggregate matches visible devices',st==200 and b['result']['structuredContent']['usage']['paired_devices']==len(ids_for(access)))

        def run_actual_wrapper():
            from linux_native_final_wrapper import execute as actual_wrapper_execute
            def wrapper_pair(code):
                st,opts,_=req(issuer+'/device/verify',obj={'user_code':code},headers=full_headers)
                check('actual wrapper browser signed owner verifies exact full request',
                      st==200 and opts['requested_access']==mode and 'eligible_clients' not in opts)
                st,approved,_=req(issuer+'/device/approve',obj={'user_code':code},headers=full_headers)
                check('actual wrapper signed owner approved account-wide pairing',
                      st==200 and approved=={'approved':True,'requested_access':mode})
            def wrapper_online(device_id):
                st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
                return st==200 and any(row['id']==device_id and row['status']=='online' for row in rows)
            def wrapper_disconnect(device_id):
                if not wrapper_online(device_id):return
                st,b,_=req(issuer+'/device/disconnect',obj={'device_id':device_id},headers=full_headers)
                assert st==200 and b.get('isError') is not True
            def wrapper_selected_read(device_id,path):
                st,b,_=completed(client_tool(dyn2,'read_file',{'deviceId':device_id,'path':path}),
                                 lambda cid:client_tool(dyn2,'get_tool_result',{'call_id':cid}))
                result=b.get('result',{})
                return (st==200 and result.get('isError') is not True
                        and 'ACTUAL NATIVE WRAPPER SENTINEL' in '\n'.join(item.get('text','') for item in result.get('content',[]) if item.get('type')=='text')
                        and device_id in ids_for(dyn2) and device_id in ids_for(access))
            wrapper_id=actual_wrapper_execute(issuer,ca_cert,BIN/'agent',wrapper_pair,wrapper_online,wrapper_disconnect,wrapper_selected_read,check)
            check('actual wrapper fixture revoked after offline proof',req(issuer+'/device/revoke',obj={'device_id':wrapper_id},headers=full_headers)[0]==200 and wrapper_id not in ids_for(dyn2))
        if os.environ.get('AIC_TEST_LINUX_NATIVE_WRAPPER_ONLY')=='1':
            assert os.environ.get('AIC_TEST_LINUX_NATIVE_WRAPPER')=='1'
            run_actual_wrapper()
            print('PASS scoped actual wrapper after signed owner and client authorization controls',flush=True)
            raise SystemExit(0)

        # Dormant full grant negotiation on actual signed named HTTPS relay.
        # The test socket is not an Executor; all frames are synthetic.
        import struct
        class RawFullWs:
            def __init__(self, bearer, handshake_headers=('full_grant_handshake_v1',)):
                origin=urllib.parse.urlparse(issuer)
                context=ssl.create_default_context(cafile=str(ca_cert))
                self.sock=context.wrap_socket(socket.create_connection((origin.hostname,origin.port),timeout=7),server_hostname=origin.hostname)
                self.sock.settimeout(7)
                self.file=self.sock.makefile('rb')
                key=base64.b64encode(os.urandom(16)).decode()
                lines=[f'GET /agent HTTP/1.1',f'Host: {origin.netloc}',f'Authorization: Bearer {bearer}','Connection: Upgrade','Upgrade: websocket','Sec-WebSocket-Version: 13',f'Sec-WebSocket-Key: {key}']
                lines.extend('X-Aic-Handshake: '+v for v in handshake_headers)
                self.sock.sendall(('\r\n'.join(lines)+'\r\n\r\n').encode())
                response=self.file.readline().decode().split()
                self.status=int(response[1])
                headers={}
                while True:
                    line=self.file.readline()
                    if line in (b'\r\n',b''):break
                    name,value=line.decode().split(':',1)
                    headers[name.lower()]=value.strip()
                if self.status==101:
                    expected=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                    assert headers.get('sec-websocket-accept')==expected
            def send(self,value,opcode=1):
                payload=json.dumps(value,separators=(',',':')).encode() if not isinstance(value,bytes) else value
                mask=os.urandom(4);n=len(payload)
                head=bytes([0x80|opcode,0x80|n]) if n<126 else bytes([0x80|opcode,0x80|126])+struct.pack('!H',n)
                self.sock.sendall(head+mask+bytes(x^mask[i%4] for i,x in enumerate(payload)))
            def recv(self):
                head=self.file.read(2)
                assert len(head)==2 and head[0]&0x80 and not head[1]&0x80
                opcode=head[0]&0x0f;n=head[1]&0x7f
                if n==126:n=struct.unpack('!H',self.file.read(2))[0]
                elif n==127:n=struct.unpack('!Q',self.file.read(8))[0]
                assert n<=8192
                data=self.file.read(n);assert len(data)==n
                if opcode==8:
                    self.close_reason=data[2:].decode('utf-8') if n>=2 else ''
                    return ('close',struct.unpack('!H',data[:2])[0] if n>=2 else None)
                assert opcode==1
                return json.loads(data)
            def close(self):
                self.file.close();self.sock.close();time.sleep(.06)
            def __enter__(self):return self
            def __exit__(self,*args):self.close()
        def hello_for(device_id,access_grant,nonce=None):
            return {'type':'full_grant_hello_v1','device_id':device_id,'access_grant':access_grant,'client_nonce':nonce or secrets.token_urlsafe(32)}
        def challenge_for(w,hello):
            assert w.status==101
            w.send(hello);out=w.recv()
            assert set(out)=={'type','device_id','access_grant','client_nonce','server_nonce'}
            assert out['type']=='full_grant_challenge_v1' and out['device_id']==hello['device_id'] and out['access_grant']==hello['access_grant'] and out['client_nonce']==hello['client_nonce']
            nonce=out['server_nonce']; assert len(nonce)==43 and base64.urlsafe_b64encode(base64.urlsafe_b64decode(nonce+'=')).decode().rstrip('=')==nonce and nonce!=hello['client_nonce']
            return {**out,'type':'full_grant_confirm_v1'}
        def verified(w,confirm,label):
            w.send(confirm)
            check(label,w.recv()=={**confirm,'type':'full_grant_verified_v1','status':'pending_activation'} and w.recv()==('close',1000))
        legacy_token=json.loads((nstate/'credential.json').read_text())['device_token']
        with RawFullWs(secrets.token_urlsafe(32)) as w:
            check('full handshake requires authenticated current device bearer',w.status==401)
        with RawFullWs(legacy_token) as w:
            check('legacy restricted credential denied full handshake protocol',w.status==403)
        with RawFullWs(full_token,('full_grant_handshake_v1','full_grant_handshake_v1')) as w:
            check('duplicate full handshake headers refused',w.status==400)
        with RawFullWs(full_token,('unknown-v2',)) as w:
            check('unknown handshake version refused without fallback',w.status==400)
        for altered in (
            hello_for(str(__import__('uuid').uuid4()),grant),
            hello_for(full_id,{**grant,'grant_id':str(__import__('uuid').uuid4())}),
            hello_for(full_id,{**grant,'epoch':grant['epoch']+1}),
            hello_for(full_id,{**grant,'client_id_digest':'0'*64}),
            {**hello_for(full_id,grant),'client_nonce':'bad'},
            {**hello_for(full_id,grant),'unknown_field':True},
        ):
            with RawFullWs(full_token) as w:
                assert w.status==101;w.send(altered)
                check('wrong device/grant/epoch/digest/nonce/extra hello refused',w.recv()==('close',1008))
        with RawFullWs(full_token) as w:
            confirm=challenge_for(w,hello_for(full_id,grant))
            with RawFullWs(full_token) as dup:
                check('one handshake slot per device denies concurrent authenticated WSS',dup.status==409)
            st,b,_=client_tool(dyn2,'read_file',{'deviceId':full_id,'path':'proof.txt'})
            check('in-progress full handshake cannot route tools',st==200 and b['result']['isError'] is True)
            verified(w,confirm,'exact grant and both fresh nonces verified; normal close, pending only')
        with RawFullWs(full_token) as w:
            fresh=challenge_for(w,hello_for(full_id,grant))
            check('reconnect uses fresh server nonce',fresh['server_nonce']!=confirm['server_nonce'])
            w.send(confirm)
            check('prior handshake confirmation cannot replay into a new slot',w.recv()==('close',1008))
        with RawFullWs(full_token) as w:
            correct=challenge_for(w,hello_for(full_id,grant))
            w.send({**correct,'server_nonce':secrets.token_urlsafe(32)})
            check('wrong server nonce refused',w.recv()==('close',1008))
        with RawFullWs(full_token) as w:
            fresh=challenge_for(w,hello_for(full_id,grant))
            verified(w,fresh,'same credential fresh exact dormant handshake succeeds after replay refusal')
        with sqlite3.connect(named_db) as con:
            flag=con.execute('SELECT wire_pending FROM device_bindings WHERE device_id=?',(full_id,)).fetchone()
        rows=req(issuer+'/devices',headers={'Cookie':sess})[1]
        check('verified handshake never marks online or clears pending',flag==(1,) and next(x for x in rows if x['id']==full_id)['status']=='offline')
        st,b,_=client_tool(dyn2,'read_file',{'deviceId':full_id,'path':'proof.txt'})
        check('verified dormant handshake still refuses file tool dispatch',st==200 and b['result']['isError'] is True)
        # Raw runtime controls never send a successful ConfirmActive. Only
        # the actual installed native kernel below may activate.
        runtime_header=('full_grant_runtime_v1',)
        def runtime_hello(device_id,access_grant,nonce=None):
            return {**hello_for(device_id,access_grant,nonce),'type':'full_runtime_hello_v1','execution_contract':'os_user_native_v1'}
        def runtime_ready(w,hello):
            assert w.status==101
            w.send(hello);out=w.recv()
            assert set(out)==set(hello)|{'server_nonce','session_generation'}
            assert out['type']=='full_runtime_challenge_v1' and all(out[k]==hello[k] for k in hello if k!='type')
            nonce=out['server_nonce'];assert len(nonce)==43 and base64.urlsafe_b64encode(base64.urlsafe_b64decode(nonce+'=')).decode().rstrip('=')==nonce and nonce!=hello['client_nonce']
            generation=__import__('uuid').UUID(out['session_generation'])
            assert generation.int!=0 and str(generation)==out['session_generation']
            return {**out,'type':'full_runtime_ready_v1'}
        def runtime_activated(w,ready):
            w.send(ready)
            out=w.recv()
            assert out=={**ready,'type':'full_runtime_activated_v1'}
            return {**out,'type':'full_runtime_confirm_active_v1'}
        def runtime_pending(w,ready,label):
            confirm=runtime_activated(w,ready)
            # Deliberate wrong generation; never synthesize a successful
            # activation for a raw fixture without a native kernel.
            w.send({**confirm,'session_generation':str(uuid.uuid4())})
            check(label,w.recv()==('close',1008))
        with RawFullWs(secrets.token_urlsafe(32),runtime_header) as w:
            check('runtime requires authentic current device credential',w.status==401)
        with RawFullWs(legacy_token,runtime_header) as w:
            check('legacy restricted token cannot request full runtime',w.status==403)
        with RawFullWs(full_token,('full_grant_handshake_v1','full_grant_runtime_v1')) as w:
            check('mixed protocol headers are rejected',w.status==400)
        for malformed in (
            runtime_hello(full_id,{**grant,'epoch':grant['epoch']+1}),
            runtime_hello(full_id,{**grant,'client_id_digest':'0'*64}),
            runtime_hello(str(__import__('uuid').uuid4()),grant),
            {**runtime_hello(full_id,grant),'execution_contract':'fake-kernel'},
            {**runtime_hello(full_id,grant),'client_nonce':'bad'},
            {**runtime_hello(full_id,grant),'unknown_field':True},
        ):
            with RawFullWs(full_token,runtime_header) as w:
                assert w.status==101;w.send(malformed)
                check('runtime wrong device/grant/contract/nonce/extra hello refused',w.recv()==('close',1008))
        with RawFullWs(full_token,runtime_header) as w:
            prior_ready=runtime_ready(w,runtime_hello(full_id,grant))
            with RawFullWs(full_token) as dup:
                check('runtime and dormant verify share one device handshake slot',dup.status==409)
            st,b,_=client_tool(dyn2,'start_process',{'deviceId':full_id,'command':'printf dormant-runtime-check'})
            check('runtime readiness negotiation cannot route terminal before kernel',st==200 and b['result']['isError'] is True)
            runtime_pending(w,prior_ready,'raw Activated cannot reach ReadyAck with wrong generation')
        with RawFullWs(full_token,runtime_header) as w:
            fresh=runtime_ready(w,runtime_hello(full_id,grant))
            check('runtime reconnect uses fresh server nonce and session generation',fresh['server_nonce']!=prior_ready['server_nonce'] and fresh['session_generation']!=prior_ready['session_generation'])
            w.send(prior_ready)
            check('runtime replay from prior session refused',w.recv()==('close',1008) and 'readiness binding' in w.close_reason)
        for field,value in (
            ('session_generation',str(__import__('uuid').uuid4())),
            ('server_nonce',secrets.token_urlsafe(32)),
            ('type','full_runtime_confirm_active_v1'),
            ('access_grant',{**grant,'epoch':grant['epoch']+1}),
        ):
            with RawFullWs(full_token,runtime_header) as w:
                ready=runtime_ready(w,runtime_hello(full_id,grant));w.send({**ready,field:value})
                check('runtime wrong readiness stamp/phase refused',w.recv()==('close',1008))
        with RawFullWs(full_token,runtime_header) as w:
            ready=runtime_ready(w,runtime_hello(full_id,grant))
            runtime_pending(w,ready,'fresh raw runtime wrong confirmation remains inactive')
        with sqlite3.connect(named_db) as con:
            flag=con.execute('SELECT wire_pending,runtime_contract FROM device_bindings WHERE device_id=?',(full_id,)).fetchone()
            observations=[json.loads(row[0]) for row in con.execute("SELECT event_json FROM audit WHERE json_extract(event_json,'$.device')=?",(full_id,))]
            runtime_count=con.execute("SELECT count(*) FROM remote_calls WHERE json_extract(record_json,'$.device')=?",(full_id,)).fetchone()[0]
        check('raw partial transcripts persist no native contract, calls or online state',flag==(1,None) and runtime_count==0 and not any(row['event']=='full_runtime_handshake' and row['outcome']=='native_contract_confirmed' for row in observations) and not any(row['event']=='agent_connection' and row['outcome']=='online' for row in observations))
        rows=req(issuer+'/devices',headers={'Cookie':sess})[1]
        check('runtime pending kernel remains offline for owner',next(x for x in rows if x['id']==full_id)['status']=='offline')
        st,b,_=client_tool(dyn2,'read_file',{'deviceId':full_id,'path':'proof.txt'})
        check('runtime pending kernel refuses client file dispatch',st==200 and b['result']['isError'] is True)
        runtime_mid,rv=full_start('synthetic-runtime-revoke-mid-handshake')
        assert req(issuer+'/device/approve',obj={'user_code':runtime_mid['user_code']},headers=full_headers)[0]==200
        st,ra,_=req(issuer+'/device/poll',obj={'device_code':runtime_mid['device_code'],'code_verifier':rv,'requested_access':mode});assert st==200
        with RawFullWs(ra['device_token'],runtime_header) as w:
            ready=runtime_ready(w,runtime_hello(ra['device_id'],ra['access_grant']))
            check('owner revokes full runtime negotiation before Ready',req(issuer+'/device/revoke',obj={'device_id':ra['device_id']},headers=full_headers)[0]==200)
            w.send(ready)
            check('runtime revoked mid-negotiation refuses Ready',w.recv()==('close',1008) and 'authorization changed' in w.close_reason)
        with RawFullWs(ra['device_token'],runtime_header) as w:
            check('revoked runtime token cannot reconnect',w.status==401)
        runtime_confirm_mid,rcv=full_start('synthetic-runtime-revoke-before-confirm')
        assert req(issuer+'/device/approve',obj={'user_code':runtime_confirm_mid['user_code']},headers=full_headers)[0]==200
        st,rca,_=req(issuer+'/device/poll',obj={'device_code':runtime_confirm_mid['device_code'],'code_verifier':rcv,'requested_access':mode});assert st==200
        with RawFullWs(rca['device_token'],runtime_header) as w:
            confirm=runtime_activated(w,runtime_ready(w,runtime_hello(rca['device_id'],rca['access_grant'])))
            check('owner revokes raw runtime between Activated and ConfirmActive',req(issuer+'/device/revoke',obj={'device_id':rca['device_id']},headers=full_headers)[0]==200)
            w.send(confirm)
            check('revoked raw runtime never receives ReadyAck',w.recv()==('close',1008))
        with sqlite3.connect(named_db) as con:
            marker=con.execute('SELECT wire_pending,runtime_contract FROM device_bindings WHERE device_id=?',(rca['device_id'],)).fetchone()
        check('revoked pre-confirmation raw device never acquires runtime contract',marker==(1,None))
        # Root-labelled protocol is tested with the actual signed owner.
        # Raw fixtures never complete activation.
        root_mode='full_linux_root_v1'
        root_v=secrets.token_urlsafe(32)
        st,root_pair,_=req(issuer+'/device/start',obj={'name':'synthetic-linux-root-binding','code_challenge':pkce(root_v),'requested_access':root_mode})
        check('Linux root start exact explicit mode',st==200 and root_pair['requested_access']==root_mode)
        root_code=root_pair['user_code']
        root_poll={'device_code':root_pair['device_code'],'code_verifier':root_v,'requested_access':root_mode}
        root_approval={'user_code':root_code}
        st,opts,_=req(issuer+'/device/verify',obj={'user_code':root_code},headers=full_headers)
        check('owner verifies root scope without client selection',st==200 and opts['requested_access']==root_mode and 'eligible_clients' not in opts)
        check('old approval UI or ordinary scope cannot approve root',req(issuer+'/device/approve',obj=root_approval,headers=full_headers)[0]==400 and req(issuer+'/device/approve',obj={**root_approval,'requested_access':mode},headers=full_headers)[0]==400)
        check('root approval requires owner CSRF and rejects client selection',req(issuer+'/device/approve',obj={**root_approval,'requested_access':root_mode},headers={**full_headers,'X-AIC-CSRF':'invalid'})[0]==401 and req(issuer+'/device/approve',obj={**root_approval,'selected_client_id':other,'requested_access':root_mode},headers=full_headers)[0]==400)
        st,b,_=req(issuer+'/device/approve',obj={**root_approval,'requested_access':root_mode},headers=full_headers)
        check('explicit owner root scope confirmation succeeds',st==200 and b=={'approved':True,'requested_access':root_mode})
        check('ordinary poll cannot consume root approval',req(issuer+'/device/poll',obj={**root_poll,'requested_access':mode})[0]==403)
        st,root_ack,_=req(issuer+'/device/poll',obj=root_poll)
        root_id=root_ack['device_id'];root_token=root_ack['device_token'];root_grant=root_ack['access_grant']
        check('root grant retains account-wide binding and distinct mode',st==200 and root_grant['mode']==root_mode and root_grant['client_id_digest']==account_wide_digest)
        with sqlite3.connect(named_db) as con:
            marker=con.execute('SELECT access_mode,wire_pending,runtime_contract FROM device_bindings WHERE device_id=?',(root_id,)).fetchone()
        check('root pending marker rejects prior relay downgrade',marker==(root_mode,1,'linux_root_pending_v1'))
        check('root bound device visible to account authorized clients',root_id in ids_for(dyn2) and root_id in ids_for(access))
        with RawFullWs(root_token,()) as w:
            check('root token refuses legacy WSS',w.status==403)
        with RawFullWs(root_token,runtime_header) as w:
            assert w.status==101
            w.send(runtime_hello(root_id,root_grant))
            check('root grant with ordinary runtime contract refused',w.recv()==('close',1008))
        with RawFullWs(root_token,runtime_header) as w:
            assert w.status==101
            w.send(runtime_hello(root_id,{**root_grant,'mode':mode}))
            check('root credential with ordinary grant refused',w.recv()==('close',1008))
        root_hello={**runtime_hello(root_id,root_grant),'execution_contract':'linux_root_native_v1'}
        with RawFullWs(root_token,runtime_header) as w:
            rready=runtime_ready(w,root_hello)
            runtime_pending(w,rready,'root-labelled raw transcript wrong generation refuses activation')
        with RawFullWs(root_token,runtime_header) as w:
            ready=runtime_ready(w,{**root_hello,'client_nonce':secrets.token_urlsafe(32)})
            check('root reconnect has fresh exact generation',ready['session_generation']!=rready['session_generation'])
            check('owner revokes root-labelled pending runtime',req(issuer+'/device/revoke',obj={'device_id':root_id},headers=full_headers)[0]==200)
            w.send(ready)
            check('revoked root cannot reach activation',w.recv()==('close',1008))
        with RawFullWs(root_token,runtime_header) as w:
            check('revoked root device token cannot reconnect',w.status==401)
        with sqlite3.connect(named_db) as con:
            marker=con.execute('SELECT access_mode,wire_pending,runtime_contract FROM device_bindings WHERE device_id=?',(root_id,)).fetchone()
        check('raw root proof never marks native active',marker==(root_mode,1,'linux_root_pending_v1'))
        if os.environ.get('AIC_TEST_LINUX_ROOT_RUNTIME')=='1':
            from linux_root_native_runtime import execute as root_native_execute
            def approve_native_root(code,requested_mode):
                assert requested_mode=='full_linux_root_v1'
                st,opts,_=req(issuer+'/device/verify',obj={'user_code':code},headers=full_headers)
                check('actual native root pair requests distinct mode',st==200 and opts['device_name']=='synthetic-root-native' and opts['requested_access']==requested_mode and 'eligible_clients' not in opts)
                check('actual native root cannot be approved with legacy scope',req(issuer+'/device/approve',obj={'user_code':code},headers=full_headers)[0]==400)
                st,response,_=req(issuer+'/device/approve',obj={'user_code':code,'requested_access':requested_mode},headers=full_headers)
                check('actual signed owner explicitly approves native root scope',st==200 and response=={'approved':True,'requested_access':requested_mode})
            def root_native_online(device):
                st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
                assert st==200
                return any(row['id']==device and row['status']=='online' for row in rows)
            def revoke_native_root(device):
                with sqlite3.connect(named_db) as con:
                    marker=con.execute('SELECT access_mode,wire_pending,runtime_contract,client_id FROM device_bindings WHERE device_id=?',(device,)).fetchone()
                check('actual native root durable exact contract and account binding',marker==('full_linux_root_v1',0,'linux_root_native_v1','*') and device in ids_for(dyn2) and device in ids_for(access))
                check('actual root owner revocation',req(issuer+'/device/revoke',obj={'device_id':device},headers=full_headers)[0]==200)
            root_native_execute(issuer,ca_cert,BIN/'agent',approve_native_root,root_native_online,
                                lambda tool,args:client_tool(dyn2,tool,args),
                                lambda tool,args:client_tool(access,tool,args),revoke_native_root,check)
        if os.environ.get('AIC_TEST_LINUX_PAIR_REPAIR')=='1':
            from linux_pair_repair import execute as linux_pair_repair_execute
            old_linux_agent=pathlib.Path(os.environ['AIC_TEST_OLD_LINUX_AGENT'])
            def approve_linux_repair(code,requested_mode,name):
                assert requested_mode in (mode,root_mode)
                st,opts,_=req(issuer+'/device/verify',obj={'user_code':code},headers=full_headers)
                check('actual Linux repair owner sees exact account scope and device name',st==200 and opts['device_name']==name and opts['requested_access']==requested_mode and 'eligible_clients' not in opts)
                approval={'user_code':code}
                if requested_mode==root_mode:
                    approval['requested_access']=requested_mode
                st,response,_=req(issuer+'/device/approve',obj=approval,headers=full_headers)
                check('actual Linux repair signed owner explicitly approves exact scope',st==200 and response=={'approved':True,'requested_access':requested_mode})
            def repair_online(device):
                st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
                assert st==200
                return any(row['id']==device and row['status']=='online' for row in rows)
            def repair_revoke(device):
                check('actual Linux repair signed owner revokes selected device',req(issuer+'/device/revoke',obj={'device_id':device},headers=full_headers)[0]==200)
            linux_pair_repair_execute(issuer,ca_cert,old_linux_agent,BIN/'agent',approve_linux_repair,
                                      repair_online,lambda tool,args:client_tool(dyn2,tool,args),repair_revoke,check)
        update_wrapper = os.environ.get('AIC_TEST_LINUX_UPDATE_WRAPPER') == '1'
        if update_wrapper or os.environ.get('AIC_TEST_LINUX_PAIR_REPAIR_WRAPPER')=='1':
            if update_wrapper:
                from linux_update_pair_wrapper import execute as wrapper_repair_execute, run_root as root_wrapper_repair_execute
            else:
                from linux_pair_repair_wrapper import execute as wrapper_repair_execute, run_root as root_wrapper_repair_execute
            import socket
            expected_hostname=re.sub(r'[^A-Za-z0-9._-]','',socket.gethostname())[:63] or 'linux-device'
            old_linux_archive=pathlib.Path(os.environ['AIC_TEST_OLD_LINUX_ARCHIVE'])
            package_linux_archive=os.environ.get('AIC_PACKAGE_LINUX_ARCHIVE')
            def approve_wrapper_repair(code,requested_mode):
                assert requested_mode in (mode,root_mode)
                st,opts,_=req(issuer+'/device/verify',obj={'user_code':code},headers=full_headers)
                check('actual Linux wrapper repair owner sees exact requested account mode',st==200 and opts['device_name']==expected_hostname and opts['requested_access']==requested_mode and 'eligible_clients' not in opts)
                approval={'user_code':code}
                if requested_mode==root_mode:approval['requested_access']=requested_mode
                st,response,_=req(issuer+'/device/approve',obj=approval,headers=full_headers)
                check('actual Linux wrapper repair exact signed owner approval',st==200 and response=={'approved':True,'requested_access':requested_mode})
            def wrapper_repair_online(device):
                st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
                assert st==200
                return any(row['id']==device and row['status']=='online' for row in rows)
            def wrapper_repair_revoke(device):
                check('actual wrapper repair signed owner revokes exact device',req(issuer+'/device/revoke',obj={'device_id':device},headers=full_headers)[0]==200)
            def wrapper_repair_read(device,path):
                st,b,_=client_tool(dyn2,'read_file',{'deviceId':device,'path':path})
                return st==200 and not b['result'].get('isError') and 'ACTUAL NATIVE WRAPPER SENTINEL' in json.dumps(b['result'])
            # Each real install/repair cycle can take minutes. Rotate both
            # grants between cycles, before the later restart test. Never
            # refresh on a failed assertion or across the restart itself.
            def rotate_fixture_grant(cid, token, refresh):
                status, body, _ = dynamic_refresh(cid, refresh)
                check('long installer fixture refresh succeeds', status == 200)
                replacement = body['access_token']
                check('installer rotation invalidates only the previous access token',
                      mcp(token)[0] == 401 and mcp(replacement)[0] == 200)
                return replacement, body['refresh_token']
            for wrapper in (wrapper_repair_execute,root_wrapper_repair_execute):
                access, owner_refresh = rotate_fixture_grant(client, access, owner_refresh)
                dyn2, rt2 = rotate_fixture_grant(dynamic, dyn2, rt2)
                wrapper(issuer,ca_cert,BIN/'agent',approve_wrapper_repair,wrapper_repair_online,
                        wrapper_repair_revoke,wrapper_repair_read,check,old_linux_archive,package_linux_archive)
        # Actual ordinary-account installed native agent -> signed owner pair ->
        # actual TLS WSS dormant verification. This is not a native Executor.
        import select, stat
        check('integrated native proof runs as ordinary Linux account',os.geteuid()!=0)
        native_root=pathlib.Path(td)/'native-full-working'
        native_root.mkdir()
        native_sentinel=native_root/'proof.txt'
        native_sentinel.write_bytes(b'native dormant sentinel\n')
        native_prefix=native_root/'installed'
        native_agent=BIN/'agent'
        native_hash=hashlib.sha256(native_agent.read_bytes()).hexdigest()
        native_env={**os.environ,'AIC_TLS_CA':str(ca_cert)}
        native_name='native-full-installed'
        def native_call(binary,args,success,marker=None):
            p=subprocess.run([str(binary),*args],env=native_env,capture_output=True,timeout=20)
            check('actual native '+args[0]+' '+(args[1] if args[0]=='remote' else 'install')+' expected status',
                  (p.returncode==0)==success and (marker is None or marker in p.stdout+p.stderr))
            return p.stdout+p.stderr
        native_call(native_agent,['install','--prefix',str(native_prefix),'--sha256',native_hash,
                                  '--relay',issuer,'--root',str(native_root),'--name',native_name,
                                  '--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],
                    True,b'Verified dormant OS-user installation')
        native_bin=native_prefix/'agent'
        native_launch=native_prefix/'launch.json'
        native_pair=native_prefix/'os-user-pair.json'
        native_launch_bytes=native_launch.read_bytes()
        native_launch_data=json.loads(native_launch_bytes)
        expected_receipt={'access_mode':'os-user','consent_version':1,
                          'consent_subject':'uid:'+str(os.geteuid()),'cwd':str(native_root),
                          'relay_origin':issuer}
        check('actual native install writes exact local consent only, no scope or credentials',
              native_launch_data['version']==3 and native_launch_data['os_user_grant']==expected_receipt
              and native_launch_data['allow_write'] is False and native_launch_data['commands']==[]
              and not native_launch_data.get('review_commands') and not native_launch_data.get('additional_roots')
              and set(x.name for x in native_prefix.iterdir())=={'agent','launch.json'}
              and hashlib.sha256(native_bin.read_bytes()).hexdigest()==native_hash)
        # Pair code is the only value consumed from stdout; no raw process
        # output, synthetic credential or token is logged in this fixture.
        native_proc=subprocess.Popen([str(native_bin),'remote','--pair-os-user','--prefix',str(native_prefix)],
                                     env=native_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        procs.append(native_proc)
        collected=b''; native_code=None
        try:
            deadline=time.monotonic()+20
            while native_code is None:
                remaining=deadline-time.monotonic()
                assert remaining>0 and native_proc.poll() is None,'native pair code unavailable'
                readable,_,_=select.select([native_proc.stdout],[],[],remaining)
                assert readable,'native pair code deadline'
                chunk=os.read(native_proc.stdout.fileno(),4096)
                assert chunk and len(collected)+len(chunk)<=8192,'native pair code bounded transcript'
                collected+=chunk
                matches=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',collected,re.MULTILINE)
                if matches:
                    assert len(matches)==1,'unexpected number of native codes'
                    native_code=matches[0].decode('ascii')
            check('signed owner verifies actual native pair code',
                  bool(native_code))
            st,native_opts,_=req(issuer+'/device/verify',obj={'user_code':native_code},headers=full_headers)
            check('native pair explicitly requested exact full mode without client selection',
                  st==200 and native_opts['device_name']==native_name and native_opts['requested_access']==mode
                  and 'eligible_clients' not in native_opts and 'selected_client_id' not in native_opts)
            st,native_approval,_=req(issuer+'/device/approve',
                                     obj={'user_code':native_code},headers=full_headers)
            check('signed owner approves account-wide installed native pair',
                  st==200 and native_approval=={'approved':True,'requested_access':mode})
            tail,_=native_proc.communicate(timeout=20)
            collected+=tail
            check('native pair actually consumed approved grant and stopped dormant',
                  native_proc.returncode==0 and len(collected)<=8192
                  and b'Verified dormant pairing receipt saved.' in collected)
        finally:
            if native_proc.poll() is None:
                native_proc.terminate()
                try:native_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:native_proc.kill();native_proc.wait(timeout=5)
        native_raw=native_pair.read_bytes()
        native_saved=json.loads(native_raw)
        native_id=native_saved['device_id']
        native_grant=native_saved['access_grant']
        native_token=native_saved['device_token']
        native_stat=native_pair.stat()
        check('native pair saved exact private grant record with no credential output',
              set(native_saved)=={'version','local_receipt','device_id','device_token','access_grant'}
              and native_saved['version']==1 and native_saved['local_receipt']==expected_receipt
              and native_grant['mode']==mode and native_grant['epoch']==1
              and native_grant['client_id_digest']==account_wide_digest
              and native_token.encode() not in collected
              and native_stat.st_uid==os.geteuid() and native_stat.st_nlink==1
              and stat.S_IMODE(native_stat.st_mode)==0o600)
        def native_binding():
            with sqlite3.connect(named_db) as con:
                return con.execute('SELECT d.token_hash,d.revoked,b.client_id,b.grant_id,b.epoch,b.wire_pending FROM devices d JOIN device_bindings b ON d.id=b.device_id WHERE d.id=?',(native_id,)).fetchone()
        expected_native_binding=(hashlib.sha256(native_token.encode()).digest(),0,'*',native_grant['grant_id'],1,1)
        def native_offline():
            st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
            return st==200 and any(row['id']==native_id and row['device_name']==native_name and row['status']=='offline' for row in rows)
        check('actual native receipt matches durable account-wide grant and pending offline device',
              native_binding()==expected_native_binding and native_offline()
              and native_id in ids_for(dyn2) and native_id in ids_for(access))
        before_meta=(native_stat.st_dev,native_stat.st_ino,native_stat.st_uid,native_stat.st_mode,native_stat.st_mtime_ns,native_stat.st_nlink)
        expected_files={'agent','launch.json','os-user-pair.json'}
        def native_local_unchanged():
            m=native_pair.stat()
            return native_pair.read_bytes()==native_raw and native_launch.read_bytes()==native_launch_bytes \
                and (m.st_dev,m.st_ino,m.st_uid,m.st_mode,m.st_mtime_ns,m.st_nlink)==before_meta \
                and set(x.name for x in native_prefix.iterdir())==expected_files \
                and hashlib.sha256(native_bin.read_bytes()).hexdigest()==native_hash \
                and native_sentinel.read_bytes()==b'native dormant sentinel\n'
        verify_output=native_call(native_bin,['remote','--verify-os-user','--prefix',str(native_prefix)],True,b'Dormant grant verified.')
        check('actual installed native and real relay negotiated exact TLS WSS while pending offline',
              native_token.encode() not in verify_output and native_binding()==expected_native_binding
              and native_offline() and native_local_unchanged() and native_id in ids_for(dyn2)
              and native_id in ids_for(access))
        # A second actual connection must use a fresh nonce and cannot turn
        # pending verification into an active device.
        repeat_output=native_call(native_bin,['remote','--verify-os-user','--prefix',str(native_prefix)],True,b'Dormant grant verified.')
        check('repeat actual native handshake remains dormant, no legacy ready loop',
              native_token.encode() not in repeat_output and native_binding()==expected_native_binding
              and native_offline() and native_local_unchanged())
        st,b,_=client_tool(dyn2,'read_file',{'deviceId':native_id,'path':'proof.txt'})
        check('actual negotiated pending device cannot serve file requests',st==200 and b['result']['isError'] is True and b['result']['content'][0]['text']=='device not paired, revoked or offline')
        st,b,_=client_tool(dyn2,'start_process',{'deviceId':native_id,'command':'printf dormant-check','timeout_ms':1000})
        check('actual negotiated pending device cannot serve terminal requests',st==200 and b['result']['isError'] is True and b['result']['content'][0]['text']=='device not paired, revoked or offline')
        with sqlite3.connect(named_db) as con:
            observations=[json.loads(row[0]) for row in con.execute("SELECT event_json FROM audit WHERE json_extract(event_json,'$.device')=?",(native_id,))]
            call_count=con.execute("SELECT count(*) FROM remote_calls WHERE json_extract(record_json,'$.device')=?",(native_id,)).fetchone()[0]
        check('actual relay persisted two verified-pending observations, two unavailable tool denials and no execution',
              sum(row['event']=='full_grant_handshake' and row['outcome']=='verified_pending' for row in observations)==2
              and not any(row['event']=='agent_connection' and row['outcome']=='online' for row in observations)
              and {row['tool'] for row in observations if row['event']=='tool_call' and row['outcome']=='denied_unavailable'}=={'read_file','start_process'}
              and call_count==0)
        ordinary_output=native_call(native_bin,['remote','--prefix',str(native_prefix)],False,b'OS-user launch is dormant')
        check('legacy native remote is refused and local receipt remains unchanged',
              native_token.encode() not in ordinary_output and native_local_unchanged() and native_binding()==expected_native_binding)
        # ONLY this actual installed ordinary-account native kernel completes
        # the valid runtime transcript. Raw fixtures above never activate.
        def native_marker():
            with sqlite3.connect(named_db) as con:
                return con.execute('SELECT wire_pending,runtime_contract FROM device_bindings WHERE device_id=?',(native_id,)).fetchone()
        def native_online():
            st,rows,_=req(issuer+'/devices',headers={'Cookie':sess})
            return st==200 and any(row['id']==native_id and row['device_name']==native_name and row['status']=='online' for row in rows)
        def wait_status(predicate,label):
            deadline=time.monotonic()+10
            while not predicate():
                assert time.monotonic()<deadline,label
                time.sleep(.05)
            check(label,True)
        def start_native_runtime():
            p=subprocess.Popen([str(native_bin),'remote','--run-os-user','--prefix',str(native_prefix)],
                               env=native_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            procs.append(p)
            observed=b'';deadline=time.monotonic()+20
            marker=b'Verified native OS-user runtime ready (foreground session).'
            while marker not in observed:
                remaining=deadline-time.monotonic()
                assert remaining>0 and p.poll() is None,'actual native runtime failed before ready'
                readable,_,_=select.select([p.stdout],[],[],remaining)
                assert readable,'actual native runtime ready deadline'
                chunk=os.read(p.stdout.fileno(),4096)
                assert chunk and len(observed)+len(chunk)<=8192,'native runtime bounded readiness transcript'
                observed+=chunk
            check('actual native account initialized kernel and received exact ReadyAck',
                  observed.count(marker)==1 and native_token.encode() not in observed)
            wait_status(native_online,'relay publishes actual native runtime online only after final handshake')
            check('native runtime contract CAS binds exact existing grant, no receipt or token mutation',
                  native_marker()==(0,'os_user_native_v1') and native_binding()==(*expected_native_binding[:-1],0)
                  and native_local_unchanged() and native_id in ids_for(dyn2) and native_id in ids_for(access))
            return p,observed
        def stop_native_runtime(p,observed):
            tail,_=p.communicate(timeout=15)
            check('actual native runtime stops cooperatively without exposing credential',
                  p.returncode==0 and native_token.encode() not in observed+tail and len(observed)+len(tail)<=8192)
        update_test = os.environ.get('AIC_TEST_SIGNED_UPDATE') == '1'
        def current_offer():
            st, rows, _ = req(issuer+'/devices', headers={'Cookie': sess})
            assert st == 200
            return next(row for row in rows if row['id']==native_id).get('update')
        runtime_proc,runtime_output=start_native_runtime()
        if update_test:
            default_offer = current_offer()
            check('default-on device advertises signed stable update without a consent file',
                  default_offer and set(default_offer)=={'id','version'} and default_offer['version']=='v0.3.1')
        else:
            check('without release policy the owner sees no offer', current_offer() is None)
        with RawFullWs(native_token,()) as w:
            check('activated exact bound token cannot downgrade to legacy wire',w.status==403)
        with RawFullWs(native_token,runtime_header) as w:
            check('actual active native session cannot be displaced by duplicate runtime handshake',w.status==409)
        def native_tool(name,args=None,success=True,token=None):
            request_args={'deviceId':native_id,**(args or {})}
            t=token or dyn2
            st,b,_=completed(client_tool(t,name,request_args),lambda cid:client_tool(t,'get_tool_result',{'call_id':cid}))
            result=b.get('result',{})
            check('actual full runtime '+name+' '+('accepted' if success else 'refused'),
                  st==200 and isinstance(result,dict) and (result.get('isError') is not True)==success)
            assert native_token not in json.dumps(result),'native credential in tool response'
            return result
        def result_text(result):
            return '\n'.join(item.get('text','') for item in result.get('content',[]) if item.get('type')=='text')
        other_root=pathlib.Path(td)/'native-full-other'
        other_root.mkdir()
        outside=other_root/'outside.txt'
        outside.write_text('ordinary sibling outside the working directory',encoding='utf8')
        result=native_tool('read_file',{'path':str(outside)})
        check('actual selected client reads ordinary permitted sibling outside cwd',outside.read_text() in result_text(result))
        result=native_tool('read_multiple_files',{'paths':['proof.txt',str(outside)]})
        check('actual mixed batch returns both ordinary account files','native dormant sentinel' in result_text(result) and outside.read_text() in result_text(result))
        native_tool('get_file_info',{'path':str(outside)})
        check('actual native list traverses permitted sibling','outside.txt' in result_text(native_tool('list_directory',{'path':str(other_root),'depth':1})))
        created=other_root/'created.txt'
        native_tool('write_file',{'path':str(created),'content':'alpha','mode':'rewrite'})
        check('actual native ordinary write persisted exact bytes',created.read_bytes()==b'alpha')
        native_tool('edit_block',{'file_path':str(created),'old_string':'alpha','new_string':'beta','expected_replacements':1})
        check('actual native ordinary edit preserved expected bytes',created.read_bytes()==b'beta')
        child_dir=other_root/'new'/'deep'
        native_tool('create_directory',{'path':str(child_dir)})
        check('actual native ordinary mkdir created directory',child_dir.is_dir())
        moved=child_dir/'moved.txt'
        native_tool('move_file',{'source':str(created),'destination':str(moved)})
        check('actual native ordinary move preserved bytes',not created.exists() and moved.read_bytes()==b'beta')
        # Existing bounded native search now uses per-operand held path
        # guards and the same exact authorized generation as file/process.
        search_visible=other_root/'visible-search.txt'
        search_ignored=other_root/'ignored-search.txt'
        search_visible.write_text('native-search-visible-marker\n',encoding='utf8')
        search_ignored.write_text('native-search-visible-marker\n',encoding='utf8')
        (other_root/'.ignore').write_text('ignored-search.txt\n',encoding='utf8')
        def search_page(args):
            result=native_tool('start_search',args)
            session=result['structuredContent']['sessionId']
            listings=native_tool('list_searches')
            check('actual selected native search appears in owned list',session in result_text(listings))
            end=time.monotonic()+15
            while time.monotonic()<end:
                page=native_tool('get_more_search_results',{'sessionId':session,'offset':0,'length':100})
                if page['structuredContent']['isComplete']:
                    native_tool('stop_search',{'sessionId':session})
                    return session,result_text(page)
                time.sleep(.05)
            raise AssertionError('actual guarded search result deadline')
        _content_sid,search_text=search_page({'path':str(other_root),'pattern':'native-search-visible-marker','searchType':'content','literalSearch':True,'contextLines':0})
        check('actual native guarded content search observes ordinary ignore rules','visible-search.txt' in search_text and 'ignored-search.txt' not in search_text)
        _file_sid,file_text=search_page({'path':str(other_root),'pattern':'*.txt','searchType':'files','earlyTermination':False})
        check('actual native guarded filename search includes disjoint ordinary files','outside.txt' in file_text and 'moved.txt' in file_text)
        native_tool('start_search',{'path':str(native_prefix),'pattern':'*','searchType':'files'},False)
        native_tool('start_search',{'path':str(other_root),'pattern':'*','searchType':'files'},True,token=access)
        old_search_sid,protected_page=search_page({'path':str(native_root),'pattern':'*.json','searchType':'files','includeHidden':True,'earlyTermination':False})
        check('actual guarded traversal never returns private control file names','os-user-pair.json' not in protected_page and 'launch.json' not in protected_page)
        native_tool('read_file',{'path':str(native_pair)},False)
        native_tool('read_file',{'path':str(outside)},True,token=access)
        native_tool('read_file',{'path':'https://foreign.invalid/no-fetch','isUrl':True},False)
        # The unified 24-tool native kernel exposes configuration and process
        # inspection to the authorized account. Authorization fields remain
        # read-only, and the owner-only disconnect is not a shutdown tool.
        cfg_result=native_tool('get_config',{})
        cfg=cfg_result['structuredContent']['config']
        cfg_entries={entry['key']:entry['editable'] for entry in cfg_result['structuredContent']['entries']}
        check('actual native config reports OS-account scope, not a credential or shell grant',
              cfg['accessProfile']=='os_user' and cfg['fileWriteEnabled'] is True
              and cfg['telemetryEnabled'] is False and 'sudo' in cfg['blockedCommands'])
        check('actual native config only exposes line limits as editable',
              cfg_entries=={'blockedCommands':False,'allowedDirectories':False,'defaultShell':False,
                            'telemetryEnabled':False,'fileReadLineLimit':True,'fileWriteLineLimit':True})
        for field in ('allowedDirectories','blockedCommands','defaultShell','telemetryEnabled'):
            native_tool('set_config_value',{'key':field,'value':cfg[field]},False)
        native_tool('set_config_value',{'key':'fileReadLineLimit','value':10001},False)
        old_limit=cfg['fileReadLineLimit']
        test_limit=251 if old_limit==250 else 250
        native_tool('set_config_value',{'key':'fileReadLineLimit','value':test_limit})
        check('actual native bounded preference updates without altering authorization',
              native_tool('get_config',{})['structuredContent']['config']['fileReadLineLimit']==test_limit)
        native_tool('set_config_value',{'key':'fileReadLineLimit','value':old_limit})
        check('actual native restored preference and exact pairing receipt unchanged',
              native_tool('get_config',{})['structuredContent']['config']==cfg and native_local_unchanged())
        processes=native_tool('list_processes',{})
        check('actual native process listing returns process information','PID:' in result_text(processes))
        check('actual native tool history records the selected client operation',
              'set_config_value' in result_text(native_tool('get_recent_tool_calls',{'maxResults':10})))
        check('actual native usage statistics report performed file tools',
              'write_file' in result_text(native_tool('get_usage_stats',{})))
        native_tool('shutdown',{},False)
        started=native_tool('start_process',{'command':"printf 'native-runtime-terminal-marker'","timeout_ms":1000})
        pid=started.get('structuredContent',{}).get('pid')
        assert isinstance(pid,int) and pid>0,'actual native terminal PID missing'
        output=native_tool('read_process_output',{'pid':pid,'timeout_ms':1000})
        check('actual native terminal emitted exact marker','native-runtime-terminal-marker' in result_text(started)+result_text(output))
        native_tool('start_process',{'command':'sudo --version','timeout_ms':1000},False)
        interactive=native_tool('start_process',{'command':'cat','timeout_ms':50})
        cat_pid=interactive['structuredContent']['pid']
        text=native_tool('interact_with_process',{'pid':cat_pid,'input':'native-runtime-interact','timeout_ms':1000,'wait_for_prompt':False})
        follow=native_tool('read_process_output',{'pid':cat_pid,'timeout_ms':1000})
        check('actual owned terminal interaction returned marker','native-runtime-interact' in result_text(text)+result_text(follow))
        sessions=native_tool('list_sessions')
        check('actual runtime list_sessions includes owned running cat',any(x['pid']==cat_pid for x in sessions['structuredContent']['sessions']))
        native_tool('force_terminate',{'pid':cat_pid})
        owned=native_tool('start_process',{'command':'sleep 60','timeout_ms':50})
        native_tool('kill_process',{'pid':owned['structuredContent']['pid']})
        native_tool('kill_process',{'pid':2147483646},False)
        cleanup=native_tool('start_process',{'command':'sleep 60','timeout_ms':50})
        cleanup_pid=cleanup['structuredContent']['pid']
        # Read only the exact returned owned child's synthetic process ID,
        # never signal or inspect unrelated processes.
        def process_identity(pid):
            try:return pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].strip().split()[19]
            except FileNotFoundError:return None
        cleanup_identity=process_identity(cleanup_pid)
        assert cleanup_identity is not None,'owned cleanup session missing'
        st,b,_=req(issuer+'/device/disconnect',obj={'device_id':native_id},headers=full_headers)
        check('signed owner requests explicit runtime disconnect, not a legacy shutdown job',st==200 and b.get('isError') is not True)
        stop_native_runtime(runtime_proc,runtime_output)
        wait_status(native_offline,'actual native runtime offline after explicit owner disconnect')
        wait_status(lambda:process_identity(cleanup_pid)!=cleanup_identity,'actual owned runtime child cleaned up on disconnect')
        native_tool('read_file',{'path':str(outside)},False)
        check('disconnect preserves exact local receipt and durable runtime contract',native_local_unchanged() and native_marker()==(0,'os_user_native_v1'))
        if update_test:
            consent = native_prefix / 'web-update-consent'
            result_path = pathlib.Path(td) / 'handoff'
            def local_decision(flag, enabled):
                marker=b'Web updates: enabled.' if enabled else b'Web updates: disabled.'
                native_call(native_bin,['remote','--'+flag,'--prefix',str(native_prefix)],True,marker)
            local_decision('web-update-status',True)
            local_decision('disable-web-updates',False)
            expected_files.add(consent.name)
            check('explicit opt-out disables updates and preserves pairing',consent.read_bytes()==b'off\n' and native_local_unchanged())
            consent.write_bytes(b'')
            local_decision('web-update-status',False)
            local_decision('allow-web-updates',True)
            decision=consent.read_bytes()
            inode=consent.stat().st_ino
            local_decision('allow-web-updates',True)
            check('private consent is idempotent, separate and contains no token',
                  len(decision)==68 and consent.stat().st_ino==inode and consent.stat().st_mode & 0o7777==0o600
                  and native_token.encode() not in decision and native_local_unchanged())
            alias=pathlib.Path(td)/'permission-link'
            alias.hardlink_to(consent)
            local_decision('web-update-status',False)
            alias.unlink()
            consent.rename(alias)
            consent.symlink_to(alias)
            local_decision('web-update-status',False)
            native_call(native_bin,['remote','--allow-web-updates','--prefix',str(native_prefix)],False)
            consent.unlink()
            alias.rename(consent)
            consent.chmod(0o644)
            local_decision('web-update-status',False)
            consent.chmod(0o600)
            consent.write_bytes(decision+b'x')
            local_decision('web-update-status',False)
            consent.write_bytes(decision)
            local_decision('web-update-status',True)
        runtime_proc,runtime_output=start_native_runtime()
        if update_test:
            offer = current_offer()
            check('only an opted-in actual device has a signed stable update',
                  offer and set(offer)=={'id','version'} and offer['version']=='v0.3.1')
            selection={'device_id': native_id,'offer_id': offer['id']}
            def update(body, headers=full_headers):
                return req(issuer+'/device/update',obj=body,headers=headers)[:2]
            check('update rejects missing session, MCP token and incorrect CSRF',
                  update(selection,{})[0]==401 and
                  update(selection,{'Authorization':'Bearer '+dyn2})[0]==401 and
                  update(selection,{**full_headers,'X-AIC-CSRF':'invalid'})[0]==401)
            check('update rejects stale offer, arbitrary device and additional command fields',
                  update({**selection,'offer_id':str(uuid.uuid4())})[0]==409 and
                  update({**selection,'device_id':str(uuid.uuid4())})[0]==404 and
                  update({**selection,'url':'https://example.invalid'})[0] in (400,422) and
                  current_offer()==offer and not result_path.exists())
            check('signed owner request reaches a real native runtime',
                  update(selection)==(200,{'status':'requested','version':'v0.3.1'}))
            wait_status(lambda:result_path.is_file() and result_path.read_text()==offer['id'],
                        'signed manifest, archive and matching commit reach local test handoff')
            check('update request is consumed once and preserves current pairing',
                  update(selection)[0]==409 and current_offer() is None and native_local_unchanged())
            native_call(native_bin,['remote','--disable-web-updates','--prefix',str(native_prefix)],False)
            check('running worker holds the installation lock',consent.read_bytes()==decision)
        check('actual native reconnect uses same consent and real current grant with fresh session',outside.read_text() in result_text(native_tool('read_file',{'path':str(outside)})))
        native_tool('get_more_search_results',{'sessionId':old_search_sid,'offset':0,'length':100},False)
        check('actual new native generation invalidates old guarded search session',True)
        with sqlite3.connect(named_db) as con:
            confirms=con.execute("SELECT count(*) FROM audit WHERE json_extract(event_json,'$.device')=? AND json_extract(event_json,'$.event')='full_runtime_handshake' AND json_extract(event_json,'$.outcome')='native_contract_confirmed'",(native_id,)).fetchone()[0]
        check('only two actual native sessions acquired runtime contract',confirms==2)
        st,b,_=req(issuer+'/device/disconnect',obj={'device_id':native_id},headers=full_headers)
        check('owner stops second actual one-shot runtime before lifecycle proof',st==200 and b.get('isError') is not True)
        stop_native_runtime(runtime_proc,runtime_output)
        wait_status(native_offline,'second native one-shot runtime is offline')
        if update_test:
            local_decision('disable-web-updates',False)
            local_decision('web-update-status',False)
            check('withdrawal leaves the original pair intact',consent.read_bytes()==b'off\n' and native_local_unchanged())
        # A real updater holds its pending transaction while the new image
        # connects for readiness. The probe must neither parse nor apply that
        # journal; only the parent updater owns the transaction. This catches
        # the production recursion in which each probe spawned another probe.
        probe_journal=native_prefix/'update-journal.json'
        probe_bytes=b'{"fixture":"parent-owned pending transaction"}'
        probe_journal.write_bytes(probe_bytes)
        probe_journal.chmod(0o600)
        try:
            probe_output=native_call(native_bin,['remote','--probe-os-user-ready','--prefix',str(native_prefix)],True,
                                     b'Verified native OS-user readiness probe completed and stopped.')
            check('actual native readiness probe leaves parent-owned pending journal untouched',
                  probe_journal.read_bytes()==probe_bytes and probe_output.count(b'Verified native OS-user readiness probe completed and stopped.')==1)
        finally:
            probe_journal.unlink()
        # Start persistent native runtime immediately after successful probe,
        # without owner-offline polling, credentials, or guessed delay.
        check('native readiness probe returns only after actual handshake, control pong and owned stop',
              native_token.encode() not in probe_output and native_local_unchanged()
              and native_marker()==(0,'os_user_native_v1'))
        def resume_runtime(suffix, contend=False):
            log=pathlib.Path(td)/('native-resume-'+suffix+'.log')
            def spawn():
                with log.open('wb') as output:
                    p=subprocess.Popen([str(native_bin),'remote','--resume-os-user','--prefix',str(native_prefix)],
                                       env=native_env,stdout=output,stderr=subprocess.STDOUT)
                procs.append(p)
                return p
            if contend:
                # Real authenticated slot reservation, never a fake Ready or
                # ConfirmActive. The competing local runtime may only wait.
                with RawFullWs(native_token,runtime_header) as occupied:
                    runtime_ready(occupied,runtime_hello(native_id,native_grant))
                    p=spawn()
                    wait_status(lambda:log.exists() and b'Native runtime reconnecting after ' in log.read_bytes(),
                                'initial actual runtime conflict waits without evicting authenticated slot')
                    check('raw reserved slot remains pending while native waits',not native_online() and p.poll() is None)
            else:
                p=spawn()
            def ready_count():
                raw=log.read_bytes()
                assert len(raw)<=8192 and native_token.encode() not in raw,'unsafe native lifecycle transcript'
                return raw.count(b'Verified native OS-user runtime ready (foreground session).')
            wait_status(lambda:p.poll() is None and ready_count()==1 and native_online(),
                        'actual persistent native process reaches first ReadyAck and online state')
            return p,log,ready_count
        resume_proc,resume_log,resume_ready_count=resume_runtime('restart')
        resume_os_pid=resume_proc.pid
        resumed_child=native_tool('start_process',{'command':'sleep 60','timeout_ms':50})
        resumed_pid=resumed_child['structuredContent']['pid']
        resumed_identity=process_identity(resumed_pid)
        assert resumed_identity is not None,'persistent runtime owned child missing'
        # Actual relay process interruption with preserved fixture SQLite,
        # then a fresh server. No fake socket or credential rewrite.
        named_proc.terminate();named_proc.wait(timeout=5)
        wait_status(lambda:process_identity(resumed_pid)!=resumed_identity,
                    'transient relay loss cleans actual owned native child before reconnect')
        wait_status(lambda:b'Native runtime reconnecting after ' in resume_log.read_bytes(),
                    'actual persistent native uses classified bounded reconnect, not a new pair')
        check('same persistent native OS process waits across transient relay outage',
              resume_proc.poll() is None and resume_proc.pid==resume_os_pid and native_local_unchanged())
        named_proc=launch('server',[named_addr,str(named_db)],dynamic_env,'named HTTPS loopback candidate')
        wait_status(lambda:resume_proc.poll() is None and resume_ready_count()==2 and native_online(),
                    'same actual persistent native process negotiates fresh generation after real relay restart')
        check('real reconnect preserves account-wide grant, token, local bytes and runtime contract',
              resume_proc.pid==resume_os_pid and native_binding()==(*expected_native_binding[:-1],0)
              and native_marker()==(0,'os_user_native_v1') and native_local_unchanged()
              and native_id in ids_for(dyn2) and native_id in ids_for(access))
        check('actual fresh runtime session still serves ordinary selected-client file',
              outside.read_text() in result_text(native_tool('read_file',{'path':str(outside)})))
        sessions=native_tool('list_sessions')
        check('transient reconnect does not retain or replay prior owned terminal session',
              not any(x['pid']==resumed_pid for x in sessions['structuredContent']['sessions']))
        st,b,_=req(issuer+'/device/disconnect',obj={'device_id':native_id},headers=full_headers)
        check('owner disconnect terminates persistent foreground instead of reconnecting',st==200 and b.get('isError') is not True)
        assert resume_proc.wait(timeout=15)==0,'persistent runtime did not stop cleanly'
        wait_status(native_offline,'actual persistent runtime owner disconnect remains offline')
        time.sleep(.35)
        check('intentional owner disconnect never schedules a retry',
              resume_ready_count()==2 and b'runtime stopped by owner' in resume_log.read_bytes())
        if update_test:
            # The signed transport above intentionally uses a synthetic handoff.
            # Exercise the real local binary swap, native WSS readiness probe,
            # durable commit/rollback and exec-resume here with exact private
            # staged fixture bytes. No production key, installation or host.
            import signal
            def native_apply_fixture(candidate,target,seq,should_apply):
                before_agent=native_bin.read_bytes()
                before_launch=native_launch.read_bytes()
                old_hash=hashlib.sha256(before_agent).hexdigest()
                new_hash=hashlib.sha256(candidate).hexdigest()
                assert old_hash!=new_hash and native_local_unchanged()
                state_path=native_prefix/'update-state.json'
                state_before=state_path.read_bytes() if state_path.exists() else None
                paths={'agent.bak':(before_agent,0o700),'agent.new':(candidate,0o700),
                       'launch.json.bak':(before_launch,0o600)}
                journal=dict(old_sha256=old_hash,old_launch_sha256=hashlib.sha256(before_launch).hexdigest(),
                             new_sha256=new_hash,new_version=target,new_sequence=seq,request_id=str(uuid.uuid4()),
                             parent_pid=os.getpid(),has_tray=False,has_boot_helper=False,tray_existed=False,boot_helper_existed=False,
                             old_tray_sha256=None,old_boot_helper_sha256=None,new_tray_sha256=None,new_boot_helper_sha256=None)
                paths['update-journal.json']=(json.dumps(journal).encode(),0o600)
                for name,(data,mode) in paths.items():
                    file=native_prefix/name
                    assert not file.exists()
                    file.write_bytes(data);file.chmod(mode)
                log=pathlib.Path(td)/('native-apply-'+target+'.log')
                with log.open('wb') as output:
                    p=subprocess.Popen([str(native_bin),'apply-update','--prefix',str(native_prefix)],env=native_env,
                                       stdout=output,stderr=subprocess.STDOUT,start_new_session=True)
                procs.append(p)
                try:
                    deadline=time.monotonic()+35
                    marker=b'and verified ready.' if should_apply else b'rolled back to previous version:'
                    while True:
                        raw=log.read_bytes()
                        if p.poll() is None and marker in raw and b'Verified native OS-user runtime ready (foreground session).' in raw and native_online():break
                        assert p.poll() is None and time.monotonic()<deadline, f'native update failed to recover online: {raw[-1000:]!r}'
                        time.sleep(.1)
                    check('actual native apply/rollback execs a running Agent on the same PID',p.poll() is None and native_token.encode() not in raw)
                    check('actual update transaction removes staging and journal',all(not (native_prefix/name).exists() for name in paths))
                    if should_apply:
                        check('real successful probe commits exact staged image and durable sequence',
                              native_bin.read_bytes()==candidate and json.loads(state_path.read_text())=={'sequence':seq,'version':target}
                              and native_launch.read_bytes()==before_launch.replace(old_hash.encode(),new_hash.encode(),1))
                    else:
                        check('failed real probe restores exact prior image, receipt, and sequence',
                              native_bin.read_bytes()==before_agent and native_launch.read_bytes()==before_launch and state_path.read_bytes()==state_before)
                    check('local upgrade retains paired credential',native_pair.read_bytes()==native_raw)
                    check('restarted real runtime serves existing account tool',outside.read_text() in result_text(native_tool('read_file',{'path':str(outside)})))
                    st,b,_=req(issuer+'/device/disconnect',obj={'device_id':native_id},headers=full_headers)
                    check('owner disconnects updated or restored native runtime',st==200 and b.get('isError') is not True)
                    assert p.wait(timeout=15)==0
                    wait_status(native_offline,'updated/restored native runtime stops once')
                finally:
                    if p.poll() is None:
                        os.killpg(p.pid,signal.SIGTERM)
                        try:p.wait(timeout=5)
                        except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
            # A second copy of the executable with a harmless distinct trailer
            # is still a real runnable native image (different pinned SHA-256).
            payload=native_bin.read_bytes()+b'\nAIC disposable native update proof\n'
            native_apply_fixture(payload,'v0.3.1',2,True)
            native_hash=hashlib.sha256(payload).hexdigest()
            native_launch_bytes=native_launch.read_bytes()
            expected_files.add('update-state.json')
            check('success changes only the approved image and receipt hash',native_local_unchanged())
            native_apply_fixture(b'#!/bin/sh\nexit 37\n','v0.3.2',3,False)
            check('failed readiness rollback retains new prior image and durable sequence',native_local_unchanged())
        if os.environ.get('AIC_TEST_SYSTEMD_RUNTIME')=='1':
            from linux_native_systemd_fixture import execute as actual_systemd_execute
            def systemd_online(device_id):
                return device_id==native_id and native_online()
            def systemd_disconnect(device_id):
                assert device_id==native_id
                st,b,_=req(issuer+'/device/disconnect',obj={'device_id':device_id},headers=full_headers)
                assert st==200 and b.get('isError') is not True
            def systemd_selected_read(device_id):
                return (device_id==native_id and native_id in ids_for(dyn2) and native_id in ids_for(access)
                        and outside.read_text() in result_text(native_tool('read_file',{'path':str(outside)})))
            actual_systemd_execute(native_prefix,issuer,ca_cert,native_id,systemd_online,systemd_disconnect,systemd_selected_read,check)
        else:
            print('Actual systemd fixture not requested/supported; no service proof claimed.',flush=True)
        resume_proc,resume_log,resume_ready_count=resume_runtime('revoke',contend=True)
        st,_,_=req(issuer+'/device/revoke',obj={'device_id':native_id},headers=full_headers)
        check('signed owner can revoke actual persistent active runtime',st==200)
        assert resume_proc.wait(timeout=15)==0,'revoked persistent runtime did not stop cleanly'
        time.sleep(.35)
        check('intentional revocation is terminal and never schedules a retry',
              resume_ready_count()==1 and b'runtime authorization revoked' in resume_log.read_bytes()
              and native_id not in ids_for(dyn2))
        denied_output=native_call(native_bin,['remote','--resume-os-user','--prefix',str(native_prefix)],False)
        check('actual revoked native account cannot reconnect or change local receipt',
              b'Verified native OS-user runtime ready' not in denied_output and b'Native runtime reconnecting' not in denied_output
              and native_token.encode() not in denied_output and native_local_unchanged())
        if os.environ.get('AIC_TEST_LINUX_NATIVE_WRAPPER')=='1':
            run_actual_wrapper()
        # A different dormant device is revoked after challenge, before confirm.
        mid,mid_v=full_start('synthetic-full-revoke-mid-handshake')
        assert req(issuer+'/device/approve',obj={'user_code':mid['user_code']},headers=full_headers)[0]==200
        st,mid_ack,_=req(issuer+'/device/poll',obj={'device_code':mid['device_code'],'code_verifier':mid_v,'requested_access':mode});assert st==200
        with RawFullWs(mid_ack['device_token']) as w:
            mid_confirm=challenge_for(w,hello_for(mid_ack['device_id'],mid_ack['access_grant']))
            check('owner revokes dormant device while handshake is waiting',req(issuer+'/device/revoke',obj={'device_id':mid_ack['device_id']},headers=full_headers)[0]==200)
            w.send(mid_confirm)
            check('revocation between challenge and confirm prevents verified ack',w.recv()==('close',1008))
        with RawFullWs(mid_ack['device_token']) as w:
            check('revoked device token cannot reconnect',w.status==401)
        # Revoking one OAuth client immediately revokes its MCP access without
        # breaking account-wide device pairing or existing device connections.
        temp_cb='http://localhost:'+str(port())+'/callback'
        st,b,_=register(temp_cb,application_type='native');assert st==201
        temp_client=b['client_id'];temp_access,temp_refresh=dynamic_issue(temp_client,temp_cb)
        pending,pend_v=full_start('synthetic-full-independent-of-client')
        check('account-wide full pairing approved independently of temporary client',req(issuer+'/device/approve',obj={'user_code':pending['user_code']},headers=full_headers)[0]==200)
        check('actual issuer revokes temporary client family',req(issuer+'/revoke',form={'client_id':temp_client,'token':temp_access})[0]==200)
        check('revoked client token loses MCP access immediately',mcp(temp_access)[0]==401)
        st,pend_ack,_=req(issuer+'/device/poll',obj={'device_code':pending['device_code'],'code_verifier':pend_v,'requested_access':mode})
        check('device pairing completes even after a client is revoked',st==200 and pend_ack['access_grant']['client_id_digest']==account_wide_digest)
        with RawFullWs(pend_ack['device_token']) as w:
            pend_confirm=challenge_for(w,hello_for(pend_ack['device_id'],pend_ack['access_grant']))
            verified(w,pend_confirm,'device handshake succeeds independently of revoked OAuth client')
        assert req(issuer+'/device/revoke',obj={'device_id':pend_ack['device_id']},headers=full_headers)[0]==200
        cid=provider+'/client.json';count=len(cimd_hits)
        p,v=dynamic_params(provider+'/unlisted.json',redirect);st,b,h=prepare(p)
        check('named CIMD unknown document denied before network request',st==400 and len(cimd_hits)==count and 'Location' not in h)
        p,v=dynamic_params(provider+'/redirect-client.json',redirect);st,b,h=prepare(p)
        check('named CIMD never follows metadata redirect',st==400 and '/metadata-target' not in cimd_hits)
        ca_access,ca_refresh=dynamic_issue(cid,redirect)
        check('named CIMD plural public method accepted with old private-key preference',mcp(ca_access)[0]==200 and '/metadata-target' not in cimd_hits)
        check('named CIMD rejects unsupported confidential JWT assertion form',req(issuer+'/token',form={'grant_type':'refresh_token','client_id':cid,'resource':resource,'refresh_token':ca_refresh,'client_assertion':'synthetic','client_assertion_type':'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'})[0]==400)
        named_proc.terminate();named_proc.wait(timeout=5)
        check('named runtime cannot silently reuse registration DB when policies disabled',rejected(named_env,part=b'registered dynamic clients require'))
        named_proc=launch('server',[named_addr,str(named_db)],dynamic_env,'named HTTPS loopback candidate')
        check('named DCR and CIMD grants survive restart with exact registration policies',mcp(dyn2)[0]==200 and mcp(ca_access)[0]==200)
        check('pending full binding and WSS refusal survive real relay restart',full_ws()==403 and full_id in ids_for(dyn2) and full_id in ids_for(access))
        with RawFullWs(full_token,runtime_header) as w:
            ready=runtime_ready(w,runtime_hello(full_id,grant))
            runtime_pending(w,ready,'raw runtime remains pending after actual persisted relay restart')
        with RawFullWs(full_token) as w:
            restart_confirm=challenge_for(w,hello_for(full_id,grant))
            verified(w,restart_confirm,'durable exact grant can verify fresh dormant handshake after restart')
        check('owner revoke works for pending full device',req(issuer+'/device/revoke',obj={'device_id':full_id},headers=full_headers)[0]==200 and full_id not in ids_for(dyn2))
        st,b,h=dynamic_refresh(dynamic,rt2);new_dyn=b['access_token']
        check('named DCR persisted client refresh succeeds',st==200 and mcp(new_dyn)[0]==200)
        cimd_mode='unsupported'
        check('named CIMD policy change rejects new refresh and revokes existing affected grant',dynamic_refresh(cid,ca_refresh)[0]==400 and mcp(ca_access)[0]==401 and mcp(new_dyn)[0]==200)
        check('named DCR revoke works and leaves independent preexisting grant usable',req(issuer+'/revoke',form={'client_id':dynamic,'token':new_dyn})[0]==200 and mcp(new_dyn)[0]==401 and mcp(access)[0]==200)
        # Separate loopback backend port behind a transparent local TLS
        # forwarding fixture. No real Cloudflare or public interface used.
        from tcp_forwarder import TLSForwarder, verify_half_close
        verify_half_close()
        check('transparent proxy forwards response after request half-close',True)
        named_proc.terminate();named_proc.wait(timeout=5)
        backend_port=port();backend_addr=f'127.0.0.1:{backend_port}'
        check('different backend port still denied without explicit local proxy flag',rejected(dynamic_env,addr=backend_addr,part=b'matching listener port'))
        check('invalid local proxy flag rejected before startup',rejected({**dynamic_env,'AIC_NAMED_LOOPBACK_PROXY':'0'},addr=backend_addr,part=b'invalid named loopback proxy'))
        proxy_env={**dynamic_env,'AIC_NAMED_LOOPBACK_PROXY':'1'}
        check('proxy opt-in never permits nonloopback listener',rejected(proxy_env,addr=f'0.0.0.0:{backend_port}',part=b'loopback listener'))
        proxy=TLSForwarder(('127.0.0.1',named_port),('127.0.0.1',backend_port))
        proxy_thread=threading.Thread(target=proxy.serve_forever,daemon=True);proxy_thread.start()
        try:
            named_proc=launch('server',[backend_addr,str(named_db)],proxy_env,'named HTTPS loopback candidate')
            meta=req(issuer+'/.well-known/oauth-authorization-server')[1]
            check('proxy configuration advertises unchanged public issuer and resource, not backend port',meta['issuer']==issuer and meta['token_endpoint']==issuer+'/token' and req(issuer+'/.well-known/oauth-protected-resource/mcp')[1]['resource']==resource)
            before=proxy.accepted
            check('actual OAuth introspection works through proxy without proxying confidential backchannel',mcp(access)[0]==200 and proxy.accepted==before+1)
            backend=f'https://localhost:{backend_port}'
            check('backend Host mismatch cannot be replaced by untrusted forwarded header',req(backend+'/admin/session',headers={'X-Forwarded-Host':f'localhost:{named_port}','X-Forwarded-Proto':'https'})[0]==400)
            device=launch('agent',[issuer,str(named_files),'named-secure-agent','--state-dir',str(nstate),'--allow-remote-https'],{'AIC_TLS_CA':str(ca_cert)},'Device ready')
            req(resource,obj={'jsonrpc':'2.0','method':'notifications/initialized'},headers={'Authorization':'Bearer '+access,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
            st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'},id=8),lambda cid:call('get_tool_result',{'call_id':cid},id=9))
            check('proxy WSS reuses existing exact-origin device credential and actual MCP file read',st==200 and 'named secure fixture' in b['result']['content'][0]['text'])
            if os.environ.get('AIC_RUN_SDK_OAUTH')=='1':
                import asyncio
                from sdk_oauth import exercise
                st,b,h=req(issuer+'/signin/dashboard')
                target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
                flow=h['Set-Cookie'].split(';')[0];code=secrets.token_urlsafe(32);requests[code]=params
                st,b,h=callback(issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code}),flow);assert st==303
                sess=session_cookie(h);csrf=req(issuer+'/admin/session',headers={'Cookie':sess})[1]['csrf']
                asyncio.run(exercise(issuer,resource,'http://localhost:'+str(port())+'/callback',ca_cert,d['id'],sess,csrf,req,decide,mcp,check))
            device.terminate();device.wait(timeout=5)
            p={'device_id':d['id'],'request_id':str(__import__('uuid').uuid4())}
            check('named proxy rejects OAuth access token and browser cookie for device self-revoke',req(issuer+'/device/self-revoke',obj=p,headers={'Authorization':'Bearer '+access})[0]==401 and req(issuer+'/device/self-revoke',obj=p,headers={'Cookie':sess})[0]==401)
            r=subprocess.run([str(BIN/'agent'),'logout',issuer,str(named_files),'--state-dir',str(nstate),'--allow-remote-https'],env={**os.environ,'AIC_TLS_CA':str(ca_cert)},capture_output=True,timeout=10)
            check('named proxy actual confirmed device logout clears local credential',r.returncode==0 and not (nstate/'credential.json').exists())
            st,b,h=completed(call('read_file',{'deviceId':d['id'],'path':'proof.txt'},id=10),lambda cid:call('get_tool_result',{'call_id':cid},id=11))
            check('named MCP authorization stays valid but revoked device cannot be used',mcp(access)[0]==200 and st==200 and b['result'].get('isError') is True)
            # Synthetic fixture only: force an actual SQLite schema failure
            # after all ordinary protocol assertions. No product fallback.
            with sqlite3.connect(named_auth) as con:
                con.execute('DROP TABLE browser_sessions')
            check('storage failure denies an existing browser cookie',req(issuer+'/devices',headers={'Cookie':sess})[0]==401 and not req(issuer+'/admin/session',headers={'Cookie':sess})[1]['authenticated'])
            check('storage failure cannot claim logout succeeded',req(issuer+'/signin/logout',form={'csrf':csrf,'consent_id':''},headers={'Cookie':sess,'Origin':issuer})[0]==403)
            st,b,h=req(issuer+'/signin/dashboard')
            target=urllib.parse.urlparse(h['Location']);params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
            flow=h['Set-Cookie'].split(';')[0];code=secrets.token_urlsafe(32);requests[code]=params
            st,b,h=callback(issuer+'/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':code}),flow)
            check('storage failure denies signed login without issuing session cookie',st!=303 and not any(v.startswith('__Host-aic_oidc_session=') for v in (h.get_all('Set-Cookie') or [])))
        finally:
            proxy.shutdown();proxy.server_close()
            if proxy.failures: print('Named proxy socket failure types:',proxy.failures,flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=5)
        if browser_callback is not None:
            browser_callback.shutdown();browser_callback.server_close()
        httpd.shutdown();httpd.server_close()
