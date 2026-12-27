"""Isolated DCR compatibility and client-bound durable OAuth grants."""
import base64,hashlib,json,os,pathlib,re,secrets,socket,sqlite3,subprocess,tempfile,time,urllib.error,urllib.parse,urllib.request,uuid

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
issuer=f'http://127.0.0.1:{port()}';relay=f'http://127.0.0.1:{port()}';resource=relay+'/mcp'
owner=secrets.token_urlsafe(32);admin=secrets.token_urlsafe(32);secret=secrets.token_urlsafe(32)
static_id='legacy-client';static_redirect=f'http://127.0.0.1:{port()}/callback'
a_redirect=f'http://127.0.0.1:{port()}/a';a_alt=f'http://127.0.0.1:{port()}/alternate';b_redirect=f'http://127.0.0.1:{port()}/b'
web_redirect='https://client.example.invalid/callback'
procs=[]
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kw):return None
http=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
def req(url,*,form=None,obj=None,headers=None):
    h=dict(headers or {})
    if form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
    elif obj is not None:h['Content-Type']='application/json';data=json.dumps(obj).encode()
    else:data=None
    try:r=http.open(urllib.request.Request(url,data=data,headers=h),timeout=10)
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
def register(**kw):
    return req(issuer+'/register',obj={'application_type':'native','redirect_uris':[a_redirect],'token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code'],'scope':'mcp:access',**kw})
def params(client,redirect):
    verifier=secrets.token_urlsafe(32);challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
    p={'response_type':'code','client_id':client,'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':challenge}
    return p,verifier
def prepare(p,html=False):
    return req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Accept':'text/html'} if html else {})
def decide(id,allow=True):
    return req(issuer+'/authorize/decision',obj={'consent_id':id,'allow':allow},headers={'Authorization':'Bearer '+owner})
def make_code(client,redirect):
    p,v=params(client,redirect);st,b,h=prepare(p);assert st==200,b
    st,b,h=decide(b['consent_id']);assert st in (302,303),(st,b)
    target=urllib.parse.urlparse(h['Location']);assert target.scheme+'://'+target.netloc+target.path==redirect
    q=urllib.parse.parse_qs(target.query)
    assert q['state']==[p['state']] and q['iss']==[issuer]
    return q['code'][0],v
def exchange(client,redirect,code,v):
    return req(issuer+'/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':redirect,'resource':resource,'code':code,'code_verifier':v})
def issue(client,redirect):
    c,v=make_code(client,redirect);st,b,_=exchange(client,redirect,c,v);assert st==200,b
    return b['access_token'],b['refresh_token']
def refresh(client,token):
    return req(issuer+'/token',form={'grant_type':'refresh_token','client_id':client,'resource':resource,'refresh_token':token})
def revoke(client,token):
    return req(issuer+'/revoke',form={'client_id':client,'token':token})
def inspect(token):
    basic='Basic '+base64.b64encode(('introspector:'+secret).encode()).decode()
    return req(issuer+'/introspect',form={'token':token},headers={'Authorization':basic})[1]
def mcp(token):
    return req(resource,obj={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'dcr-fixture','version':'1'}}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream'})[0]
with tempfile.TemporaryDirectory(prefix='aic-dcr-') as td:
    dbpath=pathlib.Path(td)/'issuer.db'
    # Synthetic schema from the pre-multi-client release proves migration
    # preserves previously issued credentials and hashes.
    legacy=secrets.token_urlsafe(32);legacy_refresh=secrets.token_urlsafe(32);family=str(uuid.uuid4())
    identity=hashlib.sha256(json.dumps([issuer,resource,static_id,static_redirect,'fixture-owner'],separators=(',',':')).encode()).digest()
    with sqlite3.connect(dbpath) as db:
        db.executescript('CREATE TABLE auth_identity(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL CHECK(length(identity)=32)); CREATE TABLE auth_tokens(kind INTEGER NOT NULL CHECK(kind BETWEEN 0 AND 2), hash BLOB PRIMARY KEY CHECK(length(hash)=32), family TEXT NOT NULL, expires INTEGER NOT NULL);')
        db.execute('INSERT INTO auth_identity VALUES(1,?)',(identity,))
        db.execute('INSERT INTO auth_tokens VALUES(0,?,?,?)',(hashlib.sha256(legacy.encode()).digest(),family,int(time.time())+300))
        db.execute('INSERT INTO auth_tokens VALUES(1,?,?,?)',(hashlib.sha256(legacy_refresh.encode()).digest(),family,int(time.time())+3600))
    dbpath.chmod(0o600)
    env={'AIC_AUTH_SERVER_LOCAL_PREVIEW':'1','AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':static_id,'AIC_AUTH_REDIRECT':static_redirect,'AIC_AUTH_OWNER_SUBJECT':'fixture-owner','AIC_AUTH_TEST_OWNER_TOKEN':owner,'AIC_AUTH_INTROSPECTION_ID':'introspector','AIC_AUTH_INTROSPECTION_SECRET':secret,'AIC_AUTH_DB':str(dbpath),'AIC_AUTH_DCR_LOCAL_PREVIEW':'1','AIC_AUTH_DCR_HTTPS_REDIRECTS':json.dumps([web_redirect])}
    try:
        proc=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        launch('server',[relay.removeprefix('http://')],{'AIC_TEST_OWNER_TOKEN':admin,'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':'introspector','AIC_OAUTH_CLIENT_SECRET':secret,'AIC_OAUTH_OWNER_SUBJECT':'fixture-owner','AIC_OAUTH_MOCK_LOOPBACK':'1'},'isolated preview')
        check('legacy database schema migrates without losing current access',inspect(legacy)['client_id']==static_id and mcp(legacy)==200)
        check('legacy refresh works after migration',refresh(static_id,legacy_refresh)[0]==200)
        st,b,h=req(issuer+'/.well-known/oauth-authorization-server')
        check('DCR endpoint and authorization issuer parameter advertised',st==200 and b['registration_endpoint']==issuer+'/register' and b['authorization_response_iss_parameter_supported'])
        st,b,h=register(client_name='Client A <img> {{CONTROLS}}',redirect_uris=[a_redirect,a_alt])
        assert st==201,b
        a=b['client_id']
        check('RFC7591 public registration returns distinct ID and exact redirects',a!=static_id and b['redirect_uris']==[a_redirect,a_alt] and b['token_endpoint_auth_method']=='none' and 'client_secret' not in b and h['Cache-Control']=='no-store')
        st,b,h=register(client_name='Client B',redirect_uris=[b_redirect]);assert st==201,b
        b_id=b['client_id'];check('two dynamic clients have independent IDs',b_id!=a and b_id!=static_id)
        for name,override in [
            ('external HTTP',{'redirect_uris':['http://example.invalid/cb']}),
            ('fragment',{'redirect_uris':[a_redirect+'#x']}),
            ('duplicate redirect',{'redirect_uris':[a_redirect,a_redirect]}),
            ('confidential',{'token_endpoint_auth_method':'client_secret_basic'}),
            ('implicit response',{'response_types':['token']}),
            ('expanded scope',{'scope':'mcp:admin'}),
            ('software statement',{'software_statement':'unsigned'}),
            ('unapproved HTTPS',{'application_type':'web','redirect_uris':['https://evil.example.invalid/cb']}),
        ]:
            check('reject invalid registration '+name,register(**override)[0]==400)
        st,b,h=register(application_type='web',redirect_uris=[web_redirect])
        check('explicit exact HTTPS allowlisted callback accepted',st==201 and b['redirect_uris']==[web_redirect])
        web_id=b['client_id']
        # Match the observed ChatGPT DCR authorization shape. Discard only the
        # optional locale hint, never weaken resource/client/redirect/PKCE.
        p,v=params(web_id,web_redirect)
        for label,changes in [
            ('malformed locale',{'ui_locales':'en-US\n<script>'}),
            ('oversized locale',{'ui_locales':'a'*257}),
            ('unrecognized parameter',{'ui_locales':'zh-CN','request_uri':'https://evil.example.invalid/request'}),
            ('wrong resource',{'ui_locales':'zh-CN','resource':resource+'/wrong'}),
            ('wrong callback',{'ui_locales':'zh-CN','redirect_uri':'https://evil.example.invalid/cb'}),
            ('plain PKCE',{'ui_locales':'zh-CN','code_challenge_method':'plain'}),
        ]:
            st,b,h=prepare({**p,**changes})
            check('locale compatibility rejects '+label,st==400 and 'Location' not in h)
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode({**p,'ui_locales':'zh-CN'})+'&ui_locales=en-US')
        check('duplicate locale rejected before stripping',st==400 and 'Location' not in h)
        st,b,h=prepare({**p,'ui_locales':'zh-CN en-US'})
        check('ChatGPT-style locale hint reaches explicit consent',st==200 and b['requires_owner_consent'] and b['client_id']==web_id)
        st,b,h=decide(b['consent_id'])
        q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        check('locale does not alter callback state or issuer',st in (302,303) and q['state']==[p['state']] and q['iss']==[issuer] and 'ui_locales' not in q)
        st,b,h=exchange(web_id,web_redirect,q['code'][0],v)
        check('locale-bearing DCR grant redeems with exact PKCE and audience',st==200 and inspect(b['access_token'])['aud']==resource and inspect(b['access_token'])['client_id']==web_id and mcp(b['access_token'])==200)
        p,v=params(a,b_redirect);st,b,h=prepare(p)
        check('registered client cannot request another client callback',st==400 and 'Location' not in h)
        p,v=params(a,a_alt);st,b,h=prepare(p,True);html=b['raw']
        check('consent shows exact unverified client label and redirect safely',st==200 and a_alt in html and a in html and '&lt;img&gt;' in html and '&#123;&#123;CONTROLS&#125;&#125;' in html and html.count('name="consent_id"')==1)
        consent=re.search(r'name="consent_id" value="([^"]+)"',html).group(1)
        st,b,h=decide(consent,False);q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        check('denied grant returns original state and RFC9207 issuer',st in (302,303) and q['state']==[p['state']] and q['iss']==[issuer] and q['error']==['access_denied'])
        c,v=make_code(a,a_alt)
        check('client B cannot redeem client A code at its own callback',exchange(b_id,b_redirect,c,v)[0]==400)
        st,b,h=register(client_name='Same callback client',redirect_uris=[a_alt]);assert st==201
        shared_id=b['client_id']
        c,v=make_code(a,a_alt)
        check('same callback client still cannot redeem another client code',exchange(shared_id,a_alt,c,v)[0]==400)
        check('foreign redemption does not consume rightful client grant',exchange(a,a_alt,c,v)[0]==200)
        a_access,a_refresh=issue(a,a_alt);b_access,b_refresh=issue(b_id,b_redirect)
        check('distinct clients get separately bound OAuth credentials',inspect(a_access)['client_id']==a and inspect(b_access)['client_id']==b_id and mcp(a_access)==200 and mcp(b_access)==200)
        check('other client cannot refresh current token',refresh(b_id,a_refresh)[0]==400 and inspect(a_access)['active'])
        check('other client cannot revoke access token',revoke(b_id,a_access)[0]==200 and inspect(a_access)['active'])
        st,b,h=refresh(a,a_refresh);assert st==200,b
        a2,r2=b['access_token'],b['refresh_token']
        check('foreign replay of rotated token cannot invalidate owner client',refresh(b_id,a_refresh)[0]==400 and inspect(a2)['active'])
        check('foreign revocation of current refresh cannot invalidate owner client',revoke(b_id,r2)[0]==200 and inspect(a2)['active'])
        proc.terminate();proc.wait(timeout=5)
        proc=launch('auth_server',[issuer.removeprefix('http://')],env,'local OAuth authorization preview')
        check('dynamic registrations and grant client binding survive restart',inspect(a2)['client_id']==a and inspect(b_access)['client_id']==b_id)
        check('foreign spent-token replay still cannot revoke after restart',refresh(b_id,a_refresh)[0]==400 and inspect(a2)['active'])
        check('legitimate replay invalidates only its own client family',refresh(a,a_refresh)[0]==400 and not inspect(a2)['active'] and inspect(b_access)['active'])
        st,b,h=refresh(b_id,b_refresh)
        check('other client refresh persists across issuer restart',st==200 and inspect(b['access_token'])['client_id']==b_id)
        new_b=b['access_token']
        check('own client revocation succeeds',revoke(b_id,new_b)[0]==200 and not inspect(new_b)['active'])
        # New authorization after restart uses durable registered callback.
        a3,r3=issue(a,a_alt)
        check('registered alternate URI works after restart',inspect(a3)['client_id']==a)
        with sqlite3.connect(dbpath) as db:
            rows=db.execute('SELECT client_id,redirect_uri FROM auth_tokens WHERE hash=?',(hashlib.sha256(a3.encode()).digest(),)).fetchall()
        check('durable credential metadata bound to exact registered callback',rows==[(a,a_alt)] and a3.encode() not in dbpath.read_bytes())
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate();p.wait(timeout=5)
