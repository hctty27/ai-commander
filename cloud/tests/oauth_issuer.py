"""Actual Rust issuer + relay + agent; all identities and files synthetic."""
from mcp_result import completed
import base64,hashlib,json,os,pathlib,re,secrets,socket,sqlite3,subprocess,tempfile,time,urllib.error,urllib.parse,urllib.request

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
def req(url,*,form=None,obj=None,auth=None,mcp=False,headers=None):
    h=dict(headers or {})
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
    check('issuer rejects foreign Host header',req(issuer+'/.well-known/oauth-authorization-server',headers={'Host':'untrusted.invalid'})[0]==400)
    check('registration preview is disabled by default',req(issuer+'/register',obj={'redirect_uris':[redirect]})[0]==404)
    check('CIMD support not advertised without explicit policy','client_id_metadata_document_supported' not in req(issuer+'/.well-known/oauth-authorization-server')[1])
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
    listed=mcp(access,'tools/list')[1]['result']['tools']
    check('actual issued access token lists 34 original tools',len(listed)==34)
    annotations={tool['name']:tool['annotations'] for tool in listed}
    read_only={'read_file','list_devices','who_am_i','read_multiple_files','list_directory','get_file_info','get_recent_tool_calls','get_usage_stats','get_config','list_searches','get_more_search_results','read_process_output','list_processes','list_sessions','list_remote_tool_calls','get_tool_result','ping'}
    destructive={'start_process','interact_with_process','write_file','write_pdf','edit_block','move_file','set_config_value','stop_search','force_terminate','kill_process','report_remote_support_outcome','shutdown'}
    open_world={'read_file','start_process','interact_with_process'}
    check('all tools explicitly declare honest ChatGPT annotations',len(annotations)==34 and all(a.get('readOnlyHint') is (name in read_only) and a.get('destructiveHint') is (name in destructive) and a.get('openWorldHint') is (name in open_world) for name,a in annotations.items()))
    check('actual device discovery and file read advertised read-only',annotations['list_devices']['readOnlyHint'] and annotations['read_file']['readOnlyHint'] and not annotations['list_devices']['openWorldHint'])
    check('command execution and writes remain approval sensitive',all(not annotations[name]['readOnlyHint'] and annotations[name]['destructiveHint'] for name in ('start_process','interact_with_process','write_file','write_pdf','shutdown')))
    with tempfile.TemporaryDirectory(prefix='aic-issuer-') as td:
        root=pathlib.Path(td)/'files';root.mkdir();(root/'fixture.txt').write_text('independent authorization fixture')
        agent=subprocess.Popen([str(BIN/'agent'),relay,str(root),'issuer-agent','--state-dir',str(pathlib.Path(td)/'private')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True);procs.append(agent)
        line=agent.stdout.readline();match=re.search(r'Pairing code: ([A-Z0-9]+)',line);assert match,line
        assert req(relay+'/device/approve',obj={'user_code':match.group(1)},auth='Bearer '+admin)[0]==200
        line=agent.stdout.readline();assert 'Device ready' in line,line
        d=next(d for d in req(relay+'/devices',auth='Bearer '+admin)[1] if d['device_name']=='issuer-agent')
        st,b,_=mcp(access,'tools/call',params={'name':'read_file','arguments':{'deviceId':d['id'],'path':'fixture.txt'}})
        st,b,_=completed((st,b,_),lambda cid:mcp(access,'tools/call',id=5,params={'name':'get_tool_result','arguments':{'call_id':cid}}))
        check('end-to-end issued token reads file through real paired Rust agent',st==200 and b['result']['content'][0]['text']=='[Reading 1 lines from start (total: 1 lines, 0 remaining)]\n\nindependent authorization fixture')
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
        # A browser request receives a real consent page, not JSON, and
        # must explicitly authenticate and submit the exact one-time request.
        p,v=request_params()
        st,b,h=req(issuer+'/authorize?'+urllib.parse.urlencode(p),headers={'Accept':'text/html'})
        html=b['raw'];browser_nonce=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',html).group(1)
        check('browser receives exact authorization details and no credential',st==200 and h['Content-Type'].startswith('text/html') and resource in html and redirect in html and client in html and owner not in html)
        check('consent HTML prevents embedding and caching',h['Cache-Control']=='no-store' and "frame-ancestors 'none'" in h['Content-Security-Policy'])
        check('consent page preserves same-origin form Origin and hides external referrer',h['Referrer-Policy']=='same-origin')
        check('metadata retains no-referrer policy',req(issuer+'/.well-known/oauth-authorization-server')[2]['Referrer-Policy']=='no-referrer')
        st,css,h=req(issuer+'/assets/consent.css')
        check('embedded consent stylesheet is served',st==200 and h['Content-Type'].startswith('text/css') and 'no-store' in h['Cache-Control'])
        browser_form={'consent_id':browser_nonce,'credential':owner,'decision':'allow'}
        check('browser consent rejects wrong origin',req(issuer+'/authorize/browser-decision',form=browser_form,headers={'Origin':'http://127.0.0.1:9'})[0]==403)
        check('browser consent rejects missing origin',req(issuer+'/authorize/browser-decision',form=browser_form)[0]==403)
        check('browser consent rejects opaque origin',req(issuer+'/authorize/browser-decision',form=browser_form,headers={'Origin':'null'})[0]==403)
        check('browser consent rejects wrong credential',req(issuer+'/authorize/browser-decision',form={**browser_form,'credential':'wrong'},headers={'Origin':issuer})[0]==401)
        st,b,h=req(issuer+'/authorize/browser-decision',form=browser_form,headers={'Origin':issuer})
        returned=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        check('explicit browser authorization redirects with correct state',st in (302,303) and returned['state']==[p['state']] and 'code' in returned)
        check('browser consent can only be used once',req(issuer+'/authorize/browser-decision',form=browser_form,headers={'Origin':issuer})[0]==400)
        st,b,_=exchange(returned['code'][0],v)
        check('browser-granted OAuth code is redeemable',st==200 and init(b['access_token'])[0]==200)
        # Move to a separate private SQLite-backed preview, preserve only issued
        # grants and used refresh digests across restart.
        auth_process.terminate();auth_process.wait(timeout=5)
        dbpath=pathlib.Path(td)/'oauth.db'
        persistent_env={**env,'AIC_AUTH_DB':str(dbpath)}
        bad_dir=pathlib.Path(td)/'not-private';bad_dir.mkdir(mode=0o755)
        bad=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**persistent_env,'AIC_AUTH_DB':str(bad_dir/'oauth.db')},capture_output=True,timeout=5)
        check('OAuth database rejects non-private directory',bad.returncode!=0 and b'private' in bad.stderr)
        auth_process=launch('auth_server',[issuer.removeprefix('http://')],persistent_env,'local OAuth authorization preview')
        check('OAuth database private mode',dbpath.stat().st_mode&0o777==0o600)
        competing=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**persistent_env},capture_output=True,timeout=5)
        check('database refuses concurrent issuer process',competing.returncode!=0 and b'already used' in competing.stderr)
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        a1,r1=b['access_token'],b['refresh_token']
        with sqlite3.connect(dbpath) as db:
            hashes={bytes(v[0]) for v in db.execute('select hash from auth_tokens')}
        check('persistent store contains hashed access and refresh only',hashlib.sha256(a1.encode()).digest() in hashes and hashlib.sha256(r1.encode()).digest() in hashes and a1.encode() not in dbpath.read_bytes() and r1.encode() not in dbpath.read_bytes())
        p,v=request_params();unused_code=make_code(p)['code'][0]
        auth_process.terminate();auth_process.wait(timeout=5)
        changed=subprocess.run([str(BIN/'auth_server'),issuer.removeprefix('http://')],env={**os.environ,**persistent_env,'AIC_AUTH_OWNER_SUBJECT':'other-owner'},capture_output=True,timeout=5)
        check('database bound to exact configured owner and resource identity',changed.returncode!=0 and b'different issuer' in changed.stderr)
        auth_process=launch('auth_server',[issuer.removeprefix('http://')],persistent_env,'local OAuth authorization preview')
        check('valid access persists across issuer restart',init(a1)[0]==200)
        check('unredeemed authorization code invalidated on restart',exchange(unused_code,v)[0]==400)
        st,b,_=refresh(r1);check('refresh works after restart',st==200)
        a2,r2=b['access_token'],b['refresh_token']
        auth_process.terminate();auth_process.wait(timeout=5)
        auth_process=launch('auth_server',[issuer.removeprefix('http://')],persistent_env,'local OAuth authorization preview')
        check('rotation survives restart',init(a1)[0]==401 and init(a2)[0]==200)
        check('spent refresh replay survives restart',refresh(r1)[0]==400 and init(a2)[0]==401 and refresh(r2)[0]==400)
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        a3,r3=b['access_token'],b['refresh_token']
        assert req(issuer+'/revoke',form={'client_id':client,'token':a3})[0]==200
        auth_process.terminate();auth_process.wait(timeout=5)
        auth_process=launch('auth_server',[issuer.removeprefix('http://')],persistent_env,'local OAuth authorization preview')
        # The issuer may restart while the relay still holds a closed HTTP
        # connection. Fail-closed 503 is acceptable only as a transient network
        # denial; prove persistent storage independently and require exact 401
        # once the connection recovers. Never retry a token mutation.
        st,detail,_=inspect(a3)
        assert st==200 and detail.get('active') is False,(st,detail)
        st=init(a3)[0]
        for _ in range(10):
            if st!=503:break
            time.sleep(.05);st=init(a3)[0]
        refresh_status=refresh(r3)[0]
        check('explicit family revocation survives restart',st==401 and refresh_status==400)
        # Synthetic storage-error injection; must not acknowledge uncommitted
        # rotation and must deny even previously valid tokens while unhealthy.
        p,v=request_params();code=make_code(p)['code'][0];st,b,_=exchange(code,v);assert st==200
        a4,r4=b['access_token'],b['refresh_token']
        with sqlite3.connect(dbpath) as db:db.execute("CREATE TRIGGER test_failure BEFORE INSERT ON auth_tokens BEGIN SELECT RAISE(ABORT,'synthetic write failure'); END")
        check('failed persistence cannot acknowledge token rotation',refresh(r4)[0]==503)
        check('storage failure causes issuer and relay to fail closed',inspect(a4)[0]==503 and init(a4)[0]==503)
        agent.terminate();agent.wait(timeout=5)
finally:
    for p in reversed(procs):
        if p.poll() is None:p.terminate();p.wait(timeout=5)
