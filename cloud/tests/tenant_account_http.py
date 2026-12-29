"""Actual named HTTPS multi-account migration, email/Google and shared DCR proof.
All mail, OIDC signing credentials and files are synthetic and private."""
import base64,hashlib,http.server,json,os,pathlib,re,secrets,socket,ssl,subprocess,tempfile,threading,time,urllib.error,urllib.parse,urllib.request
from tls_fixture import ca,leaf

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
def pkce(s):return b64(hashlib.sha256(s.encode()).digest())
def check(label,cond):
    assert cond,label
    print('PASS',label,flush=True)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None
with tempfile.TemporaryDirectory(prefix='aic-tenant-http-') as td:
    td=pathlib.Path(td);td.chmod(0o700)
    key=td/'id-signing.pem'
    subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,capture_output=True)
    key.chmod(0o600)
    modulus=bytes.fromhex(subprocess.check_output(['openssl','rsa','-in',str(key),'-noout','-modulus'],stderr=subprocess.DEVNULL).decode().strip().split('=')[1])
    ca_cert,ca_key=ca(td)
    cert,tls_key=leaf(td,ca_cert,ca_key,'named-tenant','DNS:localhost')
    addr=f'127.0.0.1:{port()}';issuer='https://localhost:'+addr.split(':')[1];resource=issuer+'/mcp'
    redirect=f'http://127.0.0.1:{port()}/callback'
    anti_callbacks=['https://antigravity.google/oauth-callback','https://antigravity.google.com/oauth/callback']
    unrelated_callback='https://example.invalid/synthetic-callback'
    authdb=td/'oauth.sqlite';relaydb=td/'relay.sqlite';maildir=td/'synthetic-mail';maildir.mkdir(mode=0o700)
    old_subject='verified-legacy-google-A';linked_subject='verified-linked-google-B'
    email='synthetic-account@example.invalid';password='synthetic long password A1';new_password='synthetic replacement password B2'
    oidc_client='synthetic-oidc-tenant';oidc_secret=secrets.token_urlsafe(32);introspection=secrets.token_urlsafe(32)
    static_client='tenant-static-client';introspector='tenant-introspector'
    codes={}
    class Provider(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def send_json(self,value,status=200):
            body=json.dumps(value).encode()
            self.send_response(status);self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(body)
        def do_GET(self):
            if self.path=='/.well-known/openid-configuration':
                self.send_json({'issuer':provider,'authorization_endpoint':provider+'/auth','token_endpoint':provider+'/token','jwks_uri':provider+'/jwks','response_types_supported':['code'],'subject_types_supported':['public'],'id_token_signing_alg_values_supported':['RS256'],'token_endpoint_auth_methods_supported':['client_secret_basic'],'scopes_supported':['openid'],'code_challenge_methods_supported':['S256']})
            elif self.path=='/jwks':
                self.send_json({'keys':[{'kty':'RSA','kid':'fixture','use':'sig','alg':'RS256','n':b64(modulus),'e':'AQAB'}]})
            else:self.send_error(404)
        def do_POST(self):
            if self.path!='/token':self.send_error(404);return
            auth='Basic '+base64.b64encode((oidc_client+':'+oidc_secret).encode()).decode()
            if self.headers.get('Authorization')!=auth:self.send_json({'error':'invalid_client'},401);return
            p=urllib.parse.parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
            record=codes.pop(p.get('code',[''])[0],None)
            if not record or p.get('grant_type')!=['authorization_code'] or p.get('redirect_uri')!=[issuer+'/signin/callback'] or pkce(p.get('code_verifier',[''])[0])!=record[0]['code_challenge']:
                self.send_json({'error':'invalid_grant'},400);return
            params,subject=record
            now=int(time.time());access=secrets.token_urlsafe(32)
            # Both signed subjects intentionally claim identical verified email.
            # The application must never join them by email.
            claims={'iss':provider,'sub':subject,'aud':oidc_client,'iat':now,'exp':now+300,'nonce':params['nonce'],'at_hash':b64(hashlib.sha256(access.encode()).digest()[:16]),'email':email,'email_verified':True}
            jwt=b64(json.dumps({'alg':'RS256','typ':'JWT','kid':'fixture'}).encode())+'.'+b64(json.dumps(claims).encode())
            sig=subprocess.check_output(['openssl','dgst','-sha256','-sign',str(key)],input=jwt.encode())
            self.send_json({'access_token':access,'token_type':'Bearer','expires_in':300,'id_token':jwt+'.'+b64(sig)})
    httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Provider);provider=f'http://127.0.0.1:{httpd.server_port}'
    threading.Thread(target=httpd.serve_forever,daemon=True).start()
    context=ssl.create_default_context(cafile=str(ca_cert))
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),NoRedirect())
    def req(path,*,obj=None,form=None,headers=None):
        h=dict(headers or {})
        if form is not None:h['Content-Type']='application/x-www-form-urlencoded';data=urllib.parse.urlencode(form).encode()
        elif obj is not None:h['Content-Type']='application/json';data=json.dumps(obj).encode()
        else:data=None
        try:r=opener.open(urllib.request.Request(issuer+path,data=data,headers=h),timeout=15)
        except urllib.error.HTTPError as e:r=e
        with r:
            raw=r.read().decode()
            try:body=json.loads(raw) if raw else {}
            except ValueError:body={'raw':raw}
            return r.status,body,r.headers
    base={'AIC_NAMED_HTTPS_MODE':'fixture','AIC_NAMED_DCR':'1','AIC_NAMED_DCR_HTTPS_REDIRECTS':json.dumps(anti_callbacks+[unrelated_callback]),'AIC_AUTH_ISSUER':issuer,'AIC_AUTH_RESOURCE':resource,'AIC_AUTH_CLIENT_ID':static_client,'AIC_AUTH_REDIRECT':redirect,'AIC_AUTH_OWNER_SUBJECT':old_subject,'AIC_AUTH_INTROSPECTION_ID':introspector,'AIC_AUTH_INTROSPECTION_SECRET':introspection,'AIC_OIDC_ISSUER':provider,'AIC_OIDC_CLIENT_ID':oidc_client,'AIC_OIDC_CLIENT_SECRET':oidc_secret,'AIC_OIDC_OWNER_SUBJECT':old_subject,'AIC_OIDC_MOCK_LOOPBACK':'1','AIC_AUTH_DB':str(authdb),'AIC_OAUTH_RESOURCE':resource,'AIC_OAUTH_ISSUER':issuer,'AIC_OAUTH_INTROSPECTION_URL':issuer+'/introspect','AIC_OAUTH_CLIENT_ID':introspector,'AIC_OAUTH_CLIENT_SECRET':introspection,'AIC_OAUTH_OWNER_SUBJECT':old_subject,'AIC_TLS_CERT':str(cert),'AIC_TLS_KEY':str(tls_key),'AIC_TLS_CA':str(ca_cert)}
    tenant={**base,'AIC_TENANT_MODE':'1','AIC_ACCOUNT_REGISTRATION':'1','AIC_ACCOUNT_TEST_MAIL_DIR':str(maildir)}
    proc=None
    def launch(env):
        p=subprocess.Popen([str(BIN/'server'),addr,str(relaydb)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        marker=p.stdout.readline()
        assert 'named HTTPS loopback candidate' in marker,'named tenant startup failed'
        return p
    def stop(p):
        p.terminate();p.wait(timeout=8)
    def cookie(h,name):
        return next(v.split(';')[0] for v in h.get_all('Set-Cookie') if v.startswith(name+'='))
    def flow_finish(url,flow,subject,session=None):
        target=urllib.parse.urlparse(url)
        assert target.scheme+'://'+target.netloc+target.path==provider+'/auth'
        params={k:v[0] for k,v in urllib.parse.parse_qs(target.query).items()}
        nonce=secrets.token_urlsafe(32);codes[nonce]=(params,subject)
        path='/signin/callback?'+urllib.parse.urlencode({'state':params['state'],'code':nonce})
        return req(path,headers={'Cookie':flow+('; '+session if session else '')})
    def google(subject):
        st,_,h=req('/signin/dashboard');assert st==303
        return flow_finish(h['Location'],cookie(h,'__Secure-aic_oidc_flow'),subject)
    def session(cs):
        st,b,_=req('/admin/session',headers={'Cookie':cs});assert st==200
        return b
    def consent(cs,client,callback=redirect):
        verifier=secrets.token_urlsafe(32)
        params={'response_type':'code','client_id':client,'redirect_uri':callback,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':pkce(verifier)}
        st,b,_=req('/authorize?'+urllib.parse.urlencode(params),headers={'Cookie':cs,'Accept':'text/html'})
        assert st==200 and 'name="consent_id"' in b['raw']
        ident=re.search(r'name="consent_id" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',b['raw']).group(1)
        return ident,csrf,params,verifier
    def decide(cs,ident,csrf):
        return req('/authorize/browser-decision',form={'consent_id':ident,'csrf':csrf,'decision':'allow'},headers={'Cookie':cs,'Origin':issuer})
    def exchange(cs,client,pre=None):
        ident,csrf,params,v=pre or consent(cs,client)
        st,_,h=decide(cs,ident,csrf);assert st in (302,303)
        q=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)
        assert q['state']==[params['state']]
        st,b,_=req('/token',form={'grant_type':'authorization_code','client_id':client,'redirect_uri':params['redirect_uri'],'resource':resource,'code':q['code'][0],'code_verifier':v})
        assert st==200
        return b['access_token'],b['refresh_token']
    def introspect(token):
        basic=base64.b64encode((introspector+':'+introspection).encode()).decode()
        st,b,_=req('/introspect',form={'token':token,'token_type_hint':'access_token'},headers={'Authorization':'Basic '+basic})
        assert st==200
        return b
    def refresh(token,client):
        return req('/token',form={'grant_type':'refresh_token','client_id':client,'resource':resource,'refresh_token':token})
    def anti_registration(callbacks):
        status,body,_=req('/register',obj={'client_name':'Synthetic public web client','redirect_uris':callbacks,'token_endpoint_auth_method':'none'})
        assert status==201 and body['application_type']=='web' and body['token_endpoint_auth_method']=='none'
        return body['client_id']
    def anti_basic(client,secret=''):
        return {'Authorization':'Basic '+base64.b64encode((client+':'+secret).encode()).decode()}
    def anti_refresh(credential,client=None,audience=None,headers=None,scope=None):
        form={'grant_type':'refresh_token','refresh_token':credential}
        if client is not None:form['client_id']=client
        if audience is not None:form['resource']=audience
        if scope is not None:form['scope']=scope
        return req('/token',form=form,headers=headers)
    def anti_matrix(cs,csrf,strict_client,strict_refresh,backend):
        one=anti_registration(anti_callbacks+[unrelated_callback])
        two=anti_registration([anti_callbacks[1]])
        ordinary=anti_registration([unrelated_callback])
        def issue(client,callback):
            return exchange(cs,client,consent(cs,client,callback))
        # Exact official callback grants use normal PKCE code exchange and
        # remain public (no client secret). Test omitted resource only in refresh.
        at,rt=issue(one,anti_callbacks[0]); at2,rt2=issue(two,anti_callbacks[1])
        unrelated_at,unrelated_rt=issue(ordinary,unrelated_callback)
        mixed_at,mixed_rt=issue(one,unrelated_callback)
        check(backend+' strict native and unrelated web clients still require resource',anti_refresh(strict_refresh,strict_client)[0]==400 and anti_refresh(unrelated_rt,ordinary)[0]==400)
        check(backend+' unrelated redirect on otherwise eligible client is not compatible',anti_refresh(mixed_rt,one)[0]==400 and introspect(mixed_at)['active'])
        check(backend+' explicit empty or incorrect resource never inferred',anti_refresh(rt,one,'')[0]==400 and anti_refresh(rt,one,'https://foreign.invalid/mcp')[0]==400)
        duplicate=[('grant_type','refresh_token'),('refresh_token',rt),('client_id',one),('resource',resource),('resource',resource)]
        check(backend+' duplicate resource rejected',req('/token',form=duplicate)[0]==400)
        check(backend+' nonempty Basic password and malformed Basic rejected',anti_refresh(rt,one,headers=anti_basic(one,'secret'))[0]==400 and anti_refresh(rt,one,headers={'Authorization':'Basic !!!'})[0]==400)
        check(backend+' conflicting Basic and body IDs and wrong scope rejected',anti_refresh(rt,two,headers=anti_basic(one))[0]==400 and anti_refresh(rt,one,scope='mcp:admin')[0]==400)
        check(backend+' wrong client cannot redeem another active refresh',anti_refresh(rt,two,headers=anti_basic(two))[0]==400 and introspect(at)['active'])
        check(backend+' strict native Basic remains rejected',anti_refresh(strict_refresh,strict_client,resource,anti_basic(strict_client))[0]==400)
        # Code exchange must never inherit the refresh-only compatibility rule.
        ident,csrf_code,params,verifier=consent(cs,one,anti_callbacks[0])
        status,_,h=decide(cs,ident,csrf_code);assert status in (302,303)
        code=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['code'][0]
        form={'grant_type':'authorization_code','client_id':one,'redirect_uri':params['redirect_uri'],'code':code,'code_verifier':verifier}
        check(backend+' authorization code still requires explicit resource and rejects Basic',req('/token',form=form)[0]==400 and req('/token',form={**form,'resource':resource},headers=anti_basic(one))[0]==400)
        status,body,_=req('/token',form={**form,'resource':resource});assert status==200
        issued_at,issued_rt=body['access_token'],body['refresh_token']
        status,result,_=anti_refresh(rt,one)
        assert status==200, f'{backend} omitted-resource refresh rejected: HTTP {status} / {result.get("error","unknown")}'
        check(backend+' omitted-resource public refresh succeeds',introspect(result['access_token'])['aud']==resource)
        # Matching Basic form identifier is permitted; Basic-only exact ID is
        # allowed with empty password. Both continue rotation/replay defense.
        status,rotated,_=anti_refresh(result['refresh_token'],one,resource,anti_basic(one))
        check(backend+' exact Basic plus matching form ID refresh succeeds',status==200 and introspect(rotated['access_token'])['active'])
        status,second,_=anti_refresh(rt2,headers=anti_basic(two))
        check(backend+' Basic-only ID with omitted resource on second official callback works',status==200 and introspect(second['access_token'])['aud']==resource)
        check(backend+' replay of old exact compatible token revokes only its family',anti_refresh(rt,headers=anti_basic(one))[0]==400 and not introspect(rotated['access_token'])['active'] and introspect(second['access_token'])['active'] and anti_refresh(rotated['refresh_token'],one)[0]==400)
        check(backend+' unrelated and independent family remain active',introspect(unrelated_at)['active'] and introspect(mixed_at)['active'] and introspect(issued_at)['active'])
        # Revoke exact browser grant, then ensure compatibility cannot revive it.
        assert account('/account/clients/revoke',{'client_id':two},cs,csrf)[0]==200
        check(backend+' revoked compatible refresh never resurrected',anti_refresh(second['refresh_token'],headers=anti_basic(two))[0]==400 and not introspect(second['access_token'])['active'])
        assert account('/account/clients/revoke',{'client_id':one},cs,csrf)[0]==200
        assert account('/account/clients/revoke',{'client_id':ordinary},cs,csrf)[0]==200
        check(backend+' exact revocation preserves independent strict client',anti_refresh(issued_rt,one)[0]==400 and anti_refresh(unrelated_rt,ordinary,resource)[0]==400)
    def account(path,payload,cs=None,csrf=None,origin=issuer):
        headers={'Origin':origin}
        if cs:headers['Cookie']=cs
        if csrf:headers['X-AIC-CSRF']=csrf
        return req(path,obj=payload,headers=headers)
    def wait_mail(purpose,known):
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            for path in maildir.glob('*.json'):
                if path in known:continue
                try:record=json.loads(path.read_text())
                except (OSError,ValueError):continue
                if record.get('purpose')==purpose:
                    assert path.stat().st_mode&0o777==0o600 and record['email']==email
                    known.add(path);path.unlink()
                    return record['token']
            time.sleep(.05)
        raise AssertionError('synthetic transactional mail absent')
    def login(pw):
        st,b,h=account('/account/login',{'email':email,'password':pw});assert st==200 and b['authenticated']
        raw=cookie(h,'__Host-aic_account_session')
        header=next(v for v in h.get_all('Set-Cookie') if v.startswith('__Host-aic_account_session='))
        assert all(x in header for x in ('Max-Age=604800','Secure','HttpOnly','SameSite=Lax','Path=/'))
        return raw,b['csrf']
    def logout(cs):
        csrf=session(cs)['csrf']
        return req('/signin/logout',form={'consent_id':'','csrf':csrf},headers={'Origin':issuer,'Cookie':cs})
    try:
        proc=launch(base)
        st,_,h=google(old_subject);check('legacy signed Google owner creates existing browser session',st==303)
        A=cookie(h,'__Host-aic_oidc_session')
        st,b,_=req('/register',obj={'client_name':'shared synthetic DCR','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
        check('legacy DCR registration succeeds',st==201)
        shared=b['client_id']
        oldA,oldRefresh=exchange(A,shared)
        check('legacy introspection exact old subject',introspect(oldA)['sub']==old_subject)
        check('legacy account does not expose tenant client management routes',req('/account/clients',headers={'Cookie':A})[0]==404 and not session(A).get('authorized_clients',False))
        stop(proc);proc=launch(tenant)
        currentA=session(A)
        check('migrated prior browser session and old OAuth token stay valid',currentA['authenticated'] and introspect(oldA)['active'] and introspect(oldA)['sub']==old_subject and introspect(oldA)['account_id'])
        check('tenant account login/register readiness is explicit',currentA.get('email_login') is True and currentA.get('account_registration') is True and currentA.get('authorized_clients') is True)
        known=set()
        check('cross-origin registration denied',account('/account/register',{'email':email,'locale':'en'},origin='https://foreign.invalid')[0]==403)
        check('registration generic accepted',account('/account/register',{'email':email,'locale':'en'})[:2]==(202,{'accepted':True}))
        signup=wait_mail('signup',known)
        check('GET email verify does not consume capability',req('/account/verify')[0]==200)
        check('before explicit verification no local login',account('/account/login',{'email':email,'password':password})[0]==401)
        check('explicit verification sets password',account('/account/verify',{'token':signup,'password':password})[:2]==(200,{'completed':True}))
        check('signup link replay denied',account('/account/verify',{'token':signup,'password':password})[0]==400)
        B,bcsrf=login(password)
        check('email session is distinct from migrated Google owner',session(B)['authenticated'] and session(B).get('account_type')=='email')
        check('signed OIDC subject with same verified email cannot auto-link',google(linked_subject)[0]==401)
        check('simultaneous valid A and B cookies fail closed',not session(A+'; '+B)['authenticated'])
        check('authenticated email user cannot silently replace live user session',account('/account/login',{'email':email,'password':password},cs=A)[0]==409)
        pendingA=consent(A,shared)
        check('other account cannot approve bound OAuth consent with own CSRF',decide(B,pendingA[0],bcsrf)[0]==403)
        A2,A2refresh=exchange(A,shared,pendingA)
        Btoken,Brefresh=exchange(B,shared)
        ai,bi=introspect(A2),introspect(Btoken)
        check('same global DCR client uses distinct durable account grants',ai['client_id']==bi['client_id']==shared and ai['account_id']!=bi['account_id'] and ai['account_id']==introspect(oldA)['account_id'])
        # Optional separate relay isolation matrix owns actual WSS and tool
        # actions; account HTTP fixture passes only synthetic credentials.
        if os.environ.get('AIC_TENANT_RELAY_MATRIX')=='1' and not os.environ.get('AIC_TEST_PG_URL'):
            from tenant_relay_matrix import execute
            browser_check=None
            if os.environ.get('AIC_TENANT_BROWSER_MATRIX')=='1':
                from tenant_account_browser import check_live_devices
                browser_check=lambda:check_live_devices(issuer,A,email,password,check)
            execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,shared,check,browser_check=browser_check)
        def clients(cs):
            st,b,_=req('/account/clients',headers={'Cookie':cs})
            assert st==200 and set(b)=={'clients'}
            assert all(set(c)=={'client_id','client_name_unverified','active_redirect_uris','authorized_at','expires_at','grant_families'} and c['authorized_at'] is None for c in b['clients'])
            return {c['client_id']:c for c in b['clients']}
        def revoke_client(cs,csrf,client,origin=issuer):
            return account('/account/clients/revoke',{'client_id':client},cs=cs,csrf=csrf,origin=origin)
        st,b,_=req('/register',obj={'client_name':'B-only synthetic DCR','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
        assert st==201
        onlyB=b['client_id']
        onlyToken,onlyRefresh=exchange(B,onlyB)
        ac,bc=clients(A),clients(B)
        check('authorized client list is actual account grants only, unverified label and unknown time',set(ac)=={shared} and set(bc)=={shared,onlyB} and ac[shared]['client_name_unverified']=='shared synthetic DCR' and ac[shared]['active_redirect_uris']==[redirect])
        a_grant=ac[shared]['grant_families'][0]
        b_grant=bc[shared]['grant_families'][0]
        assert ac[shared]['expires_at']==max(g['expires_at'] for g in ac[shared]['grant_families'])
        def extend(cs,csrf,client,grant,days=7,origin=issuer):
            return account('/account/clients/extend',{'client_id':client,'family_id':grant['id'],'expected_expires_at':grant['expires_at'],'days':days},cs=cs,csrf=csrf,origin=origin)
        check('extension cannot change other account family or wrong csrf and origin',extend(B,bcsrf,shared,a_grant)[0]==409 and extend(A,'wrong',shared,a_grant)[0]==403 and extend(A,currentA['csrf'],shared,a_grant,origin='https://foreign.invalid')[0]==403)
        check('extension rejects unsupported period',extend(A,currentA['csrf'],shared,a_grant,8)[0]==400)
        status,extended,_=extend(A,currentA['csrf'],shared,a_grant)
        check('own exact active family extends seven days without another grant changing',introspect(A2)['exp']==ai['exp'] and status==200 and extended['expires_at']==a_grant['expires_at']+7*86400 and clients(B)[shared]['grant_families']==bc[shared]['grant_families'])
        check('stale family expiry cannot extend twice',extend(A,currentA['csrf'],shared,a_grant)[0]==409)
        extended_a={**a_grant,'expires_at':extended['expires_at']}
        check('client grant list requires verified browser, not OAuth bearer or ambiguous sessions',req('/account/clients')[0]==401 and req('/account/clients',headers={'Authorization':'Bearer '+A2})[0]==401 and req('/account/clients',headers={'Cookie':A+'; '+B})[0]==401)
        check('client revocation requires exact current browser origin and CSRF',revoke_client(B,bcsrf,shared,'https://foreign.invalid')[0]==403 and revoke_client(B,'bad',shared)[0]==403 and introspect(Btoken)['active'])
        foreign=revoke_client(A,currentA['csrf'],onlyB)
        unknown=revoke_client(A,currentA['csrf'],'unknown-client-id')
        check('foreign client grant revocation exact unknown and unaffected',foreign[:2]==unknown[:2]==(404,{'error':'client_authorization_not_found'}) and introspect(onlyToken)['active'])
        pendingB=consent(B,shared)
        issued=consent(B,shared)
        st,_,h=decide(B,issued[0],issued[1]);assert st in (302,303)
        code=urllib.parse.parse_qs(urllib.parse.urlparse(h['Location']).query)['code'][0]
        from concurrent.futures import ThreadPoolExecutor
        gate=threading.Barrier(2)
        def race(fn):
            gate.wait(timeout=10);return fn()
        with ThreadPoolExecutor(max_workers=2) as pool:
            extension=pool.submit(race,lambda:extend(B,bcsrf,shared,b_grant))
            revocation=pool.submit(race,lambda:revoke_client(B,bcsrf,shared))
            extension_result=extension.result(timeout=20)
            revocation_result=revocation.result(timeout=20)
        check('concurrent revoke and extension cannot resurrect family',extension_result[0] in (200,409) and revocation_result[:2]==(200,{'revoked':True}))
        check('same shared DCR other account and other client unaffected',introspect(oldA)['active'] and introspect(A2)['active'] and introspect(onlyToken)['active'] and shared in clients(A) and set(clients(B))=={onlyB})
        check('revoked access, refresh, pending consent and already issued code denied',not introspect(Btoken)['active'] and refresh(Brefresh,shared)[0]==400 and decide(B,pendingB[0],pendingB[1])[0] in (400,403) and req('/token',form={'grant_type':'authorization_code','client_id':shared,'redirect_uri':redirect,'resource':resource,'code':code,'code_verifier':issued[3]})[0]==400)
        check('revoked family cannot extend',extend(B,bcsrf,shared,b_grant)[0]==409)
        check('repeated revoke is generic absence',revoke_client(B,bcsrf,shared)[:2]==(404,{'error':'client_authorization_not_found'}))
        anti_matrix(A,currentA['csrf'],shared,A2refresh,'SQLite')
        expired_client=anti_registration([anti_callbacks[0]])
        expired_access,expired_refresh=exchange(A,expired_client,consent(A,expired_client,anti_callbacks[0]))
        stop(proc);proc=None
        # Deliberately age only the disposable synthetic grant, never alter
        # real credentials or the server clock. Test expiry after restore.
        import sqlite3
        with sqlite3.connect(authdb) as fixture_db:
            aged=fixture_db.execute("UPDATE auth_tokens SET expires=? WHERE client_id=?", (int(time.time())-10,expired_client))
            assert aged.rowcount==2
        pg_url=os.environ.get('AIC_TEST_PG_URL')
        if pg_url:
            pg={'AIC_DATABASE_BACKEND':'postgres','AIC_POSTGRES_URL':pg_url,'AIC_POSTGRES_TLS':'disable'}
            env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|pg
            migrated=subprocess.run([str(BIN/'server'),'migrate-sqlite-to-postgres',str(relaydb),str(authdb)],env=env,capture_output=True,text=True,timeout=60)
            assert migrated.returncode==0, migrated.stdout+migrated.stderr
            check('both populated SQLite databases migrate atomically with verified rows','Both PostgreSQL schemas committed and verified' in migrated.stdout)
            repeated=subprocess.run([str(BIN/'server'),'migrate-sqlite-to-postgres',str(relaydb),str(authdb)],env=env,capture_output=True,text=True,timeout=30)
            check('migration refuses existing PostgreSQL data without overwrite',repeated.returncode!=0 and 'target schema already exists' in repeated.stderr)
            tenant={**tenant,**pg}
        proc=launch(tenant)
        check('restart preserves own client revocation and independent grants',not introspect(Btoken)['active'] and set(clients(B))=={onlyB} and shared in clients(A) and introspect(A2)['active'])
        check('extended absolute expiry persisted after restart',extended_a in clients(A)[shared]['grant_families'])
        status,capped,_=extend(A,currentA['csrf'],shared,extended_a,90)
        check('90 day extension caps absolute lifetime relative to now',status==200 and capped['expires_at']>extended_a['expires_at'] and capped['expires_at']<=int(time.time())+90*86400)
        backend='PostgreSQL' if pg_url else 'reopened SQLite'
        check(backend+' expired compatible refresh rejected after durable restore',anti_refresh(expired_refresh,headers=anti_basic(expired_client))[0]==400 and not introspect(expired_access)['active'])
        anti_matrix(A,currentA['csrf'],shared,A2refresh,backend)
        Btoken,Brefresh=exchange(B,shared)
        check('explicit fresh consent reauthorizes only own account',shared in clients(B) and introspect(Btoken)['active'] and introspect(A2)['active'])
        if pg_url and os.environ.get('AIC_TENANT_RELAY_MATRIX')=='1':
            from tenant_relay_matrix import execute
            execute(req,issuer,resource,ca_cert,A,currentA['csrf'],B,bcsrf,A2,Btoken,shared,check)
            check('actual native agent WSS and MCP matrix succeeded on PostgreSQL',True)

        check('Google link requires exact Origin/CSRF and current password',account('/account/link/google',{'email':email,'password':password},cs=B,csrf='wrong')[0]==403 and account('/account/link/google',{'email':email,'password':'bad'},cs=B,csrf=bcsrf)[0]==401)
        st,b,h=account('/account/link/google',{'email':email,'password':password},cs=B,csrf=bcsrf)
        check('fresh verified local account can initiate explicit Google link',st==200)
        st,_,h=flow_finish(b['url'],cookie(h,'__Secure-aic_oidc_flow'),linked_subject,B)
        check('Google link succeeds without replacing browser account',st==303 and h['Location']=='/?linked=google' and session(B)['authenticated'])
        check('explicit link never merges existing Google owner',session(A)['authenticated'] and introspect(oldA)['account_id']==ai['account_id'])
        check('local signout invalidates only B browser credential',logout(B)[0]==204 and not session(B)['authenticated'] and session(A)['authenticated'])
        st,_,h=google(linked_subject);check('linked Google subject signs in same email account',st==303)
        linkedB=cookie(h,'__Host-aic_oidc_session')
        linkedToken,linkedRefresh=exchange(linkedB,shared)
        check('linked Google uses B account—not legacy owner',introspect(linkedToken)['account_id']==bi['account_id'])
        localB,_=login(password)
        check('password reset request generic accepted',account('/account/reset/request',{'email':email,'locale':'en'})[:2]==(202,{'accepted':True}))
        reset=wait_mail('reset',known)
        check('password reset GET is harmless',req('/account/reset')[0]==200 and session(localB)['authenticated'])
        check('explicit password reset committed',account('/account/reset',{'token':reset,'password':new_password})[:2]==(200,{'completed':True}))
        check('reset invalidates B local/Google sessions and same-account grants only',not session(localB)['authenticated'] and not session(linkedB)['authenticated'] and all(not introspect(t)['active'] for t in (Btoken,linkedToken,onlyToken)) and all(introspect(t)['active'] for t in (oldA,A2)) and session(A)['authenticated'])
        check('B refresh rejected after reset; A grant family survives',refresh(Brefresh,shared)[0]==400 and refresh(linkedRefresh,shared)[0]==400 and refresh(onlyRefresh,onlyB)[0]==400 and refresh(A2refresh,shared)[0]==200)
        check('reset old password denied and link replay denied',account('/account/login',{'email':email,'password':password})[0]==401 and account('/account/reset',{'token':reset,'password':new_password})[0]==400)
        Bnew,_=login(new_password)
        stop(proc);proc=launch(tenant)
        check('capped extension persists after another restart',any(g['id']==extended_a['id'] and g['expires_at']==capped['expires_at'] for g in clients(A)[shared]['grant_families']))
        check('restart preserves independent migrated and email sessions',session(A)['authenticated'] and session(Bnew)['authenticated'] and introspect(oldA)['active'])
        if os.environ.get('AIC_TENANT_BROWSER_MATRIX')=='1':
            from tenant_account_browser import execute as browser_execute
            browser_execute(req,issuer,resource,ca_cert,maildir,check)
        stop(proc);proc=None
        bad=subprocess.run([str(BIN/'server'),addr,str(relaydb)],env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|base,capture_output=True,timeout=12)
        check('migrated stores cannot silently reopen in legacy mode',bad.returncode!=0)
    finally:
        if proc is not None and proc.poll() is None:stop(proc)
        httpd.shutdown();httpd.server_close()
