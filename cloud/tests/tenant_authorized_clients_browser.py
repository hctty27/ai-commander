"""Actual user-visible client authorization and individual revoke (synthetic accounts only).
Invoked from tenant_account_browser's independent fresh email account contexts.
No live provider, native device mutation, or real network beyond disposable named TLS.
"""
import base64, hashlib, http.server, re, secrets, threading, urllib.parse
from contextlib import contextmanager
from playwright.sync_api import expect

def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
@contextmanager
def callback_listener():
    """Real ephemeral loopback HTTP endpoint. Browser redirects may bypass route mocks."""
    received={}
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def do_GET(self):
            parsed=urllib.parse.urlparse(self.path)
            values=urllib.parse.parse_qs(parsed.query)
            states=values.get('state',[]);codes=values.get('code',[])
            valid=parsed.path=='/callback' and len(states)==1 and len(codes)==1 and states[0]==received.get('expected') and bool(codes[0])
            if valid:received['code']=codes[0]
            body=b'<p id="synthetic-callback">Synthetic callback complete</p>' if valid else b'<p>Synthetic callback rejected</p>'
            self.send_response(200 if valid else 400)
            self.send_header('Content-Type','text/html')
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(body)))
            self.end_headers();self.wfile.write(body)
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler) as server:
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:yield 'http://127.0.0.1:'+str(server.server_port)+'/callback',received
        finally:server.shutdown();thread.join(timeout=5)
def register(req,name,listener):
    redirect,received=listener
    status,body,_=req('/register',obj={'client_name':name,'redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
    assert status==201 and isinstance(body.get('client_id'),str) and body['client_id'],'synthetic DCR registration failed'
    return body['client_id'],redirect,received
def authorize(page,req,issuer,resource,client):
    ident,redirect,received=client
    verifier=secrets.token_urlsafe(32);state=secrets.token_urlsafe(24)
    params={'response_type':'code','client_id':ident,'redirect_uri':redirect,'scope':'mcp:access','state':state,'resource':resource,'code_challenge_method':'S256','code_challenge':b64(hashlib.sha256(verifier.encode()).digest())}
    received.clear();received['expected']=state
    pattern=re.compile(re.escape(redirect)+r'\?.*')
    def callback(route):
        # Permit only exact disposable loopback listener, not arbitrary external hosts.
        u=urllib.parse.urlparse(route.request.url)
        assert u.scheme+'://'+u.netloc+u.path==redirect
        route.continue_()
    decision_url=issuer+'/authorize/browser-decision'
    actual_posts=[]; responses=[]
    def form_post(route):
        q=route.request
        headers=q.all_headers()
        form=urllib.parse.parse_qs(q.post_data or '',keep_blank_values=True)
        assert q.url==decision_url and q.method=='POST','actual consent form method/path'
        assert headers.get('origin')==issuer,'actual consent form same origin'
        assert headers.get('content-type','').startswith('application/x-www-form-urlencoded'),'actual consent encoding'
        assert set(form)=={'consent_id','csrf','decision'} and all(len(v)==1 and bool(v[0]) for v in form.values()) and form['decision']==['allow'],'actual consent form exact fields'
        actual_posts.append(True)
        route.continue_()
    def observe_response(response):
        if response.url==decision_url and response.request.method=='POST':
            # Some WebKit navigation redirects do not emit this intermediate event.
            responses.append((response.status,response.headers.get('location','')))
    page.route(pattern,callback)
    page.route(decision_url,form_post)
    page.on('response',observe_response)
    try:
        page.goto(issuer+'/authorize?'+urllib.parse.urlencode(params))
        allow=page.locator('form[action="/authorize/browser-decision"] button[value="allow"]')
        expect(allow).to_be_visible()
        (allow.tap() if page.viewport_size['width']<400 else allow.click())
        try:expect(page.locator('#synthetic-callback')).to_be_visible(timeout=15000)
        except AssertionError:
            # No tokens, states, cookies, query values or raw body in diagnostics.
            print('CALLBACK DIAGNOSTIC',len(actual_posts),[status for status,_ in responses],urllib.parse.urlparse(page.url).path,flush=True)
            raise
        assert actual_posts==[True],'actual explicit consent HTTP POST must occur exactly once'
        for status,location in responses:
            assert status in (302,303),'actual consent approval did not redirect'
            u=urllib.parse.urlparse(location)
            assert u.scheme+'://'+u.netloc+u.path==redirect,'actual consent redirected to unexpected callback'
            assert urllib.parse.parse_qs(u.query).get('state')==[state],'actual consent callback state mismatch'
        assert received.get('code'),'synthetic OAuth code missing'
    finally:
        page.remove_listener('response',observe_response)
        page.unroute(decision_url,form_post)
        page.unroute(pattern,callback)
    status,body,_=req('/token',form={'grant_type':'authorization_code','client_id':ident,'redirect_uri':redirect,'resource':resource,'code':received['code'],'code_verifier':verifier})
    received.clear()
    assert status==200 and isinstance(body.get('access_token'),str) and isinstance(body.get('refresh_token'),str),'synthetic OAuth exchange failed'
    page.goto(issuer+'/')
    expect(page.locator('#app')).to_be_visible()
    return body['refresh_token']
def expected_names(page,names):
    card=page.locator('#authorized-clients')
    expect(card).to_be_visible()
    expect(card.locator('.client-row')).to_have_count(len(names))
    assert sorted(card.locator('.client-name').all_text_contents())==sorted(names)
    assert card.locator('.client-authorized-time').count()==0,'legacy authorization time invented'
    return card
def execute(req,issuer,resource,pa,pb,locale_a,locale_b,check):
    """A/B below are fresh synthetic email contexts, not the native matrix owners."""
    shared_name='Synthetic shared client'
    own_name='Synthetic first-account-only client'
    with callback_listener() as shared_listener, callback_listener() as own_listener:
        shared=register(req,shared_name,shared_listener);own=register(req,own_name,own_listener)
        first_shared=authorize(pa,req,issuer,resource,shared)
        first_own=authorize(pa,req,issuer,resource,own)
        second_shared=authorize(pb,req,issuer,resource,shared)
    ca=expected_names(pa,[shared_name,own_name]);cb=expected_names(pb,[shared_name])
    assert own_name not in cb.inner_text()
    row=ca.locator('.client-row').filter(has_text=shared_name)
    assert row.count()==1
    row.locator('summary').tap() if pa.viewport_size['width']<400 else row.locator('summary').click()
    expect(row.locator('.client-id').first).to_have_text(shared[0])
    expect(row.locator('.client-id').nth(1)).to_have_text(shared[1])
    assert row.locator('a').count()==0
    check('actual browser account-specific grant list, declared names and exact callback identity',True)
    row.locator('.client-revoke').click()
    modal=pa.get_by_role('alertdialog');expect(modal).to_be_visible()
    assert shared_name in modal.inner_text()
    pa.locator('#client-action-cancel').click();expect(modal).to_be_hidden()
    expected_names(pa,[shared_name,own_name])
    row.locator('.client-revoke').click()
    with pa.expect_response(lambda r:r.url==issuer+'/account/clients/revoke' and r.request.method=='POST') as response:
        pa.locator('#client-action-confirm').click()
    result=response.value
    assert result.status==200 and result.json()=={'revoked':True}
    assert result.request.post_data_json=={'client_id':shared[0]}
    expect(modal).to_be_hidden()
    expected_names(pa,[own_name])
    pb.reload();expected_names(pb,[shared_name])
    def refresh(client,credential):
        return req('/token',form={'grant_type':'refresh_token','client_id':client[0],'resource':resource,'refresh_token':credential})[0]
    assert refresh(shared,first_shared)==400
    assert refresh(own,first_own)==200
    assert refresh(shared,second_shared)==200
    check('actual individual browser revoke invalidates only own client refresh; other own and other account grants survive',True)
