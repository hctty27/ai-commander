"""Actual user-visible client authorization and individual revoke (synthetic accounts only).
Invoked from tenant_account_browser's independent fresh email account contexts.
No live provider, native device mutation, or real network beyond disposable named TLS.
"""
import base64, hashlib, re, secrets, socket, urllib.parse
from playwright.sync_api import expect

def b64(x):return base64.urlsafe_b64encode(x).decode().rstrip('=')
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def register(req,name):
    redirect=f'http://127.0.0.1:{port()}/callback'
    status,body,_=req('/register',obj={'client_name':name,'redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
    assert status==201 and isinstance(body.get('client_id'),str) and body['client_id'],'synthetic DCR registration failed'
    return body['client_id'],redirect
def authorize(page,req,issuer,resource,client):
    ident,redirect=client
    verifier=secrets.token_urlsafe(32);state=secrets.token_urlsafe(24)
    params={'response_type':'code','client_id':ident,'redirect_uri':redirect,'scope':'mcp:access','state':state,'resource':resource,'code_challenge_method':'S256','code_challenge':b64(hashlib.sha256(verifier.encode()).digest())}
    received={}
    pattern=re.compile(re.escape(redirect)+r'\?.*')
    def callback(route):
        # Exact synthetic loopback callback: do not connect to any external host.
        u=urllib.parse.urlparse(route.request.url)
        assert u.scheme+'://'+u.netloc+u.path==redirect
        value=urllib.parse.parse_qs(u.query)
        assert value.get('state')==[state] and len(value.get('code',[]))==1
        received['code']=value['code'][0]
        route.fulfill(content_type='text/html',body='<p id="synthetic-callback">Synthetic callback complete</p>')
    page.route(pattern,callback)
    try:
        page.goto(issuer+'/authorize?'+urllib.parse.urlencode(params))
        allow=page.locator('form[action="/authorize/browser-decision"] button[value="allow"]')
        expect(allow).to_be_visible()
        # This explicitly approves a synthetic test grant, not a real MCP client.
        (allow.tap() if page.viewport_size['width']<400 else allow.click())
        expect(page.locator('#synthetic-callback')).to_be_visible()
        assert received.get('code'),'synthetic OAuth code missing'
    finally:page.unroute(pattern,callback)
    status,body,_=req('/token',form={'grant_type':'authorization_code','client_id':ident,'redirect_uri':redirect,'resource':resource,'code':received['code'],'code_verifier':verifier})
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
    shared=register(req,shared_name);own=register(req,own_name)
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
