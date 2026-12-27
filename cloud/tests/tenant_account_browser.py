"""Actual browser/account integration against the disposable named TLS tenant server.

No external provider, mail service, production endpoint or real account is used.
The HTTP fixture owns the server and private mailbox; the native matrix owns devices.
"""
import base64, hashlib, json, os, pathlib, secrets, socket, time, urllib.parse
from playwright.sync_api import sync_playwright, expect

PASSWORD='synthetic browser password one'
NEW_PASSWORD='synthetic browser replacement password two'
SESSION_NAME='__Host-aic_account_session'
def b64(data):return base64.urlsafe_b64encode(data).decode().rstrip('=')
def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def text(locale,en,zh):return zh if locale=='zh-CN' else en
def setup_context(browser,issuer,locale,width):
    assert issuer.startswith('https://localhost:') and urllib.parse.urlparse(issuer).path==''
    context=browser.new_context(ignore_https_errors=True,locale=locale,color_scheme='dark' if locale=='zh-CN' else 'light',
        viewport={'width':width,'height':844 if width<400 else 960},is_mobile=width<400,has_touch=width<400)
    page=context.new_page();errors=[]
    def guard(route):
        if route.request.url.startswith(issuer+'/'):route.continue_()
        else:
            errors.append('unexpected non-fixture request')
            route.abort()
    page.route('**/*',guard)
    page.on('pageerror',lambda _:errors.append('dashboard runtime error'))
    page.on('dialog',lambda d:(errors.append('browser-native dialog'),d.dismiss()))
    return context,page,errors
def accept(page,locator,width):
    return locator.tap() if width<400 else locator.click()
def title(page,locale,en,zh):
    expect(page.locator('#email-auth-title')).to_have_text(text(locale,en,zh))
def actual_login(context,page,email,password,locale,width):
    expect(page.locator('.email-auth')).to_be_visible()
    page.locator('#account-email').fill(email);page.locator('#account-password').fill(password)
    accept(page,page.locator('.email-submit'),width)
    expect(page.locator('#app')).to_be_visible(timeout=20000)
    expect(page.locator('.account-provider')).to_have_text(text(locale,'Email account','邮箱账户'))
    # The real current API exposes authenticated account type, not verified email address.
    assert page.locator('#verified-account-email').count()==0
    cookies=[cookie for cookie in context.cookies() if cookie['name']==SESSION_NAME]
    assert len(cookies)==1,'exactly one browser account cookie expected'
    cookie=cookies[0]
    assert cookie['httpOnly'] and cookie['secure'] and cookie['sameSite']=='Lax' and cookie['path']=='/'
    assert 604700<=cookie['expires']-time.time()<=604900,'account expiry differs from seven days'
    assert page.evaluate("Object.keys(localStorage).every(k=>['ai-commander.dashboard.locale','ai-commander.dashboard.theme'].includes(k))&&sessionStorage.length===0")
def actual_logout(context,page,width):
    with page.expect_response(lambda r:r.url.endswith('/signin/logout') and r.request.method=='POST') as response:
        accept(page,page.locator('#signout'),width)
    assert response.value.status==204,'logout response not 204'
    expect(page.locator('#app')).to_be_hidden();expect(page.locator('.email-auth')).to_be_visible()
    assert not any(cookie['name']==SESSION_NAME for cookie in context.cookies())
    assert page.locator('.account-panel').count()==0 and page.locator('.row').count()==0
def wait_mail(maildir,email,purpose):
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        for path in pathlib.Path(maildir).glob('*.json'):
            try:record=json.loads(path.read_text())
            except (OSError,ValueError):continue
            if record.get('email')!=email or record.get('purpose')!=purpose:continue
            assert path.stat().st_mode&0o777==0o600,'synthetic mailbox permission'
            token=record.get('token')
            assert isinstance(token,str) and len(token)==43 and b64(base64.urlsafe_b64decode(token+'='))==token,'synthetic token malformed'
            path.unlink()
            return token
        time.sleep(.05)
    raise AssertionError('expected synthetic mail was not delivered')
def complete_link(page,issuer,locale,width,kind,token,password):
    path='/account/'+kind
    page.goto(issuer+path+'#token='+token)
    title(page,locale,'Create your password' if kind=='verify' else 'Reset your password','设置密码' if kind=='verify' else '重置密码')
    assert page.url==issuer+path and page.evaluate('location.hash')=='','capability remains in URL'
    expect(page.locator('#app')).to_be_hidden()
    page.locator('#account-password').fill(password)
    page.locator('#account-confirm-password').fill(password)
    with page.expect_response(lambda r:r.url==issuer+path and r.request.method=='POST') as result:
        accept(page,page.locator('.email-submit'),width)
    assert result.value.status==200 and result.value.json()=={'completed':True}
    title(page,locale,'Account created' if kind=='verify' else 'Your password has been reset','账户已创建' if kind=='verify' else '密码已重置')
    assert page.locator('#account-password').count()==0
    accept(page,page.locator('.email-submit'),width)
    title(page,locale,'Sign in with email','使用邮箱登录')
    assert page.url==issuer+'/'
def register(context,page,issuer,maildir,email,locale,width):
    page.goto(issuer+'/')
    title(page,locale,'Sign in with email','使用邮箱登录')
    expect(page.locator('#oidc-link')).to_be_visible()
    accept(page,page.get_by_role('button',name=text(locale,'Create an account','创建账户')),width)
    title(page,locale,'Create an account','创建账户')
    assert page.locator('#account-password').count()==0
    page.locator('#account-email').fill(email)
    with page.expect_response(lambda r:r.url==issuer+'/account/register' and r.request.method=='POST') as result:
        accept(page,page.locator('.email-submit'),width)
    assert result.value.status==202 and result.value.json()=={'accepted':True}
    title(page,locale,'Check your email','查看邮件')
    assert email not in page.locator('.email-auth').inner_text()
    token=wait_mail(maildir,email,'signup')
    complete_link(page,issuer,locale,width,'verify',token,PASSWORD)
    actual_login(context,page,email,PASSWORD,locale,width)
def reset(context,page,issuer,maildir,email,locale,width):
    actual_logout(context,page,width)
    accept(page,page.get_by_role('button',name=text(locale,'Forgot password?','忘记密码？')),width)
    page.locator('#account-email').fill(email)
    with page.expect_response(lambda r:r.url==issuer+'/account/reset/request' and r.request.method=='POST') as result:
        accept(page,page.locator('.email-submit'),width)
    assert result.value.status==202 and result.value.json()=={'accepted':True}
    title(page,locale,'Check your email','查看邮件')
    token=wait_mail(maildir,email,'reset')
    complete_link(page,issuer,locale,width,'reset',token,NEW_PASSWORD)
    page.locator('#account-email').fill(email);page.locator('#account-password').fill(PASSWORD)
    with page.expect_response(lambda r:r.url==issuer+'/account/login' and r.request.method=='POST') as failed:
        accept(page,page.locator('.email-submit'),width)
    assert failed.value.status==401
    expect(page.locator('#message')).to_have_text(text(locale,'Email or password is incorrect.','邮箱或密码不正确。'))
    expect(page.locator('#account-password')).to_have_value('')
    actual_login(context,page,email,NEW_PASSWORD,locale,width)
def consent_flow(browser,req,issuer,resource,email,locale,check):
    redirect=f'http://127.0.0.1:{port()}/callback'
    st,body,_=req('/register',obj={'client_name':'synthetic browser consent','redirect_uris':[redirect],'application_type':'native','token_endpoint_auth_method':'none','grant_types':['authorization_code','refresh_token'],'response_types':['code']})
    assert st==201
    verifier=secrets.token_urlsafe(32)
    params={'response_type':'code','client_id':body['client_id'],'redirect_uri':redirect,'scope':'mcp:access','state':secrets.token_urlsafe(24),'resource':resource,'code_challenge_method':'S256','code_challenge':b64(hashlib.sha256(verifier.encode()).digest())}
    context,page,errors=setup_context(browser,issuer,locale,390)
    try:
        page.goto(issuer+'/authorize?'+urllib.parse.urlencode(params))
        email_link=page.locator('a[href^="/account/login?consent_id="]')
        expect(email_link).to_be_visible()
        href=email_link.get_attribute('href')
        opaque=urllib.parse.parse_qs(urllib.parse.urlparse(href).query)['consent_id'][0]
        assert len(opaque)==43
        email_link.tap()
        title(page,locale,'Sign in with email','使用邮箱登录')
        assert page.locator('#oidc-link').get_attribute('href')=='/signin/start?consent_id='+opaque
        page.locator('#account-email').fill(email);page.locator('#account-password').fill(NEW_PASSWORD)
        page.locator('.email-submit').tap()
        # Actual server resumes consent; no authorization has been made.
        expect(page.locator('form[action="/authorize/browser-decision"] button[value="allow"]')).to_be_visible(timeout=20000)
        assert page.url==issuer+'/authorize/resume?consent_id='+opaque
        assert not errors
        check('actual browser email login resumes exact pending consent, no auto approval',True)
    finally:context.close()
def execute(req,issuer,resource,ca_cert,maildir,check):
    """Independent of WSS/native matrix, after actual account service is ready."""
    assert pathlib.Path(ca_cert).exists() and pathlib.Path(maildir).stat().st_mode&0o777==0o700
    with sync_playwright() as p:
        engines=[os.environ['AIC_TENANT_BROWSER_ENGINE']] if os.environ.get('AIC_TENANT_BROWSER_ENGINE') in ('chromium','webkit') else ['chromium','webkit']
        for engine in engines:
            browser=getattr(p,engine).launch()
            locale_a='zh-CN' if engine=='chromium' else 'en'
            locale_b='en' if engine=='chromium' else 'zh-CN'
            ca,pa,ea=setup_context(browser,issuer,locale_a,390)
            cb,pb,eb=setup_context(browser,issuer,locale_b,1440)
            a=f'fixture-browser-{engine}-a@example.invalid'
            b=f'fixture-browser-{engine}-b@example.invalid'
            try:
                register(ca,pa,issuer,maildir,a,locale_a,390)
                register(cb,pb,issuer,maildir,b,locale_b,1440)
                # Both are independent, real server sessions; no global owner data.
                expect(pa.locator('.row')).to_have_count(0);expect(pb.locator('.row')).to_have_count(0)
                check('actual '+engine+' two independent verified email accounts, cookies and empty owner views',not ea and not eb)
                if os.environ.get('AIC_TENANT_CLIENT_BROWSER_MATRIX')=='1':
                    from tenant_authorized_clients_browser import execute as client_execute
                    client_execute(req,issuer,resource,pa,pb,locale_a,locale_b,check)
                link=pa.get_by_role('button',name=text(locale_a,'Link Google account','绑定 Google 账户'))
                link.tap();pa.locator('#account-link-email').fill(a);pa.locator('#account-link-password').fill('wrong-password')
                with pa.expect_response(lambda r:r.url==issuer+'/account/link/google' and r.request.method=='POST') as refused:
                    pa.get_by_role('button',name=text(locale_a,'Continue to Google','继续前往 Google')).tap()
                assert refused.value.status==401
                expect(pa.locator('#message')).to_have_text(text(locale_a,'Email or password is incorrect.','邮箱或密码不正确。'))
                pa.locator('.account-link-form button[type=button]').tap()
                check('actual '+engine+' Google link requires current password, no provider navigation',not ea)
                ca2,pa2,ea2=setup_context(browser,issuer,locale_a,390)
                try:
                    pa2.goto(issuer+'/');actual_login(ca2,pa2,a,PASSWORD,locale_a,390)
                    reset(ca,pa,issuer,maildir,a,locale_a,390)
                    pa2.reload();expect(pa2.locator('.email-auth')).to_be_visible();expect(pa2.locator('#app')).to_be_hidden()
                    assert not ea2
                finally:ca2.close()
                pb.reload();expect(pb.locator('#app')).to_be_visible()
                expect(pb.locator('.account-provider')).to_have_text(text(locale_b,'Email account','邮箱账户'))
                # Resetting A revoked only A; B remains logged in.
                check('actual '+engine+' password reset expires another A session, B session survives',not ea and not eb)
                actual_logout(ca,pa,390);actual_logout(cb,pb,1440)
                consent_flow(browser,req,issuer,resource,a,locale_a,check)
            finally:
                ca.close();cb.close();browser.close()
def check_live_devices(issuer,legacy_cookie,email,password,check):
    """Called while the already-existing A/B real native matrix devices are online."""
    with sync_playwright() as p:
        for engine in ('chromium','webkit'):
            browser=getattr(p,engine).launch()
            ca,pa,ea=setup_context(browser,issuer,'en',1440)
            cb,pb,eb=setup_context(browser,issuer,'zh-CN',390)
            try:
                name,value=legacy_cookie.split('=',1)
                assert name=='__Host-aic_oidc_session'
                ca.add_cookies([{'name':name,'value':value,'url':issuer+'/','httpOnly':True,'secure':True,'sameSite':'Lax'}])
                pa.goto(issuer+'/');expect(pa.locator('#app')).to_be_visible()
                pb.goto(issuer+'/');actual_login(cb,pb,email,password,'zh-CN',390)
                expect(pa.locator('.row-name')).to_have_text('tenant-A')
                expect(pb.locator('.row-name')).to_have_text('tenant-B')
                expect(pa.locator('.row')).to_have_count(1);expect(pb.locator('.row')).to_have_count(1)
                assert 'tenant-B' not in pa.locator('#app').inner_text() and 'tenant-A' not in pb.locator('#app').inner_text()
                expect(pa.locator('.row').get_by_role('img',name='Linux',exact=True)).to_be_visible()
                expect(pb.locator('.row').get_by_role('img',name='Linux',exact=True)).to_be_visible()
                actual_logout(cb,pb,390)
                pa.reload();expect(pa.locator('.row-name')).to_have_text('tenant-A')
                check('actual '+engine+' signed owner and email owner see only their live native device; B signout never affects A',not ea and not eb)
            finally:
                # Do not logout existing fixture A: outer HTTP proof owns that session.
                ca.close();cb.close();browser.close()
