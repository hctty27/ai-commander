"""Actual generated dashboard against exact synthetic tenant HTTP contract; no real mail or provider."""
import json,sys
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
TOKEN='A'*43
CONSENT='B'*42+'E'
PASSWORD='Synthetic-password-123'
A={'id':'account-a-device','device_name':'Account A device','status':'online','platform':'linux'}
B={'id':'account-b-device','device_name':'Account B device','status':'online','platform':'windows'}
GOOGLE='https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic&state=fixture-only'
ASSETS={'/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),'/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),'/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),'/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')}
HTML=(ROOT/'web/index.html').read_text()
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
def fixture(page,initial=None,enabled=True,registration=True):
    state={'account':initial,'enabled':enabled,'registration':registration,'hold':False,'held':None,'link':'bad','calls':[],'errors':[]}
    def route(r):
        q=r.request
        url=q.url
        if url==GOOGLE:
            assert state['link']=='safe'
            state['calls'].append(('google-navigation','GET',None,None))
            return r.fulfill(content_type='text/html',body='<p id="provider">Synthetic provider handoff</p>')
        if not url.startswith(ORIGIN+'/'):
            state['errors'].append(('external request',url));return r.abort()
        path=url.removeprefix(ORIGIN)
        if path in ASSETS:
            typ,p=ASSETS[path];return r.fulfill(content_type=typ,body=p.read_text())
        if path=='/' or path.startswith('/account/login?') or (path in ['/account/login','/account/verify','/account/reset'] and q.method=='GET'):
            assert q.method=='GET'
            return r.fulfill(content_type='text/html',body=HTML,headers={'Content-Security-Policy':CSP})
        if path=='/authorize/resume?consent_id='+CONSENT:
            assert state['account']
            state['calls'].append((path,q.method,None,None))
            return r.fulfill(content_type='text/html',body='<p id="pending-consent">Synthetic pending consent, not approved</p>')
        body=q.post_data_json if q.method=='POST' and q.headers.get('content-type','').startswith('application/json') else q.post_data
        csrf=q.headers.get('x-aic-csrf')
        state['calls'].append((path,q.method,body,csrf))
        def reply(value,status=200):
            r.fulfill(status=status,content_type='application/json',body=json.dumps(value))
        if path=='/admin/session':
            data={'mode':'oidc','authenticated':state['account'] is not None,'mock':False}
            if state['enabled']:
                data.update(email_login=True,account_registration=state['registration'])
                if state['account']:data.update(account_type='email',google_link_available=True)
            if state['account']:data['csrf']='fixture-csrf-'+state['account']
            return reply(data)
        if path=='/devices':
            assert q.method=='GET' and state['account']
            assert 'authorization' not in q.headers and not csrf
            if state['hold']:
                state['hold']=False;state['held']=r;return
            return reply([A if state['account']=='A' else B])
        if path=='/signin/logout':
            assert q.method=='POST' and body=='csrf=fixture-csrf-'+state['account']+'&consent_id='
            state['account']=None
            return reply({'ok':True})
        if path in ['/account/register','/account/reset/request']:
            assert q.method=='POST' and not csrf and set(body)=={'email','locale'}
            assert q.headers.get('origin')==ORIGIN and state['registration']
            return reply({'accepted':True},202)
        if path=='/account/login':
            assert q.method=='POST' and not csrf and set(body)=={'email','password'}
            assert q.headers.get('origin')==ORIGIN and state['enabled']
            if state['account']:return reply({'error':'logout_before_account_switch'},409)
            if body['password']!=PASSWORD:return reply({'error':'invalid_credentials'},401)
            state['account']='A' if body['email']=='a@example.invalid' else 'B'
            return reply({'authenticated':True,'csrf':'fixture-csrf-'+state['account']})
        if path in ['/account/verify','/account/reset']:
            assert q.method=='POST' and not csrf and body=={'token':TOKEN,'password':PASSWORD}
            assert q.headers.get('origin')==ORIGIN
            return reply({'completed':True})
        if path=='/account/link/google':
            assert q.method=='POST' and set(body)=={'email','password'} and csrf=='fixture-csrf-'+state['account']
            assert q.headers.get('origin')==ORIGIN
            expected='a@example.invalid' if state['account']=='A' else 'b@example.invalid'
            if body!={'email':expected,'password':PASSWORD}:return reply({'error':'invalid_credentials'},401)
            return reply({'url':GOOGLE if state['link']=='safe' else 'https://evil.invalid/authorize'})
        state['errors'].append(('unexpected path',path,q.method));return r.abort()
    page.route('**/*',route)
    page.on('pageerror',lambda e:state['errors'].append(('pageerror',str(e))))
    page.on('dialog',lambda d:(state['errors'].append(('native dialog',d.type)),d.dismiss()))
    return state
def check(page,locale,width,engine):
    zh=locale=='zh-CN'
    state=fixture(page)
    # Simulate a transport which delivers a response after ignoring abort, to independently
    # prove the generation fence. The captured real signal still must be aborted on logout.
    page.add_init_script("""(() => {
      const real=window.fetch.bind(window);window.__staleProbe={drop:false,signal:null,delivered:0};
      window.fetch=(url,options={})=>{
        const p=window.__staleProbe;
        if(String(url)==='/devices'&&p.drop){p.drop=false;p.signal=options.signal;const {signal,...rest}=options;
          return real(url,rest).then(r=>{p.delivered++;return r});}
        return real(url,options)
      };
    })()""")
    page.goto(ORIGIN+'/')
    form=page.locator('.email-auth');button=form.locator('.email-submit');email=page.locator('#account-email');password=page.locator('#account-password')
    app=page.locator('#app');message=page.locator('#message')
    def act(target):return target.tap() if width<400 else target.click()
    def title(en,cn):expect(page.locator('#email-auth-title')).to_have_text(cn if zh else en)
    def login(name):
        expect(form).to_be_visible();email.fill(name+'@example.invalid');password.fill(PASSWORD);act(button)
        expect(app).to_be_visible()
        expect(page.locator('.row-name')).to_have_text('Account '+name.upper()+' device')
        expect(page.locator('.account-provider')).to_have_text('邮箱账户' if zh else 'Email account')
        assert page.locator('#verified-account-email').count()==0 # backend intentionally doesn't expose email
    def logout():
        act(page.locator('#signout'));expect(form).to_be_visible();expect(app).to_be_hidden()
        assert page.locator('.row').count()==0 and page.locator('.account-panel').count()==0
    expect(form).to_be_visible();expect(page.locator('#oidc-link')).to_be_visible()
    assert page.locator('#oidc-link').get_attribute('href')=='/signin/dashboard'
    title('Sign in with email','使用邮箱登录')
    act(button);expect(email).to_have_attribute('aria-invalid','true')
    assert [c for c in state['calls'] if c[0]=='/account/login']==[]
    act(form.get_by_role('button',name='创建账户' if zh else 'Create an account'))
    expect(page.locator('#oidc-auth')).to_be_hidden()
    email.fill('a@example.invalid');act(button);title('Check your email','查看邮件')
    assert 'a@example.invalid' not in form.inner_text()
    act(button);expect(page.locator('#oidc-link')).to_be_visible()
    act(form.get_by_role('button',name='忘记密码？' if zh else 'Forgot password?'))
    email.fill('unknown@example.invalid');act(button);title('Check your email','查看邮件');act(button)
    email.fill('a@example.invalid');password.fill('wrong-password');act(button)
    expect(message).to_have_text('邮箱或密码不正确。' if zh else 'Email or password is incorrect.')
    expect(password).to_have_value('')
    login('a')
    link=page.locator('.account-panel').get_by_role('button',name='绑定 Google 账户' if zh else 'Link Google account');act(link)
    link_email=page.locator('#account-link-email');link_password=page.locator('#account-link-password')
    expect(link_email).to_be_focused()
    link_email.fill('b@example.invalid');link_password.fill(PASSWORD)
    send=page.locator('.account-link-form button[type=submit]');act(send)
    expect(message).to_have_text('邮箱或密码不正确。' if zh else 'Email or password is incorrect.')
    link_email.fill('a@example.invalid');link_password.fill(PASSWORD);act(send)
    expect(message).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
    assert page.url==ORIGIN+'/' and page.locator('.account-linked').count()==0
    act(page.locator('.account-link-form button[type=button]'))
    # Deliver two old-account responses after confirmed logout and the next account login.
    for old,new,status,rows in [('a','b',200,[A]),('b','a',401,{'error':'old-account-request'})]:
        state['hold']=True;state['held']=None
        page.evaluate("window.__staleProbe.drop=true")
        with page.expect_request(ORIGIN+'/devices'):
            act(page.locator('#reload'))
        expect(page.locator('#reload')).to_be_disabled()
        assert state['held'] is not None
        held=state['held'];state['held']=None
        logout()
        assert page.evaluate('window.__staleProbe.signal.aborted') is True
        login(new)
        delivered=page.evaluate('window.__staleProbe.delivered')
        with page.expect_response(lambda response:response.url==ORIGIN+'/devices' and response.status==status):
            held.fulfill(status=status,content_type='application/json',body=json.dumps(rows))
        for _ in range(40):
            if page.evaluate('window.__staleProbe.delivered')==delivered+1:break
            page.wait_for_timeout(25)
        assert page.evaluate('window.__staleProbe.delivered')==delivered+1
        page.wait_for_timeout(80)
        expect(app).to_be_visible();expect(page.locator('.row-name')).to_have_text('Account '+new.upper()+' device')
        assert 'Account '+old.upper()+' device' not in app.inner_text()
        assert 'old-account-request' not in page.locator('body').inner_text()
        assert message.text_content()==''
    logout()
    assert page.evaluate("Object.keys(localStorage).every(k=>['ai-commander.dashboard.locale','ai-commander.dashboard.theme'].includes(k))&&sessionStorage.length===0")
    assert not state['errors'],state['errors']
    assert [c[2] for c in state['calls'] if c[0]=='/account/register']==[{'email':'a@example.invalid','locale':locale}]
    assert [c[2] for c in state['calls'] if c[0]=='/account/reset/request']==[{'email':'unknown@example.invalid','locale':locale}]
    print('PASS actual contact forms and cross-account delayed success/401 fence',engine,locale,width,flush=True)
def token_flow(page,entry,locale,width,engine):
    zh=locale=='zh-CN';state=fixture(page,initial='B')
    path='/account/'+entry
    page.goto(ORIGIN+path+'#token='+TOKEN)
    form=page.locator('.email-auth');expect(form).to_be_visible()
    assert page.url==ORIGIN+path and page.evaluate('location.hash')==''
    expect(page.locator('#app')).to_be_hidden();expect(page.locator('#oidc-auth')).to_be_hidden()
    assert not [x for x in state['calls'] if x[0]=='/devices']
    password=page.locator('#account-password');confirm=page.locator('#account-confirm-password');button=form.locator('.email-submit')
    def act(target):return target.tap() if width<400 else target.click()
    password.fill('short');confirm.fill('short');act(button)
    expect(password).to_have_attribute('aria-invalid','true')
    assert not [x for x in state['calls'] if x[0]==path and x[1]=='POST']
    password.fill(PASSWORD);confirm.fill('different');act(button)
    expect(confirm).to_have_attribute('aria-invalid','true')
    assert not [x for x in state['calls'] if x[0]==path and x[1]=='POST']
    confirm.fill(PASSWORD);act(button)
    expect(page.locator('#email-auth-title')).to_have_text(('账户已创建' if zh else 'Account created') if entry=='verify' else ('密码已重置' if zh else 'Your password has been reset'))
    assert [x[2] for x in state['calls'] if x[0]==path and x[1]=='POST']==[{'token':TOKEN,'password':PASSWORD}]
    assert not [x for x in state['calls'] if x[0]=='/devices']
    act(button);expect(page.locator('#app')).to_be_visible();expect(page.locator('.row-name')).to_have_text('Account B device')
    assert page.url==ORIGIN+'/'
    assert not state['errors'],state['errors']
    print('PASS explicit '+entry+' link fragment cleanup and no unrelated device view',engine,locale,width,flush=True)
def other_flows(browser,engine):
    # Legacy Google-only mode remains available; registration disabled independently.
    for enabled,registration in [(False,False),(True,False)]:
        ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page,enabled=enabled,registration=registration);page.goto(ORIGIN+'/')
        expect(page.locator('#oidc-link')).to_be_visible()
        if enabled:
            expect(page.locator('.email-auth')).to_be_visible()
            assert page.get_by_role('button',name='Create an account').count()==0
            assert page.get_by_role('button',name='Forgot password?').count()==0
        else:expect(page.locator('#email-auth-root')).to_be_hidden()
        assert not state['errors'];ctx.close()
    ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page)
    page.goto(ORIGIN+'/account/verify#token=not-valid')
    expect(page.locator('#email-auth-title')).to_have_text('This link is invalid or has expired.')
    assert page.url==ORIGIN+'/account/verify' and not [x for x in state['calls'] if x[0]=='/account/verify']
    ctx.close()
    ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page)
    page.goto(ORIGIN+'/account/login?consent_id='+CONSENT)
    expect(page.locator('#oidc-link')).to_have_attribute('href','/signin/start?consent_id='+CONSENT)
    page.locator('#account-email').fill('a@example.invalid');page.locator('#account-password').fill(PASSWORD);page.locator('.email-submit').click()
    expect(page.locator('#pending-consent')).to_be_visible()
    assert page.url==ORIGIN+'/authorize/resume?consent_id='+CONSENT
    assert not [x for x in state['calls'] if x[0]=='/devices' or x[0]=='/device/approve']
    ctx.close()
    ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page,initial='A');state['link']='safe'
    page.goto(ORIGIN+'/');expect(page.locator('#app')).to_be_visible()
    page.get_by_role('button',name='Link Google account').click()
    page.locator('#account-link-email').fill('a@example.invalid');page.locator('#account-link-password').fill(PASSWORD)
    page.get_by_role('button',name='Continue to Google').click()
    expect(page.locator('#provider')).to_be_visible()
    assert page.url==GOOGLE and state['calls'][-1][0]=='google-navigation'
    assert not state['errors'];ctx.close()
    print('PASS independent gating, invalid token, consent resume and allowlisted Google handoff',engine,flush=True)
engine=sys.argv[1]
assert engine in ('chromium','webkit')
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,h in [(320,720),(390,844),(1440,960)]:
        for locale in ('en','zh-CN'):
            for fn in (check,lambda page,loc,width,eng:token_flow(page,'verify',loc,width,eng),lambda page,loc,width,eng:token_flow(page,'reset',loc,width,eng)):
                context=browser.new_context(locale=locale,color_scheme='dark' if locale=='zh-CN' else 'light',viewport={'width':w,'height':h},is_mobile=w<400,has_touch=w<400)
                fn(context.new_page(),locale,w,engine)
                context.close()
    other_flows(browser,engine)
    browser.close()
