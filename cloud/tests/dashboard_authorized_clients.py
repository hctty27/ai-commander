"""Actual generated dashboard, exact synthetic account-scoped authorized client HTTP."""
import json,sys,time,copy
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
PASSWORD='Synthetic-password-123'
A={'client_id':'client-a-'+'a'*70,'client_name_unverified':'Declared A client','active_redirect_uris':['https://example.invalid/callback/'+('a'*80)],'authorized_at':None}
A2={'client_id':'client-a-second','client_name_unverified':'<img src=x onerror=alert(1)>','active_redirect_uris':['https://example.invalid/<script>alert(1)</script>'],'authorized_at':None}
B={'client_id':'client-b','client_name_unverified':'Declared B client','active_redirect_uris':['https://example.invalid/other'],'authorized_at':None}
# Realistic expiry and opaque selector, never token material.
A['expires_at']=int(time.time())+10*86400
A['grant_families']=[{'id':'A'*43+'=','redirect_uri':A['active_redirect_uris'][0],'expires_at':A['expires_at']}]
HTML=(ROOT/'web/index.html').read_text()
ASSETS={'/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),'/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),'/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),'/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')}
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
def fixture(page,enabled=True):
    state={'account':'A','enabled':enabled,'rows':{'A':copy.deepcopy([A,A2]),'B':copy.deepcopy([B])},'calls':[],'errors':[],'hold':False,'held':None,'list_error':False,'malformed':False,'revoke_error':False}
    def route(r):
        q=r.request;url=q.url
        if not url.startswith(ORIGIN+'/'):
            state['errors'].append('external request');return r.abort()
        path=url.removeprefix(ORIGIN)
        if path=='/':return r.fulfill(content_type='text/html',body=HTML,headers={'Content-Security-Policy':CSP})
        if path in ASSETS:
            content_type,file=ASSETS[path];return r.fulfill(content_type=content_type,body=file.read_text())
        body=q.post_data_json if q.method=='POST' and q.headers.get('content-type','').startswith('application/json') else q.post_data
        csrf=q.headers.get('x-aic-csrf')
        state['calls'].append((path,q.method,body,csrf))
        def reply(value,status=200):return r.fulfill(status=status,content_type='application/json',body=json.dumps(value))
        if path=='/admin/session':
            session={'mode':'oidc','authenticated':bool(state['account']),'mock':False,'email_login':True,'account_registration':True}
            if state['account']:
                session.update(csrf='csrf-'+state['account'],account_type='email',google_link_available=True)
                if state['enabled']:session['authorized_clients']=True
            return reply(session)
        if path=='/devices':
            assert state['account'] and q.method=='GET' and not csrf and 'authorization' not in q.headers
            return reply([])
        if path=='/account/clients':
            assert state['enabled'] and state['account'] and q.method=='GET' and not csrf and 'authorization' not in q.headers
            if state['hold']:
                state['hold']=False;state['held']=r;return
            if state['list_error']:return reply({'error':'account_service_unavailable'},503)
            rows=state['rows'][state['account']]
            if state['malformed']:return reply({'clients':[rows[0],rows[0]]})
            return reply({'clients':rows})
        if path=='/account/clients/extend':
            assert q.method=='POST' and q.headers.get('origin')==ORIGIN and csrf=='csrf-'+state['account']
            assert set(body)=={'client_id','family_id','expected_expires_at','days'}
            row=next(c for c in state['rows'][state['account']] if c['client_id']==body['client_id'])
            grant=next(g for g in row['grant_families'] if g['id']==body['family_id'])
            assert grant['expires_at']==body['expected_expires_at'] and body['days'] in (7,30,90)
            grant['expires_at']=min(grant['expires_at']+body['days']*86400,int(time.time())+90*86400);row['expires_at']=grant['expires_at']
            return reply({'expires_at':grant['expires_at']})
        if path=='/account/clients/revoke':
            assert state['enabled'] and state['account'] and q.method=='POST'
            assert q.headers.get('origin')==ORIGIN and csrf=='csrf-'+state['account'] and set(body)=={'client_id'}
            rows=state['rows'][state['account']]
            if state['revoke_error'] or not any(row['client_id']==body['client_id'] for row in rows):return reply({'error':'client_authorization_not_found'},404)
            state['rows'][state['account']]=[row for row in rows if row['client_id']!=body['client_id']]
            return reply({'revoked':True})
        if path=='/signin/logout':
            assert body=='csrf=csrf-'+state['account']+'&consent_id='
            state['account']=None;return reply({'ok':True})
        if path=='/account/login':
            assert not state['account'] and body['password']==PASSWORD
            state['account']='A' if body['email']=='a@example.invalid' else 'B'
            return reply({'authenticated':True,'csrf':'csrf-'+state['account']})
        state['errors'].append('unexpected route '+path);return r.abort()
    page.route('**/*',route)
    page.on('pageerror',lambda e:state['errors'].append(str(e)))
    page.on('dialog',lambda d:(state['errors'].append('native dialog'),d.dismiss()))
    page.add_init_script("""(() => {
      const real=window.fetch.bind(window);window.__clientProbe={drop:false,signal:null,delivered:0};
      window.fetch=(url,options={})=>{
        const p=window.__clientProbe;
        if(String(url)==='/account/clients'&&p.drop){p.drop=false;p.signal=options.signal;const {signal,...rest}=options;
          return real(url,rest).then(r=>{p.delivered++;return r});}
        return real(url,options)
      };
    })()""")
    return state
def check(page,locale,width,engine):
    zh=locale=='zh-CN';state=fixture(page)
    page.goto(ORIGIN+'/')
    card=page.locator('#authorized-clients');rows=card.locator('.client-row')
    message=page.locator('#message');app=page.locator('#app')
    def act(target):return target.tap() if width<400 else target.click()
    def calls():return [row for row in state['calls'] if row[0]=='/account/clients/revoke']
    def ready(names):
        expect(card).to_be_visible()
        expect(card.locator('.client-name')).to_have_text(names)
    def layout():
        assert card.evaluate("""e=>{const w=document.documentElement.clientWidth;return document.documentElement.scrollWidth<=w+1&&[...e.querySelectorAll('.client-row,button,summary,code')].filter(n=>n.getClientRects().length).every(n=>{const r=n.getBoundingClientRect();return r.left>=-1&&r.right<=w+1})}"""),(engine,locale,width)
    def login(name):
        expect(page.locator('.email-auth')).to_be_visible()
        page.locator('#account-email').fill(name+'@example.invalid');page.locator('#account-password').fill(PASSWORD);act(page.locator('.email-submit'))
        expect(app).to_be_visible()
    def logout():
        act(page.locator('#signout'));expect(app).to_be_hidden()
        expect(card).to_be_hidden()
        expect(rows).to_have_count(0)
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    expect(card.locator('h2')).to_have_text('已授权客户端' if zh else 'Authorized clients')
    expect(rows.locator('.badge')).to_have_text(['已授权' if zh else 'Authorized']*2)
    assert card.locator('.client-authorized-time').count()==0
    assert rows.locator('img,script').count()==0
    assert rows.locator('a').count()==0
    for i,row in enumerate((A,A2)):
        expect(rows.nth(i).locator('.client-id').first).to_be_hidden()
        act(rows.nth(i).locator('summary'))
        expect(rows.nth(i).locator('.client-id').first).to_have_text(row['client_id'])
        expect(rows.nth(i).locator('.client-id').nth(1)).to_have_text(row['active_redirect_uris'][0])
    layout()
    assert rows.nth(0).locator('.client-expiry').is_visible()
    extend=rows.nth(0).locator('.client-extend')
    act(extend);dialog=page.get_by_role('alertdialog');expect(dialog).to_be_visible()
    page.locator('#client-extension-days').select_option('30')
    assert ('新的到期时间' if zh else 'New expiration') in dialog.inner_text()
    act(page.locator('#client-action-cancel'));expect(dialog).to_be_hidden()
    assert not [r for r in state['calls'] if r[0]=='/account/clients/extend']
    act(extend);page.locator('#client-extension-days').select_option('7')
    act(page.locator('#client-action-confirm'));expect(dialog).to_be_hidden()
    expect(message).to_have_text('已延长授权' if zh else 'Authorization extended')
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    assert state['rows']['A'][0]['expires_at']==A['expires_at']+7*86400
    if not rows.nth(0).locator('.client-revoke').is_visible():act(rows.nth(0).locator('summary'))
    revoke=rows.nth(0).locator('.client-revoke')
    act(revoke)
    modal=page.get_by_role('alertdialog')
    expect(modal).to_be_visible()
    expect(page.locator('#client-action-cancel')).to_be_focused()
    assert A['client_name_unverified'] in modal.inner_text()
    assert ('设备配对保留' if zh else 'Devices remain paired') in modal.inner_text()
    assert not calls()
    act(page.locator('#client-action-cancel'));expect(modal).to_be_hidden();expect(revoke).to_be_focused()
    assert not calls()
    act(revoke);page.keyboard.press('Escape');expect(modal).to_be_hidden();expect(revoke).to_be_focused()
    assert not calls()
    state['revoke_error']=True
    act(revoke);act(page.locator('#client-action-confirm'))
    expect(modal).to_be_hidden()
    expect(message).to_have_text('请求失败（HTTP 404）' if zh else 'Request failed: 404')
    ready([A['client_name_unverified'],A2['client_name_unverified']])
    assert calls()[-1]==('/account/clients/revoke','POST',{'client_id':A['client_id']},'csrf-A')
    state['revoke_error']=False
    if not rows.nth(0).locator('.client-revoke').is_visible():act(rows.nth(0).locator('summary'))
    act(rows.nth(0).locator('.client-revoke'));act(page.locator('#client-action-confirm'))
    expect(modal).to_be_hidden();ready([A2['client_name_unverified']])
    expect(message).to_have_text('已撤销客户端授权' if zh else 'Client authorization revoked')
    assert calls()[-1]==('/account/clients/revoke','POST',{'client_id':A['client_id']},'csrf-A')
    assert state['rows']['B']==[B]
    # Distinguish load failures from a true empty list; malformed list fails closed.
    state['list_error']=True;act(page.locator('#reload'))
    expect(card.locator('.client-state')).to_contain_text('无法加载已授权客户端' if zh else 'Could not load authorized clients')
    assert rows.count()==0
    state['list_error']=False;state['malformed']=True;act(card.get_by_role('button',name='重试' if zh else 'Try again'))
    expect(card.locator('.client-state')).to_contain_text('无法加载已授权客户端' if zh else 'Could not load authorized clients')
    state['malformed']=False;act(card.get_by_role('button',name='重试' if zh else 'Try again'));ready([A2['client_name_unverified']])
    # Deliver old A success and old B 401 even though the actual attached signal
    # was aborted; the same-account client list and session fence must refuse both.
    for current,next_account,status,value,names in [
        ('A','b',200,{'clients':[A2]},[B['client_name_unverified']]),
        ('B','a',401,{'error':'browser_session_required'},[A2['client_name_unverified']])]:
        assert state['account']==current
        state['hold']=True;state['held']=None;page.evaluate('window.__clientProbe.drop=true')
        with page.expect_request(ORIGIN+'/account/clients'):
            act(page.locator('#reload'))
        expect(card.locator('.client-state')).to_contain_text('正在加载' if zh else 'Loading authorized clients')
        assert state['held'] is not None
        held=state['held'];state['held']=None
        logout();assert page.evaluate('window.__clientProbe.signal.aborted') is True
        login(next_account);ready(names)
        delivered=page.evaluate('window.__clientProbe.delivered')
        with page.expect_response(lambda r:r.url==ORIGIN+'/account/clients' and r.status==status):
            held.fulfill(status=status,content_type='application/json',body=json.dumps(value))
        for _ in range(40):
            if page.evaluate('window.__clientProbe.delivered')==delivered+1:break
            page.wait_for_timeout(25)
        assert page.evaluate('window.__clientProbe.delivered')==delivered+1
        page.wait_for_timeout(80);expect(app).to_be_visible();ready(names)
        assert message.text_content()==''
    # Revoke the remaining own authorization, real empty; B never changed.
    act(rows.nth(0).locator('summary'));act(rows.nth(0).locator('.client-revoke'));act(page.locator('#client-action-confirm'))
    expect(card.locator('.client-state')).to_have_text('暂无已授权客户端。' if zh else 'No authorized clients yet.')
    assert state['rows']['A']==[] and state['rows']['B']==[B] and rows.count()==0
    assert calls()[-1]==('/account/clients/revoke','POST',{'client_id':A2['client_id']},'csrf-A')
    assert len(calls())==3
    assert not state['errors'],state['errors']
    assert page.locator('#install-hint').count()==0
    assert ('HTTPS 直接执行安装脚本' if zh else 'HTTPS runs the installer directly') not in app.inner_text()
    assert ('本机确认系统账号权限' if zh else 'Confirm OS account access locally') not in app.inner_text()
    print('PASS exact client list/revoke/cancel/CSRF/unknown time/stale account response and concise pairing',engine,locale,width,flush=True)
engine=sys.argv[1]
assert engine in ('chromium','webkit')
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,h in [(320,720),(390,844),(1440,960)]:
        for locale in ('en','zh-CN'):
            ctx=browser.new_context(locale=locale,color_scheme='dark' if locale=='zh-CN' else 'light',viewport={'width':w,'height':h},is_mobile=w<400,has_touch=w<400)
            check(ctx.new_page(),locale,w,engine);ctx.close()
    ctx=browser.new_context(locale='en');page=ctx.new_page();state=fixture(page,enabled=False)
    page.goto(ORIGIN+'/');expect(page.locator('#app')).to_be_visible();expect(page.locator('#authorized-clients')).to_be_hidden()
    assert not [r for r in state['calls'] if r[0].startswith('/account/clients')]
    assert not state['errors']
    ctx.close();browser.close()
