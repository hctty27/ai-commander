"""Actual generated dashboard; synthetic full-account owner API only, no real devices."""
import json, sys
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
FULL='full_current_account_v1'
ROOT_ACCESS='full_linux_root_v1'
CSS=(ROOT/'web/dashboard.css').read_text();JS=(ROOT/'web/dashboard.js').read_text();HTML=(ROOT/'web/index.html').read_text()
THEME=(ROOT/'web/theme-init.js').read_text();ICON=(ROOT/'assets/ai-commander.svg').read_text()
FULL_CODES={'000000000002','000000000008','000000000009'}
ROOT_CODES={'00000000000B','00000000000C','00000000000D'}
def fixture(page):
    calls=[];errors=[]
    def route(r):
        p=r.request.url.removeprefix(ORIGIN);m=r.request.method
        if p=='/':return r.fulfill(content_type='text/html',body=HTML,headers={'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
        if p=='/assets/dashboard.js':return r.fulfill(content_type='text/javascript',body=JS)
        if p=='/assets/theme-init.js':return r.fulfill(content_type='text/javascript',body=THEME)
        if p=='/assets/commander-icon.svg':return r.fulfill(content_type='image/svg+xml',body=ICON)
        if p=='/assets/dashboard.css':return r.fulfill(content_type='text/css',body=CSS)
        if p=='/admin/session':data={'mode':'oidc','authenticated':True,'csrf':'synthetic-csrf','mock':False}
        elif p=='/devices':data=[]
        elif p in ['/device/verify','/device/approve']:
            body=r.request.post_data_json
            calls.append((p,m,body, r.request.headers.get('x-aic-csrf'), 'authorization' in r.request.headers))
            code=body['user_code']
            if p=='/device/verify':
                data={'device_name':'Synthetic device','user_code':code}
                if code in FULL_CODES:
                    data['requested_access']=FULL
                elif code in ROOT_CODES:
                    data['requested_access']=ROOT_ACCESS
                elif code=='00000000000A':
                    data['requested_access']='unknown_access'
                elif code=='00000000000E':
                    data.update(eligible_clients=[])
                elif code=='00000000000F':
                    data.update(requested_access=ROOT_ACCESS,user_code='ABCDEFABCDEF')
                elif code=='000000000011':
                    data.update(requested_access=FULL,selected_client_id='client-A')
            elif code in ('000000000008','000000000009'):
                return r.fulfill(status=403 if code=='000000000008' else 409,content_type='application/json',body='{"error":"UNTRUSTED SERVER DETAIL MUST NOT DISPLAY"}')
            else:
                data={'approved':True}
                if code in FULL_CODES:data['requested_access']=FULL
                elif code in ROOT_CODES:data['requested_access']=ROOT_ACCESS
                if code=='00000000000D':data['requested_access']=FULL
        else:
            errors.append(('unexpected request',p,m));return r.abort()
        r.fulfill(content_type='application/json',body=json.dumps(data))
    page.route('**/*',route)
    page.on('pageerror',lambda e:errors.append(('pageerror',str(e))))
    return calls,errors
def check(page,locale,w,engine):
    zh=locale=='zh-CN'
    calls,errors=fixture(page)
    page.goto(ORIGIN+'/')
    page.locator('#app').wait_for(state='visible')
    code=page.locator('#pair-code')
    panel=page.locator('#pair-confirm')
    approve=page.locator('#pair-approve')
    full=page.locator('#pair-full-scope')
    def activate(locator):
        return locator.tap() if w<400 else locator.click()
    def ensure_open():
        if code.count()==0: activate(page.locator('#pair-open'))
    def verify(value):
        ensure_open()
        code.fill(value.lower())
        activate(page.locator('#pair-form button'))
        panel.wait_for(state='visible')
        expect(page.locator('#pair-name')).to_have_text('Synthetic device · '+value)
    def cancel():
        activate(page.locator('#pair-cancel'));expect(panel).to_be_hidden()
    def accept():
        expect(approve).to_be_enabled()
        activate(approve);expect(panel).to_be_hidden()
        expect(page.locator('.pair-dialog')).to_be_hidden()
    def layout():
        assert page.evaluate("""() => {
          let width=document.documentElement.clientWidth;
          return document.documentElement.scrollWidth<=width+1 &&
            [...document.querySelectorAll('#pair-full-scope,#pair-approve')].filter(e=>e.getClientRects().length).every(e=>{const r=e.getBoundingClientRect();return r.left>=-1&&r.right<=width+1});
        }"""),(engine,locale,w)
    def last_approve(expected):
        assert [entry[2] for entry in calls if entry[0]=='/device/approve'][-1]==expected
    activate(page.locator('#pair-open'))
    expect(page.get_by_role('dialog')).to_be_visible()
    expect(code).to_be_focused()
    page.keyboard.press('Escape')
    expect(page.get_by_role('dialog')).to_be_hidden()
    expect(page.locator('#pair-open')).to_be_focused()
    assert not calls
    verify('000000000001')
    assert full.count()==0
    accept();last_approve({'user_code':'000000000001'})
    verify('000000000002')
    expect(full).to_be_visible()
    expect(approve).to_be_enabled()
    assert ('当前操作系统账户访问范围' if zh else 'Current OS account access') in full.inner_text()
    assert full.locator('input[type=radio]').count()==0
    layout()
    accept();last_approve({'user_code':'000000000002'})
    for value,status in [('000000000008',403),('000000000009',409)]:
        verify(value)
        activate(approve)
        expect(panel).to_be_hidden()
        expect(page.locator('.pair-local-error')).to_have_text(f'请求失败（HTTP {status}）' if zh else f'Request failed: {status}')
        assert 'UNTRUSTED SERVER DETAIL' not in page.locator('body').inner_text()
        last_approve({'user_code':value})
    ensure_open();code.fill('00000000000a');activate(page.locator('#pair-form button'))
    expect(page.locator('.pair-local-error')).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
    expect(panel).to_be_hidden()
    prior_approvals=len([x for x in calls if x[0]=='/device/approve'])
    verify('00000000000B')
    expect(full).to_be_visible()
    expect(full.locator('.scope-note strong')).to_have_text('Linux 整机 root 权限' if zh else 'Machine-wide Linux root access')
    assert ('整机 root 权限' if zh else 'machine-wide root access') in full.inner_text()
    assert len([x for x in calls if x[0]=='/device/approve'])==prior_approvals
    layout();cancel()
    assert len([x for x in calls if x[0]=='/device/approve'])==prior_approvals
    verify('00000000000C')
    expect(approve).to_be_enabled()
    layout();accept()
    last_approve({'user_code':'00000000000C','requested_access':ROOT_ACCESS})
    verify('00000000000D')
    activate(approve);expect(panel).to_be_hidden()
    expect(page.locator('.pair-local-error')).to_have_text('服务器返回了非预期响应' if zh else 'Unexpected response')
    expect(code).to_have_value('00000000000d')
    last_approve({'user_code':'00000000000D','requested_access':ROOT_ACCESS})
    for malformed in ['00000000000E','00000000000F','000000000011']:
        code.fill(malformed);activate(page.locator('#pair-form button'))
        expect(page.locator('.pair-local-error')).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
        expect(panel).to_be_hidden()
        expect(page.locator('#pair-form button')).to_be_enabled()
    assert [x[2] for x in calls if x[0]=='/device/approve']==[
      {'user_code':'000000000001'},{'user_code':'000000000002'},
      {'user_code':'000000000008'},{'user_code':'000000000009'},
      {'user_code':'00000000000C','requested_access':ROOT_ACCESS},
      {'user_code':'00000000000D','requested_access':ROOT_ACCESS}]
    assert all(m=='POST' and csrf=='synthetic-csrf' and not auth for _,m,_,csrf,auth in calls)
    assert not errors,errors
    print('PASS exact synthetic decoupled full and legacy pairing owner flow',engine,locale,w,flush=True)
engine=sys.argv[1]
assert engine in ('chromium','webkit')
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,h in [(320,700),(390,844),(1440,900)]:
        for locale in ('en','zh-CN'):
            ctx=browser.new_context(locale=locale,viewport={'width':w,'height':h},is_mobile=w<400,has_touch=w<400)
            check(ctx.new_page(),locale,w,engine)
            ctx.close()
    browser.close()
