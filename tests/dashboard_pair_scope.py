"""Actual generated dashboard; synthetic full-account owner API only, no real devices."""
import json, re, sys
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
ORIGIN='https://dashboard.test'
FULL='full_current_account_v1'
ROOT_ACCESS='full_linux_root_v1'
CSS=(ROOT/'web/dashboard.css').read_text();JS=(ROOT/'web/dashboard.js').read_text();HTML=(ROOT/'web/index.html').read_text()
THEME=(ROOT/'web/theme-init.js').read_text();ICON=(ROOT/'assets/ai-commander.svg').read_text()
A={'client_id':'client-A-'+'a'*80,'client_name_unverified':'Synthetic MCP client A','active_redirect_uris':['https://example.invalid/callback/alpha']}
B={'client_id':'client-B-'+'b'*80,'client_name_unverified':'Synthetic MCP client B','active_redirect_uris':['https://example.invalid/callback/beta','https://example.invalid/callback/second']}
HOSTILE={'client_id':'client-hostile','client_name_unverified':'<img src=x onerror=alert(1)>','active_redirect_uris':['https://example.invalid/<script>alert(1)</script>']}
CASES={
 '000000000002':([],None),'000000000003':([A],None),'000000000004':([A,B],None),'000000000005':([A,B],A['client_id']),
 '000000000006':([B],A['client_id']),'000000000007':([HOSTILE],None),'000000000008':([A],None),'000000000009':([A],None),
 '00000000000B':([A],None),'00000000000C':([A,B],None),'00000000000D':([A],None),
 '00000000000E':([A],None),'00000000000F':([A],None),'000000000010':([],None),'000000000011':([A],None),
}
ROOT_CODES={'00000000000B','00000000000C','00000000000D','00000000000E','00000000000F','000000000010','000000000011'}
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
                if code in CASES:
                    clients,selected=CASES[code]
                    data.update(requested_access=ROOT_ACCESS if code in ROOT_CODES else FULL,eligible_clients=clients,selected_client_id=selected)
                    if code=='00000000000E':del data['requested_access']
                    if code=='00000000000F':data['user_code']='ABCDEFABCDEF'
                    if code=='000000000011':del data['eligible_clients']
                elif code=='00000000000A':
                    data.update(requested_access='unknown_access')
            elif code in ('000000000008','000000000009'):
                return r.fulfill(status=403 if code=='000000000008' else 409,content_type='application/json',body='{"error":"UNTRUSTED SERVER DETAIL MUST NOT DISPLAY"}')
            else:
                data={'approved':True}
                if code in CASES:data['requested_access']=ROOT_ACCESS if code in ROOT_CODES else FULL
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
    def verify(value):
        code.fill(value.lower())
        activate(page.locator('#pair-form button'))
        panel.wait_for(state='visible')
        expect(page.locator('#pair-name')).to_have_text('Synthetic device · '+value)
    def cancel():
        activate(page.locator('#pair-cancel'));expect(panel).to_be_hidden()
    def accept():
        expect(approve).to_be_enabled()
        activate(approve);expect(panel).to_be_hidden()
        expect(code).to_have_value('')
    def layout():
        assert page.evaluate("""() => {
          let width=document.documentElement.clientWidth;
          return document.documentElement.scrollWidth<=width+1 &&
            [...document.querySelectorAll('.client-choice,.client-id,.client-details,#pair-approve')].filter(e=>e.getClientRects().length).every(e=>{const r=e.getBoundingClientRect();return r.left>=-1&&r.right<=width+1});
        }"""),(engine,locale,w)
    def last_approve(expected):
        assert [entry[2] for entry in calls if entry[0]=='/device/approve'][-1]==expected
    verify('000000000001')
    assert full.count()==0
    accept();last_approve({'user_code':'000000000001'})
    verify('000000000002')
    expect(full).to_be_visible()
    expect(approve).to_be_disabled()
    assert ('请先连接并授权 MCP 客户端' if zh else 'Connect and authorize an MCP client first') in full.inner_text()
    assert full.locator('input[type=radio]').count()==0
    cancel()
    verify('000000000003')
    expect(approve).to_be_enabled()
    expect(full.locator('.client-choice')).to_have_count(1)
    assert ('当前操作系统账户访问范围' if zh else 'Current OS account access') in full.inner_text()
    assert ('客户端名称未经验证' if zh else 'Unverified client name') in full.inner_text()
    assert full.locator('.client-selected').count()==1
    activate(full.locator('summary'))
    expect(full.locator('.client-id').first).to_have_text(A['client_id'])
    expect(full.locator('.client-id').nth(1)).to_have_text(A['active_redirect_uris'][0])
    assert full.locator('a').count()==0
    layout()
    if locale=='zh-CN' and w==390:
        page.screenshot(path=f'pair-scope-{engine}-390-zh-one.png',full_page=True)
    accept();last_approve({'user_code':'000000000003','selected_client_id':A['client_id']})
    verify('000000000004')
    expect(approve).to_be_disabled()
    radios=full.get_by_role('radio')
    expect(radios).to_have_count(2)
    assert not radios.first.is_checked() and not radios.nth(1).is_checked()
    activate(radios.nth(1))
    expect(approve).to_be_enabled()
    expect(radios.nth(1)).to_be_checked()
    # Language switching must not change the current explicit client selection.
    activate(page.locator('#language-trigger'))
    activate(page.locator('#lang-en' if zh else '#lang-zh'))
    expect(radios.nth(1)).to_be_checked()
    activate(page.locator('#language-trigger'))
    activate(page.locator('#lang-zh' if zh else '#lang-en'))
    activate(full.locator('.client-choice').nth(1).locator('summary'))
    assert B['client_id'] in full.inner_text() and all(x in full.inner_text() for x in B['active_redirect_uris'])
    layout()
    if locale=='zh-CN' and w in (390,1440):
        page.screenshot(path=f'pair-scope-{engine}-{w}-zh-many.png',full_page=True)
    accept();last_approve({'user_code':'000000000004','selected_client_id':B['client_id']})
    verify('000000000005')
    expect(approve).to_be_enabled()
    expect(full.locator('.client-choice')).to_have_count(1)
    assert full.get_by_role('radio').count()==0
    assert ('此前选定的客户端（不可更改）' if zh else 'Previously selected client (locked)') in full.inner_text()
    accept();last_approve({'user_code':'000000000005','selected_client_id':A['client_id']})
    verify('000000000006')
    expect(approve).to_be_disabled()
    assert A['client_id'] in full.inner_text()
    assert full.get_by_role('radio').count()==0
    cancel()
    verify('000000000007')
    assert HOSTILE['client_name_unverified'] in full.inner_text()
    assert full.locator('img').count()==0 and full.locator('script').count()==0
    activate(full.locator('summary'))
    assert HOSTILE['active_redirect_uris'][0] in full.inner_text()
    assert full.locator('a').count()==0
    layout();cancel()
    for value,status in [('000000000008',403),('000000000009',409)]:
        verify(value)
        activate(approve)
        expect(panel).to_be_hidden()
        expect(page.locator('#message')).to_have_text(f'请求失败（HTTP {status}）' if zh else f'Request failed: {status}')
        assert 'UNTRUSTED SERVER DETAIL' not in page.locator('body').inner_text()
        last_approve({'user_code':value,'selected_client_id':A['client_id']})
    code.fill('00000000000a');activate(page.locator('#pair-form button'))
    expect(page.locator('#message')).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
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
    expect(approve).to_be_disabled()
    activate(full.get_by_role('radio').nth(1));expect(approve).to_be_enabled()
    layout();accept()
    last_approve({'user_code':'00000000000C','selected_client_id':B['client_id'],'requested_access':ROOT_ACCESS})
    verify('00000000000D')
    activate(approve);expect(panel).to_be_hidden()
    expect(page.locator('#message')).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
    expect(code).to_have_value('00000000000D')
    last_approve({'user_code':'00000000000D','selected_client_id':A['client_id'],'requested_access':ROOT_ACCESS})
    for malformed in ['00000000000E','00000000000F','000000000011']:
        code.fill(malformed);activate(page.locator('#pair-form button'))
        expect(page.locator('#message')).to_have_text('操作失败，请重试。' if zh else 'Request failed. Please try again.')
        expect(panel).to_be_hidden()
        expect(page.locator('#pair-form button')).to_be_enabled()
    verify('000000000010');expect(approve).to_be_disabled();cancel()
    assert [x[2] for x in calls if x[0]=='/device/verify']==[{'user_code':x} for x in ['000000000001','000000000002','000000000003','000000000004','000000000005','000000000006','000000000007','000000000008','000000000009','00000000000A','00000000000B','00000000000C','00000000000D','00000000000E','00000000000F','000000000011','000000000010']]
    assert [x[2] for x in calls if x[0]=='/device/approve']==[
      {'user_code':'000000000001'},{'user_code':'000000000003','selected_client_id':A['client_id']},
      {'user_code':'000000000004','selected_client_id':B['client_id']},{'user_code':'000000000005','selected_client_id':A['client_id']},
      {'user_code':'000000000008','selected_client_id':A['client_id']},{'user_code':'000000000009','selected_client_id':A['client_id']},
      {'user_code':'00000000000C','selected_client_id':B['client_id'],'requested_access':ROOT_ACCESS},
      {'user_code':'00000000000D','selected_client_id':A['client_id'],'requested_access':ROOT_ACCESS}]
    assert all(m=='POST' and csrf=='synthetic-csrf' and not auth for _,m,_,csrf,auth in calls)
    assert not errors,errors
    print('PASS exact synthetic full and legacy pairing owner flow',engine,locale,w,flush=True)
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
