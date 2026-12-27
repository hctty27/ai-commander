"""Real browser proof for dormant email form components. Synthetic UI only; no mail/API/provider."""
import json, sys
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'.email-auth-fixture'
JS=(BUILD/'fixture.js').read_text()
CSS=(BUILD/'fixture.css').read_text()
ORIGIN='https://email-fixture.test'
def page_html(locale):
    zh=locale=='zh-CN'
    lead='使用 AI 助理连接并操作您的设备。' if zh else 'Connect your computers and use them with AI assistants.'
    google='使用 Google 账号登录' if zh else 'Sign in with Google'
    return f"""<!doctype html><html lang="{locale}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
    <link rel="stylesheet" href="/fixture.css"><script defer src="/fixture.js"></script></head><body>
    <header class="header"><div class="header-inner"><div class="brand">AI Commander</div></div></header>
    <main><section class="signin"><div class="sky" aria-hidden="true"><svg viewBox="0 0 800 960" preserveAspectRatio="xMidYMid slice"><use href="#observatory"/></svg></div>
    <div class="auth-body"><h1>{'登录' if zh else 'Sign in'}</h1><p class="lead">{lead}</p>
    <div id="email-fixture-root"></div><p class="subtle">Synthetic UI fixture only</p><button class="login-link" type="button">{google}</button></div></section>
    <div id="account-fixture-root"></div><div id="message" role="status" aria-live="polite" aria-atomic="true" class="message"></div></main><div id="scene" aria-hidden="true"></div></body></html>"""
def check(page,locale,width,scheme,engine):
    zh=locale=='zh-CN';requests=[];errors=[];native=[]
    def route(r):
        requests.append(r.request.url)
        path=r.request.url.removeprefix(ORIGIN)
        if path=='/':return r.fulfill(content_type='text/html',body=page_html(locale),headers={'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"})
        if path=='/fixture.css':return r.fulfill(content_type='text/css',body=CSS)
        if path=='/fixture.js':return r.fulfill(content_type='text/javascript',body=JS)
        raise AssertionError(('unexpected network',path))
    page.route('**/*',route)
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.on('dialog',lambda d:(native.append(d.type),d.dismiss()))
    page.goto(ORIGIN+'/')
    root=page.locator('.email-auth')
    expect(root).to_be_visible()
    email=page.locator('#account-email')
    password=page.locator('#account-password')
    confirm=page.locator('#account-confirm-password')
    button=page.locator('.email-submit')
    message=page.locator('#message')
    def act(target):
        return target.tap() if width<400 else target.click()
    def action_calls():return page.evaluate('window.__emailFixture.calls')
    def result(value,reason=None):
        page.evaluate('(value) => window.__emailFixture.reply(value)',{'result':value,**({'reason':reason} if reason else {})})
    def goto_entry(value):
        page.evaluate('(value) => window.__emailFixture.setEntry(value)',value)
    def expect_title(en,cn):
        expect(page.locator('#email-auth-title')).to_have_text(cn if zh else en)
    def exact_message(en,cn):
        expect(message).to_have_text(cn if zh else en)
    def layout():
        assert root.evaluate("""e=>{const w=document.documentElement.clientWidth;
          return document.documentElement.scrollWidth<=w+1&&[...e.querySelectorAll('input,button,h2')].filter(n=>n.getClientRects().length).every(n=>{const r=n.getBoundingClientRect();return r.left>=-1&&r.right<=w+1})}"""),(engine,locale,width,scheme)
    def invalid(field,en,cn):
        expect(field).to_have_attribute('aria-invalid','true')
        expect(field).to_be_focused()
        expect(field).to_have_attribute('aria-describedby','email-auth-error')
        expect(page.locator('#email-auth-error')).to_have_text(cn if zh else en)
        exact_message(en,cn)
    expect_title('Sign in with email','使用邮箱登录');layout()
    act(button);invalid(email,'Enter a valid email address.','请输入有效的电子邮箱地址。')
    assert action_calls()==[]
    email.fill('bad-address');act(button);invalid(email,'Enter a valid email address.','请输入有效的电子邮箱地址。')
    email.fill('fixture@example.invalid')
    expect(email).to_have_attribute('aria-invalid','false')
    act(button);invalid(password,'Enter your password.','请输入密码。')
    password.fill('Synthetic-password-1')
    reveal=root.get_by_role('button',name='显示密码' if zh else 'Show password')
    act(reveal);expect(password).to_have_attribute('type','text')
    act(root.get_by_role('button',name='隐藏密码' if zh else 'Hide password'));expect(password).to_have_attribute('type','password')
    result('error','invalid_credentials');act(button)
    exact_message('Email or password is incorrect.','邮箱或密码不正确。')
    expect(password).to_have_value('')
    assert action_calls()==[{'kind':'login','email':'fixture@example.invalid','password':'Synthetic-password-1'}]
    act(root.get_by_role('button',name='创建账户' if zh else 'Create an account'))
    expect_title('Create an account','创建账户')
    assert password.count()==0 and confirm.count()==0
    result('accepted');email.fill('fixture@example.invalid')
    page.evaluate('window.__emailFixture.hold()')
    act(button);expect(button).to_be_disabled();expect(root).to_have_attribute('aria-busy','true')
    assert action_calls()[-1]=={'kind':'register','email':'fixture@example.invalid','locale':locale}
    assert len(action_calls())==2
    page.evaluate('window.__emailFixture.release()')
    expect_title('Check your email','查看邮件')
    expect(root.locator('.email-auth-status')).to_contain_text('如果该地址符合条件' if zh else 'If the address is eligible')
    assert 'fixture@example.invalid' not in root.inner_text()
    layout()
    act(button);expect_title('Sign in with email','使用邮箱登录')
    act(root.get_by_role('button',name='忘记密码？' if zh else 'Forgot password?'))
    expect_title('Reset your password','重置密码')
    assert password.count()==0
    email.fill('fixture@example.invalid');act(button)
    expect_title('Check your email','查看邮件')
    assert action_calls()[-1]=={'kind':'reset-request','email':'fixture@example.invalid','locale':locale}
    act(button)
    for entry in ('verify','reset'):
        goto_entry(entry)
        expect_title('Create your password' if entry=='verify' else 'Reset your password','设置密码' if entry=='verify' else '重置密码')
        assert email.count()==0
        expect(password).to_have_attribute('autocomplete','new-password')
        before=len(action_calls())
        password.fill('Synthetic-password-2');confirm.fill('different');act(button)
        invalid(confirm,'Passwords must match.','两次输入的密码不一致。')
        assert len(action_calls())==before
        confirm.fill('Synthetic-password-2');result('completed');act(button)
        expect_title('Account created' if entry=='verify' else 'Your password has been reset','账户已创建' if entry=='verify' else '密码已重置')
        assert action_calls()[-1]=={'kind':entry,'password':'Synthetic-password-2'}
        layout();act(button)
    email.fill('fixture@example.invalid');password.fill('Synthetic-password-3');result('authenticated');act(button)
    expect(password).to_have_value('')
    assert page.evaluate('window.__emailFixture.active') is True
    assert action_calls()[-1]=={'kind':'login','email':'fixture@example.invalid','password':'Synthetic-password-3'}
    assert page.locator('#account-fixture-root .account-panel').count()==0
    owner='verified-owner@example.invalid'
    page.evaluate("(email)=>window.__emailFixture.setAccount({email,provider:'email',googleLink:'available'})",owner)
    account=page.locator('.account-panel');expect(account).to_be_visible()
    expect(page.locator('#verified-account-email')).to_have_text(owner)
    expect(account.locator('.account-provider')).to_have_text('邮箱账户' if zh else 'Email account')
    link=account.get_by_role('button',name='绑定 Google 账户' if zh else 'Link Google account')
    act(link)
    field=page.locator('#account-link-password')
    expect(field).to_be_focused()
    send=account.get_by_role('button',name='继续前往 Google' if zh else 'Continue to Google')
    act(send)
    expect(field).to_have_attribute('aria-invalid','true')
    expect(field).to_be_focused()
    exact_message('Enter your password.','请输入密码。')
    assert page.evaluate('window.__emailFixture.linkCalls')==[]
    act(account.get_by_role('button',name='取消' if zh else 'Cancel'))
    expect(link).to_be_focused();assert field.count()==0
    act(link);field.fill('Synthetic-link-password');act(send)
    exact_message('Email or password is incorrect.','邮箱或密码不正确。');expect(field).to_have_value('')
    assert page.evaluate('window.__emailFixture.linkCalls')==[{'email':owner,'password':'Synthetic-link-password'}]
    assert account.locator('.account-linked').count()==0
    page.evaluate("window.__emailFixture.linkReply('redirecting')")
    field.fill('Synthetic-link-password-2');act(send)
    expect(account.get_by_role('button',name='正在等待 Google 登录…' if zh else 'Waiting for Google sign-in…')).to_be_disabled()
    expect(field).to_have_value('')
    assert account.locator('.account-linked').count()==0
    assert page.evaluate('window.__emailFixture.linkCalls')[-1]=={'email':owner,'password':'Synthetic-link-password-2'}
    page.evaluate("(email)=>window.__emailFixture.setAccount({email,provider:'email',googleLink:'linked'})",owner)
    expect(account.locator('.account-linked')).to_have_text('已绑定 Google' if zh else 'Google is linked')
    assert link.count()==0 and field.count()==0
    second='second-verified@example.invalid'
    page.evaluate("(email)=>window.__emailFixture.setAccount({email,provider:'google',googleLink:'unavailable'})",second)
    expect(page.locator('#verified-account-email')).to_have_text(second)
    assert owner not in account.inner_text() and link.count()==0 and field.count()==0
    page.evaluate('window.__emailFixture.setAccount(null)')
    expect(account).to_have_count(0)
    assert page.evaluate('localStorage.length===0&&sessionStorage.length===0') is True
    assert not page.context.cookies()
    assert not native and not errors,(native,errors)
    assert set(requests)=={ORIGIN+'/',ORIGIN+'/fixture.js',ORIGIN+'/fixture.css'},requests
    print('PASS dormant synthetic email forms, generic response, no storage/network',engine,locale,width,scheme,flush=True)
engine=sys.argv[1]
assert engine in ('chromium','webkit')
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,h in [(320,720),(390,844),(1440,960)]:
        for locale in ('en','zh-CN'):
            for scheme in ('light','dark'):
                context=browser.new_context(locale=locale,color_scheme=scheme,viewport={'width':w,'height':h},is_mobile=w<400,has_touch=w<400)
                check(context.new_page(),locale,w,scheme,engine)
                context.close()
    browser.close()
