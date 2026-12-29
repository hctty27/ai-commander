"""Real browser dashboard validation without native required-field bubbles."""
from pathlib import Path
import json
import sys
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
ORIGIN="https://dashboard.test"
ASSETS={
    "/":("text/html",(ROOT/"web/index.html").read_text()),
    "/assets/dashboard.css":("text/css",(ROOT/"web/dashboard.css").read_text()),
    "/assets/dashboard.js":("text/javascript",(ROOT/"web/dashboard.js").read_text()),
    "/assets/theme-init.js":("text/javascript",(ROOT/"web/theme-init.js").read_text()),
    "/assets/commander-icon.svg":("image/svg+xml",(ROOT/"assets/ai-commander.svg").read_text()),
}
CODE="ABCDEF123456"
def fixture(page,local):
    calls=[];errors=[]
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.add_init_script("window.__nativeInvalid=0;document.addEventListener('invalid',()=>window.__nativeInvalid++,true)")
    def route(r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers);return
        if path=="/admin/session":
            data={"mode":"local","authenticated":False} if local else {"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}
        elif path=="/devices":
            if local:assert q.headers.get("authorization")=="Bearer fixture-owner"
            calls.append(("devices",q.method))
            data=[]
        elif path=="/device/verify":
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            body=q.post_data_json;calls.append(("verify",body))
            if body["user_code"]=="BADBADBADBAD":
                r.fulfill(status=400,content_type="application/json",body='{"error":"fixture-private"}');return
            data={"device_name":"Fixture device","user_code":body["user_code"]}
        else:raise AssertionError(("unexpected",path))
        r.fulfill(content_type="application/json",body=json.dumps(data))
    page.route("**/*",route)
    return calls,errors

def check_hidden_error(page,field,id_,text):
    expect(field).to_have_attribute("aria-invalid","true")
    expect(field).to_have_attribute("aria-describedby",id_)
    expect(field).to_be_focused()
    expect(page.locator("#message")).to_have_text(text)
    error=page.locator("#"+id_)
    expect(error).to_have_text(text)
    box=error.bounding_box()
    assert box and box["width"]<=1 and box["height"]<=1,box
    assert page.evaluate("window.__nativeInvalid")==0
    assert page.locator("#message").evaluate("e=>getComputedStyle(e).position")=="fixed"

def test_pair(browser,engine,width,locale,scheme):
    touch=width<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":width,"height":844},is_mobile=touch,has_touch=touch)
    page=context.new_page();calls,errors=fixture(page,False)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    (page.locator("#pair-open").tap() if touch else page.locator("#pair-open").click())
    field=page.locator("#pair-code");button=page.locator("#pair-form button")
    assert page.locator("#pair-form").evaluate("e=>e.noValidate")
    assert field.evaluate("e=>e.required")
    def submit():
        if touch:button.tap()
        else:button.click()
    for value,empty in [("",True),("123",False),("GGGGGGGGGGGG",False),("123456789ABCD",False)]:
        field.fill(value);submit()
        text=("请输入验证码。" if zh else "Enter the verification code.") if empty else ("请输入 12 位验证码（0–9、A–F）。" if zh else "Use the 12-character code (0–9, A–F).")
        expect(page.locator("#pair-code-error")).to_be_visible()
        expect(page.locator("#pair-code-error")).to_have_text(text)
        expect(field).to_be_focused()
        assert field.get_attribute("aria-invalid")=="true"
        assert page.evaluate("window.__nativeInvalid")==0
        assert not [x for x in calls if x[0]=="verify"]
    field.fill("BADBADBADBAD")
    assert field.get_attribute("aria-invalid")=="false"
    assert field.get_attribute("aria-describedby") is None
    assert page.locator("#message").text_content()==""
    submit();expect(page.locator(".pair-local-error")).to_contain_text("400")
    assert "fixture-private" not in page.locator(".pair-local-error").inner_text()
    field.fill(" abcdef123456 ");submit()
    expect(page.locator("#pair-confirm")).to_be_visible()
    expect(page.locator("#pair-name")).to_have_text("Fixture device · "+CODE)
    assert [x[1] for x in calls if x[0]=="verify"]==[{"user_code":"BADBADBADBAD"},{"user_code":CODE}]
    assert field.get_attribute("aria-invalid")=="false"
    assert not errors,errors
    context.close()
    print("PASS app-owned empty/malformed/valid and server rejection",engine,width,locale,scheme,flush=True)

def test_local(browser,engine,locale):
    zh=locale=="zh-CN";context=browser.new_context(locale=locale,viewport={"width":390,"height":844},is_mobile=True,has_touch=True)
    page=context.new_page();calls,errors=fixture(page,True)
    page.goto(ORIGIN+"/");expect(page.locator("#local-auth")).to_be_visible()
    field=page.locator("#credential");button=page.locator('#signin-form [type="submit"]')
    assert page.locator("#signin-form").evaluate("e=>e.noValidate") and field.evaluate("e=>e.required")
    field.fill("");button.tap()
    check_hidden_error(page,field,"credential-error","请输入凭据" if zh else "Enter your credential")
    assert not calls
    field.fill("   ");button.tap()
    check_hidden_error(page,field,"credential-error","请输入凭据" if zh else "Enter your credential")
    assert not calls
    field.fill("fixture-owner")
    assert field.get_attribute("aria-invalid")=="false" and field.get_attribute("aria-describedby") is None
    assert page.locator("#message").text_content()==""
    button.tap();expect(page.locator("#app")).to_be_visible()
    assert calls==[("devices","GET")]
    assert not errors,errors
    context.close()
    print("PASS local credential validation and exact authentication",engine,locale,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for width,locale,scheme in [(320,"en","light"),(320,"zh-CN","dark"),(390,"en","dark"),(390,"zh-CN","light"),(1440,"en","light"),(1440,"zh-CN","dark")]:
        test_pair(browser,engine,width,locale,scheme)
    for locale in ("en","zh-CN"):test_local(browser,engine,locale)
    browser.close()
