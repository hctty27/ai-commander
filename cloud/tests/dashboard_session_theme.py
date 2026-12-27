"""Actual browser slow session loading, early theme state and compact controls; no real account."""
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
KEY="ai-commander.dashboard.theme"
SESSION={"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}
ROWS=[{"device_name":"Fixture workstation","id":"fixture-1","status":"online"}]
OBSERVER="""window.__signinSeen=false;
new MutationObserver(()=>{
 const signin=document.getElementById('signin');
 if(signin&&!signin.hidden)window.__signinSeen=true;
}).observe(document,{subtree:true,childList:true,attributes:true,attributeFilter:['hidden']});"""

class Fixture:
    def __init__(self,page,session=SESSION,hold=()):
        self.page=page;self.session=session;self.hold=set(hold);self.pending={};self.requests=[]
        self.errors=[]
        page.on("pageerror",lambda e:self.errors.append(str(e)))
        page.add_init_script(OBSERVER)
        page.route("**/*",self.route)
    def route(self,r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        self.requests.append((q.method,path))
        assert q.method=="GET",(q.method,path)
        if path in self.hold:
            assert path not in self.pending,path
            self.pending[path]=r
            return
        self.reply(path,r)
    def reply(self,path,r,status=200):
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(status=status,content_type=mime,body=body,headers=headers)
        elif path=="/admin/session":
            r.fulfill(status=status,content_type="application/json",body=json.dumps(self.session))
        elif path=="/devices":
            r.fulfill(status=status,content_type="application/json",body=json.dumps(ROWS))
        else:
            raise AssertionError(("unexpected request",path))
    def release(self,path,status=200):
        assert path in self.pending,(path,list(self.pending),self.requests)
        self.hold.remove(path);r=self.pending.pop(path)
        self.reply(path,r,status)

def loading(page):
    expect(page.locator("#session-loading")).to_be_visible()
    expect(page.locator("#signin")).to_be_hidden()
    expect(page.locator("#app")).to_be_hidden()
    assert not page.evaluate("window.__signinSeen")

def open_theme(page,touch):
    button=page.locator("#theme-trigger")
    if touch:button.tap()
    else:button.click()
    expect(page.get_by_role("menu")).to_be_visible()

def theme(page,mode,touch):
    open_theme(page,touch)
    item=page.locator("#theme-"+mode)
    if touch:item.tap()
    else:item.click()
    expect(page.get_by_role("menu")).to_be_hidden()

def check_theme(page,mode,dark):
    html=page.locator("html")
    if mode=="system":assert html.get_attribute("data-theme") is None
    else:expect(html).to_have_attribute("data-theme",mode)
    assert page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--bg').trim()")==("#11141d" if dark else "#f2f4f8")
    assert page.evaluate("getComputedStyle(document.documentElement).colorScheme")==("dark" if dark else "light dark" if mode=="system" else "light")

def layout(page,label):
    result=page.evaluate("""() => {
      const v=document.documentElement.clientWidth;
      const controls=[...document.querySelectorAll('.header-inner,.brand,#theme-trigger,#language-trigger,#signout')].filter(e=>e.getClientRects().length);
      return {v,width:document.documentElement.scrollWidth,bad:controls.filter(e=>{const b=e.getBoundingClientRect();return b.left<-1||b.right>v+1}).map(e=>e.id||e.className)};
    }""")
    assert result["width"]<=result["v"]+1 and not result["bad"],(label,result)

def active(browser,engine,w,locale):
    touch=w<400
    context=browser.new_context(locale=locale,color_scheme="light",viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=context.new_page();f=Fixture(page,hold=("/admin/session","/devices"))
    page.goto(ORIGIN+"/",wait_until="domcontentloaded")
    page.wait_for_timeout(300);loading(page)
    f.release("/admin/session")
    page.wait_for_timeout(300);loading(page)
    f.release("/devices")
    expect(page.locator("#app")).to_be_visible()
    expect(page.locator("#session-loading")).to_be_hidden()
    expect(page.locator("#signin")).to_be_hidden()
    assert not page.evaluate("window.__signinSeen"),"active session exposed login"
    assert page.locator('link[rel="icon"]').get_attribute("href")=="/assets/commander-icon.svg"
    assert page.locator('script[src="/assets/theme-init.js"]').count()==1
    layout(page,(engine,w,locale))
    check_theme(page,"system",False)
    expected="主题: 跟随系统" if locale=="zh-CN" else "Theme: Follow system"
    assert page.locator("#theme-trigger").get_attribute("aria-label")==expected
    theme(page,"dark",touch);check_theme(page,"dark",True)
    assert page.evaluate("localStorage.getItem('ai-commander.dashboard.theme')")=="dark"
    assert page.locator("#theme-trigger").get_attribute("aria-label")==("主题: 深色" if locale=="zh-CN" else "Theme: Dark")
    # Prove the parser-blocking bootstrap applies the saved preference *before*
    # the deferred dashboard bundle runs, not after a light flash.
    f.hold.add("/assets/dashboard.js")
    page.reload(wait_until="commit")
    expect(page.locator("html")).to_have_attribute("data-theme","dark")
    expect(page.locator("html")).to_have_css("color-scheme","dark")
    expect(page.locator("#session-loading")).to_be_visible()
    assert page.locator("#theme-trigger").count()==0
    page.wait_for_timeout(200);loading(page)
    f.release("/assets/dashboard.js")
    expect(page.locator("#app")).to_be_visible()
    assert not page.evaluate("window.__signinSeen")
    check_theme(page,"dark",True)
    if touch:theme(page,"light",touch)
    else:
        trigger=page.locator("#theme-trigger")
        trigger.focus();trigger.press("Enter")
        expect(page.get_by_role("menu")).to_be_visible()
        item=page.locator("#theme-light");item.focus();item.press("Enter")
        expect(page.get_by_role("menu")).to_be_hidden()
        expect(trigger).to_be_focused(timeout=3000)
    check_theme(page,"light",False)
    page.emulate_media(color_scheme="dark");check_theme(page,"light",False)
    theme(page,"system",touch);check_theme(page,"system",True)
    assert page.evaluate("localStorage.getItem('ai-commander.dashboard.theme')") is None
    page.emulate_media(color_scheme="light");check_theme(page,"system",False)
    assert not f.errors,f.errors
    print("PASS delayed active no login flash, early persisted theme, auto change, accessible controls",engine,w,locale,flush=True)
    context.close()

def unauth_and_errors(browser,engine):
    for session in ({"mode":"oidc","authenticated":False,"mock":False},{"mode":"local","authenticated":False}):
        context=browser.new_context(locale="zh-CN");page=context.new_page()
        f=Fixture(page,session,hold=("/admin/session",))
        page.goto(ORIGIN+"/",wait_until="domcontentloaded");page.wait_for_timeout(300);loading(page)
        f.release("/admin/session")
        expect(page.locator("#signin")).to_be_visible()
        expect(page.locator("#session-loading")).to_be_hidden()
        expect(page.locator("#app")).to_be_hidden()
        expect(page.locator("#oidc-auth" if session["mode"]=="oidc" else "#local-auth")).to_be_visible()
        assert not f.errors,f.errors
        context.close()
    for timeout in (False,True):
        context=browser.new_context(locale="en");page=context.new_page()
        f=Fixture(page,hold=("/admin/session",))
        page.goto(ORIGIN+"/",wait_until="domcontentloaded");page.wait_for_timeout(250);loading(page)
        if not timeout:f.release("/admin/session",401)
        expect(page.locator("#retry")).to_be_visible(timeout=16000)
        expect(page.locator("#session-loading")).to_be_hidden()
        expect(page.locator("#app")).to_be_hidden()
        assert not f.errors,f.errors
        if timeout:
            # Browser canceled the deliberately unresolved old request.
            f.pending.pop("/admin/session",None);f.hold.remove("/admin/session")
        page.locator("#retry").click()
        expect(page.locator("#app")).to_be_visible()
        expect(page.locator("#signin")).to_be_hidden()
        assert not f.errors,f.errors
        print("PASS unauthorized/timeout retry",engine,timeout,flush=True)
        context.close()

def blocked_storage(browser,engine):
    context=browser.new_context(color_scheme="dark")
    page=context.new_page()
    page.add_init_script("for(const k of ['getItem','setItem','removeItem'])Object.defineProperty(Storage.prototype,k,{value(){throw Error('fixture storage blocked')}})")
    f=Fixture(page)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    check_theme(page,"system",True)
    theme(page,"light",False);check_theme(page,"light",False)
    page.reload();expect(page.locator("#app")).to_be_visible();check_theme(page,"system",True)
    assert not f.errors,f.errors
    context.close()
    print("PASS blocked-storage safe fallback",engine,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for width in (320,390,1440):
        for locale in ("en","zh-CN"):active(browser,engine,width,locale)
    unauth_and_errors(browser,engine)
    blocked_storage(browser,engine)
    browser.close()
