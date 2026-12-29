"""Mobile dashboard tests using real WebKit and Chromium engines; no real account/network."""
from pathlib import Path
import json
import os
import sys
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "web/index.html").read_text(encoding="utf-8")
CSS = (ROOT / "web/dashboard.css").read_text(encoding="utf-8")
JS = (ROOT / "web/dashboard.js").read_text(encoding="utf-8")
THEME = (ROOT / "web/theme-init.js").read_text(encoding="utf-8")
ICON = (ROOT / "assets/ai-commander.svg").read_text(encoding="utf-8")
ORIGIN = "https://dashboard.test"
WIDTHS = [(320,568),(375,667),(390,844),(430,932),(768,1024)]
OUT = Path("dashboard-mobile-screenshots")
OUT.mkdir(exist_ok=True)

def fixture(page):
    state = {"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}
    devices = [{"device_name":"Fixture desktop","id":"fixture-1","status":"online"},
               {"device_name":"开发服务器 Test-Server","id":"fixture-2","status":"offline"}]
    requests = []
    def route(r):
        q = r.request
        if not q.url.startswith(ORIGIN + "/"):
            r.abort()
            return
        path = q.url[len(ORIGIN):]
        if path == "/":
            r.fulfill(content_type="text/html",body=HTML,headers={
                "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'"})
            return
        if path == "/assets/theme-init.js":
            r.fulfill(content_type="text/javascript",body=THEME)
            return
        if path == "/assets/commander-icon.svg":
            r.fulfill(content_type="image/svg+xml",body=ICON)
            return
        if path == "/assets/dashboard.js":
            r.fulfill(content_type="text/javascript",body=JS)
            return
        if path == "/assets/dashboard.css":
            r.fulfill(content_type="text/css",body=CSS)
            return
        body = q.post_data_json if q.method == "POST" and q.headers.get("content-type","").startswith("application/json") else None
        requests.append((path,q.method,body,q.headers,q.post_data))
        if path == "/admin/session":
            data = state
        elif path == "/devices":
            data = devices
        elif path == "/device/verify":
            if body["user_code"] == "BADBADBADBAD":
                r.fulfill(status=400, content_type="application/json", body='{"error":"fixture-private"}')
                return
            data = {"device_name":"Fixture paired computer","user_code":body["user_code"]}
        elif path == "/device/approve":
            data = {"approved":True}
        elif path == "/device/disconnect":
            devices[0]["status"] = "offline"
            data = {"isError":False}
        elif path == "/device/revoke":
            devices.pop(1)
            data = {"ok":True}
        elif path == "/signin/logout":
            state["authenticated"] = False
            data = {"ok":True}
        else:
            r.fulfill(status=404,body="")
            return
        r.fulfill(content_type="application/json",body=json.dumps(data))
    page.route("**/*",route)
    return state,requests

def assert_layout(page, label, touch=True):
    metrics = page.evaluate("""() => {
      const viewport = document.documentElement.clientWidth;
      const visible = e => !!(e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden');
      const selectors = '#app article, #signin, #pair-code, #endpoint, #install-command, button, .login-link';
      const bad = [...document.querySelectorAll(selectors)].filter(visible).flatMap(e => {
        const box=e.getBoundingClientRect();
        const outside=box.left < -1 || box.right > viewport+1;
        return outside?[e.id || e.textContent || e.tagName]:[];
      });
      const small = [...document.querySelectorAll('button,.login-link')].filter(visible)
        .filter(e=>e.getBoundingClientRect().height<43.5 || e.getBoundingClientRect().width<39)
        .map(e=>e.id||e.textContent);
      return {viewport, documentWidth:document.documentElement.scrollWidth,
          bodyWidth:document.body.scrollWidth, bad, small};
    }""")
    assert metrics["documentWidth"] <= metrics["viewport"]+1 and metrics["bodyWidth"] <= metrics["viewport"]+1, (label,metrics)
    assert not metrics["bad"], (label,metrics)
    if touch:
        assert not metrics["small"], (label,metrics)
    if page.locator("#app").is_visible():
        lines=page.evaluate("""() => {
          const result={};
          for (const selector of ['#reload [data-i18n="Refresh"]','#device-count']){
            const element=document.querySelector(selector);
            const range=document.createRange();
            range.selectNodeContents(element);
            result[selector]=[...range.getClientRects()].map(r=>({top:r.top,height:r.height}));
          }
          return result;
        }""")
        for selector,rects in lines.items():
            assert len(rects)==1,(label,selector,"label wrapped across lines",rects)

def text_scaling(page):
    # Simulate increased text metrics, without pretending to change the device's OS setting.
    page.evaluate("""() => {
      const nodes = [...document.querySelectorAll('body, body *')].filter(n => n instanceof HTMLElement);
      const sizes = nodes.map(n => parseFloat(getComputedStyle(n).fontSize));
      nodes.forEach((n,i) => { if (Number.isFinite(sizes[i])) n.style.fontSize = sizes[i]*2+'px'; });
    }""")

def mobile_matrix(browser, engine, device):
    count=0
    for width,height in WIDTHS:
        for landscape in (False,True):
            w,h = (height,width) if landscape else (width,height)
            for lang in ("en-US","zh-CN"):
                settings={**device, "has_touch":True, "locale":lang, "viewport":{"width":w,"height":h},
                          "screen":{"width":w,"height":h}}
                with_browser = browser.new_context(**settings)
                page = with_browser.new_page()
                state,requests = fixture(page)
                errors=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                page.on("requestfailed",lambda request:print("synthetic request failed",request.method,request.url,request.failure,flush=True))
                page.add_init_script("""Object.defineProperty(navigator, 'clipboard', {configurable:true,value:{writeText:async text=>{window.__installerCopied=text;}}});""")
                page.goto(ORIGIN+"/")
                page.locator("#app").wait_for(state="visible")
                expected="zh-CN" if lang=="zh-CN" else "en"
                assert page.locator("html").get_attribute("lang")==expected
                assert page.locator("meta[name=viewport]").get_attribute("content")=="width=device-width, initial-scale=1, viewport-fit=cover"
                capabilities = page.evaluate("""() => ({
                    coarse:matchMedia('(pointer:coarse)').matches,
                    anyCoarse:matchMedia('(any-pointer:coarse)').matches,
                    fine:matchMedia('(pointer:fine)').matches,
                    maxTouchPoints:navigator.maxTouchPoints,
                    touchEvent:typeof TouchEvent!=='undefined',
                    pointerEvent:typeof PointerEvent!=='undefined'
                })""")
                print("emulation capabilities",engine,w,h,expected,capabilities,flush=True)
                # Chromium's Android descriptor reports coarse and touch points. Desktop
                # WebKit's iOS simulation may expose different capability metadata; below
                # require real browser-dispatched touch and click events regardless.
                if engine=="chromium":
                    assert capabilities["coarse"] and capabilities["maxTouchPoints"]>0,(engine,w,h,capabilities)
                assert_layout(page,(engine,w,h,expected))
                for platform in ("windows","linux"):
                    page.locator("#install-"+platform).tap()
                    assert page.locator("#install-"+platform).get_attribute("aria-pressed")=="true"
                    command=page.locator("#install-command").inner_text()
                    expected_command="curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh" if platform=="linux" else "irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"
                    assert command==expected_command,(platform,command)
                    assert "https://ai-commander.hcsi.cc/install/" in command
                    page.locator("#copy-install").tap()
                    expect(page.locator("#copy-install")).to_have_text("已复制" if expected=="zh-CN" else "Copied")
                    assert page.locator("#message").text_content()==""
                    assert page.evaluate("window.__installerCopied")==command
                    assert_layout(page,(engine,w,h,expected,platform))
                page.locator("#pair-open").tap()
                assert page.locator("#pair-code").evaluate("e=>parseFloat(getComputedStyle(e).fontSize)")>=16
                assert page.locator("#pair-code").get_attribute("autocapitalize")=="characters"
                assert page.locator("#pair-code").get_attribute("spellcheck")=="false"
                page.locator(".pair-dialog button:visible").filter(has_text="取消" if expected=="zh-CN" else "Cancel").tap()
                assert page.locator("#endpoint").evaluate("e=>e.readOnly && e.value")==ORIGIN+"/mcp"
                # Real touch tap on language control followed by reload persistence.
                alternate="en" if expected=="zh-CN" else "zh-CN"
                page.evaluate("""() => {
                  window.__mobileProof={touches:0,clicks:0,pointers:[]};
                  document.addEventListener('touchstart',e=>{
                    if(e.isTrusted)window.__mobileProof.touches++;
                  },{passive:true,once:true});
                  document.addEventListener('pointerdown',e=>{
                    if(e.isTrusted)window.__mobileProof.pointers.push(e.pointerType);
                  },{once:true});
                  document.addEventListener('click',e=>{
                    if(e.isTrusted)window.__mobileProof.clicks++;
                  },{once:true});
                }""")
                page.locator('#language-trigger').tap()
                page.locator("#lang-en" if alternate=="en" else "#lang-zh").tap()
                assert page.locator("html").get_attribute("lang")==alternate
                evidence=page.evaluate("window.__mobileProof")
                print("trusted touch/click evidence",engine,w,h,expected,evidence,flush=True)
                assert evidence["touches"]>0 and evidence["clicks"]>0,(engine,w,h,capabilities,evidence)
                if evidence["pointers"]:
                    assert all(t=="touch" for t in evidence["pointers"]),(engine,w,h,capabilities,evidence)
                assert_layout(page,(engine,w,h,alternate))
                # Let the real periodic same-origin device refresh finish before
                # navigation. WebKit can otherwise abort an in-flight old-document
                # route at reload with an access-control-check error. Do not mock,
                # disable, or ignore failed requests; prove the next real poll.
                with page.expect_response(lambda response: response.url==ORIGIN+"/devices"
                        and response.request.method=="GET",timeout=10000) as polling:
                    pass
                response=polling.value
                assert response.status==200
                response.finished()
                assert response.json()[0]["id"]=="fixture-1"
                assert not errors,errors
                page.reload()
                page.locator("#app").wait_for(state="visible")
                assert page.locator("html").get_attribute("lang")==alternate
                if width in (320,390,768):
                    # One screenshot for each engine / language / orientation, after persistence.
                    page.screenshot(path=OUT/f"{engine}-{w}x{h}-{alternate}.png",full_page=True)
                if width==320 and not landscape:
                    text_scaling(page)
                    assert_layout(page,(engine,w,h,alternate,"200%-text-metrics"),touch=False)
                assert not errors,errors
                with_browser.close()
                count+=1
    print(f"{engine} matrix PASS {count} touch contexts")

def interaction(browser, engine, device, lang):
    context=browser.new_context(**{**device,"has_touch":True,"locale":lang,"viewport":{"width":390,"height":844},
        "screen":{"width":390,"height":844}})
    page=context.new_page()
    state,requests=fixture(page)
    errors=[]
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.goto(ORIGIN+"/")
    page.locator("#app").wait_for(state="visible")
    # Touch tap, input focus, and a shrunk viewport approximate the geometry of a keyboard;
    # an actual virtual keyboard cannot be launched by desktop Playwright emulation.
    page.locator("#pair-open").tap()
    pair=page.locator("#pair-code")
    pair.tap()
    assert pair.evaluate("e=>e===document.activeElement")
    page.set_viewport_size({"width":390,"height":500})
    pair.scroll_into_view_if_needed()
    assert_layout(page,(engine,lang,"reduced-height"))
    pair.fill("badbadbadbad")
    page.locator("#pair-form button").tap()
    page.locator(".pair-local-error").filter(has_text="400").wait_for()
    assert "fixture-private" not in page.locator(".pair-local-error").inner_text()
    pair.fill(" abcdef123456 ")
    page.locator("#pair-form button").tap()
    page.locator("#pair-confirm").wait_for(state="visible")
    assert page.locator("#pair-name").inner_text()=="Fixture paired computer · ABCDEF123456"
    assert_layout(page,(engine,lang,"confirm"))
    page.locator("#pair-cancel").tap()
    assert page.locator("#pair-confirm").is_hidden()
    page.locator("#pair-form button").tap()
    page.locator("#pair-confirm").wait_for(state="visible")
    page.locator("#pair-approve").tap()
    assert page.locator("#pair-confirm").is_hidden()
    page.locator("#message").filter(has_text="设备已授权" if lang=="zh-CN" else "Authorized.").wait_for()
    expect(page.locator(".pair-dialog")).to_be_hidden()
    page.set_viewport_size({"width":844,"height":390})
    assert_layout(page,(engine,lang,"orientation changed"))
    # The app's accessible confirmation is not a browser-native dialog.
    native_dialogs=[]
    page.on("dialog",lambda d:(native_dialogs.append(d.message),d.dismiss()))
    page.locator(".row").filter(has=page.locator(".badge.online")).locator(".device-menu summary").tap()
    disconnect=page.get_by_role("button",name="断开连接" if lang=="zh-CN" else "Disconnect",exact=True)
    disconnect.tap()
    expect(page.get_by_role("alertdialog")).to_be_visible()
    expect(page.locator("#device-action-cancel")).to_be_focused()
    page.locator("#device-action-cancel").tap()
    expect(page.get_by_role("alertdialog")).to_be_hidden()
    expect(disconnect).to_be_focused()
    assert not [q for q in requests if q[0]=="/device/disconnect"]
    disconnect.tap()
    expect(page.get_by_role("alertdialog")).to_be_visible()
    page.locator("#device-action-confirm").tap()
    expect(page.get_by_role("alertdialog")).to_be_hidden()
    disconnect.wait_for(state="hidden")
    page.locator(".row").nth(1).locator(".device-menu summary").tap()
    revoke=page.locator(".row").nth(1).get_by_role("button",name="撤销授权" if lang=="zh-CN" else "Revoke",exact=True)
    revoke.nth(1).tap()
    expect(page.get_by_role("alertdialog")).to_be_visible()
    page.locator("#device-action-confirm").tap()
    expect(page.get_by_role("alertdialog")).to_be_hidden()
    assert not native_dialogs,native_dialogs
    page.locator("#device-count").filter(has_text="1").wait_for()
    page.locator("#reload").tap()
    page.locator("#signout").tap()
    page.locator("#signin").wait_for(state="visible")
    assert page.locator("#app").is_hidden() and page.locator("#message").text_content()==""
    assert_layout(page,(engine,lang,"signin landscape"))
    page.set_viewport_size({"width":320,"height":568})
    assert_layout(page,(engine,lang,"signin portrait"))
    page.screenshot(path=OUT/f"{engine}-signin-{lang}.png",full_page=True)
    assert not errors,errors
    assert [q[2] for q in requests if q[0]=="/device/verify"]==[{"user_code":"BADBADBADBAD"},{"user_code":"ABCDEF123456"},{"user_code":"ABCDEF123456"}]
    assert [q[2] for q in requests if q[0]=="/device/approve"]==[{"user_code":"ABCDEF123456"}]
    assert [q[2] for q in requests if q[0]=="/device/disconnect"]==[{"device_id":"fixture-1"}]
    assert [q[2] for q in requests if q[0]=="/device/revoke"]==[{"device_id":"fixture-2"}]
    assert [q[4] for q in requests if q[0]=="/signin/logout"]==["csrf=fixture-csrf&consent_id="]
    for path,method,body,headers,post in requests:
        if path.startswith("/device/"):
            assert method=="POST" and headers.get("x-aic-csrf")=="fixture-csrf"
    context.close()
    print(f"{engine} {lang} interaction PASS: touch/focus/shrink/rotate/dialog/cancel/verify/authorize/revoke/signout")

if __name__=="__main__":
    engine=sys.argv[1]
    assert engine in ("webkit","chromium")
    with sync_playwright() as p:
        browser = getattr(p,engine).launch()
        # Both are mobile emulations of native rendering engines, not physical phones.
        device = p.devices["iPhone 13" if engine=="webkit" else "Pixel 7"].copy()
        device.pop("default_browser_type",None)
        mobile_matrix(browser,engine,device)
        for lang in ("en-US","zh-CN"):
            interaction(browser,engine,device,lang)
        browser.close()
        print("PASS all synthetic mobile checks",engine)
