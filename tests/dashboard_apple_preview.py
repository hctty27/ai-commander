"""Actual browser screenshots of the redesign using synthetic dashboard data only."""
from pathlib import Path
import json
import sys
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
ORIGIN="https://dashboard.test"
HTML=(ROOT/"web/index.html").read_text(encoding="utf-8")
CSS=(ROOT/"web/dashboard.css").read_text(encoding="utf-8")
JS=(ROOT/"web/dashboard.js").read_text(encoding="utf-8")
OUT=Path("apple-dashboard-preview")
OUT.mkdir(exist_ok=True)

def visual_fixture(page,lang):
    state={"authenticated":False,"empty":False}
    requests=[]
    devices=[
        {"device_name":"示例设备 · 开发工作站" if lang=="zh-CN" else "Demo · Development workstation",
         "id":"demo-7b7942ce","status":"online"},
        {"device_name":"示例设备 · 家用服务器" if lang=="zh-CN" else "Demo · Home server",
         "id":"demo-5f513a91","status":"offline"},
    ]
    def route(r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        requests.append((q.method,path))
        if path=="/":
            r.fulfill(content_type="text/html",body=HTML,headers={
               "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'"})
        elif path=="/assets/dashboard.css":
            r.fulfill(content_type="text/css",body=CSS)
        elif path=="/assets/dashboard.js":
            r.fulfill(content_type="text/javascript",body=JS)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({
                "mode":"oidc","authenticated":state["authenticated"],"csrf":"fixture-only","mock":False}))
        elif path=="/devices":
            assert state["authenticated"]
            r.fulfill(content_type="application/json",body=json.dumps([] if state["empty"] else devices))
        else:
            r.abort()
    page.route("**/*",route)
    return state,requests

def check_layout(page,label):
    evidence=page.evaluate("""() => {
      const viewport=document.documentElement.clientWidth;
      const visible=e=>!!(e.getClientRects().length);
      const elements=[...document.querySelectorAll('.header-inner,.card,.row,.command-box,#install-command,button,input,.login-link')].filter(visible);
      const bad=elements.filter(e=>{const b=e.getBoundingClientRect();return b.left<-1||b.right>viewport+1}).map(e=>e.id||e.className);
      return {viewport,width:document.documentElement.scrollWidth,body:document.body.scrollWidth,bad,
        bg:getComputedStyle(document.documentElement).getPropertyValue('--bg').trim(),
        color:getComputedStyle(document.body).color};
    }""")
    assert not evidence["bad"] and evidence["width"]<=evidence["viewport"]+1 and evidence["body"]<=evidence["viewport"]+1,(label,evidence)
    return evidence

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,h in [(1440,980),(390,844),(320,720)]:
        for lang in ("zh-CN","en"):
            for scheme in ("light","dark"):
                options={"locale":lang,"color_scheme":scheme,"reduced_motion":"reduce",
                         "viewport":{"width":w,"height":h},"screen":{"width":w,"height":h}}
                if w<400:options.update({"has_touch":True,"is_mobile":True,"device_scale_factor":1})
                context=browser.new_context(**options)
                page=context.new_page()
                errors=[]
                page.on("pageerror",lambda e:errors.append(str(e)))
                state,requests=visual_fixture(page,lang)
                page.goto(ORIGIN+"/")
                page.locator("#oidc-auth").wait_for(state="visible")
                assert page.locator("#oidc-link").inner_text()==("使用 Google 账号登录" if lang=="zh-CN" else "Sign in with Google")
                signin_text=page.locator("body").inner_text()
                assert not any(word in signin_text.lower() for word in ("beta","preview","测试版","预览版")),signin_text
                label=f"{engine}-{w}-{lang}-{scheme}"
                style=check_layout(page,label+"-signin")
                assert style["bg"]==("#11141d" if scheme=="dark" else "#f2f4f8"),(label,style)
                if w!=320:page.screenshot(path=OUT/f"{label}-signin.png",animations="disabled",full_page=True)
                state["authenticated"]=True
                page.reload()
                page.locator("#app").wait_for(state="visible")
                assert page.locator("#device-count").inner_text()==("2 台设备" if lang=="zh-CN" else "2 devices")
                assert page.locator(".row").count()==2 and page.locator(".badge.online").count()==1
                visible=page.locator("body").inner_text()
                assert not any(word in visible.lower() for word in ("beta","preview","测试版","预览版")),visible
                assert ("默认仅可读取专用 aic-allowed 目录" if lang=="zh-CN" else "Default: read-only access to the dedicated aic-allowed directory.") in visible
                assert ("关闭终端后设备离线" if lang=="zh-CN" else "Closing the terminal takes the device offline.") in visible
                assert page.locator("#install-command").text_content()=="curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh"
                check_layout(page,label+"-dashboard")
                page.screenshot(path=OUT/f"{label}-dashboard.png",animations="disabled",full_page=True)
                page.locator("#install-windows").click()
                assert page.locator("#install-command").text_content()=="irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"
                check_layout(page,label+"-windows")
                if w==390 and lang=="zh-CN":page.screenshot(path=OUT/f"{label}-windows.png",animations="disabled",full_page=True)
                page.locator("#copy-install").focus()
                assert page.evaluate("document.activeElement.id")=="copy-install"
                state["empty"]=True
                page.locator("#reload").click()
                page.locator(".empty").wait_for(state="visible")
                assert page.locator(".row").count()==0
                check_layout(page,label+"-empty")
                if w==1440 and lang=="zh-CN":page.screenshot(path=OUT/f"{label}-empty.png",animations="disabled",full_page=True)
                assert not errors,errors
                assert all(method=="GET" and path in ["/","/assets/dashboard.css","/assets/dashboard.js","/admin/session","/devices"] for method,path in requests),requests
                print("PASS",label,"actual simulated sign-in/dashboard/empty/windows command",flush=True)
                context.close()
    browser.close()
