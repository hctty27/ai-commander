"""Actual browser connector clarity and copy, synthetic origins only."""
from pathlib import Path
import json
import sys
from playwright.sync_api import sync_playwright, expect

ROOT=Path(__file__).resolve().parents[1]
ASSETS={
    "/":("text/html",(ROOT/"web/index.html").read_text()),
    "/assets/dashboard.css":("text/css",(ROOT/"web/dashboard.css").read_text()),
    "/assets/dashboard.js":("text/javascript",(ROOT/"web/dashboard.js").read_text()),
    "/assets/theme-init.js":("text/javascript",(ROOT/"web/theme-init.js").read_text()),
    "/assets/commander-icon.svg":("image/svg+xml",(ROOT/"assets/ai-commander.svg").read_text()),
}

def check(browser,engine,origin,local,width,locale):
    touch=width<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,viewport={"width":width,"height":844},is_mobile=touch,has_touch=touch)
    page=context.new_page();errors=[];requests=[]
    page.on("pageerror",lambda e:errors.append(str(e)))
    page.add_init_script("""Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async value=>{window.__connectorCopied=value}}});""")
    def route(r):
        q=r.request
        assert q.url.startswith(origin+"/"),q.url
        path=q.url[len(origin):];requests.append((q.method,path))
        assert q.method=="GET",(q.method,path)
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({"mode":"oidc","authenticated":True,"csrf":"fixture-only","mock":False}))
        elif path=="/devices":
            r.fulfill(content_type="application/json",body="[]")
        else:raise AssertionError(("unexpected",path))
    page.route("**/*",route)
    page.goto(origin+"/");expect(page.locator("#app")).to_be_visible()
    endpoint=page.locator("#endpoint")
    expect(endpoint).to_have_value(origin+"/mcp")
    assert endpoint.evaluate("e=>e.readOnly")
    note=page.locator("#endpoint-notice")
    if local:
        expect(note).to_have_text("当前预览使用本地回环地址，未启用公网部署。" if zh else "This preview uses a loopback address. Public deployment is not enabled.")
        expect(endpoint).to_have_attribute("aria-describedby","endpoint-notice")
    else:
        assert note.count()==0 and endpoint.get_attribute("aria-describedby") is None
        card=page.locator(".connector-card").inner_text()
        assert "添加远程 MCP 连接器时，复制此地址。" not in card
        assert "Copy this URL when adding a remote MCP connector." not in card
    copy=page.locator("#copy-endpoint")
    expect(copy).to_have_text("复制" if zh else "Copy")
    if touch:copy.tap()
    else:copy.click()
    expect(page.locator("#message")).to_have_text("已复制" if zh else "Copied")
    assert page.evaluate("window.__connectorCopied")==origin+"/mcp"
    trigger=page.locator("#language-trigger")
    if touch:trigger.tap()
    else:trigger.click()
    choice=page.locator("#lang-en" if zh else "#lang-zh")
    if touch:choice.tap()
    else:choice.click()
    expect(copy).to_have_text("Copy" if zh else "复制")
    expect(endpoint).to_have_value(origin+"/mcp")
    if local:
        expect(note).to_have_text("This preview uses a loopback address. Public deployment is not enabled." if zh else "当前预览使用本地回环地址，未启用公网部署。")
    else:assert note.count()==0
    layout=page.evaluate("""() => {
      const v=document.documentElement.clientWidth;
      return {v,width:document.documentElement.scrollWidth,bad:[...document.querySelectorAll('.connector-card,#endpoint,#copy-endpoint')].filter(e=>{const b=e.getBoundingClientRect();return b.left<-1||b.right>v+1}).map(e=>e.id||e.className)};
    }""")
    assert layout["width"]<=layout["v"]+1 and not layout["bad"],layout
    assert not errors,errors
    print("PASS exact connector/copy/locale/width",engine,width,locale,"loopback" if local else "public",flush=True)
    context.close()

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for width in (320,390,1440):
        for locale in ("en","zh-CN"):check(browser,engine,"https://dashboard.test",False,width,locale)
    for locale in ("en","zh-CN"):check(browser,engine,"http://127.0.0.1:8123",True,390,locale)
    browser.close()
