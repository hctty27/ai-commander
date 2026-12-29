"""Actual browser confirmation dialogs; synthetic devices only, no external network."""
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
OUT=Path("device-dialog-preview");OUT.mkdir(exist_ok=True)
NAME='Fixture <img src=x onerror=alert(1)> & workstation'
class Fixture:
    def __init__(self,page):
        self.devices=[{"device_name":NAME,"id":"fixture-1","status":"online"},{"device_name":"Fixture offline","id":"fixture-2","status":"offline"}]
        self.calls=[];self.pending={};self.errors=[];self.native=[]
        page.on("pageerror",lambda e:self.errors.append(str(e)))
        page.on("dialog",lambda d:(self.native.append(d.message),d.dismiss()))
        page.route("**/*",self.route)
    def route(self,r):
        q=r.request
        assert q.url.startswith(ORIGIN+"/"),q.url
        path=q.url[len(ORIGIN):]
        if path in ASSETS:
            mime,body=ASSETS[path]
            headers={"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:"} if path=="/" else {}
            r.fulfill(content_type=mime,body=body,headers=headers)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps({"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}))
        elif path=="/devices":
            r.fulfill(content_type="application/json",body=json.dumps(self.devices))
        elif path=="/device/rename":
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            self.calls.append((path,q.post_data_json))
            data=q.post_data_json
            row=next(d for d in self.devices if d["id"]==data["device_id"])
            if data["alias"]=="Fixture offline":
                r.fulfill(status=409,content_type="application/json",body='{"error":"device name already in use"}')
                return
            original=row.get("original_device_name",row["device_name"])
            if data["alias"] is None:
                row["device_name"]=original
                row.pop("device_alias",None);row.pop("original_device_name",None)
            else:
                row.update(device_name=data["alias"],device_alias=data["alias"],original_device_name=original)
            r.fulfill(content_type="application/json",body=json.dumps({"renamed":True,"device_id":data["device_id"]}))
        elif path in ("/device/disconnect","/device/revoke"):
            assert q.method=="POST" and q.headers.get("x-aic-csrf")=="fixture-csrf"
            assert "authorization" not in q.headers
            self.calls.append((path,q.post_data_json))
            assert path not in self.pending,"duplicate in-flight action"
            self.pending[path]=r
        else:raise AssertionError(("unexpected request",path))
    def release(self,path,success=True):
        assert path in self.pending,(path,self.calls)
        r=self.pending.pop(path)
        if not success:
            r.fulfill(status=403,content_type="application/json",body='{"error":"fixture-private"}')
            return
        if path=="/device/disconnect":self.devices[0]["status"]="offline"
        else:self.devices.pop(1)
        r.fulfill(content_type="application/json",body='{"isError":false}')

def act(locator,touch):
    if touch:locator.tap()
    else:locator.click()
def check_dialog(page,title,description,scheme,w):
    dialog=page.get_by_role("alertdialog",name=title,exact=True)
    expect(dialog).to_be_visible()
    assert dialog.locator("p").text_content()==description
    assert not dialog.locator("img").count()
    cancel=page.locator("#device-action-cancel")
    expect(cancel).to_be_focused(timeout=3000)
    bounds=dialog.bounding_box()
    assert bounds["x"]>=0 and bounds["x"]+bounds["width"]<=w+1,(w,bounds)
    assert dialog.evaluate("e=>getComputedStyle(e).backgroundColor")==("rgb(27, 30, 44)" if scheme=="dark" else "rgb(255, 255, 255)")
    return dialog

def duplicate_press(page,button,touch):
    expect(button).to_be_disabled()
    bounds=button.bounding_box()
    x=bounds["x"]+bounds["width"]/2;y=bounds["y"]+bounds["height"]/2
    if touch:page.touchscreen.tap(x,y)
    else:page.mouse.click(x,y)

def check(browser,engine,w,locale,scheme):
    touch=w<400;zh=locale=="zh-CN"
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=context.new_page();f=Fixture(page)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    row=page.locator(".row").nth(0)
    expect(row.locator(".row-id")).to_be_hidden()
    act(row.locator(".device-menu summary"),touch)
    disconnect=row.get_by_role("button",name="断开连接" if zh else "Disconnect",exact=True)
    act(disconnect,touch)
    dialog=check_dialog(page,"断开设备连接" if zh else "Disconnect device",("确定停止对 "+NAME+" 的远程访问？") if zh else ("Stop remote access to "+NAME+"?"),scheme,w)
    assert not f.calls
    if not touch:
        page.keyboard.press("Tab")
        expect(page.locator("#device-action-confirm")).to_be_focused()
        page.keyboard.press("Tab")
        expect(page.locator("#device-action-cancel")).to_be_focused()
        page.keyboard.press("Escape")
    else:act(page.locator("#device-action-cancel"),True)
    expect(dialog).to_be_hidden()
    expect(disconnect).to_be_focused(timeout=3000)
    assert not f.calls,"cancel sent an action"
    act(disconnect,touch)
    dialog=check_dialog(page,"断开设备连接" if zh else "Disconnect device",("确定停止对 "+NAME+" 的远程访问？") if zh else ("Stop remote access to "+NAME+"?"),scheme,w)
    confirm=page.locator("#device-action-confirm")
    with page.expect_request(ORIGIN+"/device/disconnect"):
        act(confirm,touch)
    page.wait_for_timeout(150)
    duplicate_press(page,confirm,touch)
    assert f.calls==[("/device/disconnect",{"device_id":"fixture-1"})]
    f.release("/device/disconnect")
    expect(dialog).to_be_hidden()
    expect(disconnect).to_be_hidden()
    expect(page.locator("#reload")).to_be_focused(timeout=3000)
    act(page.locator(".row").nth(1).locator(".device-menu summary"),touch)
    revoke=page.locator(".row").nth(1).get_by_role("button",name="撤销授权" if zh else "Revoke",exact=True)
    act(revoke,touch)
    desc="确定撤销 Fixture offline 的访问权限？此设备需要重新配对。" if zh else "Revoke access for Fixture offline? A new pairing will be required."
    dialog=check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    page.screenshot(path=OUT/f"{engine}-{w}-{locale}-{scheme}-revoke.png")
    act(page.locator("#device-action-cancel"),touch)
    expect(dialog).to_be_hidden()
    expect(revoke).to_be_focused(timeout=3000)
    assert len(f.calls)==1
    act(revoke,touch);check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    with page.expect_request(ORIGIN+"/device/revoke"):
        act(confirm,touch)
    page.wait_for_timeout(150);duplicate_press(page,confirm,touch)
    assert f.calls[-1]==("/device/revoke",{"device_id":"fixture-2"}) and len(f.calls)==2
    f.release("/device/revoke",False)
    expect(dialog).to_be_hidden()
    expect(page.locator("#message")).to_contain_text("403")
    assert "fixture-private" not in page.locator("#message").inner_text()
    expect(revoke).to_be_focused(timeout=3000)
    act(revoke,touch)
    check_dialog(page,"撤销设备授权" if zh else "Revoke device access",desc,scheme,w)
    with page.expect_request(ORIGIN+"/device/revoke"):
        act(confirm,touch)
    page.wait_for_timeout(150)
    f.release("/device/revoke")
    expect(dialog).to_be_hidden()
    expect(page.locator(".row")).to_have_count(1)
    expect(page.locator("#reload")).to_be_focused(timeout=3000)
    assert f.calls==[("/device/disconnect",{"device_id":"fixture-1"}),("/device/revoke",{"device_id":"fixture-2"}),("/device/revoke",{"device_id":"fixture-2"})]
    assert not f.native and not f.errors,(f.native,f.errors)
    print("PASS custom confirmation cancel/Esc, focus, explicit confirm, duplicate refusal, exact POST/CSRF and failure",engine,w,locale,scheme,flush=True)
    context.close()

def check_rename(browser,engine,w,locale,scheme):
    zh=locale=="zh-CN";touch=w<400
    context=browser.new_context(locale=locale,color_scheme=scheme,viewport={"width":w,"height":844},has_touch=touch,is_mobile=touch)
    page=context.new_page();f=Fixture(page)
    page.goto(ORIGIN+"/");expect(page.locator("#app")).to_be_visible()
    row=page.locator(".row").nth(0)
    expect(row.locator(".row-id")).to_be_hidden()
    act(row.locator(".device-menu summary"),touch)
    rename=row.locator(".device-rename")
    if touch:
        box=rename.bounding_box();assert box["height"]>=43.5 and box["width"]>=39,box
    act(rename,touch)
    dialog=page.get_by_role("alertdialog",name="重命名设备" if zh else "Rename device",exact=True)
    expect(dialog).to_be_visible()
    field=dialog.locator("#device-alias-input")
    expect(field).to_have_value(NAME)
    field.fill("Fixture offline")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog.get_by_role("alert")).to_contain_text("此名称已被其他设备使用" if zh else "This name is already used by another device")
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":"Fixture offline"})
    field.fill("华为服务器")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog).to_be_hidden()
    expect(row.locator(".row-name")).to_have_text("华为服务器")
    expect(row.locator(".row-original")).to_contain_text(NAME)
    expect(row.locator(".row-id")).to_have_text("fixture-1")
    expect(row.locator(".badge")).to_contain_text("在线" if zh else "Online")
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":"华为服务器"})
    act(rename,touch);expect(field).to_have_value("华为服务器")
    restore=dialog.get_by_role("button",name="恢复原始名称" if zh else "Restore original name")
    if touch:
        box=restore.bounding_box();assert box["height"]>=43.5 and box["width"]>=39,box
    act(restore,touch)
    expect(field).to_have_value("")
    act(dialog.locator("#device-action-confirm"),touch)
    expect(dialog).to_be_hidden();expect(row.locator(".row-name")).to_have_text(NAME)
    assert f.calls[-1]==("/device/rename",{"device_id":"fixture-1","alias":None})
    assert not f.native and not f.errors
    context.close()
    print("PASS alias dialog, exact UUID request, duplicate refusal, save/reset and retained original name",engine,w,locale,scheme,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for w,locale,scheme in [(320,"en","light"),(320,"zh-CN","dark"),(390,"en","dark"),(390,"zh-CN","light"),(1440,"en","light"),(1440,"zh-CN","dark")]:
        check(browser,engine,w,locale,scheme)
        check_rename(browser,engine,w,locale,scheme)
    browser.close()
