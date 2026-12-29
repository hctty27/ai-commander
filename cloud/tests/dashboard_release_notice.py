"""Real browser rendering of optional version claims and no automatic upgrade."""
from pathlib import Path
import json
import re
import sys
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
ORIGIN="https://dashboard.test"
HTML=(ROOT/"web/index.html").read_text(encoding="utf-8")
JS=(ROOT/"web/dashboard.js").read_text(encoding="utf-8")
THEME=(ROOT/"web/theme-init.js").read_text(encoding="utf-8")
ICON=(ROOT/"assets/ai-commander.svg").read_text(encoding="utf-8")
CSS=(ROOT/"web/dashboard.css").read_text(encoding="utf-8")
CASES=[
 ("older", "v0.1.0-preview.0", "online"),
 ("equal", "v0.1.0-preview.1", "online"),
 ("newer", "v0.1.0-preview.10", "online"),
 ("stable", "v0.1.0", "online"),
 ("stable-linux", "v0.2.0", "online"),
 ("stable-windows", "v0.2.1", "online"),
 ("stable-future", "v0.2.2", "online"),
 ("other-pre", "v0.1.0-rc.1", "online"),
 ("unknown", None, "online"),
 ("invalid", "v0.1.0-preview.01", "online"),
 ("injection", "v0.1.0-<img src=x>", "online"),
 ("oversize", "v0.1.0-preview."+"9"*65, "online"),
 ("offline", "v0.1.0-preview.0", "offline"),
 ("build", "v0.1.0-preview.1+local.001", "online"),
]
RELEASE="https://github.com/hctty27/ai-commander/releases/tag/v0.1.0-preview.1"
def fixture(page):
    requests=[]
    def route(r):
        path=r.request.url.removeprefix(ORIGIN)
        requests.append((path,r.request.method))
        if r.request.url==ORIGIN+"/":
            r.fulfill(content_type="text/html",body=HTML,headers={
                "Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'"})
        elif path=="/assets/dashboard.css":
            r.fulfill(content_type="text/css",body=CSS)
        elif path=="/assets/theme-init.js":
            r.fulfill(content_type="text/javascript",body=THEME)
        elif path=="/assets/commander-icon.svg":
            r.fulfill(content_type="image/svg+xml",body=ICON)
        elif path=="/assets/dashboard.js":
            r.fulfill(content_type="text/javascript",body=JS)
        elif path=="/admin/session":
            r.fulfill(content_type="application/json",body=json.dumps(
                {"mode":"oidc","authenticated":True,"csrf":"fixture-csrf","mock":False}))
        elif path=="/devices":
            rows=[dict(id=name,device_name=name,status=status,**(
                {} if version is None else {"release_version":version}))
                for name,version,status in CASES]
            r.fulfill(content_type="application/json",body=json.dumps(rows))
        else:
            r.abort()
    page.route("**/*",route)
    return requests

def check(page, lang, width):
    page.locator("#app").wait_for(state="visible")
    row=lambda name:page.locator(".row").filter(has=page.locator(".row-name",has_text=re.compile("^"+name+"$")))
    zh=lang=="zh-CN"
    for name,version,status in CASES:
        version_box=row(name).locator(".row-version")
        text=version_box.locator(".version-label").text_content()
        if name in ["unknown","invalid","injection","oversize","offline"]:
            # WebKit innerText on a flex container appends a layout newline.
            # Assert exact DOM text AND no extra status/link elements instead.
            assert text==("版本未上报" if zh else "Version not reported"),(name,text)
            assert version_box.locator(".version-label").count()==1
            assert not version_box.locator(".version-status,.version-update").count()
        elif name.startswith("stable"):
            assert text==version+(" · 稳定版" if zh else " · Stable"),(name,text)
            assert not version_box.locator(".version-status,.version-update").count()
        else:
            assert version in text,(name,text)
            assert ("设备自报" if zh else "Device-reported") in text
    if not row("older").locator(".version-update").is_visible():
        row("older").locator(".device-menu summary").click()
    assert row("older").locator(".version-update").get_attribute("href")==RELEASE
    assert ("可升级预览版" if zh else "Preview update available") in row("older").inner_text()
    assert ("仅支持手动升级" if zh else "Manual upgrade only") in row("older").inner_text()
    assert page.locator(".version-update").count()==1
    for name in ["equal","build"]:
        assert ("与当前已发布预览版一致" if zh else "Matches published preview") in row(name).inner_text()
    assert ("高于当前已发布预览版" if zh else "Newer than the published preview") in row("newer").inner_text()
    for name in ["stable","stable-linux","stable-windows","stable-future"]:
        # Version alone cannot tell which platform issued it.
        box=row(name).locator(".row-version")
        assert not box.locator(".version-status").count()
        assert not box.locator(".version-update").count()
        assert ("可升级稳定版" if zh else "Stable update available") not in box.inner_text()
        assert ("与当前已发布稳定版一致" if zh else "Matches published stable version") not in box.inner_text()
        assert ("高于当前已发布稳定版" if zh else "Newer than the published stable version") not in box.inner_text()
    assert ("稳定版" if zh else "Stable") in row("stable").inner_text()
    assert ("预发布版" if zh else "Pre-release") in row("other-pre").inner_text()
    assert not page.locator(".row-version img").count()
    assert page.evaluate("""() => {
      const v=document.documentElement.clientWidth, visible=e=>e.getClientRects().length;
      return document.body.scrollWidth<=v+1 && document.documentElement.scrollWidth<=v+1 &&
       [...document.querySelectorAll('.row,.row-info,.row-version,.version-update,button')].filter(visible)
        .every(e=>{const b=e.getBoundingClientRect();return b.left>=-1&&b.right<=v+1});
    }"""),(lang,width)
    assert page.evaluate("""() => {
      const cmp=(a,b)=>compareReleaseTags(parseReleaseTag(a),parseReleaseTag(b));
      return cmp('v0.1.0-preview.10','v0.1.0-preview.2')>0 &&
        cmp('v0.1.0-preview.1+build.002','v0.1.0-preview.1')===0 &&
        cmp('v0.1.0','v0.1.0-preview.10')>0 &&
        cmp('v100000000000000000000.1.0','v99999999999999999999.1.0')>0 &&
        cmp('v0.1.0-preview.9','v0.1.0-preview.a')<0 &&
        parseReleaseTag('v0.1.0-preview.01')===null;
    }""")
    print("PASS rendered version notices",lang,width,flush=True)

engine=sys.argv[1]
assert engine in ("chromium","webkit")
with sync_playwright() as p:
    browser=getattr(p,engine).launch()
    for width,height in [(1280,900),(390,844),(320,640)]:
        for lang in ("en","zh-CN"):
            context=browser.new_context(locale=lang,viewport={"width":width,"height":height},
             has_touch=width<400,is_mobile=width<400)
            page=context.new_page()
            requests=fixture(page)
            errors=[]
            page.on("pageerror",lambda error:errors.append(str(error)))
            page.goto(ORIGIN+"/")
            check(page,lang,width)
            page.locator('#language-trigger').click()
            page.locator("#lang-zh" if lang=="en" else "#lang-en").click()
            check(page,"zh-CN" if lang=="en" else "en",width)
            assert not errors,errors
            assert all(path in ["/","/assets/dashboard.css","/assets/dashboard.js","/assets/theme-init.js","/assets/commander-icon.svg","/admin/session","/devices"] and method=="GET" for path,method in requests),requests
            context.close()
    browser.close()
