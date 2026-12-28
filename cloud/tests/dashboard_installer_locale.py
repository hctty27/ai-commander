"""Real browser locale selection and exact displayed/copied installer URLs.
All hosted origins and responses are disposable synthetic fixtures; never run scripts.
"""
import json,sys
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
ROOT=Path(__file__).resolve().parents[1]
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
HTML=(ROOT/'web/index.html').read_text()
ASSETS={'/assets/dashboard.css':('text/css',ROOT/'web/dashboard.css'),'/assets/dashboard.js':('text/javascript',ROOT/'web/dashboard.js'),'/assets/theme-init.js':('text/javascript',ROOT/'web/theme-init.js'),'/assets/commander-icon.svg':('image/svg+xml',ROOT/'assets/ai-commander.svg')}
KEY='ai-commander.dashboard.locale'
CANON='https://ai-commander.hcsi.cc'
def scenario(browser,origin,width,preferred,language,stored,capability,want,regional=None):
    html=HTML if regional is None else HTML.replace('<html ',f'<html data-regional-language="{regional}" ',1)
    context=browser.new_context(viewport={'width':width,'height':900},is_mobile=width<400,has_touch=width<400)
    page=context.new_page();errors=[];calls=[]
    page.add_init_script(script=f"""(() => {{
      Object.defineProperty(navigator,'languages',{{value:{json.dumps(preferred)},configurable:true}});
      Object.defineProperty(navigator,'language',{{value:{json.dumps(language)},configurable:true}});
      Object.defineProperty(navigator,'clipboard',{{value:{{writeText:async text=>{{window.lastClipboard=text}}}},configurable:true}});
      if(!sessionStorage.getItem('fixture-initialized')){{
        if({json.dumps(stored)}!==null)localStorage.setItem({json.dumps(KEY)},{json.dumps(stored)});
        sessionStorage.setItem('fixture-initialized','1')
      }}
    }})()""")
    def route(r):
        q=r.request
        if not q.url.startswith(origin+'/'):errors.append('unexpected external request');return r.abort()
        path=q.url[len(origin):]
        if path=='/':return r.fulfill(content_type='text/html',body=html,headers={'Content-Security-Policy':CSP})
        if path in ASSETS:
            mime,file=ASSETS[path];return r.fulfill(content_type=mime,body=file.read_text())
        calls.append(path)
        if path=='/admin/session':
            body={'mode':'oidc','authenticated':True,'csrf':'synthetic-csrf','mock':False}
            if capability is not None:body['localized_installers']=capability
        elif path=='/devices':body=[]
        else:errors.append('unexpected request');return r.abort()
        return r.fulfill(content_type='application/json',body=json.dumps(body))
    page.route('**/*',route)
    page.on('pageerror',lambda e:errors.append('runtime error'))
    def tap(selector):
        loc=page.locator(selector)
        (loc.tap() if width<400 else loc.click())
    def assert_commands(locale,copy=True):
        expect(page.locator('html')).to_have_attribute('lang',locale)
        path=(origin+'/install/'+('zh' if locale=='zh-CN' else 'en')+'/') if capability is True and origin.startswith('https://') else CANON+'/install/'
        for os,text in [('linux','curl -fsSL '+path+'linux.sh | sh'),('windows','irm '+path+'windows.ps1 | iex')]:
            tap('#install-'+os)
            expect(page.locator('#install-command')).to_have_text(text)
            if copy:
                tap('#copy-install')
                expect(page.locator('#copy-install')).to_have_text('已复制' if locale=='zh-CN' else 'Copied')
                assert page.evaluate('window.lastClipboard')==text
        assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1')
    try:
        page.goto(origin+'/')
        expect(page.locator('#app')).to_be_visible()
        assert page.evaluate(f"localStorage.getItem({json.dumps(KEY)})")==stored
        assert_commands(want)
        other='en' if want=='zh-CN' else 'zh-CN'
        tap('#language-trigger');tap('#lang-en' if other=='en' else '#lang-zh')
        if capability is True and origin.startswith('https://'):
            expect(page.locator('#copy-install')).to_have_text('复制命令' if other=='zh-CN' else 'Copy command')
        assert_commands(other)
        assert page.evaluate(f"localStorage.getItem({json.dumps(KEY)})")==other
        # Wait for a naturally active authenticated device fetch before reload.
        # Route fixture has already fulfilled it; browser follows actual session on reload.
        page.reload();expect(page.locator('#app')).to_be_visible()
        assert_commands(other)
        assert not errors and set(calls)<={'/admin/session','/devices'}
        print('PASS locale '+want+' -> '+other+' width '+str(width)+' capability '+str(capability),flush=True)
    finally:context.close()
if __name__=='__main__':
    with sync_playwright() as p:
        engines=[sys.argv[1]] if len(sys.argv)>1 else ['chromium','webkit']
        for engine in engines:
            browser=getattr(p,engine).launch()
            try:
                # An explicit choice survives a conflicting region. Automatic
                # hints never become a saved preference without a user action.
                scenario(browser,CANON,390,['en-US'],'en-US',None,True,'zh-CN','zh-CN')
                scenario(browser,CANON,1440,['zh-CN'],'zh-CN',None,True,'en','en')
                scenario(browser,CANON,390,['zh-CN'],'zh-CN','en',True,'en','zh-CN')
                scenario(browser,CANON,390,['zh-HK'],'zh-HK',None,True,'zh-CN','unknown')
                # First browser language and manual persistence; fixed routes and exact clipboard.
                scenario(browser,CANON,390,['zh-TW','en'],'en-US',None,True,'zh-CN')
                scenario(browser,CANON,320,['en-US','zh-CN'],'zh-CN',None,True,'en')
                # Self-host route must stay the exact current HTTPS origin including port.
                scenario(browser,'https://selfhost.test:8443',1440,['zh-CN'],'zh-CN',None,True,'zh-CN')
                # Invalid persisted value and empty language preference fallback.
                scenario(browser,CANON,390,[],'zh-HK','invalid',True,'zh-CN')
                scenario(browser,CANON,320,[],'',None,None,'en')
                scenario(browser,CANON,1440,['fr-FR','zh-CN'],'fr-FR','en','true','en')
                scenario(browser,CANON,390,['en-US'],'en-US','zh-CN',False,'zh-CN')
                # Local plain HTTP fixture never receives an unverified HTTP installer command.
                scenario(browser,'http://127.0.0.1:8080',1440,['zh-CN'],'zh-CN',None,True,'zh-CN')
            finally:browser.close()
