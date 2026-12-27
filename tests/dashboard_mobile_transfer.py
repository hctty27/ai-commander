"""Controlled local identity-transfer/timing measurement; NOT production latency."""
import json, subprocess, threading, time, statistics
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from playwright.sync_api import sync_playwright
BASE='bd7cbaa12fc15f66cfd8369debf0e39e2b36c81a'
ROOT=Path(__file__).resolve().parents[1]
paths={'/':'web/index.html','/assets/dashboard.js':'web/dashboard.js','/assets/dashboard.css':'web/dashboard.css'}
old={path:subprocess.check_output(['git','show',BASE+':'+name],cwd=ROOT) for path,name in paths.items()}
new={path:(ROOT/name).read_bytes() for path,name in paths.items()}
sets={'baseline':old,'candidate':new}
current='baseline'
served=[]
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_GET(self):
        def reply(content,typ):
            self.send_response(200)
            self.send_header('Content-Type',typ)
            self.send_header('Cache-Control','no-store')
            self.send_header('Content-Length',str(len(content)))
            if self.path=='/': self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'")
            self.end_headers()
            self.wfile.write(content)
            served.append((self.path,len(content)))
        if self.path in paths:
            reply(sets[current][self.path], {'/':'text/html; charset=utf-8','/assets/dashboard.js':'text/javascript; charset=utf-8','/assets/dashboard.css':'text/css; charset=utf-8'}[self.path])
        elif self.path=='/admin/session':
            reply(b'{"mode":"oidc","mock":false,"authenticated":true,"csrf":"synthetic"}','application/json')
        elif self.path=='/devices':
            reply(b'[{"id":"example","device_name":"Synthetic device","status":"offline"}]','application/json')
        else:self.send_error(404)
server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
results={k:[] for k in sets}
with sync_playwright() as pw:
    browser=pw.chromium.launch(args=['--no-sandbox'])
    for _ in range(5):
        for current in sets:
            served.clear()
            ctx=browser.new_context(locale='zh-CN',viewport={'width':390,'height':844},is_mobile=True,has_touch=True)
            page=ctx.new_page()
            errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            cdp=ctx.new_cdp_session(page)
            cdp.send('Network.enable')
            cdp.send('Network.emulateNetworkConditions',{'offline':False,'latency':50,'downloadThroughput':200000,'uploadThroughput':90000,'connectionType':'cellular4g'})
            cdp.send('Emulation.setCPUThrottlingRate',{'rate':4})
            t=time.monotonic()
            page.goto(f'http://127.0.0.1:{server.server_port}/')
            page.locator('#app').wait_for(state='visible')
            page.locator('.row').wait_for(state='visible')
            ms=round((time.monotonic()-t)*1000)
            assert not errors,errors
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth+1')
            body_bytes=sum(n for path,n in served if path in paths)
            assert body_bytes==sum(map(len,sets[current].values()))
            results[current].append({'app_ready_ms':ms,'identity_body_bytes':body_bytes})
            ctx.close()
    browser.close()
server.shutdown();server.server_close()
report={'method':'390px mobile Chromium, 4x CPU throttle, 50ms latency, 200000B/s download, local HTTP identity assets, five alternating cold contexts; synthetic session/device readiness only','samples':results,'median_ms':{k:statistics.median(s['app_ready_ms'] for s in v) for k,v in results.items()}}
print(json.dumps(report,indent=2))
