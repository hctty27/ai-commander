from playwright.sync_api import sync_playwright, expect
import json, os, hashlib
from pathlib import Path
root=Path(__file__).resolve().parent.parent
html=(root/'web/index.html').read_text(encoding='utf-8')
css=(root/'web/dashboard.css').read_text(encoding='utf-8')
js=(root/'web/dashboard.js').read_text(encoding='utf-8')
theme_init=(root/'web/theme-init.js').read_text(encoding='utf-8')
icon=(root/'assets/ai-commander.svg').read_text(encoding='utf-8')
calls=[]
devices=[{"device_name":"Studio laptop","id":"fixture-1","status":"online"},{"device_name":"Development server","id":"fixture-2","status":"offline"}]
def handle(route):
 req=route.request; path=req.url.split('https://dashboard.test',1)[1]
 body=req.post_data_json if req.method=='POST' and req.headers.get('content-type','').startswith('application/json') else None
 calls.append((path, req.method, body, req.headers, req.post_data))
 if path=='/': route.fulfill(content_type='text/html',body=html,headers={'Content-Security-Policy':"default-src 'self'; script-src 'self'; style-src 'self'"});return
 if path=='/assets/dashboard.js': route.fulfill(content_type='text/javascript',body=js);return
 if path=='/assets/theme-init.js': route.fulfill(content_type='text/javascript',body=theme_init);return
 if path=='/assets/commander-icon.svg': route.fulfill(content_type='image/svg+xml',body=icon);return
 if path=='/assets/dashboard.css': route.fulfill(content_type='text/css',body=css);return
 if path=='/admin/session': data=state.copy()
 elif path=='/devices': data=devices
 elif path=='/device/verify':
  if body['user_code']=='BADBADBADBAD': route.fulfill(status=400,content_type='application/json',body='{"error":"SECRET NOT FOR DISPLAY"}');return
  data={'device_name':'Test computer','user_code':body['user_code']}
 elif path=='/device/approve': data={'approved':True}
 elif path=='/device/disconnect': devices[0]['status']='offline';data={'isError':False}
 elif path=='/device/revoke': devices.pop(1);data={'ok':True}
 elif path=='/signin/logout':
  if state.get('logout_fail'):route.fulfill(status=503,content_type='application/json',body='{"error":"fixture"}');return
  state['authenticated']=False;data={'ok':True}
 else: route.fulfill(status=404,body='');return
 route.fulfill(content_type='application/json',body=json.dumps(data))
with sync_playwright() as p:
 browser=p.chromium.launch(args=['--no-sandbox'])
 context=browser.new_context(locale='zh-CN',viewport={'width':1280,'height':900},permissions=['clipboard-read','clipboard-write'])
 page=context.new_page()
 state={'mode':'oidc','authenticated':False,'mock':False}
 page.route('https://dashboard.test/**',handle)
 errors=[];page.on("pageerror",lambda e:(errors.append(str(e)), print("PAGE ERROR",str(e),flush=True)))
 page.on("console",lambda m: print("CONSOLE",m.type,m.text,flush=True) if m.type in ("error","warning") else None)
 page.on("response",lambda r: print("ASSET",r.status,r.url,flush=True) if "/assets/" in r.url else None)
 page.goto('https://dashboard.test/')
 print('BOOT ROOT',page.locator('#language-root').count(), 'trigger',page.locator('#language-trigger').count(), 'ready',page.evaluate('document.readyState'),flush=True)
 page.locator('#oidc-auth').wait_for(state='visible')
 assert page.locator('html').get_attribute('lang')=='zh-CN'
 assert page.locator('#oidc-link').inner_text()=='使用 Google 账号登录'
 trigger=page.locator('#language-trigger')
 trigger.focus();trigger.press('Enter')
 page.get_by_role('menu').wait_for(state='visible')
 assert page.get_by_role('menuitemradio').count()==2
 assert page.locator('#lang-zh').get_attribute('aria-checked')=='true'
 page.keyboard.press('ArrowDown');page.keyboard.press('Escape')
 page.get_by_role('menu').wait_for(state='hidden')
 expect(trigger).to_be_focused(timeout=3000)
 assert page.evaluate('document.activeElement.id')=='language-trigger'
 page.locator('#language-trigger').click()
 page.locator('#lang-en').click();assert page.locator('#oidc-link').inner_text()=='Sign in with Google'
 page.screenshot(path='aic-dashboard-signin.png')
 state.update(authenticated=True,csrf='fixture-csrf')
 page.reload();page.locator('#app').wait_for(state='visible')
 assert page.locator('html').get_attribute('lang')=='en'
 assert page.locator('#device-count').inner_text()=='2 devices'
 page.screenshot(path='aic-dashboard-en.png',full_page=True)
 page.locator('#language-trigger').click()
 page.locator('#lang-zh').click()
 assert page.locator('#device-count').inner_text()=='2 台设备'
 assert page.get_by_text('在线',exact=True).is_visible()
 page.locator('#copy-endpoint').click()
 expect(page.locator('#copy-endpoint')).to_have_text('已复制')
 assert page.locator('#message').text_content()==''
 assert page.evaluate('navigator.clipboard.readText()')=='https://dashboard.test/mcp'
 # Both short versioned commands copy in full, remain localized, and do not fetch scripts.
 for locale, width in [('zh-CN',320),('en',390),('en',768),('en',1280)]:
  page.locator('#language-trigger').click()
  page.locator('#lang-zh' if locale=='zh-CN' else '#lang-en').click()
  page.set_viewport_size({'width':width,'height':900})
  assert page.evaluate('Math.abs(document.querySelector("#language-trigger").getBoundingClientRect().height-document.querySelector("#signout").getBoundingClientRect().height)<=1')
  expect(page.locator('#copy-install')).to_have_text('复制命令' if locale=='zh-CN' else 'Copy command',timeout=3000)
  for platform, script, endpoint in [('linux','install-remote-linux.sh','linux.sh'),('windows','install-remote-windows.ps1','windows.ps1')]:
   page.locator('#install-'+platform).click()
   assert page.locator('#install-'+platform).get_attribute('aria-pressed')=='true'
   command=page.locator('#install-command').inner_text()
   assert 'https://ai-commander.hcsi.cc/install/'+endpoint in command
   expected_hash={'linux':'cbd10d02462fee4c736ab88bbf733b61717c6b8e8c20a6767f8099c3439ed360','windows':'dde4b5f8bbfffb9087c1111fb033b86faaeaf49ad9a98522ab232bb5c680d367'}[platform]
   assert hashlib.sha256((root/'scripts'/script).read_bytes()).hexdigest()==expected_hash
   assert expected_hash not in command
   assert command=="curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh" if platform=='linux' else command=="irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex"
   assert page.locator('#install-hint').count()==0
   assert ('HTTPS 直接执行安装脚本；校验安装包，不独立校验脚本。' if locale=='zh-CN' else 'HTTPS runs the installer directly; the package checksum is verified, not the script.') not in page.locator('#app').inner_text()
   assert ('本机确认系统账号权限' if locale=='zh-CN' else 'Confirm OS account access locally') not in page.locator('#app').inner_text()
   assert '<test-directory>' not in command
   page.locator('#copy-install').click()
   expect(page.locator('#copy-install')).to_have_text('已复制' if locale=='zh-CN' else 'Copied')
   assert page.locator('#message').text_content()==''
   assert page.evaluate('navigator.clipboard.readText()')==command
   assert page.evaluate('document.documentElement.scrollWidth===innerWidth')
 assert not any(path.startswith('/install/') for path,*_ in calls)
 page.locator('#language-trigger').click()
 page.locator('#lang-zh').click()
 page.locator('#pair-open').click()
 page.locator('#pair-code').fill('badbadbadbad');page.locator('#pair-form button').click()
 page.get_by_text('请求失败（HTTP 400）',exact=True).wait_for()
 assert not page.get_by_text('SECRET NOT FOR DISPLAY',exact=True).count()
 page.locator('#pair-code').fill('abcdef123456');page.locator('#pair-form button').click()
 page.locator('#pair-confirm').wait_for(state='visible')
 assert page.locator('#pair-name').inner_text()=='Test computer · ABCDEF123456'
 expect(page.locator('#pair-confirm')).to_be_focused()
 page.locator('#pair-cancel').click();assert page.locator('#pair-confirm').is_hidden()
 page.locator('#pair-form button').click();page.locator('#pair-confirm').wait_for(state='visible')
 page.locator('#pair-approve').click();page.get_by_text('设备已授权，正在等待连接。',exact=True).wait_for()
 page.locator('#language-trigger').click()
 page.locator('#lang-zh').click()
 page.set_viewport_size({'width':390,'height':844})
 assert page.evaluate('document.documentElement.scrollWidth===innerWidth')
 page.screenshot(path='aic-dashboard-zh-mobile.png',full_page=True)
 page.set_viewport_size({'width':320,'height':700})
 assert page.evaluate('document.documentElement.scrollWidth===innerWidth')
 native_dialogs=[]
 page.on('dialog', lambda dialog:(native_dialogs.append(dialog.message),dialog.dismiss()))
 page.locator('.row').filter(has=page.locator('.badge.online')).locator('.device-menu summary').click()
 page.get_by_role('button',name='断开连接').click()
 expect(page.get_by_role('alertdialog',name='断开设备连接')).to_be_visible()
 page.locator('#device-action-confirm').click();page.get_by_text('已请求断开连接',exact=True).wait_for()
 expect(page.get_by_role('alertdialog')).to_be_hidden()
 page.locator('.row').nth(1).locator('.device-menu summary').click()
 page.locator('.row').nth(1).get_by_role('button',name='撤销授权').click()
 expect(page.get_by_role('alertdialog',name='撤销设备授权')).to_be_visible()
 page.locator('#device-action-confirm').click();page.get_by_text('已撤销设备授权',exact=True).wait_for()
 expect(page.get_by_role('alertdialog')).to_be_hidden()
 assert not native_dialogs,native_dialogs
 page.locator('#reload').click()
 state['logout_fail']=True
 page.locator('#signout').click()
 expect(page.locator('#message')).to_have_text('退出登录失败')
 expect(page.locator('#app')).to_be_visible()
 assert state['authenticated']
 state.pop('logout_fail')
 page.locator('#signout').click();page.locator('#signin').wait_for(state='visible')
 assert page.locator('#app').is_hidden() and page.locator('#message').text_content()==''
 for path,method,body,headers,post in calls:
  if path in ['/device/verify','/device/approve','/device/disconnect','/device/revoke']:
   assert method=='POST' and headers.get('x-aic-csrf')=='fixture-csrf' and 'authorization' not in headers,(path,headers)
 assert [x[2] for x in calls if x[0]=='/device/verify']==[{'user_code':'BADBADBADBAD'},{'user_code':'ABCDEF123456'},{'user_code':'ABCDEF123456'}]
 assert [x[2] for x in calls if x[0]=='/device/approve']==[{'user_code':'ABCDEF123456'}]
 assert [x[2] for x in calls if x[0]=='/device/disconnect']==[{'device_id':'fixture-1'}]
 assert [x[2] for x in calls if x[0]=='/device/revoke']==[{'device_id':'fixture-2'}]
 assert [x[4] for x in calls if x[0]=='/signin/logout']==['csrf=fixture-csrf&consent_id=']*2
 # Same route fixture exercises the local credential flow separately.
 state.clear();state['mode']='local'
 page.set_viewport_size({'width':1280,'height':900})
 page.reload()
 page.locator('#local-auth').wait_for(state='visible')
 assert page.locator('html').get_attribute('lang')=='zh-CN'
 page.locator('#credential').fill('fixture-owner')
 assert page.locator('#credential').get_attribute('type')=='password'
 page.locator('#reveal').click()
 assert page.locator('#credential').get_attribute('type')=='text'
 page.locator('#signin-form button[type=submit]').click()
 assert page.locator('#credential').get_attribute('type')=='password'
 page.locator('#app').wait_for(state='visible')
 assert page.locator('#credential').input_value()==''
 assert page.evaluate('Object.keys(localStorage)')==['ai-commander.dashboard.locale']
 assert any(path=='/devices' and headers.get('authorization')=='Bearer fixture-owner' and 'x-aic-csrf' not in headers for path,method,body,headers,post in calls)
 page.screenshot(path='aic-dashboard-zh-desktop.png',full_page=True)
 page.locator('#signout').click();page.locator('#signin').wait_for(state='visible')
 assert not errors,errors
 print('Synthetic Chromium PASS: language, reload persistence, status, endpoint copy, safe error, verify/approve/cancel, disconnect/revoke, refresh, OIDC signout, local sign-in, CSP, no overflow 390/320',len(calls),'requests')
 browser.close()
