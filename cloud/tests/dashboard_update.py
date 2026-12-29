"""Dashboard contract. No external site or actual device is contacted."""
from dashboard_installer_locale import ASSETS, CANON, CSP, HTML
import json
from playwright.sync_api import expect, sync_playwright


def scenario(browser, language, width):
    context = browser.new_context(locale=language, viewport={'width': width, 'height': 900})
    page = context.new_page()
    errors, posts = [], []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    offer = {'id': 'abcdabcd-1234-4123-8123-123456789abc', 'version': 'v0.3.1'}
    device = {'device_name': 'Demo', 'id': 'abcdef01-2345-4678-9012-345678901234',
              'platform': 'linux', 'status': 'online', 'release_version': 'v0.3.0', 'update': offer}
    other = {**device, 'device_name': 'Other', 'id': 'other', 'status': 'offline'}
    legacy = {**device, 'device_name': 'Legacy', 'id': 'legacy', 'platform': 'windows', 'manual_update_version': 'v0.3.3'}
    del legacy['update']

    def route(handler):
        req = handler.request
        path = req.url.removeprefix(CANON)
        if path == '/':
            return handler.fulfill(content_type='text/html', body=HTML, headers={'Content-Security-Policy': CSP})
        if path in ASSETS:
            mime, asset = ASSETS[path]
            return handler.fulfill(content_type=mime, body=asset.read_text())
        if path == '/admin/session':
            body = {'mode': 'oidc', 'authenticated': True, 'csrf': 'synthetic', 'mock': False}
        elif path == '/devices':
            body = [device, other, legacy]
        elif path == '/device/update':
            posts.append((req.method, req.headers.get('x-aic-csrf'), req.post_data_json))
            body = {'status': 'requested', 'version': offer['version']}
            del device['update']
        else:
            errors.append(path)
            return handler.abort()
        return handler.fulfill(content_type='application/json', body=json.dumps(body))

    page.route('**/*', route)
    page.goto(CANON + '/')
    button = page.locator('.device-update')
    confirm = page.locator('#device-action-confirm')
    expect(button).to_have_count(1)
    expect(page.locator('.row').filter(has_text='Legacy').locator('.version-status')).to_have_text('请先从托盘更新至 v0.3.3' if language=='zh-CN' else 'Use the tray to update once to v0.3.3')
    expect(button).to_have_text('更新至 v0.3.1' if language == 'zh-CN' else 'Update to v0.3.1')
    assert page.evaluate('document.documentElement.scrollWidth<=window.innerWidth+1')
    page.locator('.row').filter(has_text='Demo').locator('.device-menu summary').click()
    button.click()
    expect(page.locator('.device-dialog')).to_contain_text('Demo')
    page.locator('#device-action-cancel').click()
    expect(confirm).to_have_count(0)
    button.click()
    expect(confirm).to_be_visible()
    # A new authenticated generation invalidates the pending dialog, even
    # if the target version and device ID have not changed.
    offer['id'] = '11111111-1222-4333-8444-555555555555'
    expect(confirm).to_have_count(0, timeout=9000)
    assert not posts
    button.click()
    confirm.evaluate('(b)=>{b.click(); b.click()}')
    expect(button).to_have_count(0)
    assert posts == [('POST', 'synthetic', {'device_id': device['id'], 'offer_id': offer['id']})]
    assert not errors, errors
    context.close()
    print('PASS update UI', browser.browser_type.name, language, width, flush=True)


if __name__ == '__main__':
    with sync_playwright() as pw:
        for engine in (pw.chromium, pw.webkit):
            browser = engine.launch()
            try:
                scenario(browser, 'zh-CN', 390)
                scenario(browser, 'en-US', 1280)
            finally:
                browser.close()
