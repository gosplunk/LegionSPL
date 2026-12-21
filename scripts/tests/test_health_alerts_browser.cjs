/* Isolated saved-health client fixtures. Every request is intercepted; no live
 * connections, credentials, model downloads, or environment rebuilds are used. */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || '/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const root = path.resolve(__dirname, '../..');
const html = '<!doctype html><html><head><link rel="stylesheet" href="/brand/health-alerts.css"><script defer src="/brand/health-alerts.js"></script></head><body class="legion-console" data-smith-role="admin"><nav class="sidebar-rail" style="position:fixed;left:0;bottom:0;width:64px"><button class="rail-item legion-alert-bell" id="legion-alert-bell" style="width:64px;height:48px" aria-expanded="false"><span class="legion-alert-count" hidden></span></button></nav><main><button id="outside">Outside</button><p>Isolated client fixture</p></main></body></html>';
const pass = id => ({id, status: 'pass', label: id, message: 'Confirmed'});
const issue = (id, status = 'error') => ({id, status, label: id, message: 'Fixture issue', action: {label: 'Review setting', href: '/configure?section=models#cfg-model-query-writer'}});
const result = checks => ({status: 'healthy', checking: false, checked_at: new Date().toISOString(), config_version: 'isolated-v1', stale_after_seconds: 120, checks});
let assertions = 0;
function check(value, message) { assert.ok(value, message); assertions++; }
(async () => {
  const browser = await chromium.launch({executablePath: process.env.CHROME_BIN || '/opt/google/chrome/chrome', headless: true, args: ['--no-sandbox']});
  async function fixture(data, options = {}) {
    const context = await browser.newContext({viewport: {width: 768, height: 560}, reducedMotion: 'reduce'});
    const requests = [], errors = [], pending = []; let next = data, hold = options.hold || false;
    await context.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.pathname === '/api/config/health') {
        requests.push(route.request().method());
        if (hold) { pending.push(route); return; }
        return route.fulfill({contentType: 'application/json', body: JSON.stringify(next)});
      }
      if (url.pathname.startsWith('/brand/')) return route.fulfill({contentType: url.pathname.endsWith('.js') ? 'text/javascript' : 'text/css', body: fs.readFileSync(path.join(root, 'assets/legion', path.basename(url.pathname)))});
      return route.fulfill({contentType: 'text/html', body: html});
    });
    const page = await context.newPage(); page.on('pageerror', e => errors.push(e.message));
    if (options.clock) await page.clock.install();
    await page.goto('http://health.invalid/configure', {waitUntil: 'domcontentloaded'});
    await page.waitForFunction(() => Boolean(window.LegionHealth));
    if (!hold) await page.waitForFunction(() => !window.LegionHealth.getSnapshot().checking);
    return {context, page, requests, errors, update: data => {next = data;}, release: old => {hold = false; pending.splice(0).forEach(route => route.fulfill({contentType: 'application/json', body: JSON.stringify(route.request().method() === 'GET' && old ? old : next)}));}};
  }
  try {
    let f = await fixture(result([pass('Model host'), pass('MCP'), pass('Environment')]));
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'healthy', 'Fresh successful checks are green');
    check(await f.page.locator('.legion-alert-count').isHidden(), 'Healthy status has no count badge');
    await f.page.locator('#legion-alert-bell').press('Enter');
    check(await f.page.locator('#legion-alert-panel').isVisible(), 'Keyboard Enter opens popover');
    check(await f.page.locator('.legion-alert-close').evaluate(el => document.activeElement === el), 'Opening focuses close button');
    check(await f.page.locator('.legion-alert-passed').getAttribute('open') === null, 'Passed checks collapsed by default');
    const rect = await f.page.locator('#legion-alert-panel').boundingBox();
    check(rect.x >= 0 && rect.y >= 0 && rect.x + rect.width <= 768 && rect.y + rect.height <= 560, 'Popover stays in tablet viewport');
    await f.page.keyboard.press('Escape');
    check(await f.page.locator('#legion-alert-panel').isHidden(), 'Escape closes');
    check(await f.page.locator('#legion-alert-bell').evaluate(el => document.activeElement === el), 'Escape restores focus');
    await f.page.locator('#legion-alert-bell').click(); await f.page.locator('#outside').click();
    check(await f.page.locator('#legion-alert-panel').isHidden(), 'Outside click dismisses');
    await f.page.goto('http://health.invalid/mcp'); await f.page.waitForFunction(() => Boolean(window.LegionHealth));
    check(f.requests.length === 1, 'Fresh shared cache avoids another health request on navigation');
    f.update(result([issue('missing-model'), issue('missing-model'), issue('profile', 'warning'), pass('MCP')]));
    await f.page.evaluate(() => window.LegionHealth.refresh({force: true}));
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'error', 'Highest active severity wins');
    check(await f.page.locator('.legion-alert-count').textContent() === '2', 'Issue IDs deduplicate count');
    await f.page.locator('#legion-alert-bell').click();
    check(await f.page.locator('.legion-alert-issue').first().getAttribute('class') === 'legion-alert-issue legion-alert-error', 'Errors precede warnings');
    await f.page.locator('.legion-alert-repair').first().click();
    check(f.page.url().endsWith('/configure?section=models#cfg-model-query-writer'), 'Cross-page action retains exact control target');
    await f.page.evaluate(() => { window.__draft = 'unrelated unsaved edit'; window.__repairNavigation = 0; window.addEventListener('popstate', () => window.__repairNavigation++); });
    const beforeRepair = f.requests.length;
    await f.page.locator('#legion-alert-bell').click(); await f.page.locator('.legion-alert-repair').first().click();
    check(await f.page.evaluate(() => window.__draft === 'unrelated unsaved edit' && window.__repairNavigation === 1), 'Same-page repair navigation preserves the page and dispatches routing');
    check(f.requests.length === beforeRepair, 'Navigation to a repair control does not run a check or mutation');
    f.update(result([issue('profile', 'warning'), pass('MCP')]));
    await f.page.evaluate(() => window.LegionHealth.refresh({force: true}));
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'warning', 'Warning without blocking issue is yellow');
    f.update(result([pass('Model host'), pass('MCP')]));
    await f.page.evaluate(() => window.dispatchEvent(new Event('legion:repair-complete')));
    await f.page.waitForFunction(() => window.LegionHealth.getSnapshot().checks.every(c => c.status === 'pass'));
    check(await f.page.locator('.legion-alert-count').isHidden(), 'Resolved alerts clear after repair event');
    check(f.errors.length === 0, 'No page errors'); await f.context.close();

    f = await fixture(result([pass('MCP'), {id: 'model', status: 'unknown', label: 'Model host', message: 'Availability unknown.'}]));
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'unknown', 'Partial unknown never renders healthy');
    check(await f.page.locator('.legion-alert-count').isHidden(), 'Unknown is distinct from a confirmed active issue');
    await f.context.close();

    f = await fixture(result([pass('MCP')]), {clock:true});
    const initial = await f.page.evaluate(() => window.LegionHealth.getSnapshot().checked_at);
    f.update({...result([]), checking:true, phase:'provider pending', checked_at:''});
    await f.page.clock.fastForward(120100);
    await f.page.waitForFunction(() => window.LegionHealth.getSnapshot().phase === 'provider pending');
    await f.page.evaluate(() => {
      window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
    });
    check(f.requests.join(',') === 'GET,GET', 'Simultaneous expired/focus/visibility events coalesce on one health GET');
    check((await f.page.evaluate(() => window.LegionHealth.getSnapshot().last_completed)).checked_at === initial, 'Renewal identifies the previous completed result');
    check((await f.page.locator('.legion-alert-time').textContent()).includes('Last completed'), 'Last completed time remains visible during renewal');
    const now = await f.page.evaluate(() => new Date().toISOString());
    f.update({...result([pass('MCP')]), checked_at:now});
    await f.page.clock.fastForward(1100);
    await f.page.waitForFunction(() => !window.LegionHealth.getSnapshot().checking);
    check(f.requests.join(',') === 'GET,GET,GET', 'Only the shared GET and its completion poll were sent');
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'healthy', 'Completed scheduled checks restore availability');
    await f.page.evaluate(() => {
      Object.defineProperty(document,'hidden',{configurable:true, value:true});
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await f.page.clock.fastForward(180000);
    check(f.requests.length === 3, 'No background health polling during expiry');
    f.update({...result([pass('MCP')]), checked_at:await f.page.evaluate(() => new Date().toISOString())});
    await f.page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
      window.dispatchEvent(new Event('focus'));
    });
    await f.page.waitForFunction(previous => window.LegionHealth.getSnapshot().checked_at !== previous && !window.LegionHealth.getSnapshot().checking, now);
    check(f.requests.join(',') === 'GET,GET,GET,GET', 'One shared GET on return to an expired Settings page');
    await f.context.close();

    const old = result([pass('MCP')]); old.checked_at = new Date(Date.now() - 130000).toISOString();
    f = await fixture(old);
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'unknown', 'Expired success is neutral');
    await f.context.close();

    f = await fixture({}, {hold: true});
    await f.page.evaluate(() => { window.__states = []; window.LegionHealth.subscribe(data => window.__states.push(data.status)); window.LegionHealth.refresh({force: true}); });
    f.update({...result([issue('new-configuration')]), config_version:'isolated-v2'}); f.release(result([pass('Old configuration')]));
    await f.page.waitForFunction(() => window.LegionHealth.getSnapshot().status === 'error');
    check(await f.page.evaluate(() => !window.__states.includes('healthy')), 'Late results from superseded checks are ignored');
    check(f.requests.join(',') === 'GET,POST', 'A save during a check starts only one deduplicated replacement check');
    await f.context.close();

    f = await fixture({}, {hold: true, clock: true});
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'checking', 'Pending request stays checking');
    await f.page.clock.fastForward(36000);
    await f.page.waitForFunction(() => window.LegionHealth.getSnapshot().status === 'unknown');
    check(await f.page.locator('#legion-alert-bell').getAttribute('data-health-status') === 'unknown', 'Finite overall timeout becomes unknown');
    check(f.requests.length === 1, 'Timeout does not retry in a loop');
    await f.page.evaluate(() => {
      for (let i=0; i<3; i++) window.dispatchEvent(new Event('focus'));
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await f.page.clock.fastForward(15000);
    check(f.requests.length === 1, 'Unavailable service backs off even on focus and visibility events');
    await f.context.close();
    console.log(JSON.stringify({passed: assertions, network: 'Fully isolated browser fixtures; no live endpoints'}, null, 2));
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
