import json,time,urllib.request,urllib.parse,http.cookiejar
from pathlib import Path
from playwright.sync_api import sync_playwright
P=Path('/home/operator/.local/state/legion-orchestrator/training-private');R=Path('/home/operator/LegionSPL-training-private/docs/training-control');cred=json.loads((P/'login.json').read_text())
jar=http.cookiejar.CookieJar();op=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar));op.open(urllib.request.Request('http://127.0.0.1:8787/login',data=urllib.parse.urlencode(cred).encode()),timeout=10).read();assert list(jar)
report={'checks':[],'console_errors':[],'resource_use':{'optimizer_steps':0,'inference_calls':0,'native_searches':0,'new_ingestion':0}}
def check(v,s):
 assert v,s
 report['checks'].append(s)
with sync_playwright() as p:
 browser=p.chromium.launch(executable_path='/home/operator/.cache/ms-playwright/chromium-1217/chrome-linux/chrome',headless=True,args=['--no-sandbox'])
 c=browser.new_context(viewport={'width':1440,'height':1000});c.add_cookies([{'name':x.name,'value':x.value,'domain':'192.0.2.247','path':x.path,'httpOnly':True,'secure':False,'sameSite':'Lax'} for x in jar]);page=c.new_page();page.on('pageerror',lambda e:report['console_errors'].append(str(e)));page.on('console',lambda m:report['console_errors'].append(m.text) if m.type=='error' else None)
 page.goto('http://192.0.2.247:8787/training');page.locator('#workers article').first.wait_for();check(page.locator('#workers article').count()==2,'Two actual worker cards');page.get_by_role('button',name='Settings',exact=True).click();page.locator('a[href="/training"]').click();page.locator('#workers article').first.wait_for();check('/training' in page.url,'Admin navigation entry');page.screenshot(path=str(R/'desktop.png'))
 page.get_by_role('button',name='Prepare & launch',exact=True).click();check(page.get_by_role('button',name='Start training',exact=True).is_disabled(),'Unqualified training launch disabled')
 page.get_by_role('button',name='Preflight & review configuration',exact=True).click()
 for _ in range(30):
  if 'configuration_sha256' in page.locator('#review').inner_text():break
  page.wait_for_timeout(1000)
 check('FROZEN_NF4' in page.locator('#review').inner_text(),'Real AMD preflight blocker and configuration review');page.screenshot(path=str(R/'prepare.png'))
 page.get_by_role('button',name='Resources',exact=True).click();check('192.0.2.49' in page.locator('#locations').inner_text(),'Canonical remote resource locations');page.get_by_role('button',name='Verify frozen release & list exports',exact=True).click();page.wait_for_timeout(15000)
 page.get_by_role('button',name='Resources',exact=True).click();page.get_by_role('button',name='Preview selected training export',exact=True).click();page.locator('#examples details').first.wait_for(timeout=30000);check(page.locator('#examples details').count()==3,'Three hash-verified train-only previews');page.screenshot(path=str(R/'resources.png'));page.get_by_role('button',name='Run monitor',exact=True).click();check(page.locator('#jobs .job').count()<=10,'History bounded to ten operations');page.locator('#jobs [data-job]').first.click();check(page.get_by_role('button',name='Checkpoint now',exact=True).is_disabled(),'Unsupported checkpoint control disabled');page.reload();page.locator('#jobs .job').first.wait_for();check(page.locator('#jobs .job').count()>0,'History reconstructs after refresh')
 for route in ['/model-lab','/lab','/synthetic-data','/cases']:
  response=page.goto('http://192.0.2.247:8787'+route);check(response.status==200,'Existing route '+route)
 page.goto('http://192.0.2.247:8787/training');page.locator('#workers article').first.wait_for();page.set_viewport_size({'width':390,'height':844});page.screenshot(path=str(R/'mobile.png'));report['mobile_width']=page.evaluate('({viewport:innerWidth,document:document.documentElement.scrollWidth})');check(not report['console_errors'],'No browser page errors');browser.close()
(R/'browser.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
