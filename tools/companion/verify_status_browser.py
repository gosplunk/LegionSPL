import json,socket,subprocess,tempfile,time,shutil
from pathlib import Path
from playwright.sync_api import sync_playwright
root=Path(__file__).resolve().parents[2]
out=root/'docs/runbooks/companion-status-repair-20261027'
s=socket.socket();s.bind(('127.0.0.1',0));port=s.getsockname()[1];s.close();base='http://127.0.0.1:'+str(port)
state=tempfile.mkdtemp(prefix='companion-status-fixture-')
server=subprocess.Popen(['python3.9',str(root/'tools/companion/preview.py'),'--directory',state,'--port',str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
 for _ in range(100):
  try:
   with socket.create_connection(('127.0.0.1',port),timeout=.1):break
  except OSError:time.sleep(.05)
 with sync_playwright() as p:
  browser=p.chromium.launch(executable_path='/root/.cache/puppeteer/chrome/linux-148.0.7778.97/chrome-linux64/chrome',headless=True,args=['--no-sandbox'])
  context=browser.new_context(http_credentials={'username':'alice','password':'preview-only'})
  page=context.new_page();errors=[];mutations=[]
  page.on('pageerror',lambda error:errors.append(str(error)))
  page.on('request',lambda request:mutations.append(request.url) if request.method!='GET' else None)
  operation=dict(operation_key='f'*64,operation_id='11111111-1111-4111-8111-111111111111',kind='analyze_attachments',state='running',actor='alice',recorded_at='2026-10-27T01:00:00Z',message='Fixture acknowledgment')
  def route(req):
   if '/operations/' in req.request.url:return req.fulfill(json={**operation,'state':'uncertain','message':'Fixture uncertain outcome','executed':None})
   response=req.fetch();body=response.json()
   if 'manifest' in body:body['operations']=[operation]
   req.fulfill(response=response,json=body)
  page.route('**/api/cases/*',route);page.route('**/api/operations/*',route)
  page.goto(base+'/cases');page.get_by_role('link',name='Failed authentication on lab-host',exact=True).click()
  page.locator('#lc-note').fill('Unsaved analyst draft must survive polling')
  card=page.locator('article').filter(has=page.locator('.lc-check-operation'))
  assert card.locator('.lc-badge').inner_text()=='running'
  page.locator('.lc-check-operation').click();page.get_by_role('dialog').wait_for()
  assert card.locator('.lc-badge').inner_text()=='uncertain'
  assert page.locator('#lc-note').input_value()=='Unsaved analyst draft must survive polling'
  assert not mutations and not errors
  page.keyboard.press('Escape');page.screenshot(path=str(out/'isolated-status-refresh.png'),full_page=True)
  (out/'browser-fixture.json').write_text(json.dumps({'validation':'isolated preview with recorded-state HTTP fixtures, not provider inference','summary_updates_without_reload':True,'draft_preserved':True,'mutations':mutations,'page_errors':errors},indent=2))
  browser.close();print('Status browser fixture passed; draft preserved; zero mutations')
finally:
 server.terminate();server.wait(timeout=5);shutil.rmtree(state)
