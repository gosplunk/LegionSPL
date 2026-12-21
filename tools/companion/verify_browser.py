#!/usr/bin/env python3
"""Exercise the real UI and service through an explicitly isolated fixture server."""
import base64
import io
import os
import json
from pathlib import Path
import sys
import atexit
import socket
import subprocess
import tempfile
import time
import shutil
from playwright.sync_api import sync_playwright
from PIL import Image
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/companion/screenshots';OUT.mkdir(parents=True,exist_ok=True)
_listener=socket.socket();_listener.bind(('127.0.0.1',0));_port=_listener.getsockname()[1];_listener.close()
BASE='http://127.0.0.1:'+str(_port)
_state=tempfile.mkdtemp(prefix='browser-run-',dir=str(ROOT/'artifacts/companion'))
_log=open(ROOT/'artifacts/companion/browser-server.log','w')
_server=subprocess.Popen([sys.executable,str(ROOT/'tools/companion/preview.py'),'--directory',_state,'--port',str(_port)],stdout=_log,stderr=_log)
def _cleanup():
 _server.terminate();_server.wait(timeout=5);_log.close();shutil.rmtree(_state)
atexit.register(_cleanup)
for _ in range(100):
 try:
  with socket.create_connection(('127.0.0.1',_port),timeout=.1):break
 except OSError:time.sleep(.05)
CHROME=os.environ.get('COMPANION_CHROMIUM','/root/.cache/puppeteer/chrome/linux-148.0.7778.97/chrome-linux64/chrome')
if not Path(CHROME).exists():CHROME=None
report={'validation':'isolated HTTP service + SQLite objects + rendered bundled UI; synthetic evidence; not native Splunk','screenshots':[],'checks':[],'console_errors':[],'unexpected_requests':[]}

def check(value,label):
 if not value:raise AssertionError(label)
 report['checks'].append(label)

def capture(page,name):
 path=OUT/(name+'.png');page.screenshot(path=str(path),full_page=False)
 if 'case-detail' in name:page.screenshot(path=str(OUT/(name+'-full.png')),full_page=True)
 report['screenshots'].append(str(path.relative_to(ROOT)))
 path.with_suffix('.png.meta.json').write_text(json.dumps(dict(validation=report['validation'],viewport=page.viewport_size,url=page.url),indent=2))

def no_overflow(page,label):check(page.evaluate('document.documentElement.scrollWidth <= innerWidth'),label+' document fits viewport')

with sync_playwright() as p:
 browser=p.chromium.launch(executable_path=CHROME,headless=True,args=['--no-sandbox'])
 context=browser.new_context(http_credentials={'username':'alice','password':'preview-only'},viewport={'width':1440,'height':1000})
 # No external network is needed, including fonts and scripts.
 context.route('**/*',lambda route:route.continue_() if route.request.url.startswith(BASE) or route.request.url.startswith('data:') else (report['unexpected_requests'].append(route.request.url),route.abort()))
 page=context.new_page();page.on('pageerror',lambda e:report['console_errors'].append(str(e)))
 mutations=[];mutation_headers=[];page.on('request',lambda r:(mutations.append(r.url),mutation_headers.append(r.headers.get('x-requested-with'))) if r.method!='GET' else None)
 page.goto(BASE+'/cases');page.get_by_role('heading',name='Cases',exact=True).wait_for()
 page.get_by_role('table').wait_for();check(page.get_by_role('row').count()==7,'Alice sees six authorized fixture cases')
 capture(page,'cases-desktop');no_overflow(page,'desktop list')
 page.get_by_label('Search cases').fill('VPN');page.wait_for_timeout(500);check(page.get_by_role('row').count()==2,'Server-side title filter narrows results')
 page.get_by_label('Search cases').fill('');page.wait_for_timeout(500)
 page.get_by_role('link',name='Failed authentication on lab-host',exact=True).click();page.get_by_role('heading',name='Case brief',exact=True).wait_for()
 key=page.url.split('#')[1]
 check(len(key)==64,'Original shared case key retained in deep link')
 check(page.get_by_text('record:original-0',exact=True).count()==1,'Original evidence reference rendered')
 check(not page.get_by_role('button',name='↗ Continue in Legion').is_enabled(),'Undeployed protected continuation is unavailable')
 capture(page,'case-detail-desktop');no_overflow(page,'desktop detail')
 page.get_by_role('button',name='Gather surrounding evidence').click();page.get_by_role('dialog').wait_for()
 check('Collection is unavailable' in page.get_by_role('dialog').inner_text(),'Gather truthfully reports the unavailable authorized workflow')
 check('Retained scope:' in page.get_by_role('dialog').inner_text(),'Unavailable gather preserves the original absolute scope preview')
 check(not page.get_by_role('button',name='Request collection').is_enabled(),'Unavailable gather cannot execute')
 capture(page,'gather-desktop')
 page.keyboard.press('Escape');check(not page.get_by_role('dialog').is_visible(),'Escape dismisses native dialog')
 check(page.evaluate("document.activeElement.id === 'lc-gather'"),'Dialog dismissal returns focus to trigger')
 page.get_by_role('button',name='Review case').click();check(not page.get_by_role('button',name='Request analysis').is_enabled(),'Unavailable review cannot claim execution')
 page.keyboard.press('Escape')
 page.reload();page.get_by_role('heading',name='Case brief',exact=True).wait_for()
 check(not mutations,'Open, refresh, gather preview and review preview cause zero mutations or execution')
 # Real note mutation through the service.
 note='Browser verification note <script>window.compromised=true</script>\n  formatting stays'
 page.get_by_label('Add an analyst note').fill(note);page.get_by_role('button',name='Add note',exact=True).click()
 page.get_by_text(note,exact=True).wait_for();check(page.evaluate('!window.compromised'),'Untrusted note rendered as text')
 check('alice' in page.locator('#lc-notes').inner_text(),'Server-derived note author visible')
 page.get_by_role('button',name='+ Paste text / logs').click();page.get_by_label('Caption',exact=True).fill('Browser pasted logs');raw='  retained\tlog\nsecond line\r\n'
 attempts=[]
 def lose_text_ack(route):
  attempts.append(route.request.post_data_json)
  response=route.fetch()
  check(response.status==200,'Isolated native-style intake request commits before lost-ack injection')
  if len(attempts)==1:route.fulfill(status=503,content_type='application/json',body=json.dumps({'code':'upstream_unavailable','message':'Isolated lost acknowledgment after commit'}))
  else:route.fulfill(response=response)
 intake_route=BASE+'/api/cases/'+key+'/intake';page.route(intake_route,lose_text_ack)
 page.get_by_label('Original text / logs').fill(raw);page.get_by_role('button',name='Save text',exact=True).click()
 page.get_by_text('Outcome unknown. Keep this page open and retry the same action; its operation ID will be reused.',exact=True).wait_for()
 page.get_by_role('button',name='Save text',exact=True).click()
 page.get_by_role('heading',name='Browser pasted logs',exact=True).wait_for()
 page.unroute(intake_route,lose_text_ack)
 check(len(attempts)==2 and attempts[0]['operation_id']==attempts[1]['operation_id'],'HTTP 503 after commit preserves the intake operation ID on retry')
 detail=context.request.get(BASE+'/api/cases/'+key).json()
 check(sum(a['content'].get('caption')=='Browser pasted logs' for a in detail['activities'])==1,'Lost acknowledgment and retry create one retained text activity')
 page.get_by_role('heading',name='Browser pasted logs',exact=True).wait_for();check(page.get_by_text('retained\tlog',exact=False).count()>0,'Text intake survives UI save and refresh')
 # File selection, drag/drop, clipboard paste all feed the same validated upload path.
 image=io.BytesIO();Image.new('RGB',(40,20),'#49d9f9').save(image,format='PNG');png=image.getvalue();b64=base64.b64encode(png).decode()
 for method in ['file','drop','paste']:
  page.get_by_role('button',name='+ Add images').click()
  if method=='file':page.get_by_label('Choose a file, drop an image or paste from your clipboard').set_input_files({'name':'browser-fixture.png','mimeType':'image/png','buffer':png})
  else:
   page.evaluate('''({data,method})=>{const bytes=Uint8Array.from(atob(data),c=>c.charCodeAt(0));const f=new File([bytes],'browser-'+method+'.png',{type:'image/png'});const dt=new DataTransfer();dt.items.add(f);if(method==='drop')document.querySelector('#lc-drop').dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true,cancelable:true}));else document.querySelector('#lc-dialog').dispatchEvent(new ClipboardEvent('paste',{clipboardData:dt,bubbles:true,cancelable:true}));}''',dict(data=b64,method=method))
  page.get_by_label('Caption / accessible description').fill('Browser '+method+' image')
  page.get_by_role('button',name='Save image',exact=True).click();page.get_by_text('Browser '+method+' image',exact=True).wait_for()
  check(page.get_by_role('button',name='Open image: Browser '+method+' image').count()==1,method+' image intake persisted')
 page.get_by_role('button',name='Open image: Browser paste image').click();page.get_by_role('dialog').wait_for();check(page.locator('.lc-full-image').evaluate('(img)=>img.complete && img.naturalWidth===40'),'Authorized full-image view loads immutable original')
 page.keyboard.press('Escape')
 page.get_by_role('button',name='Analyze selected attachments').click();check(not page.get_by_role('button',name='Request analysis').is_enabled(),'Missing vision is visibly unavailable')
 page.keyboard.press('Escape')
 for width,height,label in [(390,844,'narrow')]:
  page.set_viewport_size(dict(width=width,height=height));page.goto(BASE+'/cases');page.get_by_role('table').wait_for();capture(page,'cases-'+label);no_overflow(page,'narrow list')
  page.goto(BASE+'/cases#'+key);page.get_by_role('heading',name='Case brief',exact=True).wait_for();capture(page,'case-detail-'+label);no_overflow(page,'narrow detail')
  page.get_by_role('button',name='Gather surrounding evidence').click();capture(page,'gather-'+label);no_overflow(page,'narrow gather');page.keyboard.press('Escape')
  page.goto(BASE+'/agents');page.get_by_role('heading',name='Agents',exact=True).wait_for();capture(page,'agents-'+label);no_overflow(page,'narrow agents')
  check(page.get_by_role('button').count()==0,'Agents placeholder contains no executing controls')
 page.set_viewport_size(dict(width=1440,height=1000));page.goto(BASE+'/agents');page.get_by_role('heading',name='Agents',exact=True).wait_for();capture(page,'agents-desktop')
 page.goto(BASE+'/activity');page.get_by_role('heading',name='Activity',exact=True).wait_for();page.get_by_text('Browser pasted logs',exact=True).wait_for();capture(page,'activity-desktop')
 page.goto(BASE+'/status');page.get_by_role('heading',name='Connections & prerequisites',exact=True).wait_for();capture(page,'status-desktop')
 # Two independently authenticated principals, direct-link denial through actual HTTP.
 bob=browser.new_context(http_credentials=dict(username='bob',password='preview-only'),viewport=dict(width=1000,height=800));bp=bob.new_page();bp.goto(BASE+'/cases');bp.get_by_role('table').wait_for()
 check(bp.get_by_role('row').count()==4,'Bob sees only three shared cases')
 # Select a private case from Alice's listing (unshared fixture index 1).
 forbidden=context.request.get(BASE+'/api/cases').json()['cases'];private=next(x['case_key'] for x in forbidden if x['case_id']=='case-fixture-1041')
 check(bob.request.get(BASE+'/api/cases/'+private).status==404,'Bob direct private-case API access denied')
 check(bob.request.get(BASE+'/api/cases/'+private+'/export').status==404,'Bob direct export bypass denied')
 check(not any('/operations' in url for url in mutations),'Browser interactions dispatch no search/model operations')
 check(not report['console_errors'],'Zero browser JavaScript errors')
 check(not report['unexpected_requests'],'All UI assets work without external network')
 bob.close();context.close();check(mutation_headers and all(value=='XMLHttpRequest' for value in mutation_headers),'UI mutations use the native Splunk XHR CSRF header contract')
 browser.close()
(ROOT/'artifacts/companion/browser-verification.json').write_text(json.dumps(report,indent=2))
print(json.dumps({'checks':len(report['checks']),'screenshots':len(report['screenshots']),'errors':report['console_errors']},indent=2))
