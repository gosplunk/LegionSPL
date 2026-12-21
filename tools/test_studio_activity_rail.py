"""Isolated Playwright rail regression checks. No server, credentials or execution routes.
Run: .venv/bin/python tools/test_studio_activity_rail.py --output /private/evidence
"""
import argparse
import datetime
import json
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser();parser.add_argument('--output',type=Path,required=True);args=parser.parse_args();args.output.mkdir(parents=True,exist_ok=True)
checks=[]
def check(ok,label):
    assert ok,label
    checks.append(label)

def fixture():
    now=time.time()
    machines=[dict(id=wid,label=name,address=ip,connected=True,contact_at=now,contact_fresh_seconds=45 if wid=='jupiter' else 120) for wid,name,ip in [('granite-amd','Granite','192.0.2.141'),('jupiter','Jupiter','192.0.2.173')]]
    def past(wid,age):return dict(id=wid+'-past',machine=wid,kind='training',title='Saved '+wid,state='completed',confirmed_alive=False,last_recorded_at=now-age,completed=4,total=4,href='#review?run='+wid+'-past',next_action='View results')
    workers=[dict(id='granite-amd',observed_at=now,connectivity='online',managed=dict(runs=[dict(state='completed',process_observation=dict(owned_process_alive=False,observed_at=now))])),dict(id='jupiter',observed_at=now,connectivity='online',owned_processes=[],observation_errors=[],runtime=dict(managed_qualification=dict(runs=[]),managed_trial=dict(runs=[]),ornith_comparisons=[],school=dict(runs=[])))]
    return dict(activity=dict(machines=machines,jobs=[past('granite-amd',90),past('jupiter',60)],logs=[],job_fresh_seconds=35,poll_interval_seconds=15,primary_id='granite-amd-past'),workers=workers,campaigns=[])

def job(wid='granite-amd',**fields):
    now=time.time()
    return dict(dict(id=wid+'-live',machine=wid,kind='training',title='Fixture training',activity='Training',state='running',confirmed_alive=True,process_observed_at=now,last_recorded_at=now,last_progress_at=now,completed=2,total=4,href='#program?program=fixture&section=live&job='+wid+'-live',next_action='Watch progress'),**fields)

with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path='/home/operator/.cache/ms-playwright/chromium-1217/chrome-linux/chrome',headless=True,args=['--no-sandbox'])
    ctx=browser.new_context(viewport=dict(width=1536,height=1024),has_touch=True)
    blocked=[];errors=[]
    html='''<!doctype html><meta charset="utf-8"><style>body{margin:0}button{font:inherit;cursor:pointer}</style><link rel="stylesheet" href="/training.css"><main id="studio"><aside class="studio-rail">LEGION</aside><section class="studio-body"><div class="studio-content"><h1>Isolated rail fixture</h1><p>No worker, provider or production route is available.</p></div></section></main><script src="/training-activity.js"></script><script src="/training-school.js"></script>'''
    def route(r):
        path=r.request.url.removeprefix('https://rail.fixture')
        if r.request.method!='GET' or not r.request.url.startswith('https://rail.fixture/'):
            blocked.append(r.request.url);r.abort();return
        if path=='/':r.fulfill(content_type='text/html',body=html)
        elif path in ['/training.css','/training-activity.js','/training-school.js']:r.fulfill(content_type='text/css' if path.endswith('.css') else 'text/javascript',body=(ROOT/'assets/legion'/path[1:]).read_text())
        else:r.fulfill(status=404,body='Fixture has no execution endpoints')
    ctx.route('**/*',route);page=ctx.new_page();page.on('pageerror',lambda e:errors.append(str(e)));page.clock.install();page.goto('https://rail.fixture/')
    def show(v,connected=True,context=None):
        page.evaluate('''({v,connected,context})=>{window.fixture=v;LegionStudioActivity.update(v.activity,{workers:v.workers,campaigns:v.campaigns,contextId:context,connected,lastRead:Date.now(),select:j=>{window.chosen=j.id;location.hash=j.href.slice(1)}})}''',dict(v=v,connected=connected,context=context))
    def label(wid='granite-amd'):return page.locator('#activity-host-'+wid+' .activity-worker-action').inner_text()
    def connection(wid='granite-amd'):return page.locator('#activity-host-'+wid+' .activity-worker-connection').inner_text()
    def geometry():return page.locator('[data-activity-host]').evaluate_all('(es)=>es.map(e=>{let r=e.getBoundingClientRect();let n=e.querySelector(".activity-worker-name").getBoundingClientRect(),a=e.querySelector(".activity-worker-action").getBoundingClientRect();return [r.x,r.y,r.width,r.height,n.x,n.y,a.x,a.y]})')
    v=fixture();show(v);check(label()=='Idle' and label('jupiter')=='Idle','Fresh explicit owned-process inventory permits Idle');initial=geometry()
    for state,kind,activity,extra,expected in [('loading','training','Loading model',{},'Loading model'),('running','training','Training',{},'Training · Update 2/4'),('comparing','evaluation','Generating answer 3 of 8',dict(current_response=3,response_total=8,completed=2,total=8),'Assessing · Answer 3/8'),('saving','training','Saving checkpoint',{},'Saving checkpoint'),('queued','training','Waiting in queue',dict(confirmed_alive=False),'Waiting · In queue')]:
        v=fixture();v['activity']['jobs'].append(job(state=state,kind=kind,activity=activity,**extra));show(v);check(label()==expected,expected);check(geometry()==initial,expected+' keeps exact card geometry')
    v=fixture();v['activity']['jobs'].append(job(kind='evaluation',state='comparing',current_response=3,response_total=8,completed=2,total=8));show(v)
    page.locator('#activity-host-granite-amd').focus();page.keyboard.press('Enter');check(page.evaluate('window.chosen')=='granite-amd-live' and 'section=live' in page.url,'Keyboard host action opens current session');check(page.locator('#studio').get_attribute('data-activity-mode')=='collapsed','Host action opens session without covering it with drawer')
    page.screenshot(path=str(args.output/'fixture-active-desktop.png'))
    show(v,False);check(label()=='Status unknown' and connection()=='Reconnecting','Browser disconnect does not invent idle or worker offline');check(geometry()==initial,'Disconnect geometry stable');show(v);check(label()=='Assessing · Answer 3/8','Reconnect retains same attempt and progress')
    v['activity']['jobs'][-1]['process_observed_at']=time.time()-100;show(v);check(label()=='Status unknown' and connection()=='Online','Worker heartbeat cannot replace stale owned-process observation')
    v=fixture();v['workers'][0]['managed']=None;v['workers'][0]['gpus']=[dict(utilization_percent=0)];show(v);check(label()=='Status unknown','0% GPU plus heartbeat is not Idle')
    v=fixture();v['workers'][0]['managed']['runs']=[None];show(v);check(label()=='Status unknown' and label('jupiter')=='Idle','Malformed one-host inventory cannot break other host')
    v=fixture();v['workers'][1]['owned_processes']=[dict(job_id='unresolved',state='identity_unconfirmed_do_not_relaunch')];show(v);check(label('jupiter')=='Status unknown','Unresolved owned journal does not permit idle')
    v['workers'][1]['runtime']['managed_trial']['runs']=[dict(job_id='unresolved',owned_process_alive=False,state='COMPLETED')];show(v);check(label('jupiter')=='Idle','Fresh typed terminal observation resolves legacy journal tombstone')
    v=fixture();v['workers'][1]['runtime']['school']['runs']=[dict(id='school-ended',state='completed',process_alive=False)];show(v);check(label('jupiter')=='Idle','School terminal process observation supports idle after completion')
    v['workers'][1]['runtime']['school']['runs'][0]['process_alive']=True;show(v);check(label('jupiter')=='Status unknown','Live process inventory prevents Idle even without a displayed job row')
    v=fixture();v['campaigns']=[dict(worker='jupiter',phase='Training',waiting=dict(reason='OTHER_GPU_WORKLOAD_PRESENT'))];show(v);check(label('jupiter')=='Waiting · GPU busy','Current readiness blocker is concise and separate from connectivity')
    v=fixture();v['campaigns']=[dict(worker='granite-amd',phase='Reviewing')];v['activity']['jobs'].append(job('legion',kind='codex_review',state='reviewing'));show(v);check(label()=='Idle' and label('jupiter')=='Idle','Legion reviewers never become GPU-host work');check(geometry()==initial,'Awaiting reviews geometry stable')
    v['workers'][0]['managed']=None;show(v);check(label()=='Status unknown','Awaiting reviews still requires confirmed idle')
    v=fixture();v['activity']['machines'][0].update(connected=False,contact_at=time.time()-200);v['workers'][0]['observed_at']=time.time()-200;show(v);check(label()=='Status unknown' and connection()=='Reconnecting','Stale worker observation is unknown, reconnecting')
    v['workers'][0].update(observed_at=time.time(),connectivity='offline');show(v);check(connection()=='Offline' and label()=='Status unknown','Fresh explicit connection failure is Offline without declaring execution stopped')
    v=fixture();v['activity']['jobs'].insert(0,dict(job(),id='old',state='completed',confirmed_alive=False,last_recorded_at=time.time()-1000));show(v);page.locator('#activity-host-granite-amd').tap();check(page.evaluate('window.chosen')=='granite-amd-past','Idle host selects latest recorded session, not current stale selection')
    # Current time, no API/network polling is added: the existing five-second display tick expires proof.
    page.clock.fast_forward(125000);check(label()=='Status unknown','Existing display tick expires idle evidence without a response')
    page.clock.set_system_time(datetime.datetime.now());page.clock.resume()
    for width,height in [(1536,1024),(1280,900),(1024,900),(768,900),(390,844),(360,780)]:
        page.set_viewport_size(dict(width=width,height=height));v=fixture();show(v);g=geometry()
        check(page.locator('[data-activity-host]').count()==2 and all(x[2]>100 and x[3]>=60 for x in g),str(width)+' both stable host entries visible')
        check(page.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),str(width)+' no horizontal overflow')
        v['activity']['jobs'].append(job(kind='evaluation',state='comparing',current_response=12,response_total=12));show(v,False);check(geometry()==g,str(width)+' reconnect keeps host positions')
        show(v);page.screenshot(path=str(args.output/f'fixture-rail-{width}.png'))
    page.locator('#activity-host-jupiter').tap();check(page.evaluate('window.chosen')=='jupiter-past','Narrow touch opens Jupiter latest session')
    page.locator('#activity-expand').tap();check(page.locator('#activity-drawer').is_visible(),'Drawer remains available');page.keyboard.press('Escape');check(not page.locator('#activity-drawer').count(),'Escape still collapses drawer')
    # Status icon is global execution, independent of the selected saved session.
    page.set_viewport_size(dict(width=1536,height=1024))
    def indicator():return page.locator('.activity-headline')
    def style(prop):return indicator().evaluate('(e,p)=>getComputedStyle(e,"::before")[p]',prop)
    def review(n=1,state='reviewing'):
        v=fixture()
        v['activity']['jobs'] += [job('legion',id='review-'+str(i),kind='codex_review',state=state,confirmed_alive=state=='reviewing',activity='Reviewing saved answers') for i in range(n)]
        return v
    v=review();show(v)
    page.evaluate("LegionStudioActivity.update(fixture.activity,{workers:fixture.workers,connected:true,lastRead:Date.now(),contextId:'granite-amd-past',summary:()=> '1 Codex review running on Legion'})")
    check(indicator().inner_text()=='1 Codex review running on Legion','Singular review wording with saved session selected')
    check(style('animationName')=='studio-activity-spin','Confirmed global reviewer spins despite historical selection')
    check(style('borderTopColor')=='rgb(68, 216, 192)','Running indicator retains teal accent')
    size=indicator().evaluate('e=>[getComputedStyle(e,"::before").width,getComputedStyle(e,"::before").height]')
    check(page.locator('.activity-dot').evaluate_all('(es)=>es.every(e=>getComputedStyle(e).animationName==="none")'),'Device Online dots stay static during review')
    page.locator('.activity-bottom').screenshot(path=str(args.output/'fixture-review-running.png'))
    v=review(2);show(v);check(indicator().inner_text()=='2 Codex reviews running on Legion','Plural review wording')
    check('2 Codex reviews' in page.locator('#activity-counts').inner_text(),'Count summary uses plural reviews')
    # The ordinary program headline must use the same singular/plural wording.
    for n in [1,2]:
        text=page.evaluate("""n=>{LegionTrainingSchool.init({connected:true,data:{programs:[{id:'school-fixture',phase:'Reviewing',active_operations:Array.from({length:n},()=>({kind:'review',state:'reviewing',process_alive:true,observed_at:Date.now()/1000}))}],activity:{jobs:[]}}});return LegionTrainingSchool.headline()}""",n)
        check(text==str(n)+' Codex review'+('' if n==1 else 's')+' running on Legion','Program summary agrees for '+str(n)+' reviewer(s)')
    show(v,False);check('disconnected' in indicator().inner_text() and style('animationName')=='none','Disconnect clears spinner and labels cached status')
    show(v);check(style('animationName')=='studio-activity-spin','Fresh reconnect restores spinner')
    v['activity']['jobs'][-1]['process_observed_at']=time.time()-100;show(v)
    check('Status unknown' in indicator().inner_text() and style('animationName')=='none','Stale process observation suppresses reassuring animation')
    v=review();show(v);page.clock.pause_at(datetime.datetime.now());page.clock.fast_forward(40000)
    check(style('animationName')=='none' and ('unknown' in indicator().inner_text() or 'disconnected' in indicator().inner_text()),'Existing display tick expires running animation without another poll')
    page.clock.set_system_time(datetime.datetime.now());page.clock.resume()
    for phase,mode in [('completed','completed'),('blocked','needs-attention'),('failed','needs-attention')]:
        v=review(state=phase);v['activity']['jobs']=v['activity']['jobs'][-1:];v['activity']['jobs'][0]['primary']=True;show(v,context=v['activity']['jobs'][0]['id'])
        check(mode in indicator().get_attribute('class') and style('animationName')=='none',phase+' uses static result/attention icon: '+indicator().get_attribute('class')+' / '+indicator().inner_text()+' / '+style('animationName'))
        check(style('maskImage')!='none' and 'Reviewing saved answers' not in indicator().inner_text(),phase+' renders a visible icon and terminal status label')
        check(indicator().evaluate('e=>[getComputedStyle(e,"::before").width,getComputedStyle(e,"::before").height]')==size,phase+' preserves icon dimensions')
        page.locator('.activity-bottom').screenshot(path=str(args.output/('fixture-review-'+phase+'.png')))
    v=fixture();v['activity']['jobs']=[];show(v)
    check('idle' in indicator().get_attribute('class') and style('animationName')=='none','Idle uses a neutral static indicator')
    v['campaigns']=[dict(phase='Paused',decision_required=True)];show(v)
    check('needs-attention' in indicator().get_attribute('class'),'Awaiting user action uses attention icon without an active job')
    v=review();show(v);page.emulate_media(reduced_motion='reduce')
    check(style('animationName')=='none' and indicator().inner_text()=='1 Codex review running on Legion','Reduced motion retains readable running label without motion')
    page.emulate_media(reduced_motion='no-preference')
    page.locator('#studio').evaluate("e=>e.dataset.view='ornith-trial'")
    check(style('animationName')=='studio-activity-spin','Review animation remains available on other Studio pages')
    page.set_viewport_size(dict(width=390,height=844));show(v)
    check(page.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),'Running indicator fits narrow rail')
    page.locator('.activity-bottom').screenshot(path=str(args.output/'fixture-review-running-narrow.png'))
    check(not errors,'No browser runtime errors');check(not blocked,'No requests to any worker or production/provider route')
    browser.close()
(args.output/'fixture-results.json').write_text(json.dumps(dict(scope='Isolated browser fixtures, actual rail JS/CSS, no server/executors or production routes',checks=checks,errors=errors),indent=2)+'\n');print(json.dumps(dict(checks=len(checks))))
