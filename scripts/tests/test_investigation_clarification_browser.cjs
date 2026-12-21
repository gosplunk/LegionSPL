#!/usr/bin/env node
/** Actual-template, fully intercepted Investigation rendering regression.
 * No server, credentials, inference, search, or production history is used.
 * Export a current fixture with the established layout-test stubs first. */
'use strict';
const fs=require('node:fs'),path=require('node:path'),childProcess=require('node:child_process'),crypto=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),arg=(n,d)=>process.argv.includes(n)?process.argv[process.argv.indexOf(n)+1]:d;
const phase=arg('--phase','after'),root=path.resolve(arg('--fixture-root','/tmp/legion-investigation-clarification')),out=path.resolve(arg('--out','/tmp/legion-investigation-clarification-results'));
fs.mkdirSync(out,{recursive:true,mode:0o700});
let source=fs.readFileSync(path.join(__dirname,'test_investigation_trail_browser.cjs'),'utf8').split('(async()=>{const browser=')[0].replace('/home/operator/LegionSPL/docs/migration/investigation-trail-20261014/synthetic-completed-result.json',path.join(repo,'docs/migration/investigation-trail-20261014/synthetic-completed-result.json')).replace('window.__qaNodes={};window.__qaCases={};',"window.__qaNodes=JSON.parse(sessionStorage.getItem('__qaSavedNodes')||'{}');window.__qaCases=JSON.parse(sessionStorage.getItem('__qaSavedCases')||'{}');");
const streamHook="if(u.pathname==='/api/ask/stream'){const record=";
if(!source.includes(streamHook))throw new Error('Established stream fixture hook changed; review before injecting HTTP failure');
source=source.replace(streamHook,"if(u.pathname==='/api/ask/stream'){if(window.__qaNextHttpFailure){const failure=window.__qaNextHttpFailure;window.__qaNextHttpFailure=null;window.__qaHttpFailures.push(JSON.parse(options.body));return json(failure.body,failure.status);}const record=");
source=source.replaceAll('path:u.pathname,origin:u.origin','path:u.pathname,query:u.search,origin:u.origin');
const fake={...process,argv:['node','fixture','--phase',phase,'--fixture-root',root,'--out',out]};
const h=new Function('require','process','__dirname',source+'\nreturn {context,begin,complete,fixture,fail,tab,label,event,register,inspect,finishContext,sessions};')(require,fake,__dirname);
const checks=[],records=[],captures=[];
function check(name,pass,detail){checks.push({name,pass:!!pass,...(detail===undefined?{}:{detail})});if(!pass)console.error('FAILED: '+name);}
function contract(payload,nodes,cases){
 const contractRoot=path.resolve(arg('--contract-source',repo)),python=process.env.LEGION_TEST_PYTHON||'/home/operator/LegionSPL/.venv/bin/python';
 const code=String.raw`
import ast,hashlib,importlib.util,io,json,sys,types
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch
repo=Path(sys.argv[1]); frozen=Path(sys.argv[2]);sys.path[:0]=[str(repo/'scripts'),str(repo)]
from scripts.tests.test_web_ui_pivots import wus
source=frozen/'scripts/web_ui_server.py';module_source=frozen/'scripts/investigation_clarification.py';formatter_source=frozen/'scripts/ollama_log_stream.py'
spec=importlib.util.spec_from_file_location('investigation_clarification',module_source);module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
tree=ast.parse(source.read_text());handler=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='Handler')
names=['_parse_ask_request_data','_log_request_event']; selected=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names]
selected.extend(n for n in handler.body if isinstance(n,ast.FunctionDef) and n.name in ['_stream_ask_investigation','_write_sse_error'])
scope=dict(wus.__dict__);formatter=next(n for n in ast.parse(formatter_source.read_text()).body if isinstance(n,ast.FunctionDef) and n.name=='format_sse');exec(compile(ast.Module(body=[formatter],type_ignores=[]),str(formatter_source),'exec'),scope);exec(compile(ast.Module(body=selected,type_ignores=[]),str(source),'exec'),scope)
data=json.load(sys.stdin);nodes=data['nodes'];cases=data['cases'];parsed={};errors=[];headers=[];log_output=io.StringIO()
def load_node(cid,nid):return nodes.get(cid+'|'+nid)
def load_case(cid):return cases.get(cid,{'timeline':[]})
scope['load_case_node']=load_node;scope['load_case']=load_case
parser=scope['_parse_ask_request_data']
def capture(payload):
 result,error=parser(payload);parsed.update(result);errors.append(error);return result,error
scope['_parse_ask_request_data']=capture
class StopBeforeExecution(Exception):pass
def stop():raise StopBeforeExecution()
h=object.__new__(wus.Handler);h.wfile=io.BytesIO();h.send_response=lambda status:headers.append(['status',int(status)]);h.send_header=lambda k,v:headers.append([k,v]);h.end_headers=lambda:None
h._session_token_from_cookie=stop;h._write_sse_error=types.MethodType(scope['_write_sse_error'],h)
with redirect_stdout(log_output),patch.object(wus,'run_multi_model_soc',side_effect=AssertionError('No graph execution allowed')) as graph,patch.object(wus,'run_agentic_investigation',side_effect=AssertionError('No inference allowed')) as agentic:
 try:scope['_stream_ask_investigation'](h,data['payload'])
 except StopBeforeExecution:pass
 raw=h.wfile.getvalue().decode();events=[]
 for frame in raw.split('\n\n'):
  values=[line[6:] for line in frame.splitlines() if line.startswith('data: ')];kind=next((line[7:] for line in frame.splitlines() if line.startswith('event: ')),None)
  if values:events.append({'event':kind,'data':json.loads('\n'.join(values))})
output={'accepted':bool(parsed) and not any(errors),'error':errors[-1] if errors else None,'parsed':parsed,'headers':headers,'events':events,'rejection_logs':[json.loads(line) for line in log_output.getvalue().splitlines() if line.strip()],'graph_calls':graph.call_count,'agentic_calls':agentic.call_count,'source_sha256':{str(p.relative_to(frozen)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [source,module_source,formatter_source]}}
print(json.dumps(output))
`;
 return JSON.parse(childProcess.execFileSync(python,['-c',code,repo,contractRoot],{input:JSON.stringify({payload,nodes,cases}),encoding:'utf8',env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'},timeout:20000,maxBuffer:2*1024*1024}));
}
async function submitContract(s,question,name,{expected='ordinary'}={}){
 const count=await s.p.evaluate(()=>window.__qaWork.length);await s.p.locator('#question').fill(question);await s.p.locator('#run').click();await s.p.waitForFunction(n=>window.__qaWork.length===n+1,count);
 const data=await s.p.evaluate(()=>({payload:window.__qaWork.at(-1).payload,nodes:window.__qaNodes,cases:window.__qaCases})),receipt=contract(data.payload,data.nodes,data.cases);
 records.push({name,kind:'real-browser-payload-through-exact-Python-stream-validation',...data,receipt});
 check(name+': no model/graph execution at real validation boundary',receipt.graph_calls===0&&receipt.agentic_calls===0);
 if(expected==='ordinary'){
  check(name+': browser has no pending clarification before ordinary request',await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification())===null);
  check(name+': '+(phase==='before'?'reproduces null-placeholder rejection':'ordinary request accepted by real Python contract'),phase==='before'?!receipt.accepted&&receipt.error==='Enter your answer to the pending clarification before continuing.':receipt.accepted,receipt);
  if(phase!=='before')check(name+': ordinary payload has no clarification markers',['clarification_response','clarification_request_id','clarification_investigation_id'].every(k=>!Object.hasOwn(data.payload,k)),data.payload);
 }else if(expected==='stale')check(name+': real server rejects stale saved identity',!receipt.accepted&&/different request|already has a response|no pending clarification/i.test(receipt.error||''),receipt);
 else if(expected==='missing')check(name+': real server rejects missing saved node',!receipt.accepted&&/pending clarification could not be found/i.test(receipt.error||''),receipt);
 else check(name+': explicit saved clarification accepted',receipt.accepted&&receipt.parsed.clarification_context?.response===question,receipt);
 if(!receipt.accepted){for(const event of receipt.events)await h.event(s,event.event,event.data);await s.p.waitForFunction(()=>!window.LegionInvestigationTrail.inspect().running);}
 return {data,receipt};
}
async function visibleErrorState(s,message){
 const matches=await s.p.getByText(message,{exact:true}).evaluateAll(elements=>elements.map(e=>({id:e.id,display:getComputedStyle(e).display,visibility:getComputedStyle(e).visibility,has_rect:!!e.getClientRects().length,visible:!!e.getClientRects().length&&getComputedStyle(e).visibility!=='hidden'})));
 return{terminalHidden:await s.p.locator('#trail-terminal-step').isHidden(),noticeHidden:await s.p.locator('#trail-notice').isHidden(),matches,visibleCount:matches.filter(e=>e.visible).length};
}
async function snapshot(s,name){
 const record=await s.p.evaluate(()=>{
  const visible=e=>{const r=e.getBoundingClientRect(),c=getComputedStyle(e);return !!(r.width&&r.height&&c.visibility!=='hidden'&&c.display!=='none');};
  const fields=['display','position','width','height','backgroundColor','backgroundImage','border','outline','boxShadow','filter','backdropFilter','transform','overflow','contain','isolation','content','zIndex'];
  const style=(e,pseudo)=>{const c=getComputedStyle(e,pseudo);return Object.fromEntries(fields.map(k=>[k,c[k]]));};
  const selectors=['.app-main','.trail-workspace','.trail-workspace-panel:not([hidden])','.trail-card','.trail-card-actions','[data-workspace-go="evidence"]','#trail-evidence-preview','#summary','#trail-next-actions'];
  const elements=selectors.flatMap(selector=>[...document.querySelectorAll(selector)].map(e=>({selector,text:e.textContent.trim().slice(0,100),visible:visible(e),rect:e.getBoundingClientRect().toJSON(),style:style(e),before:style(e,'::before'),after:style(e,'::after')})));
  const evidenceButtons=[...document.querySelectorAll('button')].filter(e=>/full\s+evidence/i.test(e.textContent)).map(e=>({text:e.textContent.trim(),visible:visible(e),rect:e.getBoundingClientRect().toJSON()}));
  const ids=[...document.querySelectorAll('[id]')].map(e=>e.id),duplicates=[...new Set(ids.filter((id,i)=>ids.indexOf(id)!==i))];
  return {viewport:[innerWidth,innerHeight],scroll:[document.documentElement.scrollWidth,document.documentElement.scrollHeight],evidenceButtons,duplicateIds:duplicates,elements,selected:window.LegionInvestigationTrail.inspect()};
 });
 records.push({name,...record});
 check(name+': exactly one Full Evidence action exists',record.evidenceButtons.length===1,record.evidenceButtons);
 check(name+': no duplicate DOM ids',!record.duplicateIds.length,record.duplicateIds);
 check(name+': no document horizontal overflow',record.scroll[0]<=record.viewport[0]+1,record.scroll);
 const file=phase+'-'+name+'.png';await h.label(s,'ISOLATED ACTUAL-TEMPLATE FIXTURE · NO LIVE SEARCH');await s.p.evaluate(()=>{document.getElementById('qa-synthetic-label').style.cssText='position:fixed;z-index:100000;bottom:0;left:0;padding:1px 4px;background:#171321;color:#ffe0a0;font:9px/1.2 system-ui;pointer-events:none';});await s.p.screenshot({path:path.join(out,file),fullPage:false});captures.push(file);
 return record;
}
async function renderCases(browser,viewport){
 const s=await h.context(browser,{viewport}),suffix=viewport.width+'x'+viewport.height;
 await snapshot(s,'initial-'+suffix);
 await h.begin(s);await h.complete(s,h.fixture('complete','render-first'));
 await snapshot(s,'completed-'+suffix);
 for(const tab of ['evidence','spl','history','playbook','findings']){await h.tab(s,tab);await s.p.waitForTimeout(60);}
 await s.p.setViewportSize({width:Math.max(390,viewport.width-73),height:viewport.height-20});await s.p.waitForTimeout(80);await s.p.setViewportSize(viewport);await s.p.waitForTimeout(80);
 await snapshot(s,'navigation-resize-'+suffix);
 await h.begin(s,'Synthetic second completed question');await h.complete(s,h.fixture('large','render-second'));
 await snapshot(s,'updated-'+suffix);
 check(suffix+': navigation and resize dispatch no extra work',await s.p.evaluate(()=>window.__qaWork.length)===2);
 await h.finishContext(s);
}
function clarificationResult(id='clarify-auth',caseId='SYNTHETIC-CASE-1'){
 const r=h.fixture('clarification',id),question='Did I have any failed logins on any of my machines in the last 7 days?';
 r.question=question;r.root_question=question;r.case_context.root_question=question;r.case_context.case_id=caseId;r.rows_returned=0;r.spl_results_preview=[];r.selected_spl_details=[];r.selected_tool='';r.query_args={earliest_time:'-7d',latest_time:'now'};r.evidence={};r.generated_spl='';r.results_complete=false;r.actual_model_calls=[];r.actual_mcp_dispatches={total_dispatched:0,calls:[]};r.semantic_clarification={required:true,question:'Should I search Linux authentication logs only, or another named dataset?'};return r;
}
async function writerFailure(s){
 const id=await s.p.evaluate(()=>window.__qaWork.at(-1).id);
 await h.event(s,'stage',{request_id:id,node:'writer',phase:'enter',label:'Synthetic writer attempt'});
 await h.event(s,'error',{request_id:id,code:'INTERNAL_ERROR',message:'Synthetic writer failed before any search ran.',failed_stage:'writer',completed_stages:[{stage:'planner',duration_ms:125}],actual_model_calls:[{role:'planner',model:'SYNTHETIC-COMPLETED-PLANNER',success:true,status:'completed',completed_at:'2026-10-21T00:00:01Z'},{role:'writer',model:'SYNTHETIC-FAILED-WRITER',success:false,status:'failed',completed_at:'2026-10-21T00:00:02Z'}],actual_mcp_dispatches:{total_dispatched:0,calls:[]}});
 await s.p.waitForFunction(()=>!window.LegionInvestigationTrail.inspect().running);
 const runtime=await s.p.evaluate(()=>window.LegionPlaybookRuntime.snapshot());
 check('Writer failure: explicit completed planner and failed writer retained, search unobserved',runtime.nodes.planner?.status==='completed'&&runtime.nodes.writer?.status==='failed'&&!runtime.nodes.run_tool?.observed,runtime);
}
async function clarification(browser,viewport={width:1440,height:900}){
 const s=await h.context(browser,{viewport}),r=clarificationResult(),question=r.question,suffix=viewport.width+'x'+viewport.height;
 await h.begin(s,question);await h.complete(s,r);
 const snap=await snapshot(s,'clarification-'+suffix);
 check('Clarification: actionable question visible',await s.p.locator(phase==='before'?'#trail-next-actions':'#trail-clarification-question').textContent().then(t=>t.includes(r.semantic_clarification.question)));
 check('Clarification: no supporting rows fabricated',await s.p.locator('#trail-evidence-preview tbody tr').count()===0);
 await h.tab(s,'spl');check('Clarification: no executable SPL link',await s.p.locator('#spl-link').isHidden());
 check('Clarification: no automatic submission',await s.p.evaluate(()=>window.__qaWork.length)===1);
 check('Clarification: completed request has stopped',!snap.selected.running);
 if(phase!=='before'){
  await h.tab(s,'findings');
  check('Clarification: one dedicated card replaces empty result panels',await s.p.locator('#trail-clarification-step').isVisible()&&await s.p.locator('#trail-evidence-step').isHidden()&&await s.p.locator('#trail-finding-step').isHidden()&&await s.p.locator('#trail-next-step').isHidden());
  check('Clarification: original question remains visible',await s.p.locator('#trail-question').textContent().then(t=>t.includes('last 7 days')));
  check('Clarification: one shared reply composer and Continue action',await s.p.locator('#question').count()===1&&await s.p.locator('#trail-reply-label').isVisible()&&await s.p.locator('#run').textContent().then(t=>t.includes('Continue investigation')));
  check('Clarification: no execution explicitly identified',await s.p.locator('#trail-clarification-execution').textContent().then(t=>/no .*search|search .*not|not .*execut|no .*query/i.test(t)));
  check('Clarification: separate diagnostics disclosure exists',await s.p.locator('#trail-clarification-diagnostics').evaluate(e=>e.tagName==='DETAILS'));
  check('Clarification: no dataset choices invented from absent evidence',await s.p.locator('#trail-clarification-choices button').count()===0);
  const pending=await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification());
  check('Clarification: original seven-day context retained',pending.originalQuestion===question&&pending.timeRange.earliest_time==='-7d'&&pending.timeRange.latest_time==='now',pending);
  const reply='Linux authentication logs only, using the original seven days.';
  await s.p.locator('#question').fill(reply);await h.tab(s,'history');await h.tab(s,'findings');
  check('Clarification: draft survives workspace navigation without submission',await s.p.locator('#question').inputValue()===reply&&await s.p.evaluate(()=>window.__qaWork.length)===1);
  await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaWork.length===2);
  const request=await s.p.evaluate(()=>window.__qaWork.at(-1).payload);
  check('Clarification: explicit reply binds original saved parent',request.clarification_response===reply&&request.case_id===r.case_context.case_id&&request.parent_node_id===r.case_context.node_id&&request.clarification_request_id===r.request_id,request);
  await snapshot(s,'clarification-running-'+suffix);
  await writerFailure(s);
  check('Clarification: writer error retains retry draft and parent',await s.p.locator('#question').inputValue()===reply&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification()?.parent_node_id)===r.case_context.node_id);
  await snapshot(s,'clarification-error-'+suffix);
  await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaWork.length===3);
  const child=h.fixture('complete','clarified-child');child.question=child.root_question=r.question;child.case_context.root_question=r.question;child.case_context.parent_node_id=r.case_context.node_id;child.query_args.earliest_time='-7d';child.query_args.latest_time='now';child.selected_spl_details.forEach(detail=>{detail.earliest_time='-7d';detail.latest_time='now';});child.clarification_context={original_question:r.question,response:reply,case_id:r.case_context.case_id,parent_node_id:r.case_context.node_id,pending_request_id:r.request_id,identity_verification:'request'};
  await h.complete(s,child);await snapshot(s,'clarification-completed-'+suffix);
  check('Clarification: successful continuation exits pending mode',await s.p.locator('#trail-clarification-step').isHidden()&&await s.p.locator('#trail-finding-step').isVisible());
  check('Clarification: no extra requests dispatched after completion',await s.p.evaluate(()=>window.__qaWork.length)===3);
  check('Clarification: completion retains original question, reply and seven-day scope',await s.p.locator('#trail-question').textContent()===question&&await s.p.locator('#trail-clarification-answer-text').textContent()===reply&&await s.p.evaluate(()=>window.LegionInvestigationTrail.selectedResult().query_args.earliest_time)==='-7d');
  await h.tab(s,'history');const parentKey=await s.p.evaluate(id=>window.LegionInvestigationTrail.inspect().entries.find(e=>e.nodeId===id)?.key,r.case_context.node_id);await s.p.locator(`[data-trail-key="${parentKey}"]`).click();await h.tab(s,'findings');
  check('Historical answered clarification: no pending state or Awaiting label',await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification())===null&&await s.p.locator('#brief-supported').textContent().then(t=>t.includes('Clarification answered')&&!t.includes('Awaiting')));
  await s.p.locator('#trail-return-latest').click();
 }
 await h.finishContext(s);
}
async function advancedClarification(browser){
 const s=await h.context(browser),a=clarificationResult('pending-A','SYNTHETIC-CASE-A'),b=clarificationResult('pending-B','SYNTHETIC-CASE-B');
 const prior=h.fixture('complete','prior-success');prior.case_context.case_id=a.case_context.case_id;prior.actual_model_calls=[{role:'writer',model:'SYNTHETIC-PRIOR-WRITER',success:true,status:'completed'}];
 await h.begin(s);await h.complete(s,prior);
 a.case_context.parent_node_id=prior.case_context.node_id;
 await s.p.locator('#trail-new-investigation').click();await h.begin(s,a.question);await h.complete(s,a);
 check('Prior success: clarification retains truthful prior-evidence qualification',await s.p.locator('#trail-clarification-execution').textContent().then(t=>/prior evidence/i.test(t)&&!t.includes('No search has run yet')));
 check('No-LLM clarification: current request has no stale writer attribution',await s.p.locator('#runtime-model-summary-role').textContent().then(t=>t==='No recorded model call')&&await s.p.locator('#runtime-model-summary-name').textContent().then(t=>t==='—'));
 check('Runtime and Investigation agree on clarification outcome',await s.p.locator('#runtime-request-status').textContent().then(t=>t==='Awaiting clarification'));
 await s.p.locator('#question').fill('Draft for case A: Linux only.');
 await s.p.locator('#trail-new-investigation').click();await h.begin(s,b.question);await h.complete(s,b);await s.p.locator('#question').fill('Draft for case B: named second source.');
 for(const [result,draft]of[[a,'Draft for case A: Linux only.'],[b,'Draft for case B: named second source.']]){
  await h.tab(s,'history');const key=await s.p.evaluate(id=>window.LegionInvestigationTrail.inspect().entries.find(e=>e.nodeId===id)?.key,result.case_context.node_id);await s.p.locator(`[data-trail-key="${key}"]`).click();await h.tab(s,'findings');
  check(result.case_context.case_id+': switching preserves its own draft and pending binding',await s.p.locator('#question').inputValue()===draft&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification()?.case_id)===result.case_context.case_id);
 }
 await s.p.evaluate(()=>{sessionStorage.setItem('__qaSavedNodes',JSON.stringify(window.__qaNodes));sessionStorage.setItem('__qaSavedCases',JSON.stringify(window.__qaCases));});
 await s.p.goto('http://investigation-trail.invalid/investigation?case_id='+encodeURIComponent(a.case_context.case_id)+'&node_id='+encodeURIComponent(a.case_context.node_id));
 await s.p.waitForFunction(()=>!!window.LegionInvestigationTrail?.pendingClarification());
 check('Refresh: actual saved-case GET restores pending step and private draft',await s.p.locator('#question').inputValue()==='Draft for case A: Linux only.'&&await s.p.evaluate(()=>window.__qaRead.some(r=>r.path==='/api/case-node')));
 check('Refresh: restoration starts no new investigation',await s.p.evaluate(()=>window.__qaWork.length)===0);
 await snapshot(s,'saved-case-restored');
 await s.p.evaluate(()=>{window.__qaHttpFailures=[];window.__qaNextHttpFailure={status:503,body:{error:'Synthetic service temporarily unavailable.',code:'INTERNAL_ERROR',request_id:'synthetic-503',actual_mcp_dispatches:{total_dispatched:0,calls:[]}}};});
 await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaHttpFailures.length===1&&!window.LegionInvestigationTrail.inspect().running);
 check('Recoverable503: draft and original parent remain available for explicit retry',await s.p.locator('#question').inputValue()==='Draft for case A: Linux only.'&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification()?.parent_node_id)===a.case_context.node_id);
 check('Recoverable503: no automatic retry or event search',await s.p.evaluate(()=>window.__qaWork.length)===0&&await s.p.locator('#spl-link').isHidden());
 await snapshot(s,'continuation-http503');
 await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaWork.length===1);await writerFailure(s);
 check('Writer error after retry: pending draft remains bound to original case',await s.p.locator('#question').inputValue()==='Draft for case A: Linux only.'&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification()?.case_id)===a.case_context.case_id);
 check('Writer error: actual failed writer diagnostics retained',await s.p.evaluate(()=>window.LegionInvestigationTrail.selectedEntry().diagnostics.failed_stage)==='writer');
 await snapshot(s,'continuation-writer-error');
 await h.finishContext(s);
}
async function longClarification(browser,viewport){
 const s=await h.context(browser,{viewport}),r=clarificationResult('long-pending'),question='Original seven-day question: '+('Linux authentication events and named machine scope. '.repeat(35));
 r.question=r.root_question=r.case_context.root_question=question;r.semantic_clarification.question='Which exact Linux authentication scope should be searched? '+('Describe the applicable systems and the original requested seven-day period. '.repeat(30));r.semantic_clarification.reasons=['Synthetic long diagnostic: '+('bounded detail '.repeat(100))];
 await h.begin(s,question);await h.complete(s,r);await s.p.locator('#trail-clarification-diagnostics summary').click();
 const toggle=s.p.locator('#runtime-rail-toggle'),states=viewport.width<1280?['collapsed']:['expanded','collapsed'];
 if(viewport.width<1280)check('Narrow Runtime keeps documented collapsed behavior',await toggle.getAttribute('aria-disabled')==='true'&&await toggle.getAttribute('aria-expanded')==='false');
 for(const state of states){const expanded=await toggle.getAttribute('aria-expanded');if((expanded==='true')!==(state==='expanded'))await toggle.click();await s.p.locator('#trail-clarification-diagnostics').scrollIntoViewIfNeeded();await snapshot(s,'long-clarification-'+viewport.width+'-'+state);}
 check(viewport.width+': long prompt retains expanded diagnostics',await s.p.locator('#trail-clarification-diagnostics').evaluate(e=>e.open));
 const controls=await s.p.locator('#run').boundingBox();
 check(viewport.width+': long prompt leaves reply and Continue reachable',await s.p.locator('#question').isVisible()&&await s.p.locator('#run').isVisible()&&controls.x>=0&&controls.y>=0&&controls.x+controls.width<=viewport.width&&controls.y+controls.height<=viewport.height,controls);
 await h.finishContext(s);
}
async function terminalStates(browser){
 const s=await h.context(browser);
 for(const [kind,label] of [['empty','zero-results'],['partial','partial-results'],['blocked','refusal']]){
  const result=h.fixture(kind,'state-'+label);
  if(kind==='blocked'){result.outcome={success:false,code:'refusal',label:'Request refused'};result.rows_returned=0;result.spl_results_preview=[];result.evidence={};result.selected_spl_details=[];result.query_args={};result.selected_tool='';}
  await h.begin(s,'Synthetic terminal state '+label);await h.complete(s,result);
  check(label+': no clarification continuation is offered',await s.p.locator('#trail-clarification-step').isHidden()&&!await s.p.locator('#run').textContent().then(t=>t.includes('Continue investigation')));
  if(kind==='empty'){
   check('Zero results: completed search remains distinguished from no query',await s.p.locator('#trail-evidence-summary').textContent().then(t=>/completed search returned zero/i.test(t)));
   await h.tab(s,'spl');check('Zero results: actual recorded SPL remains inspectable',await s.p.locator('#spl-query').textContent().then(t=>t.includes('stats count')));await h.tab(s,'findings');
  }
  if(kind==='blocked')check('Refusal: no recorded supporting rows displayed',await s.p.locator('#trail-evidence-preview tbody tr').count()===0);
  await snapshot(s,label);
 }
 await h.begin(s,'Synthetic failed writer request');await h.fail(s,'INTERNAL_ERROR','Synthetic writer failed before any search ran.');
 check('Model failure: no clarification continuation or supporting rows',await s.p.locator('#trail-clarification-step').isHidden()&&await s.p.locator('#trail-evidence-preview tbody tr').count()===0);
 await h.tab(s,'spl');check('Model failure: no fabricated SPL execution link',await s.p.locator('#spl-link').isHidden());await h.tab(s,'findings');await snapshot(s,'model-failure');
 await s.p.locator('#trail-new-investigation').click();
 await s.p.evaluate(()=>{window.__qaHttpFailures=[];window.__qaNextHttpFailure={status:503,body:{error:'Synthetic request needs additional attention.',code:'REQUEST_AMBIGUOUS',request_id:'synthetic-unstructured-ambiguity'}};});
 await s.p.locator('#question').fill('Synthetic question without a saved clarification context');await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaHttpFailures.length===1&&!window.LegionInvestigationTrail.inspect().running);
 check('Unstructured REQUEST_AMBIGUOUS: failure does not invent a pending clarification',await s.p.evaluate(()=>window.LegionInvestigationTrail.selectedEntry().status)==='failed'&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification())===null&&await s.p.locator('#trail-clarification-step').isHidden());
 check('Unstructured REQUEST_AMBIGUOUS: actionable error label remains truthful',await s.p.locator('#brief-supported').textContent().then(t=>t==='Request needs attention'));
 await snapshot(s,'unstructured-ambiguity');
 await h.finishContext(s);
}
async function legacyClarification(browser){
 for(const viewport of[{width:1920,height:1080},{width:1440,height:900},{width:390,height:844}]){
  const s=await h.context(browser,{viewport});
  for(const kind of['question-only','explicit-false','resolved','authority-block']){
   const r=clarificationResult('legacy-'+kind);r.semantic_disposition={};r.semantic_clarification={question:'Which named Linux authentication dataset should be searched?'};
   if(kind==='explicit-false')r.semantic_clarification.required=false;
   if(kind==='resolved')r.semantic_clarification.resolved=true;
   if(kind==='authority-block')r.semantic_disposition={guardrail_disposition:'authority_block'};
   if(await s.p.locator('#trail-new-investigation').isVisible())await s.p.locator('#trail-new-investigation').click();
   await h.begin(s,r.question);await h.complete(s,r);
   const pending=await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification());
   check(viewport.width+': legacy '+kind+' respects pending and guardrail evidence',kind==='question-only'?!!pending&&await s.p.locator('#trail-clarification-step').isVisible():pending===null&&await s.p.locator('#trail-clarification-step').isHidden());
   if(kind==='question-only')await snapshot(s,'legacy-pending-'+viewport.width+'x'+viewport.height);
  }
  check(viewport.width+': legacy classifications do not trigger extra requests',await s.p.evaluate(()=>window.__qaWork.length)===4);
  await h.finishContext(s);
 }
}
async function contractCases(browser,viewport={width:1440,height:900}){
 const s=await h.context(browser,{viewport}),question='Show failed authentication activity in the last 24 hours',originalQuestion='Did I have any failed logins on any of my machines in the last 7 days?',suffix=viewport.width+'x'+viewport.height,shot=name=>snapshot(s,name+'-'+suffix),name=value=>value+'-'+suffix;
 if(phase!=='before'){
  await s.p.locator('#run').click();check(name('New question: empty click gives one inline alert and no request'),await s.p.locator('#trail-input-error').isVisible()&&await s.p.locator('#trail-input-error').getAttribute('role')==='alert'&&await s.p.locator('#trail-input-error-text').textContent()==='Enter an investigation question before starting.'&&await s.p.evaluate(()=>window.__qaWork.length)===0);
  await shot('contract-new-empty-inline');await s.p.locator('#question').fill(question);check(name('New question: corrected input clears inline alert'),await s.p.locator('#trail-input-error').isHidden());
 }
 await s.p.locator('#question').fill(question);await shot('contract-fresh-new-question');
 const first=await submitContract(s,question,name('contract-fresh-new'));
 await shot('contract-fresh-validation-result');
 if(first.receipt.accepted)await h.fail(s,'SYNTHETIC_VALIDATION_STOP','Isolated fixture stopped after real request validation; no model or search ran.');
 const a=clarificationResult('contract-pending-A','SYNTHETIC-CONTRACT-CASE-A'),b=clarificationResult('contract-pending-B','SYNTHETIC-CONTRACT-CASE-B');
 for(const result of[a,b]){result.request_context={mode:'live',pipeline:'multi_model',session_id:'synthetic-original-session',max_steps:3,write_artifact:false,request_time_bounds:{earliest_time:'-7d',latest_time:'now'}};await h.register(s,result);}
 await s.p.evaluate(()=>{sessionStorage.setItem('__qaSavedNodes',JSON.stringify(window.__qaNodes));sessionStorage.setItem('__qaSavedCases',JSON.stringify(window.__qaCases));});
 const restore=async result=>{await s.p.goto('http://investigation-trail.invalid/investigation?case_id='+encodeURIComponent(result.case_context.case_id)+'&node_id='+encodeURIComponent(result.case_context.node_id));await s.p.waitForFunction(()=>!!window.LegionInvestigationTrail?.pendingClarification());};
 await restore(a);await shot('contract-restored-pending-clarification');
 if(phase!=='before'){
  check(name('Pending clarification: diagnostics collapsed by default'),!await s.p.locator('#trail-clarification-diagnostics').evaluate(e=>e.open));
  check(name('Pending clarification: request JSON collapsed by default'),!await s.p.locator('.trail-request-details').evaluate(e=>e.open));await s.p.locator('.trail-request-details summary').click();
  await s.p.locator('#run').click();check(name('Pending clarification: empty reply remains local and actionable'),await s.p.locator('#trail-input-error-text').textContent()==='Enter your answer to the clarification above before continuing.'&&await s.p.locator('#trail-clarification-step').isVisible()&&await s.p.evaluate(()=>window.__qaWork.length)===0);
  check(name('Pending clarification: explicit request JSON expansion survives validation update'),await s.p.locator('.trail-request-details').evaluate(e=>e.open));
  await shot('contract-pending-empty-inline');await s.p.locator('#trail-clarification-diagnostics summary').click();
 }
 await s.p.locator('#question').fill('Draft for existing case A.');await s.p.locator('#trail-new-investigation').click();
 check(name('Contract: New investigation clears visible pending UI'),await s.p.locator('#trail-clarification-step').isHidden()&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification())===null);
 await s.p.locator('#question').fill(question);await shot('contract-new-after-clarification');
 const after=await submitContract(s,question,name('contract-new-after-pending'));
 await shot('contract-new-after-pending-validation');
 if(after.receipt.accepted)await h.fail(s,'SYNTHETIC_VALIDATION_STOP','Isolated fixture stopped after real request validation; no model or search ran.');
 await restore(b);await s.p.locator('#question').fill('Draft only for case B.');
 await restore(a);check(name('Contract: case switch and refresh restore only case A draft'),await s.p.locator('#question').inputValue()==='Draft for existing case A.');
 await s.p.locator('#trail-new-investigation').click();
 const refreshed=await submitContract(s,question,name('contract-new-after-case-switch-refresh'));if(refreshed.receipt.accepted)await h.fail(s,'SYNTHETIC_VALIDATION_STOP','Isolated fixture stopped after real request validation; no model or search ran.');
 await restore(a);const reply='Linux authentication logs only, for the original seven days.';
 if(phase!=='before'){
  await s.p.locator('#trail-clarification-diagnostics summary').click();await s.p.locator('#question').fill(reply);
  check(name('Pending clarification: explicit diagnostics expansion survives typing'),await s.p.locator('#trail-clarification-diagnostics').evaluate(e=>e.open));
  await s.p.evaluate(result=>{window.__qaNodes[result.case_context.case_id+'|'+result.case_context.node_id].request_id='synthetic-newer-saved-request';},a);
  const stale=await submitContract(s,reply,name('contract-stale-pending-reply'),{expected:'stale'});
  check(name('Stale reply: actual rejection log records category without analyst text'),stale.receipt.rejection_logs.some(log=>log.stage==='request_rejected'&&log.error_category==='REQUEST_AMBIGUOUS')&&!JSON.stringify(stale.receipt.rejection_logs).includes(reply)&&!JSON.stringify(stale.receipt.rejection_logs).includes(question)&&!JSON.stringify(stale.receipt.rejection_logs).includes(originalQuestion),stale.receipt.rejection_logs);
  const link=new URL(await s.p.locator('#trail-reopen-clarification').getAttribute('href'),s.p.url());
  check(name('Stale reply: one inline server error preserves draft and visible Reopen action'),await s.p.locator('#trail-input-error').isVisible()&&await s.p.locator('#question').inputValue()===reply&&await s.p.locator('#trail-reopen-clarification').isVisible()&&link.searchParams.get('case_id')===a.case_context.case_id&&link.searchParams.get('node_id')===a.case_context.node_id);
  const visible=await visibleErrorState(s,stale.receipt.error);check(name('Stale reply: no duplicate visible terminal error or notice'),visible.terminalHidden&&visible.noticeHidden&&visible.visibleCount===1,visible);
  check(name('Stale reply: explicit diagnostics expansion preserved'),await s.p.locator('#trail-clarification-diagnostics').evaluate(e=>e.open));
  await shot('contract-stale-reply-inline-reopen');
  await s.p.evaluate(result=>{window.__qaNodes[result.case_context.case_id+'|'+result.case_context.node_id].request_id=result.request_id;},a);
 }
 const continued=await submitContract(s,reply,name('contract-explicit-pending-reply'),{expected:'continuation'});
 check(name('Contract: explicit continuation restores original seven-day scope'),continued.receipt.parsed.request_time_bounds?.earliest_time==='-7d'&&continued.receipt.parsed.question===originalQuestion,continued.receipt.parsed);
 // Validation acceptance is the final boundary. No graph, model, or search is run.
 if(continued.receipt.accepted)await h.fail(s,'SYNTHETIC_VALIDATION_STOP','Isolated fixture stopped after real request validation; no model or search ran.');
 await h.finishContext(s);
}
async function expiredContract(browser,viewport={width:1440,height:900}){
 const s=await h.context(browser,{viewport}),r=clarificationResult('expired-node','SYNTHETIC-EXPIRED-CASE'),suffix=viewport.width+'x'+viewport.height,question='Show failed authentication activity in the last 24 hours',reply='Use Linux authentication logs for the original seven days.';
 r.request_context={mode:'live',pipeline:'multi_model',max_steps:3,write_artifact:false,request_time_bounds:{earliest_time:'-7d',latest_time:'now'}};await h.register(s,r);
 await s.p.evaluate(()=>{sessionStorage.setItem('__qaSavedNodes',JSON.stringify(window.__qaNodes));sessionStorage.setItem('__qaSavedCases',JSON.stringify(window.__qaCases));});
 await s.p.goto('http://investigation-trail.invalid/investigation?case_id='+r.case_context.case_id+'&node_id='+r.case_context.node_id);await s.p.waitForFunction(()=>!!window.LegionInvestigationTrail?.pendingClarification());
 await s.p.evaluate(result=>{delete window.__qaNodes[result.case_context.case_id+'|'+result.case_context.node_id];},r);
 const missing=await submitContract(s,reply,'contract-expired-node-'+suffix,{expected:'missing'}),href=new URL(await s.p.locator('#trail-reopen-clarification').getAttribute('href'),s.p.url());
 check(suffix+': missing node preserves original question, reply and explicit New/Reopen actions',await s.p.locator('#trail-question').textContent()===r.question&&await s.p.locator('#question').inputValue()===reply&&await s.p.locator('#trail-new-investigation').isVisible()&&await s.p.locator('#trail-reopen-clarification').isVisible()&&href.searchParams.get('case_id')===r.case_context.case_id&&href.searchParams.get('node_id')===r.case_context.node_id);
 const visible=await visibleErrorState(s,missing.receipt.error);check(suffix+': missing-node server error appears once inline',await s.p.locator('#trail-input-error').isVisible()&&visible.terminalHidden&&visible.noticeHidden&&visible.visibleCount===1,visible);
 await snapshot(s,'contract-expired-node-inline-reopen-'+suffix);
 const legacy={question,case_id:null,parent_node_id:null,session_id:null,clarification_response:null,clarification_request_id:null,clarification_investigation_id:null,mode:'live',pipeline:'multi_model',max_steps:3,write_artifact:false},legacyReceipt=contract(legacy,{},{});
 records.push({name:'contract-legacy-null-identities-'+suffix,kind:'explicit-legacy-wire-replay-through-real-contract-not-browser-generated',payload:legacy,receipt:legacyReceipt});
 check(suffix+': neutral legacy null identities pass ordinary contract without graph execution',legacyReceipt.accepted&&legacyReceipt.parsed.case_id===''&&legacyReceipt.parsed.parent_node_id===''&&legacyReceipt.parsed.session_id===''&&legacyReceipt.graph_calls===0&&legacyReceipt.agentic_calls===0,legacyReceipt);
 await s.p.locator('#trail-new-investigation').click();check(suffix+': New after expiry clears pending UI and inline error',await s.p.locator('#trail-clarification-step').isHidden()&&await s.p.locator('#trail-input-error').isHidden()&&await s.p.evaluate(()=>window.LegionInvestigationTrail.pendingClarification())===null);
 await s.p.locator('#question').fill(question);await snapshot(s,'contract-new-after-expiry-'+suffix);
 const restarted=await submitContract(s,question,'contract-new-after-expiry-'+suffix);if(restarted.receipt.accepted)await h.fail(s,'SYNTHETIC_VALIDATION_STOP','Isolated fixture stopped after real request validation; no model or search ran.');
 await h.finishContext(s);
}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:'/opt/google/chrome/chrome',ignoreDefaultArgs:['--hide-scrollbars'],args:['--no-sandbox']});
 try{if(['contract','expired'].includes(arg('--only','all'))){for(const width of arg('--contract-widths','1920,1440,390').split(',').map(Number)){if(![1920,1440,390].includes(width))throw new Error('Unsupported contract capture width');await(arg('--only','all')==='expired'?expiredContract:contractCases)(browser,{width,height:width===1920?1080:width===1440?900:844});}}else if(arg('--only','all')==='advanced')await advancedClarification(browser);else if(arg('--only','all')==='legacy')await legacyClarification(browser);else{for(const viewport of[{width:1920,height:1080},{width:1440,height:900},{width:390,height:844}]){await renderCases(browser,viewport);if(phase!=='before'){await clarification(browser,viewport);await longClarification(browser,viewport);}}if(phase==='before')await clarification(browser);else{await terminalStates(browser);await advancedClarification(browser);await legacyClarification(browser);await contractCases(browser);await expiredContract(browser);}}}finally{await browser.close();}
 check('All actual HTTP requests intercepted and read-only',h.sessions.every(s=>s.requests.every(r=>r.method==='GET')));
 check('No JavaScript or missing asset errors',h.sessions.every(s=>!s.errors.length),h.sessions.flatMap(s=>s.errors));
 if(phase!=='before'){
  const html=fs.readFileSync(path.join(root,'investigation.html'),'utf8'),metadata=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
  for(const name of['playbook-state.js','playbook-map.js']){
   const marker='/brand/'+name+'?v=',version=(html.split(marker)[1]||'').split('"')[0],url=marker+version,expected=metadata.fixture_asset_sha256[name],requests=h.sessions.map(s=>s.requests.filter(r=>r.path==='/brand/'+name));
   check(name+': versioned template URL requests exact registered current asset bytes',!!version&&!!expected&&requests.every(list=>list.some(r=>r.query==='?v='+version))&&h.sessions.every(s=>s.assets[name]===expected),{url,expected_sha256:expected,requests});
  }
 }
 const report={scope:'Actual frozen template/controller; browser-native synthetic stream only; every HTTP request intercepted. Screenshots are synthetic, not live search evidence.',phase,checks,passed:checks.filter(x=>x.pass).length,failed:checks.filter(x=>!x.pass).length,captures,records,sessions:h.sessions,source:JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')))};
 fs.writeFileSync(path.join(out,phase+'-verification.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({passed:report.passed,failed:report.failed,failures:checks.filter(x=>!x.pass),captures:captures.length}));if(report.failed)process.exitCode=1;
})().catch(e=>{fs.writeFileSync(path.join(out,phase+'-failure.json'),JSON.stringify({scope:'Synthetic fully intercepted actual-template browser run; incomplete on exception.',error:e.stack,checks,captures,records,sessions:h.sessions},null,2)+'\n');console.error(e.stack);process.exitCode=1;});
