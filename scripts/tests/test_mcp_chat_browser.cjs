/* Isolated real-template browser verification. Every HTTP request is fulfilled
 * from an exported page/local brand asset or an in-memory synthetic fixture.
 * There is no production server, authentication, application history, model,
 * Splunk search, or SOAR action. Export with render_mcp_chat_fixture.py first.
 */
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const args = process.argv.slice(2);
function arg(name, fallback) { const i = args.indexOf(name); return i < 0 ? fallback : args[i + 1]; }
const fixtureRoot = path.resolve(arg('--fixture-root', '/tmp/legion-mcp-chat-after'));
const out = path.resolve(arg('--out', '/tmp/legion-mcp-chat-evidence'));
const phase = arg('--phase', 'after');
const strict = phase === 'after';
const polish = args.includes('--polish');
const chatActionsOnly = args.includes('--chat-actions-only');
const askModelOnly = args.includes('--ask-model-only');
const depth = args.includes('--depth') || args.includes('--depth-only');
const depthOnly = args.includes('--depth-only');
const auroraLinksOnly=args.includes('--aurora-links-only');
const aurora = args.includes('--aurora') || args.includes('--aurora-only') || auroraLinksOnly;
const auroraOnly = args.includes('--aurora-only') || auroraLinksOnly;
const origin = 'http://legion-fixture.invalid';
const expectedDisplaySpl = 'index=synthetic_review action=failure | stats count by host | sort -count';
fs.mkdirSync(out, {recursive:true});
const checks = [], captures = [], sessions = [], captureGeometry = [];
function check(name, value, detail) { checks.push({name, pass:!!value, ...(detail === undefined ? {} : {detail})}); }
const rowSet = n => Array.from({length:n}, (_, i) => ({host:`review-host-${String(i + 1).padStart(3,'0')}`, count:n-i, user:`synthetic-user-${i%7+1}`, index:'synthetic_review'}));
function payload(name, patch={}) {
  const rows = rowSet(8), query = 'search index=synthetic_review action=failure | stats count by host | sort -count';
  return {question:`Synthetic review: ${name}`, effective_question:`Synthetic review: ${name}`,
    summary:'The synthetic evidence shows eight hosts with failed sign-ins. Review-host-001 has the highest count. These records are isolated UI fixtures.',
    supported:true, execution_status:'complete', results_complete:true,
    outcome:{code:'complete',label:'Complete',success:true}, selected_tool:'splunk_run_query', intent:'failed_login_activity',
    query_args:{query,earliest_time:'-24h',latest_time:'now',row_limit:200}, generated_spl:query,
    candidate_display_allowed:true, candidate_execution_allowed:true,
    rows_returned:rows.length,total_rows:rows.length,sample_rows:rows,result_rows:rows,
    spl_run_time_ms:1475,spl_writer_model:'synthetic-writer',
    selected_spl_details:[{query,execution_ms:1475,execution_status:'complete'}],
    summary_presentation:{label:'Synthetic evidence summary'},
    pipeline:{effective_pipeline:'assisted',label:'LLM-Assisted MCP',detail:'Isolated mocked stage events.'},
    mode:{effective_mode:'live',label:'Current Environment',detail:''},
    splunk_search_url_base:'http://synthetic-splunk.invalid/en-US/app/search/search',
    domain_hints:[],journey_rail:{completed_nodes:['ingest_question','run_tool'],skipped_nodes:[],timings_ms:{run_tool:1475}},
    ...patch};
}
const fixtures = {
  executed:payload('executed'),
  large:payload('long answer and large results', {summary:Array.from({length:16},(_,i)=>`Evidence paragraph ${i+1}: synthetic review-host-${i+1} illustrates a long answer with wrapped content, source context, and a careful explanation of the bounded evidence. This is isolated browser data.`).join('\n\n'),sample_rows:rowSet(25),result_rows:rowSet(137),rows_returned:137,total_rows:137}),
  proposed:payload('proposed', {supported:false,execution_status:'not_executed',results_complete:null,outcome:{code:'not_executed',label:'Not executed',success:false},summary:'A candidate search is proposed. No search has run.',generated_spl:'',rows_returned:0,total_rows:0,sample_rows:[],result_rows:[],selected_spl_details:[],spl_run_time_ms:null}),
  rejected:payload('rejected', {supported:false,execution_status:'not_executed',results_complete:null,outcome:{code:'not_answered',label:'No verified answer',success:false},summary:'The review rejected this candidate. No search ran. Revise the question to include the permitted time window.',generated_spl:'',candidate_execution_allowed:false,candidate_repair_needed:true,candidate_warning_reasons:['Synthetic reviewer rejected an unbounded search.'],rows_returned:0,total_rows:0,sample_rows:[],result_rows:[],selected_spl_details:[],spl_run_time_ms:null,result:{review:{approved:false},candidate_warning_reasons:['Synthetic reviewer rejected an unbounded search.']}}),
  clarification:payload('clarification', {supported:false,execution_status:'not_executed',outcome:{code:'clarification',label:'Clarification needed',success:false},summary:'Which login source should be included: operating-system authentication or application sign-ins? Clarify in the composer.',generated_spl:'',query_args:{},semantic_clarification:{question:'Which login source should be included?',options:['Operating-system authentication','Application sign-ins']},sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,selected_spl_details:[],spl_run_time_ms:null}),
  approval:payload('approval', {supported:false,execution_status:'not_executed',outcome:{code:'approval_required',label:'Approval required',success:false},summary:'Approval is required before this proposed search can run. Review the required action in Details.',generated_spl:'',candidate_execution_allowed:false,semantic_disposition:{status:'approval_required'},sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,selected_spl_details:[],spl_run_time_ms:null}),
  blocked:payload('blocked', {supported:false,execution_status:'not_executed',outcome:{code:'blocked',label:'Blocked',success:false},summary:'This search is blocked by the configured policy. Refine the requested scope.',generated_spl:'',candidate_execution_allowed:false,sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,selected_spl_details:[],spl_run_time_ms:null}),
  partial:payload('partial', {supported:false,execution_status:'incomplete',results_complete:false,outcome:{code:'incomplete',label:'Incomplete results',success:false},summary:'Only partial evidence returned before the limit was reached. The available rows support a preliminary view; no complete answer is established.',sample_rows:rowSet(3),result_rows:rowSet(3),rows_returned:3,total_rows:17}),
  emptyResults:payload('no results', {summary:'The executed search returned no matching records in the last 24 hours.',sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,outcome:{code:'complete',label:'Complete (0 result rows)',success:true}}),
  sampleOnly:payload('bounded sample only', {summary:'The search reports 137 rows, but this response contains only 25 captured rows. The UI must not promise to retrieve the missing rows.',sample_rows:rowSet(25),result_rows:[],rows_returned:137,total_rows:137}),
  nativeSafetyBlock:payload('native safety block', {supported:false,execution_status:'not_executed',results_complete:null,outcome:{code:'not_answered',label:'No verified answer',success:false},summary:'This candidate is blocked by the safety policy. No search ran.',candidate_display_allowed:false,candidate_execution_allowed:false,candidate_repair_needed:false,candidate_warning_reasons:[],semantic_disposition:{disposition:'hard_block',guardrail_disposition:'safety_block'},rows_returned:0,total_rows:0,sample_rows:[],result_rows:[],selected_spl_details:[],spl_run_time_ms:null}),
  nativeAuthorityBlock:payload('native authority block', {supported:false,execution_status:'not_executed',results_complete:null,outcome:{code:'not_answered',label:'No verified answer',success:false},summary:'This candidate is blocked because it exceeds the approved authority. No search ran.',candidate_display_allowed:true,candidate_execution_allowed:false,candidate_repair_needed:false,candidate_warning_reasons:[],semantic_disposition:{disposition:'hard_block',guardrail_disposition:'authority_block'},rows_returned:0,total_rows:0,sample_rows:[],result_rows:[],selected_spl_details:[],spl_run_time_ms:null}),
  nativeClarification:payload('native clarification', {supported:false,execution_status:'not_executed',outcome:{code:'not_answered',label:'No verified answer',success:false},summary:'Clarify which authentication source should be included before continuing.',generated_spl:'',query_args:{},semantic_disposition:{disposition:'clarification_required'},semantic_clarification:{question:'Which authentication source should be included?'},sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,selected_spl_details:[],spl_run_time_ms:null}),
  nativeApproval:payload('native approval', {supported:false,execution_status:'not_executed',outcome:{code:'not_answered',label:'No verified answer',success:false},summary:'Approval is required before this proposal can proceed. No search ran.',generated_spl:'',candidate_execution_allowed:false,semantic_disposition:{disposition:'approval_required'},sample_rows:[],result_rows:[],rows_returned:0,total_rows:0,selected_spl_details:[],spl_run_time_ms:null}),
  markdown:payload('formatted answer', {summary:'The **two leading hosts** account for most of the synthetic failures. _Review the time window_ before drawing a conclusion. The field `host` identifies the reporting system.\n\n- `review-host-001`: highest count.\n- `review-host-002`: next highest count.\n\n1. Inspect the supporting rows.\n2. Compare the recorded search window.\n\n```spl\nsearch index=synthetic_review\n| stats count by host\n```\n\n[Supporting documentation](https://example.invalid/docs) provides context. These are synthetic UI records.'}),
};
function sse(name, data) { return `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`; }
async function context(browser, width=1600, options={}) {
  const c = await browser.newContext({viewport:{width,height:width<600?844:1000},deviceScaleFactor:options.dpr||1,reducedMotion:'no-preference',acceptDownloads:true,...options});
  const session={width, requests:[], blocked:[],pageErrors:[],consoleErrors:[], plan:null,release:null};
  sessions.push(session);
  await c.addInitScript(() => {
    window.__syntheticClipboard=''; Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.__syntheticClipboard=String(text);}},configurable:true});
    window.__syntheticStream={enabled:false,controller:null,requests:[],events:[]};
    const native=window.fetch.bind(window);
    window.fetch=async function(input,init){const url=new URL(typeof input==='string'?input:input.url,location.href);const fixture=window.__syntheticStream;
      if(fixture.enabled&&url.pathname==='/api/mcp/chat/stream'){
        fixture.requests.push({path:url.pathname,method:init?.method||'GET',body:JSON.parse(init?.body||'{}')});
        const stream=new ReadableStream({start(controller){fixture.controller=controller;}});
        return new Response(stream,{headers:{'Content-Type':'text/event-stream'}});
      }
      return native(input,init);
    };
    window.__emitSyntheticEvent=(name,data,close=false)=>{const f=window.__syntheticStream;f.events.push({name,data});f.controller.enqueue(new TextEncoder().encode(`event: ${name}\ndata: ${JSON.stringify(data)}\n\n`));if(close)f.controller.close();};
  });
  await c.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url()), pathname=url.pathname;
    session.requests.push({method:req.method(),path:pathname});
    const json = body => route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(body)});
    if (url.origin!==origin) {
      session.blocked.push({method:req.method(),url:url.origin+pathname});
      if(req.isNavigationRequest()){session.externalNavigations=session.externalNavigations||[];session.externalNavigations.push({method:req.method(),url:req.url()});return route.fulfill({status:200,contentType:'text/html',body:'<!doctype html><title>Intercepted synthetic Splunk destination</title><p>External search navigation intercepted. No search executed.</p>'});}
      return route.fulfill({status:200,contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()},render(){return Promise.resolve({svg:""})}};'});
    }
    if (pathname==='/mcp'||pathname==='/investigation') return route.fulfill({status:200,contentType:'text/html',body:fs.readFileSync(path.join(fixtureRoot,pathname.slice(1)+'.html'))});
    if (pathname.startsWith('/brand/')||pathname.startsWith('/assets/legion/')) {
      const relative=pathname.replace(/^\/(?:brand|assets\/legion)\//,'');
      const target=path.resolve(fixtureRoot,'brand',relative);
      if (!target.startsWith(path.join(fixtureRoot,'brand')+path.sep)||!fs.existsSync(target)) return route.fulfill({status:404,body:''});
      const types={'.js':'text/javascript','.css':'text/css','.png':'image/png','.svg':'image/svg+xml','.woff2':'font/woff2'};
      return route.fulfill({status:200,contentType:types[path.extname(target)]||'application/octet-stream',body:fs.readFileSync(target)});
    }
    if(pathname.startsWith('/favicon')) return route.fulfill({status:200,contentType:'image/svg+xml',body:fs.readFileSync(path.join(fixtureRoot,'brand','favicon.svg'))});
    if (pathname === '/api/ask-model/session') return json({chat_id:'fixture-chat-' + (session.serial = (session.serial || 0) + 1)});
    if (pathname === '/api/ask-model/clear') return json({ok:true});
    if (pathname === '/api/ask-model/results') return json({results:session.eligible || []});
    if (pathname === '/api/ask-model/chat') {
      const body = req.postDataJSON();
      (session.modelRequests ||= []).push(body);
      if (session.offline) return route.fulfill({status:503,contentType:'application/json',body:JSON.stringify({model:'test-model',error:'Model unavailable'})});
      return json({answer:'A result from the model.',model:'test-model',request_id:'ask-' + session.modelRequests.length,
        attachment:session.eligible?.find(result => result.id === body.attachment_id),suggest_search:true});
    }
    if(pathname==='/api/mcp/chat/stream'||pathname==='/api/mcp/chat') {
      session.chatRequests=session.chatRequests||[];session.chatRequests.push(JSON.parse(req.postData()||'{}'));
      if(!session.plan) return route.fulfill({status:400,contentType:'application/json',body:'{"error":"Synthetic plan missing"}'});
      let p = session.plan;
      if(p.hold) p=await new Promise(resolve=>{session.release=resolve;});
      let body=sse('stage',{node:'ingest_question',phase:'enter',progress_pct:8,label:'Synthetic processing',request_id:'synthetic-request'});
      if(p.preview)body+=sse('spl_ready',p.preview);
      if (p.error) body+=sse('error',{code:p.error,message:p.message,request_id:'synthetic-request'});
      else {
        const candidate = {...p.data,execution_status:'not_executed',selected_spl_details:[],result_rows:[],sample_rows:[]};
        body+=sse('spl_ready',candidate)+sse('stage',{node:'run_tool',phase:'complete',progress_pct:95,label:'Synthetic output ready',request_id:'synthetic-request'})+sse('complete',p.data);
      }
      return pathname.endsWith('/stream')?route.fulfill({status:200,contentType:'text/event-stream',body}):json(p.data||{error:p.message});
    }
    if (pathname==='/api/mcp/chat/forget') {
      (session.forgotten ||= []).push(JSON.parse(req.postData()));
      return json({ok:true});
    }
    if (pathname==='/api/session/status') return json({activity:{state:'idle',request_id:''},username:'synthetic-review',role:'admin',onboarding_seen:true});
    if (pathname==='/api/runtime/ops-summary') return json({connected:true,connection_state:'connected',models_loaded:0,models_loaded_names:[],compute_target:'unavailable',cpu_metrics_available:false,gpu_metrics_available:false});
    if (pathname==='/api/config/runtime') return json({values:{},model_assignments:{},models:[],runtime:{},environment_profile_status:{state:'ready'}});
    if (pathname==='/api/investigation/cancel') {
      session.cancelRequests=session.cancelRequests||[];session.cancelRequests.push(JSON.parse(req.postData()||'{}'));
      await json({cancelled:true,request_id:'synthetic-request'});
      if(session.streaming&&session.page)await session.page.evaluate(()=>window.__emitSyntheticEvent('error',{code:'CANCELLED',message:'Synthetic cancellation acknowledged.',request_id:'synthetic-stage-request'},true));
      return;
    }
    if (pathname==='/api/saved-queries') return json({record:{id:'synthetic-library-record'},library_url:'/spl-assets?source=analyst_saved'});
    if (pathname==='/api/cases') return json({items:[]});
    if (pathname==='/api/environment/hint') return json({hints:[],question:''});
    if (req.method()!=='GET') { session.blocked.push({method:req.method(),url:pathname}); return route.fulfill({status:405,body:'Unplanned synthetic request blocked'}); }
    return json({items:[],models:[],status:'ready'});
  });
  const p = await c.newPage();
  Object.defineProperty(session,'page',{value:p});
  p.on('pageerror', e=>session.pageErrors.push(e.message));
  p.on('console', e=>{if(e.type()==='error')session.consoleErrors.push(e.text());});
  await p.goto(origin+'/mcp',{waitUntil:'domcontentloaded'});
  await p.waitForTimeout(180);
  return {c,p,session};
}
async function state(p) { return p.evaluate(()=>{
  const visible=e=>!!(e&&e.getBoundingClientRect().width&&e.getBoundingClientRect().height&&getComputedStyle(e).visibility!=='hidden'&&getComputedStyle(e).display!=='none');
  const rect=e=>{if(!e)return null;const r=e.getBoundingClientRect();return{x:r.x,y:r.y,width:r.width,height:r.height}};
  const thread=document.getElementById('mcp-thread');
  return {horizontalOverflow:document.documentElement.scrollWidth>innerWidth+1,scrollWidth:document.documentElement.scrollWidth,documentHeight:document.documentElement.scrollHeight,viewport:innerWidth,viewportHeight:innerHeight,threadGeometry:thread?{clientWidth:thread.clientWidth,scrollWidth:thread.scrollWidth}:null,
    visibleOrbs:[...document.querySelectorAll('[data-legion-orb]')].filter(visible).map(e=>({mode:e.dataset.orbMode,state:e.dataset.orbState,renderer:e.dataset.orbRenderer,inRail:!!e.closest('nav,.global-rail,.icon-rail,.app-rail'),rect:rect(e)})),
    standaloneOrbImages:[...document.images].filter(e=>visible(e)&&!e.closest('[data-legion-orb]')&&/\/brand\/(?:orb[^/]*|mark[^/]*)\.(png|svg)/.test(new URL(e.src).pathname)).map(e=>({src:new URL(e.src).pathname,rect:rect(e)})),
    question:rect(document.getElementById('mcp-question')),composer:rect(document.querySelector('.mcp-composer-bottom')),status:document.getElementById('mcp-status')?.textContent,
    summary:document.getElementById('mcp-summary-copy')?.textContent,body:document.body.innerText,activity:window.LegionActivity?.state(),focus:document.activeElement?.id,
    summaries:[...document.querySelectorAll('.mcp-response-spl summary, #mcp-spl-disclosure summary, details summary')].map(e=>e.textContent),
    responseCount:document.querySelectorAll('.mcp-response,.mcp-turn,.mcp-response-card').length,
    cards:[...document.querySelectorAll('.mcp-response')].map(card=>{const n=id=>card.querySelector(`[id="${id}"],[data-mcp-id="${id}"]`);return{question:n('mcp-user-bubble-text')?.textContent,summary:n('mcp-summary-copy')?.textContent,spl:n('mcp-spl')?.textContent,disposition:n('mcp-spl-disposition')?.textContent,rows:card.querySelectorAll('tbody tr').length}}),
    tableRows:[...document.querySelectorAll('table')].filter(visible).map(t=>t.querySelectorAll('tbody tr').length)};
}); }
async function capture(p,name) { const file=`${phase}-${name}.png`; await p.screenshot({path:path.join(out,file),fullPage:!(depth||aurora)}); captures.push(file); const st=await state(p);captureGeometry.push({name,...st.threadGeometry,documentWidth:st.scrollWidth,viewport:st.viewport});return st; }
async function submit(s,data,error=null) {
  s.session.plan=error?error:{data};
  await s.p.fill('#mcp-question',data?.question||'Synthetic review: failure');
  await s.p.click('#mcp-send');
  await s.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);
  await s.p.waitForTimeout(100);
}
async function interactions(s) {
  const p=s.p;
  await submit(s,fixtures.large);
  const current=p.locator('#mcp-current-response');
  check('full results: bounded initial preview',await current.locator('tbody tr').count()===5);
  await current.getByRole('button',{name:'View all returned rows',exact:true}).click();
  check('full results: first page has 25 rows',await current.locator('tbody tr').count()===25);
  await current.getByRole('button',{name:'Next',exact:true}).click();
  check('full results: next page retains correct rows',(await current.locator('.mcp-result-caption').innerText()).includes('26–50 of 137'));
  for(let i=0;i<4;i++)await current.getByRole('button',{name:'Next',exact:true}).click();
  check('full results: last page contains final 12 rows',await current.locator('tbody tr').count()===12&&(await current.locator('.mcp-result-caption').innerText()).includes('126–137 of 137'));
  check('full results: final Next disabled',await current.getByRole('button',{name:'Next',exact:true}).isDisabled());
  await current.getByRole('button',{name:'Previous',exact:true}).click();
  const sortButton=current.locator('th').filter({has:p.getByRole('button',{name:'count',exact:true})}).getByRole('button');
  await sortButton.focus();await sortButton.press('Enter');
  check('sorting: numeric counts ascending',await current.locator('tbody tr').first().locator('td').nth(1).innerText()==='1');
  check('sorting: header exposes aria-sort',await current.locator('th[aria-sort="ascending"]').count()===1);
  check('sorting: keyboard focus retained after rerender',await current.locator('[data-response-action="sort"][data-column="count"]').evaluate(e=>e===document.activeElement));
  const inspectButton=current.getByRole('button',{name:'Inspect result row 1',exact:true});
  await inspectButton.click();
  check('row inspection: complete row available',(await current.locator('.mcp-row-inspector pre').innerText()).includes('review-host-137'));
  check('row inspection: summary receives focus',await current.locator('.mcp-row-inspector summary').evaluate(e=>e===document.activeElement));
  await current.locator('.mcp-row-inspector summary').press('Enter');
  check('row inspection: keyboard disclosure closes',!await current.locator('.mcp-row-inspector').evaluate(e=>e.open));
  const downloadEvent=p.waitForEvent('download');await p.locator('#mcp-download-csv').click();const download=await downloadEvent;
  const csv=fs.readFileSync(await download.path(),'utf8');
  check('CSV export: all 137 returned rows',csv.trim().split(/\r?\n/).length===138,{lines:csv.trim().split(/\r?\n/).length});
  check('CSV export: local synthetic content only',csv.includes('synthetic_review')&&csv.includes('review-host-137'));
  await p.locator('#mcp-response-spl > summary').focus();await p.keyboard.press('Enter');
  check('SPL: keyboard disclosure opens',await p.locator('#mcp-response-spl').evaluate(e=>e.open));
  await p.locator('#mcp-spl-copy').click();
  check('SPL: copy matches the current display; diagnostics retain the recorded query',
    await p.evaluate(()=>window.__syntheticClipboard)===expectedDisplaySpl &&
    JSON.parse(await current.locator('#mcp-json').textContent()).query_args.query===fixtures.large.query_args.query);
  await p.locator('#mcp-spl-format').click();
  check('SPL: format preserves query structure',(await p.locator('#mcp-spl').innerText()).includes('synthetic_review'));
  await p.locator('#mcp-save-query-btn').click();
  check('library modal: question and SPL associated',(await p.locator('#mcp-save-query-preview').innerText()).includes(fixtures.large.question)&&(await p.locator('#mcp-save-query-preview').innerText()).includes('synthetic_review'));
  check('library modal: initial focus enters dialog',await p.locator('#mcp-save-query-cancel').evaluate(e=>e===document.activeElement));
  await p.locator('#mcp-save-query-confirm').focus();await p.keyboard.press('Tab');
  check('library modal: keyboard focus is contained',await p.locator('#mcp-save-query-modal').evaluate(e=>e.contains(document.activeElement)));
  await p.keyboard.press('Escape');
  check('library modal: Escape closes and restores focus',await p.locator('#mcp-save-query-modal').evaluate(e=>!e.classList.contains('open'))&&await p.locator('#mcp-save-query-btn').evaluate(e=>e===document.activeElement));
  await p.locator('#mcp-response-details > summary').focus();await p.keyboard.press('Enter');
  check('Details: keyboard disclosure opens',await p.locator('#mcp-response-details').evaluate(e=>e.open));
  await capture(p,'expanded-results-spl-details-1600');
  await p.locator('#mcp-response-spl > summary').focus();await p.keyboard.press('Enter');
  await p.locator('#mcp-response-details > summary').focus();await p.keyboard.press('Enter');
  await p.focus('#mcp-question');await p.keyboard.press('Tab');await capture(p,'keyboard-focus-1600');
  const classifications=await p.evaluate(data=>Object.fromEntries(Object.entries(data).map(([key,value])=>[key,window.LegionMcpResponse.execution(value)])),fixtures);
  check('SPL classification: proposed remains proposed',classifications.proposed.kind==='proposed',classifications.proposed);
  check('SPL classification: rejected never executed',classifications.rejected.kind==='rejected'&&!classifications.rejected.executed,classifications.rejected);
  check('SPL classification: partial execution remains partial',classifications.partial.executed&&classifications.partial.label.includes('partial'),classifications.partial);
  check('SPL classification: clarification and approval require action',classifications.clarification.kind==='clarification'&&classifications.approval.kind==='approval');
  check('native safety block: generic outcome preserves blocker',/block|reject/.test(classifications.nativeSafetyBlock.kind)&&!classifications.nativeSafetyBlock.executed,classifications.nativeSafetyBlock);
  check('native authority block: generic outcome preserves blocker',/block|reject/.test(classifications.nativeAuthorityBlock.kind)&&!classifications.nativeAuthorityBlock.executed,classifications.nativeAuthorityBlock);
  check('native clarification: generic outcome preserves required action',classifications.nativeClarification.kind==='clarification',classifications.nativeClarification);
  check('native approval: generic outcome preserves required action',classifications.nativeApproval.kind==='approval',classifications.nativeApproval);
  const editor=p.locator('#mcp-spl[contenteditable="true"], #mcp-spl textarea, #mcp-spl-editor');
  checks.push({name:'SPL editor availability',pass:true,detail:{mcpEditable:await editor.count()>0,note:'MCP historically displays formatted SPL; separate Investigation UI retains its existing editor/navigation.'}});
}
async function emitStream(s,name,data,close=false){await s.p.evaluate(({name,data,close})=>window.__emitSyntheticEvent(name,data,close),{name,data,close});await s.p.waitForTimeout(80);}
async function beginStream(s,question){s.session.streaming=true;await s.p.evaluate(()=>{window.__syntheticStream.enabled=true;window.__syntheticStream.events=[];});await s.p.fill('#mcp-question',question);await s.p.click('#mcp-send');await s.p.waitForFunction(()=>!!window.__syntheticStream.controller);}
async function chatActionChecks(browser) {
  const site = await context(browser, 1000);
  const {p, session} = site;
  const clear = p.getByRole('button', {name:'Clear chat', exact:true});
  const copy = card => card.getByRole('button', {name:'Copy diagnostics', exact:true});
  const current = p.locator('#mcp-current-response');
  await submit(site, fixtures.executed);
  await submit(site, fixtures.clarification);
  await submit(site, null, {error:'INTERNAL_ERROR', message:'Fixture connector unavailable'});
  const archived = p.locator('#mcp-response-history .mcp-response');
  const cards = [archived.nth(0), archived.nth(1), current];
  for (const [index, card] of cards.entries()) {
    const expected = await card.locator('[id="mcp-json"], [data-mcp-id="mcp-json"]').textContent();
    await copy(card).focus();
    await copy(card).press('Enter');
    await p.waitForFunction(text => window.__syntheticClipboard === text, expected);
    const data = JSON.parse(expected);
    check('Copy diagnostics owns terminal turn ' + index,
      data.outcome.code === ['complete','clarification','error'][index]
      && !(await card.locator('[id="mcp-response-details"], [data-mcp-id="mcp-response-details"]').evaluate(el => el.open)));
  }
  await p.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {value:undefined, configurable:true});
    document.execCommand = cmd => {
      window.__fallbackCopy = document.activeElement.value;
      return cmd === 'copy';
    };
  });
  await copy(archived.nth(1)).click();
  check('LAN fallback copies complete archived diagnostics and restores focus',
    await p.evaluate(() => JSON.parse(window.__fallbackCopy).outcome.code === 'clarification'
      && document.activeElement.dataset.responseAction === 'diagnostics'));
  await p.evaluate(() => { document.execCommand = () => false; });
  await copy(current).click();
  check('Clipboard failure is visible with Details collapsed', /Copy unavailable/.test(await p.locator('#mcp-diagnostics-status').innerText()));
  await p.locator('[data-mcp-mode="demo"]').click();
  await p.locator('[data-mcp-pipeline="deterministic"]').click();
  const historyBefore = await p.evaluate(() => localStorage.getItem('agtsmith_mcp_spl_history'));
  const requestsBefore = session.requests.length;
  await clear.click();
  await clear.click();
  const clearMutations = session.requests.slice(requestsBefore).filter(r => r.method === 'POST');
  check('Clear twice resets the conversation and retires its server chat once',
    await archived.count() === 0 && await current.isHidden() && await p.locator('#mcp-empty').isVisible()
    && await p.locator('#mcp-question').inputValue() === '' && await p.locator('#mcp-json').textContent() === ''
    && await p.locator('#mcp-chat').textContent() === ''
    && clearMutations.length === 1 && clearMutations[0].path === '/api/ask-model/clear');
  check('Clear preserves mode, scope and saved SPL history; restores keyboard focus',
    await p.locator('[data-mcp-mode="demo"]').getAttribute('aria-pressed') === 'true'
    && await p.locator('[data-mcp-pipeline="deterministic"]').getAttribute('aria-pressed') === 'true'
    && await p.evaluate(() => document.activeElement.id === 'mcp-question'
      && localStorage.getItem('agtsmith_mcp_spl_history')) === historyBefore);
  await beginStream(site, 'An unfinished question');
  await clear.click();
  await p.evaluate(() => { window.__staleStream = window.__syntheticStream.controller; window.__syntheticStream.enabled = false; });
  await submit(site, fixtures.large);
  await p.evaluate(data => {
    window.__staleStream.enqueue(new TextEncoder().encode('event: complete\ndata: ' + JSON.stringify(data) + '\n\n'));
    window.__staleStream.close();
  }, fixtures.executed);
  await p.waitForTimeout(120);
  check('Late completion cannot repopulate a cleared chat or overwrite a new response',
    await archived.count() === 0 && JSON.parse(await p.locator('#mcp-json').textContent()).question === fixtures.large.question
    && session.requests.filter(r => r.path === '/mcp').length === 1);
  await site.c.close();
}

async function multivalueChecks(browser) {
  const site = await context(browser, 390);
  const values = [' B  ', 'A', 'A', 'east,west', '["a","b"]', '<em>literal</em>', 'two\nlines', '8', '9', '10'];
  const scalar = '["east,west", "south"]';
  const rows = Array.from({length:6}, (_, i) => ({batch:i + 1, stations:values, note:scalar}));
  await submit(site, payload('Station batches', {
    result_rows:rows, sample_rows:rows, rows_returned:rows.length, total_rows:rows.length
  }));
  const table = site.p.locator('#mcp-results table');
  for (const view of ['Preview', 'View all']) {
    if (view === 'View all') await site.p.getByRole('button', {name:'View all returned rows'}).click();
    const displayed = table.locator('tbody tr');
    const row = view === 'Preview' ? displayed.first() : displayed.last();
    const cell = row.getByRole('cell').nth(1);
    const items = cell.getByRole('listitem');
    const more = cell.getByRole('button', {name:'Show all 10 values'});
    check(view + ' keeps record count and the first eight array values in order',
      await displayed.count() === (view === 'Preview' ? 5 : 6)
      && JSON.stringify(await items.allTextContents()) === JSON.stringify(values.slice(0, 8)));
    check(view + ' treats markup as text and JSON-looking strings as scalars',
      await cell.locator('em').count() === 0 && await row.getByRole('cell').nth(2).textContent() === scalar);
    check(view + ' supplies an in-cell expansion control', await more.isVisible());
    if (await more.isVisible()) {
      await more.focus();
      await more.press('Enter');
      const fewer = cell.getByRole('button', {name:'Show fewer'});
      check(view + ' expands only the selected cell with Enter',
        JSON.stringify(await items.allTextContents()) === JSON.stringify(values)
        && await fewer.getAttribute('aria-expanded') === 'true'
        && await displayed.nth(1).getByRole('listitem').count() === 8);
      await fewer.press('Space');
      check(view + ' collapses with Space and retains focus', await items.count() === 8
        && await more.getAttribute('aria-expanded') === 'false'
        && await more.evaluate(button => button === document.activeElement));
    }
  }
  const labels = [...values.slice(0, 7), 'unbroken'.repeat(24)];
  const single = [{samples:'21', stations:labels, distinct_stations:'8'}];
  await submit(site, payload('One batch', {result_rows:single, sample_rows:single, rows_returned:1, total_rows:1}));
  check('One result with eight values fits the phone width without a disclosure or inspector',
    await table.locator('tbody tr').count() === 1 && await site.p.locator('#mcp-results-count').textContent() === '1'
    && JSON.stringify(await table.getByRole('listitem').allTextContents()) === JSON.stringify(labels)
    && await table.getByRole('button', {name:/Show all/}).count() === 0
    && await site.p.locator('#mcp-current-response .mcp-row-inspector[open]').count() === 0
    && await site.p.locator('#mcp-results .mcp-evidence-scroll').evaluate(el => el.scrollWidth <= el.clientWidth + 1));
  await site.c.close();
}

async function replyPresentation(page) {
  return page.evaluate(() => {
    const composer = document.querySelector('.mcp-composer-bottom');
    const field = document.getElementById('mcp-question');
    const prompt = document.getElementById('mcp-reply-prompt');
    const card = document.getElementById('mcp-current-response');
    const composerBox = composer.getBoundingClientRect();
    const fullyVisible = element => {
      const rect = element.getBoundingClientRect();
      const x = rect.left + rect.width / 2;
      return rect.height > 0 && rect.top >= 0 && rect.bottom <= innerHeight &&
        [rect.top + 1, rect.bottom - 1].every(y => element.contains(document.elementFromPoint(x, y)));
    };
    const questionStyle = getComputedStyle(prompt);
    const composerStyle = getComputedStyle(composer);
    return {
      composerCount: document.querySelectorAll('.mcp-composer-bottom').length,
      cardGap: Math.round(composerBox.top - card.getBoundingClientRect().bottom),
      spaceBelow: Math.round(innerHeight - composerBox.bottom),
      questionVisible: fullyVisible(prompt), fieldVisible: fullyVisible(field),
      questionSize: parseFloat(questionStyle.fontSize), questionWeight: Number(questionStyle.fontWeight),
      questionShadow: questionStyle.textShadow, border: composerStyle.borderTopColor,
      shadow: composerStyle.boxShadow
    };
  });
}

async function clarificationActionChecks(browser, width) {
  const site = await context(browser, width);
  const {p, session} = site;
  const card = p.locator('#mcp-current-response');
  const composer = p.locator('#mcp-question');
  const panel = p.locator('#mcp-clarification');
  const cards = p.locator('.mcp-response:visible');
  const question = 'What is the average lens temperature in the last hour?';
  const prompt = 'Which lens assembly should I average?';
  const choices = [{id:'drive',label:'Drive lens'}, {id:'guide',label:'Guide lens'}];
  const ref = 'synthetic-lens-turn';
  const pending = {
    ...fixtures.clarification, question, summary:'The lens assembly is ambiguous.',
    request_id:'fixture-parent', semantic_clarification:{required:true,question:prompt,prompt},
    clarification_prompt:prompt, clarification_choices:choices, followup_ref:ref,
    result:{failed_stage:'validate_final_plan'},
  };
  const turn = {question:prompt, reply:'Guide lens', resolved:true, clarification_label:'Assembly', reply_label:'Guide lens',
    request_id:'fixture-parent',answer_request_id:'fixture-answer'};
  const query = 'index=synthetic_lenses assembly=guide | stats avg(temperature) AS average_temperature';
  const rows = [{average_temperature:23.5}];
  const answered = {...fixtures.executed, question:'Guide lens', original_question:question,
    request_id:'fixture-answer', clarification_history:[turn], summary:'Average lens temperature was 23.5 °C.',
    query_args:{query,earliest_time:'1796137047',latest_time:'1796140647'},generated_spl:query,
    selected_spl_details:[{query,execution_ms:37,execution_status:'complete'}],
    result_rows:rows,sample_rows:rows,rows_returned:rows.length,total_rows:rows.length};
  const settled = () => p.waitForFunction(() => !document.getElementById('mcp-send').disabled);
  const verify = (description, pass, detail) => check(width + 'px: ' + description, pass, detail);
  const ordinaryStyle = await replyPresentation(p);
  const originalInput = await composer.elementHandle();
  await submit(site, pending);
  const waiting = await state(p);
  verify('only the composer asks the question; the original card waits for a reply',
    await panel.evaluate(el => Boolean(el.closest('.mcp-composer-bottom'))) &&
    waiting.body.split(prompt).length === 2 && await cards.count() === 1 &&
    (await card.innerText()).includes('Waiting for your reply') &&
    await composer.getAttribute('aria-label') === 'Reply to Legion' &&
    !waiting.body.includes('validate_final_plan') && !waiting.horizontalOverflow);
  const replyStyle = await replyPresentation(p);
  verify('pending composer follows its card with normal spacing', replyStyle.composerCount === 1 &&
    replyStyle.cardGap >= 0 && replyStyle.cardGap <= 24, replyStyle);
  if (width > 600) verify('short pending investigation leaves desktop spare space below the composer',
    replyStyle.spaceBelow > 90, replyStyle);
  verify('the wrapped clarification and reply field are visible on arrival without scrolling',
    replyStyle.questionVisible && replyStyle.fieldVisible, replyStyle);
  verify('pending emphasis applies to the shell and the main question remains crisp and prominent',
    replyStyle.border !== ordinaryStyle.border && replyStyle.shadow !== ordinaryStyle.shadow &&
    replyStyle.questionSize >= 18 && replyStyle.questionSize <= 20 &&
    replyStyle.questionWeight >= 600 && replyStyle.questionShadow === 'none' &&
    await panel.locator('.mcp-clarification-header svg').isVisible(), replyStyle);
  verify('reply is the primary action and new question stays available',
    await p.getByRole('button', {name:'Send reply',exact:true}).isVisible() &&
    await panel.getByRole('button', {name:'Start a new question',exact:true}).isVisible());
  await capture(p, 'composer-waiting-' + width);
  await card.getByRole('button',{name:'Copy diagnostics'}).click();
  verify('the blocked stage is recorded in diagnostics',await p.evaluate(() => JSON.parse(window.__syntheticClipboard).result.failed_stage === 'validate_final_plan'));
  await p.evaluate(() => { window.__syntheticStream.enabled = true; });
  const guide = panel.getByRole('button', {name:'Guide lens',exact:true});
  await guide.evaluate(button => { button.click(); button.click(); });
  await p.waitForFunction(() => window.__syntheticStream.controller !== null);
  const posts = await p.evaluate(() => window.__syntheticStream.requests.map(({body})=>body));
  verify('double activation dispatches one reply with its own reference', posts.length === 1 && posts[0].previous_turn === ref &&
    posts[0].clarification_choice === 'guide' && !('earliest_time' in posts[0]) && !('latest_time' in posts[0]));
  await emitStream(site, 'complete', answered, true);
  await settled();
  await p.evaluate(() => { window.__syntheticStream.enabled = false; });
  const final = await state(p);
  verify('the original card contains the answer and confirmation', await cards.count() === 1 &&
    (await card.locator('#mcp-user-bubble-text').textContent()) === question &&
    final.body.includes(answered.summary) && final.body.includes('You selected Guide lens') &&
    !final.body.includes(prompt) && await panel.isHidden() && !final.horizontalOverflow);
  const restoredStyle = await replyPresentation(p);
  verify('answer restores the ordinary composer appearance, position, and input element',
    restoredStyle.composerCount === 1 && restoredStyle.border === ordinaryStyle.border &&
    restoredStyle.shadow === ordinaryStyle.shadow && Math.abs(restoredStyle.spaceBelow - ordinaryStyle.spaceBelow) <= 2 &&
    await composer.evaluate((input, original) => input === original, originalInput), restoredStyle);
  await capture(p, 'composer-answered-' + width);
  // The served base has no composer history or new-question action. Preserve its
  // measured card count and screenshots for a failing-before comparison.
  if (phase === 'before') { await site.c.close(); return; }

  await card.locator('#mcp-response-details > summary').click();
  verify('Details retains both sides of the clarification', (await card.locator('#mcp-clarification-history').innerText()).includes(prompt) &&
    (await card.locator('#mcp-clarification-history').innerText()).includes(turn.reply));
  await card.getByRole('button',{name:'Copy diagnostics'}).click();
  verify('final diagnostics and displayed search belong to the completed reply',
    await p.evaluate(() => JSON.parse(window.__syntheticClipboard).request_id === 'fixture-answer') &&
    (await card.locator('#mcp-spl').textContent()).replace(/\s+/g,' ').includes(answered.query_args.query),
    {spl:await card.locator('#mcp-spl').textContent(), feedback:await card.locator('#mcp-diagnostics-status').textContent()});
  await submit(site, pending);
  const secondPrompt = 'What alarm range counts as overheated?';
  const second = {...pending, original_question:question, clarification_prompt:secondPrompt, clarification_choices:[],
    clarification_history:[turn], followup_ref:'next-lens-turn'};
  session.plan = {data:second};
  await composer.fill('Use the guide lens');
  await composer.press('Enter');
  await settled();
  verify('typed replies bind to the pending reference and second questions use the same composer',
    session.chatRequests.at(-1).previous_turn === ref && !session.chatRequests.at(-1).clarification_choice &&
    await panel.locator('[data-choice-id]').count() === 0 && (await panel.innerText()).includes(secondPrompt) && await cards.count() === 2);
  const nextStyle = await replyPresentation(p);
  verify('second question and field come into view together after an archived investigation',
    nextStyle.questionVisible && nextStyle.fieldVisible && nextStyle.cardGap >= 0 && nextStyle.cardGap <= 24 &&
    nextStyle.shadow === replyStyle.shadow && nextStyle.questionSize === replyStyle.questionSize &&
    await p.getByRole('button', {name:'Send reply',exact:true}).isVisible(), nextStyle);
  const draft = 'Keep the calibration note';
  await composer.fill(draft);
  await composer.evaluate(el => el.setSelectionRange(5, 8));
  const retained = await composer.evaluate(async (input, original) => {
    const updated = window.applyRuntimeRailJourneyState({completed_nodes:['planner'], timings_ms:{planner:137}});
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    return updated && input === original && document.activeElement === input && input.selectionStart === 5 &&
      input.selectionEnd === 8;
  }, originalInput);
  verify('runtime updates retain the same reply field, keyboard focus, selection, and draft',
    retained && await composer.inputValue() === draft);
  const archived = p.locator('#mcp-response-history .mcp-response').first();
  await archived.locator('[data-response-action="diagnostics"]').click();
  verify('archived completed investigation keeps its own Details, evidence, SPL, and receipt',
    await p.evaluate(() => JSON.parse(window.__syntheticClipboard).request_id === 'fixture-answer') &&
    (await archived.locator('[data-mcp-id="mcp-clarification-history"]').textContent()).includes(turn.reply) &&
    (await archived.locator('[data-mcp-id="mcp-results"]').textContent()).includes('23.5') &&
    (await archived.locator('[data-mcp-id="mcp-spl"]').textContent()).includes(query));
  const unresolved = {question:secondPrompt, reply:'I am unsure',resolved:false};
  session.plan = {data:{...second, clarification_history:[turn,unresolved]}};
  await composer.fill('I am unsure');
  await composer.press('Enter');
  await settled();
  verify('ambiguous reply keeps the open-ended prompt and original card', session.chatRequests.at(-1).previous_turn === 'next-lens-turn' &&
    (await panel.innerText()).includes(secondPrompt) && await cards.count() === 2);
  const longReply = 'Above 60 degrees, measured on the outer housing at the last calibration, including readings made while the auxiliary fan was running.';
  session.plan = {data:{...answered, clarification_history:[turn,unresolved,
    {question:secondPrompt,reply:longReply,resolved:true,clarification_label:'Range'}]}};
  await composer.fill(longReply);
  await composer.press('Enter');
  await settled();
  const confirmed = card.locator('#mcp-clarification-summary');
  const history = await card.locator('#mcp-clarification-history').textContent();
  verify('both confirmations retain their complete text and context; Details retains unresolved replies',
    await cards.count() === 2 && await card.locator('#mcp-clarification-history dt').count() === 3 && await panel.isHidden() &&
    JSON.stringify(await confirmed.locator('strong').allTextContents()) === JSON.stringify(['Guide lens',longReply]) &&
    JSON.stringify(await confirmed.locator('.mcp-confirmed-choice-context').allTextContents()) === JSON.stringify(['Assembly','Range']) &&
    !(await confirmed.textContent()).includes('unsure') && history.includes('I am unsure') && history.includes(longReply) &&
    await confirmed.evaluate(el => Array.from(el.querySelectorAll('li'), row => row.scrollWidth <= row.clientWidth).every(Boolean)));

  // Same public response shape as the scoped, native-verified zero count from rehearsal.
  const logQuestion = 'How many failed logons have I had in the last 24 hours?';
  const logPrompt = 'Should I count matching records or unique authentication attempts?';
  const logReply = 'Count matching log records';
  const logPending = {...pending,question:logQuestion,clarification_prompt:logPrompt,
    clarification_choices:[],semantic_clarification:{required:true,prompt:logPrompt}};
  const scopedQuery = {query:'search index=fixture_signins outcome=failure | stats count AS events',
    earliest_time:'1796067231',latest_time:'1796153631'};
  const scoped = {...fixtures.executed,question:logQuestion,original_question:logQuestion,
    summary:'The included sign-in source returned zero matching records. Other sources could not be verified.',
    outcome:{code:'incomplete',label:'Source coverage incomplete',success:false},execution_status:'complete',
    selected_tool:'splunk_run_query',supported:true,query_args:scopedQuery,generated_spl:scopedQuery.query,
    result:{executed_scope_answer_complete:true,partial_findings_supported:true,requested_answer_complete:false,
      execution_reproduction:{status:'available'},executed_query_args:scopedQuery},
    result_rows:[{events:'0'}],sample_rows:[{events:'0'}],rows_returned:1,total_rows:1,
    clarification_history:[{question:logPrompt,reply:logReply,clarification_label:'Measure',resolved:true}]};
  await submit(site,logPending);
  session.plan = {data:scoped};
  await composer.fill(logReply);
  await composer.press('Enter');
  await settled();
  verify('a supported scoped zero count includes the resolved measure, coverage label and executed receipt',
    await card.locator('#mcp-clarification-summary').isVisible() &&
    await card.locator('#mcp-clarification-summary strong').textContent() === 'Count matching log records' &&
    await card.locator('#mcp-summary-title').textContent() === 'Source coverage incomplete' &&
    (await card.locator('#mcp-results tbody').innerText()).includes('0') &&
    (await card.locator('#mcp-spl-disposition').textContent()).includes('Executed SPL') && await composer.inputValue() === '');
  await submit(site,logPending);
  await beginStream(site,logReply);
  const newDraft = 'Which sign-in sources were unavailable?';
  await composer.fill(newDraft);
  await emitStream(site,'complete',scoped,true);
  await settled();
  await p.evaluate(() => { window.__syntheticStream.enabled = false; });
  verify('a new draft typed during the scoped reply survives completion',await composer.inputValue() === newDraft);
  await submit(site,{...scoped,result:{...scoped.result,executed_scope_answer_complete:false,partial_findings_supported:false}});
  verify('an unsupported partial search keeps its history without summarizing it as an answer',
    await card.locator('#mcp-clarification-summary').isHidden());
  await submit(site,{...scoped,execution_status:'not_executed',result_rows:[],sample_rows:[],
    result:{...scoped.result,execution_reproduction:{status:'unavailable'}}});
  verify('an unexecuted search cannot use scope flags to present a resolved answer',
    await card.locator('#mcp-clarification-summary').isHidden() &&
    !(await card.locator('#mcp-spl-disposition').textContent()).includes('Executed SPL'));

  await submit(site,pending);
  await p.getByRole('button',{name:'Start a new question'}).press('Enter');
  const dismissedStyle = await replyPresentation(p);
  verify('dismissal restores the ordinary composer before another submission',
    await panel.isHidden() && dismissedStyle.border === ordinaryStyle.border &&
    dismissedStyle.shadow === ordinaryStyle.shadow && Math.abs(dismissedStyle.spaceBelow - ordinaryStyle.spaceBelow) <= 2 &&
    await p.locator('#mcp-send').filter({hasText:'Search Splunk'}).isVisible(), dismissedStyle);
  await submit(site,fixtures.executed);
  verify('starting a new question retires the pending reference and preserves the closed card',
    !('previous_turn' in session.chatRequests.at(-1)) && session.forgotten.at(-1).previous_turn === ref &&
    (await p.locator('#mcp-response-history .mcp-response').last().innerText()).includes('Closed without a reply'));
  verify('direct answer uses the normal composer with no confirmation', await card.locator('#mcp-clarification-summary').isHidden() && await panel.isHidden() && await p.locator('#mcp-send').filter({hasText:'Search Splunk'}).isVisible());

  if (width === 390) {
    const assemblies = ['Drive', 'Guide', 'Calibration', 'Reference', 'Survey', 'Focus',
      'Transfer', 'Polarizing', 'Alignment', 'Imaging', 'Inspection', 'Collimating'];
    const options = assemblies.map(name => ({id:name.toLowerCase(), label:name + ' lens assembly'}));
    const longPrompt = 'Which lens assembly at the calibration bench should I use when averaging the temperatures recorded during the last hour?';
    const reference = 'synthetic-bench-assemblies';
    await submit(site, {...pending, clarification_prompt:longPrompt, clarification_choices:options, followup_ref:reference});
    const geometry = await replyPresentation(p);
    verify('a wrapped mobile question and its reply field stay visible with twelve choices',
      geometry.questionVisible && geometry.fieldVisible && (await p.locator('body').innerText()).split(longPrompt).length === 2 &&
      await panel.locator('[data-choice-id]').count() === options.length, geometry);
    const first = panel.getByRole('button', {name:options[0].label,exact:true});
    const last = panel.getByRole('button', {name:options.at(-1).label,exact:true});
    await first.focus();
    for (let i = 1; i < options.length; i++) await p.keyboard.press('Tab');
    verify('keyboard navigation reveals the last offered choice', await last.evaluate(el => {
      const rect = el.getBoundingClientRect();
      return document.activeElement === el &&
        el.contains(document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2));
    }));
    const priorPosts = session.chatRequests.length;
    session.plan = {data:{...answered, question:options.at(-1).label}};
    await p.keyboard.press('Enter');
    await settled();
    verify('the last choice submits to the current investigation',
      session.chatRequests.length === priorPosts + 1 && session.chatRequests.at(-1).previous_turn === reference &&
      session.chatRequests.at(-1).clarification_choice === options.at(-1).id && await panel.isHidden());
  }

  await submit(site,pending);
  await p.getByRole('button',{name:'Clear chat',exact:true}).click();
  await submit(site,fixtures.blocked);
  verify('clear discards pending context and a blocked operation stays terminal', !('previous_turn' in session.chatRequests.at(-1)) &&
    await cards.count() === 1 && await panel.isHidden());

  await submit(site,pending);
  await beginStream(site,'Only guide lens');
  await p.evaluate(()=>{ window.__oldComposerStream=window.__syntheticStream.controller; window.__syntheticStream.enabled=false; });
  await p.getByRole('button',{name:'Clear chat',exact:true}).click();
  await submit(site,fixtures.executed);
  await p.evaluate(data=>{
    const stale=window.__oldComposerStream;
    try {
      const event=(name,body)=>new TextEncoder().encode('event: '+name+'\ndata: '+JSON.stringify(body)+'\n\n');
      stale.enqueue(event('stage',{node:'stale',phase:'enter',request_id:'stale-id'}));
      stale.enqueue(event('complete',data)); stale.close();
    } catch(e) { if(!(e instanceof TypeError)) throw e; }
  },pending);
  await p.waitForTimeout(120);
  verify('late clarification events cannot reattach after clear',
    await cards.count() === 1 && await panel.isHidden() && (await card.locator('#mcp-user-bubble-text').textContent()) === fixtures.executed.question &&
    !('previous_turn' in session.chatRequests.at(-1)));
  await submit(site,pending);
  await p.reload();
  verify('refresh matches the existing tab-only conversation lifecycle',
    await cards.count() === 0 && await panel.isHidden() && await composer.getAttribute('aria-label') !== 'Reply to Legion');
  await site.c.close();
}


async function polishChecks(browser){
  for(const width of [1600,390]){
    const s=await context(browser,width);await submit(s,fixtures.markdown);let st=await capture(s.p,`markdown-${width}`);
    check(`Markdown ${width}: no horizontal overflow`,!st.horizontalOverflow);
    if(strict){
      const answer=s.p.locator('#mcp-summary-copy');
      check(`Markdown ${width}: semantic paragraphs`,await answer.locator('p').count()>=2);
      check(`Markdown ${width}: strong/emphasis/code`,await answer.locator('strong').count()===1&&await answer.locator('em').count()===1&&await answer.locator('code').count()>=4);
      check(`Markdown ${width}: ordered and unordered lists`,await answer.locator('ul > li').count()===2&&await answer.locator('ol > li').count()===2);
      check(`Markdown ${width}: fence preserves query`,(await answer.locator('pre code').innerText()).includes('search index=synthetic_review\n| stats count by host'));
      const link=answer.getByRole('link',{name:'Supporting documentation',exact:true});
      check(`Markdown ${width}: safe semantic link`,await link.getAttribute('href')==='https://example.invalid/docs'&&/noopener/.test(await link.getAttribute('rel')||''));
      check(`Markdown ${width}: generic visible answer label removed`,await s.p.locator('#mcp-summary-title').evaluate(e=>{const r=e.getBoundingClientRect(),c=getComputedStyle(e);return e.hidden||c.display==='none'||(r.width<=1&&r.height<=1&&c.clip!=='auto');}));
      const inspect=s.p.getByRole('button',{name:'Inspect result row 1',exact:true});
      check(`inspection ${width}: compact labelled icon`,await inspect.locator('svg').count()===1&&(await inspect.innerText()).trim()===''&&(await inspect.boundingBox()).width<=40);
      await inspect.focus();await inspect.press('Enter');check(`inspection ${width}: keyboard opens row`,await s.p.locator('.mcp-row-inspector').evaluate(e=>e.open));
      const numeric=await s.p.locator('#mcp-current-response .mcp-numeric').evaluateAll(es=>es.map(e=>({tag:e.tagName,text:e.textContent,align:getComputedStyle(e).textAlign})));
      check(`results ${width}: numeric header/cells align right`,numeric.some(e=>e.tag==='TH')&&numeric.some(e=>e.tag==='TD')&&numeric.every(e=>e.align==='right'),numeric);
      await s.p.locator('.mcp-row-inspector summary').press('Enter');
    }
    await s.c.close();
  }
  const hostile=await context(browser);
  const attack='Raw HTML remains untrusted: <img src="/synthetic-attack" onerror="window.__markdownAttack=1"><script>window.__markdownAttack=2</script><svg onload="window.__markdownAttack=3"></svg>.\n\n**<img src=x onerror=window.__markdownAttack=4>**\n\n[JavaScript](javascript:window.__markdownAttack=5) [Data](data:text/html,%3Cscript%3Ealert(1)%3C/script%3E) [Encoded](java&#x73;cript:alert(1)) [VB](vbscript:alert(1))\n\n<javascript:alert(1)> <data:text/html,%3Csvg/onload=alert(1)%3E>\n\n[Quoted URL](https://example.invalid/\"onclick=alert(1)) [Safe reference](https://example.invalid/safe)';
  await submit(hostile,payload('untrusted Markdown',{summary:attack}));
  await capture(hostile.p,'malicious-markdown-1600');
  const security=await hostile.p.locator('#mcp-summary-copy').evaluate(e=>({elements:e.querySelectorAll('script,img,svg,iframe,object,embed,input,button,form').length,handlers:[...e.querySelectorAll('*')].flatMap(n=>[...n.attributes]).filter(a=>a.name.startsWith('on')).length,links:[...e.querySelectorAll('a')].map(a=>({href:a.href,protocol:new URL(a.href).protocol,rel:a.rel})),attack:window.__markdownAttack||0,text:e.textContent}));
  check('Markdown safety: raw HTML creates no active elements',security.elements===0&&security.handlers===0,security);
  check('Markdown safety: malicious payload never executes',security.attack===0);
  check('Markdown safety: every generated URL uses safe protocol',security.links.every(l=>['http:','https:'].includes(l.protocol)),security.links);
  check('Markdown safety: raw HTML remains visible text',security.text.includes('<img'));
  check('Markdown safety: no attack network request',!hostile.session.requests.some(r=>r.path==='/synthetic-attack'||r.path==='/x'));
  if(strict)check('Markdown safety: safe link survives',security.links.some(l=>l.href==='https://example.invalid/safe'));
  if(strict){
    const hrefs=await hostile.p.evaluate(()=>{
      const denied=['javascript:alert(1)','JaVaScRiPt:alert(1)','java\tscript:alert(1)','java\nscript:alert(1)','data:text/html,attack','vbscript:attack','file:///etc/passwd','//example.invalid/attack','https://user:pass@example.invalid/path','https:\\example.invalid/path','java&#x73;cript:attack','javascript%3Aattack','mailto:attack@example.invalid'];
      const allowed=['https://example.invalid/path','http://example.invalid/path','/mcp','#results','../docs/view'];
      return{denied:denied.map(value=>({value,allowed:!!window.LegionMcpResponse.safeHref(value)})),allowed:allowed.map(value=>({value,allowed:!!window.LegionMcpResponse.safeHref(value)}))};
    });
    check('Markdown URL policy: dangerous and ambiguous protocols rejected',hrefs.denied.every(x=>!x.allowed),hrefs.denied);
    check('Markdown URL policy: safe web/internal links retained',hrefs.allowed.every(x=>x.allowed),hrefs.allowed);
    const stringRows=['-20','-3','2.5','10'].reverse().map((count,i)=>({host:`review-string-${i+1}`,count,duration_ms:String(i+.25)}));
    await submit(hostile,payload('numeric string results',{sample_rows:stringRows,result_rows:stringRows,rows_returned:4,total_rows:4}));
    const alignment=await hostile.p.locator('#mcp-current-response td.mcp-numeric').evaluateAll(es=>es.map(e=>getComputedStyle(e).textAlign));
    check('results: numeric string cells align right',alignment.length===8&&alignment.every(x=>x==='right'),alignment);
    await hostile.p.locator('#mcp-current-response [data-response-action="sort"][data-column="count"]').click();
    const sorted=await hostile.p.locator('#mcp-current-response tbody tr').evaluateAll(es=>es.map(e=>e.cells[1].textContent));
    check('results: negative/decimal numeric string sort preserved',JSON.stringify(sorted)===JSON.stringify(['-20','-3','2.5','10']),sorted);
    await submit(hostile,payload('literal field identifiers',{summary:'The fields failed_login_count and user__account__name remain exact identifiers. **Highlighted** and _review_ still have meaningful emphasis.'}));
    const fieldText=await hostile.p.locator('#mcp-summary-copy').textContent();
    check('Markdown: intraword field identifiers remain literal',fieldText.includes('failed_login_count')&&fieldText.includes('user__account__name')&&await hostile.p.locator('#mcp-summary-copy strong').count()===1&&await hostile.p.locator('#mcp-summary-copy em').count()===1,fieldText);
    await submit(hostile,payload('Unicode and distinct backtick runs',{summary:'字段_名 and användare__konto__namn remain exact fields. A code span uses ``select `host` value``.\n\nThe mismatched delimiter ``unfinished` stays literal.'}));
    const unicodeText=await hostile.p.locator('#mcp-summary-copy').textContent();
    check('Markdown: Unicode intraword identifiers remain literal',unicodeText.includes('字段_名')&&unicodeText.includes('användare__konto__namn')&&await hostile.p.locator('#mcp-summary-copy').locator('em,strong').count()===0,unicodeText);
    check('Markdown: distinct backtick delimiters preserve interior ticks',await hostile.p.locator('#mcp-summary-copy code').count()===1&&(await hostile.p.locator('#mcp-summary-copy code').textContent())==='select `host` value'&&unicodeText.includes('``unfinished`'));
    await submit(hostile,payload('bounded nested quotes',{summary:'>'.repeat(64)+' Deeply nested untrusted quote remains readable.'}));
    check('Markdown: nested quotes remain bounded',await hostile.p.locator('#mcp-summary-copy blockquote').count()<=16&&await hostile.p.locator('#mcp-summary-copy').textContent().then(text=>text.includes('Deeply nested untrusted quote')));
    await submit(hostile,payload('nested bracket input',{summary:'['.repeat(6000)}));
    check('Markdown: malformed nested brackets preserve literal text',(await hostile.p.locator('#mcp-summary-copy').textContent()).length===6000);
  }
  await hostile.c.close();
  const stream=await context(browser);
  await beginStream(stream,'Synthetic polish: stage visibility and elapsed');
  await stream.p.waitForTimeout(350);let st=await capture(stream.p,'running-before-stage-1600');
  if(strict)check('active status: no unseen stages claimed',(await stream.p.locator('#mcp-stage-history').innerText()).trim()==='');
  await emitStream(stream,'stage',{node:'query_planner',phase:'enter',progress_pct:28,label:'Synthetic planner received evidence',request_id:'synthetic-stage-request'});
  st=await capture(stream.p,'running-planning-1600');
  if(strict){
    check('active status: actual planning stage visible',/Planning/i.test(await stream.p.locator('#mcp-current-stage').innerText()));
    const elapsedA=await stream.p.locator('#mcp-elapsed').innerText();await stream.p.waitForTimeout(1150);const elapsedB=await stream.p.locator('#mcp-elapsed').innerText();
    check('active status: elapsed advances during same real request',elapsedA!==elapsedB,{before:elapsedA,after:elapsedB});
    check('active status: no fabricated visible percentage',!/%/.test(await stream.p.locator('#mcp-current-activity').innerText()));
    check('active status: unseen execution/summarization not listed',!/Retrieving|Summarizing/i.test(await stream.p.locator('#mcp-stage-history').innerText()));
  }
  await emitStream(stream,'stage',{node:'security_review',phase:'enter',progress_pct:41,label:'Synthetic search review',request_id:'synthetic-stage-request'});
  if(strict)check('active status: latest review stage updates',/Reviewing/i.test(await stream.p.locator('#mcp-current-stage').innerText()));
  await emitStream(stream,'stage',{node:'query_planner',phase:'complete',progress_pct:41,label:'Synthetic planner finished late',request_id:'synthetic-stage-request'});
  if(strict)check('active status: delayed older completion preserves latest stage',/Reviewing/i.test(await stream.p.locator('#mcp-current-stage').innerText()));
  await emitStream(stream,'stage',{node:'run_tool',phase:'enter',progress_pct:55,label:'Synthetic execution acknowledged',request_id:'synthetic-stage-request'});
  await capture(stream.p,'running-execution-1600');
  if(strict){const h=await stream.p.locator('#mcp-stage-history').innerText();check('active status: history includes only emitted stages',/Planning/i.test(h)&&/Reviewing/i.test(h)&&/Retrieving/i.test(h)&&!/Summarizing/i.test(h));}
  await emitStream(stream,'stage',{node:'synthetic_custom',phase:'enter',label:'Synthetic custom <img onerror=attack()> stage',request_id:'synthetic-stage-request'});
  if(strict)check('active status: unknown stage labels remain literal',await stream.p.locator('#mcp-current-stage').innerText()==='Synthetic custom <img onerror=attack()> stage'&&await stream.p.locator('#mcp-current-stage img').count()===0);
  await emitStream(stream,'stage',{node:'constructor',phase:'enter',label:'Synthetic constructor-named stage',request_id:'synthetic-stage-request'});
  if(strict)check('active status: inherited property names use actual event label',await stream.p.locator('#mcp-current-stage').innerText()==='Synthetic constructor-named stage');
  await emitStream(stream,'complete',fixtures.executed,true);await stream.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await stream.p.waitForTimeout(150);
  await capture(stream.p,'stream-complete-1600');
  if(strict)check('terminal status: activity row closes',await stream.p.locator('#mcp-current-activity').isHidden());
  const stableElapsed=strict?await stream.p.locator('#mcp-elapsed').textContent():'';await stream.p.waitForTimeout(700);if(strict)check('terminal status: elapsed stops',await stream.p.locator('#mcp-elapsed').textContent()===stableElapsed);
  await stream.c.close();
  for(const width of [1600,390]){
    const cancelled=await context(browser,width);await beginStream(cancelled,'Synthetic polish: cancellation');
    await emitStream(cancelled,'stage',{node:'query_writer',phase:'enter',label:'Synthetic writer stage',request_id:'synthetic-stage-request'});
    await capture(cancelled.p,`running-cancel-control-${width}`);
    if(strict){await cancelled.p.locator('#mcp-cancel-run').focus();await cancelled.p.keyboard.press('Enter');}
    else{await cancelled.p.locator('#mcp-run-chevron').click();await cancelled.p.locator('#mcp-stop').click();}
    await cancelled.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await cancelled.p.waitForTimeout(100);st=await capture(cancelled.p,`cancel-acknowledged-${width}`);
    check(`cancel ${width}: existing path receives scoped request`,cancelled.session.cancelRequests?.length===1&&cancelled.session.cancelRequests[0].request_id==='synthetic-stage-request',cancelled.session.cancelRequests);
    check(`cancel ${width}: cancellation shown and orb idle`,/cancelled/i.test(st.body)&&st.activity.state==='idle');
    if(strict)check(`cancel ${width}: composer remains reachable`,st.composer.y>=0&&st.composer.y+st.composer.height<=st.viewportHeight+1);
    await cancelled.c.close();
  }
  if(strict){
    for(const edit of ['changed','restored']){
      const draft=await context(browser);const question=`Synthetic draft check: ${edit}`;await beginStream(draft,question);
      await emitStream(draft,'stage',{node:'query_writer',phase:'enter',request_id:'synthetic-stage-request'});
      await draft.p.fill('#mcp-question','A new unsent synthetic draft');if(edit==='restored')await draft.p.fill('#mcp-question',question);
      await emitStream(draft,'complete',payload('draft check',{question,effective_question:question}),true);await draft.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);
      check(`composer: ${edit} in-flight draft is preserved`,await draft.p.locator('#mcp-question').inputValue()===(edit==='restored'?question:'A new unsent synthetic draft'));
      check(`composer: ${edit} draft does not change recorded question`,await draft.p.locator('#mcp-user-bubble-text').textContent()===question);
      await draft.c.close();
    }
    const choices=await context(browser);
    await choices.p.locator('[data-mcp-pipeline="deterministic"]').click();await choices.p.locator('[data-mcp-mode="demo"]').click();
    await submit(choices,payload('deterministic historical fixture',{pipeline:{effective_pipeline:'deterministic'},mode:{effective_mode:'demo'}}));
    check('composer choices: deterministic/demo request semantics retained',choices.session.chatRequests.at(-1).pipeline==='deterministic'&&choices.session.chatRequests.at(-1).mode==='demo',choices.session.chatRequests.at(-1));
    check('composer: untouched successful question clears',await choices.p.locator('#mcp-question').inputValue()==='');
    await choices.p.locator('[data-mcp-pipeline="assisted"]').click();await choices.p.locator('[data-mcp-mode="live"]').click();await submit(choices,fixtures.blocked);
    check('composer choices: assisted/live request semantics retained',choices.session.chatRequests.at(-1).pipeline==='assisted'&&choices.session.chatRequests.at(-1).mode==='live',choices.session.chatRequests.at(-1));
    check('composer: blocked question retained for retry',await choices.p.locator('#mcp-question').inputValue()===fixtures.blocked.question);
    await submit(choices,null,{error:'INTERNAL_ERROR',message:'Synthetic retryable failure'});
    check('composer: failed question retained for retry',await choices.p.locator('#mcp-question').inputValue()==='Synthetic review: failure');
    check('composer choices: only existing scope and engine choices',await choices.p.locator('[data-mcp-pipeline]').count()===2&&await choices.p.locator('[data-mcp-mode]').count()===2);
    await choices.c.close();
    for(const viewport of [{width:844,height:390},{width:390,height:700}]){
      const small=await context(browser,viewport.width,{viewport});await submit(small,fixtures.markdown);const ss=await capture(small.p,`compact-${viewport.width}x${viewport.height}`);
      check(`compact ${viewport.width}x${viewport.height}: no horizontal overflow`,!ss.horizontalOverflow);
      check(`compact ${viewport.width}x${viewport.height}: composer contained`,ss.composer.y>=0&&ss.composer.y+ss.composer.height<=viewport.height+1,ss.composer);
      const thread=await small.p.locator('#mcp-thread').boundingBox();check(`compact ${viewport.width}x${viewport.height}: evidence and composer do not overlap`,thread.y+thread.height<=ss.composer.y+1,{thread,composer:ss.composer});
      if(viewport.height<500){
        check(`compact ${viewport.width}x${viewport.height}: meaningful conversation pane`,thread.height>=120,thread);
        const flow=await small.p.locator('.app-shell,.sidebar-rail,.rail-items,.rail-footer,.app-main,.wrap,.mcp-page').evaluateAll(es=>es.map(e=>{const r=e.getBoundingClientRect(),c=getComputedStyle(e);return{class:e.className,height:r.height,minHeight:c.minHeight,overflow:c.overflow,bottom:r.bottom}}));
        check(`compact ${viewport.width}x${viewport.height}: document stays within viewport`,ss.documentHeight<=viewport.height+1,{documentHeight:ss.documentHeight,flow});
        const settings=small.p.locator('[data-rail-section="settings"]');const trigger=settings.locator('.rail-trigger');
        await small.p.keyboard.press('Tab');await trigger.focus();await trigger.press('ArrowDown');await small.p.waitForTimeout(100);
        check('navigation: ArrowDown opens and focuses first destination',await trigger.getAttribute('aria-expanded')==='true'&&await settings.locator('.rail-flyout-item').first().evaluate(e=>e===document.activeElement));
        const popup=await settings.locator('.rail-flyout').boundingBox();check('navigation: opened popup fits short viewport',popup.y>=0&&popup.y+popup.height<=viewport.height+1,popup);
        await small.p.keyboard.press('Escape');await small.p.waitForTimeout(80);
        check('navigation: Escape closes and restores trigger',await trigger.getAttribute('aria-expanded')==='false'&&await trigger.evaluate(e=>e===document.activeElement)&&await settings.locator('.rail-flyout').isHidden());
        const railLink=small.p.locator('.sidebar-rail a[href="/mcp"]');await railLink.focus();await small.p.waitForTimeout(180);
        check('navigation: ordinary keyboard link focus shows label',await railLink.locator('.rail-tooltip').evaluate(e=>{const c=getComputedStyle(e);return c.visibility==='visible'&&Number(c.opacity)>0;}));
      }
      await small.c.close();
    }
    const touch=await context(browser,390,{hasTouch:true,isMobile:true});await submit(touch,fixtures.executed);const target=await touch.p.getByRole('button',{name:'Inspect result row 1',exact:true}).boundingBox();check('touch inspection: accessible target stays at least44px',target.width>=44&&target.height>=44,target);await touch.c.close();
  }
  const reduced=await context(browser,390,{reducedMotion:'reduce'});await submit(reduced,fixtures.markdown);st=await capture(reduced.p,'reduced-motion-markdown-390');
  check('reduced motion: content and composer remain usable',st.summary.includes('two leading hosts')&&!st.horizontalOverflow&&await reduced.p.locator('#mcp-question').isEditable());await reduced.c.close();
}
function depthPayload(name='large technical response'){
  const query='search index=synthetic_depth\n'+Array.from({length:120},(_,i)=>`| eval synthetic_field_${String(i+1).padStart(3,'0')}="preserved-value-${i+1}"`).join('\n')+'\n| stats count by host';
  const rows=Array.from({length:257},(_,i)=>({host:`depth-host-${String(i+1).padStart(3,'0')}`,count:257-i,message:`Synthetic field ${i+1}: `+'long-field-value-'.repeat(70),detail:{source:'isolated-browser-fixture',ordinal:i+1,items:Array.from({length:12},(_,n)=>`nested-value-${n}`)}}));
  return payload(name,{summary:'The **synthetic depth review** found 257 returned records. The highest count belongs to `depth-host-001`. This answer stays connected to the evidence and its recorded search.\n\n- Inspect a result row for its complete field values.\n- Expand the recorded SPL and diagnostics when needed.',query_args:{query,earliest_time:'-24h',latest_time:'now',row_limit:300},generated_spl:query,selected_spl_details:[{query,execution_ms:1475,execution_status:'complete'}],sample_rows:rows.slice(0,25),result_rows:rows,rows_returned:257,total_rows:257,synthetic_diagnostics:Array.from({length:1100},(_,i)=>({record:i+1,message:`Complete diagnostic line ${i+1}`,scope:'synthetic-only'}))});
}
async function depthChecks(browser){
  const data=depthPayload();
  for(const viewport of [{width:1366,height:768},{width:1600,height:1000},{width:390,height:844}]){
    const s=await context(browser,viewport.width,{viewport});const p=s.p;
    await beginStream(s,data.question);
    await p.evaluate(data=>{for(let i=0;i<64;i++)window.__emitSyntheticEvent('stage',{node:`synthetic_depth_${i}`,phase:'enter',label:Array.from({length:24},(_,n)=>`Trace ${i+1} complete detail line ${n+1}`).join('\n'),request_id:'synthetic-depth-request'});window.__emitSyntheticEvent('complete',data,true);},data);
    await p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await p.waitForTimeout(100);
    let st=await capture(p,`depth-collapsed-${viewport.width}x${viewport.height}`);
    check(`depth ${viewport.width}: collapsed composer reachable`,st.composer.y>=0&&st.composer.y+st.composer.height<=viewport.height+1,st.composer);
    check(`depth ${viewport.width}: collapsed has no horizontal overflow`,!st.horizontalOverflow);
    await p.locator('#mcp-response-spl > summary').click();await p.locator('#mcp-response-spl').evaluate(e=>e.scrollIntoView({block:'start'}));
    await capture(p,`depth-expanded-spl-${viewport.width}x${viewport.height}`);
    await p.locator('#mcp-response-details > summary').click();await p.locator('.mcp-diagnostics > summary').click();await p.locator('#mcp-response-details').evaluate(e=>e.scrollIntoView({block:'start'}));
    await capture(p,`depth-expanded-diagnostics-${viewport.width}x${viewport.height}`);
    await p.locator('.mcp-diagnostics').evaluate(e=>e.scrollIntoView({block:'start'}));await capture(p,`depth-raw-json-${viewport.width}x${viewport.height}`);
    await p.locator('.mcp-planning').evaluate(e=>e.scrollIntoView({block:'start'}));await capture(p,`depth-stage-trace-${viewport.width}x${viewport.height}`);
    const viewers=await p.locator('#mcp-spl,#mcp-json,#mcp-stage-trace').evaluateAll(es=>es.map(e=>({id:e.id,height:e.getBoundingClientRect().height,clientHeight:e.clientHeight,scrollHeight:e.scrollHeight,overflowY:getComputedStyle(e).overflowY,lines:e.textContent.split('\n').length})));
    check(`depth ${viewport.width}: complete technical payload rendered`,viewers.every(v=>v.lines>100),viewers);
    if(strict){
      check(`depth ${viewport.width}: technical previews have bounded height`,viewers.every(v=>v.height<=Math.min(400,viewport.height*.5)+1&&v.scrollHeight>v.clientHeight),viewers);
      check(`depth ${viewport.width}: inline scroll is contained`,await p.locator('#mcp-spl,#mcp-json,#mcp-stage-trace').evaluateAll(es=>es.every(e=>getComputedStyle(e).overscrollBehaviorY==='contain')));
      const wrappers=await p.locator('.legion-technical-region').evaluateAll(es=>es.map(e=>({class:e.className,overflow:getComputedStyle(e).overflowY,scroll:e.scrollHeight>e.clientHeight+1})));
      check(`depth ${viewport.width}: technical wrappers add no nested vertical scroller`,wrappers.every(e=>!e.scroll||!['auto','scroll'].includes(e.overflow)),wrappers);
      await fullViewCheck(p,p.locator('#mcp-spl'),`SPL ${viewport.width}`,text=>text===data.generated_spl);
      await fullViewCheck(p,p.locator('#mcp-json'),`JSON ${viewport.width}`,text=>{const d=JSON.parse(text);return d.synthetic_diagnostics.length===1100&&d.result_rows.length===257&&d.generated_spl===data.generated_spl;});
      const expectedTrace=Array.from({length:64},(_,i)=>Array.from({length:24},(_,n)=>`Trace ${i+1} complete detail line ${n+1}`).join('\n')+' · enter').join('\n');
      await fullViewCheck(p,p.locator('#mcp-stage-trace'),`trace ${viewport.width}`,text=>text===expectedTrace);
      const code=p.locator('#mcp-spl');await code.scrollIntoViewIfNeeded();await code.focus();await code.evaluate(e=>e.scrollTop=0);const threadTop=await p.locator('#mcp-thread').evaluate(e=>e.scrollTop);await code.press('PageDown');await p.waitForTimeout(120);
      check(`depth ${viewport.width}: keyboard scroll targets technical preview`,await code.evaluate(e=>e.scrollTop>0)&&await p.locator('#mcp-thread').evaluate(e=>e.scrollTop)===threadTop);
      await code.evaluate(e=>e.scrollTop=e.scrollHeight);const box=await code.boundingBox(),wheelThread=await p.locator('#mcp-thread').evaluate(e=>e.scrollTop);await p.mouse.move(box.x+box.width/2,box.y+Math.min(box.height/2,100));await p.mouse.wheel(0,280);await p.waitForTimeout(120);
      check(`depth ${viewport.width}: pointer scroll stops at preview boundary`,Math.abs(await p.locator('#mcp-thread').evaluate(e=>e.scrollTop)-wheelThread)<=1);
      if(viewport.width===1366){
        await code.evaluate(e=>e.scrollTop=(e.scrollHeight-e.clientHeight)/2);await p.mouse.move(box.x+box.width-5,box.y+box.height/2);await p.waitForTimeout(180);await capture(p,'depth-scrollbar-hover-1366x768');
        const crop=`${phase}-depth-scrollbar-crop-1366.png`;await code.screenshot({path:path.join(out,crop)});captures.push(crop);
      }
    }
    await p.getByRole('button',{name:'Inspect result row 1',exact:true}).click();
    await p.locator('.mcp-row-inspector').evaluate(e=>e.scrollIntoView({block:'start'}));
    await capture(p,`depth-inspect-long-row-${viewport.width}x${viewport.height}`);
    if(strict)await fullViewCheck(p,p.locator('.mcp-row-inspector pre'),`row ${viewport.width}`,text=>JSON.stringify(JSON.parse(text))===JSON.stringify(data.result_rows[0]));
    await p.getByRole('button',{name:'View all returned rows',exact:true}).click();await p.locator('#mcp-results').scrollIntoViewIfNeeded();
    st=await capture(p,`depth-expanded-results-${viewport.width}x${viewport.height}`);
    check(`depth ${viewport.width}: large rows preserve bounded pagination`,await p.locator('#mcp-current-response tbody tr').count()===25);
    check(`depth ${viewport.width}: large rows have no horizontal overflow`,!st.horizontalOverflow);
    if(strict){
      const surfaces=await p.locator('body,.mcp-response,.mcp-user-bubble,.mcp-composer-bottom,#mcp-spl').evaluateAll(es=>es.map(e=>({class:e.className,id:e.id,background:getComputedStyle(e).backgroundColor+' '+getComputedStyle(e).backgroundImage,border:getComputedStyle(e).borderColor,shadow:getComputedStyle(e).boxShadow})));
      const card=surfaces.find(s=>s.class.includes('mcp-response')&&!s.class.includes('mcp-user')),technical=surfaces.find(s=>s.id==='mcp-spl'),body=surfaces.find(s=>s.class.includes('legion-console'));
      check(`depth ${viewport.width}: response and technical surfaces remain distinct`,!!card&&!!technical&&card.background!==technical.background&&(!body||body.background!==card.background),surfaces);
      check(`depth ${viewport.width}: expanded composer stays in viewport`,st.composer.y>=0&&st.composer.y+st.composer.height<=viewport.height+1,st.composer);
    }
    await s.c.close();
  }
  if(strict)await depthAdditionalChecks(browser,data);
}
async function fullViewCheck(p,source,name,validate){
  const region=source.locator('xpath=ancestor::*[contains(concat(" ",normalize-space(@class)," ")," legion-technical-region ")][1]');
  const opener=region.locator('[data-technical-action="open"]');await opener.focus();const originalScroll=await p.locator('#mcp-thread').evaluate(e=>e.scrollTop);await opener.press('Enter');
  const dialog=p.locator('#legion-technical-dialog'),content=p.locator('#legion-technical-content');await p.waitForFunction(()=>document.getElementById('legion-technical-dialog')?.open);
  check(`full view ${name}: complete own payload`,validate(await content.textContent()));
  check(`full view ${name}: initial focus inside dialog`,await dialog.evaluate(e=>e.contains(document.activeElement)));
  check(`full view ${name}: dialog has a visible accessible title`,await dialog.getAttribute('aria-labelledby')==='legion-technical-title'&&!!(await p.locator('#legion-technical-title').innerText()).trim());
  const dims=await dialog.evaluate(e=>{const r=e.getBoundingClientRect();return{x:r.x,y:r.y,width:r.width,height:r.height,viewportWidth:innerWidth,viewportHeight:innerHeight}});
  check(`full view ${name}: dialog fits viewport`,dims.x>=0&&dims.y>=0&&dims.x+dims.width<=dims.viewportWidth+1&&dims.y+dims.height<=dims.viewportHeight+1,dims);
  const metrics=await content.evaluate(e=>({height:e.clientHeight,scroll:e.scrollHeight,overflow:getComputedStyle(e).overflowY,chain:[...function*(n){for(;n&&n!==document.body;n=n.parentElement)yield n;}(e.parentElement)].filter(n=>['auto','scroll'].includes(getComputedStyle(n).overflowY)&&n.scrollHeight>n.clientHeight+1).map(n=>n.id||n.className)}));
  check(`full view ${name}: content owns dialog scroll`,['auto','scroll'].includes(metrics.overflow)&&metrics.chain.length===0,metrics);
  await dialog.locator('[data-technical-action="copy"]').click();check(`full view ${name}: copy preserves complete content`,validate(await p.evaluate(()=>window.__syntheticClipboard)));
  const wrap=dialog.locator('[data-technical-action="wrap"]');const initial=await wrap.getAttribute('aria-pressed');await wrap.click();check(`full view ${name}: wrapping has accessible toggle state`,await wrap.getAttribute('aria-pressed')!==initial);await wrap.click();
  await wrap.focus();await p.keyboard.press('Tab');check(`full view ${name}: Tab remains inside native modal`,await dialog.evaluate(e=>e.contains(document.activeElement)));
  if(name.startsWith('JSON'))await capture(p,`depth-full-json-${name.split(' ').at(-1)}`);
  await p.keyboard.press('Escape');await p.waitForFunction(()=>!document.getElementById('legion-technical-dialog').open);
  check(`full view ${name}: Escape restores invoker`,await opener.evaluate(e=>e===document.activeElement));
  check(`full view ${name}: closing preserves conversation scroll`,Math.abs(await p.locator('#mcp-thread').evaluate(e=>e.scrollTop)-originalScroll)<=1);
  if(name==='SPL 1366'){await opener.click();await p.locator('#legion-technical-close').click();check('full view: Close button restores invoker',!await dialog.evaluate(e=>e.open)&&await opener.evaluate(e=>e===document.activeElement));}
}
async function depthAdditionalChecks(browser,data){
  const s=await context(browser,1366,{viewport:{width:1366,height:768}}),p=s.p;
  await submit(s,data);await p.locator('#mcp-response-spl > summary').click();await p.waitForTimeout(220);
  const splOpen=p.locator('#mcp-response-spl > summary');const openStyle=await splOpen.evaluate(e=>({before:getComputedStyle(e,'::before').transform,after:getComputedStyle(e,'::after').transform,marker:getComputedStyle(e,'::marker').content}));
  await splOpen.focus();await splOpen.press('Enter');await p.waitForTimeout(220);const closedStyle=await splOpen.evaluate(e=>({before:getComputedStyle(e,'::before').transform,after:getComputedStyle(e,'::after').transform,marker:getComputedStyle(e,'::marker').content}));
  check('disclosures: keyboard toggles native open state',!await p.locator('#mcp-response-spl').evaluate(e=>e.open));
  check('disclosures: chevron shows open and closed states',JSON.stringify(openStyle)!==JSON.stringify(closedStyle),{openStyle,closedStyle});
  await submit(s,payload('second depth turn',{summary:'The second depth response owns a different short query.',generated_spl:'search index=synthetic_depth_second | stats count',query_args:{query:'search index=synthetic_depth_second | stats count'},sample_rows:[{host:'second-only',count:7}],result_rows:[{host:'second-only',count:7}],rows_returned:1,total_rows:1}));
  const archived=p.locator('#mcp-response-history .mcp-response').first();await archived.locator('[data-mcp-id="mcp-response-spl"] > summary').click();
  await fullViewCheck(p,archived.locator('[data-mcp-id="mcp-spl"]'),'archived SPL',text=>text===data.generated_spl);
  await archived.locator('[data-mcp-id="mcp-response-details"] > summary').click();await archived.locator('.mcp-diagnostics > summary').click();
  await fullViewCheck(p,archived.locator('[data-mcp-id="mcp-json"]'),'archived JSON',text=>{const d=JSON.parse(text);return d.question===data.question&&d.synthetic_diagnostics.length===1100&&d.result_rows[0].host==='depth-host-001';});
  const de=p.waitForEvent('download');await archived.locator('[data-response-action="export"]').click();const download=await de;const csv=fs.readFileSync(await download.path(),'utf8');check('depth archived export: all257 original records preserved',csv.includes('depth-host-257')&&!csv.includes('second-only'));
  await capture(p,'depth-multiple-turns-1366x768');await s.c.close();
  const active=await context(browser);await beginStream(active,'Synthetic technical view during work');await emitStream(active,'stage',{node:'planner',phase:'enter',label:'Planning',request_id:'synthetic-stage-request'});
  await active.p.locator('#mcp-response-details > summary').click();const traceRegion=active.p.locator('.legion-technical-region').filter({has:active.p.locator('#mcp-stage-trace')}),trigger=traceRegion.locator('[data-technical-action="open"]');await trigger.click();await active.p.keyboard.press('Escape');await active.p.waitForTimeout(100);
  check('active viewer: Escape closes without cancelling investigation',!await active.p.locator('#legion-technical-dialog').evaluate(e=>e.open)&&(active.session.cancelRequests||[]).length===0&&await active.p.locator('#mcp-send').isDisabled()&&await trigger.evaluate(e=>e===document.activeElement),active.session.cancelRequests||[]);
  await emitStream(active,'complete',fixtures.executed,true);await active.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await active.c.close();
  for(const viewport of [{width:683,height:384},{width:390,height:700}]){
    const small=await context(browser,viewport.width,{viewport});await submit(small,data);await small.p.locator('#mcp-response-spl > summary').click();const st=await capture(small.p,`depth-zoom-${viewport.width}x${viewport.height}`),thread=await small.p.locator('#mcp-thread').boundingBox();
    check(`depth compact ${viewport.width}x${viewport.height}: composer within viewport`,st.composer.y>=0&&st.composer.y+st.composer.height<=viewport.height+1,st.composer);
    check(`depth compact ${viewport.width}x${viewport.height}: no document overflow`,!st.horizontalOverflow&&st.documentHeight<=viewport.height+1,{documentHeight:st.documentHeight,viewportHeight:viewport.height});
    check(`depth compact ${viewport.width}x${viewport.height}: meaningful conversation pane`,thread.height>=120&&thread.y+thread.height<=st.composer.y+1,thread);
    await capture(small.p,`depth-compact-${viewport.width}x${viewport.height}`);await fullViewCheck(small.p,small.p.locator('#mcp-spl'),`compact SPL ${viewport.width}`,text=>text===data.generated_spl);await small.c.close();
  }
  const fenced=await context(browser);await submit(fenced,payload('large answer code block',{summary:'The recorded example remains fully available.\n\n```spl\n'+data.generated_spl+'\n```'}));const code=fenced.p.locator('.mcp-markdown pre');check('Markdown technical preview: bounded full code retained',await code.evaluate(e=>e.clientHeight<=400&&e.scrollHeight>e.clientHeight)&&await code.textContent()===data.generated_spl);await fullViewCheck(fenced.p,code,'Markdown code',text=>text===data.generated_spl);await fenced.c.close();
  for(const options of [{reducedMotion:'reduce'},{forcedColors:'active'}]){
    const mode=options.forcedColors?'forced-colors':'reduced-motion',emulated=await context(browser,390,options);await submit(emulated,data);await emulated.p.locator('#mcp-response-spl > summary').click();await fullViewCheck(emulated.p,emulated.p.locator('#mcp-spl'),mode+' SPL',text=>text===data.generated_spl);const st=await capture(emulated.p,`depth-${mode}-390`);
    check(`${mode}: composer and full content remain usable`,!st.horizontalOverflow&&await emulated.p.locator('#mcp-question').isEditable());
    check(`${mode}: requested media setting is active`,await emulated.p.evaluate(mode=>matchMedia(mode==='forced-colors'?'(forced-colors: active)':'(prefers-reduced-motion: reduce)').matches,mode));
    const style=await emulated.p.locator('#mcp-spl').evaluate(e=>({color:getComputedStyle(e).scrollbarColor,width:getComputedStyle(e).scrollbarWidth,webkitWidth:getComputedStyle(e,'::-webkit-scrollbar').width,track:getComputedStyle(e,'::-webkit-scrollbar-track').backgroundColor,thumb:getComputedStyle(e,'::-webkit-scrollbar-thumb').backgroundColor}));
    if(options.forcedColors)check('forced colors: scrollbar colors return to user-agent defaults',style.color==='auto'&&style.width==='auto',style);
    else check('theme: shared scrollbar keeps bounded width and muted colors',style.width!=='thin'&&style.webkitWidth==='11px'&&style.track!==style.thumb,style);
    await emulated.c.close();
  }
  const fallback=await context(browser),fp=fallback.p;await submit(fallback,data);await fp.locator('#mcp-response-spl > summary').click();await fp.locator('#mcp-spl').locator('xpath=..').locator('[data-technical-action="open"]').click();
  await fp.evaluate(()=>{Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true});window.__legacyCopied='';document.execCommand=action=>{if(action==='copy'){window.__legacyCopied=document.activeElement.value;return true;}return false;};});
  const copy=fp.locator('#legion-technical-dialog [data-technical-action="copy"]');await copy.focus();const scroll=await fp.locator('#legion-technical-content').evaluate(e=>{e.scrollTop=75;return e.scrollTop;});await copy.click();await fp.waitForTimeout(50);
  check('HTTP copy fallback: complete content copied without Clipboard API',await fp.evaluate(()=>window.__legacyCopied)===data.generated_spl);
  check('HTTP copy fallback: focus and scroll restored without residual input',await copy.evaluate(e=>e===document.activeElement)&&await fp.locator('#legion-technical-content').evaluate(e=>e.scrollTop)===scroll&&await fp.locator('#legion-technical-dialog textarea').count()===0);
  await fp.evaluate(()=>document.execCommand=()=>false);await copy.click();await fp.waitForTimeout(50);check('HTTP copy fallback: failure remains accessible',/Copy unavailable/i.test(await fp.locator('.legion-technical-viewer-status').innerText()));await fp.keyboard.press('Escape');
  await fp.evaluate(()=>{dispatchEvent(new PageTransitionEvent('pagehide',{persisted:true}));dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}));});await submit(fallback,payload('after restored page',{summary:'A newly rendered code block stays available after page restoration.\n\n```spl\nsearch index=synthetic_after_restore\n```'}));
  check('page restoration: newly inserted sources receive exactly one viewer toolbar',await fp.locator('.mcp-markdown .legion-technical-region').count()===1&&await fp.locator('.mcp-markdown [data-technical-action="open"]').count()===1);
  await fp.evaluate(()=>{window.__copyCount=0;Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.__syntheticClipboard=text;window.__copyCount++;}},configurable:true});});await fullViewCheck(fp,fp.locator('.mcp-markdown pre'),'restored code',text=>text==='search index=synthetic_after_restore');check('page restoration: delegated copy runs once',await fp.evaluate(()=>window.__copyCount)===1);await fallback.c.close();
}
async function auroraChecks(browser){
  for(const viewport of [{width:1600,height:1000},{width:1366,height:768},...(strict?[{width:1280,height:768}]:[]),{width:390,height:844},{width:844,height:390}]){
    const s=await context(browser,viewport.width,{viewport}),p=s.p;let st=await capture(p,`aurora-empty-${viewport.width}x${viewport.height}`);
    check(`Aurora empty ${viewport.width}: composer and oneorb remain available`,st.visibleOrbs.length===1&&st.visibleOrbs[0].inRail&&st.composer.y+st.composer.height<=viewport.height+1,{orbs:st.visibleOrbs,composer:st.composer});
    await submit(s,fixtures.executed);await p.locator('#mcp-thread').evaluate(e=>e.scrollTop=0);st=await capture(p,`aurora-completed-${viewport.width}x${viewport.height}`);
    check(`Aurora completed ${viewport.width}: no horizontal overflow`,!st.horizontalOverflow);check(`Aurora completed ${viewport.width}: composer stays in viewport`,st.composer.y>=0&&st.composer.y+st.composer.height<=viewport.height+1,st.composer);
    if(strict&&viewport.width===1366)await auroraPresentationChecks(p);
    await p.locator('#runtime-rail-toggle').focus();await p.keyboard.press('Enter');await p.waitForTimeout(220);await p.locator('#mcp-thread').evaluate(e=>e.scrollTop=0);st=await capture(p,`aurora-runtime-open-${viewport.width}x${viewport.height}`);
    if(viewport.width>=1280){check(`Aurora runtime ${viewport.width}: real panel expands accessibly`,await p.locator('#runtime-rail-toggle').getAttribute('aria-expanded')==='true'&&await p.locator('#runtime-rail-panel').isVisible());await p.locator('#runtime-rail-collapse').focus();await p.keyboard.press('Enter');await p.waitForTimeout(160);check(`Aurora runtime ${viewport.width}: real panel closes`,await p.locator('#runtime-rail-toggle').getAttribute('aria-expanded')==='false');}
    else {check(`Aurora runtime ${viewport.width}: existing narrow collapsed policy preserved`,await p.locator('#runtime-rail-toggle').getAttribute('aria-expanded')==='false'&&await p.locator('#runtime-rail-panel').isHidden());if(strict)check(`Aurora runtime ${viewport.width}: narrow reason is accessible`,await p.locator('#runtime-rail-toggle').getAttribute('aria-disabled')==='true'&&/wider|1280|available/i.test(await p.locator('#runtime-rail-toggle').getAttribute('aria-label')));}
    check(`Aurora runtime ${viewport.width}: no document overflow`,!st.horizontalOverflow&&st.documentHeight<=viewport.height+1,{width:st.scrollWidth,height:st.documentHeight});
    await p.locator('#mcp-response-spl > summary').click();await p.locator('#mcp-thread').evaluate(e=>e.scrollTop=0);await p.locator('#mcp-spl').evaluate(e=>{const thread=document.getElementById('mcp-thread'),bottom=e.getBoundingClientRect().bottom,view=thread.getBoundingClientRect();thread.scrollTop+=Math.max(0,bottom-view.bottom+8);});await capture(p,`aurora-expanded-spl-${viewport.width}x${viewport.height}`);
    const threadGeometry=await p.locator('#mcp-thread').evaluate(root=>{const r=root.getBoundingClientRect(),measure=e=>{const c=getComputedStyle(e),q=e.getBoundingClientRect();return{tag:e.tagName,id:e.id,class:e.className,width:q.width,left:q.left,right:q.right,clientWidth:e.clientWidth,scrollWidth:e.scrollWidth,display:c.display,minWidth:c.minWidth,maxWidth:c.maxWidth,overflowX:c.overflowX,whiteSpace:c.whiteSpace,padding:c.padding,boxSizing:c.boxSizing};};const detail={clientWidth:root.clientWidth,scrollWidth:root.scrollWidth,offenders:[...root.querySelectorAll('*')].filter(e=>{const q=e.getBoundingClientRect();return q.width&&q.height&&(q.right>r.right+1||e.scrollWidth>e.clientWidth+1);}).map(measure).slice(0,35)};if(root.scrollWidth>root.clientWidth+1){detail.containment=[];for(const selector of ['.legion-technical-region','#mcp-spl','.mcp-spl-section','#mcp-spl-shell','.mcp-response-results','.mcp-response']){const nodes=[...root.querySelectorAll(selector)],prior=nodes.map(e=>e.style.contain);for(const e of nodes)e.style.contain='inline-size';detail.containment.push({selector,scrollWidth:root.scrollWidth,clientWidth:root.clientWidth});nodes.forEach((e,i)=>e.style.contain=prior[i]);}}return detail;});
    check(`Aurora expanded ${viewport.width}: conversation has no competinghorizontal scroller`,threadGeometry.scrollWidth<=threadGeometry.clientWidth+1,threadGeometry);
    if(viewport.width===1366){await submit(s,fixtures.blocked);await capture(p,'aurora-blocked-1366x768');await submit(s,null,{error:'INTERNAL_ERROR',message:'Synthetic Aurora connection failure. Check the required settings before retrying.'});await capture(p,'aurora-failed-1366x768');await beginStream(s,'Synthetic Aurora active question');await emitStream(s,'stage',{node:'planner',phase:'enter',label:'Synthetic planner update',request_id:'synthetic-stage-request'});await capture(p,'aurora-running-1366x768');await emitStream(s,'complete',fixtures.executed,true);await p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);}
    await s.c.close();
  }
  if(strict)await auroraLinkChecks(browser);
}
async function auroraPresentationChecks(p){
  const presentation=await p.evaluate(()=>{const c=getComputedStyle(document.body),token=n=>c.getPropertyValue('--legion-'+n).trim(),colors=Object.fromEntries(['canvas','surface','elevated','question','answer','results','code','text','secondary','muted','cyan','violet','field-border','scroll-track','scroll-thumb'].map(n=>[n,token(n)]));return{colors,question:getComputedStyle(document.querySelector('.mcp-question-header')).backgroundImage,answer:getComputedStyle(document.querySelector('.mcp-response')).backgroundImage,evidence:getComputedStyle(document.querySelector('.mcp-evidence-section')).backgroundColor,heading:document.querySelector('.mcp-results-table .mcp-inspect-column .mcp-sr-only')?.textContent,numeric:[...document.querySelectorAll('td.mcp-numeric')].map(e=>({align:getComputedStyle(e).textAlign,color:getComputedStyle(e).color})),codeLabel:document.querySelector('#mcp-spl-shell [data-technical-action="open"]')?.textContent};});
  check('Aurora presentation: question answer evidence and code surfaces remain distinct',new Set(['question','answer','results','code'].map(n=>presentation.colors[n])).size===4,presentation);
  check('Aurora evidence: accessible inspection heading and aligned cyan numeric cells',presentation.heading==='Inspect result'&&presentation.numeric.length>0&&presentation.numeric.every(e=>e.align==='right'&&e.color==='rgb(85, 222, 250)'),presentation.numeric);
  check('Aurora technical viewer: code action has concise accurate label',presentation.codeLabel?.trim()==='Expand code',presentation.codeLabel);
  const luminance=hex=>{const rgb=hex.match(/[a-f\d]{2}/gi).map(v=>parseInt(v,16)/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4);return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2];},contrast=(a,b)=>{const x=luminance(a),y=luminance(b);return(Math.max(x,y)+.05)/(Math.min(x,y)+.05);};
  const pairs=[['answer text','text','answer',4.5],['secondary evidence','secondary','results',4.5],['muted code','muted','code',4.5],['violet question','violet','question',4.5],['cyan primary action','#071727','cyan',4.5],['input border','field-border','code',3],['scrollbar thumb','scroll-thumb','scroll-track',3]];
  for(const [name,fg,bg,minimum] of pairs){const ratio=contrast(presentation.colors[fg]||fg,presentation.colors[bg]);check(`Aurora contrast: ${name}`,ratio>=minimum,{foreground:presentation.colors[fg]||fg,background:presentation.colors[bg],ratio:Number(ratio.toFixed(2)),minimum});}
}
async function auroraLinkChecks(browser){
  const s=await context(browser,1366,{viewport:{width:1366,height:768}}),p=s.p;
  const query='search index=synthetic_aurora value="a&b + 100% # 日本語" | eval literal="$foo$" | stats count by host';
  const base='https://configured-splunk.invalid:8443/fr-CA/app/security/search';
  const first=payload('Aurora configured external handoff',{generated_spl:query,query_args:{query,earliest_time:'-24h',latest_time:'now'},selected_spl_details:[{query,execution_status:'complete'}],splunk_search_url_base:base});
  await submit(s,first);const action=p.locator('#mcp-spl-link');const href=await action.getAttribute('href'),u=new URL(href);
  check('Aurora SPL action: visible outside collapsed disclosure',await action.isVisible()&&!await p.locator('#mcp-response-spl').evaluate(e=>e.open)&&await action.evaluate(e=>!e.closest('details')));
  check('Aurora SPL action: exact specialcharacters/configuredhost/path/time preserved',u.origin==='https://configured-splunk.invalid:8443'&&u.pathname==='/fr-CA/app/security/search'&&u.searchParams.get('q')===query&&u.searchParams.get('earliest')==='-24h'&&u.searchParams.get('latest')==='now',{href});
  check('Aurora SPL action: external semantics are explicit',await action.getAttribute('target')==='_blank'&&/noopener/.test(await action.getAttribute('rel'))&&/Open in Splunk/.test(await action.innerText()));
  await action.scrollIntoViewIfNeeded();await capture(p,'aurora-configured-action-1366x768');
  const popupEvent=p.waitForEvent('popup');await action.focus();await action.press('Enter');const popup=await popupEvent;await popup.waitForLoadState('domcontentloaded');check('Aurora SPL action: navigation intercepted without executingsearch',(await popup.title()).includes('Intercepted synthetic Splunk')&&s.session.externalNavigations.length===1);await popup.close();
  const secondQuery='search index=synthetic_second_aurora | stats count';await submit(s,payload('second Aurora handoff',{generated_spl:secondQuery,query_args:{query:secondQuery,earliest_time:'2026-10-12T14:00:00Z',latest_time:'2026-10-12T15:00:00Z'},selected_spl_details:[{query:secondQuery,execution_status:'complete'}],splunk_search_url_base:'http://second-splunk.invalid:8000/en-US/app/search/search'}));
  const prior=p.locator('#mcp-response-history .mcp-response').first().locator('[data-mcp-id="mcp-spl-link"]'),pu=new URL(await prior.getAttribute('href'));check('Aurora archived action: firstturn owns exactSPL/host/time',pu.searchParams.get('q')===query&&pu.origin===u.origin&&pu.searchParams.get('earliest')==='-24h');const cu=new URL(await p.locator('#mcp-spl-link').getAttribute('href'));check('Aurora current action: secondturn owns newSPL/host/time',cu.searchParams.get('q')===secondQuery&&cu.origin==='http://second-splunk.invalid:8000'&&cu.searchParams.get('earliest')==='2026-10-12T14:00:00Z');
  for(const [name,baseURL] of [['missing',''],['javascript','javascript:alert(1)'],['credentials','https://user:synthetic-secret@configured-splunk.invalid/en-US/app/search/search'],['querystring','https://configured-splunk.invalid/en-US/app/search/search?token=synthetic'],['fragment','https://configured-splunk.invalid/en-US/app/search/search#token'],['management','https://configured-splunk.invalid:8089/en-US/app/search/search']]){await submit(s,payload(`Aurora unavailable ${name}`,{splunk_search_url_base:baseURL}));check(`Aurora unavailable ${name}: no live href and required reason`,!await p.locator('#mcp-spl-link').getAttribute('href')&&await p.locator('#mcp-spl-link-note').isVisible()&&!!(await p.locator('#mcp-spl-link-note').innerText()).trim());if(name==='missing'){await p.locator('#mcp-spl-link-note').evaluate(e=>{const thread=document.getElementById('mcp-thread');thread.scrollTop+=Math.max(0,e.getBoundingClientRect().bottom-thread.getBoundingClientRect().bottom+8);});await capture(p,'aurora-unavailable-action-1366x768');}}
  const recorded=fixtures.executed.generated_spl;
  for(const [name,patch,expected] of [
    ['associated absolute evidence',{evidence:{query_or_args:{query:recorded},time_window:{earliest_time:'1791820800',latest_time:'1791824400'}}},['1791820800','1791824400']],
    ['unrelated evidence ignored',{evidence:{query_or_args:{query:'search index=another_synthetic_query'},time_window:{earliest_time:'1791820800',latest_time:'1791824400'}}},['-24h','now']],
    ['interpretation cannot override dispatched window',{time_interpretation:{earliest_time:'1791820800',latest_time:'1791824400'}},['-24h','now']],
    ['selected absolute pair',{query_args:{query:recorded,earliest_time:'-24h',latest_time:'now'},final_adjudication:{selected_args:{query:recorded,earliest_time:'2026-10-12T14:00:00Z',latest_time:'2026-10-12T15:00:00Z'}}},['2026-10-12T14:00:00Z','2026-10-12T15:00:00Z']]
  ]){await submit(s,payload(`Aurora bounds ${name}`,patch));const u=new URL(await p.locator('#mcp-spl-link').getAttribute('href'));check(`Aurora bounds: ${name}`,u.searchParams.get('earliest')===expected[0]&&u.searchParams.get('latest')===expected[1],{earliest:u.searchParams.get('earliest'),latest:u.searchParams.get('latest')});}
  await submit(s,payload('Aurora incomplete recorded bounds',{query_args:{query:recorded,earliest_time:'-24h'},time_interpretation:{earliest_time:'1791820800',latest_time:'1791824400'}}));check('Aurora bounds: absent complete pair disables handoff without invented defaults',!await p.locator('#mcp-spl-link').getAttribute('href')&&/time bounds.*unavailable/i.test(await p.locator('#mcp-spl-link-note').innerText()));
  await submit(s,fixtures.partial);check('Aurora partial: confirmed executed search keeps recorded handoff',await p.locator('#mcp-spl-link').isVisible());
  for(const [name,data] of [['forbidden',fixtures.nativeSafetyBlock],['proposed',fixtures.proposed],['rejected',fixtures.rejected],['failed execution',payload('Aurora execution error',{execution_status:'error',outcome:{code:'error',label:'Failed',success:false}})],['metadata',payload('Aurora metadata',{selected_tool:'splunk_list_indexes'})]]){await submit(s,data);check(`Aurora ${name}: external handoff stays absent`,!await p.locator('#mcp-spl-link').isVisible()&&!await p.locator('#mcp-spl-link').getAttribute('href'));}
  await beginStream(s,'Synthetic Aurora new pending turn');check('Aurora new pending turn: prior handoff is not borrowed',!await p.locator('#mcp-spl-link').isVisible()&&!await p.locator('#mcp-spl-link').getAttribute('href'));await emitStream(s,'complete',fixtures.executed,true);await p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await s.c.close();
}
async function askModelChecks(browser, width) {
  const viewport = width === 320 ? {viewport:{width,height:568}} : {};
  const {p,c,session} = await context(browser,width,viewport);
  const input = p.locator('#mcp-question'), send = p.locator('#mcp-send'), ask = p.locator('#mcp-ask-mode');
  const result = {id:'eligible',question:'Three Windows event types',fields:['provider','event_id','events'],
    rows:[{provider:'Example A',event_id:1,events:12},{provider:'<b>Example B</b>',event_id:1,events:8}],limit_note:'Sharing 2 of 3 available rows.'};
  const assess = (name,pass) => check('Ask Model '+width+': '+name,pass);
  assess('Search default',await p.locator('#mcp-search-mode').getAttribute('aria-pressed')==='true' && (await send.innerText()).includes('Search Splunk'));
  assess('mode switch fits in the initial viewport',await ask.evaluate(button => {
    const rect = button.getBoundingClientRect();
    return rect.left >= 0 && rect.right <= innerWidth + 1 && rect.top >= 0 && rect.bottom <= innerHeight + 1;
  }));
  await input.fill('A draft, still being edited.');
  await ask.focus();
  assess('keyboard help',await p.locator('#mcp-ask-tip').isVisible());
  await ask.press('Escape');
  assess('dismissible help',await p.locator('#mcp-ask-tip').isHidden());
  await ask.click();
  assess('preserves draft',await input.inputValue()==='A draft, still being edited.');
  assess('secondary submit',await send.innerText()==='Ask Model');
  assess('search controls hidden',await p.locator('[data-mcp-pipeline="assisted"]').isHidden());
  await input.fill('Independent question');
  await send.click();
  const turns = p.locator('.mcp-model-response');
  await turns.last().getByText('Ask Model · test-model').waitFor();
  assess('independent payload',Object.keys(session.modelRequests[0]).sort().join() === 'chat_id,message');
  await turns.last().getByRole('button',{name:'Review in Search Splunk'}).click();
  assess('review without submission',await input.inputValue()==='Independent question' && !session.chatRequests?.length);
  await submit({p,session},fixtures.executed);
  session.eligible=[result];
  await ask.click();
  const attach = p.locator('#mcp-pick-result');
  await attach.click();
  const dialog = p.locator('#mcp-attach-dialog');
  assess('escaped second row',await dialog.locator('tbody tr').nth(1).innerText().then(t=>t.includes('<b>Example B</b>')));
  assess('visible preview limit',await dialog.getByText(result.limit_note).isVisible());
  await p.locator('#mcp-confirm-attachment').click();
  await input.fill('What does the second row mean?');
  await send.click();
  await turns.last().getByText('Ask Model · test-model').waitFor();
  assess('explicit attachment only',session.modelRequests.at(-1).attachment_id===result.id);
  assess('visible submitted attachment',await turns.last().locator('details summary').isVisible());
  await input.fill('What is a percentile?');
  await send.click();
  await turns.last().getByText('Ask Model · test-model').waitFor();
  assess('attachment is one-turn',!('attachment_id' in session.modelRequests.at(-1)));
  await attach.click();
  await p.locator('#mcp-confirm-attachment').click();
  await p.locator('#mcp-remove-attachment').click();
  await input.fill('Without the attachment');
  await send.click();
  await turns.last().getByText('Ask Model · test-model').waitFor();
  assess('removed clears payload',!('attachment_id' in session.modelRequests.at(-1)) && session.chatRequests.length===1);
  session.offline=true;
  await input.fill('Test unavailable model');
  await send.click();
  await turns.last().locator('[role=status]').getByText(/test-model.*Model unavailable/).waitFor();
  assess('offline keeps draft',await input.inputValue()==='Test unavailable model');
  assess('fits viewport',await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  await p.locator('#mcp-clear-chat').click();
  assess('clear resets mode and all turns',await p.locator('#mcp-search-mode').getAttribute('aria-pressed')==='true' && !await turns.count());
  await c.close();
}

(async()=>{
  // Playwright's headless default hides native bars, defeating visual checks.
  const browser=await chromium.launch({headless:true,executablePath:process.env.LEGION_BROWSER||'/opt/google/chrome/chrome',ignoreDefaultArgs:['--hide-scrollbars'],args:['--no-sandbox']});
  if (askModelOnly) { for(const width of [1440, 390, 320]) await askModelChecks(browser,width); }
  if (!askModelOnly && (strict || chatActionsOnly) && !depthOnly && !auroraOnly) {
    if (strict) {
      await multivalueChecks(browser);
      await chatActionChecks(browser);
    }
    for (const width of [1440,390]) await clarificationActionChecks(browser, width);
  }
  if(!askModelOnly&&!depthOnly&&!auroraOnly&&!chatActionsOnly){
  for(const width of [1600,390]) {
    const s=await context(browser,width);
    let st=await capture(s.p,`empty-${width}`);
    check(`empty ${width}: no horizontal overflow`,!st.horizontalOverflow, {scrollWidth:st.scrollWidth,viewport:st.viewport});
    if(strict)check(`empty ${width}: exactly one visible rail orb`,st.visibleOrbs.length===1&&st.visibleOrbs[0].inRail&&st.standaloneOrbImages.length===0,{animated:st.visibleOrbs,extraImages:st.standaloneOrbImages});
    await s.p.focus('#mcp-question'); await s.p.keyboard.press('Tab');
    check(`empty ${width}: composer keyboard focus advances`,(await state(s.p)).focus!=='mcp-question');
    await submit(s,fixtures.executed);
    st=await capture(s.p,`executed-${width}`);
    check(`executed ${width}: synthetic answer retained`,st.summary?.includes('eight hosts'));
    check(`executed ${width}: no horizontal overflow`,!st.horizontalOverflow,{scrollWidth:st.scrollWidth,viewport:st.viewport});
    if(strict){check(`executed ${width}: supporting results visible`,st.tableRows.some(n=>n>0&&n<=5),st.tableRows);check(`executed ${width}: SPL execution label present`,st.body.includes('Executed SPL'));check(`executed ${width}: composer stays visible`,st.composer.y>=0&&st.composer.y+st.composer.height<=st.viewportHeight+1,st.composer);}
    if(width===390){
      await submit(s,fixtures.large);
      st=await capture(s.p,'large-390');
      check('large 390: no horizontal overflow',!st.horizontalOverflow,{scrollWidth:st.scrollWidth,viewport:st.viewport});
      await s.p.locator('#mcp-question').scrollIntoViewIfNeeded();
      const composerState=await state(s.p);
      check('large 390: composer reachable',composerState.question.y>=0&&composerState.question.y<844,composerState.question);
      await submit(s,fixtures.clarification);await capture(s.p,'clarification-390');
    }
    await s.c.close();
  }
  const s=await context(browser);
  for(const name of ['large','proposed','rejected','clarification','approval','blocked','partial','emptyResults','sampleOnly','nativeSafetyBlock','nativeAuthorityBlock','nativeClarification','nativeApproval']){
    await submit(s,fixtures[name]);
    const st=await capture(s.p,`${name}-1600`);
    check(`${name}: no horizontal overflow`,!st.horizontalOverflow,{scrollWidth:st.scrollWidth,viewport:st.viewport});
    check(`${name}: answer text retained`,st.summary?.includes(fixtures[name].summary.slice(0,40)));
    if(strict)check(`${name}: composer remains visible`,st.composer.y>=0&&st.composer.y+st.composer.height<=st.viewportHeight+1,st.composer);
    if(strict)check(`${name}: exactly one visible rail orb`,st.visibleOrbs.length===1&&st.visibleOrbs[0].inRail);
    if(strict&&name==='sampleOnly')check('sample only: bounded subset honestly labeled',(await s.p.locator('#mcp-results .mcp-result-caption').innerText()).includes('137 reported; this response contains a bounded subset'));
    if(strict&&name==='nativeSafetyBlock')check('native safety block: forbidden candidate remains hidden',await s.p.locator('#mcp-response-spl').isHidden());
    if(strict&&name.startsWith('native'))check(`${name}: required action remains prominent`,await s.p.locator('#mcp-response-notice').evaluate(e=>e.textContent.length>0));
    if(strict&&['proposed','rejected','clarification','approval','blocked'].includes(name)) {
      const latest=await s.p.locator('#mcp-spl-disposition').allTextContents();
      check(`${name}: latest SPL does not claim executed`,!latest.join(' ').includes('Executed SPL'),latest);
    }
  }
  if(strict)await interactions(s);
  await submit(s,null,{error:'INTERNAL_ERROR',message:'Synthetic request failed. Review connection settings before retrying.'});
  let st=await capture(s.p,'failure-1600');check('failure: error prominent',st.body.includes('Synthetic request failed'));
  if(strict)check('failure: notice uses prominent alert',await s.p.locator('#mcp-response-notice').evaluate(e=>e.getAttribute('role')==='alert'&&e.textContent.length>0));
  await submit(s,null,{error:'CANCELLED',message:'Synthetic cancellation.'});
  st=await capture(s.p,'cancelled-1600');check('cancelled: cancellation retained',/cancelled/i.test(st.body));
  if(strict){
    const preview={...fixtures.proposed,outcome:{code:'complete',label:'Complete',success:true}};
    await submit(s,null,{error:'INTERNAL_ERROR',message:'Synthetic failure after proposed SPL preview.',preview});
    st=await capture(s.p,'preview-failure-1600');
    check('preview then failure: error remains prominent',await s.p.locator('#mcp-response-notice').evaluate(e=>e.getAttribute('role')==='alert'&&e.textContent.length>0));
    check('preview then failure: execution never claimed',!(await s.p.locator('#mcp-spl-disposition').innerText()).includes('Executed'));
    await submit(s,null,{error:'CANCELLED',message:'Synthetic cancellation after proposed SPL preview.',preview});
    await capture(s.p,'preview-cancelled-1600');
    check('preview then cancellation: terminal state visible',/cancelled/i.test(await s.p.locator('#mcp-response-notice').innerText()));
    check('preview then cancellation: execution never claimed',!(await s.p.locator('#mcp-spl-disposition').innerText()).includes('Executed'));
    await submit(s,null,{error:'INTERNAL_ERROR',message:'Synthetic packaging failure after completed search.',preview:fixtures.executed});
    await capture(s.p,'executed-preview-packaging-failure-1600');
    check('executed preview then packaging failure: execution evidence retained',(await s.p.locator('#mcp-spl-disposition').innerText()).includes('Executed'));
    check('executed preview then packaging failure: failure prominent',await s.p.locator('#mcp-response-notice').evaluate(e=>e.getAttribute('role')==='alert'&&e.textContent.length>0));
    check('executed preview then packaging failure: evidence retained',await s.p.locator('#mcp-current-response tbody tr').count()===5);
  }
  await s.c.close();
  const multi=await context(browser);await submit(multi,fixtures.executed);await submit(multi,payload('second turn',{summary:'The second synthetic answer concerns different evidence.',query_args:{query:'search index=synthetic_second | stats count',earliest_time:'-7d',latest_time:'now'},generated_spl:'search index=synthetic_second | stats count',sample_rows:[{source:'synthetic-second',count:19}],result_rows:[{source:'synthetic-second',count:19}],rows_returned:1,total_rows:1}));
  st=await capture(multi.p,'multiple-turns-1600');check('multiple turns: first and second answers retained',st.body.includes('eight hosts')&&st.body.includes('second synthetic answer'));
  if(strict)check('multiple turns: own SPL association',st.cards.length===2&&st.cards[0].spl.includes('synthetic_review')&&st.cards[1].spl.includes('synthetic_second'),st.cards);
  if(strict){
    const archived=multi.p.locator('#mcp-response-history .mcp-response').first();
    await archived.locator('[data-mcp-id="mcp-response-spl"] > summary').click();
    await archived.locator('[data-response-action="copy"]').click();
    check('archived turn: copy retains its displayed SPL and diagnostics retain its raw query',
      await multi.p.evaluate(()=>window.__syntheticClipboard)===expectedDisplaySpl &&
      JSON.parse(await archived.locator('[data-mcp-id="mcp-json"]').textContent()).query_args.query===fixtures.executed.query_args.query);
    const de=multi.p.waitForEvent('download');await archived.locator('[data-response-action="export"]').click();const d=await de;
    const priorCsv=fs.readFileSync(await d.path(),'utf8');
    check('archived turn: export retains first rows',priorCsv.trim().split(/\r?\n/).length===9&&priorCsv.includes('synthetic_review')&&!priorCsv.includes('synthetic-second'));
  }
  await multi.c.close();
  const active=await context(browser,1600,{recordVideo:{dir:path.join(out,'video-temp'),size:{width:1600,height:1000}}});
  active.session.plan={hold:true};await active.p.fill('#mcp-question','Synthetic review: held request');await active.p.click('#mcp-send');await active.p.waitForTimeout(450);
  st=await capture(active.p,'active-1600');check('active request: orb working',st.activity?.state==='working',st.activity);
  if(strict)check('active request: visible rail orb reflects work',st.visibleOrbs.length===1&&st.visibleOrbs[0].state==='working',st.visibleOrbs);
  await active.p.waitForTimeout(2000);active.session.release({data:fixtures.executed});await active.p.waitForFunction(()=>!document.getElementById('mcp-send').disabled);await active.p.waitForTimeout(1300);
  st=await capture(active.p,'return-idle-1600');check('completed request: orb returns idle',st.activity?.state==='idle',st.activity);
  if(strict)check('completed request: visible rail orb settles',st.visibleOrbs.length===1&&st.visibleOrbs[0].state==='idle',st.visibleOrbs);
  const video=active.p.video();await active.c.close();await video.saveAs(path.join(out,`${phase}-synthetic-active-to-idle.webm`));
  const temporaryVideo=await video.path();fs.unlinkSync(temporaryVideo);fs.rmdirSync(path.dirname(temporaryVideo));
  for(const width of [1600,390]){const inv=await context(browser,width);await inv.p.goto(origin+'/investigation');await inv.p.waitForTimeout(200);st=await capture(inv.p,`investigation-empty-${width}`);check(`investigation ${width}: no horizontal overflow`,!st.horizontalOverflow);if(strict)check(`investigation ${width}: one visible rail orb`,st.visibleOrbs.length===1&&st.visibleOrbs[0].inRail&&st.standaloneOrbImages.length===0,{animated:st.visibleOrbs,extraImages:st.standaloneOrbImages});await inv.c.close();}
  if(polish)await polishChecks(browser);
  }
  if(depth)await depthChecks(browser);
  if(auroraLinksOnly)await auroraLinkChecks(browser);else if(aurora)await auroraChecks(browser);
  await browser.close();
  if(strict&&aurora)check('Aurora all captured states: conversation owns no horizontal overflow',captureGeometry.every(g=>g.clientWidth===undefined||g.scrollWidth<=g.clientWidth+1),captureGeometry);
  check('all fixtures: no JavaScript exceptions',sessions.every(s=>s.pageErrors.length===0),sessions.flatMap(s=>s.pageErrors));
  check('all fixtures: no unplanned mutation requests',sessions.every(s=>!s.blocked.some(r=>r.method!=='GET')),sessions.flatMap(s=>s.blocked).filter(r=>r.method!=='GET'));
  const sessionReport=sessions.map(({plan,release,...session})=>({...session,plan:plan?{question:plan.data?.question,execution_status:plan.data?.execution_status,rows:plan.data?.result_rows?.length,error:plan.error,hold:plan.hold}:null}));
  const report={scope:'Isolated synthetic real-template verification. All browser requests intercepted; optional real ReadableStream fixtures remain in browser memory; no production network/history/model/Splunk/SOAR.',phase,polish,depth,aurora,viewportScreenshots:depth||aurora,fixtureRoot,renderMetadata:JSON.parse(fs.readFileSync(path.join(fixtureRoot,'render-metadata.json'))),captures,checks,sessions:sessionReport,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};
  fs.writeFileSync(path.join(out,`${phase}-browser-verification.json`),JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify({phase,passed:report.passed,failed:report.failed,failedChecks:checks.filter(c=>!c.pass),pageErrors:sessions.flatMap(s=>s.pageErrors),report:path.join(out,`${phase}-browser-verification.json`)}));
  if(strict&&report.failed)process.exitCode=1;
})().catch(error=>{console.error(error.stack);process.exit(1)});
