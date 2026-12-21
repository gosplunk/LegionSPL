/* Isolated lifecycle tests. Fake HTTP only; no application, model, or Splunk traffic. */
'use strict';
const assert = require('node:assert/strict');
const create = require('../../assets/legion/orb-activity.js');
class EventDetail extends Event { constructor(name, init) { super(name); this.detail = init?.detail; } }
function environment() {
  const env = new EventTarget(), document = new EventTarget(), saved = new Map(), timers = new Map();
  let time = 0, sequence = 0;
  document.hidden = false; document.present = true;
  document.querySelector = () => document.present ? {} : null;
  document.status = {textContent:'',dataset:{}};
  document.querySelectorAll = () => [document.status];
  env.activityEvents = [];
  document.addEventListener('legion:activity', event => env.activityEvents.push(event.detail.state));
  Object.assign(env, {document, CustomEvent:EventDetail, AbortController, location:{href:'http://mock.invalid/investigation'},navigator:{onLine:true},
    sessionStorage:{getItem:key => saved.get(key),setItem:(key,value) => saved.set(key,value),removeItem:key => saved.delete(key)},
    setTimeout:(fn,ms) => { const id=++sequence;timers.set(id,{fn,at:time+ms});return id; }, clearTimeout:id => timers.delete(id)});
  env.calls=[]; env.server={state:'idle',request_id:''}; env.responses=[];
  env.fetch=async (url, init) => { env.calls.push([url,init?.method || 'GET']);
    if (url==='/api/session/status') return json({activity:env.server});
    if (!init?.method && ['/api/config/env-refresh','/api/config/personalize','/api/config/local-learning'].includes(url)) { const key=url.endsWith('/personalize')?'personalization':url.endsWith('/local-learning')?'local_learning':'refresh';return json({[key]:{state:env.jobState || 'ready'}}); }
    if (env.responses.length) return await env.responses.shift()(url,init);
    return json({ok:true});
  };
  env.flush=async () => { for(let i=0;i<12;i++) await Promise.resolve(); };
  env.tick=async ms => {time+=ms; for (const [id,timer] of [...timers]) if(timer.at<=time){timers.delete(id);timer.fn();} await env.flush();};
  env.timers=timers;
  return env;
}
function json(value, status=200) { return new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}}); }
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b});return {promise,resolve,reject};}
async function make(){const env=environment();const tracker=create(env,{staleMs:100});tracker.mount();await env.flush();return {env,tracker};}
(async () => {
  let count=0;
  async function test(name, body){await body();count++;process.stdout.write(`PASS ${name}\n`);}
  await test('idle, GET health and background polling do not become work',async()=>{const {env,tracker}=await make();assert.equal(tracker.state().state,'idle');await tracker.fetch('/api/runtime/ops-summary');await tracker.fetch('/api/config/local-learning');assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('overlapping requests finish independently after body parsing',async()=>{const {env,tracker}=await make();const a=deferred(),b=deferred();env.responses.push(()=>a.promise,()=>b.promise);const first=tracker.fetch('/api/config/validate',{method:'POST'}),second=tracker.fetch('/api/environment/field-insight',{method:'POST'});assert.equal(tracker.state().active,2);a.resolve(json({ok:true}));const r=await first;assert.equal(tracker.state().active,2);await r.json();assert.equal(tracker.state().active,1);b.resolve(json({ok:true}));await (await second).json();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('HTTP failure and network failure release request state',async()=>{const {env,tracker}=await make();env.responses.push(()=>json({error:'failed'},500));await (await tracker.fetch('/api/config/validate',{method:'POST'})).json();assert.equal(tracker.state().state,'idle');env.responses.push(()=>Promise.reject(new TypeError('network failure')));await assert.rejects(tracker.fetch('/api/config/runtime',{method:'POST'}));assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('request cancellation releases non-stream activity',async()=>{const {env,tracker}=await make();const controller=new AbortController();env.responses.push((_,init)=>new Promise((_,reject)=>init.signal.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')))));const work=tracker.fetch('/api/config/validate',{method:'POST',signal:controller.signal});controller.abort();await assert.rejects(work);assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('stale timeout shows unknown and late completion recovers idle',async()=>{const {env,tracker}=await make();const waiting=deferred();env.responses.push(()=>waiting.promise);const work=tracker.fetch('/api/environment/field-insight',{method:'POST'});await env.tick(101);assert.equal(tracker.state().state,'unknown');waiting.resolve(json({ok:true}));await (await work).json();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('SSE stage spans full operation and complete/error/cancel/timeout clean up',async()=>{const {env,tracker}=await make();for(const code of ['complete','INTERNAL_ERROR','CANCELLED','TIMEOUT']){const response=await tracker.fetch('/api/ask/stream',{method:'POST'});tracker.streamEvent(response,'stage',{request_id:'a',title:'SPL validation'});assert.equal(tracker.state().state,'working');tracker.streamEvent(response,code==='complete'?'complete':'error',{code});assert.equal(tracker.state().state,'working');tracker.streamEnd(response);assert.equal(tracker.state().state,'idle');}tracker.destroy();});
  await test('server idle poll cannot finish live owned overlapping streams',async()=>{const {env,tracker}=await make();const a=await tracker.fetch('/api/ask/stream',{method:'POST'}),b=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'});tracker.streamEvent(a,'stage',{request_id:'first'});tracker.streamEvent(b,'stage',{request_id:'second'});await tracker.reconcile();assert.equal(tracker.state().active,2);env.server={state:'working',request_id:'second'};await tracker.reconcile();assert.equal(tracker.state().active,2);tracker.streamEvent(a,'complete',{});tracker.streamEnd(a);assert.equal(tracker.state().active,1);tracker.streamEvent(b,'complete',{});tracker.streamEnd(b);assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('disconnected stream is unknown until existing server state reconciles',async()=>{const {env,tracker}=await make();const response=await tracker.fetch('/api/ask/stream',{method:'POST'});tracker.streamEvent(response,'stage',{request_id:'run-1'});tracker.streamEnd(response);assert.equal(tracker.state().state,'unknown');env.server={state:'working',request_id:'run-1'};await tracker.reconcile();assert.equal(tracker.state().state,'working');env.server={state:'idle',request_id:''};await tracker.reconcile();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('only user-requested async jobs persist beyond accepted response',async()=>{const {env,tracker}=await make();env.jobState='in_progress';await tracker.fetch('/api/config/env-refresh');assert.equal(tracker.state().state,'idle');env.responses.push(()=>json({status:'started',refresh:{state:'pending'}},202));await(await tracker.fetch('/api/config/env-refresh',{method:'POST'})).json();assert.equal(tracker.state().active,1);await tracker.reconcile();assert.equal(tracker.state().state,'working');env.jobState='ready';await tracker.reconcile();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('cancel acknowledgment does not leave a second phantom operation',async()=>{const {env,tracker}=await make();const stream=await tracker.fetch('/api/ask/stream',{method:'POST'});await tracker.fetch('/api/investigation/cancel',{method:'POST'});assert.equal(tracker.state().active,1);tracker.streamEvent(stream,'error',{code:'CANCELLED'});tracker.streamEnd(stream);assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('approval and configuration snapshots do not adopt unrelated background jobs',async()=>{const {env,tracker}=await make();env.responses.push(()=>json({local_learning:{state:'in_progress'}}));await(await tracker.fetch('/api/config/local-learning',{method:'POST',body:JSON.stringify({action:'approve',id:'mock-only'})})).json();assert.equal(tracker.state().state,'idle');env.responses.push(()=>json({environment_profile_status:{state:'in_progress'}}));await(await tracker.fetch('/api/config/runtime',{method:'POST',body:'{}'})).json();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('navigation/unmount cleans timers and recovers server work on bfcache return',async()=>{const {env,tracker}=await make();env.server={state:'working',request_id:'server-run'};await tracker.reconcile();assert.equal(tracker.state().state,'working');env.dispatchEvent(new Event('pagehide'));assert.equal(tracker.state().active,0);assert.equal(env.timers.size,0);env.dispatchEvent(new Event('pageshow'));await env.flush();assert.equal(tracker.state().state,'working');env.server={state:'idle'};await tracker.reconcile();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('hidden document stops reconciliation polling; visible document recovers',async()=>{const {env,tracker}=await make();env.server={state:'working',request_id:'server-run'};await tracker.reconcile();env.document.hidden=true;env.document.dispatchEvent(new Event('visibilitychange'));const calls=env.calls.length;await env.tick(5000);assert.equal(env.calls.length,calls);env.document.hidden=false;env.server={state:'idle'};env.document.dispatchEvent(new Event('visibilitychange'));await env.flush();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('unknown initial connection recovers without sticky activity',async()=>{const env=environment();const original=env.fetch;let broken=true;env.fetch=(...args)=>broken?Promise.reject(new TypeError('offline')):original(...args);const tracker=create(env);tracker.mount();await env.flush();assert.equal(tracker.state().state,'unknown');assert.equal(env.document.status.textContent,'Activity status unavailable');broken=false;await tracker.reconcile();assert.equal(tracker.state().state,'idle');assert.equal(env.document.status.textContent,'Ready');assert.equal(env.activityEvents.at(-1),'idle');tracker.destroy();});
  await test('stale reconciliation cannot overwrite a remounted lifecycle',async()=>{const env=environment();const original=env.fetch,stale=deferred();let first=true;env.fetch=(url,init)=>{if(url==='/api/session/status'&&first){first=false;return stale.promise;}return original(url,init);};const tracker=create(env);tracker.mount();tracker.destroy();env.server={state:'working',request_id:'new-lifecycle'};tracker.mount();await env.flush();assert.equal(tracker.state().state,'working');stale.resolve(json({activity:{state:'idle',request_id:''}}));await env.flush();assert.equal(tracker.state().state,'working');assert.equal(tracker.state().active,1);assert.equal(env.activityEvents.at(-1),'working');tracker.destroy();});
  await test('late user response cannot adopt work after component unmount/remount',async()=>{const {env,tracker}=await make();const old=deferred();env.responses.push(()=>old.promise);const response=tracker.fetch('/api/config/env-refresh',{method:'POST'});tracker.destroy();tracker.mount();await env.flush();old.resolve(json({status:'started',refresh:{state:'in_progress'}},202));await(await response).json();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('lost async-job acknowledgment remains unknown and reconciles without repeating work',async()=>{const {env,tracker}=await make();env.responses.push(()=>Promise.reject(new TypeError('connection lost after acceptance')));await assert.rejects(tracker.fetch('/api/config/env-refresh',{method:'POST'}));assert.equal(tracker.state().state,'unknown');env.jobState='in_progress';await tracker.reconcile();assert.equal(tracker.state().state,'working');env.jobState='ready';await tracker.reconcile();assert.equal(tracker.state().state,'idle');assert.equal(env.calls.filter(([,method])=>method==='POST').length,1);tracker.destroy();});
  await test('unreadable accepted job body and abort retain recoverable status',async()=>{const {env,tracker}=await make();env.responses.push(()=>new Response('{invalid',{status:202}));await assert.rejects((await tracker.fetch('/api/config/personalize',{method:'POST'})).json());assert.equal(tracker.state().state,'unknown');env.jobState='ready';await tracker.reconcile();assert.equal(tracker.state().state,'idle');const controller=new AbortController();env.responses.push((_,init)=>new Promise((_,reject)=>init.signal.addEventListener('abort',()=>reject(new DOMException('Aborted','AbortError')))));const work=tracker.fetch('/api/config/local-learning',{method:'POST',body:JSON.stringify({action:'self_learn'}),signal:controller.signal});controller.abort();await assert.rejects(work);assert.equal(tracker.state().state,'unknown');env.jobState='in_progress';await tracker.reconcile();assert.equal(tracker.state().state,'working');tracker.destroy();});
  await test('confirmed job rejection does not create phantom recovery work',async()=>{const {env,tracker}=await make();env.responses.push(()=>json({error:'forbidden'},403));await(await tracker.fetch('/api/config/env-refresh',{method:'POST'})).json();assert.equal(tracker.state().state,'idle');tracker.destroy();});
  await test('actual planning, generation, validation, execution and result stages stay active through their completion events',async()=>{
    const {tracker}=await make();const response=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'});
    assert.equal(tracker.state().label,'Splunk MCP Chat');
    for(const [node,title] of [['planner','Planning'],['writer','SPL drafting'],['spl_validate','SPL validation'],['run_tool','Splunk retrieval'],['post_execution','Results processing'],['package_response','Packaging response']]){
      tracker.streamEvent(response,'stage',{request_id:'phases',node,title,phase:'enter',status:'active'});
      assert.equal(tracker.state().state,'working');assert.equal(tracker.state().phase,node);assert.equal(tracker.state().phaseStatus,'active');
      tracker.streamEvent(response,'stage',{request_id:'phases',node,title,phase:'complete',status:'complete'});
      assert.equal(tracker.state().state,'working');assert.equal(tracker.state().active,1);assert.equal(tracker.state().phaseStatus,'complete');
    }
    tracker.streamEvent(response,'stage',{node:'peer_review',title:'Peer review',skipped:true,status:'skipped'});
    assert.equal(tracker.state().phase,'package_response');assert.match(tracker.state().label,/Packaging response complete/);
    tracker.streamEvent(response,'complete',{request_id:'phases'});tracker.streamEvent(response,'stage',{node:'writer',title:'Late drafting event'});tracker.streamEnd(response);
    assert.equal(tracker.state().state,'idle');assert.equal(tracker.state().phase,'');tracker.destroy();
  });
  await test('latest foreground phase stays associated with its request and polling cannot replace newer work',async()=>{
    const {env,tracker}=await make();const first=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'});
    tracker.streamEvent(first,'stage',{request_id:'latest-phase',node:'planner',title:'Planning'});
    const waiting=deferred();env.responses.push(()=>waiting.promise);const other=tracker.fetch('/api/config/validate',{method:'POST'});
    assert.match(tracker.state().label,/Connection validation/);assert.equal(tracker.state().active,2);
    env.server={state:'working',request_id:'latest-phase'};await tracker.reconcile();assert.match(tracker.state().label,/Connection validation/);
    tracker.streamEvent(first,'stage',{request_id:'latest-phase',node:'writer',title:'SPL drafting'});
    assert.match(tracker.state().label,/SPL drafting/);assert.equal(tracker.state().phase,'writer');
    tracker.streamEvent(first,'complete',{});tracker.streamEnd(first);assert.equal(tracker.state().active,1);assert.match(tracker.state().label,/Connection validation/);
    waiting.resolve(json({ok:true}));await(await other).json();assert.equal(tracker.state().state,'idle');tracker.destroy();
  });
  await test('a delayed working snapshot cannot resurrect a terminal stream',async()=>{
    const env=environment(),native=env.fetch,waiting=deferred();let hold=false;
    env.fetch=(url,init)=>url==='/api/session/status'&&hold?waiting.promise:native(url,init);
    const tracker=create(env,{staleMs:100});tracker.mount();await env.flush();
    const response=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'});tracker.streamEvent(response,'stage',{request_id:'finished',node:'run_tool',title:'Splunk retrieval'});
    hold=true;const poll=tracker.reconcile();tracker.streamEvent(response,'complete',{request_id:'finished'});tracker.streamEnd(response);assert.equal(tracker.state().state,'idle');
    waiting.resolve(json({activity:{state:'working',request_id:'finished'}}));await poll;assert.equal(tracker.state().state,'idle');assert.equal(tracker.state().active,0);tracker.destroy();
  });
  await test('stale terminal snapshots preserve a different disconnected request as unknown',async()=>{
    const env=environment(),native=env.fetch,waiting=deferred();let hold=false;
    env.fetch=(url,init)=>url==='/api/session/status'&&hold?waiting.promise:native(url,init);
    const tracker=create(env,{staleMs:100});tracker.mount();await env.flush();
    const a=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'}),b=await tracker.fetch('/api/ask/stream',{method:'POST'});
    tracker.streamEvent(a,'stage',{request_id:'old-finished',node:'planner',title:'Planning'});tracker.streamEvent(b,'stage',{request_id:'other-live',node:'writer',title:'SPL drafting'});
    hold=true;const poll=tracker.reconcile();tracker.streamEvent(a,'complete',{});tracker.streamEnd(a);tracker.streamEnd(b);
    waiting.resolve(json({activity:{state:'working',request_id:'old-finished'}}));await poll;assert.equal(tracker.state().state,'unknown');assert.equal(tracker.state().active,0);assert.equal(tracker.state().unknown,1);tracker.destroy();
  });
  await test('GET saved-SPL status checks are background while an explicit update is foreground',async()=>{
    const {tracker}=await make();await tracker.fetch('/api/saved-queries/synthetic-only/stale');assert.equal(tracker.state().state,'idle');
    const update=await tracker.fetch('/api/saved-queries/synthetic-only/stale',{method:'POST'});assert.equal(tracker.state().active,1);await update.json();assert.equal(tracker.state().state,'idle');tracker.destroy();
  });
  await test('next-stage entry survives older completion and entered skipped stages leave no active phase',async()=>{
    const {tracker}=await make();const response=await tracker.fetch('/api/mcp/chat/stream',{method:'POST'});
    tracker.streamEvent(response,'stage',{node:'planner',title:'Planning',phase:'enter'});
    tracker.streamEvent(response,'stage',{node:'writer',title:'SPL drafting',phase:'enter'});
    tracker.streamEvent(response,'stage',{node:'planner',title:'Planning',phase:'complete'});
    assert.equal(tracker.state().phase,'writer');assert.equal(tracker.state().phaseStatus,'active');assert.equal(tracker.state().label,'SPL drafting');
    tracker.streamEvent(response,'stage',{node:'writer',title:'SPL drafting',phase:'complete'});assert.equal(tracker.state().phaseStatus,'complete');
    tracker.streamEvent(response,'stage',{node:'peer_review',title:'Peer review',phase:'enter'});
    tracker.streamEvent(response,'stage',{node:'peer_review',title:'Peer review',status:'skipped',skipped:true});
    assert.equal(tracker.state().state,'working');assert.equal(tracker.state().phase,'');assert.equal(tracker.state().label,'Splunk MCP Chat');
    tracker.streamEvent(response,'complete',{});tracker.streamEnd(response);assert.equal(tracker.state().state,'idle');tracker.destroy();
  });
  process.stdout.write(`${count} isolated lifecycle checks passed; zero real model/Splunk requests.\n`);
})().catch(error=>{process.stderr.write(String(error.stack)+'\n');process.exitCode=1;});
