/* Offline journal contract: no HTTP or application state. */
'use strict';
const assert=require('node:assert/strict'),cp=require('node:child_process'),fs=require('node:fs'),vm=require('node:vm');
const {create,timingFor}=require('../../assets/legion/playbook-state');
const descriptor=JSON.parse(cp.execFileSync('.venv/bin/python',['-c','import json;from playbook_topology import describe_playbook_topology;print(json.dumps(describe_playbook_topology()))'],{env:{...process.env,PYTHONPATH:'scripts'},encoding:'utf8'}));
let passed=0;function check(name,fn){fn();passed++;console.log('PASS '+name);}
function event(id,node,phase='complete',extra={}){return{node,phase,observation:{id:'session:'+id,run_id:'session',sequence:id,kind:'node',node,phase,attempt_id:node+':1',confirmed:true,duration_ms:123,...extra}};}
check('Idle and hints never imply graph completion',()=>{const s=create(descriptor);assert.equal(s.snapshot().run.status,'idle');s.consume({node:'writer',phase:'enter',pct:45});assert.equal(s.snapshot().nodes.writer.observed,false);assert.equal(s.snapshot().nodes.writer.status,'unknown');});
check('Zero unavailable legacy timing never proves a node ran',()=>{const s=create(descriptor);s.start();s.hydrate({node_timings_ms:{writer:0,planner:130},actual_model_calls:[],outcome:{code:'complete'}});assert.ok(!s.snapshot().nodes.writer);assert.equal(s.snapshot().nodes.planner.status,'unknown');});
check('Sequence and terminal receipt guard survive reconnect',()=>{const s=create(descriptor);s.start();s.consume(event(2,'writer'));s.consume(event(1,'writer','enter'));s.consume(event(2,'writer'));assert.equal(s.snapshot().nodes.writer.status,'completed');assert.equal(s.snapshot().nodes.writer.attempts.length,1);});
check('Repeated and concurrent attempts remain separate',()=>{const s=create(descriptor);s.start();s.consume(event(1,'writer','enter',{attempt_id:'first'}));s.consume(event(2,'writer','enter',{attempt_id:'second'}));s.consume(event(3,'writer','complete',{attempt_id:'first'}));assert.equal(s.snapshot().nodes.writer.status,'running');s.consume(event(4,'writer','failed',{attempt_id:'second',error_type:'ValueError'}));assert.equal(s.snapshot().nodes.writer.status,'failed');assert.equal(s.snapshot().nodes.writer.attempts.length,2);});
check('Older completion cannot replace later successful attempt',()=>{const s=create(descriptor);s.consume(event(2,'writer','complete',{attempt_id:'new'}));s.consume(event(1,'writer','failed',{attempt_id:'old'}));assert.equal(s.snapshot().nodes.writer.status,'completed');});
check('Conditional paths need recorded router receipt',()=>{const s=create(descriptor);s.start();s.consume(event(1,'guardrail'));s.consume(event(2,'planner','enter'));assert.ok(!s.snapshot().edges['graph:guardrail->planner']);s.consume(event(3,'route_after_guardrail','selected',{kind:'route',target:'planner'}));assert.ok(s.snapshot().edges['graph:guardrail->planner'].observed);assert.ok(!s.snapshot().edges['graph:guardrail->summarize']);assert.equal(s.snapshot().nodes['route:route_after_guardrail'].status,'completed');});
check('Unconditional adjacency reconciles late receipts',()=>{const s=create(descriptor);s.start();s.consume(event(2,'guardrail','enter'));s.consume(event(1,'ingest_question'));assert.ok(s.snapshot().edges['graph:ingest_question->guardrail'].observed);});
check('Separate graph sessions cannot create false edges',()=>{const s=create(descriptor);s.start();s.consume(event(1,'ingest_question'));s.consume(event(2,'guardrail','enter',{run_id:'other'}));assert.ok(!s.snapshot().edges['graph:ingest_question->guardrail']);});
check('Guardrail and validation failure are blocked, not success',()=>{for(const [node,facts]of[['guardrail',{supported:false}],['field_policy',{validation_ok:false}],['run_tool',{supported:false,validation_ok:false,reason_code:'PHASE4_EXECUTION_GATE_NOT_APPROVED'}],['post_execution',{supported:false,validation_ok:false}]]){const s=create(descriptor);s.consume(event(1,node,'complete',{output_excerpt:facts}));s.hydrate({supported:false,outcome:{code:'not_answered'}});assert.equal(s.snapshot().nodes[node].status,'blocked');assert.equal(s.snapshot().run.status,'blocked');}});
check('Regex contract and qualification denials block only the recorded gate without inventing specialist inference',()=>{for(const id of['detect_regex_slots','resolve_regex_sme','generate_regex','validate_regex','assemble_regex_slots']){const s=create(descriptor);s.start();s.consume(event(1,'writer','complete'));s.consume(event(2,id,'complete',{output_excerpt:{supported:false,validation_ok:false,reason_code:'REGEX_REX_FORM_UNSUPPORTED'}}));s.hydrate({supported:false,execution_status:'not_executed',outcome:{code:'validation_failed'},actual_model_calls:[{role:'writer',model:'actual-writer',success:true,metrics:{graph_node:'writer'}}]});assert.equal(s.snapshot().nodes[id].status,'blocked');assert.equal(s.snapshot().nodes.writer.status,'completed');assert.equal(s.snapshot().nodes.writer.model,'actual-writer');assert.ok(!s.snapshot().nodes[id].model);if(id!=='generate_regex')assert.ok(!s.snapshot().nodes.generate_regex?.observed);assert.ok(!s.snapshot().nodes.run_tool?.observed);}});
check('Terminal-only authoritative journal restores blocked gate and successful writer without fabricated visits',()=>{const s=create(descriptor);s.start('terminal-only');const writer=event(1,'writer','complete').observation,gate=event(2,'detect_regex_slots','complete',{output_excerpt:{validation_ok:false,reason_code:'REGEX_REX_FORM_UNSUPPORTED'}}).observation;assert.equal(s.hydrate({request_id:'terminal-only',supported:false,execution_status:'not_executed',outcome:{code:'validation_failed'},execution_journal:{version:'1.0',events:[writer,gate]},actual_model_calls:[{role:'writer',model:'actual-writer',success:true,metrics:{graph_node:'writer'}}]}),true);const v=s.snapshot();assert.equal(v.nodes.writer.status,'completed');assert.equal(v.nodes.writer.model,'actual-writer');assert.equal(v.nodes.detect_regex_slots.status,'blocked');assert(!v.nodes.generate_regex?.observed);assert(!v.nodes.run_tool?.observed);assert(v.lifecycle.delivery.observed);});
check('Blocked model draft retains the recorded author without a selected execution path',()=>{
 const s=create(descriptor);s.start('blocked-draft');
 const authorship='Draft by local-writer · blocked before execution';
 s.hydrate({request_id:'blocked-draft',execution_status:'not_executed',spl_authorship:authorship,
  actual_model_calls:[{role:'writer',model:'local-writer',success:true,metrics:{graph_node:'writer'}}]});
 assert.equal(s.snapshot().nodes.writer.authorship,authorship);
 assert(!s.snapshot().nodes.writer.final_writer_path);
});
check('SSE plus terminal journal deduplicates the same receipts, attempts and model call outcomes',()=>{const s=create(descriptor);s.start('dedup');const e=event(1,'writer','complete',{attempt_id:'writer-owned'});s.consume({...e,request_id:'dedup'});const body={request_id:'dedup',supported:true,execution_status:'complete',execution_journal:{version:'1.0',events:[e.observation]},actual_model_calls:[{role:'writer',model:'actual-writer',success:true}]};s.hydrate(body);s.hydrate(body);assert.equal(s.snapshot().nodes.writer.attempts.length,1);assert.deepEqual(s.snapshot().nodes.writer.recorded_call_outcomes,{succeeded:1,failed:0,unknown:0});});
check('Foreign terminal journal cannot contaminate current request or mark delivery',()=>{const s=create(descriptor);s.start('current');s.consume({...event(1,'planner','enter'),request_id:'current'});const before=s.snapshot();assert.equal(s.hydrate({request_id:'foreign',execution_journal:{version:'1.0',events:[event(2,'writer').observation]},actual_model_calls:[{role:'writer',model:'foreign'}]}),false);assert.deepEqual(s.snapshot(),before);});
check('Verified cached replay rebuilds original journal without borrowing reconnect graph state',()=>{const s=create(descriptor);s.start('transport-current');s.consume({...event(1,'ingest_question','complete',{run_id:'retry-admission'}),request_id:'transport-current'});const saved={request_id:'saved-original',execution_status:'not_executed',supported:false,outcome:{code:'validation_failed'},execution_journal:{version:'1.0',events:[event(1,'writer','enter',{run_id:'saved-graph'}).observation,event(2,'writer','complete',{run_id:'saved-graph'}).observation,event(3,'detect_regex_slots','complete',{run_id:'saved-graph',output_excerpt:{validation_ok:false}}).observation]},request_replay:{original_request_id:'saved-original',current_request_id:'transport-current',search_redispatched:false}};assert.equal(s.hydrate({...saved,request_replay:{...saved.request_replay,current_request_id:'wrong-current'}}),false);assert.equal(s.hydrate({...saved,request_replay:{...saved.request_replay,search_redispatched:true}}),false);assert.equal(s.hydrate(saved),true);const v=s.snapshot();assert.equal(v.run.request_id,'saved-original');assert.equal(v.run.replay.current_request_id,'transport-current');assert(!v.nodes.ingest_question?.observed);assert.equal(v.nodes.writer.status,'completed');assert.equal(v.nodes.detect_regex_slots.status,'blocked');});
check('Journal hydration requires request identity and bounds receipt volume without inventing historical delivery',()=>{const s=create(descriptor);s.hydrate({execution_journal:{version:'1.0',events:[event(1,'writer').observation]}},{historical:true});assert(!s.snapshot().nodes.writer?.observed);const t=create(descriptor);t.hydrate({request_id:'bounded',execution_journal:{version:'1.0',events:Array.from({length:513},(_,i)=>event(i+1,'writer','complete',{attempt_id:'one-attempt'}).observation)}},{historical:true});assert(t.snapshot().run.truncated);assert.equal(t.snapshot().nodes.writer.attempts.length,1);assert(!t.snapshot().lifecycle.delivery);});
check('Terminal failure journal outranks broad completed-stage metadata and deduplicates live receipts',()=>{const s=create(descriptor);s.start('failed-terminal');const writer=event(1,'writer','failed').observation;s.consume({request_id:'failed-terminal',observation:writer});assert.equal(s.hydrateFailure({request_id:'failed-terminal',code:'MODEL_RESPONSE_INVALID',failed_stage:'writer',completed_stages:[{stage:'run_tool'}],execution_journal:{version:'1.0',events:[writer]},actual_model_calls:[{role:'writer',model:'actual-failed-writer',success:false}]}),true);const v=s.snapshot();assert.equal(v.nodes.writer.status,'failed');assert.equal(v.nodes.writer.attempts.length,1);assert(!v.nodes.run_tool?.observed);assert.equal(v.nodes.writer.model,'actual-failed-writer');assert.equal(v.run.status,'failed');});
check('Failed cached terminal result restores original request journal and rejects foreign replay metadata',()=>{const s=create(descriptor);s.start('failed-retry');const data={request_id:'failed-retry',code:'MODEL_RESPONSE_INVALID',request_replay:{original_request_id:'failed-original',current_request_id:'failed-retry',search_redispatched:false},result:{request_id:'failed-original',outcome:{code:'failed'},execution_status:'unknown',execution_journal:{version:'1.0',events:[event(1,'planner').observation,event(2,'writer','failed').observation]},actual_model_calls:[{role:'writer',model:'saved-failed-writer',success:false}]}};assert.equal(s.hydrateFailure({...data,request_replay:{...data.request_replay,current_request_id:'foreign'}}),false);assert.equal(s.hydrateFailure(data),true);const v=s.snapshot();assert.equal(v.run.request_id,'failed-original');assert.equal(v.nodes.planner.status,'completed');assert.equal(v.nodes.writer.status,'failed');assert.equal(v.nodes.writer.model,'saved-failed-writer');assert(!v.nodes.run_tool?.observed);});
check('Terminal error does not overwrite a genuine successful node receipt and empty transport errors stay unknown',()=>{const s=create(descriptor);s.start('packaging-failure');s.hydrateFailure({request_id:'packaging-failure',code:'INTERNAL_ERROR',failed_stage:'writer',execution_journal:{version:'1.0',events:[event(1,'writer').observation]}});assert.equal(s.snapshot().nodes.writer.status,'completed');assert.equal(s.snapshot().run.status,'failed');const lost=create(descriptor);lost.start('lost');lost.consume({...event(1,'writer','enter'),request_id:'lost'});lost.hydrateFailure({});assert.equal(lost.snapshot().nodes.writer.status,'unknown');assert.equal(lost.snapshot().run.status,'unknown');});
check('Response correlation loss stays unknown and ignores rejected stage model and journal claims',()=>{const s=create(descriptor);s.start('owned-correlation');s.consume({...event(1,'writer','enter'),request_id:'owned-correlation'});assert.equal(s.hydrateFailure({code:'RESPONSE_CONTEXT_MISMATCH',request_id:'different-request'}),false);assert.equal(s.hydrateFailure({code:'RESPONSE_CONTEXT_MISMATCH',request_id:'owned-correlation',failed_stage:'writer',completed_stages:[{stage:'run_tool'}],actual_model_calls:[{role:'writer',model:'rejected-model'}],execution_journal:{version:'1.0',events:[event(2,'run_tool').observation]}}),true);const v=s.snapshot();assert.equal(v.run.status,'unknown');assert.equal(v.run.request_id,'owned-correlation');assert.equal(v.nodes.writer.status,'unknown');assert(!v.nodes.writer.model);assert(!v.nodes.run_tool?.observed);});
check('Failure cancellation and timeout do not complete waiting nodes',()=>{for(const status of ['failed','cancelled']){const s=create(descriptor);s.start();s.consume(event(1,'writer','enter'));s.finish(status);s.finish();assert.equal(s.snapshot().nodes.writer.status,status);assert.equal(s.snapshot().run.status,status);assert.ok(!s.snapshot().nodes.finalize);}const s=create(descriptor);s.start();s.hydrate({execution_status:'timeout'});assert.equal(s.snapshot().run.status,'failed');});
check('Completion cannot infer unused branches or overwrite itself',()=>{const s=create(descriptor);s.start();s.consume(event(1,'summarize'));s.hydrate({supported:true,outcome:{code:'complete'}});s.finish();assert.equal(s.snapshot().run.status,'completed');assert.ok(!s.snapshot().nodes.security_review);});
check('Explicit skips stay unobserved',()=>{const s=create(descriptor);s.start();s.consume({node:'security_review',skipped:true,phase:'complete'});assert.equal(s.snapshot().nodes.security_review.status,'skipped');assert.equal(s.snapshot().nodes.security_review.observed,false);});
check('Only recorded models can populate observed node details',()=>{const s=create(descriptor);s.start();s.consume(event(1,'writer'));s.hydrate({actual_model_calls:[{role:'query_writer',model:'actual-model'},{role:'planner',model:'invented'},{role:'query_writer',model:'https://secret@host'}]});assert.equal(s.snapshot().nodes.writer.model,'actual-model');assert.equal(s.snapshot().nodes.planner.observed,false);assert.ok(!s.snapshot().nodes.planner.model);});
check('Agentic and deterministic records do not project onto multi-model graph',()=>{for(const pipeline of ['agentic_loop','deterministic',{effective_pipeline:'deterministic'}]){const s=create(descriptor);s.hydrate({pipeline,node_timings_ms:{writer:123},actual_model_calls:[{role:'query_writer',model:'separate-model'}]});assert.ok(!s.snapshot().nodes.writer);assert.ok(s.snapshot().run.variant);}});
check('Safe facts never copy arbitrary state or hidden reasoning',()=>{const s=create(descriptor);s.consume(event(1,'writer','complete',{output_excerpt:{query:'secret',reasoning:'hidden',password:'bad',rows_returned:3,reason_code:'SAFE'}}));assert.deepEqual(s.snapshot().nodes.writer.output_excerpt,{rows_returned:3,reason_code:'SAFE'});});
check('Boundary markers follow actual entry/finalize, delivery is no graph node',()=>{const s=create(descriptor);s.consume(event(1,'ingest_question','enter'));s.consume(event(2,'finalize'));assert.equal(s.snapshot().nodes.START.status,'completed');assert.equal(s.snapshot().nodes.END.status,'completed');assert.ok(!s.snapshot().nodes.delivery);});
check('Delivery is received transport, packaging is recorded separately',()=>{const s=create(descriptor);s.hydrate({supported:false,packaging_duration_ms:25});assert.equal(s.snapshot().lifecycle.delivery.status,'completed');assert.equal(s.snapshot().lifecycle.package_response.duration_ms,25);assert.equal(s.snapshot().run.status,'blocked');assert.ok(!s.snapshot().nodes.delivery);});
function controlled(){let ms=100;const s=create(descriptor,{now:()=>ms});return{s,at(value){ms=value;},attempt(index=0,node='writer'){return s.snapshot().nodes[node].attempts[index];},time(index=0,node='writer'){return timingFor(this.attempt(index,node),ms);}};}
check('Live estimates use server elapsed plus monotonic time without snapshot mutation',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:12.5,attempt_number:1,timing_source:'server_monotonic'}));
 const before=c.s.snapshot();c.at(2350);assert.deepEqual(c.time(),{kind:'estimated',elapsed_ms:2262.5,live:true,origin:'server_monotonic'});assert.deepEqual(c.s.snapshot(),before);assert.equal(c.attempt().duration_ms,null);
});
check('Legacy enter uses explicitly estimated receipt arrival rather than fake duration',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter'));c.at(600);assert.deepEqual(c.time(),{kind:'estimated',elapsed_ms:500,live:true,origin:'receipt_arrival'});assert.equal(c.attempt().attempt_number,undefined);
});
check('Recorded terminal duration replaces a longer live estimate and stays fixed',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:3}));c.at(5000);c.s.consume(event(2,'writer','complete',{duration_ms:890.25}));c.at(9000);assert.deepEqual(c.time(),{kind:'recorded',elapsed_ms:890.25,live:false,origin:'recorded_duration'});assert.equal(c.attempt().duration_ms,890.25);
});
check('A genuinely recorded zero duration is distinct from unavailable timing',()=>{
 const c=controlled();c.s.consume(event(1,'writer','complete',{duration_ms:0}));assert.equal(c.time().kind,'recorded');assert.equal(c.time().elapsed_ms,0);
 const d=controlled();d.s.consume(event(1,'writer','complete',{duration_ms:null}));assert.deepEqual(d.time(),{kind:'unknown',elapsed_ms:null,live:false,origin:'unavailable'});
});
check('Missing final duration freezes an estimate and later recorded duration fills it',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:10}));c.at(410);c.s.consume(event(2,'writer','complete',{duration_ms:null}));c.at(900);assert.equal(c.time().elapsed_ms,320);assert.equal(c.time().kind,'estimated');assert.equal(c.time().live,false);
 c.s.consume(event(3,'writer','complete',{duration_ms:300}));assert.equal(c.time().kind,'recorded');assert.equal(c.time().elapsed_ms,300);assert.equal(c.attempt().status,'completed');
});
check('Duplicate sequence IDs and out of order enters never restart timers',()=>{
 const c=controlled();c.s.consume(event(2,'writer','enter',{elapsed_ms:7}));c.at(500);c.s.consume(event(2,'writer','enter',{id:'duplicate-id',elapsed_ms:0}));c.s.consume(event(1,'writer','enter',{elapsed_ms:0}));assert.equal(c.time().elapsed_ms,407);
 c.s.consume(event(3,'writer','complete',{duration_ms:350}));c.s.consume(event(4,'writer','enter',{elapsed_ms:0}));c.at(1000);assert.equal(c.time().elapsed_ms,350);assert.equal(c.attempt().status,'completed');
});
check('Legacy duplicate entries without sequence cannot reset arrival estimates',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{sequence:undefined}));c.at(600);c.s.consume(event(2,'writer','enter',{sequence:undefined}));assert.equal(c.time().elapsed_ms,500);
});
check('Stable attempt key includes run node and attempt identity',()=>{
 const c=controlled();c.s.consume(event(1,'writer','complete',{run_id:'a',attempt_id:'same',attempt_number:1}));c.s.consume(event(2,'writer','enter',{run_id:'b',attempt_id:'same',attempt_number:1,elapsed_ms:0}));
 const a=c.s.snapshot().nodes.writer.attempts;assert.equal(a.length,2);assert.notEqual(a[0].key,a[1].key);assert.deepEqual(a.map(x=>x.attempt_number),[1,1]);assert.deepEqual(a.map(x=>x.run_id),['a','b']);
});
check('Concurrent attempts retain their timers and server ordinal despite completion order',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{attempt_id:'one',attempt_number:1,elapsed_ms:2}));c.at(200);c.s.consume(event(2,'writer','enter',{attempt_id:'two',attempt_number:2,elapsed_ms:4}));c.at(400);assert.equal(c.time(0).elapsed_ms,302);assert.equal(c.time(1).elapsed_ms,204);
 c.s.consume(event(3,'writer','complete',{attempt_id:'two',attempt_number:2,duration_ms:150}));assert.equal(c.s.snapshot().nodes.writer.status,'running');assert.equal(c.s.snapshot().nodes.writer.current_attempt_key,c.attempt(0).key);c.s.consume(event(4,'writer','failed',{attempt_id:'one',attempt_number:1,duration_ms:350}));assert.equal(c.s.snapshot().nodes.writer.status,'completed');assert.equal(c.s.snapshot().nodes.writer.current_attempt_key,c.attempt(1).key);assert.equal(c.time(0).elapsed_ms,350);assert.equal(c.time(1).elapsed_ms,150);
});
check('Transport loss freezes estimates and connected alone never resumes them',()=>{
 const c=controlled();c.s.start('request-a');c.s.consume({...event(1,'writer','enter',{elapsed_ms:20}),request_id:'request-a'});c.at(400);c.s.transport('lost','request-a');assert.equal(c.time().elapsed_ms,320);assert.equal(c.time().live,false);assert.equal(c.attempt().status,'unknown');assert.equal(c.attempt().reason,'Live status lost');
 c.at(1200);c.s.transport('connected','request-a');assert.equal(c.time().elapsed_ms,320);assert.equal(c.attempt().status,'unknown');assert.equal(c.s.snapshot().run.status,'unknown');
 c.s.consume(event(1,'writer','enter',{elapsed_ms:0}));assert.equal(c.time().elapsed_ms,320);assert.equal(c.time().live,false);
});
check('Fresh server elapsed receipt can resync a lost active attempt',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:5}));c.at(200);c.s.transport('lost');c.at(900);c.s.consume(event(2,'writer','enter',{elapsed_ms:750}));assert.equal(c.time().elapsed_ms,750);assert.equal(c.time().live,true);assert.equal(c.attempt().status,'running');c.at(1000);assert.equal(c.time().elapsed_ms,850);
});
check('A new entry without elapsed cannot revive a transport-lost timer',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter'));c.at(300);c.s.transport('lost');c.at(800);c.s.consume(event(2,'writer','enter'));assert.equal(c.attempt().status,'unknown');assert.equal(c.time().elapsed_ms,200);assert.equal(c.time().live,false);
});
check('A terminal receipt after lost transport reconciles authoritative result',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:2}));c.at(500);c.s.transport('lost');c.at(1200);c.s.consume(event(2,'writer','complete',{duration_ms:1030}));assert.equal(c.attempt().status,'completed');assert.equal(c.time().kind,'recorded');assert.equal(c.time().elapsed_ms,1030);
});
check('Old request loss and receipts cannot affect a newer journal',()=>{
 const c=controlled();c.s.start('new-request');c.s.consume({...event(1,'writer','enter',{elapsed_ms:1}),request_id:'new-request'});c.at(300);c.s.transport('lost','old-request');c.s.consume({...event(2,'writer','failed'),request_id:'old-request'});assert.equal(c.attempt().status,'running');assert.equal(c.time().elapsed_ms,201);
 c.s.transport('lost','new-request');assert.equal(c.attempt().status,'unknown');
});
check('Finishing without terminal data freezes estimates and cannot revive on enter',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:2}));c.at(350);c.s.finish('unknown');c.at(900);c.s.consume(event(2,'writer','enter',{elapsed_ms:800}));assert.equal(c.time().elapsed_ms,252);assert.equal(c.time().live,false);assert.equal(c.attempt().status,'unknown');
 c.s.consume(event(3,'writer','failed',{duration_ms:810}));assert.equal(c.time().elapsed_ms,810);assert.equal(c.time().kind,'recorded');
});
check('Observed failures and cancellation keep their recorded attempt durations',()=>{
 for(const status of ['failed','cancelled']){const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:2}));c.at(700);c.s.consume(event(2,'writer',status,{duration_ms:590}));assert.equal(c.time().kind,'recorded');assert.equal(c.time().elapsed_ms,590);assert.equal(c.attempt().status,status);}
});
check('No boundary or router receives timing from fabricated or legacy fields',()=>{
 const s=create(descriptor);s.consume(event(1,'START','enter',{elapsed_ms:200}));s.consume(event(2,'END','complete',{duration_ms:300}));assert.ok(!s.snapshot().nodes.START);assert.ok(!s.snapshot().nodes.END);
 s.consume(event(3,'route_after_guardrail','selected',{kind:'route',target:'planner',duration_ms:30}));const router=s.snapshot().nodes['route:route_after_guardrail'];assert.equal(router.duration_ms,null);assert.equal(timingFor(router.attempts[0]).kind,'unknown');
 s.hydrate({node_timings_ms:{START:100,END:100,'route:route_after_guardrail':200,writer:50}});assert.ok(!s.snapshot().nodes.START);assert.ok(!s.snapshot().nodes.END);assert.equal(s.snapshot().nodes.writer.duration_ms,50);assert.equal(s.snapshot().nodes.writer.status,'unknown');
});
check('History remains bounded without dropping concurrent active attempts',()=>{
 const c=controlled();for(let i=1;i<=25;i++)c.s.consume(event(i,'writer','enter',{attempt_id:'a'+i,attempt_number:i,elapsed_ms:0}));assert.equal(c.s.snapshot().nodes.writer.attempts.length,25);
 for(let i=1;i<=25;i++)c.s.consume(event(25+i,'writer','complete',{attempt_id:'a'+i,attempt_number:i,duration_ms:i}));assert.equal(c.s.snapshot().nodes.writer.attempts.length,20);c.s.consume(event(99,'writer','enter',{attempt_id:'a1',elapsed_ms:1000}));assert.equal(c.s.snapshot().nodes.writer.attempts.length,20);assert.equal(c.s.snapshot().nodes.writer.status,'completed');
});
check('Run identity changes on start and stays stable when request scope arrives',()=>{
 const c=controlled();const idle=c.s.snapshot().run.id;c.s.start();const first=c.s.snapshot().run.id;assert.notEqual(idle,first);c.s.consume(event(1,'writer','enter'));assert.equal(c.s.snapshot().run.id,first);c.s.transport('connected','request-a');assert.equal(c.s.snapshot().run.id,first);assert.equal(c.s.snapshot().run.request_id,'request-a');c.s.start('request-b');assert.notEqual(c.s.snapshot().run.id,first);assert.equal(c.s.snapshot().run.request_id,'request-b');
});
check('Pure timing helper clamps backward clocks and leaves anchors untouched',()=>{
 const a={timing:{kind:'estimated',anchor_ms:20,anchor_mono_ms:100,live:true,origin:'server_monotonic'}},before=JSON.stringify(a);assert.equal(timingFor(a,90).elapsed_ms,20);assert.equal(timingFor(a,140).elapsed_ms,60);assert.equal(JSON.stringify(a),before);assert.equal(timingFor({}).elapsed_ms,null);
});
check('Transport notifications cannot disturb a final recorded run',()=>{
 const c=controlled();c.s.consume(event(1,'writer','complete',{duration_ms:200}));c.s.finish('completed');const before=c.s.snapshot();c.s.transport('lost');c.s.transport('connected');assert.deepEqual(c.s.snapshot(),before);assert.equal(c.time().kind,'recorded');
});
check('A completed overlapping attempt cannot hide another attempt with lost status',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{attempt_id:'one',attempt_number:1,elapsed_ms:0}));c.s.consume(event(2,'writer','complete',{attempt_id:'two',attempt_number:2,duration_ms:10}));c.at(400);c.s.transport('lost');assert.equal(c.s.snapshot().nodes.writer.status,'unknown');assert.equal(c.s.snapshot().nodes.writer.reason,'Live status lost');assert.equal(c.attempt(1).status,'completed');
 c.s.consume(event(3,'writer','complete',{attempt_id:'one',attempt_number:1,duration_ms:280}));assert.equal(c.s.snapshot().nodes.writer.status,'completed');assert.equal(c.s.snapshot().nodes.writer.duration_ms,10);
});
check('Late timing metadata fills missing ordinal without reviving terminal state',()=>{
 const c=controlled();c.s.consume(event(1,'writer','complete',{duration_ms:null}));c.s.consume(event(2,'writer','complete',{attempt_number:7,duration_ms:30}));assert.equal(c.attempt().attempt_number,7);assert.equal(c.attempt().status,'completed');assert.equal(c.time().kind,'recorded');
});
check('Legacy executable recorded duration takes precedence without changing unknown outcome',()=>{
 const s=create(descriptor);s.hydrate({node_timings_ms:{writer:125.5}});const n=s.snapshot().nodes.writer;assert.equal(n.status,'unknown');assert.deepEqual(timingFor(n),{kind:'recorded',elapsed_ms:125.5,live:false,origin:'recorded_duration'});
 assert.equal(timingFor({duration_ms:25,timing:{kind:'estimated',anchor_ms:100,anchor_mono_ms:0,live:true}},500).elapsed_ms,25);
});
check('Absent monotonic API never falls back to wall-clock timing',()=>{
 const sandbox={module:{exports:{}},Date:{now(){throw Error('wall clock must not run');}}};vm.runInNewContext(fs.readFileSync('assets/legion/playbook-state.js','utf8'),sandbox);
 const {create:make,timingFor:read}=sandbox.module.exports,s=make(descriptor);s.consume(event(1,'writer','enter'));let a=s.snapshot().nodes.writer.attempts[0];assert.equal(read(a).kind,'unknown');assert.equal(read(a).live,false);
 const t=make(descriptor);t.consume(event(1,'writer','enter',{elapsed_ms:8}));a=t.snapshot().nodes.writer.attempts[0];assert.equal(read(a).kind,'estimated');assert.equal(read(a).elapsed_ms,8);assert.equal(read(a).live,false);
});
check('EOF finish preserves lost status and connected alone cannot revive attempts',()=>{
 const c=controlled();c.s.start('request-a');c.s.consume(event(1,'writer','enter',{elapsed_ms:3}));c.at(500);c.s.transport('lost','request-a');c.s.finish('unknown');c.at(900);c.s.transport('connected','request-a');assert.equal(c.s.snapshot().run.label,'Live status lost');assert.equal(c.s.snapshot().run.reason,'Live status lost');assert.equal(c.attempt().status,'unknown');assert.equal(c.time().elapsed_ms,403);assert.equal(c.time().live,false);
 c.s.consume(event(2,'writer','enter',{elapsed_ms:850}));assert.equal(c.time().live,true);assert.equal(c.attempt().status,'running');assert.equal(c.s.snapshot().run.label,'Observed graph execution');
});
check('Previously unseen delayed entry after final response cannot start a live timer',()=>{
 const c=controlled();c.s.start();c.s.finish('completed');c.at(900);c.s.consume(event(1,'writer','enter',{elapsed_ms:5}));assert.equal(c.attempt().status,'unknown');assert.equal(c.time().elapsed_ms,5);assert.equal(c.time().live,false);assert.equal(c.s.snapshot().run.status,'completed');
 c.s.consume(event(2,'writer','complete',{duration_ms:350}));assert.equal(c.time().kind,'recorded');assert.equal(c.time().elapsed_ms,350);
});
check('Missing terminal duration remains explicitly marked as unavailable',()=>{
 const c=controlled();c.s.consume(event(1,'writer','enter',{elapsed_ms:5}));c.at(600);c.s.consume(event(2,'writer','complete',{duration_ms:null}));assert.equal(c.attempt().reason,'Final duration unavailable');assert.equal(c.time().kind,'estimated');assert.equal(c.time().live,false);c.s.consume(event(3,'writer','complete',{duration_ms:490}));assert.equal(c.attempt().reason,undefined);assert.equal(c.time().kind,'recorded');
});
check('Explicit writer deferral retains controller duration without claiming successful inference',()=>{
 const s=create(descriptor);s.start('deferred-request');s.consume(event(1,'writer','enter'));s.consume(event(2,'writer','complete',{duration_ms:216,output_excerpt:{supported:false,validation_ok:false,writer_inference_dispatched:false,writer_controller_disposition:'deferred'}}));s.hydrate({supported:false,execution_status:'not_executed',semantic_clarification:{required:true},actual_model_calls:[]});const n=s.snapshot().nodes.writer;assert.equal(n.status,'deferred');assert.equal(n.duration_ms,216);assert.equal(n.inference_dispatched,false);assert.equal(n.execution_type,'Writer controller (no inference)');assert(!n.model);assert(n.reason.includes('Awaiting clarification'));assert.equal(n.attempts[0].status,'deferred');
});
check('Denied writer controller is blocked with no model while ordinary completion is unchanged',()=>{
 const s=create(descriptor);s.consume(event(1,'writer','complete',{duration_ms:7,output_excerpt:{writer_inference_dispatched:false,writer_controller_disposition:'blocked'}}));assert.equal(s.snapshot().nodes.writer.status,'blocked');assert.equal(s.snapshot().nodes.writer.inference_dispatched,false);const normal=create(descriptor);normal.consume(event(1,'writer'));assert.equal(normal.snapshot().nodes.writer.status,'completed');assert.equal(normal.snapshot().nodes.writer.inference_dispatched,undefined);
});
check('Writer disposition hints without explicit no-inference proof do not change node receipts',()=>{
 const s=create(descriptor);s.consume(event(1,'writer','complete',{output_excerpt:{writer_controller_disposition:'deferred'}}));assert.equal(s.snapshot().nodes.writer.status,'completed');assert.equal(s.snapshot().nodes.writer.execution_type,'Backend node');
});
check('A later actual writer attempt clears prior controller deferral without rewriting history',()=>{
 const s=create(descriptor);s.start('same-request');s.consume(event(1,'writer','complete',{attempt_id:'deferred',attempt_number:1,output_excerpt:{writer_inference_dispatched:false,writer_controller_disposition:'deferred'}}));s.consume(event(2,'writer','enter',{attempt_id:'actual',attempt_number:2}));s.consume(event(3,'writer','complete',{attempt_id:'actual',attempt_number:2,duration_ms:310}));s.hydrate({actual_model_calls:[{role:'query_writer',model:'recorded-writer'}]});const n=s.snapshot().nodes.writer;assert.equal(n.status,'completed');assert.equal(n.inference_dispatched,undefined);assert.equal(n.execution_type,'Model inference');assert.equal(n.model,'recorded-writer');assert.equal(n.attempts[0].status,'deferred');assert.equal(n.attempts[0].inference_dispatched,false);
});
check('Historical journal hydration attributes recorded models without inventing timing visits or delivery',()=>{
 const s=create(descriptor);s.consume(event(1,'writer','complete',{duration_ms:80}));s.hydrate({supported:true,execution_status:'complete',results_complete:true,node_timings_ms:{planner:900},packaging_duration_ms:24,actual_model_calls:[{role:'query_writer',model:'saved-writer'}]},{historical:true});const view=s.snapshot();assert.equal(view.nodes.writer.status,'completed');assert.equal(view.nodes.writer.model,'saved-writer');assert(!view.nodes.planner?.observed);assert(!view.lifecycle.delivery);assert(!view.lifecycle.package_response);
});
check('Analysis controller completion cannot claim a valid analysis or hide recorded model failures',()=>{
 for(const status of ['unavailable','invalid','partial']){const s=create(descriptor);s.consume(event(1,'security_evidence_review','complete',{duration_ms:77,output_excerpt:{analysis_status:status}}));s.hydrate({investigation_id:'own',supported:true,execution_status:'complete',results_complete:true,actual_model_calls:[{node_id:'physical-primary',role:'evidence_reviewer',model:'recorded-analyst',success:false,investigation_id:'own',metrics:{graph_node:'security_evidence_review'}},{node_id:'security_evidence_review',model:'foreign',success:true,investigation_id:'other'}]},{historical:true});const n=s.snapshot().nodes.security_evidence_review;assert.equal(n.status,'analysis_'+status);assert.equal(n.duration_ms,77);assert.equal(n.model,'recorded-analyst');assert.deepEqual(n.recorded_call_outcomes,{succeeded:0,failed:1,unknown:0});assert(n.reason.includes('Search execution is reported separately'));assert.equal(s.snapshot().run.status,'completed');}
});
check('Tool dispatches require exact graph attribution and never fabricate visits or model calls',()=>{
 const s=create(descriptor);s.start('tools');s.consume({...event(1,'semantic_candidate_select'),request_id:'tools'});
 const result={request_id:'tools',actual_mcp_dispatches:{total_dispatched:4,calls:[
  {graph_node:'semantic_candidate_select',tool:'splunk_run_query',purpose:'candidate_answer_search',status:'completed',duration_ms:150,row_limit:100,query:'PRIVATE'},
  {graph_node:'discovery_step',tool:'splunk_run_query',purpose:'sample',status:'failed'},
  {purpose:'candidate_answer_search',tool:'splunk_run_query',status:'completed'},
  {graph_node:'execution',tool:'splunk_run_query',status:'completed'}]}};
 s.hydrate(result);s.hydrate(result);const v=s.snapshot();assert.equal(v.nodes.semantic_candidate_select.recorded_tool_calls.length,1);assert.equal(v.nodes.semantic_candidate_select.model,undefined);assert.equal(v.nodes.discovery_step.observed,false);assert.equal(v.nodes.run_tool,undefined);assert.equal(v.run.tool_ledger.attributed,2);assert.equal(v.run.tool_ledger.unattributed,2);assert.equal(v.run.tool_ledger.complete,true);assert(!JSON.stringify(v).includes('PRIVATE'));
 const before=s.snapshot();assert.equal(s.hydrate({...result,request_id:'foreign'}),false);assert.deepEqual(s.snapshot(),before);
});
check('Legacy and bounded tool receipts retain missing attribution without claiming zero execution',()=>{
 const s=create(descriptor);s.hydrate({actual_mcp_dispatches:{total_dispatched:140,dropped:4,calls:Array.from({length:136},()=>({tool:'splunk_run_query',purpose:'answer',status:'completed'}))}});const ledger=s.snapshot().run.tool_ledger;assert.equal(ledger.retained,128);assert.equal(ledger.omitted,12);assert.equal(ledger.unattributed,128);assert.equal(ledger.complete,false);
 s.hydrate({actual_mcp_dispatches:{calls:[]}});assert.equal(s.snapshot().run.tool_ledger.total_dispatched,null);assert.equal(s.snapshot().run.tool_ledger.complete,false);
 s.hydrate({actual_mcp_dispatches:{total_dispatched:0,calls:[]}});assert.equal(s.snapshot().run.tool_ledger.complete,true);
});
check('Candidate reuse requires explicit execution flags and a recorded run_tool visit',()=>{
 const s=create(descriptor);s.start('reuse');const body={request_id:'reuse',execution_reused:true,execution_origin:'complete_candidate_probe',actual_mcp_dispatches:{total_dispatched:1,calls:[{graph_node:'semantic_candidate_select',tool:'splunk_run_query',status:'completed'}]}};
 s.hydrate(body);assert(!s.snapshot().nodes.run_tool?.result_reused);s.consume({...event(2,'run_tool'),request_id:'reuse'});s.hydrate(body);assert.equal(s.snapshot().nodes.run_tool.result_reused,true);assert.equal(s.snapshot().nodes.run_tool.recorded_tool_calls,undefined);assert(s.snapshot().nodes.run_tool.result_note.includes('completed candidate search result'));
 s.hydrate({...body,execution_reused:false});assert.equal(s.snapshot().nodes.run_tool.result_reused,undefined);s.hydrate({...body,execution_origin:'suggested'});assert.equal(s.snapshot().nodes.run_tool.result_reused,undefined);
});
check('Failure diagnostics keep attributed tool failures distinct from model failures',()=>{
 const s=create(descriptor);s.start('failed-tool');s.hydrateFailure({request_id:'failed-tool',code:'TIMEOUT',failed_stage:'discovery_step',actual_mcp_dispatches:{total_dispatched:1,calls:[{graph_node:'discovery_step',tool:'splunk_run_query',status:'timeout'}]}});const v=s.snapshot();assert.equal(v.nodes.discovery_step.status,'failed');assert.equal(v.nodes.discovery_step.recorded_tool_calls[0].status,'timeout');assert.equal(v.nodes.discovery_step.model,undefined);assert.equal(v.run.tool_ledger.attributed,1);
});
console.log(JSON.stringify({passed,failed:0}));
check('Dispatch and retrieval stay on their owning attempt through retries and overlapping branches',()=>{
  const s=create(descriptor);
  const op=(seq,node,phase,id,role,model,attempt_id=node+':1')=>event(seq,node,phase,{
    kind:'operation',operation:role==='retrieval'?'rag':'llm',operation_id:id,role,model,attempt_id
  });
  s.consume(event(1,'writer','enter'));
  s.consume(op(2,'writer','enter','references','retrieval'));
  s.consume(op(3,'writer','complete','references','retrieval'));
  s.consume(op(4,'writer','enter','first','writer','first-model'));
  s.consume(op(5,'writer','failed','first','writer','first-model'));
  s.consume(op(6,'writer','enter','retry','writer','retry-model'));
  s.consume(event(7,'security_review','enter'));
  s.consume(op(8,'security_review','enter','parallel','security_reviewer','parallel-model'));
  let nodes=s.snapshot().nodes;
  assert.deepEqual(nodes.writer.attempts[0].operations.map(op=>op.status),['completed','failed','running']);
  assert.equal(nodes.security_review.attempts[0].operations[0].model,'parallel-model');
  s.consume(event(10,'writer','complete'));
  s.consume(op(9,'writer','complete','retry','writer','retry-model'));
  assert.equal(s.snapshot().nodes.writer.attempts[0].operations[2].status,'completed');
  s.transport('lost');
  assert.equal(s.snapshot().nodes.security_review.attempts[0].operations[0].status,'unknown');
});
check('Saved receipts preserve dispatch, response model and sub-centisecond operation boundaries',()=>{
 const s=create(descriptor);s.start('owned');
 s.consume(event(1,'writer','enter',{assigned_models:{writer:'assignment'},run_elapsed_ms:10}));
 const receipt={kind:'operation',operation:'llm',role:'query_writer',operation_id:'sent',model:'selected'};
 s.consume(event(2,'writer','enter',{...receipt,run_elapsed_ms:11}));
 s.consume(event(3,'writer','complete',{...receipt,run_elapsed_ms:14.33,duration_ms:3.33,serving_model:'response-model'}));
 s.consume(event(4,'writer','complete',{run_elapsed_ms:16,duration_ms:6}));
 s.hydrate({actual_model_calls:[
  {id:'sent',metrics:{graph_node:'writer',response_model:'response-model'},model:'selected',dispatched:true,success:true},
  {id:'queue-failure',metrics:{graph_node:'writer'},model:'never-served',dispatched:false,success:false}
 ]});
 const snap=s.snapshot(),a=snap.nodes.writer.attempts[0],op=a.operations[0];
 assert.equal(snap.assigned_models.writer,'assignment');assert.equal(a.operations.length,1);
 assert.equal(op.model,'response-model');assert.equal(op.requested_model,'selected');assert.equal(op.started_run_ms,11);
 assert.equal(op.finished_run_ms,14.33);assert.equal(timingFor(op).elapsed_ms,3.33);
 assert.equal(snap.nodes.writer.legacy_operations,undefined);assert.equal(snap.nodes.writer.model,'response-model');
});
check('A missing terminal operation duration remains unavailable',()=>{
 const s=create(descriptor);
 const op={kind:'operation',operation:'splunk',operation_id:'transport',role:'splunk_run_query'};
 s.consume(event(1,'run_tool','enter',op));s.consume(event(2,'run_tool','unknown',{...op,duration_ms:null}));
 const attempt=s.snapshot().nodes.run_tool.attempts[0];
 assert.equal(attempt.operations[0].status,'unknown');assert.equal(timingFor(attempt.operations[0]).elapsed_ms,null);
});
check('Writer path stays separate from the terminal query provenance and frozen assignment',()=>{
 const store=create(descriptor);
 store.start('writer-path');
 store.consume(event(1,'writer','complete',{
  output_excerpt:{writer_source:'writer_model',writer_path:'model'}
 }));
 const result={request_id:'writer-path',supported:true,execution_status:'complete',
  playbook_assigned_models:{writer:'AssignedModel'},
  playbook_writer:{writer_source:'analytical_plan_compiler',writer_path:'deterministic'}};
 assert.equal(store.hydrate(result),true);
 const snap=store.snapshot();
 assert.equal(snap.assigned_models.writer,'AssignedModel');
 assert.equal(snap.nodes.writer.writer_path,'model');
 assert.equal(snap.nodes.writer.final_writer_path,'deterministic');
 assert(!snap.nodes.writer.model);

 const historical=create(descriptor);
 historical.hydrate({...result,playbook_writer:{writer_source:'saved_query_library',writer_path:'reused'}},{historical:true});
 assert.equal(historical.snapshot().nodes.writer.writer_path,'reused');
 assert(!historical.snapshot().nodes.writer.observed);
});
