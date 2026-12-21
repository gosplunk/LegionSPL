/* Actual shared request outcome + receipt journal; no model/search/network. */
'use strict';
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),cp=require('node:child_process');
const window={};const context=vm.createContext({window,console});
for(const name of ['investigation-trail.js','playbook-state.js'])vm.runInContext(fs.readFileSync('assets/legion/'+name,'utf8'),context,{filename:name});
const classify=window.LegionInvestigationTrail.classifyOutcome;
const descriptor=JSON.parse(cp.execFileSync('.venv/bin/python',['-c','import json;from playbook_topology import describe_playbook_topology;print(json.dumps(describe_playbook_topology()))'],{env:{...process.env,PYTHONPATH:'scripts'},encoding:'utf8'}));
let count=0;function check(name,fn){fn();count++;console.log('PASS '+name);}
check('Technical summary and delivery completion do not imply a search succeeded',()=>{
 const store=window.LegionPlaybookState.create(descriptor);store.start();
 store.consume({node:'summarize',observation:{confirmed:true,id:'summary',run_id:'r',sequence:1,kind:'node',node:'summarize',phase:'complete',duration_ms:9}});
 const result={supported:false,execution_status:'not_executed',semantic_clarification:{required:true,prompt:'Which authentication source?'},outcome:{code:'clarification'},actual_model_calls:[],actual_mcp_dispatches:{total_dispatched:0,calls:[]}};
 store.hydrate(result);const snapshot=store.snapshot();
 assert.equal(classify(result).status,'clarification');assert.equal(snapshot.run.status,'clarification');assert.equal(snapshot.run.label,'Awaiting clarification');
 assert.equal(snapshot.nodes.summarize.status,'completed');assert.equal(snapshot.lifecycle.delivery.status,'completed');assert.equal(snapshot.nodes.run_tool,undefined);
});
check('HTTP completion and success prose without execution facts remain unknown',()=>{
 const store=window.LegionPlaybookState.create(descriptor);store.start();store.hydrate({outcome:{code:'complete',success:true,label:'Complete'}});
 assert.equal(store.snapshot().run.status,'unknown');assert.equal(store.snapshot().nodes.run_tool,undefined);
});
check('Actual safety rejection has priority over a stale clarification flag',()=>{
 const result={execution_status:'not_executed',semantic_clarification:{required:true},semantic_disposition:{guardrail_disposition:'safety_block'},outcome:{code:'refusal'}};
 const store=window.LegionPlaybookState.create(descriptor);store.start();store.hydrate(result);
 assert.equal(classify(result).status,'blocked');assert.equal(store.snapshot().run.status,'blocked');
});
check('Writer timeout retains completed planner and current model without executing later nodes',()=>{
 const store=window.LegionPlaybookState.create(descriptor);store.start();store.hydrateFailure({code:'TIMEOUT',investigation_id:'current',failed_stage:'writer',completed_stages:[{stage:'guardrail',duration_ms:2},{stage:'planner',duration_ms:100}],actual_model_calls:[{role:'planner',model:'assigned-planner',investigation_id:'current'},{role:'writer',model:'assigned-writer',investigation_id:'current'},{role:'writer',model:'unrelated-model',investigation_id:'other'}]});
 const snapshot=store.snapshot();assert.equal(snapshot.run.status,'failed');assert.equal(snapshot.nodes.planner.status,'completed');assert.equal(snapshot.nodes.planner.duration_ms,100);assert.equal(snapshot.nodes.writer.status,'failed');assert.equal(snapshot.nodes.writer.model,'assigned-writer');assert.equal(snapshot.nodes.run_tool,undefined);assert.equal(snapshot.lifecycle.delivery,undefined);
});
check('Complete zero result search remains completed and differs from no execution',()=>{
 const completed={supported:true,execution_status:'complete',selected_tool:'splunk_run_query',results_complete:true,rows_returned:0,outcome:{code:'complete',success:true}};
 assert.equal(classify(completed).searchExecuted,true);assert.equal(classify(completed).status,'completed');assert.equal(classify({...completed,supported:false,execution_status:'not_executed',outcome:{code:'not_executed'}}).status,'blocked');
});
check('Explicit skipped receipt stays skipped during clarification',()=>{
 const store=window.LegionPlaybookState.create(descriptor);store.start();store.consume({node:'writer',skipped:true});store.hydrate({supported:false,execution_status:'not_executed',semantic_clarification:{required:true},skipped_nodes:['writer']});assert.equal(store.snapshot().nodes.writer.status,'skipped');
});
console.log(`${count} request status/journal checks passed`);
