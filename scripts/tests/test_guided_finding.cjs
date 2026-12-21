'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs'),path=require('node:path');
const context=vm.createContext({window:{LegionInvestigationView:require('../../assets/legion/investigation-view.js')},document:{readyState:'loading',addEventListener(){}}});
vm.runInContext(fs.readFileSync(path.join(__dirname,'../../assets/legion/investigation-workspace.js'),'utf8'),context);
const headline=context.window.LegionCaseWorkspace.headline;
test('zero and unsuccessful searches cannot become a positive finding',()=>{
 assert.equal(headline({rows_returned:1,execution_status:'complete',results_complete:true,requested_answer_complete:true,investigation:{evidence:{query:{executed:true,answer_supported:true,result_meaning:{kind:'scalar_event_count',value:0}}}}},'completed'),'No matching event records found');
 assert.equal(headline({execution_status:'not_executed',rows_returned:0},'partial'),'No supported answer yet');
 for(const status of ['running','clarification','failed','cancelled'])assert.doesNotMatch(headline({rows_returned:99},status),/99|matching|returned/);
});
test('record kind is stated only when every returned record has consistent saved definition evidence',()=>{
 const evidence={query:{executed:true,answer_supported:true},records:[{id:'r1'},{id:'r2'}],source_definitions:[{record_id:'r1',definition:{name:'Sysmon Process Create'}},{record_id:'r2',definition:{name:'Sysmon Process Create'}}]};
 const result={execution_status:'complete',results_complete:true,requested_answer_complete:true,rows_returned:2,investigation:{evidence}};
 assert.equal(headline(result,'completed'),'2 Sysmon Process Create records returned');
 evidence.source_definitions[1].definition.name='Sysmon Network Connection';assert.equal(headline(result,'completed'),'2 result rows returned');
 evidence.source_definitions.pop();assert.equal(headline(result,'completed'),'2 result rows returned');
 result.rows_returned=20;assert.equal(headline(result,'completed'),'20 result rows returned');
});
test('completed scoped zero remains a scoped finding with incomplete source coverage',()=>{
 const result={rows_returned:0,supported:true,execution_status:'complete',results_complete:true,requested_answer_complete:false,executed_scope_answer_complete:true,partial_findings_supported:true,outcome:{code:'incomplete',success:false},investigation:{evidence:{query:{executed:true,answer_supported:true,result_meaning:{kind:'scalar_event_count',value:0}}}}};
 assert.equal(headline(result,'partial'),'No matching event records found in searched sources');
 result.execution_status='incomplete';assert.equal(headline(result,'partial'),'Partial evidence is available');
});
test('failed logon phrasing uses the verified count within the searched scope',()=>{
 const records=[{fields:{host:'TEST-HOST',EventCode:'4625'}}];
 const completeness={results_complete:true,rows_returned:1,total_rows:1};
 const query={executed:true,answer_supported:true,completeness,spl:'search EventCode="4625" | head 100'};
 const result={execution_status:'complete',results_complete:true,requested_answer_complete:false,
  executed_scope_answer_complete:true,partial_findings_supported:true,outcome:{code:'incomplete',success:false},
  rows_returned:1,analytical_completion:{passed:true,captured:{required_literals:[{kind:'result_shape',value:'records'}]},
   intent_scope:{passed:true,transformations:[]}},
  investigation:{finding_context:{kind:'windows_failed_logons'},evidence:{query,records}}};
 assert.equal(headline(result,'partial'),'Failed logon recorded on TEST-HOST');

 delete completeness.total_rows;
 assert.equal(headline(result,'partial'),'Failed authentication recorded on TEST-HOST');

 records.push(records[0]);
 result.rows_returned=2;
 Object.assign(completeness,{rows_returned:2,total_rows:2});
 assert.equal(headline(result,'partial'),'Failed logons recorded on TEST-HOST');

 completeness.preview_limited=true;
 assert.equal(headline(result,'partial'),'Failed authentication recorded on TEST-HOST');
});
