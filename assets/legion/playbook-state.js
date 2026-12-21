/* One receipt journal owned by the existing RuntimeRail, shared with its map.
 * No state from sequence position, percentages, configured models or hints. */
(function(global){
 'use strict';
 const finite=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0?value:null;
 const text=(v,max=180)=>typeof v==='string'?v.slice(0,max):'';
 const terminal=status=>['completed','blocked','failed','cancelled','clarification','deferred','not_executed','partial','analysis_unavailable','analysis_invalid','analysis_partial'].includes(status);
 const writerPaths=new Set(['deterministic','reused','model','bypass']);
 const clock=()=>global.performance&&typeof global.performance.now==='function'?global.performance.now():null;
 function timingFor(attempt,now=clock()){
  const recorded=finite(attempt?.duration_ms);
  if(recorded!==null)return{kind:'recorded',elapsed_ms:recorded,live:false,origin:'recorded_duration'};
  const timing=attempt?.timing;
  if(!timing||!['estimated','recorded'].includes(timing.kind)||finite(timing.anchor_ms)===null)return{kind:'unknown',elapsed_ms:null,live:false,origin:'unavailable'};
  const live=timing.kind==='estimated'&&timing.live===true&&finite(timing.anchor_mono_ms)!==null&&finite(now)!==null;
  const interval=live?Math.max(0,now-timing.anchor_mono_ms):0;
  return{kind:timing.kind,elapsed_ms:timing.anchor_ms+interval,live,origin:timing.origin};
 }
 const aliases={query_planner:'planner',plan:'planner',query_writer:'writer',spl_writer:'writer',validation:'validate_final_plan',execution:'run_tool',summary:'summarize',final_summary:'summarize',analyst_reviewer:'spl_validate',security_reviewer:'security_review',peer_reviewer:'peer_review',peer_reviewer_1:'peer_review',peer_reviewer_2:'peer_review_2'};
 function create(descriptor,{now=clock}={}){
  const definitions=new Map((descriptor.nodes||[]).map(n=>[n.id,n]));
  const routes=new Map((descriptor.routes||[]).map(r=>[r.id,r]));
  let assignedModels={},nodes={},edges={},lifecycle={},run={status:'idle',label:'No run observed'},profile='',seen=new Set(),sessions=new Map(),attempts=new Map(),requestId='',runSerial=0,ended=false,hasRun=false,truncated=false;
  function adoptAssignments(values){
   for(const [id,name] of Object.entries(values||{})){
    if(definitions.get(id)?.graph_node && typeof name==='string' && name.length<=512 && !name.includes('://'))assignedModels[id]=name;
   }
  }
  function node(id){return nodes[id]||(nodes[id]={observed:false,status:'waiting',duration_ms:null,attempts:[]});}
  function canonical(raw){const id=String(raw||'');return definitions.has(id)?id:(definitions.has(aliases[id])?aliases[id]:'');}
  function edgeSeen(edge,reason){if(!edge)return;edges[edge.id]={observed:true,status:'taken',reason:text(reason),count:(edges[edge.id]?.count||0)+1};}
  function reset(){runSerial++;assignedModels={};nodes={};edges={};lifecycle={};seen=new Set();sessions=new Map();attempts=new Map();requestId='';ended=false;hasRun=false;truncated=false;profile='';run={status:'idle',label:'No run observed'};}
  function start(id=''){reset();requestId=text(id,130);hasRun=true;run={status:'running',label:'Waiting for execution receipts'};}
  function freeze(attempt){
   const value=timingFor(attempt,now());
   attempt.timing={kind:value.kind,anchor_ms:value.elapsed_ms,anchor_mono_ms:null,live:false,origin:value.origin};
  }
  function sync(n){
   if(!n.attempts.length)return;
   const history=n.attempts.filter(a=>a.terminal_observed||a.closed).slice(-20),keep=new Set(history);
   // Bound terminal history without evicting an overlapping active attempt.
   n.attempts=n.attempts.filter(a=>!a.terminal_observed&&!a.closed||keep.has(a));
   const newer=(a,b)=>b.session_order!==a.session_order?b.session_order>a.session_order:
    a.attempt_number&&b.attempt_number&&a.attempt_number!==b.attempt_number?b.attempt_number>a.attempt_number:(b.sequence??-1)>(a.sequence??-1);
   const running=n.attempts.filter(a=>a.status==='running'),unresolved=n.attempts.filter(a=>a.status==='unknown'&&(a.transport_lost||a.closed&&!a.terminal_observed));
   const latest=(running.length?running:unresolved.length?unresolved:n.attempts).reduce((a,b)=>newer(a,b)?b:a);
   n.current_attempt_key=latest.key;
   n.status=running.length?'running':unresolved.length?'unknown':latest.status;n.duration_ms=running.length||unresolved.length?null:latest.duration_ms;
   n.execution_type=latest.execution_type;n.inference_dispatched=latest.inference_dispatched;n.output_excerpt=latest.output_excerpt;n.error_type=latest.error_type;n.reason=latest.reason||'';
   if(latest.node==='writer'){
    n.writer_path=latest.output_excerpt?.writer_path;
    n.writer_source=latest.output_excerpt?.writer_source;
   }
  }
  function consume(event={}){
   const eventRequest=text(event.request_id,130);if(eventRequest&&requestId&&eventRequest!==requestId)return;if(eventRequest&&!requestId)requestId=eventRequest;
   if(event.review_profile)profile=text(event.review_profile,32);
   const receipt=event.observation;
   if(!receipt||receipt.confirmed!==true){
    const id=canonical(event.node||event.stage);
    if(id){const n=node(id);if(!n.observed&&event.skipped===true){n.status='skipped';n.reason='Explicitly reported skipped';}
     else if(!n.observed&&event.phase!=='complete'){n.status='unknown';n.reason='Reported stage hint; execution not confirmed';}}
    return;
   }
   const receiptId=text(receipt.id,130);if(!receiptId||seen.has(receiptId))return;
   if(seen.size>=4096){truncated=true;return;}seen.add(receiptId);hasRun=true;
   if(run.status==='idle')run={...run,status:'running',label:'Observed graph execution'};
   const sessionId=text(receipt.run_id,100)||'current';
   if(!sessions.has(sessionId))sessions.set(sessionId,{order:sessions.size,completed:new Set(),entered:new Set(),directSeen:new Set()});const session=sessions.get(sessionId);
   function reconcileDirect(){for(const e of descriptor.graph_edges||[]){if(e.kind!=='direct'||!session.completed.has(e.source)||!session.entered.has(e.target)||session.directSeen.has(e.id))continue;session.directSeen.add(e.id);edgeSeen(e,'Recorded entry and unconditional predecessor completion');}}
   if(receipt.kind==='route'){
    const routing=routes.get(receipt.node),target=canonical(receipt.target);if(!routing||!target||!routing.branches.some(b=>b.target===target))return;
    const id=routing.decision_id,n=node(id),reason=text(receipt.reason)||`${routing.id} returned ${target}`;n.observed=true;n.status='completed';n.execution_type='Conditional routing';
    if((finite(receipt.sequence)||0)>=(n.sequence||0)){n.reason=reason;n.target=target;n.sequence=finite(receipt.sequence)||0;}
    n.attempts.push({id:receiptId,key:JSON.stringify([sessionId,id,receiptId]),run_id:sessionId,node:id,observed:true,status:'completed',reason,duration_ms:null,sequence:finite(receipt.sequence)});n.attempts.sort((a,b)=>(a.sequence||0)-(b.sequence||0));n.attempts=n.attempts.slice(-20);
    for(const e of descriptor.edges||[]){if(e.source===routing.source_node&&e.target===id)edgeSeen(e,reason);if(e.source===id&&e.target===target)edgeSeen(e,reason);}
    for(const e of descriptor.graph_edges||[])if(e.source===routing.source_node&&e.target===target&&e.kind==='conditional')edgeSeen(e,reason);
    return;
   }
   const id=canonical(receipt.node);if(!id||!['node','operation'].includes(receipt.kind)||definitions.get(id)?.graph_node!==true)return;const n=node(id),phase=receipt.phase;
   if(!['enter','complete','failed','cancelled'].includes(phase)&&!(receipt.kind==='operation'&&phase==='unknown'))return;
   const attemptId=text(receipt.attempt_id,100)||receiptId,key=JSON.stringify([sessionId,id,attemptId]);let attempt=attempts.get(key);
   if(!attempt){attempt={id:attemptId,key,run_id:sessionId,node:id,request_id:eventRequest||requestId,session_order:session.order,observed:true,status:'unknown',duration_ms:null,sequence:-1,timing:{kind:'unknown',anchor_ms:null,anchor_mono_ms:null,live:false,origin:'unavailable'}};attempts.set(key,attempt);n.attempts.push(attempt);}
   const sequence=finite(receipt.sequence);
   const number=receipt.attempt_number;if(Number.isSafeInteger(number)&&number>0&&!attempt.attempt_number)attempt.attempt_number=number;
   if(receipt.kind==='operation'){
    const operationId=text(receipt.operation_id,130);
    if(!operationId||!['llm','rag','splunk'].includes(receipt.operation)||!['enter','complete','failed','cancelled','unknown'].includes(phase))return;
    const operations=attempt.operations||(attempt.operations=[]);
    let operation=operations.find(call=>call.id===operationId);
    if(!operation){operation={id:operationId,type:receipt.operation,role:text(receipt.role,100),model:text(receipt.model,512),sequence:-1};operations.push(operation);}
    if((sequence!==null&&sequence<=operation.sequence)||(phase==='enter'&&operation.status&&operation.status!=='running'))return;
    operation.sequence=sequence??operation.sequence;
    operation.requested_model=text(receipt.model,512)||operation.requested_model;
    operation.serving_model=text(receipt.serving_model,512)||operation.serving_model;
    operation.model=operation.serving_model||operation.requested_model||operation.model;
    if(phase==='enter')operation.started_run_ms=finite(receipt.run_elapsed_ms);
    else operation.finished_run_ms=finite(receipt.run_elapsed_ms);
    operation.status=phase==='enter'?(ended||attempt.terminal_observed||attempt.closed?'unknown':'running'):phase==='complete'?'completed':phase;
    operation.duration_ms=finite(receipt.duration_ms);
    if(phase==='enter'){
     operation.timing={kind:'estimated',anchor_ms:finite(receipt.elapsed_ms)??0,anchor_mono_ms:finite(now()),live:operation.status==='running',origin:'operation_receipt'};
    }else if(operation.duration_ms===null){
     operation.timing={kind:'unknown',anchor_ms:null,anchor_mono_ms:null,live:false,origin:'unavailable'};
    }
    if(phase!=='enter'){operation.sections=Array.isArray(receipt.sections)?receipt.sections.slice(0,12):[];operation.characters=finite(receipt.characters);}
    if(operation.status==='running'&&!attempt.entered&&attempt.status==='unknown'&&!attempt.transport_lost)attempt.status='running';
    n.observed=true;sync(n);return;
   }
   if(receipt.assigned_models)adoptAssignments(receipt.assigned_models);
   if(sequence!==null&&sequence<=attempt.sequence)return;
   if(phase==='enter'&&(attempt.terminal_observed||attempt.closed||terminal(attempt.status)))return;
   if(phase!=='enter'&&attempt.terminal_observed){
    // A later recorded duration can fill missing timing without changing a
    // terminal outcome or reopening the attempt.
    const duration=finite(receipt.duration_ms);
    if(attempt.duration_ms===null&&duration!==null){attempt.duration_ms=duration;attempt.timing={kind:'recorded',anchor_ms:duration,anchor_mono_ms:null,live:false,origin:'recorded_duration'};if(attempt.reason==='Final duration unavailable')delete attempt.reason;sync(n);}
    return;
   }
   // A new receipt ID without a sequence is not evidence of a fresh entry.
   if(phase==='enter'&&attempt.entered&&sequence===null)return;
   if(sequence!==null)attempt.sequence=sequence;
   n.observed=true;
   if(phase==='enter'){
    session.entered.add(id);
    const received=finite(now()),current=timingFor(attempt,received),elapsed=finite(receipt.elapsed_ms),first=!attempt.entered;
    if(first||elapsed!==null){attempt.timing=elapsed!==null||received!==null?{kind:'estimated',anchor_ms:Math.max(current.elapsed_ms||0,elapsed||0),anchor_mono_ms:received,live:received!==null,origin:elapsed!==null?'server_monotonic':'receipt_arrival'}:{kind:'unknown',anchor_ms:null,anchor_mono_ms:null,live:false,origin:'unavailable'};}
    else if(attempt.transport_lost){sync(n);return;}
    attempt.entered=true;attempt.started_run_ms=finite(receipt.run_elapsed_ms);attempt.transport_lost=false;delete attempt.reason;
    attempt.execution_type='Backend node';
    if(ended){freeze(attempt);attempt.status='unknown';attempt.closed=true;attempt.reason='Run ended without a terminal node receipt';}
    else{attempt.status='running';if(!terminal(run.status))run={...run,status:'running',label:'Observed graph execution'};}
    reconcileDirect();
    if(id==='ingest_question'){node('START').observed=true;node('START').status='completed';session.completed.add('START');for(const e of descriptor.edges||[])if(e.source==='START'&&e.target===id)edgeSeen(e,'Observed graph entry');}
   }else{
    const facts=receipt.output_excerpt||{};
    const blocked=(id==='guardrail'&&facts.supported===false)||(['validate_final_plan','field_policy','semantic_gate','semantic_candidate_select','run_tool','post_execution','detect_regex_slots','resolve_regex_sme','generate_regex','validate_regex','assemble_regex_slots'].includes(id)&&facts.validation_ok===false);
    const writerStop=id==='writer'&&facts.writer_inference_dispatched===false&&['deferred','blocked'].includes(facts.writer_controller_disposition);
    const analysisStatus=['unavailable','invalid','partial'].includes(facts.analysis_status)?'analysis_'+facts.analysis_status:'';
    attempt.status=phase==='complete'?(writerStop?facts.writer_controller_disposition:blocked?'blocked':analysisStatus||'completed'):phase==='cancelled'?'cancelled':phase==='failed'?'failed':'unknown';
    attempt.duration_ms=finite(receipt.duration_ms);attempt.execution_type=writerStop?'Writer controller (no inference)':'Backend node';
    if(writerStop)attempt.inference_dispatched=false;
    attempt.terminal_observed=true;attempt.finished_run_ms=finite(receipt.run_elapsed_ms);attempt.transport_lost=false;delete attempt.reason;
    for(const operation of attempt.operations||[])if(operation.status==='running'){freeze(operation);operation.status='unknown';}
    if(attempt.duration_ms!==null)attempt.timing={kind:'recorded',anchor_ms:attempt.duration_ms,anchor_mono_ms:null,live:false,origin:'recorded_duration'};else{freeze(attempt);attempt.reason='Final duration unavailable';}
    if(writerStop)attempt.reason=facts.writer_controller_disposition==='deferred'?'Awaiting clarification; writer inference was not dispatched.':'Blocked by policy; writer inference was not dispatched.';
    if(analysisStatus)attempt.reason='The controller completed; analysis is '+facts.analysis_status+'. Search execution is reported separately.';
    attempt.output_excerpt={};for(const key of ['supported','validation_ok','writer_inference_dispatched','regex_needed','rows_returned','total_rows','reason_code'])if(typeof facts[key]==='boolean'||finite(facts[key])!==null||key==='reason_code'&&/^[A-Z][A-Z0-9_:.-]{0,119}$/.test(facts[key]||''))attempt.output_excerpt[key]=facts[key];
    if(writerStop)attempt.output_excerpt.writer_controller_disposition=facts.writer_controller_disposition;
    if(id==='writer'&&phase==='complete')Object.assign(attempt.output_excerpt,writerProvenance(facts));
    if(['pending','complete','not_needed','unavailable','invalid','partial'].includes(facts.analysis_status))attempt.output_excerpt.analysis_status=facts.analysis_status;
    if(receipt.error_type&&/^[A-Za-z_][A-Za-z0-9_]{0,100}$/.test(receipt.error_type))attempt.error_type=receipt.error_type;
    if(phase==='complete'){session.completed.add(id);reconcileDirect();}
    if(id==='finalize'&&phase==='complete'){node('END').observed=true;node('END').status='completed';for(const e of descriptor.edges||[])if(e.source==='finalize'&&e.target==='END')edgeSeen(e,'Observed final graph node completion');}
   }
   sync(n);
  }
  function hydrateToolReceipts(body,separate=false){
   for(const n of Object.values(nodes)){delete n.recorded_tool_calls;delete n.result_reused;delete n.result_note;}
   delete run.tool_ledger;
   const ledger=body.actual_mcp_dispatches;
   if(!ledger||typeof ledger!=='object'||!Array.isArray(ledger.calls))return;
   const count=value=>Number.isSafeInteger(value)&&value>=0?value:null;
   const total=count(ledger.total_dispatched),calls=ledger.calls.slice(0,128);
   const report={total_dispatched:total,retained:calls.length,attributed:0,unattributed:0,
    omitted:Math.max(count(ledger.dropped)||0,ledger.calls.length-calls.length,total===null?0:total-calls.length)};
   for(const call of calls){
    if(!call||typeof call!=='object'){report.unattributed++;continue;}
    // Only a server-owned exact graph identity associates a dispatch with a
    // node. Purpose, ordering and a configured tool are not execution proof.
    const id=text(call.graph_node,100);
    if(separate||definitions.get(id)?.graph_node!==true){report.unattributed++;continue;}
    const receipt={};if(call.operation_id)receipt.id=text(call.operation_id,130);for(const key of ['tool','purpose','status'])receipt[key]=text(call[key],120);
    receipt.duration_ms=finite(call.duration_ms);receipt.row_limit=count(call.row_limit);
    const n=node(id);(n.recorded_tool_calls||(n.recorded_tool_calls=[])).push(receipt);report.attributed++;
   }
   report.complete=total!==null&&total===calls.length&&report.omitted===0;
   run.tool_ledger=report;
   if(!separate&&body.execution_reused===true&&body.execution_origin==='complete_candidate_probe'&&nodes.run_tool?.observed){
    nodes.run_tool.result_reused=true;
    nodes.run_tool.result_note='Reused the completed candidate search result.';
   }
  }
  function writerProvenance(facts){
   if(!writerPaths.has(facts?.writer_path))return {};
   const writer_source=text(facts.writer_source,100);
   return /^[a-z][a-z0-9_]+$/.test(writer_source)?{writer_path:facts.writer_path,writer_source}:{};
  }
  function hydrate(result={},options={}){
   const body=result.result&&typeof result.result==='object'?result.result:result;
   const incoming=text(body.request_id||result.request_id,130),replay=body.request_replay||result.request_replay||{};
   const verifiedReplay=!!requestId&&!!incoming&&replay.search_redispatched===false&&text(replay.original_request_id,130)===incoming&&text(replay.current_request_id,130)===requestId;
   if(incoming&&requestId&&incoming!==requestId){
    if(!verifiedReplay)return false;
    // Admission receipts from the reconnect are not graph executions of the
    // saved request. Rebuild only its server-owned journal under original ID.
    const current=requestId;reset();requestId=incoming;run.replay={original_request_id:incoming,current_request_id:current,search_redispatched:false};
   }else if(incoming&&!requestId)requestId=incoming;
   hasRun=true;
   if(options.historical!==true)lifecycle.delivery={observed:true,status:'completed',duration_ms:null,reason:'Final response received by this browser; application lifecycle, outside the graph'};
   const packaging=finite(body.packaging_duration_ms??body.meta?.packaging_duration_ms);
   if(options.historical!==true&&body.packaging_skipped===true)lifecycle.package_response={observed:false,status:'skipped',duration_ms:null};
   else if(options.historical!==true&&packaging!==null)lifecycle.package_response={observed:true,status:'completed',duration_ms:packaging,reason:'Recorded packaging duration; application lifecycle, outside the graph'};
   if(body.review_profile)profile=text(body.review_profile,32);
   const rawPipeline=body.pipeline||body.execution_pipeline||result.pipeline;
   const pipeline=text(typeof rawPipeline==='object'?rawPipeline.effective_pipeline:rawPipeline,80);
   const separate=pipeline&&/agentic|deterministic|minimal/i.test(pipeline)&&!/multi.?model/i.test(pipeline);
   if(separate){run.variant=pipeline;run.label=`${pipeline}: separate workflow; see Profiles & bypasses`;}
   if(!separate)adoptAssignments(body.playbook_assigned_models);
   const journal=body.execution_journal;
   if(!separate&&incoming&&journal?.version==='1.0'&&Array.isArray(journal.events)){
    for(const observation of journal.events.slice(0,512))consume({request_id:incoming,observation});
    truncated=truncated||journal.truncated===true||journal.events.length>512;
   }
   for(const id of body.skipped_nodes||[])if(canonical(id)&&!node(canonical(id)).observed){node(canonical(id)).status='skipped';node(canonical(id)).reason='Explicitly recorded skipped';}
   for(const [raw,ms]of Object.entries(separate||options.historical===true?{}:body.node_timings_ms||{})){
    const id=canonical(raw);if(!id||definitions.get(id)?.graph_node!==true||finite(ms)===null||ms<=0||node(id).observed||node(id).status==='skipped')continue;
    Object.assign(node(id),{observed:true,status:'unknown',duration_ms:ms,reason:'Recorded timing; node outcome unavailable'});
   }
   const terminalWriter=separate?{}:writerProvenance(body.playbook_writer);
   if(!separate&&body.spl_authorship&&definitions.get('writer')?.graph_node){
    node('writer').authorship=text(body.spl_authorship,250);
   }
   if(terminalWriter.writer_path&&definitions.get('writer')?.graph_node){
    const writer=node('writer');
    writer.final_writer_source=terminalWriter.writer_source;
    writer.final_writer_path=terminalWriter.writer_path;
    if(!writer.writer_path&&writer.status!=='skipped'&&['deterministic','reused','bypass'].includes(terminalWriter.writer_path)){
     Object.assign(writer,terminalWriter);
    }
   }
   const callOutcomes=new Map();
   for(const n of Object.values(nodes))delete n.legacy_operations;
   for(const call of separate?[]:body.actual_model_calls||[]){
    if(!call||typeof call!=='object'||call.dispatched===false)continue;const id=canonical(call.metrics?.graph_node)||canonical(call.role)||canonical(call.node_id);if(!id)continue;
    if(body.investigation_id&&call.investigation_id&&body.investigation_id!==call.investigation_id)continue;
    const name=text(call.metrics?.response_model||call.model,512);if(!name||name.includes('://')||name.includes('@')||/password|bearer\s|token=/i.test(name))continue;
    const n=node(id);if(n.observed&&n.inference_dispatched!==false){n.model=n.model&&n.model!==name?'Multiple recorded models':name;n.execution_type='Model inference';const outcome=callOutcomes.get(id)||{succeeded:0,failed:0,unknown:0};outcome[call.success===true?'succeeded':call.success===false?'failed':'unknown']++;callOutcomes.set(id,outcome);n.recorded_call_outcomes=outcome;}
    if(definitions.get(call.metrics?.graph_node)?.graph_node!==true)continue;
    const recorded=n.attempts.flatMap(attempt=>attempt.operations||[]);
    const match=recorded.find(operation=>operation.id===call.id);
    if(match){
     if(call.metrics?.response_model){match.serving_model=name;match.model=name;}
     continue;
    }
    const legacy=n.legacy_operations||(n.legacy_operations=[]);
    legacy.push({id:text(call.id,130),type:'llm',role:text(call.role,100),model:name,requested_model:text(call.model,512),serving_model:text(call.metrics?.response_model,512),
     status:call.success===true?'completed':call.success===false?'failed':'unknown',duration_ms:finite(call.duration_ms)});
   }
   hydrateToolReceipts(body,separate);
   const outcome=body.outcome||result.outcome||{},disposition=body.semantic_disposition||{};
   const code=[outcome.code,body.execution_status,body.guardrail_disposition,disposition.disposition,
    typeof body.request_lifecycle_status==='string'?body.request_lifecycle_status:body.request_lifecycle_status?.status].filter(v=>typeof v==='string').join(' ').toLowerCase();
   const current=Object.values(nodes),cancelled=/cancel/.test(code)||current.some(n=>n.status==='cancelled'),
    failed=/fail|error|timeout/.test(code)||current.some(n=>n.status==='failed'),
    blocked=/block|clarif|approval/.test(code)||body.supported===false||body.semantic_clarification?.required===true||current.some(n=>n.status==='blocked');
   const outcomeState=global.LegionInvestigationTrail?.classifyOutcome?.(body);
   const status=outcomeState?.status||(cancelled?'cancelled':failed?'failed':blocked?'blocked':'completed');
   finish(status);
   if(outcomeState)run.label=outcomeState.label;
   return true;
  }
  function hydrateFailure(diagnostics={}){
   if(diagnostics.code==='RESPONSE_CONTEXT_MISMATCH'){
    const incoming=text(diagnostics.request_id,130);if(incoming&&requestId&&incoming!==requestId)return false;if(incoming&&!requestId)requestId=incoming;
    // Correlation loss is transport uncertainty. None of the rejected body's
    // stage, model or journal fields can establish this request's outcome.
    finish('unknown');return true;
   }
   const saved=diagnostics.result&&typeof diagnostics.result==='object'?diagnostics.result:{},body={...diagnostics,...saved},journal=body.execution_journal;
   if(journal?.version==='1.0'&&Array.isArray(journal.events)&&text(body.request_id,130)){
    // Confirmed request-owned receipts are stronger than broad completed-stage
    // summaries, including when a failure response replays an older request.
    return hydrate({...body,request_replay:diagnostics.request_replay||body.request_replay,
     outcome:body.outcome||{code:diagnostics.code==='CANCELLED'?'cancelled':'failed',success:false}});
   }
   const incoming=text(diagnostics.request_id,130),replay=diagnostics.request_replay||{};
   if(incoming&&requestId&&incoming!==requestId){
    if(replay.search_redispatched!==false||text(replay.original_request_id,130)!==incoming||text(replay.current_request_id,130)!==requestId)return false;
    const current=requestId;reset();requestId=incoming;run.replay={original_request_id:incoming,current_request_id:current,search_redispatched:false};
   }else if(incoming&&!requestId)requestId=incoming;
   // These are explicit terminal backend facts, not inferred graph positions.
   hasRun=true;
   for(const entry of diagnostics.completed_stages||[]){
    const id=canonical(entry?.stage);if(!id)continue;
    Object.assign(node(id),{observed:true,status:'completed',duration_ms:finite(entry.duration_ms),reason:'Backend terminal diagnostics confirm this stage completed'});
   }
   const failed=canonical(diagnostics.failed_stage);
   if(failed)Object.assign(node(failed),{observed:true,status:diagnostics.code==='CANCELLED'?'cancelled':'failed',duration_ms:null,reason:'Backend terminal diagnostics identify the failed stage'});
   const investigationId=String(diagnostics.investigation_id||'');
   for(const call of diagnostics.actual_model_calls||[]){
    if(!call||call.dispatched===false||investigationId&&call.investigation_id&&call.investigation_id!==investigationId)continue;
    const id=canonical(call.metrics?.graph_node)||canonical(call.role);if(!id||!node(id).observed)continue;
    node(id).model=text(call.metrics?.response_model||call.model,512);node(id).execution_type='Model inference';
   }
   hydrateToolReceipts(diagnostics);
   finish(diagnostics.code==='CANCELLED'?'cancelled':diagnostics.code==='RESPONSE_CONTEXT_MISMATCH'?'unknown':diagnostics.code||failed?'failed':'unknown');
   return true;
  }
  function finish(status='unknown'){
   if(status==='unknown'&&terminal(run.status))return;
   const lost=status==='unknown'&&run.label==='Live status lost';
   if(!lost)ended=true;
   if(!hasRun)return;run={...run,status:terminal(status)?status:'unknown',label:status==='unknown'&&run.label==='Live status lost'?'Live status lost':run.variant?`${run.variant}: separate workflow; see Profiles & bypasses`:status==='completed'?'Run finished; only recorded nodes are marked complete':status==='cancelled'?'Cancellation requested; backend completion may be unavailable':({clarification:'Awaiting clarification',not_executed:'Not run',partial:'Incomplete results'})[status]||`Run ${status}`};
   for(const n of Object.values(nodes)){
    for(const attempt of n.attempts)for(const operation of attempt.operations||[])if(operation.status==='running'){freeze(operation);operation.status='unknown';}
    for(const a of n.attempts)if(a.status==='running'||a.transport_lost){freeze(a);if(!lost)a.closed=true;if(a.status==='running'){a.status=status==='cancelled'?'cancelled':status==='failed'?'failed':'unknown';a.reason='Run ended without a terminal node receipt';}}
    if(n.status==='running'){n.status=status==='cancelled'?'cancelled':status==='failed'?'failed':'unknown';n.reason='Node completion unavailable';}
   }
  }
  function transport(state,id=''){
   if(!hasRun||!['lost','connected'].includes(state))return;
   const scope=text(id,130);if(scope&&requestId&&scope!==requestId)return;if(scope&&!requestId)requestId=scope;
   if(terminal(run.status))return;
   run.transport=state;
   if(state==='connected')return;
   run={...run,status:'unknown',label:'Live status lost',reason:'Live status lost'};
   for(const n of Object.values(nodes)){
    for(const attempt of n.attempts)if(attempt.status==='running'){
     freeze(attempt);attempt.status='unknown';attempt.transport_lost=true;attempt.reason='Live status lost';
     for(const operation of attempt.operations||[])if(operation.status==='running'){freeze(operation);operation.status='unknown';}
    }
    sync(n);
   }
  }
  function snapshot(){return JSON.parse(JSON.stringify({nodes,edges,lifecycle,assigned_models:assignedModels,run:{...run,id:`local:${runSerial}`,request_id:requestId,hasRun,truncated},profile}));}
  return {start,reset,consume,hydrate,hydrateFailure,finish,transport,snapshot};
 }
 global.LegionPlaybookState={create,timingFor};
 if(typeof module!=='undefined'&&module.exports)module.exports={create,timingFor};
})(typeof window!=='undefined'?window:globalThis);
