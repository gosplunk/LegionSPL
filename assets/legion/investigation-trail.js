/* Investigation-only presentation journal. The existing page controller owns
 * all execution, cancellation, restoration and persistence. This module never
 * fetches, infers a pipeline sequence, or writes production history. */
(function (global) {
  'use strict';
  const entries = new Map(), aliases = new Map(), listeners = new Set();
  let bridge = {}, order = [], activeKey = '', selectedKey = '', latestKey = '';
  let serial = 0, selectionRevision = 0, pinned = false, attached = false, attachmentRevision = 0;
  let evidenceExpanded = false, findingSignature = '', evidenceSignature = '', actionSignature = '', historyFilter = 'all';
  let discoverySignature = '', discoveryKey = '';
  const historyRows = new Map(), caseLoads = new Map(), submissionDrafts = new Map();
  const ids = {question:'trail-question',finding:'summary',evidenceSummary:'trail-evidence-summary',evidence:'trail-evidence-preview',actions:'trail-next-actions',history:'trail-history-list',historyControls:'trail-history-controls',notice:'trail-notice'};
  const text = value => typeof value === 'string' ? value : '';
  const copy = value => { try { return value == null ? null : JSON.parse(JSON.stringify(value)); } catch (_) { return null; } };
  const immutable = value => {const stack=[value];while(stack.length){const item=stack.pop();if(!item||typeof item!=='object'||Object.isFrozen(item))continue;for(const child of Object.values(item))if(child&&typeof child==='object')stack.push(child);Object.freeze(item);}return value;};
  const object = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
  const byId = name => global.document?.getElementById(bridge.ids?.[name] || ids[name]);
  const setText = (node, value) => { if (node && node.textContent !== value) node.textContent = value; };
  const make = (tag, cls, value) => { const node = document.createElement(tag); if (cls) node.className = cls; if (value !== undefined) node.textContent = value; return node; };
  const savedKey = (caseId, nodeId) => caseId && nodeId ? JSON.stringify([caseId,nodeId]) : '';
  function getState() { try { return object(bridge.getState?.()); } catch (_) { return {}; } }
  function captureSnapshot(value) {if(value)return copy(value);try{return copy(typeof bridge.runtime?.snapshot==='function'?bridge.runtime.snapshot():bridge.runtime?.snapshot);}catch(_){return null;} }
  function savedJournalSnapshot(result){if(!result?.request_recovery&&(result?.execution_journal?.version!=='1.0'||!Array.isArray(result.execution_journal.events)))return null;try{return copy(bridge.restoreJournal?.(copy(result)));}catch(_){return null;}}
  function running() { return !!activeKey || getState().investigationRunActive === true; }
  function selected() { return entries.get(selectedKey) || null; }
  function isHistorical() { return !!selectedKey && selectedKey !== (activeKey || latestKey); }
  function resultRows(entry) {
    const result = object(entry?.result), envelope = object(entry?.envelope);
    for (const rows of [result.sample_rows,envelope.sample_rows,result.__ui_sample_rows,result.spl_results_preview,result.evidence?.top_entities]) if (Array.isArray(rows) && rows.length) return rows.filter(row=>row && typeof row==='object' && !Array.isArray(row));
    return Array.isArray(result.investigation?.evidence?.records)?result.investigation.evidence.records.map(row=>copy(object(row?.fields))):[];
  }
  function classifyOutcome(result) {
    const r=object(result),outcome=object(r.outcome),semantic=Object.keys(object(r.semantic_disposition)).length?object(r.semantic_disposition):object(r.semantic_disposition_output),clarification=object(r.semantic_clarification),status=text(r.execution_status).toLowerCase();
    const guardrail=text(semantic.guardrail_disposition||r.guardrail_disposition).toLowerCase();
    const refusal=guardrail==='safety_block'||outcome.code==='refusal'||r.request_interpretation?.disposition==='refuse'||['refuse','refused','refusal'].includes(text(semantic.disposition));
    const blocked=guardrail==='authority_block'||['hard_block','blocked','refused'].includes(text(semantic.disposition))||['blocked','rejected','validation_failed'].includes(outcome.code)||(Array.isArray(semantic.safety_blocks)&&semantic.safety_blocks.length>0)||(Array.isArray(semantic.authority_blocks)&&semantic.authority_blocks.length>0);
    const reason=text(r.validation_reason),codes=[semantic.disposition,semantic.status,r.guardrail_disposition].map(value=>text(value).toLowerCase());
    const resolved=r.clarification_resolved===true||clarification.resolved===true||['resolved','answered','superseded'].includes(text(clarification.status));
    const legacyQuestion=clarification.required!==false&&!!(text(clarification.prompt)||text(clarification.question)).trim();
    const needs=!refusal&&!blocked&&!resolved&&(legacyQuestion||clarification.required===true||clarification.needed===true||r.clarification_needed===true||semantic.clarification_needed===true||outcome.code==='clarification'||guardrail==='clarification_required'||codes.some(code=>['clarification_required','needs_clarification','clarify'].includes(code))||['coverage_authority_required','semantic_clarification_required'].includes(reason)||reason.startsWith('clarification_required:'));
    const executed=['complete','incomplete'].includes(status)?true:status==='not_executed'?false:null;
    const reasons=[...new Set([...(Array.isArray(clarification.reasons)?clarification.reasons:[]),...(Array.isArray(semantic.clarification_reasons)?semantic.clarification_reasons:[]),...(needs&&reason?[reason]:[])].filter(value=>typeof value==='string'&&value))];
    const facts={executed,searchExecuted:executed===false?false:executed===true&&text(r.selected_tool)?r.selected_tool==='splunk_run_query':null,clarification:{required:needs,prompt:text(clarification.prompt)||text(clarification.question)||(needs?text(r.guardrail_reason)||text(r.summary):''),reasons},requestId:text(r.request_id),investigationId:text(r.investigation_id),failedStage:text(r.failed_stage)};
    if(refusal)return{...facts,status:'blocked',label:outcome.code==='refusal'&&outcome.label||'Request refused'};
    if(blocked)return{...facts,status:'blocked',label:['blocked','rejected','validation_failed'].includes(outcome.code)&&outcome.label||'Execution blocked'};
    if(['cancelled','canceled'].includes(status)||['cancelled','canceled'].includes(outcome.code))return{...facts,status:'cancelled',label:outcome.label||'Cancelled'};
    if(needs)return{...facts,status:'clarification',label:'Awaiting clarification'};
    if(['error','failed'].includes(status)||['error','failed'].includes(outcome.code))return{...facts,status:'failed',label:outcome.label||'Search failed'};
    if(status==='incomplete'||status==='complete'&&(r.results_complete===false||r.requested_answer_complete===false)||outcome.code==='incomplete')return{...facts,status:'partial',label:outcome.label||'Incomplete results'};
    if(r.supported===false)return{...facts,status:'blocked',label:outcome.label||'No verified answer'};
    if(status==='not_executed')return{...facts,status:'not_executed',label:outcome.label||'Not executed'};
    if(executed===true&&(outcome.success===true||r.supported===true))return{...facts,status:'completed',label:outcome.label||'Complete'};
    return{...facts,status:'unknown',label:outcome.label||'Outcome unverified'};
  }
  function newEntry(data={}) {
    const key=`trail-${++serial}`,entry={key,question:text(data.question),originalQuestion:text(data.question),clarificationResponse:'',clarificationSourceKey:'',replyDraft:'',clarificationInFlight:false,clarificationConsumed:false,settings:copy(data.settings)||{},options:copy(data.options)||{},result:null,envelope:null,diagnostics:null,snapshot:null,caseSummary:null,caseId:'',nodeId:'',parentNodeId:'',status:'running',label:'Running',message:'',stage:null,stages:{},requestId:'',version:0,staged:null};
    entries.set(key,entry);order.push(key);return entry;
  }
  function entryLabel(entry) { return entry.status==='clarification'&&entry.clarificationConsumed?'Clarification answered':entry.label; }
  function associate(entry) {
    const context=object(entry.result?.case_context);entry.caseId=text(context.case_id)||entry.caseId;entry.nodeId=text(context.node_id)||entry.nodeId;entry.parentNodeId=text(context.parent_node_id)||entry.parentNodeId;
    entry.requestId=text(entry.result?.request_id)||text(entry.envelope?.request_id)||entry.requestId;
    const clarification=object(entry.result?.clarification_context),verifiedClarification=!!entry.caseId&&!!entry.parentNodeId&&['request_and_investigation','request','legacy_investigation_only'].includes(clarification.identity_verification)&&text(clarification.case_id)===entry.caseId&&text(clarification.parent_node_id)===entry.parentNodeId;
    if(verifiedClarification){entry.originalQuestion=text(clarification.original_question)||entry.originalQuestion||entry.question;entry.clarificationResponse=text(clarification.response)||text(clarification.clarification_response)||entry.clarificationResponse;}else if(!entry.clarificationSourceKey)entry.originalQuestion=entry.question;
    if(entry.result?.clarification_resolved===true||entry.result?.semantic_clarification?.resolved===true)entry.clarificationConsumed=true;
    const alias=savedKey(entry.caseId,entry.nodeId);if(alias)aliases.set(alias,entry.key);
    const binding=clarificationBinding(entry),draftIdentity=binding?JSON.stringify([binding.case_id,binding.parent_node_id,binding.clarification_request_id,binding.clarification_investigation_id]):'';
    if(entry.clarificationDraftIdentity&&entry.clarificationDraftIdentity!==draftIdentity)entry.replyDraft='';entry.clarificationDraftIdentity=draftIdentity;
    if(binding&&!entry.replyDraft&&typeof bridge.readClarificationDraft==='function')try{entry.replyDraft=text(bridge.readClarificationDraft(copy(binding)));}catch(_){}
  }
  function clarificationBinding(entry) {
    if(!entry?.result||entry.status!=='clarification'||entry.clarificationConsumed)return null;
    const requestId=entry.requestId||text(entry.result.request_id),investigationId=text(entry.result.investigation_id);
    if(!entry.caseId||!entry.nodeId||(!requestId&&!investigationId))return null;
    return{case_id:entry.caseId,parent_node_id:entry.nodeId,clarification_request_id:requestId,clarification_investigation_id:investigationId};
  }
  function pendingEntry() {
    const entry=selected();if(clarificationBinding(entry))return entry;
    const parent=entries.get(entry?.clarificationSourceKey);return entry&&!entry.result&&clarificationBinding(parent)?parent:null;
  }
  function pendingClarification() {
    const entry=pendingEntry(),binding=clarificationBinding(entry);if(!binding)return null;const result=object(entry.result),outcome=classifyOutcome(result);
    const firstObject=values=>values.find(value=>Object.keys(object(value)).length),timeRange=firstObject([result.request_time_bounds,result.time_interpretation,result.analyst_requirement_contract?.time])||{earliest_time:text(result.query_args?.earliest_time),latest_time:text(result.query_args?.latest_time)},scope=firstObject([result.dataset_scope,result.coverage_authority,result.analyst_requirement_contract?.dataset_locks]);
    return immutable({...binding,key:entry.key,originalQuestion:entry.originalQuestion||entry.question,prompt:outcome.clarification.prompt,reasons:copy(outcome.clarification.reasons),reply:entry.replyDraft,settings:copy(entry.settings),environment:copy(Object.keys(object(result.mode)).length||text(result.mode)?result.mode:entry.settings.mode),timeRange:copy(timeRange),scope:copy(scope),busy:entry.clarificationInFlight||running()});
  }
  function setClarificationReply(value) {
    const entry=pendingEntry(),binding=clarificationBinding(entry);if(!binding)return false;entry.replyDraft=text(value);
    try{bridge.writeClarificationDraft?.({...copy(binding),reply:entry.replyDraft});}catch(_){}notify('clarification-draft');return true;
  }
  function clarificationReply(value) {
    const entry=pendingEntry(),binding=clarificationBinding(entry),reply=text(value).trim();if(!binding||!reply||running()||entry.clarificationInFlight)return null;
    setClarificationReply(text(value));return{question:reply,...copy(binding),clarification_response:reply,settings:copy(entry.settings)};
  }
  function notify(reason) {
    const entry=selected(),event=Object.freeze({reason,key:selectedKey,activeKey,latestKey,isHistorical:isHistorical(),status:entry?.status||'idle',hasResult:!!entry?.result,hasSnapshot:!!entry?.snapshot});
    for(const listener of listeners)try{listener(event);}catch(_){}
  }
  function notice(message, status='info') { const target=byId('notice');if(target){setText(target,message);target.hidden=!message;target.dataset.state=status;target.setAttribute('role',['failed','blocked'].includes(status)?'alert':'status');} }
  function markdown(target,value) {
    if(!target)return;if(typeof global.LegionMcpResponse?.renderMarkdown==='function'){global.LegionMcpResponse.renderMarkdown(target,value);return;}
    // Safe local fallback: paragraphs, headings, lists and fenced code. No HTML,
    // images, links or remote dependencies; the stored answer remains unchanged.
    const fragment=document.createDocumentFragment(),lines=String(value??'').replace(/\r\n?/g,'\n').split('\n');let index=0;
    while(index<lines.length){const line=lines[index];if(!line.trim()){index++;continue;}const fence=/^\s*(`{3,}|~{3,})/.exec(line);if(fence){const code=[];index++;while(index<lines.length&&!lines[index].trim().startsWith(fence[1]))code.push(lines[index++]);if(index<lines.length)index++;fragment.append(make('pre','it-answer-code',code.join('\n')));continue;}
      const heading=/^(#{1,6})\s+(.+)$/.exec(line);if(heading){fragment.append(make(`h${heading[1].length}`,'',heading[2]));index++;continue;}
      if(/^\s*[-*+]\s+/.test(line)){const list=make('ul');while(index<lines.length&&/^\s*[-*+]\s+/.test(lines[index]))list.append(make('li','',lines[index++].replace(/^\s*[-*+]\s+/,'')));fragment.append(list);continue;}
      const paragraph=[lines[index++]];while(index<lines.length&&lines[index].trim()&&!/^(#{1,6})\s+|^\s*(`{3,}|~{3,})|^\s*[-*+]\s+/.test(lines[index]))paragraph.push(lines[index++]);fragment.append(make('p','',paragraph.join('\n')));
    }target.replaceChildren(fragment);
  }
  function candidates(entry) {
    const result=object(entry?.result);if(entry?.status!=='completed')return[];
    const sources=Array.isArray(result.investigation?.pivots)?[result.investigation.pivots]:[result.pivot_context?.pivot_candidates,result.graph_case_state?.pivot_candidates],seen=new Set(),list=[];
    for(const source of sources)for(const candidate of Array.isArray(source)?source:[]){if(!candidate||typeof candidate!=='object'||!text(candidate.signature)||(!v2Candidate(candidate)&&(!Array.isArray(candidate.target_values)||!candidate.target_values.length)))continue;const signature=candidate.signature;if(seen.has(signature))continue;seen.add(signature);list.push(candidate);}return list.sort((a,b)=>Number(candidateAvailable(b))-Number(candidateAvailable(a)) || Number(b.pivot_kind==='related_events')-Number(a.pivot_kind==='related_events'));
  }
  const v2Candidate=candidate=>candidate?.version==='2.0'||candidate?.version===2||!!candidate?.availability;
  const candidateAvailable=candidate=>!v2Candidate(candidate)||candidate.availability?.status==='available';
  function selectionFor(entry,candidate,index) {
    const result=object(entry.result),context=copy(result.pivot_context)||{};context.case_id=entry.caseId||text(context.case_id);context.current_node_id=entry.nodeId||text(context.current_node_id);
    return{text:text(candidate.next_question)||text(candidate.title),index,origin:'Investigation trail',candidate:copy(candidate),contextOverride:context,caseId:entry.caseId,parentNodeId:entry.nodeId,focusValue:'',valueSource:'recorded evidence',exactValueMatch:false};
  }
  function currentSelection(entry) {
    if(!entry)return null;const value=entry.staged||getState().selectedFollowup;if(!value||typeof value!=='object')return null;const caseId=text(value.caseId)||text(value.contextOverride?.case_id),nodeId=text(value.parentNodeId)||text(value.contextOverride?.current_node_id),signature=text(value.candidate?.signature);
    return caseId===entry.caseId&&nodeId===entry.nodeId&&candidates(entry).some(candidate=>candidate.signature===signature&&candidateAvailable(candidate))?value:null;
  }
  function renderHistory() {
    const host=byId('history');if(!host)return;
    for(const key of order){const entry=entries.get(key);if(!entry)continue;let row=historyRows.get(key);if(!row){const item=make('li','it-history-item'),button=make('button','it-history-step'),question=make('span','it-history-question'),status=make('span','it-history-status'),relation=make('span','it-history-relation');button.type='button';button.dataset.trailAction='select';button.dataset.trailKey=key;button.append(question,status,relation);item.append(button);host.append(item);row={item,button,question,status,relation};historyRows.set(key,row);}
      setText(row.question,entry.question||'Saved investigation');setText(row.status,entryLabel(entry));setText(row.relation,entry.parentNodeId?'Follow-up to a saved step':entry.caseId?'Saved investigation':'Current browser run');row.item.dataset.state=entry.status;row.item.hidden=historyFilter==='pivots'?!entry.parentNodeId:historyFilter==='no_results'?!(entry.result?.rows_returned===0&&classifyOutcome(entry.result).executed===true):false;row.button.setAttribute('aria-current',key===selectedKey?'step':'false');row.button.dataset.historical=String(key!==activeKey&&key!==latestKey);row.button.disabled=bridge.canRestoreDuringRun!==true&&!!activeKey&&!entry.result&&key!==activeKey&&key!==selectedKey;
    }
  }
  function renderEvidence(entry) {
    const host=byId('evidence'),summary=byId('evidenceSummary');if(!host)return;const rows=resultRows(entry),result=object(entry?.result),available=rows.length,total=typeof result.total_rows==='number'?result.total_rows:typeof result.rows_returned==='number'?result.rows_returned:null;
    if(entry?.status==='clarification'){setText(summary,'');host.replaceChildren();evidenceSignature=`${entry.key}:${entry.version}:clarification`;return;}
    setText(summary,entry?.result?(available?`${available} available preview row${available===1?'':'s'}${total!==null?` · ${total} reported result row${total===1?'':'s'}`:''}`:entry.status==='completed'&&result.rows_returned===0?'The completed search returned zero result rows.':'No result preview was recorded.'):'Evidence will appear when a result is available.');
    const signature=`${entry?.key||''}:${entry?.version||0}:${evidenceExpanded}`;if(signature===evidenceSignature)return;evidenceSignature=signature;host.replaceChildren();if(!rows.length){host.append(make('p','it-empty','No supporting rows are available for this step.'));return;}
    const allColumns=[...new Set(rows.flatMap(row=>Object.keys(row)))];
    const preferred=[...(Array.isArray(result.result_columns)?result.result_columns:[]),'_time','host',...allColumns.filter(name=>!name.startsWith('_')&&!['linecount','splunk_server'].includes(name))];
    const informative=[...new Set(preferred.filter(name=>allColumns.includes(name)))];
    const previewColumns=informative.length?informative:[...new Set(['_raw',...allColumns].filter(name=>allColumns.includes(name)))];
    // Only byte-equivalent field values are grouped. Counts still describe
    // returned records; no distinct-activity claim or original-record deletion.
    const stable=value=>Array.isArray(value)?value.map(stable):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k])])):value;const canonical=value=>JSON.stringify(stable(value)),groups=new Map();
    rows.forEach((row,index)=>{const key=canonical(row);if(!groups.has(key))groups.set(key,[]);groups.get(key).push({row,index});});
    const grouped=[...groups.values()],columns=evidenceExpanded?allColumns:previewColumns.slice(0,6),visible=evidenceExpanded?grouped:grouped.slice(0,5),table=make('table','it-evidence-table'),head=make('thead'),tr=make('tr');
    for(const column of columns){const th=make('th','',column);th.scope='col';tr.append(th);}tr.append(make('th','it-inspect-heading','Inspect'));head.append(tr);table.append(head);const body=make('tbody');
    visible.forEach(group=>{const{row,index}=group[0],line=make('tr');for(const column of columns){const value=row[column],full=value===null||value===undefined?'—':typeof value==='object'?JSON.stringify(value):String(value),truncated=full.length>180,cell=make('td','',truncated?full.slice(0,180)+'… [preview; Inspect for full value]':full);if(truncated)cell.dataset.previewTruncated='true';if(typeof value==='number')cell.dataset.numeric='true';line.append(cell);}
      const cell=make('td','it-row-inspection'),details=make('details','it-row-details'),toggle=make('summary','',group.length>1?'Show duplicates ('+group.length+')':'Record '+(index+1));toggle.setAttribute('aria-label',group.length>1?'Show '+group.length+' records with identical retained fields':'Inspect row '+(index+1));details.append(toggle);
      if(group.length>1)details.append(make('p','','Identical retained fields; all original records and provenance are preserved. Unique activities are not established.'));
      for(const item of group){details.append(make('strong','','Original returned row '+(item.index+1)),make('pre','it-row-json',JSON.stringify(item.row,null,2)));const record=result.investigation?.evidence?.records?.[item.index];if(record?.id){const inspect=make('button','trail-button','Open evidence & provenance');inspect.type='button';inspect.dataset.trailAction='open-evidence';inspect.dataset.evidenceRef=record.id;details.append(inspect);}}
      cell.append(details);line.append(cell);body.append(line);});table.append(body);host.append(table);

    if(rows.length>5||allColumns.length>6){const toggle=make('button','it-evidence-expand',evidenceExpanded?'Show bounded preview':`Show all ${rows.length} available preview rows`);toggle.type='button';toggle.dataset.trailAction='expand-evidence';toggle.setAttribute('aria-expanded',String(evidenceExpanded));host.append(toggle);}
  }
  function renderDiscovery(entry) {
    const details=document.getElementById('trail-discovery-details'),host=document.getElementById('trail-discovery-decisions');
    if(!details||!host)return;
    const signature=`${entry?.key||''}:${entry?.version||0}`;
    if(signature===discoverySignature)return;
    discoverySignature=signature;
    if(discoveryKey!==(entry?.key||'')){details.open=false;discoveryKey=entry?.key||'';}
    const discovery=object(entry?.result?.discovery),decisions=Array.isArray(discovery.decisions)?discovery.decisions:[],probes=Array.isArray(discovery.probes)?discovery.probes:[];
    host.replaceChildren();details.hidden=!decisions.length&&!probes.length;
    if(details.hidden)return;
    const bounded=(value,max=300)=>{const s=text(value);return s.length>max?s.slice(0,max)+'… [truncated]':s;};
    const source=dataset=>[bounded(dataset?.index,120),bounded(dataset?.sourcetype,180)].filter(Boolean).join(' / ')||'Source identity not recorded';
    const count=Number.isFinite(discovery.total_candidates)?discovery.total_candidates:null;
    const retained=Number.isFinite(discovery.retained_candidate_count)?discovery.retained_candidate_count:null,permitted=Number.isFinite(discovery.permitted_candidate_count)?discovery.permitted_candidate_count:null;
    const time=[bounded(discovery.earliest_time,80),bounded(discovery.latest_time,80)].filter(Boolean).join(' → ');
    const counts=[count!==null?count+' candidate sources':null,retained!==null?retained+' retained in scope':null,permitted!==null?permitted+' permitted':null].filter(Boolean).join(' · ')||'Candidate count not recorded';
    host.append(make('p','it-discovery-scope',`${counts} · ${probes.length} recorded probe${probes.length===1?'':'s'}${time?' · '+time:''}`));
    host.append(make('p','it-discovery-note','Source meaning, sample contents and the final search result are separate. Sample rows are not a failure count or proof of complete coverage.'));
    if(text(discovery.stop_condition))host.append(make('p','it-discovery-note','Stopping condition: '+bounded(discovery.stop_condition)));
    if(decisions.length){
      const list=make('ul','it-discovery-list');
      for(const decision of decisions.slice(0,12)){
        const item=make('li','it-discovery-decision');
        item.append(make('strong','',source(decision?.dataset)));
        const reason=text(decision?.reason);
        item.append(make('p','',['live_semantics_verified','live_http_semantics_verified'].includes(reason)?'Supported source semantics':reason?'Source decision: '+bounded(reason):'Decision reason not recorded'));
        for(const limitation of (Array.isArray(decision?.limitations)?decision.limitations:[]).slice(0,3))if(text(limitation))item.append(make('p','it-discovery-note',bounded(limitation)));
        list.append(item);
      }
      host.append(list);
      if(decisions.length>12)host.append(make('p','it-discovery-note',`${decisions.length-12} more source decisions are available in request diagnostics.`));
    }
    if(probes.length){
      const list=make('ol','it-discovery-list');
      for(const probe of probes.slice(0,12)){
        const item=make('li','it-discovery-probe');
        item.append(make('strong','',source(probe?.dataset)));
        item.append(make('p','',`${bounded(probe?.purpose,120)||'Probe purpose not recorded'} · ${bounded(probe?.status,60)||'Outcome not recorded'}`));
        const rows=probe?.rows_returned,complete=probe?.results_complete;
        item.append(make('p','it-discovery-note',Number.isInteger(rows)&&rows>=0?`${rows} sample row${rows===1?'':'s'} returned${complete===true?' · complete bounded response':complete===false?' · incomplete response':''}.`:'Sample row count was not retained.'));
        const args=object(probe?.time_bounds||probe?.query_args),bounds=[bounded(args.earliest_time,80),bounded(args.latest_time,80)].filter(Boolean).join(' → ');
        if(bounds)item.append(make('p','it-discovery-note','Probe time: '+bounds));
        if(text(probe?.reason))item.append(make('p','it-discovery-note',bounded(probe.reason)));
        if(text(probe?.discovery_spl)){const sql=make('details','it-discovery-spl');sql.append(make('summary','','Discovery probe SPL — not answer SPL'),make('pre','',bounded(probe.discovery_spl,32768)));if(probe.discovery_spl_truncated)sql.append(make('p','','Display truncated; this text is not executable.'));item.append(sql);}
        list.append(item);
      }
      host.append(list);
      if(probes.length>12)host.append(make('p','it-discovery-note',`${probes.length-12} more probes are available in request diagnostics.`));
    }
    const current=object(discovery.current_action);
    if(text(current.question))host.append(make('p','it-discovery-next','Suggested next discovery action · not executed: '+bounded(current.question)));
  }
  function renderActions(entry) {
    const host=byId('actions');if(!host)return;const signature=`${entry?.key||''}:${entry?.version||0}:${entry?.staged?.candidate?.signature||''}:${running()}`;if(signature===actionSignature)return;actionSignature=signature;host.replaceChildren();const list=candidates(entry);if(!entry?.result){host.append(make('p','it-empty','Next actions will appear only when recorded for this step.'));return;}
    if(entry.status==='clarification')return; // The controller's clarification card owns the single prompt.
    if(!list.length){
      const incomplete=(object(entry.result.outcome).code==='incomplete'&&!!text(object(entry.result.discovery).stop_reason))||text(entry.result.validation_reason).startsWith('discovery_incomplete:');
      const executed=['complete','incomplete'].includes(entry.result.execution_status);
      const discoveryAdvice=executed?'Results cover the searched sources only. Review which sources remain unresolved or unassessed before drawing a broader conclusion.':'Discovery could not establish a supported search. Review which sources were probed and what remains unresolved. You can then ask about a relevant system to narrow the investigation; field names and SPL are not required.';
      host.append(make('p','it-empty',incomplete?discoveryAdvice:'No recorded follow-up is available for this step.'));
      if(incomplete){const review=make('button','it-use-followup','Review discovery evidence');review.type='button';review.dataset.trailAction='open-evidence';host.append(review);}
    }
    let alternatives;if(list.length>1){alternatives=make('details','it-next-alternatives');alternatives.append(make('summary','',`Alternatives (${list.length-1})`));}
    list.forEach((candidate,index)=>{
      const modern=v2Candidate(candidate),available=candidateAvailable(candidate),scope=object(candidate.scope_change),time=object(candidate.effective_time);
      const anchored=scope.kind==='time_extension'&&global.LegionInvestigationView?.effectiveTimeText(time);
      const hours=(Number(time.latest_time)-Number(time.earliest_time))/3600;
      const title=anchored?(Number.isInteger(hours)&&hours>0?'Expand to '+hours+' hours, keeping the original end time':'Expand the search, keeping the original end time'):text(candidate.title)||text(candidate.next_question)||'Recorded follow-up';
      const card=make('div','it-next-action trail-next'),label=make('p','it-next-action-title',title),use=make('button',`it-use-followup${index===0&&available?' trail-primary':''}`,entry.staged?.candidate?.signature===candidate.signature?'Check prepared':'Prepare check');
      use.type='button';use.dataset.trailAction='stage-followup';use.dataset.trailKey=entry.key;use.dataset.candidateIndex=String(index);use.disabled=!available||running()||!entry.caseId||!entry.nodeId;card.append(label);
      if(modern){
        const reason=text(candidate.reason).trim()||text(candidate.recommendation).trim();
        const usefulReason=anchored?'Check an earlier period using the same source.':reason&&!/^Returned evidence supports this bounded follow-up\.?$/i.test(reason)?reason:candidate.pivot_kind==='related_events'?'Inspect surrounding records for the saved entities.':'';
        if(usefulReason)card.append(make('p','iv-muted it-next-action-reason',usefulReason.slice(0,800)+(usefulReason.length>800?'…':'')));
        card.append(make('p','iv-pivot-scope',anchored?'Same source · Earlier start · Original end retained':scope.broadens?'Expanded scope · review before preparing':'Saved source and time scope'));
        const details=make('details','it-action-details'),summary=make('summary','','View scope');details.append(summary);
        if(text(candidate.next_question))details.append(make('p','',candidate.next_question));
        if(text(scope.description))details.append(make('p','',scope.description));
        details.append(make('p','',global.LegionInvestigationView?.readableTimeRange(time)||'Absolute bounds not recorded'));
        const exact=global.LegionInvestigationView?.effectiveTimeText(time);if(exact)details.append(make('pre','',exact+' · UTC (start inclusive; end exclusive)'));
        const parentTime=global.LegionInvestigationView?.effectiveTimeText(candidate.parent_effective_time);if(parentTime)details.append(make('p','iv-muted','Original UTC window: '+parentTime));
        const references=Array.isArray(candidate.evidence_refs)?candidate.evidence_refs.filter(v=>typeof v==='string'):[];
        if(references.length){const row=make('div','iv-references');const packet=object(entry.result.investigation?.evidence),known=new Set([packet.query?.id,...(Array.isArray(packet.facts)?packet.facts:[]).map(f=>f.id),...(Array.isArray(packet.records)?packet.records:[]).map(r=>r.id)]);for(const ref of references){const b=make('button','trail-button iv-reference',global.LegionInvestigationView?.referenceLabel(packet,ref)||ref);b.type='button';b.dataset.trailAction='open-evidence';b.dataset.evidenceRef=ref;b.disabled=!known.has(ref);row.append(b);}details.append(row);}
        details.append(make('p','iv-muted','Preparing fills the composer. Submit it when ready.'));
        if(text(candidate.availability?.reason))details.append(make('p','iv-muted',candidate.availability.reason));
        if(!available)card.append(make('p','gw-warning',candidate.availability?.reason||'This saved check is unavailable.'));
        card.append(details);
      }
      card.append(use);(index===0?host:alternatives).append(card);
    });if(alternatives)host.append(alternatives);
    const loop=object(entry.result.loop_control);if(entry.result.pipeline==='agentic_loop'&&loop.human_approval_required===true&&loop.continuation_request&&typeof bridge.continueApproved==='function'){const approve=make('button','it-approve-deeper','Approve deeper investigation');approve.type='button';approve.dataset.trailAction='continue-approved';approve.disabled=running();host.append(approve);}
  }
  function syncSelectedLocation(entry) {
    // Refresh must restore the selected persisted step, including a newly
    // completed branch. Starting a fresh request must not retain an older case.
    if(!global.location||!global.history?.replaceState||!global.URL)return;
    const url=new global.URL(global.location.href);if(url.pathname!=='/investigation')return;
    if(entry?.caseId&&entry?.nodeId){url.searchParams.set('case_id',entry.caseId);url.searchParams.set('node_id',entry.nodeId);}
    else{url.searchParams.delete('case_id');url.searchParams.delete('node_id');}
    const target=url.pathname+url.search+url.hash;if(target!==global.location.pathname+global.location.search+global.location.hash)global.history.replaceState(null,'',target);
  }
  function render(reason='update') {
    // Initial attach must leave the incoming deep link available to bootstrap.
    if(selected()||reason==='new-investigation')syncSelectedLocation(selected());
    const entry=selected();setText(byId('question'),entry?.question||'');const signature=`${entry?.key||''}:${entry?.version||0}`;if(signature!==findingSignature){findingSignature=signature;markdown(byId('finding'),entry?.status==='clarification'?'':entry?.result?.summary||entry?.caseSummary?.summary||entry?.message||'');
      const persistence=entry?.result?.case_persistence_status==='unavailable',checkpoint=!!text(entry?.envelope?.request_checkpoint_warning);
      if(persistence||checkpoint){const warning=make('p','trail-notice it-persistence-warning',persistence?'Case history could not be saved. This result remains available on this page. Restore case storage before continuing; do not repeat an executed search just to save it.':'The delivery checkpoint could not be saved. Open the saved case before retrying; this submission will not dispatch again automatically.');warning.dataset.state='blocked';warning.setAttribute('role','status');byId('finding')?.append(warning);}
    }
    renderEvidence(entry);renderDiscovery(entry);renderActions(entry);renderHistory();notify(reason);
    // Subscribers can replace dynamic output headers. Decorate their final DOM
    // and reread selection in case a subscriber changed the selected step.
    const output=selected();global.LegionOutputInfo?.update(output?.result,{historical:output?.fromSavedCase===true||isHistorical()});
  }
  function showSelected(reason,legacy=true) {
    const entry=selected();if(legacy&&entry){bridge.renderResult?.(copy(entry.result),{envelope:copy(entry.envelope),historical:isHistorical(),settings:copy(entry.settings),key:entry.key,question:entry.question,status:entry.status,label:entryLabel(entry),message:entry.message,stage:copy(entry.stage)});if(entry.snapshot)bridge.restoreRuntime?.(copy(entry.snapshot),{historical:isHistorical(),key:entry.key});}
    render(reason);
  }
  function mergeCase(payload) {
    const record=object(payload?.case||payload),caseId=text(record.case_id),timeline=Array.isArray(record.timeline)?record.timeline:[];if(!caseId)return;
    for(const node of timeline){const nodeId=text(node?.node_id);if(!nodeId)continue;const alias=savedKey(caseId,nodeId);let entry=entries.get(aliases.get(alias));if(!entry){entry=newEntry({question:text(node.question)||text(node.active_question)||text(node.title)});entry.status='saved';entry.label='Saved step';entry.caseId=caseId;entry.nodeId=nodeId;entry.parentNodeId=text(node.parent_node_id);aliases.set(alias,entry.key);}entry.caseSummary=copy(node);if(!entry.question)entry.question=text(node.question)||text(node.title);}
    for(const node of timeline)if(node?.node_type==='clarification'&&text(node.parent_node_id)){const parent=entries.get(aliases.get(savedKey(caseId,text(node.parent_node_id))));if(parent){parent.clarificationConsumed=true;parent.clarificationInFlight=false;}}
    render('history-loaded');
  }
  function loadHistory(caseId) {
    if(!caseId||typeof bridge.fetchCase!=='function')return Promise.resolve(false);const revision=(caseLoads.get(caseId)||0)+1,attachment=attachmentRevision,fetchCase=bridge.fetchCase;caseLoads.set(caseId,revision);
    return Promise.resolve().then(()=>fetchCase(caseId)).then(payload=>{if(!attached||attachment!==attachmentRevision||caseLoads.get(caseId)!==revision)return false;mergeCase(payload);return true;}).catch(()=>{if(attached&&attachment===attachmentRevision&&caseLoads.get(caseId)===revision)notice('Saved case history could not be loaded. The current result remains available.');return false;});
  }
  function start(data={}) {
    if(activeKey)return activeKey;const options=object(data.options),submission=text(options.client_submission_id),prior=submission?[...entries.values()].find(value=>!value.result&&text(value.options?.client_submission_id)===submission&&value.question===text(data.question)&&['failed','unknown'].includes(value.status)):null;
    const entry=prior||newEntry(data),source=entries.get(aliases.get(savedKey(text(options.case_id),text(options.parent_node_id)))),binding=clarificationBinding(source);
    if(prior){entry.attemptDiagnostics=[...(entry.attemptDiagnostics||[]),{requestId:entry.requestId,status:entry.status,message:entry.message,diagnostics:copy(entry.diagnostics),snapshot:copy(entry.snapshot)}].slice(-20);entry.status='running';entry.label='Running';entry.requestId='';entry.stage=null;entry.stages={};entry.message='';entry.diagnostics=null;entry.snapshot=null;entry.version++;}
    if(binding&&text(options.clarification_response)&&text(options.clarification_request_id)===binding.clarification_request_id&&text(options.clarification_investigation_id)===binding.clarification_investigation_id){entry.originalQuestion=source.originalQuestion||source.question;entry.clarificationResponse=text(options.clarification_response);entry.clarificationSourceKey=source.key;source.clarificationInFlight=true;source.replyDraft=entry.clarificationResponse;entry.settings=copy(source.settings);}
    activeKey=entry.key;const followsSelectedParent=!!text(options.parent_node_id)&&text(options.parent_node_id)===selected()?.nodeId&&text(options.case_id)===selected()?.caseId;if(entry.clarificationSourceKey||followsSelectedParent||!pinned||!selectedKey){selectedKey=entry.key;pinned=false;selectionRevision++;evidenceExpanded=false;}notice('');render('start');return entry.key;
  }
  function stage(event={}) {
    const entry=entries.get(activeKey);if(!entry)return false;const requestId=text(event.request_id);if(entry.requestId&&requestId&&entry.requestId!==requestId)return false;if(requestId)entry.requestId=requestId;
    if(event.observation?.kind==='operation'){entry.snapshot=captureSnapshot();render('stage');return true;}
    entry.stage=copy(event);const stageKey=text(event.node)||text(event.stage);if(stageKey)entry.stages[stageKey]=copy(event);if(event.observation?.confirmed===true)entry.snapshot=captureSnapshot();if(selectedKey===entry.key)notice(entry.stage.label||entry.stage.title||'Investigation running.');render('stage');return true;
  }
  function findingPreview(event={}) {
    const entry=entries.get(activeKey);
    if(!entry||entry.status!=='running'||!entry.requestId||entry.requestId!==event.request_id||
        !Array.isArray(event.result?.investigation?.evidence?.records))return false;
    entry.findingPreview=copy(event.result);
    notify('finding-preview');
    return true;
  }
  function boundReplay(entry,metadata,originalRequestId){const replay=object(metadata);return !!text(entry.options?.client_submission_id)&&replay.search_redispatched===false&&!!originalRequestId&&text(replay.original_request_id)===originalRequestId&&!!text(replay.current_request_id)&&(!entry.requestId||text(replay.current_request_id)===entry.requestId);}
  function complete(data={}) {
    const entry=entries.get(activeKey);if(!entry||data.key&&data.key!==entry.key)return false;const envelope=object(data.envelope),requestId=text(envelope.request_id)||text(data.result?.request_id),replayed=boundReplay(entry,envelope.request_replay,requestId);if(entry.requestId&&requestId&&entry.requestId!==requestId&&!replayed)return false;if(replayed&&text(data.result?.request_id||envelope.result?.request_id)!==requestId)return false;if(entry.result)return entry.key;
    entry.findingPreview=null;entry.result=copy(object(data.result||envelope.result));entry.envelope=copy(envelope);entry.snapshot=replayed?savedJournalSnapshot(entry.result):captureSnapshot(data.snapshot);entry.requestId=requestId||entry.requestId;const outcome=classifyOutcome(entry.result);entry.status=outcome.status;entry.label=outcome.label;entry.version++;associate(entry);latestKey=entry.key;clearSubmission(entry.options?.client_submission_id);
    const source=entries.get(entry.clarificationSourceKey);if(source){const binding=clarificationBinding(source);source.clarificationInFlight=false;source.clarificationConsumed=true;try{if(binding)bridge.clearClarificationDraft?.(copy(binding));}catch(_){}}
    if(!selectedKey)selectedKey=entry.key;if(selectedKey===entry.key){notice(entry.label,entry.status);showSelected('complete',false);}else showSelected('complete-historical',true);loadHistory(entry.caseId);return entry.key;
  }
  function end(data={}) {
    const entry=entries.get(activeKey);if(!entry||data.key&&data.key!==entry.key)return false;if(entry.requestId&&text(data.requestId)&&entry.requestId!==text(data.requestId)&&!boundReplay(entry,data.diagnostics?.request_replay,text(data.requestId)))return false;
    entry.findingPreview=null;
    if(data.diagnostics&&typeof data.diagnostics==='object')entry.diagnostics=copy(data.diagnostics);
    const diagnostics=object(data.diagnostics),saved=object(diagnostics.result),context=object(saved.case_context),outerContext=object(diagnostics.case_context),savedRequest=text(saved.request_id),outerRequest=text(diagnostics.request_id)||text(data.requestId),replayed=boundReplay(entry,diagnostics.request_replay,savedRequest);
    const sameRequest=!!savedRequest&&!!outerRequest&&(savedRequest===outerRequest||replayed)&&(!entry.requestId||entry.requestId===outerRequest||replayed);
    const sameNode=!!text(context.case_id)&&!!text(context.node_id)&&text(context.case_id)===text(outerContext.case_id)&&text(context.node_id)===text(outerContext.node_id)&&(!entry.caseId||entry.caseId===text(context.case_id))&&(!entry.nodeId||entry.nodeId===text(context.node_id))&&(!text(entry.options?.case_id)||text(entry.options.case_id)===text(context.case_id))&&(!text(entry.options?.parent_node_id)||text(entry.options.parent_node_id)===text(context.parent_node_id));
    if(!entry.result&&sameRequest&&sameNode&&['failed','cancelled'].includes(classifyOutcome(saved).status)){
      entry.result=copy(saved);entry.envelope=copy(diagnostics);entry.snapshot=replayed?savedJournalSnapshot(saved):captureSnapshot(data.snapshot);const outcome=classifyOutcome(saved);entry.status=outcome.status;entry.label=outcome.label;entry.message=text(data.message);entry.version++;latestKey=entry.key;associate(entry);loadHistory(entry.caseId);
      const parent=entries.get(entry.clarificationSourceKey),binding=clarificationBinding(parent),answer=object(saved.clarification_context);
      if(binding&&['request_and_investigation','request','legacy_investigation_only'].includes(answer.identity_verification)&&text(answer.case_id)===binding.case_id&&text(answer.parent_node_id)===binding.parent_node_id&&text(answer.pending_request_id)===text(binding.clarification_request_id)&&text(answer.pending_investigation_id)===text(binding.clarification_investigation_id)){parent.clarificationConsumed=true;parent.clarificationInFlight=false;}
    }
    if(entry.result)clearSubmission(entry.options?.client_submission_id);
    if(!entry.result){entry.status=['failed','cancelled','blocked','clarification','unknown'].includes(data.status)?data.status:'unknown';entry.label=text(data.label)||(entry.status==='unknown'?'No verified result':entry.status[0].toUpperCase()+entry.status.slice(1));entry.requestId=text(data.requestId)||entry.requestId;entry.message=text(data.message);entry.version++;latestKey=entry.key;entry.snapshot=captureSnapshot(data.snapshot);}const source=entries.get(entry.clarificationSourceKey);if(source)source.clarificationInFlight=false;activeKey='';if(selectedKey===entry.key)notice(entry.message||(entry.status==='completed'?'':entry.label),entry.status);showSelected('end',!selected()?.result||isHistorical());return true;
  }
  async function select(key, options={}) {
    let entry=entries.get(key);if(!entry&&options.nodeId)entry=entries.get(aliases.get(savedKey(text(key),text(options.nodeId))));if(!entry)return false;
    const revision=++selectionRevision;selectedKey=entry.key;pinned=entry.key!==(activeKey||latestKey);evidenceExpanded=false;notice('');if(entry.result){showSelected('select');return true;}showSelected('select-pending');if(entry.key===activeKey){notice(entry.stage?.label||entry.stage?.title||'Investigation running.');return true;}if(!entry.caseId||!entry.nodeId){notice(entry.message||entry.label,entry.status);return true;}if(running()&&bridge.canRestoreDuringRun!==true){notice('A run is active. This saved step can be restored after it finishes.');return false;}if(typeof bridge.loadCaseNode!=='function')return false;
    const attachment=attachmentRevision,isCurrent=()=>attached&&attachment===attachmentRevision&&revision===selectionRevision;
    try{const loaded=await bridge.loadCaseNode(entry.caseId,entry.nodeId,{selectionToken:revision,isCurrent});if(!isCurrent())return false;const result=object(loaded?.result||loaded||getState().lastAskResult),context=object(result.case_context);if(!Object.keys(result).length||(text(context.case_id)||text(loaded?.case_id))!==entry.caseId||(text(context.node_id)||text(loaded?.node_id))!==entry.nodeId){notice('The saved step was not restored. Its recorded identity could not be verified.','failed');return false;}entry.result=copy(result);entry.fromSavedCase=true;entry.envelope={result:copy(result)};entry.snapshot=entry.snapshot||savedJournalSnapshot(result);const outcome=classifyOutcome(result);entry.status=outcome.status;entry.label=outcome.label;entry.version++;associate(entry);showSelected('restored');return true;}catch(error){if(isCurrent())notice(text(error?.message)||'Saved step could not be restored.','failed');return false;}
  }
  function restore(data={}) {
    const result=object(data.result||data.envelope?.result);if(!Object.keys(result).length)return false;const context=object(result.case_context),alias=savedKey(text(context.case_id),text(context.node_id));let entry=entries.get(aliases.get(alias));if(!entry)entry=newEntry({question:text(result.active_question)||text(result.question),settings:data.settings});entry.result=copy(result);entry.fromSavedCase=true;entry.envelope=copy(data.envelope)||{result:copy(result)};entry.snapshot=copy(data.snapshot)||entry.snapshot||savedJournalSnapshot(result);const outcome=classifyOutcome(result);entry.status=outcome.status;entry.label=outcome.label;entry.version++;associate(entry);selectedKey=entry.key;if(!latestKey)latestKey=entry.key;pinned=true;selectionRevision++;evidenceExpanded=false;showSelected('restored',false);loadHistory(entry.caseId);return entry.key;
  }
  function submissionPayload(question, options={}) {
    const q=text(question).trim();if(!q)return null;const entry=selected();if(options.mode!=='new'&&pendingEntry())return clarificationReply(q);const mode=options.mode==='followup'?'followup':'new';if(mode==='new')return{question:q};
    if(!entry?.caseId||!entry?.nodeId)return null;const staged=currentSelection(entry);if(staged&&q===staged.text)return{question:q,case_id:entry.caseId,parent_node_id:entry.nodeId,pivot_context:copy(staged.contextOverride),pivot_candidate:copy(staged.candidate)};
    return{question:q,case_id:entry.caseId,parent_node_id:entry.nodeId};
  }
  function submissionId(){if(typeof global.crypto?.randomUUID==='function')return global.crypto.randomUUID();const bytes=new Uint8Array(16);if(typeof global.crypto?.getRandomValues==='function')global.crypto.getRandomValues(bytes);else for(let i=0;i<16;i++)bytes[i]=Math.floor(Math.random()*256);bytes[6]=(bytes[6]&15)|64;bytes[8]=(bytes[8]&63)|128;return[...bytes].map((n,i)=>([4,6,8,10].includes(i)?'-':'')+n.toString(16).padStart(2,'0')).join('');}
  function clearSubmission(id){if(!id)return;for(const[identity,value]of submissionDrafts)if(value===id){submissionDrafts.delete(identity);try{bridge.clearSubmissionDraft?.({identity,id});}catch(_){}}}
  function submission(question,options={}){const payload=submissionPayload(question,options);if(!payload)return null;let settings={};try{settings=object(bridge.submissionSettings?.());}catch(_){}const identity=JSON.stringify({payload,settings});let id=submissionDrafts.get(identity);if(!id&&options.mode!=='new')try{id=bridge.readSubmissionDraft?.(identity);}catch(_){}if(typeof id!=='string'||!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(id))id=submissionId();submissionDrafts.set(identity,id);try{bridge.writeSubmissionDraft?.({identity,id});}catch(_){}return{...payload,client_submission_id:id};}
  function retrySubmission(question){const entry=selected();if(!entry||!['failed','unknown'].includes(entry.status))return null;const q=text(question).trim();
    if(entry.result){const r=object(entry.result);if(!entry.caseId||!entry.nodeId||entry.status!=='failed'||![entry.question,text(r.active_question),entry.clarificationResponse].filter(Boolean).includes(q))return null;const payload=submission(text(r.active_question)||entry.question,{mode:'followup'});if(!payload)return null;const bounds=object(r.executed_query_args||r.request_time_bounds);for(const key of['earliest_time','latest_time'])if(bounds[key]!=null)payload[key]=copy(bounds[key]);return{...payload,retry_kind:'explicit_new_submission',retry_of_request_id:text(r.request_id)||undefined,settings:copy(entry.settings),prior_execution_status:text(r.execution_status)||'unknown'};}
    if(q!==entry.question||!text(entry.options?.client_submission_id))return null;try{const settings=object(bridge.submissionSettings?.()),sort=value=>JSON.stringify(Object.keys(object(value)).sort().map(key=>[key,value[key]]));if(typeof bridge.submissionSettings==='function'&&sort(settings)!==sort(entry.settings))return null;}catch(_){return null;}return copy(entry.options);}
  function beginNew(){if(running())return false;const entry=selected();if(entry){entry.staged=null;clearSubmission(entry.options?.client_submission_id);}bridge.clearFollowup?.();selectedKey='';pinned=false;selectionRevision++;evidenceExpanded=false;notice('');bridge.renderResult?.(null,{question:'',status:'idle',label:'Ready',historical:false});render('new-investigation');return true;}
  function returnLatest(){pinned=false;return(activeKey||latestKey)?select(activeKey||latestKey):Promise.resolve(false);}
  function setHistoryFilter(value){historyFilter=['pivots','no_results'].includes(value)?value:'all';for(const node of byId('historyControls')?.querySelectorAll('[data-history-filter]')||[])node.setAttribute('aria-pressed',String(node.dataset.historyFilter===historyFilter));renderHistory();notify('history-filter');return historyFilter;}
  function selectedEntry(){const entry=selected();return entry?immutable({key:entry.key,question:entry.question,originalQuestion:entry.originalQuestion,clarificationResponse:entry.clarificationResponse,clarificationSourceKey:entry.clarificationSourceKey,replyDraft:entry.replyDraft,clarificationConsumed:entry.clarificationConsumed,attemptDiagnostics:copy(entry.attemptDiagnostics||[]),settings:copy(entry.settings),result:copy(entry.result),findingPreview:copy(entry.findingPreview),envelope:copy(entry.envelope),diagnostics:copy(entry.diagnostics),snapshot:copy(entry.snapshot),status:entry.status,label:entryLabel(entry),message:entry.message,stage:copy(entry.stage),stages:copy(entry.stages),caseId:entry.caseId,nodeId:entry.nodeId,parentNodeId:entry.parentNodeId,requestId:entry.requestId,isHistorical:isHistorical()}):null;}
  function stageFollowup(index) {
    const entry=selected(),candidate=candidates(entry)[Number(index)];if(!entry||!candidate||!candidateAvailable(candidate)||running()||!entry.caseId||!entry.nodeId||typeof bridge.stageFollowup!=='function')return false;const selection=selectionFor(entry,candidate,Number(index));if(!selection.text)return false;entry.staged=copy(selection);bridge.stageFollowup(copy(selection));render('followup-staged');return copy(selection);
  }
  function clearStaged(){const entry=selected();if(entry)entry.staged=null;bridge.clearFollowup?.();render('followup-cleared');return!!entry;}
  async function click(event) {
    const filter=event.target?.closest?.('[data-history-filter]');if(filter&&event.currentTarget?.contains(filter)){setHistoryFilter(filter.dataset.historyFilter);return;}
    const target=event.target?.closest?.('[data-trail-action]');if(!target||!event.currentTarget?.contains(target))return;const action=target.dataset.trailAction;
    try{if(action==='select')await select(target.dataset.trailKey);else if(action==='stage-followup'&&target.dataset.trailKey===selectedKey)stageFollowup(target.dataset.candidateIndex);else if(action==='open-evidence')bridge.viewEvidence?.(target.dataset.evidenceRef);else if(action==='expand-evidence'){evidenceExpanded=!evidenceExpanded;render('evidence-expanded');}else if(action==='continue-approved'&&!running())await bridge.continueApproved?.();}catch(error){notice(text(error?.message)||'The selected action could not be completed.','failed');}
  }
  function attach(value={}) {
    if(attached)for(const name of ['history','historyControls','actions','evidence'])byId(name)?.removeEventListener('click',click);bridge=value||{};attached=true;attachmentRevision++;historyRows.clear();byId('history')?.replaceChildren();findingSignature=evidenceSignature=actionSignature=discoverySignature=discoveryKey='';for(const name of ['history','historyControls','actions','evidence'])byId(name)?.addEventListener('click',click);render('attach');setHistoryFilter(historyFilter);return api;
  }
  function destroy() {for(const name of ['history','historyControls','actions','evidence'])byId(name)?.removeEventListener('click',click);attached=false;attachmentRevision++;selectionRevision++;listeners.clear();caseLoads.clear();submissionDrafts.clear();entries.clear();aliases.clear();historyRows.clear();order=[];activeKey=selectedKey=latestKey='';historyFilter='all';bridge={};}
  function inspect() {return Object.freeze({activeKey,selectedKey,latestKey,historyFilter,isHistorical:isHistorical(),running:running(),entries:Object.freeze(order.map(key=>{const entry=entries.get(key);return Object.freeze({key,question:entry.question,caseId:entry.caseId,nodeId:entry.nodeId,parentNodeId:entry.parentNodeId,status:entry.status,requestId:entry.requestId,hasResult:!!entry.result,hasSnapshot:!!entry.snapshot,stagedSignature:entry.staged?.candidate?.signature||''});}))});}
  const api=Object.freeze({attach,start,stage,findingPreview,complete,end,select,restore,submission,retrySubmission,beginNew,classifyOutcome,pendingClarification,setClarificationReply,clarificationReply,stageFollowup,clearStaged,returnLatest,selectedEntry,setHistoryFilter,isHistorical,selectedResult:()=>copy(selected()?.result),selectedSnapshot:()=>copy(selected()?.snapshot),selectedSettings:()=>copy(selected()?.settings),stagedSelection:()=>copy(currentSelection(selected())),loadHistory,inspect,destroy,subscribe:listener=>{if(typeof listener!=='function')return()=>{};listeners.add(listener);return()=>listeners.delete(listener);}});
  global.LegionInvestigationTrail=api;
})(window);
