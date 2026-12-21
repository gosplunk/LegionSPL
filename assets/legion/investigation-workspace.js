/* Guided presentation and explicit case actions. Saved GETs never execute work. */
(function(global){
'use strict';
const $=id=>document.getElementById(id), make=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;};
const obj=v=>v&&typeof v==='object'&&!Array.isArray(v)?v:{}, rows=v=>Array.isArray(v)?v:[];
const button=(label,action,primary=false)=>{const b=make('button',primary?'trail-primary gw-button':'trail-button gw-button',label);b.type='button';b.onclick=action;return b;};
const fmt=epoch=>epoch!==undefined&&epoch!==null?new Date(epoch*1000).toLocaleString():'Not recorded';
const readable=v=>global.LegionInvestigationView?.readableTimeRange(v)||'Absolute time bounds not recorded';
const presentation=r=>global.LegionInvestigationView.resultPresentation(r);
const bounds=v=>global.LegionInvestigationView?.effectiveTimeText(v)||'Absolute time bounds not recorded';
let selected={caseId:'',nodeId:'',result:null}, snapshot=null, fetchVersion=0, timer=null, lastResult='', dialog=null, dialogOwner=null, operationView=null, memorySignature='';
const trail=()=>global.LegionInvestigationTrail;
const submissionId=()=>{if(global.crypto?.randomUUID)return global.crypto.randomUUID();const bytes=new Uint8Array(24);global.crypto.getRandomValues(bytes);return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');};
async function api(path,data){const response=await (global.legionActivityFetch||global.fetch)('/api/case-workspace'+path,data?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)}:undefined);const body=await response.json();if(!response.ok)throw Error(body.error||'Case action unavailable');return body;}
function message(host,text,error=false){const p=make('p',error?'gw-error':'gw-muted',text);p.setAttribute('role',error?'alert':'status');host.append(p);return p;}
function disclosure(title,value){const d=make('details','gw-details');d.append(make('summary','',title),make('pre','',typeof value==='string'?value:JSON.stringify(value,null,2)));return d;}
function openDialog(title){operationView=null;if(!dialog){dialog=make('dialog','gw-drawer');dialog.id='gw-drawer';document.body.append(dialog);dialog.addEventListener('close',()=>{const owner=dialogOwner?.isConnected?dialogOwner:[...document.querySelectorAll('.gw-memory button')].find(b=>b.textContent===dialogOwner?.textContent);(owner||$('question'))?.focus({preventScroll:true});});dialog.addEventListener('click',e=>{if(e.target===dialog){const r=dialog.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)dialog.close();}});}dialogOwner=document.activeElement;dialog.replaceChildren();const head=make('header','gw-drawer-head');const heading=make('h2','',title);heading.id='gw-dialog-title';head.append(heading,button('Close',()=>dialog.close()));dialog.setAttribute('aria-labelledby',heading.id);dialog.append(head);const body=make('div','gw-drawer-body');dialog.append(body);if(!dialog.open)dialog.showModal();return body;}
function info(host,label,producer,details){const d=make('details','gw-info');const s=make('summary','','ⓘ');s.setAttribute('aria-label','About '+label);d.append(s);const body=make('div','gw-info-content');body.append(make('strong','',producer),disclosure('Execution details',details));d.append(body);host.append(d);}
document.addEventListener('keydown',e=>{const opened=document.querySelector('.gw-info[open]');if(e.key==='Escape'&&opened){e.preventDefault();e.stopImmediatePropagation();opened.open=false;opened.querySelector('summary').focus();}},true);
document.addEventListener('pointerdown',e=>{for(const opened of document.querySelectorAll('.gw-info[open]'))if(!opened.contains(e.target))opened.open=false;},true);
function linkNode(cid,nid,label){const a=make('a','gw-link',label);a.href='/investigation?case_id='+encodeURIComponent(cid)+'&node_id='+encodeURIComponent(nid);return a;}
function selectedPacket(){return obj(selected.result?.investigation?.evidence);}
function recordedKind(result){
 const packet=obj(result?.investigation?.evidence),records=rows(packet.records),definitions=rows(packet.source_definitions);
 if(!records.length)return '';
 const names=records.map(r=>definitions.filter(d=>d.record_id===r.id).map(d=>d.definition?.name));
 return names.every(v=>v.length===1&&typeof v[0]==='string'&&v[0]===names[0][0])?names[0][0]:'';
}
function sharedHost(records){
 const host=records[0]?.fields?.host;
 return typeof host==='string'&&host.length<=128&&records.every(r=>r.fields?.host===host)?host:'';
}
function failedLogonHeadline(result){
 const investigation=result.investigation;
 if(investigation?.finding_context?.kind!=='windows_failed_logons')return '';
 const {query,records}=obj(investigation.evidence);
 if(query?.executed!==true||!rows(records).length)return '';
 const {scopeComplete,capped,kind}=presentation(result);
 const count=records.length,counts=obj(query.completeness);
 const completeCount=scopeComplete&&!capped&&kind==='event_records'&&counts.results_complete===true
  &&counts.rows_returned===count&&counts.total_rows===count;
 const wording=completeCount?(count===1?'Failed logon recorded':'Failed logons recorded'):'Failed authentication recorded';
 const host=sharedHost(records);
 return wording+(host?' on '+host:'');
}
function headline(result,status){
 const states={running:'Investigating your question…',partial:'Partial evidence is available',clarification:'Your scope needs clarification',failed:'Investigation failed',cancelled:'Investigation cancelled',blocked:'Investigation could not execute',unknown:'Investigation outcome is not yet verified'};
 if(status==='partial'&&result&&result.execution_status==='not_executed')return 'No supported answer yet';
 if(status==='partial'&&presentation(result).coveragePartial&&presentation(result).scopeComplete)status='completed';
 if(result&&(status==='completed'||status==='partial')){
  const finding=failedLogonHeadline(result);
  if(finding)return finding;
 }
 if(states[status])return states[status];
 if(!result)return 'Start a security investigation';
 if(status!=='completed')return 'Result not verified';
 const view=presentation(result),kind=recordedKind(result);
 const records=rows(result.investigation?.evidence?.records),commonHost=sharedHost(records);
 if(view.scopeComplete&&!view.capped&&records.length===result.rows_returned&&kind)return result.rows_returned+' '+kind+' '+(result.rows_returned===1?'record':'records')+' returned'+(commonHost?' on '+commonHost:'');
 const operation=records[0]?.fields?.eventName;
 if(view.executed&&operation&&records.every(r=>r.fields?.eventName===operation)&&typeof operation==='string'&&operation.length<120)return operation+' recorded'+(commonHost?' on '+commonHost:'');
 const meaning=result.analytical_completion;
 if(view.scopeComplete&&view.kind==='event_records'&&meaning?.captured?.coverage_request?.concept_id==='AUTHENTICATION_ACTIVITY'&&rows(meaning.satisfied).some(p=>p.semantic_role==='authentication_outcome'&&p.value==='failure')&&commonHost)return 'Failed authentication recorded on '+commonHost;

 return view.headline;
}
// The compact card reads the same packet, dispatches and immutable refs as Evidence.
function referenceButton(packet,id,label){
 const live=selected.preview===true;
 const b=button(label||global.LegionInvestigationView.referenceLabel(packet,id),()=>openEvidence(id,packet,live));
 b.className='gw-record-link';b.dataset.evidenceRef=id;return b;
}
function recordDescription(packet,record){
 const fields=obj(record.fields),native=rows(packet.facts).find(f=>f.kind==='event_structure'&&f.source_refs?.includes(record.id))?.value?.system||{};
 const source=fields.sourcetype||fields.index,host=fields.host||native.Computer;
 const code=fields.EventCode||fields.EventID||native.EventID,rawTime=fields._time||native.TimeCreated?.SystemTime;
 const date=typeof rawTime==='string'&&/^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(rawTime)?new Date(rawTime):null;
 const when=date&&Number.isFinite(+date)?date.toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit',second:'2-digit',timeZoneName:'short'}):rawTime;
 const parts=[source,code?'Event '+code:fields.eventName,host,when].filter(v=>typeof v==='number'||typeof v==='string'&&v.trim());
 if(!parts.length || !code&&!when){
  const extras=Object.entries(fields).filter(([key,v])=>!['_raw','sourcetype','index','host','_time'].includes(key)&&['number','string'].includes(typeof v)&&String(v).length<=100);
  for(const [key,value] of extras.slice(0,2))parts.push(key+'='+value);
 }
 return parts.map(v=>String(v).slice(0,150)).join(' · ')||global.LegionInvestigationView.referenceLabel(packet,record.id);
}
function displayAttack(attack,packet,status){
 const host=$('gw-attack');host.replaceChildren();
 const title=make('strong','','MITRE ATT&CK');host.append(title);
 const mappings=[...rows(attack?.supported).map(m=>[m,'Supported']),...rows(attack?.candidates).map(m=>[m,'Tentative hypothesis'])];
 const groups=new Map();
 for(const [mapping,level] of mappings){
  if(!mapping.technique_id||!mapping.name)continue;
  const label=level+' · '+mapping.technique_id+' '+mapping.name;
  if(!groups.has(label))groups.set(label,[]);
  groups.get(label).push(mapping);
 }
 const knownRecords=new Set(rows(packet.records).map(r=>r.id));
 for(const [label,group] of groups){
  const detail=make('details','gw-mapping');detail.append(make('summary','',label));
  const rationales=new Set(),gaps=new Set(),refs=new Set();
  if(group.some(m=>m.origin==='source_rule'))detail.append(make('p','gw-muted','Source-backed rule'));
  for(const m of group){
   if(m.rationale)rationales.add(m.rationale);
   for(const gap of rows(m.missing_evidence))gaps.add(gap);
   for(const id of [...rows(m.record_ids),...rows(m.evidence_refs)]){
    if(knownRecords.has(id))refs.add(id);
    for(const ref of rows(packet.facts).find(f=>f.id===id)?.source_refs||[])if(knownRecords.has(ref))refs.add(ref);
   }
  }
  for(const reason of rationales)detail.append(make('p','',reason));
  for(const gap of gaps)detail.append(make('p','gw-muted',gap));
  for(const id of refs)detail.append(referenceButton(packet,id));
  host.append(detail);
 }
 if(!mappings.length){
  const label=attack?.review_status==='insufficient_evidence'?'Reviewed · insufficient evidence':
   attack?.review_status==='unavailable'?'ATT&CK catalog unavailable':
   ({skipped:'Review skipped',not_needed:'Review skipped',invalid:'Review failed validation',failed:'Review failed',unavailable:'Review unavailable'})[status]||'Not assessed';
  host.append(make('span','gw-muted',label));
 }
}
function displaySavedFinding(result,packet,meaning){
 const analysis=obj(result?.investigation?.analysis),records=rows(packet.records),observations=$('gw-observations');
 const context=obj(result?.investigation?.finding_context);
 const samples=records.slice(0,2),facts=rows(packet.facts),supportingIds=[];
 observations.replaceChildren();observations.hidden=!result;
 if(result){
  observations.append(make('h3','','What supports it'));
  if(context.observation)observations.append(make('p','',context.observation));
  for(const record of samples){
   const row=make('p','gw-observation');
   const observation=rows(analysis.observations).find(o=>o.origin==='server_derived'&&o.source_kind!=='retained_query_result'
    &&rows(o.evidence_anchors).some(a=>a.record_id===record.id));
   const definition=rows(packet.source_definitions).find(d=>d.record_id===record.id)?.definition?.name;
   const text=context.observation?'':observation?.text||definition;
   if(text)row.append(document.createTextNode(text+' '));
   row.append(referenceButton(packet,record.id,recordDescription(packet,record)));observations.append(row);supportingIds.push(record.id);
  }
  if(!samples.length){
   const fact=facts.find(f=>f.kind==='query_result');observations.append(fact?referenceButton(packet,fact.id,fact.text):make('p','gw-muted',meaning.executed?'The saved search has no linked record preview.':'No completed search receipt is available.'));
  }
 }
 const assessment=$('gw-assessment');assessment.replaceChildren();assessment.hidden=!result;
 if(result){
  const accepted=['complete','partial'].includes(analysis.status),role=analysis.role;
  const nodes=['security_evidence_review','analyst_evidence_review'];
  const ids=new Set(rows(analysis.review_units).map(u=>u.record_id));
  const calls=rows(result.actual_model_calls).filter(c=>c.success===true&&['security_reviewer','evidence_reviewer'].includes(c.role)&&(!role||c.role===role)
   && (nodes.includes(c.metrics?.graph_node)||ids.has(c.metrics?.evidence_record_id)));
  const models=[...new Set(calls.map(c=>c.metrics?.response_model||c.metrics?.resolved_model||c.model).filter(Boolean))];
  const label=role==='evidence_reviewer'&&analysis.kind!=='security'?'Evidence assessment':'Security assessment';
  const header=make('h3','',label);assessment.append(header);
  if(models.length)header.append(make('span','gw-muted',' · '+models.join(', ')));
  const interpretation=accepted&&rows(analysis.interpretations).find(i=>i.text);
  const hypothesis=accepted&&!interpretation&&rows(analysis.hypotheses).find(h=>h.text);
  const status=analysis.status;
  const unavailable=['unavailable','invalid'].includes(status)?'Review unavailable':status==='not_needed'||status==='skipped'?'Review skipped':'Not assessed';
  const historical=context.limitation&&analysis.content_origin?.catalog_version==='1.2'&&interpretation;
  const body=historical?make('details','gw-mapping'):assessment;
  if(historical){
   assessment.append(make('p','',context.limitation));
   body.append(make('summary','','Original reviewer interpretation'));
   assessment.append(body);
  }
  body.append(make('p','',interpretation?.text||(hypothesis?'Hypothesis · '+hypothesis.text:accepted?'The reviewer withheld an interpretation.':unavailable)));
  const caveat=accepted&&(interpretation?.rationale||hypothesis?.missing_evidence?.[0]||analysis.gaps?.[0]||analysis.limitations?.[0]);
  if(caveat&&!interpretation?.text?.includes(caveat))body.append(make('p','gw-muted',caveat));
  if(status==='partial')assessment.append(make('p','gw-muted','Review completed for part of the retained evidence.'));
  displayAttack(result.investigation?.attack,packet,status);
 }
 $('gw-attack').hidden=!result;
 const next=$('gw-next-check'),check=context.next_check||rows(analysis.follow_up_questions).find(q=>q.question)?.question||rows(result?.investigation?.pivots).find(p=>p.availability?.status==='available')?.next_question;
 next.replaceChildren();next.hidden=!result;
 if(result)next.append(make('strong','','Next check · '),document.createTextNode(check||(records.length?'Inspect the original records and compare their values in the saved search window.':'Check which sources and time window the search covered.')));
 const link=global.LegionMcpResponse.findingLink(result||{},supportingIds),handoff=$('gw-splunk');
 handoff.hidden=!link.available;handoff.dataset.mode=link.mode;
 if(link.available){handoff.href=link.href;handoff.textContent=link.label+' ↗';handoff.title=link.mode==='scoped'?'Proposed pivot using the original search window':'Reopen the recorded query and original search window';}else handoff.removeAttribute('href');
 $('gw-pivot-note').hidden=!link.available;$('gw-pivot-note').textContent=link.mode==='scoped'?'Proposed follow-up · opens in Splunk':'Executed search · original time window';
 const links=$('gw-support-records');links.replaceChildren();
 if(records.length){links.append(make('h4','','Supporting records'));for(const record of records)links.append(referenceButton(packet,record.id,recordDescription(packet,record)));}
}
function displayLive(entry){
 const live=entry?.status==='running',strip=$('gw-running');strip.hidden=!live;if(!live)return;
 const runtime=global.LegionPlaybookRuntime,snapshot=entry.snapshot||runtime?.snapshot(),nodes=snapshot?.nodes||{};
 const stages=runtime?.descriptor?.stages||[];
 if(!strip.children.length){
  for(const stage of stages){const item=make('span','gw-stage',stage.label);item.dataset.stage=stage.id;strip.append(item);}
  strip.append(make('span','gw-strip-link','Open Playbook ↗'));
 }
 for(const stage of stages){
  const statuses=stage.node_ids.map(id=>nodes[id]?.status);
  const el=[...strip.children].find(n=>n.dataset.stage===stage.id);
  if(el)el.dataset.state=statuses.includes('running')?'running':statuses.includes('completed')?'complete':'pending';
 }
 const review=nodes.security_evidence_review?.status==='running'?nodes.security_evidence_review:nodes.analyst_evidence_review?.status==='running'?nodes.analyst_evidence_review:null;
 const host=$('gw-assessment');host.hidden=false;
 const models=rows(review?.attempts).flatMap(a=>rows(a.operations)).filter(o=>o.type==='llm'&&o.status==='running').map(o=>o.model).filter(Boolean);
 const status=review?(models.length?'Reviewing returned evidence · '+[...new Set(models)].join(', '):'Preparing evidence review'):'Waiting for returned evidence';
 if(host.dataset.live!==status||!host.children.length){host.dataset.live=status;host.replaceChildren(make('h3','','Security assessment'),make('p','gw-live-status',status));}
 $('trail-finding-step').hidden=false;
 const count=nodes.run_tool?.output_excerpt?.rows_returned;
 $('gw-attack').hidden=true;
 $('gw-next-check').hidden=true;
 if(entry.findingPreview){$('gw-headline').textContent=headline(entry.findingPreview,'completed');return;}
 $('gw-headline').textContent=Number.isInteger(count)?count+' result rows returned':review?'Search evidence is under review':'Investigation in progress';
}

let lastCardSignature='';
function sync(){
 const entry=trail()?.selectedEntry();if(!$('trail-narrative'))return;
 const result=entry?.result||(entry?.status==='running'?entry.findingPreview:null)||null, packet=obj(result?.investigation?.evidence), query=obj(packet.query);
 const cid=entry?.caseId||'',nid=entry?.nodeId||'',identity=cid+':'+nid+':'+(result?.request_id||'');
 selected={caseId:cid,nodeId:nid,result,preview:!entry?.result&&!!entry?.findingPreview};
 const signature=JSON.stringify([entry?.key,entry?.status,result?.request_id,packet.packet_id,result?.execution_status]);
 if(signature===lastCardSignature){displayLive(entry);decorateEvidence();return;}
 lastCardSignature=signature;
 $('gw-support').open=false;
 $('gw-headline').textContent=headline(result,entry?.status);

 const scope=$('gw-scope');scope.replaceChildren();
 const meaning=presentation(result),executed=meaning.executed;
 const noDispatch=result?.actual_mcp_dispatches?.total_dispatched===0;
 const probes=rows(result?.actual_mcp_dispatches?.calls).filter(c=>c.response_received&&c.earliest_time&&c.latest_time);
 const probeTime=probes.length&&probes.every(c=>c.earliest_time===probes[0].earliest_time&&c.latest_time===probes[0].latest_time)?probes[0]:{};
 const branchReceipts=rows(result?.source_execution?.branches),successfulBranches=branchReceipts.filter(b=>['complete','incomplete'].includes(b.status)),incompleteBranches=branchReceipts.filter(b=>b.status!=='complete');
 const sourceScope=branchReceipts.length?successfulBranches.map(b=>(b.dataset?.index||'')+'/'+(b.dataset?.sourcetype||'')).join(', ')+(incompleteBranches.length?' · '+incompleteBranches.length+' source searches incomplete':''):(global.LegionInvestigationView?.scopeText(query.scope)||'Searched sources not recorded');
 const caution=$('gw-finding-caution');caution.hidden=!result||!meaning.limitation;caution.textContent=meaning.limitation;caution.className=meaning.executed&&!meaning.complete?'gw-warning':'gw-muted';
 for(const [label,value]of [[executed?'Searched window':probes.length?'Discovery window':'Search scope',executed?readable(query.effective_time):probes.length?readable(probeTime):noDispatch?'No search has executed for this step':'No completed absolute search receipt'],['Sources',executed?sourceScope:(probes.length?'Discovery only':noDispatch?'No sources searched':'Searched sources not verified')]]){const cell=make('div','gw-scope-item');cell.append(make('span','gw-eyebrow',label),make('span','',value));scope.append(cell);}
 const technical=$('gw-result-contract');technical.replaceChildren(make('summary','','Search scope and receipts'),make('p','',sourceScope),make('p','',meaning.label),make('pre','',bounds(query.effective_time)),make('p','gw-muted','Absolute UTC bounds · start inclusive, end exclusive'));
 const discovery=obj(result?.discovery),decisions=rows(discovery.source_decisions);
 if(decisions.length){
  const why=make('details','gw-source-selection');why.append(make('summary','','Why these sources?'));
  const readableReason=value=>String(value||'Evidence not established').replace(/_/g,' ');
  const branches=rows(result?.source_execution?.branches);
  for(const branch of branches){const source=obj(branch.dataset);why.append(make('p',branch.status==='complete'?'':'gw-muted',(source.index||'')+'/'+(source.sourcetype||'')+' — '+readableReason(branch.status)+(branch.reason?': '+readableReason(branch.reason):'')+(Number.isInteger(branch.rows_returned)?' · '+branch.rows_returned+' event records returned':'')+(Number.isInteger(branch.rows_retained)&&branch.rows_retained!==branch.rows_returned?' · '+branch.rows_retained+' retained in this preview':'')));}
  for(const limitation of rows(result?.source_execution?.limitations))why.append(make('p','gw-muted',String(limitation)));
  for(const [status,label]of [['selected','Selected for the answer'],['unresolved','Relevant or possible sources still unresolved'],['not_assessed','Sources not assessed'],['excluded','Sources outside the permitted scope']]){
   const group=decisions.filter(d=>d.status===status);if(!group.length)continue;
   const section=make('details','');section.append(make('summary','',label+' · '+group.length));
   const list=make('ul','');for(const decision of group){const item=make('li','');const source=obj(decision.candidate);item.append(make('strong','',(source.index||'')+'/'+(source.sourcetype||'')),document.createTextNode(' — '+readableReason(decision.reason)+(decision.saved_knowledge_reused?' · Compatible saved semantic knowledge reused.':'')));if(decision.semantic_summary)item.append(make('p','',String(decision.semantic_summary)));for(const limitation of rows(decision.limitations))item.append(make('p','gw-muted',String(limitation)));list.append(item);}section.append(list);why.append(section);
  }
  for(const limitation of rows(discovery.inventory?.limitations))why.append(make('p','gw-muted',String(limitation)));
  if(discovery.decisions_omitted)why.append(make('p','gw-muted',String(discovery.decisions_omitted)+' additional decisions are retained in the saved diagnostics.'));
  why.append(make('p','gw-muted',discovery.inventory?.saved_inventory_reused?'Compatible saved inventory was reused; current-window activity is established by the answer searches.':'Source discovery used the evidence recorded for this request.'));
  technical.append(why);
 }
 if(executed){technical.append(button('Copy exact UTC bounds',async()=>{const value=bounds(query.effective_time);try{await navigator.clipboard.writeText(value);}catch{const field=make('textarea');field.value=value;field.setAttribute('aria-label','Exact UTC bounds to copy');technical.append(field);field.focus();field.select();}}),disclosure('Execution receipt',query));if(result?.execution_reproduction?.status==='source_branches_available')technical.append(disclosure('Exact source search receipts',result.execution_reproduction));}
 const empty=(entry?.status==='completed'||entry?.status==='partial'&&meaning.coveragePartial)&&meaning.zero;
 $('trail-evidence-step').classList.toggle('gw-empty-evidence',empty);
 const evidenceTitle=$('trail-evidence-step').querySelector('.trail-step-title');if(evidenceTitle)evidenceTitle.textContent=empty?'Search details':'Examined evidence';
 $('gw-search-summary').hidden=true;$('gw-search-summary').textContent='Search completed · '+meaning.label;
 $('gw-evidence-time').hidden=true;$('gw-evidence-time').textContent=readable(query.effective_time);
 $('trail-evidence-preview').hidden=empty;
 $('trail-evidence-summary').hidden=empty;
 if(empty&&meaning.complete){$('answer-decision-pill').textContent='Completed';$('brief-supported').textContent='Completed';}
 if(snapshot?.case?.case_id===cid)$('trail-case-title').textContent=snapshot.case.title;
 const entities=rows(packet.facts).filter(f=>f.kind==='entity'),entityValues=[...new Set(entities.map(f=>f.field+'='+f.value))];if(entityValues.length){const cell=make('div','gw-scope-item');cell.append(make('span','gw-eyebrow','Observed entities'),make('span','',entityValues.slice(0,3).join(' · ')+(entityValues.length>3?' · '+(entityValues.length-3)+' more in Evidence':'')));scope.append(cell);}
 scope.hidden=!result;
 const enabled=['available','source_branches_available'].includes(result?.execution_reproduction?.status)&&query.answer_supported===true;
 $('gw-gather').disabled=!enabled;$('gw-gather').title=enabled?'Prepare a bounded plan from saved evidence':'A supported saved search receipt is required';
 displaySavedFinding(result,packet,meaning);displayLive(entry);
 $('gw-case-memory').hidden=!cid;
 const body=$('gw-support');body.hidden=!result;
 const branches=global.LegionMcpResponse.sourceQueries(result);
 const exact=global.LegionMcpResponse.executedQueryArgs(result)?.query;
 const spl=branches.length?branches.map(b=>b.dataset.index+' / '+b.dataset.sourcetype+' · '+b.status+'\n'+b.query_args.query).join('\n\n'):exact||'';
 $('gw-saved-spl').hidden=!spl;$('gw-saved-spl').lastElementChild.textContent=spl;
 const reported=Number.isInteger(result?.total_rows)?result.total_rows:result?.rows_returned;
 $('gw-search-summary').hidden=!executed;$('gw-search-summary').textContent=(Number.isInteger(reported)?reported+' reported rows':'Reported row count unavailable')+' · '+rows(packet.records).length+' linked records in the '+(selected.preview?'live preview':'saved preview');
 if(snapshot?.case?.case_id===cid)$('trail-case-title').textContent=snapshot.case.title;

 if(identity!==lastResult){lastResult=identity;snapshot=null;memorySignature='';if(cid)loadCase(cid);else{$('gw-case-memory').replaceChildren();clearTimeout(timer);}}
 decorateEvidence();
}
async function loadCase(cid=selected.caseId){if(!cid)return;const version=++fetchVersion;clearTimeout(timer);try{const data=await api('?case_id='+encodeURIComponent(cid));if(version!==fetchVersion||cid!==selected.caseId)return;snapshot=data;const signature=JSON.stringify([cid,selected.nodeId,data.case.revision,data.operations.map(o=>[o.id,o.status])]);if(signature!==memorySignature){memorySignature=signature;renderMemory();}if(operationView&&dialog?.open&&operationView.cid===cid){const op=data.operations.find(o=>o.id===operationView.oid);if(op)operationView.paint(op);}if(data.operations.some(o=>['running','queued'].includes(o.status)))timer=setTimeout(()=>loadCase(cid),2000);}catch(error){if(version===fetchVersion){memorySignature='';const host=$('gw-case-memory');host.replaceChildren();message(host,error.message,true);host.append(button('Reload case',()=>loadCase(cid)));}}}
function renderMemory(){const host=$('gw-case-memory');if(!host||!snapshot)return;const doc=snapshot.case;host.replaceChildren();
 const head=make('header','gw-card-head');head.append(make('h2','','Case memory'));info(head,'case memory','Saved case records and analyst edits',{case_id:doc.case_id,revision:doc.revision,ownership:doc.ownership_provenance,lifecycle:doc.lifecycle_provenance});host.append(head);
 if($('trail-case-title'))$('trail-case-title').textContent=doc.title;
 host.append(make('p','gw-muted','Saved · revision '+doc.revision+' · '+doc.status+' · owner: '+(doc.owner||'Not recorded')));
 const actions=make('div','gw-actions');actions.append(button('Add note',addNote),button('Edit case',editCase),button('Review case',prepareReview));host.append(actions);
 for(const [label,value]of [['Analyst notes',doc.notes],['Open questions',doc.open_questions]]){if(value){const block=make('section','gw-memory-block');block.append(make('h4','',label),make('p','',value));host.append(block);}}
 const checks=make('details','gw-details');checks.append(make('summary','','Checks performed ('+doc.nodes.length+')'));for(const node of doc.nodes.slice(-30).reverse())checks.append(linkNode(doc.case_id,node.node_id,node.question||node.kind));host.append(checks);
 if(snapshot.operations.length){const section=make('section','gw-memory-block');section.append(make('h4','','Collections & reviews'));for(const op of snapshot.operations.slice(-10).reverse()){const row=make('div','gw-operation');row.dataset.operationId=op.id;row.dataset.status=op.status;row.append(button((op.kind==='collection'?'Evidence collection':'Security review')+' · '+op.status,()=>showOperation(op)),make('span','gw-muted','Revision '+op.input_revision+' · '+fmt(op.created_at)));section.append(row);}host.append(section);}
 const timeline=make('details','gw-details');timeline.append(make('summary','','Activity & revisions ('+doc.activities.length+')'));if(!doc.activities.length)timeline.append(make('p','gw-muted','Legacy activity authorship was not recorded. Saved search steps remain available.'));for(const event of doc.activities.slice(-30).reverse())timeline.append(button('v'+event.revision+' · '+event.detail+' · '+(event.actor||'Not recorded')+' · '+fmt(event.at),()=>showRevision(doc.case_id,event.revision)));host.append(timeline);
 const caseStatus=$('case-stat-status');if(caseStatus)caseStatus.textContent=doc.status;
}
async function showRevision(cid,revision){const body=openDialog('Saved case revision '+revision);try{const data=await api('?case_id='+encodeURIComponent(cid)+'&revision='+revision),doc=data.case;body.append(make('h3','',doc.title),make('p','gw-muted',doc.status+' · owner: '+(doc.owner||'Not recorded')));for(const [label,value]of [['Original question',doc.original_question],['Analyst notes',doc.notes],['Open questions',doc.open_questions]]){body.append(make('h4','',label),make('p','',value||'Not recorded'));}body.append(make('h4','','Saved evidence steps'));for(const node of doc.nodes)body.append(linkNode(cid,node.node_id,node.question||node.kind));body.append(disclosure('Revision record',doc));}catch(error){message(body,error.message,true);}}
function addNote(){if(!snapshot)return;const original=snapshot.case,body=openDialog('Add analyst note'),form=make('form','gw-form'),label=make('label','','Analyst note'),field=make('textarea');field.rows=5;field.maxLength=16000;field.required=true;label.append(field);form.append(label);const feedback=make('div'),save=button('Save note',null,true);save.type='submit';form.append(save,feedback);form.onsubmit=async e=>{e.preventDefault();const note=field.value.trim();if(!note)return;save.disabled=true;try{await api('/metadata',{case_id:original.case_id,revision:original.revision,changes:{notes:[original.notes,note].filter(Boolean).join('\n\n')}});dialog.close();await loadCase(original.case_id);}catch(error){message(feedback,error.message,true);save.disabled=false;}};body.append(form);field.focus();}
function editCase(){if(!snapshot)return;const original=snapshot.case,body=openDialog('Case details & analyst notes'),form=make('form','gw-form'),fields={};
 for(const [key,label,kind]of [['title','Case title','input'],['status','Case status','select'],['owner','Owner · existing local username','input'],['notes','Analyst notes','textarea'],['open_questions','Open questions','textarea']]){const l=make('label','',label),field=make(kind);field.name=key;field.id='gw-edit-'+key;if(kind==='select')for(const state of ['open','investigating','resolved','closed']){const option=make('option','',state);option.value=state;field.append(option);}field.value=original[key]||'';if(kind==='textarea')field.rows=5;field.maxLength=['notes','open_questions'].includes(key)?16000:256;l.append(field);form.append(l);fields[key]=field;}
 message(form,'Case status is an analyst decision. Completing a search or review does not close the case.');const save=button('Save case',null,true);save.type='submit';const feedback=make('div');form.append(save,feedback);form.onsubmit=async e=>{e.preventDefault();save.disabled=true;feedback.replaceChildren();try{await api('/metadata',{case_id:original.case_id,revision:original.revision,changes:Object.fromEntries(Object.entries(fields).map(([k,e])=>[k,e.value]))});dialog.close();await loadCase(original.case_id);}catch(error){message(feedback,error.message,true);save.disabled=false;}};body.append(form);}
async function gather(seedRef){if(!selected.caseId)return;const identity={...selected},body=openDialog('Gather surrounding evidence');message(body,'Preparing a plan from the saved evidence…');try{const {plan}=await api('/collection-plan?case_id='+encodeURIComponent(identity.caseId)+'&node_id='+encodeURIComponent(identity.nodeId)+(seedRef?'&seed_ref='+encodeURIComponent(seedRef):''));body.replaceChildren();
 message(body,'Gather read-only evidence to answer the checks below. Searches start only when you select Start collection.');
 const recordSeed=rows(identity.result?.investigation?.evidence?.records).some(r=>plan.seed_evidence_refs.includes(r.id)),eventSeed=recordSeed&&presentation(identity.result).kind==='event_records';
 message(body,eventSeed?'Seed: selected saved event evidence.':recordSeed?'Seed: selected saved result rows and their search scope. No event identity is inferred.':'Seed: the saved question and search scope'+(plan.entities.length?', with verified entities.':'.')+' No matching event is used as a seed.');
 const seed=make('section','gw-plan-seed');seed.append(make('h3','',eventSeed?'Seed evidence':'Saved search scope'),make('p','',plan.entities.map(e=>e.field+'='+e.value).join(' · ')||'No verified entity filters are recorded.'),make('p','gw-muted',plan.sources.map(s=>s.index+' / '+s.sourcetype).join(', ')),make('p','gw-muted',readable(plan.time)));seed.append(disclosure('Exact UTC bounds & seed references',{time:plan.time,evidence_refs:plan.seed_evidence_refs}));body.append(seed);
 message(body,'Shared limit: '+plan.limits.searches+' searches (including discovery), '+plan.limits.models+' model calls, '+plan.limits.seconds+' seconds, up to '+plan.limits.checks+' checks.');
 const form=make('form','gw-form'),inputs=[];
 for(const check of plan.checks){const anchored=check.scope_change.kind==='time_extension',hours=(Number(check.time.latest_time)-Number(check.time.earliest_time))/3600;const title=anchored?(Number.isInteger(hours)&&hours>0?'Expand to '+hours+' hours, keeping the original end time':'Expand the search, keeping the original end time'):check.title;const card=make('section','gw-plan-check'),label=make('label'),input=make('input');input.type='checkbox';input.value=check.id;input.disabled=check.availability.status!=='available';input.checked=!input.disabled;inputs.push(input);label.append(input,make('strong','',title));card.append(label,make('p','gw-muted',anchored?'Check an earlier period using the same source.':check.reason),make('p',check.scope_change.broadens?'gw-warning':'gw-muted',check.scope_change.description),make('p','gw-muted',readable(check.time)),make('p','gw-muted',(input.disabled?'Unavailable: ':'Ready: ')+check.availability.reason),disclosure('Saved check question & exact bounds',{question:check.question,time:check.time}));form.append(card);}
 for(const unavailable of plan.unavailable_checks)form.append(make('p','gw-muted',unavailable.title+' · '+unavailable.reason));
 if(!plan.checks.length)message(form,'No executable surrounding checks were saved. Ask a bounded follow-up to discover more evidence.');
 const start=button('Start collection',null,true);start.type='submit';start.disabled=!inputs.some(i=>!i.disabled);const feedback=make('div');form.append(start,feedback);const submission=submissionId();
 form.onsubmit=async e=>{e.preventDefault();start.disabled=true;feedback.replaceChildren();try{const {operation}=await api('/collect',{case_id:identity.caseId,parent_node_id:identity.nodeId,revision:plan.input_revision,plan_fingerprint:plan.fingerprint,seed_evidence_refs:plan.seed_evidence_refs,check_ids:inputs.filter(i=>i.checked).map(i=>i.value),client_submission_id:submission});dialog.close();await loadCase(identity.caseId);showOperation(operation);}catch(error){message(feedback,error.message,true);start.disabled=false;}};body.append(form);
 }catch(error){body.replaceChildren();message(body,error.message,true);}}
async function prepareReview(){if(!snapshot)return;const doc=snapshot.case,body=openDialog('Review saved case');message(body,'Checking the saved evidence available for review…');try{const {plan}=await api('/review-plan?case_id='+encodeURIComponent(doc.case_id)+'&revision='+doc.revision);body.replaceChildren();body.append(make('h3','','Review revision '+doc.revision));message(body,'Uses the configured security role. This action runs no searches. The saved revision remains available if inference fails.');message(body,plan.selected_units.length+' selected complete records from '+plan.retained_records+' retained records across '+plan.included_steps.length+' saved searches. '+plan.omitted_record_ids.length+' retained records and '+plan.omitted_steps.length+' steps are omitted from model review. Retained records may overlap across searches; they are not a unique-activity count. Source searches may themselves be capped; this review does not inspect or count omitted source records.');body.append(disclosure('Evidence selection and omissions',plan));const feedback=make('div'),submission=submissionId(),start=button('Review this revision',async()=>{start.disabled=true;try{const {operation}=await api('/review',{case_id:doc.case_id,revision:doc.revision,client_submission_id:submission});dialog.close();await loadCase(doc.case_id);showOperation(operation);}catch(error){message(feedback,error.message,true);start.disabled=false;}},true);start.disabled=!plan.available;body.append(start,feedback);if(!plan.available)message(body,'No complete saved record is eligible for model review. Scoped zero results and legacy evidence remain readable.');}catch(error){body.replaceChildren();message(body,error.message,true);}}
function openEvidence(ref,packet,live=false){const body=openDialog(live?'Live supporting evidence':'Saved supporting evidence');const item=rows(packet.records).find(r=>r.id===ref)||rows(packet.facts).find(f=>f.id===ref)||rows(packet.queries).find(q=>q.id===ref)||(packet.query?.id===ref?packet.query:null);if(!item){message(body,'The selected evidence reference is unavailable in this packet.',true);return;}body.append(make('p','gw-muted',global.LegionInvestigationView?.referenceLabel(packet,ref)||ref),make('pre','gw-record',JSON.stringify(item,null,2)));for(const source of rows(item.source_refs))body.append(button('Open source evidence',()=>openEvidence(source,packet,live)));}
function showOperation(operation){const body=openDialog(operation.kind==='collection'?'Evidence collection':'Security review'),cid=operation.case_id,oid=operation.id;
 let shown='';async function paint(op){const signature=JSON.stringify([op.status,op.cancel_requested,op.checks.map(c=>[c.id,c.status]),op.result?.assessment?.status]);if(signature===shown)return;shown=signature;const focused=body.contains(document.activeElement)?document.activeElement.textContent:'';const expanded=[...body.querySelectorAll('details[open]')].map(d=>d.querySelector('summary')?.textContent);body.replaceChildren();body.append(make('h3','',op.status+' · revision '+op.input_revision),make('p','gw-muted','Saved operation '+oid));const running=['queued','running'].includes(op.status);
 if(running){body.append(button('Refresh progress',async()=>{await loadCase(cid);const current=snapshot?.operations.find(o=>o.id===oid);if(current)paint(current);}));body.append(button('Cancel '+op.kind,async()=>{await api('/cancel',{case_id:cid,operation_id:oid});message(body,'Cancellation requested. Completed checks remain saved; the current external call may finish.');await loadCase(cid);}));}
 if(op.kind==='collection'){
  for(const check of op.plan.checks.filter(c=>op.plan.selected_check_ids.includes(c.id))){const saved=op.checks.find(c=>c.id===check.id),section=make('section','gw-plan-check');section.append(make('h4','',check.title),make('p','',saved?.status||'Not started'));if(saved?.outcome?.success===true&&typeof saved?.rows_returned==='number')section.append(make('p','gw-muted',saved.rows_returned+' saved rows · '+((saved.collection_extent?.record_limit||check.record_preview_limit)?'capped preview (limit '+(saved.collection_extent?.record_limit||check.record_preview_limit)+'); source completeness not established':'this check’s sources and time; source completeness not established')));if(saved?.node_id)section.append(linkNode(cid,saved.node_id,'Open saved check and evidence'));if(saved?.limitation)message(section,saved.limitation);if(saved)section.append(disclosure('SPL, time and search receipts',saved));body.append(section);}
  const remaining=op.plan.selected_check_ids.some(id=>!op.checks.some(c=>c.id===id&&c.status!=='running'));if(!running&&remaining)body.append(button('Resume remaining checks',async()=>{const {operation:updated}=await api('/retry',{case_id:cid,operation_id:oid});await loadCase(cid);paint(updated);},true));
  if(!running&&op.checks.some(c=>c.node_id))body.append(button('Review saved case',()=>{dialog.close();prepareReview();},true));
 }else if(op.result?.assessment){
  const r=op.result,coverage=r.assessment.review_coverage||{};message(body,'Security model reviewed '+(coverage.accepted_record_reviews??0)+' of '+(coverage.retained_records??op.plan.retained_records)+' retained records. Additional searches: '+r.searches_dispatched+'.');
  const attribution=make('header','gw-card-head');attribution.append(make('h3','','Recorded producer'));const calls=rows(op.actual_model_calls).filter(c=>c.success);attribution.append(make('span','gw-muted',calls.length?[...new Set(calls.map(c=>(c.model||'Not recorded')+' · '+(c.role||'Not recorded')))].join(', '):'Not recorded'));info(attribution,'security review',calls.length?[...new Set(calls.map(c=>(c.model||'Not recorded')+' · '+(c.role||'Not recorded')))].join(', '):'Not recorded',{operation_id:oid,input_revision:op.input_revision,calls:op.actual_model_calls,selection:op.plan});body.append(attribution);
  const analysis=make('section','iv-analysis'),attack=make('section','iv-attack'),evidence=make('section','iv-evidence');global.LegionInvestigationView?.render({analysis,attack,evidence},{investigation:{analysis:r.assessment,attack:r.attack,evidence:r.evidence}},{onEvidence:ref=>openEvidence(ref,r.evidence)});body.append(analysis,attack);
  const relationships=make('details','gw-details');relationships.append(make('summary','','Recorded relationships & chronology · deterministic'));for(const rel of rows(r.relationships)){const line=make('p','',rel.field+'='+rel.value+' · '+rel.evidence_refs.length+' retained records');relationships.append(line);for(const ref of rel.evidence_refs.slice(0,6))relationships.append(button(global.LegionInvestigationView.referenceLabel(r.evidence,ref),()=>openEvidence(ref,r.evidence)));}for(const row of rows(r.chronology))relationships.append(button(String(row.time)+' · '+Object.values(row.entities).join(' · '),()=>openEvidence(row.evidence_ref,r.evidence)));body.append(relationships,disclosure('Reviewed and omitted evidence',op.plan));
 }
 for(const limitation of op.limitations)message(body,limitation);body.append(disclosure('Saved plan and shared budget',{plan:op.plan,budget:op.budget,case_revision:op.case_revision}));for(const d of body.querySelectorAll('details'))if(expanded.includes(d.querySelector('summary')?.textContent))d.open=true;if(focused){const target=[...body.querySelectorAll('button,summary')].find(e=>e.textContent===focused);target?.focus({preventScroll:true});}
 }
 operationView={cid,oid,paint};paint(operation);
}
function decorateEvidence(){const packet=selectedPacket();for(const card of document.querySelectorAll('#trail-evidence-lineage [data-investigation-ref]')){if(card.querySelector('.gw-gather-record'))continue;const ref=card.dataset.investigationRef;if(!rows(packet.records).some(r=>r.id===ref))continue;const b=button('Gather surrounding evidence',()=>gather(ref));b.classList.add('gw-gather-record');card.append(b);}}
function install(){if(!$('trail-narrative')){const list=$('cases-list');if(list){const label=make('label','gw-case-filter','Find a case · latest 100'),filter=make('input');filter.id='gw-case-filter';filter.type='search';filter.placeholder='Title, question or case ID';label.append(filter);list.before(label);const status=make('p','gw-muted');status.setAttribute('aria-live','polite');list.after(status);const apply=()=>{const term=filter.value.trim().toLowerCase(),items=[...list.querySelectorAll('[data-case-id]')];for(const item of items)item.hidden=!(item.textContent+' '+item.dataset.caseId).toLowerCase().includes(term);status.textContent=items.filter(i=>!i.hidden).length+' of '+items.length+' loaded cases';};filter.oninput=apply;new MutationObserver(apply).observe(list,{childList:true});apply();}const cid=$('case-stat-id')?.textContent;if(cid&&cid!=='-')global.LegionCaseWorkspace.selectCase(cid);return;}const narrative=$('trail-narrative'),finding=$('trail-finding-step'),evidence=$('trail-evidence-step');narrative.classList.add('gw-layout');
 const question=narrative.querySelector('[data-step=question]');question.classList.add('gw-question');const scope=make('div','gw-scope');scope.id='gw-scope';question.append(scope);
 narrative.insertBefore(finding,evidence);const summary=$('summary'),lead=make('h2','gw-headline');lead.id='gw-headline';summary.before(lead);const caution=make('p','gw-muted');caution.id='gw-finding-caution';lead.after(caution);
 const detail=make('details','gw-details gw-finding-details');detail.append(make('summary','','Finding details and limitations'));summary.before(detail);detail.append(summary,$('trail-caution'));
 const technical=make('details','gw-details');technical.id='gw-result-contract';$('trail-evidence-preview').after(technical);
 const searchSummary=make('p','gw-muted');searchSummary.id='gw-search-summary';const searchTime=make('p','gw-muted');searchTime.id='gw-evidence-time';$('trail-evidence-summary').before(searchSummary,searchTime);
 const card=$('assessment-section'),observations=make('section','gw-observations'),assessment=make('section','gw-assessment');
 observations.id='gw-observations';assessment.id='gw-assessment';
 const mapping=make('section','gw-attack');mapping.id='gw-attack';
 const next=make('p','gw-next-check');next.id='gw-next-check';
 const support=make('details','gw-details gw-support');support.id='gw-support';support.append(make('summary','','Supporting evidence'));
 const searchRecords=make('div','gw-support-records');searchRecords.id='gw-support-records';
 const savedSpl=disclosure('View executed SPL','');savedSpl.id='gw-saved-spl';
 support.append(caution,searchSummary,searchRecords,savedSpl,technical,detail);
 const fullAnalysis=make('details','gw-details');fullAnalysis.id='gw-analysis-step';fullAnalysis.append(make('summary','','Full recorded assessment'),$('trail-investigation-analysis'));support.append(fullAnalysis);
 const action=make('div','gw-actions'),gatherButton=button('Gather surrounding evidence',()=>gather());gatherButton.id='gw-gather';
 const splunk=make('a','trail-primary gw-button');splunk.id='gw-splunk';splunk.target='_blank';splunk.rel='noopener noreferrer';
 const note=make('span','gw-muted');note.id='gw-pivot-note';action.append(splunk,note);
 const primary=make('div','gw-primary');finding.before(primary);primary.append(finding);support.append(evidence,gatherButton);
 card.append(observations,support,assessment,mapping,next,action);
 const more=make('details','gw-details gw-more-checks');more.append(make('summary','','Follow-up options'),$('trail-next-step'));support.append(more);
 const memory=make('aside','gw-memory trail-card');memory.id='gw-case-memory';memory.setAttribute('aria-label','Persistent case memory');primary.after(memory);
 const running=button('',()=>$('trail-tab-playbook').click());running.className='gw-live-strip';running.id='gw-running';running.setAttribute('aria-label','View live investigation in Playbook');scope.before(running);
 const top=document.querySelector('.trail-workspace-top > span');if(top)top.textContent='Guided investigation';
 trail()?.subscribe(sync);sync();
}
global.LegionCaseWorkspace={selectCase:async(cid,nid='')=>{selected={caseId:cid,nodeId:nid,result:null};await loadCase(cid);},gather,prepareReview,headline,caseTitle:cid=>snapshot?.case?.case_id===cid?snapshot.case.title:''};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',install);else install();
})(window);
