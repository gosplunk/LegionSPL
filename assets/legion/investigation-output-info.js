/* Read-only output attribution. Recorded receipts are the only model authority.
 * This module never dispatches requests, reads assignments or changes a case. */
(function(global){
  'use strict';
  const obj=v=>v&&typeof v==='object'&&!Array.isArray(v)?v:{};
  const rows=v=>Array.isArray(v)?v.filter(x=>x&&typeof x==='object'):[];
  const text=v=>typeof v==='string'?v.replace(/[\u0000-\u001f]/g,' ').slice(0,320):'';
  const duration=v=>typeof v==='number'&&Number.isFinite(v)&&v>=0?v:null;
  const legion=detail=>({name:'Legion deterministic processing',detail});
  const splunk=()=>({name:'Splunk',detail:'Returned search evidence; record contents are untrusted data.'});
  const unknown=()=>({name:'Not recorded',detail:'This output has no recorded producer binding. No new execution is requested.'});
  const sourceRoles={writer_model:'writer',query_repair:'repair',phase4_repair:'repair',writer_model_revised:'repair',analyst_spl_validator_model:'analyst_reviewer',security_reviewer_model:'security_reviewer',peer_reviewer_model:'peer_reviewer',peer_reviewer_2_model:'peer_reviewer_2'};
  const compilers={native_definition_compiler:'Native source-definition compiler',analytical_plan_compiler:'Analytical plan compiler',writer_template_bypass:'SPL template',writer_template_fallback:'SPL template',domain_knowledge:'Domain definition',domain_knowledge_contract_repair:'Domain definition',writer_bypass:'Metadata planner bypass'};
  function recordedCalls(result){
    return rows(result.actual_model_calls).filter(c=>text(c.model)&&c.success===true).map(c=>({
      name:text(c.model),role:text(c.role)||'Not recorded',call_id:text(c.id),
      connection_name:text(c.metrics?.connection_display_name)||text(c.metrics?.connection_name)||'Not recorded',
      connection_id:text(c.metrics?.connection_id)||text(c.node_id),duration_ms:duration(c.duration_ms),
      graph_node:text(c.metrics?.graph_node),record_id:text(c.metrics?.evidence_record_id)
    }));
  }
  function authors(result,calls){
    const source=text(result.spl_generation_source),query=text(result.query_args?.query);
    // Compare full queries before display bounding. A call role alone cannot
    // bind a model to the selected SPL; the selected producer must agree.
    const selected=rows(result.selected_spl_details).filter(d=>typeof d.query==='string'&&d.query===result.query_args?.query&&text(d.writer_model));
    if(!query||!selected.length)return[];
    if(compilers[source])return[legion(compilers[source])];
    if(source==='saved_query_library')return[{name:'Saved query library',detail:'Original query authorship: Not recorded.'}];
    const role=sourceRoles[source];if(!role)return[];
    const names=new Set(selected.map(d=>d.writer_model));
    return calls.filter(c=>c.role===role&&names.has(c.name)).map(c=>({...c,detail:'Selected SPL authorship is bound by the recorded generation source and selected query. Duration is for this recorded call, not the complete investigation.'}));
  }
  function specialist(result,calls){
    const a=obj(result.investigation?.analysis),ids=new Set(rows(a.review_units).filter(u=>u.status==='complete').map(u=>text(u.record_id)));
    if(!['complete','partial'].includes(a.status))return[];
    return calls.filter(c=>c.name===a.model&&c.role===a.role&&(
      (ids.has(c.record_id)&&['security_evidence_review','analyst_evidence_review'].includes(c.graph_node))||(text(a.call_id)&&c.call_id===a.call_id)));
  }
  function describe(result,panel,meta={}){
    const r=obj(result),calls=recordedCalls(r),inv=obj(r.investigation),a=obj(inv.analysis),attack=obj(inv.attack);
    const executed=r.execution_reproduction?.status==='available';
    const answer=rows(r.actual_mcp_dispatches?.calls).filter(c=>executed&&c.query_sha256===r.execution_reproduction.query_sha256&&c.response_received===true&&['complete','completed'].includes(c.status));
    const written=authors(r,calls),selected=specialist(r,calls);
    const info={panel,produced_by:[],contributors:[],timings:[],notes:[],reference:{request_id:text(r.request_id),case_id:text(r.case_context?.case_id),step_id:text(r.case_context?.node_id)},history:meta.historical===true?'Saved / historical output; original recorded work is shown.':rows(r.graph_checkpoint?.replayed_actions).length?'Recovered request; recorded actions were replayed from checkpoint receipts.':r.execution_reused===true?'Current browser result; recorded search evidence was reused. This alone does not indicate a historical request.':'Current browser result; recorded work only.'};
    const time=(label,value)=>{if(duration(value)!==null)info.timings.push({label,duration_ms:value});};
    const queryReview=calls.filter(c=>['analyst_reviewer','security_reviewer','peer_reviewer','peer_reviewer_2'].includes(c.role)&&['analyst_review','security_review','peer_review','peer_review_1','peer_review_2'].includes(c.graph_node)&&!written.some(w=>w.call_id&&w.call_id===c.call_id));
    switch(panel){
      case 'question':info.produced_by=[{name:'User input',detail:'The recorded question and any submitted clarification.'}];break;
      case 'findings':case 'clarification':
        if(r.public_projection?.version||r.summary_presentation?.mode?.startsWith('deterministic'))info.produced_by=[legion(panel==='clarification'?'Rendered clarification and scope contract.':'Factual summary rendered from recorded evidence, scope and execution status.')];
        if(executed)info.contributors.push(splunk());
        if(r.summary_presentation?.model_call_count>0)info.notes.push('Recorded summary model calls are proposals; they are not the author of this deterministic public finding.');
        break;
      case 'evidence':
        if(executed){info.produced_by=[splunk()];info.contributors=[legion('Evidence presentation, preview bounds and column formatting.')];answer.forEach(c=>time('Recorded answer-search dispatch wall time',c.duration_ms));}
        break;
      case 'facts':
        if(inv.evidence?.packet_id){info.produced_by=[legion('Deterministic extraction, fact references and evidence validation.')];if(executed)info.contributors=[splunk()];}
        break;
      case 'spl':
        info.produced_by=written;
        info.contributors=queryReview.map(c=>({...c,detail:'Recorded query review, distinct from SPL authorship. Historical candidate-to-review linkage may not be recorded.'}));
        if(r.analytical_completion?.passed===true)info.contributors.push(legion('Recorded analytical completion and query validation.'));
        if(written.length>1)info.notes.push('Multiple matching author calls were recorded. The individual call producing the selected text is not recorded.');
        if(written.length)info.notes.push('Generation source: '+text(r.spl_generation_source));
        break;
      case 'analysis':
        if(a.method==='deterministic')info.produced_by=[legion('Recorded deterministic analysis.')];
        else info.produced_by=selected.map(c=>({...c,detail:a.method==='model_selected_server_choices'?'Specialist selection from server-issued choices.':'Recorded specialist evidence review.'}));
        if(selected.length){info.contributors=[legion('Evidence extraction, validation and rendering'+(a.content_origin?.catalog_version?' from server choice catalog '+text(a.content_origin.catalog_version):'')+'.')];if(executed)info.contributors.push(splunk());}
        if(a.review_coverage)info.notes.push('Accepted specialist reviews: '+String(a.review_coverage.accepted_record_reviews??'Not recorded')+' of '+String(a.review_coverage.retained_records??'Not recorded')+' retained records. Remaining records are outside these calls.');
        break;
      case 'attack':
        if(attack.dataset?.release){info.produced_by=[{name:'Local ATT&CK catalog',detail:text(attack.dataset.domain)+' · '+text(attack.dataset.release)}];info.contributors=[legion('Technique identity, names and supporting evidence validation.')];}
        if(rows(attack.candidates).length&&selected.length){info.contributors.push(...selected.map(c=>({...c,detail:'Candidate hypotheses only. This does not attribute deterministic supported mappings to the specialist.'})));}
        info.notes.push('Supported mappings and candidate hypotheses retain distinct support levels.');break;
      case 'discovery':
        if(Object.keys(obj(r.discovery)).length){info.produced_by=[legion('Bounded discovery orchestration and source-evidence decisions.')];if(rows(r.discovery.probes).length)info.contributors=[{name:'Splunk',detail:'Recorded discovery probes; these are separate from the answer search.'}];time('Recorded discovery-stage elapsed time (includes orchestration)',r.discovery.duration_ms);}
        break;
      case 'pivots':
        if(rows(inv.pivots).length){info.produced_by=[legion('Evidence-bound pivot generation, ranking and scope validation.')];if(executed)info.contributors=[splunk()];}
        info.notes.push('Suggestions are not executed actions. Selecting and submitting a pivot uses the normal investigation flow.');break;
      case 'coverage':
        if(Object.keys(obj(r.coverage_authority)).length)info.produced_by=[legion('Recorded source scope, permission and coverage limitations.')];break;
      case 'history':info.produced_by=[legion('Saved case/step history; opening a step does not execute it.')];break;
      case 'runtime':
        if(r.execution_journal?.version)info.produced_by=[legion('Recorded execution journal. Node visits, actual model calls and search dispatches are distinct.')];
        break;
    }
    if(panel==='pivots'&&selected.length){
      const refs=new Set(rows(inv.pivots).flatMap(p=>Array.isArray(p.evidence_refs)?p.evidence_refs:[]));
      const requested=rows(a.pivot_requests).filter(p=>refs.has(p.fact_id));
      info.contributors.push(...selected.filter(c=>requested.some(p=>p.record_id===c.record_id)).map(c=>({...c,detail:'Specialist prioritization of linked evidence; pivot grounding, ranking and scope validation remain deterministic.'})));
    }
    const nodeLabels={findings:['summarize','Recorded answer-building node wall time (original run; not public-render time)'],facts:['investigation_evidence','Recorded evidence-extraction node wall time (original run)'],attack:['attack_context','Recorded ATT&CK node wall time (original run)'],pivots:['pivot_plan','Recorded pivot-planning node wall time (original run)']};
    const node=nodeLabels[panel];
    if(node)for(const event of rows(r.execution_journal?.events))if(event.kind==='node'&&event.confirmed===true&&event.phase==='complete'&&event.node===node[0])time(node[1],event.duration_ms);
    if(!info.produced_by.length)info.produced_by=[unknown()];
    // Each model timing is explicitly a call's measured duration, never a node
    // visit, queue-only metric, token throughput or cumulative graph duration.
    for(const c of [...info.produced_by,...info.contributors])if(c.role&&c.duration_ms!==null)time('Recorded model-call wall time · '+c.role+' · '+(c.call_id||'call reference not recorded'),c.duration_ms);
    if(!info.timings.length)info.notes.push('Recorded duration for this output: Not recorded.');
    if(!info.reference.request_id)info.notes.push('Request reference: Not recorded.');
    const d=obj(r.diagnostic_evidence),url=text(d.url);
    if(d.available===true&&info.reference.case_id&&info.reference.step_id){
      try{const parsed=new URL(url,'http://legion.local');if(parsed.origin==='http://legion.local'&&parsed.pathname==='/api/case-node/diagnostics'&&parsed.searchParams.get('case_id')===info.reference.case_id&&parsed.searchParams.get('node_id')===info.reference.step_id)info.diagnostics='/api/case-node/diagnostics?case_id='+encodeURIComponent(info.reference.case_id)+'&node_id='+encodeURIComponent(info.reference.step_id);}catch(_){}
    }
    return info;
  }
  const targets=[
    ['.trail-step[data-step="question"] .trail-card-head','question','Asked question'],
    ['.trail-step[data-step="clarification"] .trail-card-head','clarification','Clarification'],
    ['.trail-step[data-step="terminal"] .trail-card-head','findings','Stopped investigation'],
    ['.trail-step[data-step="evidence"] .trail-card-head','evidence','Evidence preview'],
    ['.trail-step[data-step="finding"] .trail-card-head','findings','Findings'],
    ['.trail-step[data-step="next"] .trail-card-head','pivots','Pivot suggestions'],
    ['#trail-panel-evidence > .trail-panel-header','evidence','Splunk evidence'],
    ['#spl-section > .trail-panel-header','spl','SPL'],
    ['#trail-investigation-analysis > .iv-section-head','analysis','Specialist analysis'],
    ['#trail-evidence-lineage > .iv-section-head','facts','Extracted facts'],
    ['#trail-discovery-details > summary','discovery','Discovery decisions'],
    ['#mitre-section > summary','attack','ATT&CK context'],
    ['#trail-panel-evidence > details:has(#coverage-visibility) > summary','coverage','Coverage'],
    ['#trail-panel-history > .trail-panel-header','history','Case history'],
    ['#trail-panel-playbook > .trail-panel-header','runtime','Playbook'],
    ['#investigation-details details:has(#model-personas) > summary','runtime','Execution audit']
  ];
  let current={},metadata={},popover,anchor,identity='',initialized=false;
  const make=(tag,cls,value)=>{const e=global.document.createElement(tag);if(cls)e.className=cls;if(value!==undefined)e.textContent=value;return e;};
  const isOpen=()=>!!popover&&(typeof popover.matches==='function'&&popover.matches(':popover-open')||popover.dataset.fallbackOpen==='true');
  function close(restore=false){if(!popover)return;const prior=anchor;if(isOpen()){if(typeof popover.hidePopover==='function')popover.hidePopover();else{popover.hidden=true;popover.dataset.fallbackOpen='false';}}anchor=null;if(prior){prior.setAttribute('aria-expanded','false');if(restore&&prior.isConnected)prior.focus();}}
  function position(){
    if(!anchor||!isOpen())return;const rect=anchor.getBoundingClientRect(),v=global.visualViewport,left=v?.offsetLeft||0,top=v?.offsetTop||0,width=v?.width||global.innerWidth,height=v?.height||global.innerHeight;
    const owner=anchor.closest('.trail-workspace-panel'),bounds=owner?.getBoundingClientRect();
    if(!anchor.isConnected||!anchor.getClientRects().length||rect.bottom<top||rect.top>top+height||(bounds&&(rect.bottom<bounds.top||rect.top>bounds.bottom))){close();return;}
    popover.style.maxWidth=Math.max(0,width-16)+'px';popover.style.maxHeight=Math.max(0,Math.min(480,height-16))+'px';
    const box=popover.getBoundingClientRect(),x=Math.max(left+8,Math.min(rect.right-box.width,left+width-box.width-8));
    let y=rect.bottom+6;if(y+box.height>top+height-8)y=Math.max(top+8,rect.top-box.height-6);
    popover.style.left=x+'px';popover.style.top=y+'px';
  }
  function renderInfo(panel,label){
    const info=describe(current,panel,metadata);popover.replaceChildren();const head=make('header','trail-output-popover-head');head.append(make('h2','','About '+label));const dismiss=make('button','trail-output-close','×');dismiss.type='button';dismiss.setAttribute('aria-label','Close output information');dismiss.onclick=()=>close(true);head.append(dismiss);popover.append(head);
    const recordedDetails=make('details','trail-output-details');recordedDetails.append(make('summary','','Execution details & references'));
    function group(title,items){
      const section=make('section','trail-output-group');section.append(make('h3','',title));
      const grouped=new Map();
      for(const c of items){const key=JSON.stringify([c.name,c.role,c.connection_name,c.connection_id,c.detail]);const existing=grouped.get(key);if(existing)existing.count++;else grouped.set(key,{value:c,count:1});}
      for(const {value:c,count}of grouped.values()){
        const row=make('div','trail-output-contributor');row.append(make('p','trail-output-producer',c.name));
        if(c.role)row.append(make('p','','Role: '+c.role));
        if(c.role){recordedDetails.append(make('p','',c.name+' · Connection display name: '+c.connection_name));if(c.connection_id)recordedDetails.append(make('p','','Recorded connection ID: '+c.connection_id));}
        if(count>1)row.append(make('p','',count+' recorded calls; individual durations are listed below.'));
        if(c.detail)row.append(make('p','',c.detail));section.append(row);
      }
      popover.append(section);
    }
    group('Produced by',info.produced_by);group('Contributors',info.contributors.length?info.contributors:[{name:'Not recorded'}]);
    if(info.timings.length){const section=make('section','trail-output-group');section.append(make('h3','','Recorded durations'));for(const t of info.timings)section.append(make('p','',t.label+': '+(t.duration_ms/1000).toFixed(3)+' s'));recordedDetails.append(section);}
    recordedDetails.append(make('p','trail-output-history',info.history));for(const note of info.notes)recordedDetails.append(make('p','',note));
    const refs=make('p','trail-output-reference');refs.textContent='Request: '+(info.reference.request_id||'Not recorded')+' · Step: '+(info.reference.step_id||'Not recorded');recordedDetails.append(refs);
    const details=make('button','trail-button','View execution details');details.type='button';details.onclick=()=>{close();global.document.getElementById('trail-details-open')?.click();};recordedDetails.append(details);
    if(info.diagnostics){const link=make('a','','Raw diagnostics (operations access)');link.href=info.diagnostics;link.target='_blank';link.rel='noopener noreferrer';recordedDetails.append(link);}
    popover.append(recordedDetails);
  }
  function open(button){
    if(anchor===button&&isOpen()){close(true);return;}close();(button.closest('dialog[open]')||global.document.body).append(popover);anchor=button;renderInfo(button.dataset.outputPanel,button.dataset.outputLabel);popover.setAttribute('aria-label','About '+button.dataset.outputLabel);popover.hidden=false;
    if(typeof popover.showPopover==='function')popover.showPopover();else popover.dataset.fallbackOpen='true';button.setAttribute('aria-expanded','true');position();popover.querySelector('button').focus({preventScroll:true});
  }
  function init(){
    if(initialized||!global.document?.body)return;initialized=true;popover=make('div','trail-output-popover');popover.id='trail-output-popover';popover.setAttribute('popover','auto');popover.setAttribute('role','dialog');popover.hidden=true;global.document.body.append(popover);
    popover.addEventListener('toggle',e=>{if(e.newState==='closed'&&!isOpen()&&anchor){anchor.setAttribute('aria-expanded','false');anchor=null;}});
    global.document.addEventListener('keydown',e=>{if(e.key==='Escape'&&isOpen()){e.preventDefault();e.stopImmediatePropagation();close(true);}},true);
    global.document.addEventListener('pointerdown',e=>{if(isOpen()&&!popover.contains(e.target)&&!anchor?.contains(e.target))close();},true);
    global.document.addEventListener('scroll',position,{capture:true,passive:true});global.addEventListener('resize',position,{passive:true});global.visualViewport?.addEventListener('resize',position,{passive:true});
  }
  function update(result,meta={}){
    if(!global.document?.body)return;init();const next=[result?.request_id,result?.case_context?.case_id,result?.case_context?.node_id,meta.historical].join(':');if(next!==identity)close();identity=next;current=obj(result);metadata=meta;
    for(const [selector,panel,label]of targets)for(const head of global.document.querySelectorAll(selector)){
      if(head.querySelector(':scope > .trail-output-info'))continue;head.classList.add('trail-output-header');const button=make('button','trail-output-info','ⓘ');button.type='button';button.dataset.outputPanel=panel;button.dataset.outputLabel=label;button.setAttribute('aria-label','About this output: '+label);button.setAttribute('aria-haspopup','dialog');button.setAttribute('aria-controls',popover.id);button.setAttribute('aria-expanded','false');button.addEventListener('click',e=>{e.preventDefault();e.stopPropagation();open(button);});head.append(button);
    }
    if(anchor&&isOpen())position();
  }
  global.LegionOutputInfo=Object.freeze({describe,update,close});
  if(typeof module==='object'&&module.exports)module.exports={describe};
})(typeof window==='object'?window:globalThis);
