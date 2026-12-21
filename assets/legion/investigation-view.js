/* Typed Investigation presentation only. No requests, inference, authority or
 * independent state store: the existing trail/controller owns all lifecycle. */
(function(global){
  'use strict';
  const object=v=>v&&typeof v==='object'&&!Array.isArray(v)?v:{};
  const text=v=>typeof v==='string'?v:'';
  const strings=v=>Array.isArray(v)?v.filter(x=>typeof x==='string'&&x.trim()):[];
  const rows=v=>Array.isArray(v)?v.filter(x=>x&&typeof x==='object'&&!Array.isArray(x)):[];
  const make=(tag,cls,value)=>{const e=global.document.createElement(tag);if(cls)e.className=cls;if(value!==undefined)e.textContent=String(value);return e;};
  const statusLabels={complete:'Complete',partial:'Partial analysis',not_needed:'Not requested',unavailable:'Unavailable',invalid:'Could not validate',unverified:'Not verified',skipped:'Skipped',available:'Available',not_applicable:'Not applicable'};
  function list(host,label,values){const items=strings(values);if(!items.length)return;const section=make('div','iv-notes'),heading=make('h4','',label),ul=make('ul');for(const item of items)ul.append(make('li','',item));section.append(heading,ul);host.append(section);}
  function refs(host,values,known,onEvidence){const ids=strings(values);if(!ids.length)return;const line=make('div','iv-references');line.append(make('span','iv-muted','Evidence: '));for(const id of [...new Set(ids)]){const button=make('button','trail-button iv-reference',known.get(id)||'Unavailable reference');button.type='button';button.dataset.evidenceRef=id;button.disabled=!known.has(id);button.title=known.has(id)?'Open '+known.get(id)+' · '+id:'This reference is not available in the supplied packet';button.onclick=()=>onEvidence?.(id);line.append(button);}host.append(line);}
  function scopeText(scope){if(typeof scope==='string')return scope;const value=object(scope),datasets=Array.isArray(scope)?scope:value.datasets;return rows(datasets).map(d=>[text(d.index),text(d.sourcetype)].filter(Boolean).join('/')).filter(Boolean).join(', ');}
  function timeText(value){const t=object(value),earliest=text(t.earliest_time)||text(t.earliest),latest=text(t.latest_time)||text(t.latest);return earliest&&latest?earliest+' → '+latest:'Time bounds unavailable';}
  function effectiveTimeText(value){
    // Format only recorded absolute bounds. Relative expressions are never
    // resolved here: opening a saved step must not create a new time anchor.
    const format=value=>{
      const raw=typeof value==='number'&&Number.isFinite(value)?String(value):text(value).trim(),epoch=raw.match(/^(-?\d+)(?:\.(\d+))?$/),iso=raw.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$/);let milliseconds,fraction;
      // Date only formats whole seconds. Preserve saved subsecond digits as
      // text so historical microsecond bounds are not rounded to milliseconds.
      if(epoch){let seconds=Number(epoch[1]);fraction=epoch[2]||'000';if(epoch[1].startsWith('-')&&/[1-9]/.test(fraction)){seconds-=1;let carry=1;fraction=[...fraction].reverse().map(digit=>{const value=9-Number(digit)+carry;carry=value>9?1:0;return String(value%10);}).reverse().join('');}milliseconds=seconds*1000;}
      else if(iso){milliseconds=Date.parse(iso[1]+iso[3]);fraction=iso[2]||'000';}else return'';
      const date=new Date(milliseconds);return Number.isFinite(date.getTime())?date.toISOString().replace(/\.\d{3}Z$/,'.'+fraction+'Z'):'';
    };
    const bounds=object(value),earliest=format(bounds.earliest_time),latest=format(bounds.latest_time);return earliest&&latest?earliest+' → '+latest:'';
  }
  // Read-only presentation of the saved validation and execution contract.
  // Never promote empty discovery, a failed search, or a partial response to zero.
  function resultPresentation(result){
    const r=object(result),q=object(r.investigation?.evidence?.query),c=object(q.completeness),a=object(r.analytical_completion),contract=object(a.captured),meaning=object(q.result_meaning);
    const executed=q.executed===true,coveragePartial=r.executed_scope_answer_complete===true&&r.requested_answer_complete===false&&r.partial_findings_supported===true;
    const scopeComplete=executed&&q.answer_supported===true&&r.supported!==false&&(r.outcome?.success!==false||coveragePartial&&r.outcome?.code==='incomplete')&&r.execution_status==='complete'&&r.results_complete===true&&(r.requested_answer_complete===true||coveragePartial)&&r.transport_results_complete!==false&&!r.truncated&&!r.partial&&!r.is_partial;
    const complete=scopeComplete&&!coveragePartial;
    const n=Number.isInteger(r.rows_returned)&&r.rows_returned>=0?r.rows_returned:null;
    const validated=a.passed===true&&!['failures','hard_blocks','recoverable_gaps','clarification_reasons','unresolved'].some(k=>Array.isArray(a[k])&&a[k].length);
    const nativeRecords=rows(a.intent_scope?.transformations).some(t=>t.kind==='native_definition_query'&&t.effect==='exact_source_event_entity_and_record_limit_proven');
    const recordContract=validated&&(rows(contract.required_literals).some(v=>v.kind==='result_shape'&&v.value==='records')||nativeRecords)&&!rows(contract.measures).length&&!rows(contract.dimensions).length&&a.intent_scope?.passed===true&&Array.isArray(a.intent_scope.transformations)&&a.intent_scope.transformations.every(t=>(t.kind==='request_scoped_row_head'&&t.effect==='bounded_record_presentation')||(t.kind==='native_definition_query'&&t.effect==='exact_source_event_entity_and_record_limit_proven'));
    const grouped=validated&&rows(contract.dimensions).length>0&&rows(contract.measures).length>0;
    const kind=meaning.kind==='scalar_event_count'&&/^\d+(?:\.0+)?$/.test(String(meaning.value))?'scalar_event_count':recordContract?'event_records':grouped?'grouped_rows':'unknown';
    const value=kind==='scalar_event_count'?meaning.value:n;
    const headLimit=String(q.spl||'').match(/\|\s*head\s+(\d+)/i);
    const capped=c.preview_limited===true||r.truncated===true||r.transport_results_complete===false||r.result_completeness_scope==='bounded_preview'||(kind!=='scalar_event_count'&&headLimit!==null&&n!==null&&n>=Number(headLimit[1]));
    const zero=scopeComplete&&!capped&&(kind==='scalar_event_count'?/^0(?:\.0+)?$/.test(String(value)):value===0);
    const authFailure=validated&&contract.coverage_request?.concept_id==='AUTHENTICATION_ACTIVITY'&&rows(a.satisfied).some(p=>p.kind==='predicate'&&p.semantic_role==='authentication_outcome'&&p.value==='failure');
    let headline='Saved investigation result',label='Result meaning not recorded';
    if(!executed){const notExecuted=q.executed===false||r.execution_status==='not_executed';headline=notExecuted?'No answer search completed':'Saved search outcome is not verified';label=notExecuted?'No completed answer search':'Execution and result meaning not recorded';}
    else if(kind==='scalar_event_count'){headline=zero?(authFailure?'No matching authentication failures found':'No matching event records found'):`${value} matching event records counted`;label='Aggregate event count · '+String(value)+' (one result row)';}
    else if(kind==='event_records'){headline=zero?(authFailure?'No matching authentication failures found':'No matching event records found'):n===null?'Matching event records':`${n} matching event record${n===1?'':'s'} returned`;label='Event records · unique activities not established';}
    else if(kind==='grouped_rows'){headline=zero?'No matching groups returned':n===null?'Grouped search results':`${n} grouped result row${n===1?'':'s'}`;label='Grouped aggregates · rows are groups, not events';}
    else if(n!==null){headline=zero?'Search returned no rows':`${n} result row${n===1?'':'s'} returned`;label='Row meaning not recorded · inspect the executed SPL';}
    if(capped&&executed){const saved=Array.isArray(r.investigation?.evidence?.records)?r.investigation.evidence.records.length:null;headline=saved===null?'Limited search preview':`${saved} result row${saved===1?'':'s'} in the saved preview`;label+=(n===null?'':` · ${n} returned rows`)+' · limited preview';}
    if(coveragePartial&&scopeComplete)headline+=(zero?' in searched sources':' · searched sources only');
    if(executed&&!scopeComplete)headline='Search outcome is incomplete or unverified';
    return {kind,zero,complete,scopeComplete,coveragePartial,executed,capped,authFailure,count:value,headline,label,limitation:!executed?'':coveragePartial&&scopeComplete?'The searched sources returned these results; additional sources remain unassessed.':!complete?'Results are incomplete; available evidence is preserved.':capped?'This is a limited preview; additional matching records may exist.':a.coverage_authority?.completeness_proven===true?'Applies to the recorded sources and time window.':a.coverage_authority?.status==='REQUEST_SCOPED'?'Other sources were not assessed.':'Coverage beyond the recorded scope is not established.'};
  }
  function readableTimeRange(value,options={}){
    const exact=effectiveTimeText(value);if(!exact)return 'Absolute time bounds not recorded';
    const [start,end]=exact.split(' → ').map(v=>new Date(v)),zone=options.timeZone||Intl.DateTimeFormat().resolvedOptions().timeZone;
    // Include both offsets on DST changes and both dates across midnight.
    const date=new Intl.DateTimeFormat(options.locale, {timeZone:zone,year:'numeric',month:'short',day:'numeric'});
    const time=new Intl.DateTimeFormat(options.locale, {timeZone:zone,hour:'numeric',minute:'2-digit',timeZoneName:'short'});
    return date.format(start)===date.format(end)?date.format(start)+', '+time.format(start)+' – '+time.format(end):date.format(start)+', '+time.format(start)+' – '+date.format(end)+', '+time.format(end);
  }
  function referenceIds(packet){const recordLabels=new Map(rows(packet.records).map((r,i)=>[text(r.id),'Record '+(i+1)+(r.fields?.host?' · '+String(r.fields.host).slice(0,60):'')]));return new Map([[text(packet.query?.id),'Executed search'],...rows(packet.queries).map((q,i)=>[text(q.id),'Saved search '+(i+1)]),...rows(packet.facts).map((f,i)=>[text(f.id),f.kind==='entity'?String(f.field)+'='+String(f.value).slice(0,60):f.kind==='query_result'?'Search result':f.kind==='record'?(recordLabels.get(f.source_refs?.[0])||'Record '+(i+1)):f.kind==='event_structure'?'Native event fields':f.kind==='field_distribution'?'Returned '+String(f.value?.field||'entity')+' distribution':'Fact '+(i+1)]),...recordLabels].filter(([id])=>id));}
  function referenceLabel(packet,id){return referenceIds(packet).get(id)||'Unavailable reference';}
  function heading(host,title,status){const head=make('div','iv-section-head');head.append(make('h3','',title));if(status){const chip=make('span','iv-status',statusLabels[status]||'Status unavailable');chip.dataset.status=status;head.append(chip);}host.append(head);}
  function renderFact(fact,packet,known,options){
    const card=make('article','iv-fact');card.dataset.investigationRef=text(fact.id);card.append(make('span','iv-fact-id',referenceLabel(packet,fact.id)),make('p','',text(fact.text)));
    const value=object(fact.value);
    if(fact.kind==='event_structure'){
      card.append(make('p','iv-muted','Native record values; not verified as searchable Splunk field extractions.'));
      if(text(value.format))card.append(make('p','iv-muted',text(value.format).slice(0,160)));
      if(text(value.namespace))card.append(make('p','iv-muted','Namespace: '+text(value.namespace).slice(0,240)));
      const dl=make('dl','iv-native-fields');let displayed=0,truncated=false;
      const field=(name,item)=>{if(item!==null&&!['string','number','boolean'].includes(typeof item))return;if(displayed>=48){truncated=true;return;}const raw=item===null?'—':String(item);if(raw.length>800)truncated=true;dl.append(make('dt','',name.slice(0,256)),make('dd','',raw.slice(0,800)));displayed++;};
      for(const [label,fields]of [['System',object(value.system)],['Event data',object(value.event_data)]])for(const [name,item]of Object.entries(fields)){if(item&&typeof item==='object'&&!Array.isArray(item))for(const [attribute,attributeValue]of Object.entries(item).slice(0,8))field(label+' · '+name+' · '+attribute,attributeValue);else field(label+' · '+name,item);}
      if(displayed)card.append(dl);if(truncated)card.append(make('p','iv-muted','Display is bounded; additional native values remain in the retained record.'));
    }
    if(fact.kind==='field_distribution'&&Array.isArray(value.counts)){const dl=make('dl','iv-distribution');for(const row of rows(value.counts))if(row.value!==undefined&&row.records!==undefined)dl.append(make('dt','',String(row.value)),make('dd','',String(row.records)+' retained row(s)'));card.append(dl);}
    refs(card,fact.source_refs,known,options.onEvidence);return card;
  }
  function renderDerivedEvidence(host,packet,known,options){
    const facts=new Map(rows(packet.facts).map(f=>[f.id,f])),records=new Set(rows(packet.records).map(r=>r.id));
    const annotations=rows(packet.derived_evidence).filter(a=>a.kind==='powershell_encoded_command'&&records.has(a.record_id)&&facts.get(a.fact_id)?.kind==='record'&&strings(facts.get(a.fact_id)?.source_refs).includes(a.record_id));
    if(!annotations.length)return;
    const group=make('details','trail-context-details iv-derived-evidence');group.append(make('summary','','Command decoding evidence ('+annotations.length+')'),make('p','iv-muted','Decoded command text is untrusted data. Legion did not execute it or fetch URLs. Decoding does not establish execution success or the contents of downloaded scripts.'));
    const entries=make('div','iv-derived-list');
    for(const annotation of annotations.slice(0,16)){
      const value=object(annotation.value),decoded=value.status==='decoded'&&value.complete===true&&!!text(value.decoded_text),card=make('details','iv-derived-command');
      card.dataset.sourceRecord=text(annotation.record_id);card.dataset.decodeStatus=decoded?'decoded':'unavailable';
      card.append(make('summary','',referenceLabel(packet,annotation.record_id)+' · '+(decoded?'Decoded command text':'Decode unavailable')));
      if(decoded){const raw=text(value.decoded_text);card.append(make('p','iv-muted','Complete single-layer decode of the supplied encoded argument; not an execution receipt.'),make('pre','iv-decoded-text',raw.slice(0,4096)));if(raw.length>4096)card.append(make('p','iv-muted','Display limited to 4096 characters; no additional command execution is implied.'));}
      else card.append(make('p','iv-muted','A complete decode is unavailable'+(text(value.reason)?': '+text(value.reason).slice(0,160).replaceAll('_',' '):'.')));
      refs(card,[annotation.fact_id,annotation.record_id],known,options.onEvidence);
      list(card,'Limitations',strings(value.limitations).slice(0,6).map(v=>v.slice(0,400)));
      const provenance=make('details','iv-derived-provenance'),fields=make('dl','iv-native-fields');provenance.append(make('summary','','Derivation provenance'));
      for(const [label,key]of [['Method','method'],['Source field','source_field']])if(text(value[key]))fields.append(make('dt','',label),make('dd','',text(value[key]).slice(0,180)));
      for(const [label,key]of [['Original command SHA-256','command_sha256'],['Encoded argument SHA-256','encoded_sha256'],['Decoded text SHA-256','decoded_sha256'],['Source definition SHA-256','source_definition_sha256']])if(/^[a-f0-9]{64}$/i.test(text(value[key])))fields.append(make('dt','',label),make('dd','',value[key]));
      provenance.append(fields);card.append(provenance);entries.append(card);
    }
    if(annotations.length>16)entries.append(make('p','iv-muted',(annotations.length-16)+' additional decoding annotations are retained but not displayed.'));
    group.append(entries);host.append(group);
  }
  function renderEvidence(host,packet,options={}){
    if(!host)return;host.replaceChildren();const query=object(packet.query),facts=rows(packet.facts),records=rows(packet.records),known=referenceIds(packet);
    if(!packet.packet_id){host.hidden=true;return;}host.hidden=false;
    heading(host,'Evidence and lineage');
    const queryCard=make('div','iv-query-context');queryCard.dataset.investigationRef=text(query.id);const source=scopeText(query.scope);
    queryCard.append(make('p','iv-query-label',source?'Searched scope: '+source:'Recorded query scope unavailable'),make('p','iv-muted','Requested time: '+timeText(query.time)));
    const effective=effectiveTimeText(query.effective_time);queryCard.append(make('p','iv-muted iv-effective-time',effective?'Effective UTC window: '+effective+' (start inclusive; end exclusive).':'Effective UTC window unavailable in this saved evidence.'));
    if(text(query.execution_status))queryCard.append(make('p','iv-muted','Execution: '+query.execution_status.replaceAll('_',' ')));
    const completeness=typeof query.completeness==='string'?query.completeness:text(query.completeness?.status)||(query.completeness?.results_complete===true?'complete':query.completeness?.results_complete===false?'incomplete':'');
    if(completeness)queryCard.append(make('p','iv-muted','Result completeness: '+completeness.replaceAll('_',' ')));
    if(text(query.spl)&&typeof options.onQuery==='function'){const button=make('button','trail-button','View recorded query');button.type='button';button.onclick=()=>options.onQuery(query.id);queryCard.append(button);}host.append(queryCard);
    if(facts.length){const group=make('div','iv-facts');for(const fact of facts.filter(f=>!['record','entity','field_distribution','event_structure'].includes(f.kind)))group.append(renderFact(fact,packet,known,options));for(const [label,kinds]of [['Observed entities and distributions',['entity','field_distribution']],['Record-level facts',['record']],['Native event structure',['event_structure']]]){const selected=facts.filter(f=>kinds.includes(f.kind));if(!selected.length)continue;const details=make('details','trail-context-details'+(kinds.includes('event_structure')?' iv-native-facts':'')),summary=make('summary','',label+' ('+selected.length+')');details.append(summary);for(const fact of selected)details.append(renderFact(fact,packet,known,options));group.append(details);}host.append(group);}
    else host.append(make('p','iv-muted','No structured facts were supplied for this step.'));
    renderDerivedEvidence(host,packet,known,options);
    if(records.length){const details=make('details','trail-context-details iv-records'),summary=make('summary','',records.length+' available evidence record'+(records.length===1?'':'s'));details.append(summary);for(const record of records){const card=make('article','iv-record');card.dataset.investigationRef=text(record.id);card.append(make('h4','',referenceLabel(packet,record.id)));const dl=make('dl');for(const [key,value]of Object.entries(object(record.fields))){dl.append(make('dt','',key),make('dd','',value==null?'—':typeof value==='object'?JSON.stringify(value):String(value)));}card.append(dl);refs(card,record.source_refs,known,options.onEvidence);details.append(card);}host.append(details);}
  }
  function choiceOrigin(analysis){
    const origin=object(analysis.content_origin),grounding=object(analysis.evidence_grounding);
    return analysis.method==='model_selected_server_choices'&&origin.observations==='server_derived_from_retained_evidence'&&origin.wording==='versioned_server_choice_catalog'&&origin.selection==='configured_specialist_model'&&grounding.contract==='record_review_choices_v4'&&grounding.status==='issued_record_choices_verified';
  }
  const boundedText=(value,limit=1400)=>text(value).slice(0,limit)+(text(value).length>limit?'…':'');
  function renderObservations(host,analysis,known,options){
    if(!choiceOrigin(analysis)||!['complete','partial','invalid','unavailable'].includes(analysis.status))return;
    const observations=rows(analysis.observations).filter(row=>row.origin==='server_derived'&&text(row.text)&&strings(row.evidence_refs).length&&strings(row.evidence_refs).every(id=>known.has(id)));
    if(!observations.length)return;
    const group=make('details','trail-context-details iv-observations');group.append(make('summary','','Recorded observations ('+observations.length+') · server-derived'));
    for(const row of observations.slice(0,10)){
      const card=make('article','iv-fact iv-observation');card.append(make('p','iv-observation-text',boundedText(row.text)));refs(card,row.evidence_refs,known,options.onEvidence);
      const details=make('details','iv-observation-provenance'),fields=make('dl','iv-native-fields');details.append(make('summary','','Source details'));
      if(text(row.source_kind))fields.append(make('dt','','Source'),make('dd','',boundedText(row.source_kind,120).replaceAll('_',' ')));
      for(const anchor of rows(row.evidence_anchors).slice(0,3))if(known.has(anchor.fact_id)&&known.has(anchor.record_id)&&text(anchor.field_path)){
        fields.append(make('dt','','Field'),make('dd','',boundedText(anchor.field_path,180)));
        if(text(anchor.source_field))fields.append(make('dt','','Original field'),make('dd','',boundedText(anchor.source_field,180)));
        if(/^[a-f0-9]{64}$/i.test(text(anchor.field_sha256)))fields.append(make('dt','','Field SHA-256'),make('dd','',anchor.field_sha256));
      }
      const provenance=object(row.provenance);
      for(const [label,key]of [['Source field','source_field'],['Source definition SHA-256','definition_sha256'],['Text SHA-256','text_sha256'],['Rule version','rule_version']])if(text(provenance[key]))fields.append(make('dt','',label),make('dd','',boundedText(provenance[key],180)));
      if(strings(provenance.markers).length)fields.append(make('dt','','Literal text references'),make('dd','',strings(provenance.markers).slice(0,8).map(v=>boundedText(v,80)).join(', ')));
      if(fields.children.length){details.append(fields);card.append(details);}group.append(card);
    }
    if(observations.length>10)group.append(make('p','iv-muted',(observations.length-10)+' additional observations are retained but not displayed.'));
    host.append(group);
  }
  function renderFollowUpQuestions(host,analysis,known,options){
    if(!choiceOrigin(analysis))return;
    const questions=rows(analysis.follow_up_questions).filter(row=>row.origin==='server_rendered_model_selection'&&text(row.question)&&known.has(row.fact_id)&&known.has(row.record_id));
    if(!questions.length)return;
    const group=make('details','trail-context-details iv-follow-up-questions');group.append(make('summary','','Further evidence to check ('+questions.length+')'),make('p','iv-muted','Questions selected by the specialist from the server catalog. No follow-up has run from these suggestions.'));
    for(const row of questions.slice(0,6)){const card=make('article','iv-follow-up-question');card.append(make('p','iv-follow-up-question-text',boundedText(row.question)));refs(card,[row.fact_id,row.record_id],known,options.onEvidence);group.append(card);}
    if(questions.length>6)group.append(make('p','iv-muted',(questions.length-6)+' additional questions are retained but not displayed.'));
    host.append(group);
  }
  function relatedGroups(items){
    const stable=value=>Array.isArray(value)?value.map(stable):value&&typeof value==='object'?Object.fromEntries(Object.keys(value).sort().map(k=>[k,stable(value[k])])):value;
    const groups=new Map();for(const item of items){const meaning=Object.fromEntries(Object.entries(item).filter(([k])=>!['evidence_refs','evidence_anchors'].includes(k)));if(meaning.selected_choice)meaning.selected_choice=Object.fromEntries(Object.entries(meaning.selected_choice).filter(([k])=>k!=='id'));const key=JSON.stringify(stable(meaning));if(!groups.has(key))groups.set(key,[]);groups.get(key).push(item);}return [...groups.values()];
  }
  function appendRelated(host,items,draw,label){for(const group of relatedGroups(items)){host.append(draw(group[0]));if(group.length>1){const related=make('details','trail-context-details iv-related');related.append(make('summary','','Show related '+label+' ('+(group.length-1)+')'),make('p','iv-muted','Identical assessment wording; each original assessment and its evidence references remain separate. This does not merge events.'));for(const item of group.slice(1))related.append(draw(item));host.append(related);}}}
  function renderAnalysis(host,analysis,packet,options={}){
    if(!host)return;host.replaceChildren();const a=object(analysis),known=referenceIds(packet);
    if(!Object.keys(a).length||a.status==='not_needed'){host.hidden=true;return;}host.hidden=false;
    heading(host,'Investigation analysis',text(a.status));
    const accepted=['complete','partial'].includes(a.status),choices=choiceOrigin(a),provenance=[accepted?(choices?'Model-selected analysis':a.method==='model'?'Model analysis':a.method==='deterministic'?'Deterministic analysis':''):'Analysis configuration',text(a.role).slice(0,80),text(a.model).slice(0,240)].filter(Boolean);
    if(provenance.length)host.append(make('p','iv-muted',provenance.join(' · ')));
    if(accepted&&choices)host.append(make('p','iv-muted iv-analysis-origin','Analysis wording comes from server choice catalog '+(text(a.content_origin.catalog_version).slice(0,40)||'version unavailable')+'. The specialist selects interpretations, hypotheses and questions that require validation.'));
    renderObservations(host,a,known,options);
    if(!accepted){host.append(make('p','iv-muted','A validated analysis is not available for this step. The recorded facts remain available.'));const reason=text(a.reason).trim();if(reason)host.append(make('p','iv-muted iv-analysis-reason','Reason: '+reason.slice(0,600).replaceAll('_',' ')+(reason.length>600?'…':'')));return;}
    const interpretations=rows(a.interpretations),hypotheses=rows(a.hypotheses);
    appendRelated(host,interpretations,item=>{const card=make('article','iv-interpretation');card.append(make('h4','','Interpretation'),make('p','',text(item.text)));if(text(item.rationale))card.append(make('p','iv-muted',item.rationale));if(['low','medium','high'].includes(item.confidence))card.append(make('p','iv-muted','Confidence: '+item.confidence));refs(card,item.evidence_refs,known,options.onEvidence);return card;},'interpretations');
    if(hypotheses.length){const details=make('details','iv-hypotheses'),summary=make('summary','',hypotheses.length+' investigative hypothes'+(hypotheses.length===1?'is':'es'));details.append(summary);for(const item of hypotheses){const card=make('article','iv-hypothesis');card.append(make('h4','','Hypothesis · requires validation'),make('p','',text(item.text)));refs(card,item.evidence_refs,known,options.onEvidence);list(card,'Evidence still needed',item.missing_evidence);list(card,'Alternative explanations',item.alternatives);details.append(card);}host.append(details);}
    renderFollowUpQuestions(host,a,known,options);list(host,'Gaps',a.gaps);list(host,'Limitations',a.limitations);
    if(!interpretations.length&&!hypotheses.length)host.append(make('p','iv-muted',a.status==='complete'?'No interpretation or hypothesis was supplied.':'A validated analysis is not available for this step. The recorded facts remain available.'));
  }
  function safeUrl(value){try{const url=new URL(value);return url.protocol==='https:'&&!url.username&&!url.password?url.href:'';}catch(_){return'';}}
  function renderCoverage(host,result){
    if(!host)return;const coverage=object(result?.platform_coverage),branches=rows(coverage.branch_status);if(!branches.length)return;
    const section=make('section','iv-platform-coverage');section.append(make('h4','','Recorded platform metadata'),make('p','iv-muted','Platform tags describe returned data; the recorded dataset scope establishes which sources were searched.'));
    for(const branch of branches){const card=make('div','iv-query-context'),platform=text(branch.platform)||'unknown';card.append(make('p','',platform+': '+(branch.queried===true?'marked as queried in recorded metadata':'query platform not established')));
      const measured=['measured','measured_per_branch','complete','returned_by_branch'].includes(branch.row_count_status)&&Number.isInteger(branch.rows_returned)&&branch.rows_returned>=0;
      card.append(make('p','iv-muted',measured?'Branch result rows: '+branch.rows_returned:'Branch row count unknown (not measured per branch).'));
      if(Number.isInteger(branch.platform_tagged_rows)&&branch.platform_tagged_rows>=0)card.append(make('p','iv-muted',branch.platform_tagged_rows+' platform-tagged row(s) observed. These are not per-branch result counts.'));
      section.append(card);
    }
    if(result?.rows_returned===0&&['complete','incomplete'].includes(result.execution_status))section.append(make('p','iv-muted','The result set is empty; this does not establish per-platform branch counts or absence of source events.'));
    host.append(section);
  }
  function renderAttack(host,attack,packet,options={}){
    if(!host)return;host.replaceChildren();const a=object(attack),known=referenceIds(packet);heading(host,'ATT&CK context',text(a.status));
    if(!Object.keys(a).length){host.append(make('p','iv-muted','This saved result has no structured ATT&CK assessment. Its evidence remains available.'));return;}
    const dataset=object(a.dataset),catalog=[text(dataset.domain),text(dataset.release)].filter(Boolean).join(' · ');
    if(catalog)host.append(make('p','iv-muted',catalog));const href=safeUrl(dataset.source_url);if(href){const link=make('a','iv-catalog-link','ATT&CK catalog source');link.href=href;link.target='_blank';link.rel='noopener noreferrer';host.append(link);}
    const groups=[['Supported mappings',rows(a.supported),'supported'],['Candidate mappings · hypotheses',rows(a.candidates),'candidate']];
    let count=0;for(const [label,items,kind]of groups){if(!items.length)continue;const group=make('section','iv-attack-group');group.append(make('h4','',label));if(items.some(item=>!text(item.technique_id)||!text(item.name)))group.append(make('p','iv-muted','An incomplete mapping was supplied; technique details are unavailable.'));appendRelated(group,items.filter(item=>text(item.technique_id)&&text(item.name)),item=>{count++;const card=make('article','iv-attack-item');card.dataset.supportLevel=kind;card.append(make('h5','',item.technique_id+' · '+item.name));const tactics=rows(item.tactics).map(t=>[text(t.id),text(t.name)].filter(Boolean).join(' · '));if(tactics.length)card.append(make('p','iv-muted',tactics.join('; ')));if(text(item.rationale))card.append(make('p','',item.rationale));if(['low','medium','high'].includes(item.confidence))card.append(make('p','iv-muted','Confidence: '+item.confidence));if(text(item.confidence_rationale))card.append(make('p','iv-muted',item.confidence_rationale));refs(card,item.evidence_refs,known,options.onEvidence);list(card,'Evidence still needed',item.missing_evidence);list(card,'Alternative explanations',item.alternatives);return card;},'mappings');host.append(group);}
    if(!count)host.append(make('p','iv-muted',a.status==='not_applicable'?'ATT&CK mapping does not apply to this result.':a.status==='available'?'No supported or candidate mapping was supplied.':'A validated ATT&CK assessment is unavailable. This does not establish that no malicious activity occurred.'));
  }
  function render(containers,result,options={}){const inv=object(result?.investigation),packet=object(inv.evidence);renderEvidence(containers.evidence,packet,options);renderAnalysis(containers.analysis,inv.analysis,packet,options);renderAttack(containers.attack,inv.attack,packet,options);}
  function findEvidence(host,id){return [...(host?.querySelectorAll('[data-investigation-ref]')||[])].find(e=>e.dataset.investigationRef===id)||null;}
  const api=Object.freeze({render,renderCoverage,findEvidence,timeText,effectiveTimeText,readableTimeRange,resultPresentation,scopeText,referenceLabel});global.LegionInvestigationView=api;
  if(typeof module==='object'&&module.exports)module.exports=api;
})(typeof window==='object'?window:globalThis);
