/* Six-panel overview of the registered workflow. Only journal receipts
 * change the state, attribution and timing of its nodes and edges. */
(function () {
  'use strict';
  const SVG = 'http://www.w3.org/2000/svg';
  const statuses = {running:'Running', completed:'Completed', failed:'Failed', cancelled:'Cancelled',
    skipped:'Skipped', unknown:'Outcome unknown', blocked:'Blocked', deferred:'Deferred',
    analysis_unavailable:'Review unavailable', analysis_invalid:'Invalid review', analysis_partial:'Partial review',
    pending:'Pending', unvisited:'No visit recorded', taken:'Taken', untaken:'Not taken'};
  const symbols = {running:'●',completed:'✓',failed:'×',cancelled:'■',skipped:'–',unknown:'?',
    blocked:'!',deferred:'‖',analysis_unavailable:'!',analysis_invalid:'!',analysis_partial:'◐',unvisited:'·'};
  const references = {SPL_FUNCTION_REFERENCE:'SPL function references',SPL_OFFLINE_DOCS:'Offline Splunk documentation',
    RAG_META:'Environment profile metadata',RESOLVED_DOMAINS:'Resolved domain hints',
    SOURCETYPE_CARDS:'Sourcetype cards',DOMAIN_KNOWLEDGE:'Domain knowledge',REPAIR_PATTERN:'Repair guidance'};
  const roles = {writer:'SPL writer', planner:'Planner', regex_sme:'Regex SME', query_repair:'Query repair',
    spl_validate:'Analyst SPL reviewer', repair:'SPL repair', summary:'Summary'};
  const roleName = role=>roles[role]||(role||'').replaceAll('_',' ').replace(/^./,c=>c.toUpperCase());
  const kindName = {llm:'LLM',rag:'RAG',rule:'Rule',splunk:'Splunk',decision:'Decision'};
  // These are overview selections from the descriptor, not a second topology.
  // Live steps and recorded calls from other branches are surfaced in place.
  const overviewNodes = {
    intake:['ingest_question','guardrail','route:route_after_guardrail'],
    grounding:['planner','field_bind','field_discovery','field_strategy','route:route_after_field_strategy','discovery_step','domain_knowledge'],
    review:['writer','detect_regex_slots','route:route_after_regex_detection'],
    validation_execution:['validate_final_plan','field_policy','semantic_gate','semantic_candidate_select','run_tool'],
    evidence:['post_execution','investigation_evidence','route:route_after_run_tool','deterministic_evidence_pack','attack_context','pivot_plan'],
    finish:['summarize','finalize'],
  };
  const overviewLabels = {
    field_bind:'Bind scope', field_strategy:'Verify fields', writer:'Build SPL', semantic_candidate_select:'Validate candidate',
    run_tool:'Run approved tool', post_execution:'Validate evidence',
    investigation_evidence:'Bind references', deterministic_evidence_pack:'Factual pack',
    analyst_evidence_review:'Analyst assessment', security_evidence_review:'Security assessment',
    attack_context:'ATT&CK context', pivot_plan:'Propose linked pivots',
    'route:route_after_guardrail':'Supported scope?',
    'route:route_after_field_strategy':'Need source discovery?',
    'route:route_after_regex_detection':'Review required?',
    'route:route_after_run_tool':'Choose evidence route',
  };
  // Small line icons match the symbols used by the full graph inspector.
  const iconPaths = {
    rule:'M9 2h2l.5 2 1.5.8 2-.6 1.5 2.4-1.4 1.6V10l1.4 1.6-1.5 2.5-2-.6-1.5.9L11 17H9l-.6-2.6-1.5-.9-2 .6-1.5-2.5L5 10V8.2L3.4 6.6l1.5-2.4 2 .6 1.5-.8z M12.5 9.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0',
    llm:'M7 3a2.5 2.5 0 0 0-3 3 3 3 0 0 0-1 5 3 3 0 0 0 2 4 2.4 2.4 0 0 0 4 1V4a2 2 0 0 0-2-1z M13 3a2.5 2.5 0 0 1 3 3 3 3 0 0 1 1 5 3 3 0 0 1-2 4 2.4 2.4 0 0 1-4 1V4a2 2 0 0 1 2-1z M5 7l2 2 M15 7l-2 2 M6 13l1-2 M14 13l-1-2',
    rag:'M3 5a7 3 0 1 0 14 0 7 3 0 1 0-14 0 M3 5v10a7 3 0 0 0 14 0V5 M3 10a7 3 0 0 0 14 0',
    splunk:'M3 5l5 5-5 5 M10 15h7',
    decision:'M10 2l8 8-8 8-8-8z',
  };
  const ragNodes = new Set(['planner','writer','validate_final_plan','semantic_candidate_select']);
  // Reserve the model column for common inference roles before their call events.
  const modelSlots = new Set(['planner','writer','summarize','validate_final_plan','semantic_candidate_select']);
  const failures = new Set(['failed','blocked','cancelled','analysis_unavailable','analysis_invalid','analysis_partial']);
  const number = n=>Number.isFinite(n)&&n>=0;
  const seconds = ms=>!number(ms)?'—':ms<10?'<0.01 s':(ms/1000).toFixed(2)+' s';
  const label = s=>statuses[s]||s;
  function writerAttribution(record,invoked){
    if(record.authorship)return record.authorship;
    if(record.writer_path==='deterministic')return 'Deterministic builder';
    if(record.writer_path==='reused')return 'Reused query';
    if(record.writer_path==='bypass')return 'No SPL produced';
    if(!invoked&&record.observed&&record.status!=='running')return 'Provenance unavailable';
    return '';
  }
  function el(tag,cls,value) {
    const e=document.createElement(tag);
    if(cls)e.className=cls;
    if(value!=null)e.textContent=value;
    return e;
  }
  function button(cls,value) {const b=el('button',cls,value);b.type='button';return b;}
  function text(e,v){if(e.textContent!==v)e.textContent=v;}
  function svg(tag,cls){const e=document.createElementNS(SVG,tag);e.classList.add(cls);return e;}
  function timing(item,now) {
    if(!item)return null;
    // A missing completion duration must never turn into a measured zero.
    if(number(item.duration_ms))return item.duration_ms;
    if(item.status==='running'||item.timing?.origin==='server_monotonic'&&item.timing?.anchor_ms>0)
      return window.LegionPlaybookState.timingFor(item,now).elapsed_ms;
    return null;
  }
  function spanFor(attempts,now) {
    let first=Infinity,last=-Infinity,clockId,estimated=false;
    for(const a of attempts){
      let start=a.started_run_ms, end=a.finished_run_ms;
      if(!number(start)&&number(end)&&number(a.duration_ms))start=Math.max(0,end-a.duration_ms);
      if(!number(end)&&number(start)&&number(a.duration_ms))end=start+a.duration_ms;
      if(a.status==='running'&&number(start)){
        const elapsed=timing(a,now);
        if(number(elapsed)){end=start+elapsed;estimated=true;}
      }
      // Distinct graph invocations have independent monotonic origins.
      if(!number(start)||!number(end)||(clockId!==undefined&&clockId!==a.run_id))return null;
      clockId=a.run_id;first=Math.min(first,start);last=Math.max(last,end);
    }
    return Number.isFinite(first)&&last>=first?{ms:last-first,estimated}:null;
  }
  function shortModel(v) {
    if(!v)return '';
    const value=String(v).split('/').pop().replace(/:latest$/,'');
    return value.replace(/[-_.](?:Q\d(?:_[A-Z0-9]+)*|GGUF)(?=[-_.:]|$).*$/i,'')||value;
  }
  function callsForRecord(r,label) {
    const observed=(r.attempts||[]).flatMap(a=>(a.operations||[]).map(op=>({...op,attempt:a.attempt_number,runId:a.run_id})));
    const list=[...observed,...(r.legacy_operations||[])];
    const dispatchIds=new Set(observed.filter(op=>op.type==='splunk').map(op=>op.id));
    for(const tool of r.recorded_tool_calls||[]){
      if(tool.id&&dispatchIds.has(tool.id))continue;
      list.push({...tool,type:'splunk',role:tool.tool,status:tool.status==='complete'?'completed':tool.status});
    }
    // Earlier projections retained a model against the node without
    // individual call IDs or durations. Keep that attribution distinct.
    if(r.model&&!list.some(op=>op.type==='llm')&&r.inference_dispatched!==false){
      list.push({type:'llm',role:label,model:r.model,status:'unknown'});
    }
    return list;
  }
  const modelOf = call=>call.serving_model||call.model||call.requested_model||'';
  const featuredModelCall = calls=>calls.find(call=>call.status==='running')||calls.at(-1);
  function journeyModel(records) {
    const calls=records.flatMap(record=>callsForRecord(record,'')).filter(call=>call.type==='llm');
    const selected=featuredModelCall(calls);
    if(!selected)return null;
    const model=modelOf(selected);
    const detail=calls.map(call=>[modelOf(call)||'Model name unrecorded',label(call.status)].filter(Boolean).join(' · '));
    return {label:'LLM · '+(shortModel(model)||'Model name unrecorded'),detail:detail.join('\n')};
  }
  function mount(host,{descriptor,open=false}) {
    const nodes=new Map(descriptor.nodes.map(n=>[n.id,n]));
    const nodesById=new Map(),stages=new Map(),edges=[],retrievalEdges=[];
    let snapshot={},runKey='',shown=false,legacy=null,zoom=1,following=false,followed='',frame=0,ticker=0;
    let hovered=null,focused=null,pinned=null,dismissed=null,cardTarget=null;
    const routes=el('section','lr-map');
    routes.setAttribute('aria-label','LangGraph playbook');
    const toolbar=el('div','lr-toolbar');
    const title=el('strong','lr-title','LangGraph playbook');
    const live=el('span','lr-run-state','Ready');
    const tools=el('div','lr-tools'),follow=button('lr-control','Follow live'),fit=button('lr-control','Fit map');
    const zoomOut=button('lr-control lr-scale','−'),zoomIn=button('lr-control lr-scale','+');
    zoomOut.setAttribute('aria-label','Zoom out');zoomIn.setAttribute('aria-label','Zoom in');
    const percentage=el('output','lr-zoom','100%');percentage.setAttribute('aria-label','Map zoom');
    follow.setAttribute('aria-pressed','false');
    const runView=button('lr-control','This run'),allView=button('lr-control','All paths');
    tools.append(follow,fit,zoomOut,percentage,zoomIn,runView,allView);
    const legend=el('div','lr-legend');
    legend.setAttribute('aria-label','Operation types');
    for(const kind of Object.keys(kindName)){
      const key=el('span','lr-legend-key',kindName[kind]);
      key.dataset.kind=kind;
      legend.append(key);
    }
    toolbar.append(title,live,tools,legend);
    const scroller=el('div','lr-scroller');scroller.tabIndex=0;scroller.setAttribute('aria-label','Six-stage workflow overview');
    const canvas=el('div','lr-canvas');const wires=svg('svg','lr-wires');
    canvas.append(wires);scroller.append(canvas);
    const full=el('div','lr-full');full.hidden=true;
    routes.append(toolbar,scroller,full);host.append(routes);
    const card=el('div','lr-card');card.hidden=true;card.id=host.id+'-route-card';
    const cardHead=el('div','lr-card-head'),cardTitle=el('strong'),pinStatus=el('span','lr-pin-status');
    const close=button('lr-control lr-close','×');close.setAttribute('aria-label','Dismiss card');
    cardHead.append(cardTitle,pinStatus,close);
    const cardBody=el('div','lr-card-body'),evidence=button('lr-control','Open node evidence');
    card.append(cardHead,cardBody,evidence);
    const dialog=host.closest('[role="dialog"]');(dialog||document.body).append(card);
    if(dialog)card.style.position='absolute';

    function target(element,data) {
      const item={element,...data};
      element.addEventListener('pointerenter',event=>{
        if(event.pointerType==='touch')return;
        if(data.kind==='branch')rememberPoint(item,event);
        dismissed=null;hovered=item;renderCard();
      });
      element.addEventListener('pointerleave',()=>{if(hovered===item)hovered=null;renderCard();});
      element.addEventListener('focus',()=>{item.point=null;dismissed=null;hovered=null;focused=item;renderCard();});
      element.addEventListener('blur',()=>{if(focused===item)focused=null;renderCard();});
      element.addEventListener('click',event=>{
        if(data.kind==='branch'&&event.detail)rememberPoint(item,event);
        pin(item);
      });
      return item;
    }
    function rememberPoint(item,event){
      const r=canvas.getBoundingClientRect();
      item.point={x:(event.clientX-r.left)/r.width,y:(event.clientY-r.top)/r.height};
    }
    function pin(item) {
      if(pinned!==item)pinned?.element.removeAttribute('aria-pressed');
      pinned=item;dismissed=null;item.element.setAttribute('aria-pressed','true');renderCard();
    }
    function dismiss(restore=false){
      const prev=pinned||cardTarget;
      if(restore&&card.contains(document.activeElement))prev?.element.focus({preventScroll:true});
      pinned?.element.removeAttribute('aria-pressed');pinned=null;dismissed=prev;renderCard();
    }
    function operationSlot(n,kind,isMain) {
      const element=button('lr-tile '+(isMain?'lr-step':'lr-substep'));
      element.dataset.nodeId=n.id;
      if(kind!=='rule'){element.classList.add('lr-operation');element.dataset.operation=kind;}
      element.dataset.kind=kind;
      const icon=el('span','lr-icon');icon.setAttribute('aria-hidden','true');
      const illustration=svg('svg','lr-work-icon'),path=svg('path','lr-work-glyph');
      illustration.setAttribute('viewBox','0 0 20 20');path.setAttribute('d',iconPaths[kind]);
      illustration.append(path);icon.append(illustration);
      const titleText=kind==='rag'?'Retrieve context':overviewLabels[n.id]||n.label;
      const copy=el('span','lr-copy'),title=el('strong','lr-step-label',titleText);
      const marker=el('span','lr-mark');marker.setAttribute('aria-hidden','true');
      const meta=el('span','lr-meta'),type=el('span','lr-type',kindName[kind]),duration=el('span','lr-time','—');
      meta.append(type,duration);
      const models=el('span','lr-model');
      const concurrent=el('span','lr-concurrent');
      concurrent.hidden=true;
      const surface=el('span','lr-step-surface');
      copy.append(title,models,meta,concurrent);surface.append(icon,copy,marker);element.append(surface);
      target(element,{kind:'work',node:n,slotKind:kind});
      return {element,kind,path,title,type,models,marker,duration,concurrent};
    }
    function buildNode(n,stage,primary) {
      if(n.subtype==='boundary')return;
      const cell=el('div','lr-cell');stage.board.append(cell);
      const entry={node:n,cell,slots:[],primary};
      nodesById.set(n.id,entry);
      if(ragNodes.has(n.id)){
        entry.slots.push(operationSlot(n,'rag',false));
      }
      const kind=n.kind==='decision'?'decision':n.execution_type==='conditional_inference'?'llm':
        ['run_tool','discovery_step'].includes(n.id)?'splunk':'rule';
      const main=operationSlot(n,kind,true);
      entry.slots.push(main);entry.main=main.element;
      cell.append(...entry.slots.map(slot=>slot.element));
      if(entry.slots.length>1){
        const path=svg('path','lr-wire'),arrow=svg('path','lr-arrow');
        wires.append(path,arrow);
        retrievalEdges.push({path,arrow,entry});
      }
      stage.entries.push(entry);
    }
    for(const [i,s] of descriptor.stages.entries()){
      const lane=el('section','lr-lane');lane.dataset.stageId=s.id;lane.setAttribute('aria-label',s.label);
      const header=el('div','lr-stage-header');
      const heading=button('lr-stage');
      const title=el('strong','lr-stage-label',String(i+1)+'. '+s.label);
      const status=el('span','lr-stage-status','');
      const duration=el('span','lr-stage-time','—'),bar=el('span','lr-bar');
      const fill=el('span','lr-bar-fill');bar.append(fill);bar.setAttribute('aria-hidden','true');
      heading.append(title,duration,status,bar);header.append(heading);lane.append(header);
      const board=el('div','lr-board');lane.append(board);canvas.append(lane);
      const stage={...s,lane,heading,status,duration,fill,board,entries:[]};stages.set(s.id,stage);
      target(heading,{kind:'stage',stage});
      const ids=s.node_ids.filter(id=>nodes.has(id));
      const core=(overviewNodes[s.id]||[]).filter(id=>ids.includes(id));
      const optional=ids.filter(id=>!core.includes(id)&&nodes.get(id).subtype!=='boundary');
      for(const id of core)buildNode(nodes.get(id),stage,true);
      for(const id of optional)buildNode(nodes.get(id),stage,false);
      if(optional.length||ids.some(id=>nodes.get(id).kind==='decision')){
        const branches=button('lr-branches','Optional branches');
        branches.setAttribute('aria-label','Optional branches in '+s.label);
        header.append(branches);target(branches,{kind:'branches',stage});
      }
    }
    for(const edge of descriptor.edges){
      const source=nodesById.get(edge.source),targetNode=nodesById.get(edge.target);
      if(!source||!targetNode||source.node.stage_id!==targetNode.node.stage_id)continue;
      const path=svg('path','lr-wire'),arrow=svg('path','lr-arrow');
      path.dataset.kind=edge.kind;path.dataset.edgeId=edge.id;wires.append(path,arrow);
      const entry={edge,path,arrow};
      if(edge.kind==='conditional'){
        const hit=svg('path','lr-wire-hit');hit.classList.add('lr-branch');hit.setAttribute('tabindex','0');
        hit.setAttribute('role','button');hit.setAttribute('aria-label',edge.condition_label||'Branch to '+nodes.get(edge.target).label);
        hit.dataset.edgeId=edge.id;
        const item=target(hit,{kind:'branch',edge,node:nodes.get(edge.source)});
        hit.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();pin(item);}});
        wires.append(hit);entry.hit=hit;
      }
      edges.push(entry);
    }

    const record=id=>snapshot.nodes?.[id]||{};
    const receipt=edge=>snapshot.edges?.[edge.id]||snapshot.edges?.[edge.canonical_edge_id]||{};
    const settled=()=>snapshot.run?.hasRun&&!['running','unknown','idle'].includes(snapshot.run.status);
    function nodeState(id) {
      const r=record(id);
      if(r.observed||r.status==='skipped'||r.status==='unknown')return r.status;
      return settled()?(snapshot.run.truncated?'unknown':'unvisited'):'pending';
    }
    function branchState(edge){
      if(receipt(edge).observed)return 'taken';
      return edge.kind==='conditional'&&record(edge.source).target?'untaken':'pending';
    }
    const calls = n=>callsForRecord(record(n.id),n.label);
    function currentAttempt(r){return (r.attempts||[]).find(a=>a.key===r.current_attempt_key)||r.attempts?.at(-1)||r;}
    function allAttempts(stage){
      return stage.node_ids.filter(id=>nodes.get(id)?.graph_node).flatMap(id=>record(id).attempts||[]);
    }
    function stageState(stage) {
      const statuses=stage.node_ids.filter(id=>nodes.get(id)?.graph_node).map(nodeState);
      return statuses.includes('running')?'running':statuses.find(s=>failures.has(s))||
        (statuses.includes('unknown')?'unknown':statuses.includes('completed')?'completed':
        statuses.every(s=>s==='skipped')?'skipped':settled()?'unvisited':'pending');
    }
    function activityFor(stage){
      return stage.node_ids.flatMap(id=>{
        const n=nodes.get(id);if(!n?.graph_node||nodeState(id)!=='running')return [];
        const active=calls(n).filter(o=>o.status==='running');
        return active.length?active.map(op=>({stage,n,op})):[{stage,n}];
      });
    }
    function activeText({stage,n,op},now){
      const title=op?.type==='rag'?'Retrieve context · '+n.label:n.label;
      return [stage.label,title,op?kindName[op.type]:'Rule',op?.type==='llm'?modelOf(op):'',op&&number(now)?seconds(timing(op,now)):''].filter(Boolean).join(' · ');
    }
    function callDetails(op,now) {
      const identity=op.type==='llm'?modelOf(op):op.type==='splunk'?op.role:roleName(op.role);
      const assignment=op.requested_model&&op.requested_model!==modelOf(op)?'Requested '+op.requested_model:'';
      const role=op.type==='llm'?roleName(op.role):'';
      return [op.attempt?'Attempt '+op.attempt:'',kindName[op.type],role,identity,assignment,label(op.status),seconds(timing(op,now))].filter(Boolean).join(' · ');
    }
    function slotCalls(slot,n,list){
      return slot.kind==='rag'?list.filter(o=>o.type==='rag'):
        list.filter(o=>o.type!=='rag'||!ragNodes.has(n.id));
    }
    function overlaps(first,second){
      if(first.status==='running'&&second.status==='running')return true;
      return first.runId===second.runId&&number(first.started_run_ms)&&number(second.started_run_ms)&&
        first.started_run_ms<(second.finished_run_ms??Infinity)&&
        second.started_run_ms<(first.finished_run_ms??Infinity);
    }
    function paintConcurrent(slot,modelCalls,selected,now){
      const concurrent=modelCalls.filter(call=>call!==selected&&modelCalls.some(other=>other!==call&&overlaps(other,call)));
      concurrent.forEach((call,index)=>{
        let row=slot.concurrent.children[index];
        if(!row){row=el('span','lr-call');slot.concurrent.append(row);}
        row.dataset.state=call.status;
        text(row,[shortModel(modelOf(call))||'Serving model unrecorded',label(call.status),seconds(timing(call,now))].join(' · '));
        row.title=modelOf(call);
      });
      while(slot.concurrent.children.length>concurrent.length)slot.concurrent.lastElementChild.remove();
      slot.concurrent.hidden=concurrent.length===0;
    }
    function paintSlot(slot,n,list,now) {
      const r=record(n.id),isMain=slot.element===nodesById.get(n.id).main;
      const owned=slotCalls(slot,n,list);
      const running=owned.filter(o=>o.status==='running');
      const modelCalls=owned.filter(o=>o.type==='llm');
      const modelCall=featuredModelCall(modelCalls);
      const op=modelCall||running[0]||owned.at(-1);
      const invoked=op?.type==='llm';
      const state=nodeState(n.id);
      const noCall=state==='skipped';
      const opState=op?.status||
        (!isMain?(noCall?'skipped':settled()||state==='completed'?'unvisited':'pending'):state);
      const kind=op?.type||(isMain&&slot.kind!=='decision'&&(r.inference_dispatched===false||r.result_reused||r.observed&&!owned.length)?'rule':slot.kind);
      const measured=op?timing(op,now):isMain?timing(currentAttempt(r),now):null;
      slot.element.dataset.state=opState;slot.element.dataset.kind=kind;
      slot.element.dataset.invoked=String(invoked);
      slot.element.dataset.wideSpace=String(invoked||(isMain&&modelSlots.has(n.id)));
      if(op?.id)slot.element.dataset.operationId=op.id;else delete slot.element.dataset.operationId;
      if(slot.path.getAttribute('d')!==iconPaths[kind])slot.path.setAttribute('d',iconPaths[kind]);
      text(slot.type,invoked?'LLM · '+label(opState):kindName[kind]);
      text(slot.marker,symbols[opState]||'');text(slot.duration,seconds(measured));
      const serving=invoked?modelOf(modelCall):'';
      const authorship=isMain&&n.id==='writer'?writerAttribution(r,invoked):'';
      const modelLabel=invoked ? shortModel(serving)||'Serving model unrecorded' : '';
      const line=authorship && r.authorship ? authorship :
        [modelLabel,authorship].filter(Boolean).join(' · ') || (!op&&isMain&&r.result_reused?'Reused search result':'');
      text(slot.models,line);slot.models.hidden=!line;
      slot.models.title=serving;
      paintConcurrent(slot,modelCalls,modelCall,now);
      slot.element.classList.toggle('lr-operation',kind!=='rule'&&kind!=='decision');
      slot.element.dataset.operation=kind;
      slot.element.setAttribute('aria-label',[slot.title.textContent,kindName[kind],label(opState),line,
        number(measured)?seconds(measured):''].filter(Boolean).join(' · '));
    }
    function render(now=performance.now()) {
      if(!shown)return;
      if(!full.hidden){legacy.update(snapshot);return;}
      const active=[...stages.values()].flatMap(activityFor);
      const timings=new Map([...stages.values()].map(s=>[s.id,spanFor(allAttempts(s),now)]));
      const longestStage=Math.max(0,...[...timings.values()].map(t=>t?.ms||0));
      const total=spanFor([...stages.values()].flatMap(allAttempts),now);
      const run=snapshot.run||{};
      const header=run.status==='running'?'Run in progress':run.status==='completed'?'Run complete':
        run.hasRun?run.label||label(run.status):'Ready';
      live.dataset.state=run.status||'idle';text(live,header+(total?' · '+seconds(total.ms):''));
      for(const s of stages.values()){
        const status=stageState(s),t=timings.get(s.id);
        s.lane.dataset.state=s.heading.dataset.state=status;
        text(s.status,[symbols[status],label(status)].filter(Boolean).join(' '));
        s.status.setAttribute('aria-label',label(status));
        s.status.title=label(status);
        text(s.duration,seconds(t?.ms));
        s.duration.title=t?(t.estimated?'Live elapsed wall time':'Recorded wall time'):'Wall-clock boundaries unavailable';
        s.fill.style.width=(longestStage>0&&t?100*t.ms/longestStage:0)+'%';
        s.fill.dataset.measured=String(!!t);
      }
      let layoutChanged=false;
      for(const {node:n,slots,primary,cell} of nodesById.values()){
        const list=calls(n);
        // Keep all active work and model attribution visible even for optional
        // routes. Other recorded branch steps remain in the branch control.
        const liveWork=nodeState(n.id)==='running';
        const show=primary||liveWork||list.some(o=>o.type==='llm'||o.status==='running')||
          pinned?.node===n||focused?.node===n;
        if(cell.hidden===show){cell.hidden=!show;layoutChanged=true;}
        for(const slot of slots){
          const showRetrieval=n.id==='planner'||list.some(o=>o.type==='rag')||pinned?.element===slot.element||focused?.element===slot.element;
          const hidden=slot.kind==='rag'&&!showRetrieval;
          if(slot.element.hidden!==hidden){slot.element.hidden=hidden;layoutChanged=true;}
          if(!hidden)paintSlot(slot,n,list,now);
        }
      }
      if(layoutChanged)schedule();
      for(const e of edges){
        const state=branchState(e.edge);
        e.path.dataset.state=e.arrow.dataset.state=state==='taken'&&nodeState(e.edge.target)==='running'?'running':state;
      }
      const first=active[0],token=first&&[first.n.id,first.op?.type,first.op?.id].join('/');
      if(following&&!pinned&&(!focused||focused.node===first?.n)&&first&&token!==followed){
        const entry=nodesById.get(first.n.id);
        reveal(entry.slots.find(s=>s.kind===first.op?.type)?.element||entry.main);
        followed=token;
      }
      renderCard(now);
    }
    function details(item,now){
      if(item.kind==='stage'){
        const stage=item.stage,t=spanFor(allAttempts(stage),now);
        return [stage.label,[label(stageState(stage)),t?'Elapsed wall time · '+seconds(t.ms):'Wall-clock boundaries unavailable',
          ...activityFor(stage).map(entry=>activeText(entry,now))]];
      }
      if(item.kind==='branches'){
        const stage=item.stage;
        const steps=stage.entries.filter(entry=>!entry.primary)
          .map(({node:n})=>n.label+' · '+label(nodeState(n.id))+
            (number(timing(currentAttempt(record(n.id)),now))?' · '+seconds(timing(currentAttempt(record(n.id)),now)):''));
        const choices=descriptor.edges.filter(edge=>edge.kind==='conditional'&&nodes.get(edge.source)?.stage_id===stage.id)
          .map(edge=>edge.condition_label+' → '+nodes.get(edge.target).label+' · '+label(branchState(edge)));
        return [stage.label+' · Optional branches',[...steps,...choices]];
      }
      const n=item.node,r=record(n.id);
      if(item.kind==='branch'){
        const e=item.edge,s=branchState(e),source=nodes.get(n.source_node),reason=receipt(e).reason||record(source?.id).output_excerpt?.reason_code;
        return [e.condition_label||'Conditional route',[nodes.get(e.source).label+' → '+nodes.get(e.target).label,
          s==='pending'?(settled()?'Decision outcome unavailable':'Waiting for '+(source?.label||n.label)):
          s==='taken'?'Taken'+(receipt(e).count>1?' · '+receipt(e).count+' visits':''):'Not taken · '+(nodes.get(r.target)?.label||r.target),
          reason?'Recorded reason · '+reason:'']];
      }
      const list=calls(n);
      const relevant=item.kind==='work'?slotCalls({kind:item.slotKind},n,list):list;
      const lines=[label(item.element.dataset.state||nodeState(n.id)),n.purpose];
      const assigned=snapshot.assigned_models?.[n.id];
      if(assigned&&item.slotKind!=='rag')lines.push('Assigned model · '+assigned);
      if(n.id==='writer'&&item.slotKind!=='rag'){
        const attribution=writerAttribution(r,relevant.some(op=>op.type==='llm'));
        if(attribution)lines.push(attribution);
        if(r.writer_source)lines.push('Writer source · '+r.writer_source);
        if(r.final_writer_source&&r.final_writer_source!==r.writer_source)lines.push('Final SPL source · '+r.final_writer_source);
      }
      if(n.kind==='decision'){
        lines.push(r.target?'Recorded route · '+(nodes.get(r.target)?.label||r.target):'Waiting for a recorded decision');
        if(r.reason)lines.push(r.reason);
      }
      if(item.slotKind==='rag')lines.push('Retrieval source · Local SPL reference and environment context');
      for(const [index,op] of relevant.entries()){
        lines.push(callDetails(op,now));
        if(op.type==='llm'){
          const earlier=relevant.slice(0,index).filter(call=>call.type==='llm'&&call.role===op.role).at(-1);
          if(earlier?.status==='failed'&&modelOf(earlier)&&modelOf(op)&&modelOf(earlier)!==modelOf(op)){
            lines.push('Fallback after failed call · '+modelOf(earlier));
          }
        }
        if(op.type==='rag'){
          lines.push('Requested · Context for '+(roleName(op.role)||n.label));
          if(op.status==='completed'){
            const sections=(op.sections||[]).map(key=>references[key]||key);
            lines.push('Returned · '+(sections.join(', ')||(op.characters===0?'Empty packet':'Reference details unavailable'))+
              (op.characters>0?' · '+op.characters+' characters':''));
          }
        }
      }
      if(item.slotKind==='rag'&&!relevant.length)lines.push('No recorded retrieval');
      if(item.slotKind!=='rag'){
        for(const a of r.attempts||[]){
          if(a.attempt_number||n.graph_node)lines.push((a.attempt_number?'Node attempt '+a.attempt_number:'Node visit')+
            ' · '+label(a.status)+' · '+seconds(timing(a,now)));
        }
        const f=r.output_excerpt||{};
        if(typeof f.regex_needed==='boolean')lines.push(f.regex_needed?'Result · Regex slots remain':'Result · No regex slots remain');
        if(typeof f.validation_ok==='boolean')lines.push(f.validation_ok?'Result · Validation passed':'Result · Validation failed');
        if(typeof f.supported==='boolean')lines.push(f.supported?'Result · Supported':'Result · Unsupported');
        const binding=descriptor.edges.find(e=>e.source===n.id&&e.kind==='router_binding');
        const destination=binding?record(binding.target).target:r.target||descriptor.edges.find(e=>e.source===n.id&&receipt(e).observed)?.target;
        if(destination)lines.push('Route · '+(nodes.get(destination)?.label||destination));
        if(f.reason_code||r.error_type||r.reason)lines.push(f.reason_code||r.error_type||r.reason);
        if(n.id==='writer'&&relevant.some(op=>op.type==='llm')&&snapshot.spl_preview)lines.push('Run SPL · '+snapshot.spl_preview);
      }
      return [item.slotKind==='rag'?'Retrieve context · '+n.label:n.label,lines];
    }
    function positionCard(){
      if(card.hidden||!cardTarget)return;
      let anchor=cardTarget.element.getBoundingClientRect();
      if(cardTarget.point){
        const r=canvas.getBoundingClientRect(),left=r.left+cardTarget.point.x*r.width,top=r.top+cardTarget.point.y*r.height;
        anchor={left,top,bottom:top,width:0};
      }
      const visual=window.visualViewport;
      const vx=visual?.offsetLeft||0,vy=visual?.offsetTop||0,right=vx+(visual?.width||innerWidth),bottom=vy+(visual?.height||innerHeight);
      const rect=card.getBoundingClientRect(),origin=dialog?.getBoundingClientRect();
      const x=Math.max(vx+7,Math.min(anchor.left+(anchor.width-rect.width)/2,right-rect.width-7));
      const above=anchor.top-rect.height-7,below=anchor.bottom+7;
      const y=Math.max(vy+7,Math.min(below+rect.height<=bottom-7?below:above,bottom-rect.height-7));
      card.style.left=(x-(origin?.left||0)-(dialog?.clientLeft||0))+'px';
      card.style.top=(y-(origin?.top||0)-(dialog?.clientTop||0))+'px';
    }
    function renderCard(now=performance.now()){
      const item=pinned||hovered||focused;
      const visible=shown&&full.hidden&&item&&item!==dismissed&&item.element.getClientRects().length;
      if(cardTarget&&(!visible||cardTarget!==item))cardTarget.element.removeAttribute('aria-describedby');
      cardTarget=visible?item:null;card.hidden=!visible;if(!visible)return;
      item.element.setAttribute('aria-describedby',card.id);
      card.dataset.pinned=String(!!pinned);card.setAttribute('role',pinned?'region':'tooltip');
      card.setAttribute('aria-label',pinned?'Pinned route details':'Route details');
      text(pinStatus,pinned?'Pinned':'');close.hidden=!pinned;evidence.hidden=!pinned||!item.node&&item.kind!=='branches';
      text(evidence,item.kind==='branches'?'Open all paths':'Open node evidence');
      const [heading,values]=details(item,now);text(cardTitle,heading);
      const lines=values.filter(Boolean);
      // Timers only update the paragraph text, retaining pinned card scroll and focus.
      for(let i=0;i<lines.length;i++){
        if(!cardBody.children[i])cardBody.append(el('p'));
        text(cardBody.children[i],lines[i]);
      }
      while(cardBody.children.length>lines.length)cardBody.lastElementChild.remove();
      positionCard();
    }

    function draw(){
      frame=0;if(!shown||!full.hidden||!canvas.offsetWidth)return;
      const origin=canvas.getBoundingClientRect(),scale=origin.width/canvas.offsetWidth;
      const bounds=element=>{
        if(!element.getClientRects().length)return null;
        const r=element.getBoundingClientRect();
        const left=(r.left-origin.left)/scale,right=(r.right-origin.left)/scale;
        const top=(r.top-origin.top)/scale,bottom=(r.bottom-origin.top)/scale;
        return {left,right,top,bottom,x:(left+right)/2,y:(top+bottom)/2};
      };
      wires.setAttribute('viewBox','0 0 '+canvas.offsetWidth+' '+canvas.offsetHeight);
      function connect(from,to,path,arrow){
        const a=bounds(from),b=bounds(to);
        let line='',tip='';
        if(a&&b&&Math.abs(a.y-b.y)<2&&b.left-a.right>=4&&b.left-a.right<18){
          const end=b.left-1;
          line='M '+a.right+' '+a.y+' H '+end;
          tip='M '+(end-4)+' '+(b.y-3)+' L '+end+' '+b.y+' '+(end-4)+' '+(b.y+3);
        }else if(a&&b&&b.top-a.bottom>=4&&b.top-a.bottom<18){
          const end=b.top-1,turn=(a.bottom+end)/2;
          line='M '+a.x+' '+a.bottom+' V '+turn+' H '+b.x+' V '+end;
          tip='M '+(b.x-3)+' '+(end-4)+' L '+b.x+' '+end+' '+(b.x+3)+' '+(end-4);
        }
        path.setAttribute('d',line);arrow.setAttribute('d',tip);
        return line;
      }
      for(const {path,arrow,entry} of retrievalEdges){
        const source=entry.slots[0].element;
        connect(source,entry.main,path,arrow);
        path.dataset.state=arrow.dataset.state=source.dataset.state==='completed'?'taken':'pending';
      }
      for(const {edge,path,arrow,hit} of edges){
        const from=nodesById.get(edge.source),to=nodesById.get(edge.target);
        const line=connect(from.main,to.slots.find(slot=>!slot.element.hidden)?.element||to.main,path,arrow);
        if(hit){
          hit.setAttribute('d',line);
          hit.setAttribute('tabindex',line?'0':'-1');
          hit.setAttribute('aria-hidden',line?'false':'true');
        }
      }
      positionCard();
    }
    function schedule(){
      if(shown&&full.hidden&&!frame)frame=requestAnimationFrame(draw);
    }
    function resizeCanvas(){schedule();}
    function reveal(element){
      element.scrollIntoView({block:'nearest',inline:'nearest'});
    }
    function setZoom(value){
      zoom=Math.max(0.05,Math.min(2,value));canvas.style.zoom=String(zoom);
      text(percentage,Math.round(zoom*100)+'%');schedule();
    }
    function selectView(all){
      routes.dataset.view=all?'all':'run';
      full.hidden=!all;scroller.hidden=all;
      for(const e of [follow,fit,zoomOut,zoomIn,percentage])e.hidden=all;
      runView.setAttribute('aria-pressed',String(!all));allView.setAttribute('aria-pressed',String(all));
      if(all)legacy ||= window.LegionPlaybook.mount(full,{descriptor,externalViews:true});
      legacy?.setOpen(shown&&all);resizeCanvas();render();renderCard();manageClock();
    }
    follow.addEventListener('click',()=>{following=!following;followed='';follow.setAttribute('aria-pressed',String(following));render();});
    zoomOut.addEventListener('click',()=>setZoom(zoom/1.2));zoomIn.addEventListener('click',()=>setZoom(zoom*1.2));
    fit.addEventListener('click',()=>{
      setZoom(Math.min(1,scroller.clientWidth/canvas.offsetWidth,scroller.clientHeight/canvas.offsetHeight));
      scroller.scrollTo(0,0);
    });
    runView.addEventListener('click',()=>selectView(false));allView.addEventListener('click',()=>selectView(true));
    close.addEventListener('click',()=>dismiss(true));
    evidence.addEventListener('click',()=>{
      const item=pinned;if(!item)return;
      dismiss(true);selectView(true);
      if(item.node)legacy.select(item.node.id);
      full.querySelector('summary')?.focus({preventScroll:true});
    });
    function key(event){
      if(event.key==='Tab'&&!event.shiftKey&&pinned?.element===event.target){
        event.preventDefault();close.focus({preventScroll:true});
      }
      if(event.key==='Escape'&&cardTarget){event.preventDefault();event.stopPropagation();dismiss(true);}
    }
    document.addEventListener('keydown',key,true);
    window.addEventListener('scroll',positionCard,{capture:true,passive:true});
    window.visualViewport?.addEventListener('resize',positionCard);window.visualViewport?.addEventListener('scroll',positionCard);
    const resize=new ResizeObserver(resizeCanvas);resize.observe(scroller);
    function manageClock(){
      const enabled=shown&&full.hidden&&snapshot.run?.status==='running';
      if(enabled&&!ticker)ticker=setInterval(()=>{if(!document.hidden)render();},150);
      else if(!enabled&&ticker){clearInterval(ticker);ticker=0;}
    }
    function setOpen(value){
      if(shown===!!value&&routes.hidden===!value)return;
      shown=!!value;routes.hidden=!shown;legacy?.setOpen(shown&&!full.hidden);
      if(!shown)hovered=focused=null;
      resizeCanvas();render();renderCard();manageClock();
    }
    selectView(false);setOpen(open);
    return {setOpen,inspect(){
      if(!full.hidden)return legacy.inspect();
      return {mode:'run',definedNodes:nodes.size,observedNodes:Object.keys(snapshot.nodes||{}).filter(id=>record(id).observed),
        following,zoom,pinned:pinned?.node?.id||pinned?.stage?.id||''};
    },destroy(){
      clearInterval(ticker);if(frame)cancelAnimationFrame(frame);
      resize.disconnect();document.removeEventListener('keydown',key,true);
      window.removeEventListener('scroll',positionCard,true);
      window.visualViewport?.removeEventListener('resize',positionCard);window.visualViewport?.removeEventListener('scroll',positionCard);
      legacy?.destroy();card.remove();routes.remove();
    },update(value){
      const key=value.view_key||value.run?.id||value.run?.request_id||'';
      snapshot=value;
      if(key!==runKey){
        runKey=key;following=false;followed='';follow.setAttribute('aria-pressed','false');
        pinned?.element.removeAttribute('aria-pressed');hovered=focused=pinned=dismissed=null;
        legacy?.destroy();legacy=null;selectView(false);setZoom(1);scroller.scrollTo(0,0);
      }
      render();manageClock();
    }};
  }
  window.LegionPlaybookRoute=Object.freeze({mount,journeyModel});
})();
