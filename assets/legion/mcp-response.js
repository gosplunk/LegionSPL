/* Presentation only. Per-turn evidence never starts queries or creates backend actions. */
(function () {
  'use strict';
  const records = new WeakMap();
  let active, history, thread, empty;
  let workStarted = 0, workTimer = null, workActive = false;
  const workStages = new Map(), seenStages = [];
  const PREVIEW = 5, PAGE = 25;
  const MULTIVALUE_PREVIEW = 8;
  function node(card, id) {
    return card.querySelector(`[id="${id}"], [data-mcp-id="${id}"]`);
  }
  function button(text, action) {
    const b = document.createElement('button'); b.type = 'button'; b.className = 'mcp-tool-btn';
    b.textContent = text; b.dataset.responseAction = action; return b;
  }
  // Answer Markdown is untrusted. Build only these DOM elements; never parse
  // model output as HTML. Unsupported HTML/images remain literal text.
  function safeHref(value) {
    const href = String(value || '').trim();
    if (!href || /[\u0000-\u0020\u007f\\]/.test(href) || href.startsWith('//')) return null;
    if (!/^(https?:\/\/|\/(?!\/)|#|\.\.?\/)/i.test(href)) return null;
    try {
      const url = new URL(href, location.href);
      return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password ? url : null;
    } catch (_) { return null; }
  }
  function inlineMarkdown(parent, source, depth = 0) {
    if (depth > 12) { parent.append(document.createTextNode(source)); return; }
    const tokens = /\\([\\`*_[\]{}()#+.!>-])|(?<!`)(`+)(?!`)([\s\S]*?)(?<!`)\2(?!`)|(!?\[([^\[\]\n]+)\]\(([^\s)]+)(?:\s+"[^"\n]*")?\))|(\*\*|__)(?=\S)([\s\S]*?\S)\7|(\*|_)(?=\S)([^\n]*?\S)\9/g;
    let offset = 0, match;
    while ((match = tokens.exec(source))) {
      parent.append(document.createTextNode(source.slice(offset, match.index)));
      if (match[1]) parent.append(document.createTextNode(match[1]));
      else if (match[2]) { const code = document.createElement('code'); code.textContent = match[3].replace(/\n/g, ' '); parent.append(code); }
      else if (match[4]) {
        const url = match[4].startsWith('!') ? null : safeHref(match[6]);
        if (url) {
          const a = document.createElement('a'); a.href = url.href;
          if (url.origin !== location.origin) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
          inlineMarkdown(a, match[5], depth + 1); parent.append(a);
        } else parent.append(document.createTextNode(match[0]));
      } else {
        const delimiter = match[7] || match[9];
        const intrawordUnderscore = delimiter.startsWith('_') && (/[\p{L}\p{N}\p{M}_]/u.test(source[match.index - 1] || '') || /[\p{L}\p{N}\p{M}_]/u.test(source[tokens.lastIndex] || ''));
        if (intrawordUnderscore) parent.append(document.createTextNode(match[0]));
        else { const el = document.createElement(match[7] ? 'strong' : 'em'); inlineMarkdown(el, match[8] || match[10], depth + 1); parent.append(el); }
      }
      offset = tokens.lastIndex;
    }
    parent.append(document.createTextNode(source.slice(offset)));
  }
  function renderMarkdown(target, value, depth = 0) {
    if (!target) return;
    if (depth > 12) { target.replaceChildren(document.createTextNode(String(value ?? ''))); return; }
    const lines = String(value ?? '').replace(/\r\n?/g, '\n').split('\n');
    const content = document.createDocumentFragment();
    const listLine = line => /^(\s*)([-+*]|\d+[.)])\s+(.+)$/.exec(line);
    const blockStart = line => /^\s*(`{3,}|~{3,})|^#{1,6}\s|^>\s?|^\s*$/.test(line) || listLine(line);
    let i = 0;
    while (i < lines.length) {
      if (!lines[i].trim()) { i++; continue; }
      const fence = /^\s*(`{3,}|~{3,})([^\n]*)$/.exec(lines[i]);
      if (fence) {
        const codeLines = []; i++;
        while (i < lines.length && !new RegExp('^\\s*' + fence[1][0] + '{' + fence[1].length + ',}\\s*$').test(lines[i])) codeLines.push(lines[i++]);
        if (i < lines.length) i++;
        const pre = document.createElement('pre'), code = document.createElement('code'); code.textContent = codeLines.join('\n'); pre.append(code); content.append(pre); continue;
      }
      const heading = /^(#{1,6})\s+(.+)$/.exec(lines[i]);
      if (heading) { const h = document.createElement('h' + heading[1].length); inlineMarkdown(h, heading[2]); content.append(h); i++; continue; }
      if (/^>\s?/.test(lines[i])) {
        const quote = document.createElement('blockquote'); const parts = [];
        while (i < lines.length && /^>\s?/.test(lines[i])) parts.push(lines[i++].replace(/^>\s?/, ''));
        renderMarkdown(quote, parts.join('\n'), depth + 1); content.append(quote); continue;
      }
      if (listLine(lines[i])) {
        const stack = [];
        while (i < lines.length) {
          const item = listLine(lines[i]); if (!item) break;
          const indent = item[1].length, ordered = /^\d/.test(item[2]);
          while (stack.length && (indent < stack.at(-1).indent || (indent === stack.at(-1).indent && ordered !== stack.at(-1).ordered))) stack.pop();
          if (!stack.length || indent > stack.at(-1).indent) {
            const list = document.createElement(ordered ? 'ol' : 'ul');
            if (ordered) list.start = Number.parseInt(item[2], 10);
            (stack.length ? stack.at(-1).last : content).append(list); stack.push({list, indent, ordered, last:null});
          }
          const li = document.createElement('li'); inlineMarkdown(li, item[3]); stack.at(-1).list.append(li); stack.at(-1).last = li; i++;
          while (i < lines.length && lines[i].trim() && !listLine(lines[i]) && /^\s+/.test(lines[i]) && !/^\s*(`{3,}|~{3,})/.test(lines[i])) {
            li.append(document.createTextNode(' ')); inlineMarkdown(li, lines[i++].trim());
          }
        }
        continue;
      }
      const p = document.createElement('p'), parts = [lines[i++]];
      while (i < lines.length && !blockStart(lines[i])) parts.push(lines[i++]);
      inlineMarkdown(p, parts.join('\n')); content.append(p);
    }
    target.replaceChildren(content);
  }
  const stageLabels = {
    ingest_question:'Understanding the question', guardrail:'Checking the request', planner:'Planning the investigation', query_planner:'Planning the investigation', plan:'Planning the investigation',
    spl_writer:'Build SPL', query_writer:'Build SPL', writer:'Build SPL', security_review:'Reviewing the search', reviewer:'Reviewing the search', peer_review:'Reviewing the search', peer_review_1:'Reviewing the search', peer_review_2:'Reviewing the search',
    validation:'Validating the search', validate_final_plan:'Validating the search', run_tool:'Retrieving evidence', execution:'Retrieving evidence', summarize:'Summarizing the evidence', summary:'Summarizing the evidence', finalize:'Finalizing the response', package_response:'Preparing the response'
  };
  function tickWork() {
    if (!workActive || document.hidden) return;
    const seconds = Math.max(0, Math.floor((performance.now() - workStarted) / 1000));
    node(active,'mcp-elapsed').textContent = `${seconds < 60 ? seconds + 's' : Math.floor(seconds / 60) + 'm ' + seconds % 60 + 's'} elapsed`;
  }
  function scheduleWorkClock() {
    if (workTimer) clearInterval(workTimer); workTimer = null;
    if (workActive && !document.hidden) { tickWork(); workTimer = setInterval(tickWork, 1000); }
  }
  function startWork() {
    workStages.clear(); seenStages.length = 0; workStarted = performance.now(); workActive = true;
    node(active,'mcp-current-activity').hidden = false;
    node(active,'mcp-current-stage').textContent = 'Waiting for an update';
    node(active,'mcp-stage-history').replaceChildren(); node(active,'mcp-stage-history').hidden = true;
    node(active,'mcp-stage-trace').replaceChildren();
    node(active,'mcp-request-elapsed').textContent = '';
    node(active,'mcp-summary-copy').replaceChildren();
    const cancel = node(active,'mcp-cancel-run'); cancel.disabled = false; cancel.removeAttribute('aria-busy'); cancel.textContent = 'Cancel run';
    scheduleWorkClock();
  }
  function workStage(event = {}) {
    if (!workActive) return;
    const key = String(event.node || event.stage || '').trim();
    const label = Object.hasOwn(stageLabels,key) ? stageLabels[key] : String(event.title || event.label || '').trim();
    if (!key || !label) return;
    const trace = document.createElement('li'); trace.textContent = `${label} · ${event.skipped || event.status === 'skipped' ? 'skipped' : event.phase || event.status || 'update'}`;
    const traceList = node(active,'mcp-stage-trace'); traceList.append(trace); if (traceList.children.length > 64) traceList.firstElementChild.remove();
    const skipped = event.skipped || event.status === 'skipped';
    const complete = event.phase === 'complete' || ['complete','completed'].includes(event.status);
    if (complete || skipped) workStages.delete(key);
    else {
      // The stream may enter the next node before completing the previous one.
      // Move updated entries to the end; an older completion cannot replace it.
      workStages.delete(key); workStages.set(key,label);
      if (seenStages.at(-1) !== label) { seenStages.push(label); if (seenStages.length > 64) seenStages.shift(); }
    }
    const currentLabel = [...workStages.values()].at(-1);
    node(active,'mcp-current-stage').textContent = currentLabel || 'Waiting for the next update';
    const list = node(active,'mcp-stage-history'); list.replaceChildren(); list.hidden = !seenStages.length;
    seenStages.slice(-4).forEach((name,index,shown) => { const li = document.createElement('li'); li.textContent = name; if (index === shown.lastIndexOf(currentLabel)) li.setAttribute('aria-current','step'); list.append(li); });
  }
  function endWork() {
    if (!active || !workActive) return;
    tickWork(); workActive = false; if (workTimer) clearInterval(workTimer); workTimer = null;
    node(active,'mcp-request-elapsed').textContent = `Client elapsed time: ${((performance.now() - workStarted) / 1000).toFixed(1)}s`;
    node(active,'mcp-current-activity').hidden = true;
  }
  function query(data) {
    if (!data || typeof data !== 'object') return '';
    const result = data.result || {};
    if (data.candidate_display_allowed === false || result.candidate_display_allowed === false || (data.semantic_disposition || result.semantic_disposition)?.candidate_display_allowed === false) return '';
    if (reproduction(data)?.status === 'source_branches_available') return '';
    const executed = executedQueryArgs(data);
    if (executed) return executed.query;
    if (reproduction(data)?.status === 'unavailable') {
      const recorded = data.query_args?.query || result.query_args?.query;
      if (typeof recorded === 'string' && recorded.trim()) return recorded.trim();
    }
    const candidates = [data.generated_spl, result.generated_spl, data.query_args?.query, result.query_args?.query];
    const details = Array.isArray(data.selected_spl_details) ? data.selected_spl_details : Array.isArray(result.selected_spl_details) ? result.selected_spl_details : [];
    for (const detail of details.slice().reverse()) candidates.push(detail?.query);
    candidates.push(data.evidence?.query_or_args?.query, result.evidence?.query_or_args?.query,
      data.final_adjudication?.selected_args?.query, result.final_adjudication?.selected_args?.query,
      data.query_writer_output?.tool_args?.query, result.query_writer_output?.tool_args?.query,
      data.writer_output?.tool_args?.query, result.writer_output?.tool_args?.query);
    return candidates.find(value => typeof value === 'string' && value.trim())?.trim() || '';
  }

  function displaySpl(value) {
    if (typeof value !== 'string') return '';
    const leading = /^(\s*)search[ \t\r\n]+([\s\S]*)$/i.exec(value);
    if (!leading) return value;
    const expression = leading[2];
    // Remove only the optional initial command. A field named search, an empty
    // search stage, or a second bare search token must retain its original form.
    // Quotes, subsearches and every later pipeline byte stay untouched.
    if (!expression.trim() || /^(?:[|=!<>]|IN\s*\(|search(?:\s|$))/i.test(expression)) return value;
    return leading[1] + expression;
  }
  function sourceQueries(data) {
    if (!data || typeof data !== 'object') return [];
    const result=data.result||{},receipt=reproduction(data),status=data.execution_status||result.execution_status;
    if(receipt?.status!=='source_branches_available'||!['complete','incomplete'].includes(status)
      ||(data.selected_tool||result.selected_tool)!=='splunk_run_query'
      ||data.candidate_display_allowed===false||result.candidate_display_allowed===false
      ||(data.semantic_disposition||result.semantic_disposition)?.candidate_display_allowed===false)return [];
    const rows=receipt.source_queries;
    if(!Array.isArray(rows)||!rows.length||rows.length>4||rows.some(row=>!row||typeof row!=='object'||!['complete','incomplete','failed'].includes(row.status)
      ||typeof row.dataset?.index!=='string'||typeof row.dataset?.sourcetype!=='string'
      ||typeof row.query_args?.query!=='string'||!row.query_args.query.trim()
      ||!absoluteBound(row.query_args.earliest_time)||!absoluteBound(row.query_args.latest_time)))return [];
    return rows.some(row=>['complete','incomplete'].includes(row.status))?rows:[];
  }
  function displayQuery(data) {
    const branches=sourceQueries(data);
    if(branches.length)return branches.map(row=>'Source: '+row.dataset.index+' / '+row.dataset.sourcetype
      +'\nStatus: '+row.status+'\nAbsolute UTC bounds: '+row.query_args.earliest_time+' → '+row.query_args.latest_time
      +'\n'+row.query_args.query).join('\n\n');
    const recorded = query(data);
    return data && typeof data === 'object' && execution(data).executed ? displaySpl(recorded) : recorded;
  }

  function execution(data) {
    const result = data.result || {};
    const status = String(data.execution_status || result.execution_status || '').toLowerCase();
    const disposition = data.semantic_disposition || result.semantic_disposition || {};
    const outcome = data.outcome || {};
    const statuses = [outcome.code, disposition.status, disposition.disposition, disposition.guardrail_disposition, data.guardrail_disposition, result.guardrail_disposition].filter(value => typeof value === 'string').map(value => value.toLowerCase());
    const has = word => statuses.some(value => value.includes(word));
    const selected = String(data.selected_tool || result.selected_tool || '');
    if(sourceQueries(data).length)return {label:'Source search receipts'+(status==='incomplete'?' · partial results':''),executed:true,kind:'source_branches'};
    const search = selected === 'splunk_run_query' && !!query(data);
    const executed = search && ['complete', 'incomplete'].includes(status) && (!reproduction(data) || !!executedQueryArgs(data));
    const cancelled = has('cancel') || ['cancelled', 'canceled'].includes(status);
    const failed = status === 'error' || has('error') || has('fail');
    if (executed) {
      const suffix = cancelled ? ' · request cancelled' : failed ? ' · response failed' : status === 'incomplete' || data.results_complete === false ? ' · partial results' : '';
      return {label:'Executed SPL' + suffix, executed:true, kind:cancelled?'cancelled':failed?'failed':'executed'};
    }
    if (search && reproduction(data)?.status === 'unavailable' && ['complete','incomplete'].includes(status)) {
      return {label:'Recorded SPL · execution unverified', executed:false, kind:'unverified'};
    }
    if (cancelled) return { label: 'Cancelled · execution not confirmed', executed: false, kind: 'cancelled' };
    if (failed) return { label: query(data) ? 'Search failed · execution not confirmed' : 'Request failed · no execution confirmed', executed: false, kind: 'failed' };
    if (data.semantic_clarification?.needed || disposition.clarification_needed || has('clarification')) return { label: 'Clarification required · not executed', executed: false, kind: 'clarification' };
    if (has('approval')) return { label: 'Approval required · not executed', executed: false, kind: 'approval' };
    if (has('block') || has('refusal')) return { label: 'Blocked · not executed', executed: false, kind: 'blocked' };
    const rejected = has('reject') || statuses.includes('semantic_contradiction') || data.candidate_repair_needed === true || ((data.candidate_warning_reasons || []).length > 0 && data.candidate_execution_allowed === false);
    if (status === 'not_executed' && rejected) return { label: 'Rejected SPL · not executed', executed: false, kind: 'rejected' };
    if (selected && selected !== 'splunk_run_query' && status === 'complete') return { label: 'Metadata retrieval completed', executed: false, kind: 'metadata' };
    return { label: query(data) ? 'Proposed SPL · not executed' : 'No search execution recorded', executed: false, kind: 'proposed' };
  }
  function splLabel(state) { return state.label.includes('SPL') ? state.label : `SPL · ${state.label}`; }
  function splunkBase(value) {
    const raw = typeof value === 'string' ? value.trim() : '';
    if (!raw || !/^https?:\/\//i.test(raw) || /[\u0000-\u0020\u007f\\?#]/.test(raw)) return null;
    try {
      const url = new URL(raw);
      const path = decodeURIComponent(url.pathname);
      // This is a configured Splunk Web search page, never a management/MCP
      // endpoint or a URL carrying a login, token or other credential.
      if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password || url.port === '8089' || url.search || url.hash) return null;
      if (/[%\u0000-\u0020\u007f\\?#]/.test(path) || /\/(?:services(?:NS)?|mcp)(?:\/|$)/i.test(path)) return null;
      const searchContext = /\/[a-z]{2}(?:-[a-z]{2})?\/app\/[a-z0-9_.-]+\/search\/?$/i.exec(path);
      if (!searchContext || /\/(?:tokens?|access_token|api_key|authorization|bearer|session_key|password|credentials?)(?:\/|$)/i.test(path.slice(0, searchContext.index))) return null;
      return url;
    } catch (_) { return null; }
  }
  function boundScalar(value) { return typeof value === 'string' ? value.trim() : typeof value === 'number' && Number.isFinite(value) ? String(value) : ''; }
  function absoluteBound(value) { return /^(?:-?\d+(?:\.\d+)?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))$/.test(boundScalar(value)); }
  function reproduction(data) { return data?.execution_reproduction ?? data?.result?.execution_reproduction ?? null; }
  function executedQueryArgs(data) {
    if (!data || typeof data !== 'object') return null;
    const result = data.result || {}, status = String(data.execution_status || result.execution_status || '').toLowerCase();
    if (String(data.selected_tool || result.selected_tool || '') !== 'splunk_run_query' || !['complete','incomplete'].includes(status)) return null;
    const receipt = reproduction(data);
    if (receipt && receipt.status !== 'available') return null;
    for (const args of [data.executed_query_args, result.executed_query_args]) {
      if (typeof args?.query === 'string' && args.query.trim() && absoluteBound(args.earliest_time) && absoluteBound(args.latest_time))
        return {query:args.query, earliest_time:boundScalar(args.earliest_time), latest_time:boundScalar(args.latest_time)};
    }
    return null;
  }
  function hasRelativeInlineTime(spl) {
    // Inspect selectors only; quoted log values are inert and never rewritten.
    const tokens = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:earliest|latest)\s*=\s*(?<bound>"[^"\n]*"|'[^'\n]*'|[^\s|\]]+)/gi;
    for (const token of spl.matchAll(tokens)) if (token.groups?.bound && !absoluteBound(token.groups.bound.replace(/^["']|["']$/g,''))) return true;
    return false;
  }
  function splunkBounds(data) {
    if (!data || typeof data !== 'object') return null;
    const receipt = reproduction(data), executed = executedQueryArgs(data);
    if (receipt && receipt.status !== 'available') return null;
    if (executed) return {earliest:executed.earliest_time, latest:executed.latest_time, source:'executed_query_args'};
    if (receipt) return null; // A declared receipt never falls back to intent.
    const recorded = query(data), sources = [data, data.result || {}], pairs = [];
    const scalar = value => typeof value === 'string' ? value.trim() : typeof value === 'number' && Number.isFinite(value) ? String(value) : '';
    function add(args, source, associatedQuery) {
      if (!args || typeof args !== 'object') return;
      const associated = typeof associatedQuery === 'string' ? associatedQuery.trim() : typeof args.query === 'string' ? args.query.trim() : '';
      if (associated && associated !== recorded) return;
      const earliest = scalar(args.earliest_time), latest = scalar(args.latest_time);
      if (!earliest || !latest || /[\u0000-\u001f\u007f]/.test(earliest + latest)) return;
      pairs.push({earliest, latest, source});
    }
    sources.forEach((value, index) => add(value.query_args, index ? 'result.query_args' : 'query_args'));
    sources.forEach((value, index) => add(value.final_adjudication?.selected_args, index ? 'result.final_adjudication.selected_args' : 'final_adjudication.selected_args'));
    sources.forEach((value, index) => {
      const evidence = value.evidence || {}, prefix = index ? 'result.evidence' : 'evidence';
      add(evidence.time_window, `${prefix}.time_window`, evidence.query_or_args?.query);
      add(evidence.query_or_args, `${prefix}.query_or_args`);
    });
    // Prefer a recorded absolute pair when available. Do not resolve relative
    // literals using the browser clock or borrow bounds from interpretation or
    // another query. Keep each pair together and never invent a default window.
    return pairs.find(pair => absoluteBound(pair.earliest) && absoluteBound(pair.latest)) || null;
  }
  function splunkSearchHref(base, spl, bounds) {
    const url = new URL(base.href);
    const params = {q:spl, 'display.page.search.mode':'smart', 'dispatch.sample_ratio':'1', workload_pool:'', earliest:bounds.earliest, latest:bounds.latest, 'display.page.search.tab':'statistics', 'display.general.type':'statistics'};
    for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value);
    return url.href;
  }
  function splunkLink(data) {
    const receipt = reproduction(data);
    if (receipt && receipt.status !== 'available') return {href:'', available:false, reason:typeof receipt.reason === 'string' && receipt.reason.trim() ? receipt.reason.trim().slice(0,600) : 'The original executed search cannot be reproduced from this saved result. Open in Splunk is unavailable.'};
    if (!data || typeof data !== 'object' || !execution(data).executed) return {href:'', available:false, reason:'Open in Splunk is available after a confirmed search execution.'};
    const configured = data.splunk_search_url_base ?? data.result?.splunk_search_url_base;
    if (typeof configured !== 'string' || !configured.trim()) return {href:'', available:false, reason:'Splunk Web URL is not configured. Set SPLUNK_WEB_URL to enable Open in Splunk.'};
    const base = splunkBase(configured);
    if (!base) return {href:'', available:false, reason:'The configured Splunk Web URL is unsafe or is not a Splunk search page. Update SPLUNK_WEB_URL before opening this search.'};
    const bounds = splunkBounds(data);
    if (!bounds || hasRelativeInlineTime(query(data))) return {href:'', available:false, reason:'The original absolute search time bounds are unavailable or the SPL still contains unresolved time selectors. Open in Splunk cannot reproduce this response without shifting its window.'};
    return {href:splunkSearchHref(base, query(data), bounds), available:true, reason:''};
  }
  // A Findings pivot is a proposed search. Preserve the recorded filters and
  // original window, including separate receipts for independently run sources.
  function findingLink(data, recordIds) {
    const exact = splunkLink(data), packet=data?.investigation?.evidence || {};
    const selected=(Array.isArray(packet.records)?packet.records:[]).filter(r=>r?.id&&recordIds.includes(r.id));
    const fallback={...exact, mode:'executed',label:'Open executed search in Splunk'};
    const base=splunkBase(data?.splunk_search_url_base ?? data?.result?.splunk_search_url_base);
    if(!base || !selected.length || packet.query?.executed !== true || data?.candidate_display_allowed===false ||
      data?.semantic_disposition?.candidate_display_allowed===false)return fallback;
    const sources=sourceQueries(data).filter(b=>['complete','incomplete'].includes(b.status) &&
      selected.some(r=>r.fields?.index===b.dataset.index && r.fields?.sourcetype===b.dataset.sourcetype));
    if(reproduction(data)?.status==='source_branches_available'&&!sources.length)return fallback;
    let args=executedQueryArgs(data), combined=false;
    if(sources.length) {
      const [first]=sources;
      const compatible=sources.every(b=>String(b.query_args.earliest_time)===String(first.query_args.earliest_time)
        && String(b.query_args.latest_time)===String(first.query_args.latest_time));
      if(!compatible)return fallback;
      args=first.query_args;
      if(sources.length>1){
        // The branch executor wraps the same validated parent expression in
        // each dataset. Only combine those exact, witnessed source wrappers.
        const clauses=sources.map(b=>'index='+JSON.stringify(b.dataset.index)+' sourcetype='+JSON.stringify(b.dataset.sourcetype));
        const tails=sources.map((b,i)=>{const prefix='search ('+clauses[i]+') AND ';return b.query_args.query.startsWith(prefix)?b.query_args.query.slice(prefix.length):'';});
        if(tails[0] && tails.every(v=>v===tails[0])){
          args={...args,query:'search ('+clauses.map(c=>'('+c+')').join(' OR ')+') AND '+tails[0]};
          combined=true;
        }else args=null;
      }
    }

    const facts=Array.isArray(packet.facts)?packet.facts:[];
    const ranked=['host','computer','user','account','src_ip','dest_ip','src','dest'];
    const entities=facts.filter(f=>f.kind==='entity' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(f.field)
      && ['string','number'].includes(typeof f.value) && !/[\x00-\x1f\x7f*`]/.test(String(f.value))
      && String(f.value).length>0 && String(f.value).length<=256
      && selected.every(r=>f.source_refs?.includes(r.id) && String(r.fields?.[f.field])===String(f.value)));
    const rank=f=>ranked.includes(f.field.toLowerCase())?ranked.indexOf(f.field.toLowerCase()):ranked.length;
    entities.sort((a,b)=>rank(a)-rank(b));
    const entity=entities[0];
    if(!args && entity?.field==='host') {
      // Older cases may have exact evidence scope but no replayable query.
      // Construct an explicitly new event search only from witnessed metadata.
      const safeScope=v=>typeof v==='string'&&/^[A-Za-z0-9_.:\/-]{1,200}$/.test(v);
      const datasets=sources.length?sources.map(b=>b.dataset):Array.isArray(packet.query.scope)?packet.query.scope:packet.query.scope?.datasets;
      const allowed=(Array.isArray(datasets)?datasets:[]).filter(d=>safeScope(d.index)&&safeScope(d.sourcetype)&&
        selected.some(r=>r.fields?.index===d.index&&r.fields?.sourcetype===d.sourcetype));
      const time=sources[0]?.query_args || packet.query.effective_time;
      if(!allowed.length || !absoluteBound(time?.earliest_time) || !absoluteBound(time?.latest_time))return fallback;
      const source=allowed.map(d=>'(index='+JSON.stringify(d.index)+' sourcetype='+JSON.stringify(d.sourcetype)+')').join(' OR ');
      const spl='search ('+source+') host='+JSON.stringify(String(entity.value));
      return {href:splunkSearchHref(base,spl,{earliest:time.earliest_time,latest:time.latest_time}),available:true,mode:'scoped',label:'Explore '+entity.value+' records in Splunk'};
    }
    if(!args || hasRelativeInlineTime(args.query))return fallback;
    const bound={earliest:args.earliest_time,latest:args.latest_time};
    if(!entity && !sources.length)return fallback;
    // Filter the retained output of the recorded search. A returned field
    // may be extracted by a later command and need not exist in the raw index.
    const spl=args.query+(entity?' | where '+entity.field+' = '+JSON.stringify(String(entity.value)):'');
    const mode=entity || combined?'scoped':'executed';
    const isFailedLogonSearch=entity?.field==='host'&&args.query===packet.query.spl
      &&data?.investigation?.finding_context?.kind==='windows_failed_logons'
      &&window.LegionInvestigationView?.resultPresentation(data).authFailure;
    const subject=entity?String(entity.value)+(isFailedLogonSearch?' failed logons':''):'';
    const label=subject?'Explore '+subject+' in Splunk':mode==='scoped'?'Explore finding sources in Splunk':'Open source search in Splunk';
    return {href:splunkSearchHref(base,spl,bound),available:true,mode,label};
  }
  function splunkUrl(data) { return splunkLink(data).href; }
  function updateCardSplunkLink(card, data) {
    if (!card) return;
    const link = node(card, 'mcp-spl-link'), note = node(card, 'mcp-spl-link-note');
    const action = splunkLink(data);
    if (link) {
      link.hidden = !action.available; link.style.display = action.available ? 'inline-flex' : 'none';
      if (action.available) {
        link.href = action.href; link.target = '_blank'; link.rel = 'noopener noreferrer';
        link.title = 'Open the recorded SPL and time window in Splunk. A Splunk login may be required.';
        link.setAttribute('aria-label', 'Open recorded SPL in Splunk');
      } else { link.removeAttribute('href'); link.removeAttribute('title'); }
    }
    if (note) {
      const explain = !!data && typeof data === 'object' && execution(data).executed && !action.available;
      note.hidden = !explain; note.textContent = explain ? action.reason : ''; note.title = explain ? action.reason : '';
    }
  }
  function updateSplunkLink(data) { updateCardSplunkLink(active, data); }
  function escapeCsv(value) {
    const text = typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? '');
    return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
  }
  function exportRows(record) {
    const cols = [...new Set(record.rows.flatMap(row => Object.keys(row || {})))];
    if (!record.rows.length) return;
    const csv = [cols.map(escapeCsv).join(','), ...record.rows.map(row => cols.map(col => escapeCsv(row[col])).join(','))].join('\r\n');
    const url = URL.createObjectURL(new Blob([csv], {type: 'text/csv;charset=utf-8'}));
    const a = document.createElement('a'); a.href = url; a.download = 'splunk-mcp-results.csv'; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function text(value) { return value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value ?? ''); }
  function renderFieldChoices(body, data, line) {
    const receipt = data?.result?.domain_field_grounding || data?.domain_field_grounding;
    if (!receipt || receipt.authority !== 'advisory') return false;
    const decided = ['model_proposed', 'model_abstained'].includes(receipt.status);
    const choices = decided && Array.isArray(receipt.choices) ? receipt.choices.filter(choice =>
      choice?.index && choice.sourcetype && choice.role &&
      (choice.status === 'abstained' || (choice.status === 'proposed' && choice.field))) : [];
    const count = Number.isInteger(receipt.candidate_count) && receipt.candidate_count > 0 ? receipt.candidate_count : 0;
    if (!count && !choices.length) return false;
    line(body, 'h4', 'Why these fields?');
    if (count) line(body, 'p', `Data Domains retrieved ${count} candidate field${count === 1 ? '' : 's'}.`);
    if (receipt.status === 'no_model_choice') line(body, 'p', 'The planner returned no usable field choice.');
    if (receipt.status === 'packet_omitted') line(body, 'p', 'The field catalog was omitted from the planner prompt.');
    if (receipt.status === 'no_model_response') line(body, 'p', 'No usable planner response was recorded.');
    const frequency = data?.result?.event_frequency || data?.event_frequency;
    for (const choice of choices) {
      const source = choice.index + ' / ' + choice.sourcetype;
      const author = receipt.model || 'Planner';
      line(body, 'h5', source + ' · ' + choice.role);
      if (choice.status === 'abstained') {
        line(body, 'p', author + ' left this role unresolved.');
      } else {
        line(body, 'p', author + ' proposed ' + choice.field + (choice.rival ? '. Alternative: ' + choice.rival : '') + '.');
      }
      const sourcesOfMeaning = {
        operator_domain_setting:'This field appears in an operator mapping.',
        operator_field_note:'The catalog includes an operator’s field note.',
        observed_schema:'The field name was observed in this source.',
        vendor_alias_hint:'The catalog supplies a vendor alias hint.',
        native_format_hint:'The catalog supplies a field to test for this event format.'
      };
      if (choice.status === 'proposed' && Object.hasOwn(sourcesOfMeaning, choice.provenance)) {
        line(body, 'p', sourcesOfMeaning[choice.provenance]);
      }
      if (choice.reason) line(body, 'p', 'Planner explanation: ' + choice.reason);
      const average = data?.result?.scalar_average || data?.scalar_average;
      const numericCheck = average?.planner_comparison;
      const numericReceipt = Array.isArray(average?.receipts) && average.receipts.some(r =>
        r.purpose === 'scalar_average_numeric_census' && r.operation_id);
      if (choice.status === 'proposed' && numericReceipt && numericCheck?.reference_field === average.field &&
          average.dataset?.index === choice.index && average.dataset?.sourcetype === choice.sourcetype &&
          average.request?.measure?.replaceAll(' ', '_') === choice.role && numericCheck.field?.field === choice.field &&
          numericCheck.reference_count > 0) {
        if (choice.field === average.field && numericCheck.disposition === 'selected_field_matches_reference') {
          line(body, 'p', 'The numeric check used the same field the planner proposed.');
        } else if (choice.field !== average.field) {
          const leg = numericCheck.field;
          if (Number.isSafeInteger(leg.agreed) && Number.isSafeInteger(leg.comparable) &&
              leg.agreed >= 0 && leg.agreed <= leg.comparable && leg.comparable <= numericCheck.reference_count) {
            line(body, 'p', 'The verified operand was ' + average.field + '. The proposed field matched its value on ' +
                 leg.agreed + ' of ' + numericCheck.reference_count + ' checked measurements.');
          }
        }
      }
      if (choice.status !== 'proposed' || frequency?.requirement?.dimension !== choice.role) continue;
      const sources = Array.isArray(frequency.verified_sources) ? frequency.verified_sources : [];
      for (const src of sources) {
        const check = src?.planner_field_check;
        if (src?.dataset?.index !== choice.index || src.dataset.sourcetype !== choice.sourcetype ||
            check?.proposed_field !== choice.field || (check.rival_field || '') !== (choice.rival || '')) continue;
        if (src.format) line(body, 'p', 'Checked source format: ' + src.format);
        if (check.disposition === 'historical_only') {
          line(body, 'p', 'Splunk found no current events for this check. The field evidence is historical.');
          continue;
        }
        if (!check.operation_id || !['confirmed', 'rival_confirmed', 'mismatch', 'ambiguous'].includes(check.disposition)) continue;
        const total = check.reference_count;
        const validCount = value => Number.isSafeInteger(total) && total >= 0 && Number.isSafeInteger(value) && value >= 0 && value <= total;
        if (check.disposition === 'rival_confirmed' && (!choice.rival || src.field !== choice.rival ||
            !validCount(check.proposed_agreement) || check.proposed_agreement >= total ||
            check.rival_agreement !== total || !validCount(check.rival_distinguishing_count) || check.rival_distinguishing_count < 1)) continue;
        const verdict = {confirmed:'Splunk confirmed the proposal.', mismatch:'Splunk found a mismatch.',
          ambiguous:'The Splunk comparison was inconclusive.',
          rival_confirmed:'The preferred field disagreed with the reference. Splunk verified the alternative ' + choice.rival + '.'};
        line(body, 'p', verdict[check.disposition] + ' Receipt ' + check.operation_id);
        if (validCount(check.proposed_agreement)) line(body, 'p', `${choice.field} matched the reference on ${check.proposed_agreement} of ${total} records.`);
        if (choice.rival && validCount(check.rival_agreement)) line(body, 'p', `${choice.rival} matched on ${check.rival_agreement} of ${total} records.`);
        for (const [name, observed] of [[choice.field, check.proposed_observed], [choice.rival, check.rival_observed]]) {
          if (name && validCount(observed) && observed < total) {
            line(body, 'p', `${name} had a comparable value on ${observed} of ${total} records.`);
          }
        }
        if (choice.rival) {
          const differences = check.disposition === 'rival_confirmed' ? check.rival_distinguishing_count : check.distinguishing_count;
          if (validCount(differences)) line(body, 'p', `Records distinguishing these fields: ${differences}.`);
        }
      }
    }
    return true;
  }
  function line(parent, tag, content) {
    const el = document.createElement(tag);
    el.textContent = content; parent.append(el); return el;
  }
  function renderEnvironmentInterpretation(body, data) {
    const decision = data?.result?.environment_interpretation || data?.environment_interpretation;
    if (!decision?.action) return false;
    const verification = data.result?.environment_verification || data.environment_verification || {};
    line(body, 'h4', 'Data Domains and planner decision');
    const candidates = decision.candidates || [];
    if (candidates.length) {
      const list = line(body, 'ul', '');
      for (const candidate of candidates) {
        const dataset = candidate.dataset || candidate;
        const item = line(list, 'li', candidate.label);
        if (decision.action === 'choose_sources' && decision.group_role === 'account' &&
            decision.source_ids?.includes(candidate.id) && candidate.bindings?.account) {
          if (candidate.bindings.realm) item.append(' · Mapping groups accounts by realm');
          else if (candidate.bindings.destination) item.append(' · Mapping groups accounts by destination host');
        }
        if (candidate.member_count > 1 || !dataset.index || !dataset.sourcetype) {
          if (candidate.member_count) item.append(' · ' + candidate.member_count + ' mapped sources');
          continue;
        }
        item.append(' · ');
        const link = line(item, 'a', [dataset.index, dataset.sourcetype].join(' / '));
        link.href = '/environment?' + new URLSearchParams({index: dataset.index, sourcetype: dataset.sourcetype, tab: 'mapping'});
      }
    }
    const selected = candidates.filter(c => (decision.source_ids || []).includes(c.id)).map(c => c.label);
    if (decision.model && decision.reason) line(body, 'p', decision.model + ' · ' + decision.reason);
    if (decision.controller_correction) line(body, 'p', 'Controller decision · ' + decision.controller_correction);
    if (decision.fallback_reason) line(body, 'p', 'Controller fallback · ' + decision.fallback_reason);
    if (decision.action === 'verify' && selected.length) line(body, 'p', 'Selected for verification · ' + selected.join(', '));
    for (const source of verification.verified_sources || []) {
      line(body, 'h4', 'Verified ' + [source.dataset.index, source.dataset.sourcetype].join(' / '));
      const group = [source.namespace_field || source.realm_field, source.group_field].filter(Boolean).join(', ');
      line(body, 'p', 'Group by ' + group + ' · Count events with ' + source.outcome_field + ' = ' + source.outcome_value);
      const predicates = (source.context_predicates || []).map(term => term.field + ' = ' + term.value);
      if (predicates.length) line(body, 'p', predicates.join(' AND '));
      const evidence = source.evidence || {};
      if (evidence.operation_id) {
        if (evidence.basis) line(body, 'p', evidence.basis);
        if (Number.isSafeInteger(evidence.bound_records)) line(body, 'p', evidence.bound_records + ' records verified in the investigation window.');
        line(body, 'p', 'Source verification receipt ' + evidence.operation_id);
      }
    }
    if (verification.coverage?.scope) line(body, 'p', verification.coverage.scope);
    for (const limitation of verification.coverage?.limitations || []) line(body, 'p', limitation);
    for (const gap of verification.coverage?.unverified_sources || []) {
      line(body, 'p', 'Coverage gap · ' + [gap.dataset?.index, gap.dataset?.sourcetype].filter(Boolean).join(' / ') + ' · ' + gap.reason);
    }
    if (verification.answer_receipt?.operation_id) line(body, 'p', 'Native answer receipt ' + verification.answer_receipt.operation_id);
    return true;
  }

  function renderSourceChecks(card, data) {
    const section = node(card, 'mcp-source-checks');
    if (!section) return;
    const trace = data?.result?.authentication_sequence || data?.authentication_sequence;
    const body = section.querySelector('.mcp-source-chain');
    body.replaceChildren();
    const average = data?.result?.scalar_average || data?.scalar_average;
    const hasAverage = ['verified', 'verified_empty', 'blocked'].includes(average?.status);
    if (hasAverage) {
      const src = average.dataset || {}, counts = average.counts || {};
      const mapped = average.source_basis === 'configured_mapping';
      line(body, 'h4', mapped ? 'Mapped source verification' : 'Numeric measure verification');
      if (average.status === 'verified_empty' && mapped) {
        for (const source of average.mapped_sources || []) {
          line(body, 'p', source.index + ' / ' + source.sourcetype);
        }
        for (const receipt of average.receipts || []) {
          if (!receipt.operation_id) continue;
          if (receipt.purpose === 'mapped_source_visibility') {
            line(body, 'p', 'Historical events visible with current access · ' + receipt.operation_id);
          } else if (receipt.purpose === 'mapped_source_window_activity') {
            line(body, 'p', 'Activity check in the requested window · ' + receipt.operation_id);
          }
        }
      }
      if (src.index && src.sourcetype) line(body, 'p', src.index + ' / ' + src.sourcetype);
      if (average.family) {
        const family = average.family;
        line(body, 'p', (family.verified || []).length + ' of ' + (family.members || []).length + ' sources verified.');
        for (const member of family.verified || []) {
          line(body, 'h5', member.index + ' / ' + member.sourcetype);
          line(body, 'p', 'Measure field ' + member.field + ' · Unit ' + member.unit +
            (member.class_field ? ' · Reading class field ' + member.class_field : ''));
          if (Number.isSafeInteger(member.counts?.numeric)) {
            line(body, 'p', member.counts.numeric + ' numeric observations in this source before reading-class selection.');
          }
          if (member.operation_id) line(body, 'p', 'Native verification receipt ' + member.operation_id);
        }
        if (family.inventory_scope) line(body, 'p', family.inventory_scope);
        for (const gap of family.gaps || []) {
          line(body, 'p', 'Coverage gap · ' + gap.index + ' / ' + gap.sourcetype + ' · ' + gap.reason);
        }
      }
      if (average.reason && !data?.clarification_prompt) line(body, 'p', average.reason);
      if (average.status === 'blocked' && average.recovery === 'review_field_definition' &&
          src.index && src.sourcetype && average.request?.measure) {
        const link = line(body, 'a', 'Review the field definition for “' + average.request.measure + '”');
        link.href = '/environment?' + new URLSearchParams({index: src.index, sourcetype: src.sourcetype, tab: 'mapping'}) +
          '#' + new URLSearchParams({measure: average.request.measure});
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        if (!section.dataset.measureRecovery) {
          section.open = true;
          section.dataset.measureRecovery = 'shown';
        }
      }
      const census = (average.receipts || []).find(r => r.purpose === 'scalar_average_numeric_census' && r.operation_id);
      if (average.status === 'verified' && average.field && census) {
        const origin = {exact_observed_measure_name: 'matched the analyst’s requested measure name',
          operator_source_alias: 'matched the field definition for this source'};
        if (origin[average.binding_basis]) line(body, 'p', average.field + ' ' + origin[average.binding_basis] + '.');
        if (Number.isSafeInteger(counts.numeric) && Number.isSafeInteger(counts.events) &&
            Number.isSafeInteger(counts.missing) && counts.numeric + counts.missing === counts.events) {
          if (average.aggregation_semantics === 'one_reading_per_event_collapsed_equal_copies' &&
              counts.min_cardinality > 1 && counts.max_cardinality === counts.min_cardinality &&
              counts.duplicate_events === counts.numeric && counts.conflicting_multivalue === 0) {
            line(body, 'p', 'Each populated event had ' + counts.min_cardinality +
                 ' copies of the same numeric value. The mean gives each populated event one reading.');
          }
          line(body, 'p', 'Before the final search, Splunk found ' + counts.numeric + ' readings and ' + counts.missing +
               ' missing values in ' + counts.events + ' events. Receipt ' + census.operation_id);
        }
      }
    }
    const discovery = data?.result?.scalar_family_discovery || data?.scalar_family_discovery;
    if (discovery?.origin) {
      line(body, 'h4', 'How the measurement sources were identified');
      if (discovery.origin === 'verified_mapping_reused') {
        line(body, 'p', 'Reused the source interpretation previously verified for this access scope.');
      } else if (discovery.fresh_model_call) {
        line(body, 'p', (discovery.model || 'Planner') + ' proposed source bindings from sampled field names and values.');
      }
      for (const source of discovery.sources || []) {
        const basis = [source.family_value, source.measure_value, source.unit].filter(Boolean);
        if (source.exclusion_value) basis.push(source.exclusion_value);
        line(body, 'p', [source.index + ' / ' + source.sourcetype, source.status?.replaceAll('_', ' '),
          basis.join(', ')].filter(Boolean).join(' · '));
      }
    }
    const observation = data?.result?.observation_investigation || data?.observation_investigation;
    if (observation?.probes) {
      line(body, 'h4', 'Source and field verification');
      line(body, 'p', observation.source.index + ' / ' + observation.source.sourcetype);
      if (observation.population) line(body, 'p', observation.population);
      for (const [field, meaning] of Object.entries(observation.bindings || {})) {
        line(body, 'p', field + ' — ' + meaning);
      }
      for (const measure of observation.measures || []) {
        if (measure.function === 'count_period') {
          line(body, 'p', measure.alias + ' counts events in the ' + measure.period.replace('_', ' ') + '.');
        }
      }
      for (const calc of observation.calculations || []) {
        if (calc.function === 'difference') line(body, 'p', calc.alias + ' = ' + calc.minuend + ' − ' + calc.subtrahend);
        if (calc.function === 'percent') line(body, 'p', calc.alias + ' = 100 × ' + calc.numerator + ' / ' + calc.denominator);
      }
      const census = observation.census?.[0];
      if (census) {
        line(body, 'p', census.native_population + ' matching original records out of ' + census.scanned +
          ' source records checked. Field discrepancies: ' + census.invalid_roles + '.');
      }
      for (const [action, id] of Object.entries(observation.probes)) {
        line(body, 'p', (action === 'observation_binding_census' ? 'Field verification receipt ' : 'Source sample receipt ') + id);
      }
    }
    const hasDecision = renderEnvironmentInterpretation(body, data);
    const hasFields = renderFieldChoices(body, data, line);
    const rawXml = (data?.result?.event_frequency || data?.event_frequency)?.raw_xml_extractor;
    const hasRawXml = rawXml && ['accepted', 'fallback'].includes(rawXml.status);
    if (hasRawXml) {
      line(body, 'h4', 'Raw XML extraction');
      if (rawXml.status === 'accepted') {
        line(body, 'p', (rawXml.model || 'SPL writer') + ' supplied the extraction command. The controller compiled the ranked count.');
        if (rawXml.command) line(body, 'code', rawXml.command);
      } else {
        line(body, 'p', 'The verified producer parser supplied the extraction. The controller compiled the ranked count.');
        if (rawXml.model) line(body, 'p', 'Writer: ' + rawXml.model + ' · ' + (rawXml.reason || 'no usable proposal'));
      }
    }
    section.hidden = !observation?.probes && !trace && !hasFields && !hasAverage && !hasRawXml && !hasDecision && !discovery?.origin;
    if (!trace) return;
    function title(text) {line(body, 'h4', text);}
    const calls = data.result?.actual_model_calls || data.actual_model_calls || [];
    const planner = calls.find(c => ['planner','planner_fallback'].includes(c.role) && c.dispatched && c.success);
    if (planner) {
      title('Planner decision');
      let host = '';
      try { host = new URL(planner.metrics?.endpoint).hostname; } catch (_) {}
      line(body,'p',[trace.planner?.resolved_tag || planner.model,trace.planner?.host || host].filter(Boolean).join(' · '));
      const selected = (trace.planner?.selected_sources || []).map(s => s.index + ' / ' + s.sourcetype);
      if (selected.length) line(body, 'p', 'Selected for verification: ' + selected.join(', ') + '.');
      if (trace.planner?.reason) line(body, 'p', 'Model rationale: ' + trace.planner.reason);
    }
    if (trace.window?.length === 2 && trace.context_window?.length === 2) {
      const utc = epoch => new Date(Number(epoch) * 1000).toISOString();
      line(body, 'p', 'Success window ' + utc(trace.window[0]) + ' to ' + utc(trace.window[1]) + '. Failure lookback starts ' + utc(trace.context_window[0]) + '.');
    }
    title('Source checks');
    for (const src of trace.verified_sources || []) {
      const ds = src.dataset || {};
      const label = [ds.index, ds.sourcetype].join(' / ');
      const link = line(body, 'a', label + ' · investigation mapping');
      link.href = '/environment?' + new URLSearchParams({index:ds.index,sourcetype:ds.sourcetype,tab:'mapping'});
      link.target='_blank';link.rel='noopener noreferrer';
      line(body,'p',`Account = ${src.account_field} · destination = ${src.destination_field} · failure = ${src.outcome_field}=${src.failure_value} · success = ${src.outcome_field}=${src.success_value}`);
      const conditions=(src.context_predicates || []).map(term => `${term.field}=${term.value}`);
      if (conditions.length) line(body,'p',conditions.join(' AND '));
      const e=src.evidence || {};
      if (e.failure_records != null && e.success_records != null) line(body,'p',`Observed in this window: ${e.failure_records} failures and ${e.success_records} successes.`);
      const op=src.probe_receipt?.operation_id || e.operation_id;
      if (op) line(body,'p','Field verification receipt '+op);
    }
    const gaps=trace.unverified_sources || [];
    if (gaps.length) {
      title('Coverage gaps');
      const list=line(body,'ul','');
      for (const gap of gaps) line(list,'li',[gap.dataset?.index,gap.dataset?.sourcetype].filter(Boolean).join(' / ')+' — '+gap.reason);
    }
    const reviews = calls.filter(c => c.dispatched && c.success && c.metrics?.graph_node === 'security_evidence_review');
    if (reviews.length) {
      title('Security evidence review');
      for (const model of new Set(reviews.map(c => c.model))) {
        const count = reviews.filter(c => c.model === model).length;
        line(body, 'p', model + ' · ' + count + ' completed evidence review call' + (count === 1 ? '' : 's'));
      }
    }
    const args=executedQueryArgs(data);
    if (!args || !trace.answer_operation_id) return;
    title('Native answer');
    line(body,'p','SPL producer: '+trace.generator+' · completed search receipt '+trace.answer_operation_id);
    const base=splunkBase(data.splunk_search_url_base || data.result?.splunk_search_url_base);
    const events=new Map();
    for (const row of data.result_rows || []) {
      if (row.verification_gap) continue;
      const fail=Array.isArray(row.failure_events) ? row.failure_events : String(row.failure_events || '').split(/\r?\n/);
      for (const [outcome,ref] of [...fail.map(ref=>['Failure',ref]),['Success',row.success_event]]) {
        const pieces=String(ref || '').split('|');
        if (pieces.length!==3) continue;
        const [ts,peer,cd]=pieces;
        if (!/^\d{1,12}(\.\d{1,9})?$/.test(ts) || !/^[\w.:-]{1,255}$/.test(peer) || !/^\d+:\d+$/.test(cd)) continue;
        if (![row.index,row.sourcetype].every(value => typeof value==='string' && /^[\w.:-]{1,255}$/.test(value))) continue;
        if (+ts < +args.earliest_time || +ts >= +args.latest_time) continue;
        const text=`${outcome} · ${new Date(Number(ts)*1000).toISOString()} · ${row.account} @ ${row.destination_host} · ${cd}`;
        const search=`search index=${JSON.stringify(row.index)} sourcetype=${JSON.stringify(row.sourcetype)} splunk_server=${JSON.stringify(peer)} | where _cd=${JSON.stringify(cd)} | table _time host source _raw`;
        events.set(search,{text,ts});
      }
    }
    if (events.size) {
      title('Supporting events');
      const list=line(body,'ul','');
      for (const [search,event] of [...events].sort((a,b)=>+a[1].ts - +b[1].ts)) {
        const item=line(list,'li','');
        if (!base) {item.textContent=event.text;continue;}
        const link=line(item,'a',event.text);
        link.href=splunkSearchHref(base,search,{earliest:Math.floor(+event.ts),latest:Math.floor(+event.ts)+1});
        link.target='_blank';link.rel='noopener noreferrer';
      }
    }
  }

  function renderResultCell(cell, value) {
    if (!Array.isArray(value) || !value.length) {
      cell.textContent = text(value);
      return;
    }
    cell.classList.add('mcp-multivalue');
    const list = document.createElement('ul');
    function showValues(expanded) {
      list.replaceChildren();
      for (const entry of expanded ? value : value.slice(0, MULTIVALUE_PREVIEW)) {
        const item = document.createElement('li');
        item.textContent = typeof entry === 'string' ? entry : JSON.stringify(entry);
        list.append(item);
      }
    }
    showValues(false);
    cell.append(list);
    if (value.length <= MULTIVALUE_PREVIEW) return;

    const more = `Show all ${value.length} values`;
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'mcp-tool-btn';
    toggle.textContent = more;
    toggle.setAttribute('aria-expanded', 'false');
    toggle.addEventListener('click', () => {
      const expanded = toggle.getAttribute('aria-expanded') === 'false';
      showValues(expanded);
      toggle.setAttribute('aria-expanded', String(expanded));
      toggle.textContent = expanded ? 'Show fewer' : more;
    });
    cell.append(toggle);
  }

  function renderRows(card) {
    const r = records.get(card); if (!r) return;
    const shell = node(card, 'mcp-results'); if (!shell) return;
    const focused = shell.contains(document.activeElement) ? document.activeElement : null;
    const focusAction = focused?.dataset.responseAction, focusColumn = focused?.dataset.column;
    shell.replaceChildren();
    const available = r.rows.length;
    const count = node(card, 'mcp-results-count'); if (count) count.textContent = String(available);
    const report = document.createElement('p'); report.className = 'mcp-result-caption';
    const total = r.data.total_rows ?? r.data.rows_returned;
    if (!available) {
      report.textContent = r.state.executed || r.state.kind === 'metadata' ? 'No result rows were returned.' : 'No verified result rows are available.';
      shell.append(report); return;
    }
    const columns = [...new Set(r.rows.flatMap(row => Object.keys(row || {})))];
    const numeric = col => {
      const values = r.rows.map(row => row[col]).filter(value => value !== null && value !== undefined && value !== '');
      return values.length > 0 && values.every(value => (typeof value === 'number' && Number.isFinite(value)) || (typeof value === 'string' && /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(value)));
    };
    const numericColumns = new Set(columns.filter(numeric));
    r.numericColumns = numericColumns;
    const limit = r.expanded ? PAGE : PREVIEW;
    const offset = r.expanded ? r.page * PAGE : 0;
    const visible = r.rows.slice(offset, offset + limit);
    report.textContent = `Showing ${offset + 1}–${offset + visible.length} of ${available} returned rows${Number(total) > available ? ` (${total} reported; this response contains a bounded subset)` : ''}${r.data.results_complete === false || r.data.execution_status === 'incomplete' ? ' · Partial results' : ''}.`;
    shell.append(report);
    const scroll = document.createElement('div'); scroll.className = 'mcp-evidence-scroll'; scroll.tabIndex = 0; scroll.setAttribute('aria-label', 'Supporting results; scroll for more columns');
    const table = document.createElement('table'); table.className = 'mcp-results-table';
    const singleMultivalueRow = available === 1 && Object.values(r.rows[0]).some(value => Array.isArray(value) && value.length);
    if (singleMultivalueRow) table.classList.add('mcp-single-multivalue-row');
    const head = table.createTHead().insertRow();
    columns.forEach(col => {
      const th = document.createElement('th'); th.scope = 'col';
      if (numericColumns.has(col)) th.className = 'mcp-numeric';
      if (singleMultivalueRow) {
        th.textContent = col;
        head.append(th);
        return;
      }
      th.setAttribute('aria-sort', r.sort === col ? r.desc ? 'descending' : 'ascending' : 'none');
      const b = button(col + (r.sort === col ? r.desc ? ' ↓' : ' ↑' : ''), 'sort'); b.dataset.column = col; th.append(b); head.append(th);
    });
    const inspect = document.createElement('th'); inspect.scope = 'col'; inspect.className = 'mcp-inspect-column';
    const inspectLabel = document.createElement('span'); inspectLabel.className = 'mcp-sr-only'; inspectLabel.textContent = 'Inspect result'; inspect.append(inspectLabel); head.append(inspect);
    const body = table.createTBody();
    visible.forEach((row, index) => {
      const tr = body.insertRow();
      columns.forEach(col => {
        const td = tr.insertCell();
        td.dataset.column = col;
        if (numericColumns.has(col)) td.className = 'mcp-numeric';
        renderResultCell(td, row[col]);
      });
      const td = tr.insertCell(); td.className = 'mcp-inspect-column';
      const b = button('', 'inspect'); b.classList.add('mcp-inspect-button'); b.dataset.row = String(offset + index);
      b.setAttribute('aria-label', `Inspect result row ${offset + index + 1}`); b.title = `Inspect result row ${offset + index + 1}`;
      b.innerHTML = '<svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="8.5" cy="8.5" r="4.5"/><path d="m12 12 4 4M6.5 8.5h4M8.5 6.5v4"/></svg>';
      td.append(b);
    });
    scroll.append(table); shell.append(scroll);
    const controls = document.createElement('div'); controls.className = 'mcp-results-controls';
    if (available > PREVIEW) controls.append(button(r.expanded ? 'Show preview' : 'View all returned rows', 'expand'));
    if (r.expanded && available > PAGE) {
      const prev = button('Previous', 'previous'); prev.disabled = r.page === 0;
      const next = button('Next', 'next'); next.disabled = (r.page + 1) * PAGE >= available;
      const label = document.createElement('span'); label.textContent = `Page ${r.page + 1} of ${Math.ceil(available / PAGE)}`;
      controls.append(prev, label, next);
    }
    shell.append(controls);
    if (focusAction) {
      const replacement = [...shell.querySelectorAll('[data-response-action]')].find(el => el.dataset.responseAction === focusAction && (!focusColumn || el.dataset.column === focusColumn));
      (replacement && !replacement.disabled ? replacement : controls.querySelector('button:not(:disabled)'))?.focus();
    }
  }
  function inspectRow(card, index) {
    const r = records.get(card); const row = r?.rows[index]; if (!row) return;
    let details = card.querySelector('.mcp-row-inspector');
    if (!details) { details = document.createElement('details'); details.className = 'mcp-row-inspector'; node(card, 'mcp-results').after(details); }
    details.replaceChildren(); const summary = document.createElement('summary'); summary.textContent = `Result row ${index + 1}`;
    const pre = document.createElement('pre'); pre.textContent = JSON.stringify(row, null, 2); details.append(summary, pre);
    const base = splunkBase(r.data.splunk_search_url_base ?? r.data.result?.splunk_search_url_base), bounds = splunkBounds(r.data);
    if (r.state.executed && base && bounds) {
      const a = document.createElement('a'); a.className = 'mcp-tool-btn'; a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = 'Inspect in Splunk';
      const preferred = ['index','host','user_name','user','TargetUserName','Account_Name','src_ip','clientip','source','sourcetype','method','status'];
      const predicates = preferred.filter(key => row[key] != null && String(row[key]).trim() && !(key === 'user_name' && row.user)).map(key => `${key}="${String(row[key]).replaceAll('\\','\\\\').replaceAll('"','\\"')}"`);
      if (predicates.length) { a.href = splunkSearchHref(base, `search ${predicates.join(' ')} | head 200`, bounds); details.append(a); }
    }
    details.open = true; summary.focus();
  }
  function announce(card, message) { const el = node(card, 'mcp-response-feedback'); if (el) el.textContent = message; }
  function mount() {
    active = document.getElementById('mcp-current-response'); history = document.getElementById('mcp-response-history');
    thread = document.getElementById('mcp-thread'); empty = document.getElementById('mcp-empty');
    if (!active) return;
    document.addEventListener('visibilitychange', scheduleWorkClock);
    window.addEventListener('pagehide', () => { if (workTimer) clearInterval(workTimer); workTimer = null; }, {once:true});
    document.getElementById('mcp-layout').addEventListener('click', async event => {
      const b = event.target.closest('[data-response-action]'); if (!b) return;
      const card = b.closest('.mcp-response'); const r = records.get(card); if (!r) return;
      const action = b.dataset.responseAction;
      if (action === 'expand') { r.expanded = !r.expanded; r.page = 0; renderRows(card); }
      else if (action === 'previous' || action === 'next') { r.page += action === 'next' ? 1 : -1; renderRows(card); }
      else if (action === 'sort') {
        const col = b.dataset.column; r.desc = r.sort === col ? !r.desc : false; r.sort = col;
        r.rows.sort((a,b) => {
          const x = a[col], y = b[col];
          const order = r.numericColumns?.has(col) && x !== '' && y !== '' && x != null && y != null ? Number(x)-Number(y) : text(x).localeCompare(text(y), undefined, {numeric:true});
          return r.desc ? -order : order;
        }); r.page = 0; renderRows(card);
      } else if (action === 'diagnostics') {
        const feedback = node(card, 'mcp-diagnostics-status');
        const current = () => card.isConnected && records.get(card) === r;
        try {
          await window.LegionTechnicalViewer.copyContent(node(card, 'mcp-json').textContent, card, current);
          if (current()) feedback.textContent = 'Diagnostics copied.';
        } catch (_) {
          if (current()) feedback.textContent = 'Copy unavailable. Open Details to select the diagnostic text.';
        }
      } else if (action === 'inspect') inspectRow(card, Number(b.dataset.row));
      else if (action === 'export') exportRows(r);
      else if (action === 'copy') {
        try { await navigator.clipboard.writeText(displayQuery(r.data)); announce(card, sourceQueries(r.data).length?'Source search receipts copied.':'SPL copied.'); }
        catch (_) { announce(card, 'Copy unavailable. Select the SPL text to copy it.'); }
      }
    });
    const modal = document.getElementById('mcp-save-query-modal');
    modal?.addEventListener('keydown', event => {
      if (event.key !== 'Tab' || !modal.classList.contains('open')) return;
      const controls = [...modal.querySelectorAll('button:not(:disabled),a[href]')].filter(el => el.getClientRects().length);
      if (!controls.length) return;
      const first = controls[0], last = controls[controls.length - 1];
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
      else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
    });
  }
  function retireClarification() {
    const edit = node(active, 'mcp-edit-question');
    if (edit) edit.hidden = true;
    const status = node(active, 'mcp-waiting-reply');
    if (!status.hidden) status.textContent = 'Closed without a reply';
  }
  // Keep the analyst's full replies in Details. Only resolved choices belong in the answer.
  function renderConfirmedChoices(summary, choices) {
    summary.replaceChildren();
    for (const { turn, label } of choices) {
      const item = line(summary, 'li', '');
      const icon = line(item, 'span', '✓');
      icon.className = 'mcp-confirmed-choice-check';
      icon.setAttribute('aria-hidden', 'true');

      const copy = line(item, 'div', '');
      const heading = line(copy, 'span', 'You selected ');
      heading.className = 'mcp-confirmed-choice-heading';
      line(copy, 'strong', label);
      const context = turn.clarification_label;
      const sharedContext = choices.some(choice => choice.turn !== turn && choice.turn.clarification_label === context);
      if (context || choices.length > 1) {
        const detail = line(copy, 'span', sharedContext || !context ? turn.question : context);
        detail.className = 'mcp-confirmed-choice-context';
      }
    }
    summary.hidden = !choices.length;
  }
  function verifiedScopedAnswer(data, state) {
    const result = data.result || {};
    return data.outcome?.code === 'incomplete' && data.supported === true &&
      result.executed_scope_answer_complete === true && result.partial_findings_supported === true &&
      (state || execution(data)).executed;
  }
  function renderClarification(data, canReply, state) {
    const status = node(active, 'mcp-waiting-reply');
    status.textContent = 'Waiting for your reply';
    status.hidden = !canReply;
    node(active, 'mcp-summary-card').hidden = canReply;
    const turns = Array.isArray(data.clarification_history) ? data.clarification_history : [];
    const details = node(active, 'mcp-clarification-history');
    details.hidden = !turns.length;
    const list = details.querySelector('dl');
    list.replaceChildren();
    for (const turn of turns) {
      line(list, 'dt', turn.question);
      line(list, 'dd', turn.reply);
    }
    const summary = node(active, 'mcp-clarification-summary');
    const resolved = turns.filter(turn => turn.resolved === true)
      .map(turn => ({ turn, label: (turn.reply_label || turn.reply || '').trim() }))
      .filter(choice => choice.label);
    const acknowledged = data.request_id && resolved.some(({ turn }) => turn.answer_request_id === data.request_id);
    const showChoices = !canReply && (acknowledged || data.outcome?.success || verifiedScopedAnswer(data, state));
    renderConfirmedChoices(summary, showChoices ? resolved : []);
  }
  function clear() {
    records.delete(active);
    history.replaceChildren();
    begin();
    for (const id of ['mcp-chat','mcp-user-bubble-text','mcp-user-bubble-time','mcp-summary-copy',
      'mcp-answer-time','mcp-stage-trace','mcp-stage-history','mcp-request-elapsed','mcp-domain-hints']) {
      node(active,id).replaceChildren();
    }
    active.hidden = true;
    empty.hidden = false;
    thread.scrollTop = 0;
  }
  function begin(replying = false) {
    const previous = records.get(active);
    retireClarification();
    if (previous && !replying) {
      // Archive the recorded search, independently of temporary history drafts.
      node(active,'mcp-spl').textContent = displayQuery(previous.data);
      node(active,'mcp-spl-disposition').textContent = splLabel(previous.state);
      node(active,'mcp-response-notice').textContent = previous.notice || '';
      const clone = active.cloneNode(true); clone.removeAttribute('id');
      for (const el of clone.querySelectorAll('[id]')) { el.dataset.mcpId = el.id; el.removeAttribute('id'); }
      clone.querySelectorAll('[aria-labelledby],[aria-controls]').forEach(el => { el.removeAttribute('aria-labelledby'); el.removeAttribute('aria-controls'); });
      clone.querySelectorAll('[data-run-step],.mcp-run-strip,.mcp-progress,.mcp-tab-run-progress').forEach(el => el.remove());
      for (const id of ['mcp-save-query-btn','mcp-spl-history','mcp-spl-format']) node(clone,id)?.remove();
      const copy = node(clone,'mcp-spl-copy'); if (copy) copy.dataset.responseAction = 'copy';
      const csv = node(clone,'mcp-download-csv'); if (csv) csv.dataset.responseAction = 'export';
      records.set(clone, { ...previous, rows: previous.rows.slice() }); history.append(clone);
      // Rebuild controls against the clone's own immutable result payload.
      renderRows(clone);
      updateCardSplunkLink(clone, previous.data);
    }
    if (!replying) node(active, 'mcp-chat').replaceChildren();
    node(active, 'mcp-summary-copy').replaceChildren();
    records.delete(active); active.hidden = false; empty.hidden = true; active.dataset.outcome = 'working';
    renderClarification({}, false);
    updateCardSplunkLink(active, null);
    renderSourceChecks(active, null);
    const sourceChecks = node(active, 'mcp-source-checks');
    if (sourceChecks?.dataset.measureRecovery) {
      sourceChecks.open = false;
      delete sourceChecks.dataset.measureRecovery;
    }
    node(active,'mcp-spl-disposition').textContent = 'Proposed SPL · not executed';
    node(active,'mcp-execution-label').textContent = 'Working · no execution confirmed';
    node(active,'mcp-results').replaceChildren(); node(active,'mcp-results-count').textContent = '0';
    node(active,'mcp-response-notice').textContent = '';
    node(active,'mcp-response-feedback').textContent = '';
    node(active,'mcp-diagnostics-status').textContent = '';
    active.querySelector('.mcp-row-inspector')?.remove();
    node(active,'mcp-response-spl').open = false; node(active,'mcp-response-details').open = false;
    for (const id of ['mcp-json','mcp-summary-provenance']) node(active,id).textContent = '';
    node(active,'mcp-evidence-section').hidden = true;
    node(active,'mcp-response-spl').hidden = true;
    node(active,'mcp-response-footer').hidden = true;
    thread.scrollTo({top:thread.scrollHeight,behavior:'auto'});
  }
  function update(data, preview, canReply = false) {
    if (!active) return;
    active.hidden = false; empty.hidden = true;
    const state = execution(data); const result = data.result || {};
    const available = Array.isArray(data.result_rows) && data.result_rows.length ? data.result_rows : Array.isArray(data.sample_rows) ? data.sample_rows : [];
    const record = {data:structuredClone(data), state, rows:available.map(row => ({...row})), expanded:false, page:0, sort:'', desc:false};
    records.set(active,record); active.dataset.outcome = state.kind;
    node(active,'mcp-spl-disposition').textContent = splLabel(state);
    const executionLabel = node(active,'mcp-execution-label');
    executionLabel.textContent = data.outcome?.label || state.label;
    executionLabel.hidden = canReply || !!displayQuery(data);
    node(active,'mcp-response-spl').hidden = !displayQuery(data);
    const branches=sourceQueries(data).length;
    const copy=node(active,'mcp-spl-copy');if(copy)copy.textContent=branches?'Copy source receipts':'Copy SPL';
    const format=node(active,'mcp-spl-format');if(format)format.disabled=!!branches;
    const save=node(active,'mcp-save-query-btn');if(save)save.disabled=!!branches;
    node(active,'mcp-evidence-section').hidden = preview || (!available.length && !state.executed && state.kind !== 'metadata');
    node(active,'mcp-response-footer').hidden = !!preview;
    updateCardSplunkLink(active, record.data);
    renderSourceChecks(active, preview ? null : data);
    const author = node(active, 'mcp-build-author');
    author.textContent = data.result?.spl_authorship || data.spl_authorship || '';
    author.hidden = !author.textContent;
    renderClarification(data, canReply, state);
    const edit = node(active, 'mcp-edit-question');
    if (edit) edit.hidden = preview || canReply || state.kind !== 'clarification';
    if (!preview) {
      node(active, 'mcp-json').textContent = JSON.stringify(data, null, 2);
      renderRows(active);
    }
    const clarification = data.semantic_clarification || result.semantic_clarification || {};
    const prompts = [...new Set([clarification.question,clarification.prompt,...(Array.isArray(clarification.questions)?clarification.questions:[])].filter(value => typeof value === 'string' && value.trim()).map(value => value.trim()))];
    const warningSource = data.candidate_warning_reasons || result.candidate_warning_reasons;
    const warnings = Array.isArray(warningSource) ? warningSource.filter(value => typeof value === 'string') : [];
    const notice = node(active,'mcp-response-notice');
    const summary = String(data.summary || result.summary || '');
    const distinctPrompts = prompts.filter(prompt => !summary.includes(prompt));
    notice.textContent = prompts.length ? (distinctPrompts.join(' ') || state.label) : ['clarification','approval','rejected','blocked','failed','cancelled'].includes(state.kind) ? ([...new Set(warnings)].filter(warning => !summary.includes(warning)).join('; ') || state.label) : '';
    if (state.kind === 'clarification') {
      notice.textContent = canReply ? '' : distinctPrompts.join(' ') || 'Add the missing detail to your question.';
    }
    if (result.failed_stage && data.outcome?.success === false && state.kind !== 'clarification') {
      if (result.answer_search_failure) {
        const request = data.request_id || result.request_id;
        notice.textContent = [request && `Request ${request}.`, 'Open Diagnostics for the failed check.'].filter(Boolean).join(' ');
      } else {
        const stage = String(result.failed_stage);
        notice.textContent = [`Blocked at ${stage}.`, notice.textContent].filter(Boolean).join(' ');
      }
    }
    record.notice = notice.textContent;
    if (!preview) node(active,'mcp-response-notice').setAttribute('role', ['failed','rejected','blocked'].includes(state.kind)?'alert':'status');
  }
  window.LegionMcpResponse = {mount,begin,clear,update,retireClarification,verifiedScopedAnswer,execution,query,displaySpl,displayQuery,sourceQueries,renderMarkdown,safeHref,startWork,workStage,endWork,splunkUrl,splunkLink,findingLink,splunkBounds,executedQueryArgs,updateSplunkLink,renderRows:() => renderRows(active)};
})();
