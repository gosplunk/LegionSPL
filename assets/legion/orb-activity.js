/* Legion request activity. No queries, models, telemetry, or synthetic work are started here. */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) module.exports = factory;
  else {
    root.LegionActivity = factory(root);
    root.LegionActivity.mount();
  }
})(typeof window === 'object' ? window : globalThis, function createLegionActivity(env, options) {
  'use strict';
  options = options || {};
  const nativeFetch = (options.fetch || env.fetch).bind(env);
  const later = options.setTimeout || env.setTimeout.bind(env);
  const clear = options.clearTimeout || env.clearTimeout.bind(env);
  const operations = new Map();
  const responses = new WeakMap();
  const completedRequests = new Set(); // Bounded terminal IDs suppress stale status snapshots.
  const storageKey = 'legion.activity.v1'; // Only operation kind/id; never questions, responses, or credentials.
  const requestLabels = {
    '/api/ask': 'Investigation', '/api/ask/stream': 'Investigation',
    '/api/mcp/chat': 'Splunk MCP Chat', '/api/mcp/chat/stream': 'Splunk MCP Chat',
    '/api/environment/field-insight': 'Field explanation',
    '/api/config/validate': 'Connection validation', '/api/config/mcp-probe': 'MCP connection test',
    '/api/config/runtime': 'Saving configuration', '/api/config/inference-nodes': 'Inference node configuration',
    '/api/config/users': 'User configuration', '/api/environment/index-aliases': 'Index aliases',
    '/api/saved-queries': 'Saving SPL', '/api/config/local-learning': 'SPL optimization',
    '/api/config/personalize': 'Personalization', '/api/config/env-refresh': 'Data Domains',
    '/api/environment/wipe-refresh': 'Data Domains', '/api/runtime/ollama-keep-warm': 'Runtime settings',
    '/api/investigation/cancel': 'Requesting cancellation', '/api/session/onboarding': 'Saving setup preference'
  };
  const jobPaths = {
    environment: ['/api/config/env-refresh', 'refresh', 'Data Domains'],
    personalization: ['/api/config/personalize', 'personalization', 'Personalization'],
    learning: ['/api/config/local-learning', 'local_learning', 'SPL optimization']
  };
  const activeJobStates = new Set(['in_progress', 'running', 'starting', 'queued']);
  const terminalJobStates = new Set(['ready', 'complete', 'completed', 'error', 'failed', 'cancelled', 'canceled', 'blocked']);
  const instanceId = env.crypto && typeof env.crypto.randomUUID === 'function' ? env.crypto.randomUUID() : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  let serial = 0, activitySerial = 0, pollTimer = null, pollController = null, mounted = false, disposed = false;
  let recoveryUnknown = false, sessionConfirmed = false, observer = null, failedPolls = 0, generation = 0;

  function state() {
    let active = 0, unknown = recoveryUnknown ? 1 : 0;
    let latest = null;
    for (const op of operations.values()) {
      if (op.confirmed) { active++; if (!latest || op.updated > latest.updated) latest = op; } else unknown++;
    }
    return {state: active ? 'working' : unknown ? 'unknown' : 'idle', active, unknown,
      phase: latest?.phase || '', phaseStatus: latest?.phaseStatus || '',
      label: active ? `${latest.label}${active > 1 ? ` · ${active} operations` : ''}${unknown ? ' · Some activity unconfirmed' : ''}`
        : unknown ? 'Activity status unavailable' : 'Ready'};
  }
  function persist() {
    try {
      const rows = [...operations.values()].filter(op => op.kind === 'session' || op.kind === 'job').map(op => ({id:op.id, kind:op.kind, job:op.job || '', requestId:op.requestId || ''}));
      if (rows.length || recoveryUnknown) env.sessionStorage.setItem(storageKey, JSON.stringify({rows, unknown:recoveryUnknown}));
      else env.sessionStorage.removeItem(storageKey);
    } catch (_) { /* Storage may be unavailable; live request tracking still works. */ }
  }
  function publish() {
    if (disposed) return;
    const detail = state();
    persist();
    if (env.document) {
      for (const el of env.document.querySelectorAll('[data-legion-activity-status]')) {
        if (el.textContent !== detail.label) el.textContent = detail.label;
        el.dataset.state = detail.state;
        el.dataset.phase = detail.phase;
      }
      env.document.dispatchEvent(new env.CustomEvent('legion:activity', {detail}));
    }
    if (typeof options.onChange === 'function') options.onChange(detail);
  }
  function watchdog(op) {
    clear(op.timer);
    // A stale browser request is not proof that backend work is still progressing.
    op.timer = later(() => { if (!operations.has(op.id)) return; op.confirmed = false; if (op.recover && op.recover()) finish(op.id); publish(); schedulePoll(0); }, options.staleMs || 120000);
  }
  function begin(label, settings) {
    if (disposed) return '';
    settings = settings || {};
    const id = settings.id || `request:${instanceId}:${++serial}`;
    const op = {id, label, requestLabel:label, kind:settings.kind || 'request', job:settings.job || '', requestId:settings.requestId || '', confirmed:settings.confirmed !== false, live:!!settings.live, phase:'', phaseStatus:'', stages:new Map(), updated:++activitySerial, timer:null};
    const previous = operations.get(id); if (previous) clear(previous.timer);
    operations.set(id, op); watchdog(op); publish();
    if (op.kind !== 'request') schedulePoll(4000);
    return id;
  }
  function finish(id) {
    const op = operations.get(id); if (!op) return;
    clear(op.timer); if (op.cleanup) op.cleanup(); operations.delete(id);
    // Terminal browser errors release this operation; detailed caller errors remain visible.
    publish(); schedulePoll();
  }
  function confirm(id, label, phase) {
    const op = operations.get(id); if (!op) return;
    const nextLabel = label ? String(label).slice(0, 160) : op.label;
    // Reconciliation refreshes liveness without displacing a newer foreground stage.
    if (!op.confirmed || nextLabel !== op.label || phase) op.updated = ++activitySerial;
    op.confirmed = true; op.label = nextLabel;
    if (phase) { op.phase = String(phase.node || '').slice(0, 80); op.phaseStatus = String(phase.status || '').slice(0, 24); }
    watchdog(op); publish();
  }
  function unknown(id) {
    const op = operations.get(id); if (!op) return;
    clear(op.timer); op.confirmed = false; publish();
  }
  function jobFromPayload(payload, requested) {
    if (!payload || typeof payload !== 'object') return;
    for (const [job, spec] of Object.entries(jobPaths)) {
      const meta = payload[spec[1]] || (job === 'environment' ? payload.environment_profile_status : null);
      if (!meta || typeof meta !== 'object') continue;
      const id = `job:${job}`, current = operations.get(id), value = String(meta.state || 'unknown');
      if (activeJobStates.has(value) && (requested === true || (requested && requested.has && requested.has(job)) || current)) {
        if (current) confirm(id, spec[2]); else begin(spec[2], {id,kind:'job',job});
      } else if (current && terminalJobStates.has(value)) finish(id);
      else if (current) unknown(id);
    }
  }
  function recoverRequestedJobs(meta) {
    if (!meta || meta.rejected || disposed || meta.epoch !== generation || !meta.requestedJobs.size) return false;
    // The worker may have accepted this POST even if the browser lost its acknowledgment.
    // Read its existing status; never repeat the POST or invent confirmed progress.
    for (const job of meta.requestedJobs) {
      const id = `job:${job}`;
      if (operations.has(id)) unknown(id);
      else begin(jobPaths[job][2], {id, kind:'job', job, confirmed:false});
    }
    schedulePoll(0);
    return true;
  }
  function inspectJSON(payload, meta, response) {
    if (meta && response.ok) {
      jobFromPayload(payload, meta.requestedJobs);
      // Accepted asynchronous work can precede the worker's first metadata write.
      if (response.status === 202 && ['started','in_progress'].includes(payload && payload.status)) {
        const job = meta.path.includes('env-refresh') || meta.path.includes('wipe-refresh') ? 'environment'
          : meta.path.endsWith('/personalize') ? 'personalization' : meta.path.endsWith('/local-learning') ? 'learning' : '';
        if (job && meta.requestedJobs.has(job) && !operations.has(`job:${job}`)) begin(jobPaths[job][2], {id:`job:${job}`,kind:'job',job});
      }
    }
    if (meta && !response.ok && response.status === 408) finish(meta.id);
  }
  async function trackedFetch(input, init) {
    init = init || {};
    let path = ''; try { path = new URL(typeof input === 'string' ? input : input.url, env.location.href).pathname; } catch (_) {}
    const method = String(init.method || (input && input.method) || 'GET').toUpperCase();
    const readLabels = {'/api/cases':'Loading cases','/api/case':'Loading case','/api/case-node':'Loading case node','/api/environment/hint':'Grounding question'};
    const label = (method === 'GET' ? readLabels[path] : requestLabels[path]) || (method === 'POST' && /^\/api\/saved-queries\/[^/]+\/stale$/.test(path) ? 'Updating saved SPL' : '');
    if (!['POST','GET'].includes(method) || !label || !mounted || disposed) return nativeFetch(input, init);
    const session = ['/api/ask/stream', '/api/mcp/chat/stream'].includes(path);
    const epoch = generation;
    const stale = () => disposed || epoch !== generation;
    const id = begin(label, {kind:session ? 'session' : 'request', live:true});
    const signal = init.signal || (input && input.signal);
    const abort = () => { if (stale()) return; const op = operations.get(id); if (op) op.live = false; recoverRequestedJobs(meta); if (session) { unknown(id); schedulePoll(0); } else finish(id); };
    if (signal) signal.addEventListener('abort', abort, {once:true});
    const requestedJobs = new Set();
    if (['/api/config/env-refresh','/api/environment/wipe-refresh'].includes(path)) requestedJobs.add('environment');
    if (path === '/api/config/personalize') requestedJobs.add('personalization');
    if (path === '/api/config/local-learning') {
      try { if (JSON.parse(init.body || '{}').action === 'self_learn') requestedJobs.add('learning'); } catch (_) {}
    }
    const meta = {id, epoch, session, path, requestedJobs, terminal:false, cleanup:() => { if (signal) signal.removeEventListener('abort', abort); }};
    const operation = operations.get(id); if (operation) { operation.cleanup = meta.cleanup; operation.recover = () => recoverRequestedJobs(meta); }
    try {
      const response = await nativeFetch(input, init);
      if (stale()) { meta.cleanup(); return response; }
      meta.rejected = !response.ok;
      responses.set(response, meta);
      for (const methodName of ['json', 'text', 'blob', 'arrayBuffer', 'formData']) {
        const original = response[methodName].bind(response);
        response[methodName] = async function () {
          try { const value = await original(); if (methodName === 'json' && !stale()) inspectJSON(value, meta, response); return value; }
          catch (error) { if (stale()) throw error; recoverRequestedJobs(meta); const op = operations.get(id); if (op) op.live = false; if (session) { unknown(id); schedulePoll(0); } throw error; }
          finally { meta.cleanup(); if (!stale() && (!session || meta.terminal || !response.ok)) finish(id); }
        };
      }
      if (!response.ok || response.status === 204 || path === '/api/investigation/cancel') { meta.cleanup(); finish(id); }
      return response;
    } catch (error) {
      meta.cleanup();
      if (stale()) throw error;
      recoverRequestedJobs(meta);
      const op = operations.get(id); if (op) op.live = false;
      if (session) { unknown(id); schedulePoll(0); }
      else finish(id);
      throw error;
    }
  }
  function streamEvent(response, name, payload) {
    const meta = responses.get(response); if (!meta || disposed || meta.epoch !== generation || meta.terminal) return;
    const op = operations.get(meta.id);
    if (op && payload && payload.request_id) op.requestId = String(payload.request_id);
    if (name === 'complete' || name === 'error') { meta.terminal = true; }
    else if (name === 'stage' && payload && op) {
      const node = String(payload.node || '').slice(0, 80);
      const skipped = payload.skipped || payload.status === 'skipped';
      const complete = payload.phase === 'complete' || payload.status === 'complete';
      if (!node) { confirm(meta.id, skipped ? '' : payload.title || payload.label); return; }
      const label = String(payload.title || payload.label || op.requestLabel).slice(0, 160);
      if (skipped || complete) {
        op.stages.delete(node);
        // The next node may enter before the previous node's completion arrives.
        // That older completion must not replace the newer active phase.
        if (op.phase !== node) { confirm(meta.id); return; }
        let active = null;
        for (const stage of op.stages.values()) if (!active || stage.updated > active.updated) active = stage;
        if (active) confirm(meta.id, active.label, {node:active.node,status:'active'});
        else confirm(meta.id, skipped ? op.requestLabel : `${label} complete`, {node:skipped ? '' : node,status:skipped ? '' : 'complete'});
      } else {
        op.stages.set(node, {node,label,updated:++activitySerial});
        if (op.stages.size > 64) op.stages.delete(op.stages.keys().next().value);
        confirm(meta.id, label, {node,status:'active'});
      }
    } else confirm(meta.id, payload && (payload.title || payload.label));
  }
  function streamEnd(response) {
    const meta = responses.get(response); if (!meta || disposed || meta.epoch !== generation) return;
    meta.cleanup();
    const op = operations.get(meta.id); if (op) op.live = false;
    if (meta.terminal) {
      if (op?.requestId) {
        completedRequests.add(op.requestId);
        if (completedRequests.size > 64) completedRequests.delete(completedRequests.values().next().value);
        for (const alias of [...operations.values()]) if (alias.id !== meta.id && alias.kind === 'session' && !alias.live && alias.requestId === op.requestId) finish(alias.id);
      }
      finish(meta.id);
    }
    else { unknown(meta.id); schedulePoll(0); }
  }
  function shouldPoll() { return recoveryUnknown || [...operations.values()].some(op => op.kind === 'session' || op.kind === 'job'); }
  function schedulePoll(delay) {
    clear(pollTimer); pollTimer = null;
    if (disposed || !mounted || !shouldPoll() || env.document.hidden || env.navigator.onLine === false) return;
    pollTimer = later(reconcile, delay === undefined ? Math.min(30000, 4000 * (1 + failedPolls)) : delay);
  }
  async function reconcile() {
    if (disposed || !mounted || env.document.hidden || env.navigator.onLine === false || pollController) return;
    clear(pollTimer); pollTimer = null;
    pollController = new env.AbortController();
    const controller = pollController;
    const epoch = generation;
    const stale = () => disposed || epoch !== generation;
    const deadline = later(() => controller.abort(), 10000);
    try {
      const r = await nativeFetch('/api/session/status', {credentials:'same-origin',cache:'no-store',signal:controller.signal});
      if (!r.ok) throw new Error('Activity status unavailable');
      const payload = await r.json();
      if (stale()) return;
      if (!payload.activity || !['working','idle'].includes(payload.activity.state)) throw new Error('Activity status unavailable');
      sessionConfirmed = true; recoveryUnknown = false; failedPolls = 0;
      const requestId = String(payload.activity.request_id || '');
      const sessionOps = [...operations.values()].filter(op => op.kind === 'session');
      if (payload.activity.state === 'working' && !completedRequests.has(requestId)) {
        const current = sessionOps.find(op => op.requestId === requestId) || sessionOps.find(op => !op.requestId && op.live);
        if (current) { current.requestId = requestId; confirm(current.id, payload.activity.cancel_requested ? 'Cancellation pending' : current.label); }
        else begin(payload.activity.cancel_requested ? 'Cancellation pending' : 'Investigation in progress', {id:`server:${requestId}`,kind:'session',requestId});
        for (const op of sessionOps) if (!op.live && op.requestId && op.requestId !== requestId) finish(op.id);
      } else if (payload.activity.state === 'idle') {
        for (const op of sessionOps) if (!op.live) finish(op.id);
      } else {
        // A terminal stream is newer evidence than a delayed working snapshot.
        // It does not establish that other disconnected requests are finished.
        for (const op of sessionOps) if (!op.live && op.requestId === requestId) finish(op.id);
      }
      for (const op of [...operations.values()].filter(op => op.kind === 'job')) {
        const spec = jobPaths[op.job];
        try {
          const response = await nativeFetch(spec[0], {credentials:'same-origin',cache:'no-store',signal:controller.signal});
          if (!response.ok) throw new Error('Job status unavailable');
          const jobPayload = await response.json();
          if (stale()) return;
          jobFromPayload(jobPayload, false);
        } catch (_) { if (stale()) return; unknown(op.id); }
      }
      publish();
    } catch (_) {
      if (stale()) return;
      failedPolls++;
      for (const op of operations.values()) if (op.kind !== 'request' && !op.live) unknown(op.id);
      if (!sessionConfirmed) recoveryUnknown = true;
      publish();
    } finally {
      clear(deadline);
      if (pollController === controller) { pollController = null; if (!stale()) schedulePoll(); }
    }
  }
  function onOffline() { clear(pollTimer); if (pollController) pollController.abort(); for (const op of operations.values()) unknown(op.id); }
  function onOnline() { reconcile(); }
  function onVisibility() { if (env.document.hidden) { clear(pollTimer); if (pollController) pollController.abort(); } else reconcile(); }
  function destroy() {
    if (disposed) return;
    persist(); disposed = true; mounted = false; generation++;
    if (observer) { observer.disconnect(); observer = null; }
    clear(pollTimer); if (pollController) pollController.abort(); pollController = null;
    for (const op of operations.values()) { clear(op.timer); if (op.cleanup) op.cleanup(); }
    operations.clear();
    env.removeEventListener('offline', onOffline); env.removeEventListener('online', onOnline);
    env.removeEventListener('pagehide', destroy); env.document.removeEventListener('visibilitychange', onVisibility);
  }
  function mount() {
    if (mounted || !env.document.querySelector('[data-legion-orb][data-orb-mode="activity"]')) return;
    mounted = true; disposed = false; sessionConfirmed = false; generation++;
    try {
      const old = JSON.parse(env.sessionStorage.getItem(storageKey) || '{}');
      recoveryUnknown = !!old.unknown;
      for (const item of Array.isArray(old.rows) ? old.rows : []) {
        if (item.kind === 'job' && jobPaths[item.job]) begin(jobPaths[item.job][2], {id:`job:${item.job}`,kind:'job',job:item.job,confirmed:false});
        else if (item.kind === 'session') begin('Checking previous investigation', {id:String(item.id),kind:'session',requestId:String(item.requestId || ''),confirmed:false});
      }
      for (const op of operations.values()) unknown(op.id);
    } catch (_) {}
    env.addEventListener('offline', onOffline); env.addEventListener('online', onOnline);
    env.addEventListener('pagehide', destroy); env.document.addEventListener('visibilitychange', onVisibility);
    if (env.MutationObserver && env.document.documentElement) {
      observer = new env.MutationObserver(() => { if (!env.document.querySelector('[data-legion-orb][data-orb-mode="activity"]')) destroy(); });
      observer.observe(env.document.documentElement, {childList:true, subtree:true});
    }
    publish(); reconcile();
  }
  // The browser can restore this document from its back/forward cache after pagehide.
  env.addEventListener('pageshow', mount);
  return {mount, destroy, state, fetch:trackedFetch, streamEvent, streamEnd, reconcile,
    // Exposed for isolated harnesses; never generates server work or investigation records.
    begin, finish, confirm, unknown};
});
