/* Saved-configuration health, shared by every authenticated page. No draft values
 * or credentials enter this service. The server owns bounded, deduplicated probes. */
(() => {
  'use strict';
  if (window.LegionHealth || !document.getElementById('legion-alert-bell')) return;
  const bell = document.getElementById('legion-alert-bell');
  const cacheKey = 'legion:saved-health:v1:' + (document.body.dataset.smithRole || 'authenticated');
  const listeners = new Set();
  const ranks = {unknown: 0, pass: 1, warning: 2, error: 3};
  let snapshot = {status: 'checking', checking: true, checks: [], checked_at: null};
  let inFlight = null, followup = false, generation = 0;
  let controller = null, renewalTimer = 0, retryAt = 0, lastCompleted = null;
  const settingsPage = location.pathname === '/configure';
  const retryDelay = 30000;
  const panel = document.createElement('section');
  panel.id = 'legion-alert-panel'; panel.className = 'legion-alert-panel'; panel.hidden = true;
  panel.setAttribute('role', 'dialog'); panel.setAttribute('aria-labelledby', 'legion-alert-heading');
  panel.innerHTML = '<header class="legion-alert-header"><h2 id="legion-alert-heading">Alerts</h2><button type="button" class="legion-alert-close" aria-label="Close alerts">×</button></header><p class="legion-alert-time"></p><div class="legion-alert-body"></div><footer class="legion-alert-footer"><span class="legion-alert-summary" role="status"></span><button type="button" class="legion-alert-recheck">Recheck</button></footer>';
  document.body.append(panel);
  const closeButton = panel.querySelector('.legion-alert-close');
  const recheckButton = panel.querySelector('.legion-alert-recheck');
  const body = panel.querySelector('.legion-alert-body');
  const uniqueChecks = data => {
    const checks = new Map();
    for (const check of Array.isArray(data.checks) ? data.checks : []) {
      if (!check || typeof check.id !== 'string') continue;
      if (!checks.has(check.id) || (ranks[check.status] || 0) > (ranks[checks.get(check.id).status] || 0)) checks.set(check.id, check);
    }
    return [...checks.values()];
  };
  const age = data => Date.now() - Date.parse(data.checked_at || '');
  const lifetime = data => Math.max(1, Number(data.stale_after_seconds) || 120) * 1000;
  const stale = data => !Number.isFinite(age(data)) || age(data) >= lifetime(data);
  function healthState(data) {
    if (data.checking || data.status === 'checking') return 'checking';
    if (stale(data)) return 'unknown';
    const checks = uniqueChecks(data);
    if (checks.some(c => c.status === 'error')) return 'error';
    if (checks.some(c => c.status === 'warning')) return 'warning';
    if (!checks.length || checks.some(c => c.status !== 'pass')) return 'unknown';
    return 'healthy';
  }
  function node(tag, className, text) {
    const el = document.createElement(tag); el.className = className; el.textContent = text || ''; return el;
  }
  function safeAction(action) {
    if (!action || typeof action.href !== 'string') return null;
    try {
      const url = new URL(action.href, location.origin);
      return url.origin === location.origin && url.pathname === '/configure' ? url.pathname + url.search + url.hash : null;
    } catch (_) { return null; }
  }
  function positionPanel() {
    if (panel.hidden) return;
    const rect = bell.getBoundingClientRect();
    const left = Math.min(rect.right + 10, Math.max(8, window.innerWidth - panel.offsetWidth - 8));
    panel.style.left = Math.max(8, left) + 'px';
    panel.style.top = Math.max(8, Math.min(rect.bottom - panel.offsetHeight, window.innerHeight - panel.offsetHeight - 8)) + 'px';
  }
  function render() {
    const state = healthState(snapshot), checks = uniqueChecks(snapshot);
    const issues = checks.filter(c => c.status === 'error' || c.status === 'warning').sort((a, b) => ranks[b.status] - ranks[a.status]);
    const passed = checks.filter(c => c.status === 'pass');
    const unknown = checks.filter(c => c.status === 'unknown');
    const setup = checks.find(c => c.id === 'setup');
    const descriptions = {checking: 'checking saved configuration', unknown: setup ? 'setup required' : 'check incomplete, unknown, or expired', healthy: 'all applicable checks passed', warning: 'warnings need attention', error: 'blocking issues need attention'};
    const description = descriptions[state] + (issues.length ? ', ' + issues.length + ' active ' + (issues.length === 1 ? 'issue' : 'issues') : '');
    bell.dataset.healthStatus = state; bell.setAttribute('aria-label', 'Alerts: ' + description); bell.title = 'Alerts: ' + description;
    const count = bell.querySelector('.legion-alert-count'); count.hidden = !issues.length; count.textContent = String(issues.length);
    const completed = snapshot.last_completed;
    const prior = completed ? 'Last completed ' + new Date(completed.checked_at).toLocaleTimeString() + ' · ' + completed.status : '';
    panel.querySelector('.legion-alert-time').textContent = snapshot.checking
      ? ['Checking…', prior].filter(Boolean).join(' · ')
      : snapshot.unavailable ? ['Verification unavailable', prior].filter(Boolean).join(' · ')
      : snapshot.checked_at ? 'Last checked ' + new Date(snapshot.checked_at).toLocaleTimeString() + (stale(snapshot) ? ' · check expired' : '') : 'No completed check';
    body.replaceChildren();
    issues.forEach(check => {
      const item = node('article', 'legion-alert-issue legion-alert-' + check.status);
      item.append(node('span', 'legion-alert-severity', check.status === 'error' ? '!' : '△'));
      const copy = node('div', 'legion-alert-copy');
      copy.append(node('span', 'legion-alert-type', check.status === 'error' ? 'Error' : 'Warning'));
      copy.append(node('h3', '', check.label)); copy.append(node('p', '', check.message));
      const href = safeAction(check.action);
      if (href) { const link = node('a', 'legion-alert-repair', check.action.label || 'Review setting'); link.href = href; copy.append(link); }
      item.append(copy); body.append(item);
    });
    if (unknown.length) {
      const pending = node('div', 'legion-alert-unknown');
      if (!setup) pending.append(node('p', '', 'Some checks could not be completed.'));
      unknown.forEach(c => pending.append(node('p', '', (c.label || 'Check') + ': ' + (c.message || 'Availability unknown.'))));
      if (setup && safeAction(setup.action)) {
        const link = node('a', 'legion-alert-repair', setup.action.label);
        link.href = safeAction(setup.action);
        pending.append(link);
      }
      body.append(pending);
    }
    if (passed.length) {
      const details = node('details', 'legion-alert-passed');
      details.append(node('summary', '', passed.length + ' passed ' + (passed.length === 1 ? 'check' : 'checks')));
      passed.forEach(c => details.append(node('p', '', '✓ ' + c.label + (c.message ? ' — ' + c.message : ''))));
      body.append(details);
    }
    panel.querySelector('.legion-alert-summary').textContent = state === 'healthy' ? '✓ Saved configuration checks passed' : state === 'checking' ? 'Checking…' : state === 'unknown' ? (setup ? 'Setup required' : 'Status not confirmed') : issues.length + ' active ' + (issues.length === 1 ? 'issue' : 'issues');
    recheckButton.disabled = Boolean(snapshot.checking);
    positionPanel();
  }
  function publish(data, persist = true) {
    if (data.config_version && lastCompleted && data.config_version !== lastCompleted.config_version) lastCompleted = null;
    if (!data.checking && !data.unavailable && data.checked_at && !stale(data)) {
      lastCompleted = {checked_at:data.checked_at, config_version:data.config_version, status:healthState(data)};
    }
    snapshot = {...data, checks: uniqueChecks(data), stale: !data.checking && stale(data), status: healthState(data), last_completed:lastCompleted};
    if (persist && !data.checking && data.checked_at) {
      try { sessionStorage.setItem(cacheKey, JSON.stringify(snapshot)); } catch (_) { /* Private storage can be unavailable. */ }
    }
    render(); listeners.forEach(fn => { try { fn(snapshot); } catch (_) { /* A page subscriber must not break global alerts. */ } });
    window.dispatchEvent(new CustomEvent('legion:health-updated', {detail: snapshot}));
  }
  async function request(method, signal) {
    const response = await fetch('/api/config/health', {method, credentials: 'same-origin', cache: 'no-store', headers: {'Accept': 'application/json', ...(method === 'POST' ? {'Content-Type': 'application/json'} : {})}, ...(method === 'POST' ? {body: '{}'} : {}), signal});
    if (!response.ok) throw new Error('Health check unavailable');
    const data = await response.json();
    if (!data || typeof data.config_version !== 'string' || !data.config_version || !Array.isArray(data.checks)) throw new Error('Incomplete health response');
    return data;
  }
  function scheduleRenewal() {
    clearTimeout(renewalTimer);
    if (!settingsPage || document.hidden || inFlight) return;
    const expiry = Date.parse(snapshot.checked_at) + lifetime(snapshot);
    const due = retryAt || (Number.isFinite(expiry) && !snapshot.checking ? expiry : Date.now());
    renewalTimer = setTimeout(renewIfDue, Math.max(0, due - Date.now()));
  }
  function renewIfDue() {
    if (!settingsPage || document.hidden || inFlight) return;
    if (Date.now() >= retryAt && (snapshot.checking || stale(snapshot))) refresh();
    else scheduleRenewal();
  }
  function refresh(options = {}) {
    const force = options === true || Boolean(options.force);
    if (inFlight) {
      if (force) { followup = true; generation++; controller.abort(); }
      return inFlight;
    }
    if (settingsPage && document.hidden) return Promise.resolve(snapshot);
    clearTimeout(renewalTimer);
    const version = ++generation;
    controller = new AbortController();
    const signal = controller.signal;
    const timeout = setTimeout(() => controller.abort(), 35000);
    publish({...snapshot, checking:true, status:'checking', unavailable:false}, false);
    inFlight = (async () => {
      try {
        let data = await request(force ? 'POST' : 'GET', signal);
        for (let polls = 0; data.checking && polls < 20; polls++) {
          if (version !== generation) return snapshot;
          if (signal.aborted) throw new Error('Health check timed out');
          publish(data, false);
          await new Promise(resolve => setTimeout(resolve, 1000));
          if (version !== generation || (settingsPage && document.hidden)) return snapshot;
          data = await request('GET', signal);
        }
        if (version !== generation) return snapshot;
        if (data.checking || !data.checked_at || stale(data)) throw new Error('Health check incomplete');
        retryAt = 0;
        publish(data);
      } catch (_) {
        if (version === generation) {
          retryAt = Date.now() + retryDelay;
          publish({status:'unknown', unavailable:true, checking:false, checked_at:null, config_version:snapshot.config_version,
            checks:[{id:'health-unavailable', status:'unknown', label:'Health checks', message:'The check did not complete. Availability is unknown.'}]}, false);
        }
      } finally {
        clearTimeout(timeout);
        inFlight = null;
        controller = null;
        if (followup) {
          followup = false;
          return refresh({force:true});
        }
        scheduleRenewal();
      }
      return snapshot;
    })();
    return inFlight;
  }
  function close(restoreFocus = false) {
    panel.hidden = true; bell.setAttribute('aria-expanded', 'false');
    if (restoreFocus) bell.focus({preventScroll: true});
  }
  bell.addEventListener('click', () => {
    if (!panel.hidden) return close(true);
    panel.hidden = false; bell.setAttribute('aria-expanded', 'true'); render(); closeButton.focus({preventScroll: true});
  });
  closeButton.addEventListener('click', () => close(true));
  recheckButton.addEventListener('click', () => refresh({force: true}));
  document.addEventListener('keydown', event => { if (event.key === 'Escape' && !panel.hidden) { event.preventDefault(); close(true); } });
  document.addEventListener('pointerdown', event => { if (!panel.hidden && !panel.contains(event.target) && !bell.contains(event.target)) close(); });
  panel.addEventListener('click', event => {
    const link = event.target.closest('.legion-alert-repair');
    if (!link) return;
    close();
    if (location.pathname === '/configure') {
      event.preventDefault(); history.pushState(null, '', link.getAttribute('href')); window.dispatchEvent(new PopStateEvent('popstate'));
    }
  });
  window.addEventListener('resize', positionPanel); window.addEventListener('scroll', positionPanel, {passive: true});
  window.addEventListener('legion:configuration-saved', () => { try { sessionStorage.removeItem(cacheKey); } catch (_) {} refresh({force: true}); });
  window.addEventListener('legion:repair-complete', () => refresh({force: true}));
  window.LegionHealth = Object.freeze({refresh, getSnapshot: () => snapshot, subscribe(fn) { listeners.add(fn); fn(snapshot); return () => listeners.delete(fn); }});
  try {
    const cached = JSON.parse(sessionStorage.getItem(cacheKey) || 'null');
    if (cached?.config_version && !cached.checking && cached.checked_at && Array.isArray(cached.checks)) {
      lastCompleted = cached.last_completed || null;
      publish(cached, false);
    }
  } catch (_) { /* A corrupt cache is ignored. */ }
  render();
  if (settingsPage) {
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        clearTimeout(renewalTimer);
        if (inFlight) { generation++; controller.abort(); }
      } else renewIfDue();
    });
    window.addEventListener('focus', renewIfDue);
    window.addEventListener('pageshow', renewIfDue);
    renewIfDue();
  } else {
    if (stale(snapshot)) refresh();
    setInterval(() => { if (!snapshot.checking && !snapshot.stale && stale(snapshot)) publish({...snapshot, status:'unknown'}, false); }, 15000);
  }
})();
