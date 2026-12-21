/* The mounted Settings sections share the existing configuration and health snapshots. */
let walkLoaded = false;
let walkSaving = false;
let walkError = '';
let walkRouteIndex = history.state?.settingsIndex || 0;
let walkRouteUrl = location.href;

function walkSection(lane) {
  switch (lane) {
    case 'connect': return {name:'connections', state:walkConnectionsState, save:walkConnectionsSave, discard:walkConnectionsDiscard, next:'Models'};
    case 'models': return {name:'models', state:walkModelsState, save:walkModelsSave, discard:walkModelsDiscard, next:'Environment'};
    case 'ground': return {name:'environment', state:walkEnvironmentState, save:walkEnvironmentSave, discard:walkEnvironmentDiscard, next:'Legion Chat'};
  }
}

function walkHasDraft() {
  return walkLoaded && ['connect','models','ground'].some(id => walkSection(id).state().dirty);
}

function walkMayLeave(lane) {
  if (!walkLoaded) return true;
  if (walkSaving) return false;
  const section = walkSection(lane);
  if (!section || !section.state().dirty) return true;
  if (!window.confirm('Discard unsaved ' + section.name + ' edits and leave this step?')) return false;
  section.discard();
  walkError = '';
  return true;
}

function walkPushRoute(url) {
  history.pushState({settingsIndex:walkRouteIndex + 1}, '', url);
}

function walkAcceptRoute(nextLane) {
  if (nextLane !== cfgCurrentLane && !walkMayLeave(cfgCurrentLane)) {
    const delta = walkRouteIndex - history.state?.settingsIndex;
    if (delta) history.go(delta);
    else history.replaceState({settingsIndex:walkRouteIndex}, '', walkRouteUrl);
    return false;
  }
  if (nextLane !== cfgCurrentLane) walkError = '';
  walkRouteIndex = history.state?.settingsIndex ?? walkRouteIndex;
  history.replaceState({...(history.state || {}), settingsIndex:walkRouteIndex}, '', location.href);
  walkRouteUrl = location.href;
  return true;
}

function walkFocusSection() {
  const heading = cfg$(cfgCurrentLane).querySelector('h1');
  heading.tabIndex = -1;
  heading.focus({preventScroll:true});
  if (innerWidth > 760) window.scrollTo(0, 0);
  else heading.scrollIntoView({block:'start'});
}

const walkStatusLabels = {
  new:['○','Not started'], saved:['◇','Saved · unverified'], verified:['✓','Verified'],
  stale:['◷','Recheck'], failed:['!','Check failed'],
  checking:['◷','Checking…'], unknown:['?','Verification unavailable']
};

function walkSync() {
  if (!walkLoaded) {
    const names = {connect:['connections','Next: Models →'],models:['models','Next: Environment →'],ground:['environment','Open Legion Chat →']};
    const step = names[cfgCurrentLane];
    cfg$('walk-footer').hidden = !step;
    if (step) {
      cfg$('walk-save').textContent = 'Save ' + step[0];
      cfg$('walk-next').textContent = step[1];
    }
    return;
  }
  for (const lane of ['connect','models','ground']) {
    const section = walkSection(lane);
    const state = section.state();
    const tab = document.querySelector('.cfg-lane-tab[data-lane="' + lane + '"]');
    const badge = tab.querySelector('.walk-nav-state');
    const [icon,label] = walkStatusLabels[state.health] || walkStatusLabels.saved;
    badge.dataset.health = state.health;
    const text = state.label || label;
    badge.textContent = icon + ' ' + text;
    const detail = tab.querySelector('.walk-verification-detail');
    detail.textContent = state.verificationDetail || '';
    detail.hidden = !state.verificationDetail;
    if (lane === 'ground') {
      const build = cfg$('cfg-env-refresh-state');
      build.className = 'walk-build-state';
      build.dataset.state = state.health;
      build.textContent = text;
    }
    tab.querySelector('.walk-nav-draft').hidden = !state.dirty;
  }
  const section = walkSection(cfgCurrentLane);
  cfg$('walk-footer').hidden = !section;
  if (!section) return;
  const {health,dirty,ready,message,busy,saveLabel,savingLabel,saveDisabled,savingMessage} = section.state();
  const save = cfg$('walk-save');
  const next = cfg$('walk-next');
  cfg$('walk-discard').hidden = !dirty;
  cfg$('walk-discard').disabled = walkSaving;
  save.disabled = !dirty || walkSaving || Boolean(busy) || Boolean(saveDisabled);
  save.textContent = walkSaving ? (savingLabel || 'Saving…') : (saveLabel || 'Save ' + section.name);
  next.textContent = section.name === 'environment' ? 'Open Legion Chat →' : 'Next: ' + section.next + ' →';
  next.disabled = walkSaving || !ready;
  save.classList.toggle('walk-primary',dirty);
  next.classList.toggle('walk-primary',!dirty && ready);
  const status = cfg$('walk-status');
  status.dataset.state = walkError ? 'error' : dirty ? 'dirty' : 'clean';
  status.textContent = walkError || (walkSaving ? (savingMessage || 'Saving changes…') : message ||
    (dirty ? 'Unsaved changes' : health === 'new' ? 'Setup not started' : 'All changes saved'));
}

function walkUpdated() {
  if (!walkLoaded) return;
  walkConnectionsUpdate();
  walkModelsUpdate();
  walkRenderEnvironment();
}

function walkInit() {
  if (walkLoaded) return;
  for (const tab of document.querySelectorAll('.cfg-lane-tab[data-lane="connect"],.cfg-lane-tab[data-lane="models"],.cfg-lane-tab[data-lane="ground"]')) {
    const line = document.createElement('small');
    line.className = 'walk-nav-indicators';
    line.innerHTML = '<span class="walk-nav-state"></span><span class="walk-nav-draft" hidden> • Draft</span><span class="walk-verification-detail" hidden></span>';
    tab.querySelector('span').append(line);
  }
  walkConnectionsInit();
  walkModelsInit();
  walkLoaded = true;
  walkUpdated();
  const shell = document.querySelector('.cfg-shell');
  for (const name of ['change','input']) shell.addEventListener(name, () => {
    walkError = '';
    walkSync();
  });
  cfg$('walk-discard').onclick = () => {
    walkSection(cfgCurrentLane).discard();
    walkError = '';
    walkSync();
    walkFocusSection();
  };
  cfg$('walk-save').onclick = async () => {
    const section = walkSection(cfgCurrentLane);
    if (walkSaving || !section.state().dirty) return;
    walkSaving = true;
    walkError = '';
    walkSync();
    try { await section.save(); }
    catch (err) { walkError = err.message || 'Save failed. Your edits are retained.'; }
    finally { walkSaving = false; walkSync(); }
  };
  cfg$('walk-next').onclick = () => {
    const section = walkSection(cfgCurrentLane);
    if (cfgCurrentLane === 'ground') {
      if (walkMayLeave(cfgCurrentLane)) location.assign('/mcp');
      return;
    }
    document.querySelector('.cfg-lane-tab[data-section="' + section.next.toLowerCase() + '"]').click();
  };
  window.addEventListener('legion:health-updated', walkSync);
  window.setInterval(() => { if (!document.hidden) walkSync(); }, 15000);
}

function walkEnvironmentValues() {
  return {
    ENV_PROFILE_AUTO_REFRESH_ENABLED:cfg$('cfg-env-auto-refresh-enabled').checked ? '1' : '0',
    ENV_PROFILE_REFRESH_INTERVAL_MINUTES:cfgReadValue('cfg-env-auto-refresh-interval'),
    AGTSMITH_SEMANTIC_DISPOSITION_MODE:cfgReadValue('cfg-semantic-disposition-mode')
  };
}

function walkEnvironmentState() {
  const meta = cfgLastEnvRefresh || {};
  const summary = meta.summary || {};
  const dirty = Object.entries(walkEnvironmentValues()).some(([k,v]) => v !== cfgSavedPayloadState[k]);
  const expiry = walkProfileExpiry(meta);
  let health = 'new', label = 'Not started';
  if (summary.ready) {
    if (!Number.isFinite(expiry)) { health = 'unknown'; label = 'Last success unknown'; }
    else if (Date.now() > expiry) { health = 'stale'; label = 'Stale'; }
    else { health = 'verified'; label = 'Fresh'; }
  }
  const labels = [label];
  if (summary.discovery_coverage?.label) labels.push(summary.discovery_coverage.label);
  if (meta.state === 'in_progress') labels.push('Refreshing…');
  if (meta.state === 'error') labels.push('Refresh failed');
  return {health, label:labels.join(' · '), dirty, ready:Boolean(summary.ready),
    message:dirty ? 'Unsaved environment settings' : summary.ready ? 'All changes saved' : 'Awaiting first profile'};
}

function walkProfileExpiry(meta) {
  const supplied = Date.parse(meta.maintenance?.profile_expires_at);
  if (Number.isFinite(supplied)) return supplied;
  return Date.parse(meta.summary?.refreshed_at) + Number(meta.maintenance?.profile_fresh_max_minutes ?? 1440) * 60000;
}

let walkProfileTimer;
function walkScheduleProfileExpiry() {
  clearTimeout(walkProfileTimer);
  const remaining = walkProfileExpiry(cfgLastEnvRefresh || {}) - Date.now();
  if (Number.isFinite(remaining) && remaining >= 0) {
    // A published profile is still fresh at the boundary itself.
    walkProfileTimer = setTimeout(() => {
      walkSync();
      walkScheduleProfileExpiry();
    }, Math.min(remaining + 1, 2147483647));
  }
}

function walkEnvironmentDiscard() {
  cfg$('cfg-env-auto-refresh-enabled').checked = cfgSavedPayloadState.ENV_PROFILE_AUTO_REFRESH_ENABLED === '1';
  cfgSetValue('cfg-env-auto-refresh-interval',cfgSavedPayloadState.ENV_PROFILE_REFRESH_INTERVAL_MINUTES);
  cfgSetValue('cfg-semantic-disposition-mode',cfgSavedPayloadState.AGTSMITH_SEMANTIC_DISPOSITION_MODE);
  cfgUpdateAutoRefreshUi();
  cfgMarkDraftState();
}

async function walkEnvironmentSave() {
  const values = Object.fromEntries(Object.entries(walkEnvironmentValues()).filter(([k,v]) => v !== cfgSavedPayloadState[k]));
  const previous = Object.fromEntries(Object.keys(values).map(k => [k,cfgSavedPayloadState[k]]));
  const response = await legionActivityFetch('/api/config/runtime', {
    method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({scope:'environment',values,previous})
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'Could not save environment settings.');
  walkConnectionsSnapshot(data);
  walkModelVersion = data.health?.config_version || '';
  if (data.health) cfgApplySavedHealth(data.health);
  Object.assign(cfgSavedPayloadState,values);
  cfgSavedFingerprint = cfgPayloadFingerprint(cfgSavedPayloadState);
  if (data.environment_profile_refresh) cfgRenderEnvRefresh(data.environment_profile_refresh);
  cfgMarkDraftState();
  window.dispatchEvent(new Event('legion:configuration-saved'));
}

function walkRenderEnvironment() {
  const meta = cfgLastEnvRefresh || {};
  const summary = meta.summary || {};
  const built = Boolean(summary.ready);
  const totals = cfg$('walk-domain-totals');
  totals.hidden = !built;
  const metrics = [
    ['Indexes',summary.index_count,'<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 4 16 4 16 0V5M4 12c0 4 16 4 16 0"/>'],
    ['Sourcetypes',summary.sourcetype_count,'<path d="m2 7 10-5 10 5-10 5Zm0 5 10 5 10-5M2 17l10 5 10-5"/>'],
    ['Known fields',summary.field_count,'<rect x="2" y="3" width="20" height="18" rx="2"/><path d="M10 3v18M2 10h20M2 15h20"/>']
  ];
  totals.innerHTML = metrics.map(([label,count,icon]) => '<div><svg aria-hidden="true" viewBox="0 0 24 24">' + icon +
    '</svg><div><strong>' + Number(count || 0).toLocaleString() + '</strong><span>' + label + '</span></div></div>').join('');
  const box = cfg$('walk-domain-example');
  const example = summary.example_domain;
  box.hidden = !built;
  box.innerHTML = example?.fields?.length ? '<h3>Example domain</h3><strong>' + cfgEscape(example.domain) + '</strong><dl>' +
    [['Index',example.index],['Sourcetype',example.sourcetype],['Fields',example.fields.join(', ')]]
      .map(([k,v]) => '<div><dt>' + k + '</dt><dd>' + cfgEscape(v) + '</dd></div>').join('') +
    '</dl><small>' + (example.exact ? 'From the saved index and sourcetype inventory' : 'From the saved shared sourcetype inventory') + '</small>' :
    '<h3>Field inventory</h3><p>The saved profile has no mapped fields yet. Refresh discovery to check source coverage.</p>';
  const completed = Date.parse(summary.refreshed_at);
  cfg$('walk-build-time').textContent = Number.isFinite(completed) ? new Date(completed).toLocaleString() :
    built ? 'Unknown' : 'Awaiting first build';
  walkScheduleProfileExpiry();
  const refresh = cfg$('cfg-env-refresh');
  refresh.title = refresh.disabled && meta.state !== 'in_progress' ? 'Verify the saved Splunk Search connection to build the profile.' : '';
  if (!built && !cfgMcpOk) cfg$('cfg-domains-first-build').textContent = 'Connect and verify Splunk Search in Connections. Then choose Build Data Domains to discover indexes, sourcetypes and fields.';
  walkSync();
}
