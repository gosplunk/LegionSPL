(() => {
  const root = document.querySelector('.sd-page');
  if (!root) return;
  const $ = id => document.getElementById(id);
  const endpoint = '/api/synthetic-data/';
  const selected = new Map();
  const modeSelect = $('sd-form').elements.namedItem('mode');
  let savedId = '';
  let latestStatus = null;
  let readyEnvironmentId = '';

  async function call(route, method = 'GET', body) {
    const response = await fetch(endpoint + route, {
      method, credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'},
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    const data = await response.json();
    if (!response.ok) throw Error(data.detail || data.reason || data.error || 'Request failed');
    return data;
  }
  function text(id, value) { $(id).textContent = String(value); }
  function item(parent, title, meta) {
    const row = document.createElement('div');
    row.className = 'sd-item';
    const heading = document.createElement('strong');
    heading.textContent = title;
    const sub = document.createElement('small');
    sub.textContent = meta;
    row.append(heading, sub);
    parent.append(row);
    return row;
  }
  function tab(name) {
    document.querySelectorAll('.sd-tabs button').forEach(button => button.classList.toggle('active', button.dataset.tab === name));
    document.querySelectorAll('.sd-panel').forEach(panel => panel.classList.toggle('active', panel.dataset.panel === name));
  }
  function params() {
    const form = new FormData($('sd-form'));
    const mode = String(form.get('mode'));
    if (mode === 'REAL' || mode === 'FICTIONAL') {
      return {connection_id: String(form.get('connection_id')), mode,
        profile_ids: [...selected.keys()], seed: Number(form.get('seed'))};
    }
    return {connection_id: String(form.get('connection_id')), mode,
      complexity: String(form.get('complexity')), source_count: Number(form.get('source_count')),
      seed: Number(form.get('seed'))};
  }
  function updateStart() {
    const index = $('sd-run-index').value;
    $('sd-start').disabled = !(savedId && savedId === readyEnvironmentId && index && latestStatus?.can_start_live);
    text('sd-saved-id', savedId ? 'Selected definition: ' + savedId : 'Save or select a definition before starting a live run.');
  }
  function renderIndexes(status) {
    const select = $('sd-run-index');
    const previous = select.value;
    select.replaceChildren();
    const empty = document.createElement('option');
    empty.value = '';
    empty.textContent = 'No approved index';
    select.append(empty);
    for (const destination of status.destinations || []) {
      if (!destination.enabled || destination.connection_url !== status.connections?.[0]?.url) continue;
      for (const index of destination.approved_indexes || []) {
        const option = document.createElement('option');
        option.value = index;
        option.textContent = index;
        select.append(option);
      }
    }
    if ([...select.options].some(option => option.value === previous)) select.value = previous;
    updateStart();
  }
  async function refresh() {
    try {
      const status = await call('status');
      latestStatus = status;
      text('sd-health', status.health.replaceAll('_', ' '));
      text('sd-version', status.generator_version);
      text('sd-profiles-count', status.cataloged_profiles);
      text('sd-definitions-count', status.environment_definitions);
      text('sd-active-runs', status.active_runs);
      text('sd-qualified-count', status.native_qualified_on_this_host);
      text('sd-indexed-count', status.hec_acknowledged_events_on_this_host ?? 0);
      text('sd-quota', Math.round(status.storage_bytes / 1024) + ' KiB / ' + Math.round(status.storage_limit_bytes / 1048576) + ' MiB');
      text('sd-retention', status.retention_physical_verification.replaceAll('_', ' '));
      text('sd-connection', status.connections[0].name + ' · ' + status.connections[0].url);
      const retention = status.effective_retention_seconds == null ? 'effective policy unverified' : Math.round(status.effective_retention_seconds / 3600) + ' hours observed';
      text('sd-policy', 'Explicit lab approval required · ' + retention);
      const worker = status.worker || {};
      text('sd-worker-health', worker.alive ? 'Online · heartbeat age ' + Math.round(worker.heartbeat_age_seconds || 0) + ' seconds · ' + (worker.state || 'idle') : 'Offline or heartbeat stale; no run will be reported as active.');
      const history = $('sd-history');
      history.replaceChildren();
      for (const action of status.recent_actions) item(history, action.action, action.actor + ' · ' + new Date(action.at * 1000).toLocaleString());
      if (!status.recent_actions.length) history.textContent = 'No actions recorded.';
      renderIndexes(status);
    } catch (error) {
      text('sd-health', 'Unavailable');
      text('sd-history', error.message);
      $('sd-start').disabled = true;
    }
  }
  async function capabilities() {
    if (!savedId) { text('sd-preflight', 'Save or select a definition before checking its source plan.'); return; }
    text('sd-preflight', 'Checking read-only capabilities…');
    try {
      const result = await call('capabilities?environment_id=' + encodeURIComponent(savedId));
      readyEnvironmentId = (result.ready || result.ingestion_ready) ? savedId : '';
      const blockers = result.ingestion_ready ? [] : [...(result.blockers || result.missing || []), ...(result.ingestion_blockers || [])];
      text('sd-preflight', (result.ready ? 'Ready for native qualification' : result.ingestion_ready ? 'Ready for HEC ingestion; native qualification pending' : 'Ingestion blocked') +
        (blockers.length ? ' · ' + blockers.join('; ') : ''));
      const scheduled = result.scheduled_search_risk || {};
      const cim = result.cim_acceleration_risk || {};
      text('sd-risks', 'Active scheduled searches: ' + (scheduled.active_count ?? 'unverified') +
        ' · accelerated data models: ' + (cim.active_count ?? 'unverified') +
        (scheduled.sample_names?.length ? ' · searches: ' + scheduled.sample_names.join(', ') : '') +
        (cim.sample_names?.length ? ' · models: ' + cim.sample_names.join(', ') : ''));
      await refresh();
    } catch (error) { readyEnvironmentId = ''; text('sd-preflight', error.message); }
  }
  async function sources() {
    try {
      const query = encodeURIComponent($('sd-source-query').value);
      const mode = modeSelect.value;
      const kind = mode === 'REAL' || mode === 'FICTIONAL' ? mode : '';
      const data = await call('profiles?q=' + query + '&limit=40&kind=' + kind);
      const list = $('sd-source-list');
      list.replaceChildren();
      for (const profile of data.profiles) {
        const row = document.createElement('button');
        row.type = 'button';
        row.className = 'sd-item sd-source-choice';
        row.disabled = !profile.available || !kind;
        row.setAttribute('aria-pressed', selected.has(profile.profile_id) ? 'true' : 'false');
        const heading = document.createElement('strong');
        heading.textContent = (selected.has(profile.profile_id) ? '✓ ' : '') + profile.vendor + ' / ' + profile.product;
        const sub = document.createElement('small');
        sub.textContent = profile.sourcetype + ' · ' + profile.raw_format + ' · ' +
          (profile.available ? profile.native_status : 'Cataloged; renderer unavailable') + ' · TA ' + profile.ta_status;
        row.append(heading, sub);
        row.addEventListener('click', () => {
          if (selected.has(profile.profile_id)) selected.delete(profile.profile_id);
          else if (selected.size < 10) selected.set(profile.profile_id, profile);
          text('sd-selection', selected.size + ' source profiles selected. Native extraction remains unverified on this destination.');
          sources();
        });
        list.append(row);
      }
      if (!data.profiles.length) list.textContent = 'No matching sources.';
    } catch (error) { text('sd-source-list', error.message); }
  }
  async function library() {
    try {
      const query = encodeURIComponent($('sd-library-query').value);
      const data = await call('environments?q=' + query + '&limit=40');
      const list = $('sd-library-list');
      list.replaceChildren();
      for (const environment of data.environments) {
        const row = item(list, environment.environment_id,
          environment.complexity + ' · ' + environment.sources.map(source => source.sourcetype).join(', '));
        row.tabIndex = 0;
        row.role = 'button';
        row.addEventListener('click', () => { savedId = environment.environment_id; readyEnvironmentId = ''; updateStart(); tab('generate'); });
        row.addEventListener('keydown', event => { if (event.key === 'Enter') row.click(); });
      }
      if (!data.environments.length) list.textContent = 'No saved environments.';
    } catch (error) { text('sd-library-list', error.message); }
  }
  async function runs() {
    try {
      const data = await call('runs');
      const list = $('sd-run-list');
      list.replaceChildren();
      const jobs = data.jobs || [];
      text('sd-runs-state', jobs.length ? jobs.length + ' recent runs' : 'No runs have been submitted.');
      const validation = $('sd-validation-list');
      validation.replaceChildren();
      for (const job of jobs) {
        const row = item(list, job.id || job.job_id,
          [job.state, job.stage, (job.events_acked || 0) + '/' + (job.events_total || 0) + ' HEC acknowledged', job.error_code || ''].filter(Boolean).join(' · '));
        const evidence = document.createElement('button');
        evidence.type = 'button'; evidence.textContent = 'Inspect evidence';
        evidence.addEventListener('click', async () => {
          try {
            const result = await call('runs/' + encodeURIComponent(job.id));
            const detail = document.createElement('pre');
            detail.textContent = JSON.stringify(result.receipt || result, null, 2);
            const prior = row.querySelector('pre'); if (prior) prior.remove();
            row.append(detail);
          } catch (error) { text('sd-runs-state', error.message); }
        });
        row.append(evidence);
        if (['COMPLETE', 'FAILED', 'NEEDS_RECONCILIATION'].includes(job.state)) {
          item(validation, job.id, [job.qualification_status || 'NOT_RUN', job.events_acked + '/' + job.events_total + ' HEC acknowledged', job.error_code || ''].filter(Boolean).join(' · '));
        }
        const controls = document.createElement('div');
        controls.className = 'sd-actions';
        const allowed = ['PREPARING', 'INGESTING', 'VALIDATING'].includes(job.state) ? ['pause', 'cancel'] :
          job.state === 'PAUSED' ? ['resume', 'cancel'] :
          job.state === 'QUEUED' ? ['cancel'] :
          ['FAILED', 'CANCELLED'].includes(job.state) ? ['retry'] : [];
        for (const action of allowed) {
          const button = document.createElement('button');
          button.type = 'button';
          button.textContent = action[0].toUpperCase() + action.slice(1);
          button.addEventListener('click', async () => {
            button.disabled = true;
            try { await call(action, 'POST', {job_id: job.id || job.job_id}); await runs(); await refresh(); }
            catch (error) { text('sd-runs-state', error.message); button.disabled = false; }
          });
          controls.append(button);
        }
        row.append(controls);
      }
      if (!jobs.length) validation.textContent = 'No native qualification results yet.';
    } catch (error) { text('sd-runs-state', error.message); }
  }
  async function approve() {
    if ($('sd-approve-phrase').value.trim() !== 'APPROVE LAB INGESTION') {
      text('sd-approve-result', 'Type APPROVE LAB INGESTION to confirm the exact destination.');
      return;
    }
    try {
      const tls_server_names = {}, tls_leaf_pins = {};
      for (const row of document.querySelectorAll('#sd-tls-rows .sd-tls-row')) {
        const endpoint = row.querySelector('[data-tls="endpoint"]').value.trim();
        const name = row.querySelector('[data-tls="name"]').value.trim();
        const pin = row.querySelector('[data-tls="pin"]').value.replaceAll(':', '').trim().toLowerCase();
        if (!endpoint || !name || !/^[0-9a-f]{64}$/.test(pin)) throw Error('Each TLS row needs an endpoint, certificate name, and 64-character SHA-256 fingerprint.');
        if (tls_server_names[endpoint]) throw Error('Each TLS endpoint can appear only once.');
        tls_server_names[endpoint] = name; tls_leaf_pins[endpoint] = pin;
      }
      const result = await call('destinations', 'POST', {
        connection_id: 'primary', classification: 'dedicated_lab',
        approved_indexes: [$('sd-approve-index').value.trim()],
        hec_url: $('sd-hec-url').value.trim(), hec_input_name: $('sd-hec-input').value.trim(),
        manager_url: $('sd-manager-url').value.trim(),
        indexer_urls: $('sd-indexer-urls').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean),
        retention_ceiling_seconds: Number($('sd-retention-ceiling').value),
        max_events_per_second: Number($('sd-rate-limit').value),
        tls_server_names, tls_leaf_pins,
        confirmation: 'APPROVE LAB INGESTION'
      });
      text('sd-approve-result', result.status + ' · run preflight before ingestion.');
      await refresh();
    } catch (error) { text('sd-approve-result', error.message); }
  }

  document.querySelectorAll('.sd-tabs button').forEach(button => button.addEventListener('click', () => {
    tab(button.dataset.tab);
    if (button.dataset.tab === 'runs') runs();
  }));
  $('sd-form').addEventListener('submit', async event => {
    event.preventDefault();
    text('sd-form-message', 'Preparing preview…');
    try {
      const preview = await call('preview', 'POST', params());
      text('sd-form-message', 'Preview ready; no events indexed.');
      text('sd-preview-state', preview.environment_id + ' · ' + preview.event_count + ' events · ' + preview.scenario_count + ' scenarios · ' + preview.raw_bytes + ' raw bytes');
      const summary = $('sd-preview-summary'), warnings = $('sd-preview-warnings'), samples = $('sd-preview-samples');
      summary.replaceChildren(); warnings.replaceChildren(); samples.replaceChildren();
      item(summary, 'Destination', preview.connection.name + ' · authorization required');
      item(summary, 'Retention target', 'Effective policy must be verified; physical expiration is not guaranteed');
      item(summary, 'Estimated ingestion license', preview.estimated_license_bytes + ' raw bytes before Splunk overhead');
      item(summary, 'Planned indexes', preview.planned_indexes.length ? preview.planned_indexes.join(', ') : 'None approved; preview only');
      for (const warning of preview.warnings) item(warnings, 'Compatibility warning', warning);
      for (const source of preview.sources) {
        const div = document.createElement('div');
        div.className = 'sd-sample';
        const heading = document.createElement('strong');
        heading.textContent = source.sourcetype + ' · ' + source.event_count + ' events · TA ' + source.ta_status;
        const fields = document.createElement('small');
        fields.textContent = 'Expected fields: ' + Object.entries(source.expected_fields).map(([name, type]) => name + ' (' + type + ')').join(', ');
        const pre = document.createElement('pre');
        pre.textContent = source.raw;
        div.append(heading, fields, pre);
        samples.append(div);
      }
      tab('preview');
    } catch (error) { text('sd-form-message', error.message); }
  });
  $('sd-save').addEventListener('click', async () => {
    try {
      const result = await call('definitions', 'POST', params());
      savedId = result.environment_id;
      text('sd-form-message', 'Saved ' + savedId);
      updateStart(); refresh(); library();
    } catch (error) { text('sd-form-message', error.message); }
  });
  $('sd-start').addEventListener('click', async () => {
    try {
      const result = await call('start', 'POST', {environment_id: savedId,
        connection_id: $('sd-form').elements.namedItem('connection_id').value,
        index_name: $('sd-run-index').value});
      text('sd-form-message', 'Queued ' + (result.id || result.job_id));
      tab('runs'); runs(); refresh();
    } catch (error) { text('sd-form-message', error.message); }
  });
  $('sd-approve').addEventListener('click', approve);
  $('sd-add-tls').addEventListener('click', () => {
    const rows = $('sd-tls-rows');
    if (rows.childElementCount >= 10) { text('sd-approve-result', 'At most ten TLS endpoints may be pinned.'); return; }
    const row = document.createElement('div'); row.className = 'sd-tls-row';
    for (const [key, label, placeholder] of [
      ['endpoint', 'Endpoint URL', 'https://splunk.example:8089'],
      ['name', 'Certificate name', 'SplunkServerDefaultCert'],
      ['pin', 'SHA-256 leaf fingerprint', '64 hexadecimal characters']]) {
      const wrapper = document.createElement('label'); wrapper.textContent = label;
      const input = document.createElement('input'); input.dataset.tls = key; input.placeholder = placeholder; input.autocomplete = 'off';
      wrapper.append(input); row.append(wrapper);
    }
    const remove = document.createElement('button'); remove.type = 'button'; remove.textContent = 'Remove';
    remove.addEventListener('click', () => row.remove()); row.append(remove); rows.append(row);
  });
  $('sd-review-risks').addEventListener('click', async () => {
    try {
      const result = await call('risk-review', 'POST', {connection_id: 'primary', confirmation: $('sd-risk-phrase').value.trim()});
      text('sd-risk-result', result.status + ' · run preflight again.');
      readyEnvironmentId = ''; await refresh();
    } catch (error) { text('sd-risk-result', error.message); }
  });
  $('sd-check-capabilities').addEventListener('click', capabilities);
  $('sd-run-index').addEventListener('change', updateStart);
  modeSelect.addEventListener('change', () => {
    selected.clear(); savedId = ''; updateStart();
    if (modeSelect.value === 'ADVERSARIAL') $('sd-form').elements.namedItem('complexity').value = 'ADVERSARIAL';
    text('sd-selection', modeSelect.value === 'REAL' || modeSelect.value === 'FICTIONAL' ?
      'Select one to ten available source profiles from the catalog.' :
      'Mixed and adversarial modes choose coherent source combinations automatically.');
    sources();
  });
  let sourceTimer;
  $('sd-source-query').addEventListener('input', () => { clearTimeout(sourceTimer); sourceTimer = setTimeout(sources, 200); });
  let libraryTimer;
  $('sd-library-query').addEventListener('input', () => { clearTimeout(libraryTimer); libraryTimer = setTimeout(library, 200); });
  refresh(); sources(); library(); runs();
  setInterval(() => { refresh(); if (document.querySelector('[data-panel="runs"].active')) runs(); }, 5000);
})();
