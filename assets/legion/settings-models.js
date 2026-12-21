/* The walkthrough uses the same saved pairs and assignment controls as the model library. */
let walkModelGraph = {};
let walkModelVersion = '';
let walkModelKey = 'OLLAMA_MODEL_QUERY_WRITER';
let walkModelSaving = false;
let walkAskSaved = {};
let walkAskDraft = null;
let walkModelError = '';
const walkExpandedStages = new Set();
const walkPrimaryRoles = {
  planning: ['OLLAMA_MODEL_QUERY_PLANNER', 'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK'],
  generation: ['OLLAMA_MODEL_QUERY_WRITER', 'REGEX_SME_MODEL', 'OLLAMA_MODEL_QUERY_REPAIR'],
  peer_review: ['OLLAMA_MODEL_PEER_REVIEWER', 'OLLAMA_MODEL_PEER_REVIEWER_2'],
  analysis: ['OLLAMA_MODEL_EVIDENCE_REVIEWER', 'OLLAMA_MODEL_FINAL_SUMMARY'],
};

function walkModelKeys() {
  return Object.keys(cfgEnvKeyToAdvancedInput);
}

function walkModelInputs() {
  return {...cfgReadAdvancedValues(), REGEX_SME_HOST: cfgReadValue('cfg-regex-host')};
}

function walkModelDirtyKeys(values) {
  return [...walkModelKeys(), 'REGEX_SME_MODE', 'REGEX_SME_HOST'].filter(key => {
    if (String(values[key] || '') !== String(cfgSavedPayloadState[key] || '')) return true;
    const pair = values.role_assignments?.[key];
    return pair?.connection_id !== cfgSavedPayloadState.role_assignments?.[key]?.connection_id;
  });
}

function walkModelFreshness() {
  const snapshot = cfgHealthSnapshot;
  if (snapshot?.unavailable || (snapshot?.config_version && walkModelVersion && walkModelVersion !== snapshot.config_version)) return 'unknown';
  if (snapshot?.checking) return 'checking';
  if (!snapshot?.checked_at) return 'saved';
  const age = Date.now() - Date.parse(snapshot.checked_at);
  return Number.isFinite(age) && age >= -1000 && age < (snapshot.stale_after_seconds || 120) * 1000 && !snapshot.stale ? 'current' : 'stale';
}

function walkModelsState() {
  if (!cfgSavedFingerprint) return {health: 'new', dirty: false, ready: false};
  const dirty = Boolean(walkAskDraft) || walkModelDirtyKeys(walkModelInputs()).length > 0;
  const hasProvider = walkConnectionsHasProvider();
  const fresh = walkModelFreshness();
  const selections = walkModelKeys().map(key => cfgRoleSelection(key, cfgSavedModelValues));
  const ready = hasProvider && selections.some(item => item.model);
  let health = ready ? fresh : 'new';
  if (health === 'current') {
    const states = walkModelKeys().map((key, index) => cfgRoleModelHealth(key, selections[index]));
    health = states.every(state => state === 'available') && cfgModelActivation.status === 'active' ? 'verified'
      : states.some(state => ['unavailable','missing'].includes(state)) ? 'failed' : states.includes('unknown') ? 'unknown' : 'saved';
  }
  if (ready && cfgLibraryCheckError && fresh !== 'checking') health = 'unknown';
  return {health, dirty, ready, verificationDetail:walkVerificationDetail('models',health,cfgHealthSnapshot,walkModelVersion), message: walkModelError || (dirty ? 'Unsaved model assignments' : ready ? 'Assignments saved' : 'Connect a model provider to assign roles')};
}

function walkModelAvailability(key, selection) {
  if (!walkConnectionsHasProvider()) return 'Connect a model provider';
  if (!selection.model) return 'Unassigned';
  const fresh = walkModelFreshness();
  if (fresh === 'checking') return 'Checking…';
  if (fresh === 'unknown') return 'Verification unavailable';
  if (fresh === 'stale') return 'Recheck availability';
  if (fresh !== 'current') return 'Availability unverified';
  return {available: 'Available', unavailable: 'Provider unavailable', missing: 'Missing on provider'}[cfgRoleModelHealth(key, selection)] || 'Availability unverified';
}

function walkModelShowRole(key, focus) {
  walkModelKey = key;
  walkModelsUpdate();
  if (focus) document.getElementById('walk-model-role-detail').scrollIntoView({block:'nearest'});
}

function walkModelsFocusTarget(id) {
  const key = walkModelKeys().find(key => cfgEnvKeyToAdvancedInput[key] === id);
  if (!key) return false;
  walkModelKey = key;
  if (cfg$('walk-model-pillars')) {
    walkModelsUpdate();
    cfg$('walk-model-pillars').querySelector('[data-walk-role="' + CSS.escape(key) + '"]')?.focus();
  }
  return true;
}

function walkModelsInit() {
  if (cfg$('walk-model-pillars')) return;
  const panel = cfg$('models').querySelector('.cfg-panel');
  const heading = panel.querySelector('.cfg-section-heading');
  heading.querySelector('.cfg-step-objective').textContent = 'Follow the model roles through a LangGraph investigation.';
  const summary = heading.querySelector('.cfg-library-summary');
  heading.after(summary);
  const status = document.createElement('span');
  status.id = 'walk-model-check-state';
  status.setAttribute('role','status');
  cfg$('cfg-library-assigned').after(status);
  const pillars = document.createElement('div');
  pillars.id = 'walk-model-pillars';
  const detail = document.createElement('section');
  detail.id = 'walk-model-role-detail';
  detail.setAttribute('aria-label','Selected role');
  detail.innerHTML = '<div class="wm-role-line"><strong id="wm-role-name"></strong><span id="wm-role-steps"></span><span id="wm-role-provider"></span><button type="button" class="btn-secondary" id="walk-change-model">Change model</button></div><div class="wm-role-sub"><code id="wm-role-tag"></code><span id="wm-role-proof"></span></div><details><summary>Role and routing details</summary><p id="wm-role-routing"></p></details>';
  summary.after(pillars,detail);
  cfg$('walk-change-model').onclick = () => cfgOpenLibraryRoleEditor(walkModelKey, false);
  const library = document.createElement('details');
  library.id = 'walk-model-library';
  library.innerHTML = '<summary>Browse model library</summary>';
  detail.after(library);
  library.append(cfg$('cfg-model-library'),cfg$('cfg-model-installation-advanced'));
  const ask = document.createElement('section');
  ask.id = 'walk-ask-model';
  ask.setAttribute('aria-labelledby','walk-ask-heading');
  ask.innerHTML = '<div class="wm-ask-heading"><h2 id="walk-ask-heading">Ask Model</h2><button type="button" id="walk-ask-change" class="btn-secondary">Change model</button></div><dl><div><dt>Model</dt><dd id="walk-ask-tag"></dd></div><div><dt>Connection</dt><dd id="walk-ask-connection"></dd></div><div><dt>Availability</dt><dd id="walk-ask-status"></dd></div></dl><dialog id="walk-ask-dialog" aria-labelledby="walk-ask-picker-title"><h3 id="walk-ask-picker-title">Change Ask Model</h3><div id="walk-ask-picker"></div><div class="cfg-library-editor-actions"><button type="button" id="walk-ask-apply">Apply to draft</button><button type="button" id="walk-ask-cancel" class="btn-secondary">Cancel</button></div></dialog>';
  library.after(ask);
  cfg$('walk-ask-change').onclick = walkOpenAskPicker;
  const buttons = ['cfg-library-apply','cfg-model-details-apply','cfg-family-reset'];
  buttons.forEach(id => cfg$(id)?.addEventListener('click', () => {walkModelsUpdate(); walkSync();}));
  pillars.addEventListener('click',event => {
    const role = event.target.closest('[data-walk-role]');
    if (role) return walkModelShowRole(role.dataset.walkRole, true);
    const more = event.target.closest('[data-walk-family]');
    if (more) {
      const id = more.dataset.walkFamily;
      if (walkExpandedStages.has(id)) walkExpandedStages.delete(id); else walkExpandedStages.add(id);
      walkModelsUpdate();
    }
  });
  walkModelsUpdate();
}

function walkOpenAskPicker() {
  const dialog = cfg$('walk-ask-dialog');
  const items = cfgLibraryModels().filter(item =>
    walkAskSaved.local_connections?.includes(item.connection.id) &&
    !/(:cloud|-cloud)$/i.test(item.model) && !cfgLegacyFallbackChoice(item.model,item.connection.id));
  const selection = walkAskDraft || walkAskSaved;
  const selected = cfgAssignmentToken(selection.connection_id,selection.model_id);
  const apply = cfg$('walk-ask-apply');
  const allowed = items.map(item => ({...item, disabled:['missing','unavailable'].includes(item.health),
    reason:['missing','unavailable'].includes(item.health) ? item.healthLabel : ''}));
  apply.disabled = true;
  const picker = window.LegionModelPicker.mount(cfg$('walk-ask-picker'), {
    id:'walk-ask-select', label:'Search local models', items:allowed, value:selected,
    onChange:() => {apply.disabled = false;}, onCancel:() => dialog.close()
  });
  apply.onclick = () => {
    const item = allowed.find(row => row.token === picker.getValue() && !row.disabled);
    if (!item) return;
    const pair = {connection_id:item.connection.id,model_id:item.model};
    walkAskDraft = pair.connection_id === walkAskSaved.connection_id && pair.model_id === walkAskSaved.model_id ? null : pair;
    walkModelError = '';
    dialog.close();
    walkModelsUpdate();
    walkSync();
  };
  cfg$('walk-ask-cancel').onclick = () => dialog.close();
  dialog.addEventListener('close', () => {picker.destroy();cfg$('walk-ask-change').focus();}, {once:true});
  dialog.showModal();
  picker.focus();
}

function walkAskUpdate() {
  if (!walkConnectionsHasProvider()) {
    cfg$('walk-ask-tag').textContent = 'Unassigned';
    cfg$('walk-ask-connection').textContent = 'No saved provider';
    cfg$('walk-ask-status').textContent = 'Connect a model provider';
    cfg$('walk-ask-change').disabled = true;
    return;
  }
  const selection = walkAskDraft || walkAskSaved;
  const connection = cfgConnection(selection.connection_id);
  cfg$('walk-ask-tag').textContent = selection.model_id || 'Unassigned';
  cfg$('walk-ask-connection').textContent = connection?.display_name || walkAskSaved.connection_name || 'No local connection';
  const reason = !walkAskDraft && walkAskSaved.unavailable_reason;
  cfg$('walk-ask-status').textContent = reason || walkModelAvailability('ASK_MODEL', {
    connection_id:selection.connection_id, model:selection.model_id, endpoint:cfgRoleEndpoint(connection?.base_url)
  });
  cfg$('walk-ask-change').disabled = walkModelSaving || !walkAskSaved.local_connections?.length;
}

function walkModelsUpdate() {
  const pillars = cfg$('walk-model-pillars');
  if (!pillars || !cfgSavedFingerprint) return;
  walkAskUpdate();
  const values = walkModelInputs();
  const state = walkModelsState();
  const modelsConfigured = walkConnectionsHasProvider();
  const availability = {new:'Provider needed',saved:'Availability unverified',verified:'Availability verified',failed:'Check assignments',stale:'Availability check expired',checking:'Checking…',unknown:'Verification unavailable'};
  const status = cfg$('walk-model-check-state');
  status.textContent = cfgLibraryChecking || cfgHealthSnapshot?.checking ? 'Checking availability…' : availability[state.health];
  status.dataset.status = state.health;
  const selected = cfgRoleSelection(walkModelKey, values);
  const stages = cfgLibraryCategories.filter(category => category.id !== 'all');
  const metadata = {...cfgLibraryMetadata,...(cfgHealthSnapshot?.model_library_metadata || {})};
  const html = stages.map(stage => {
    const keys = cfgCategoryRoleKeys(stage.id);
    const preferred = walkPrimaryRoles[stage.id].filter(key => keys.includes(key));
    const expanded = walkExpandedStages.has(stage.id);
    const visible = expanded ? [...preferred,...keys.filter(key => !preferred.includes(key))] : preferred;
    if (keys.includes(walkModelKey) && !visible.includes(walkModelKey)) visible.push(walkModelKey);
    const family = cfgFamilySpec().find(family => family.id === stage.id);
    const cards = visible.map(key => {
      const role = cfgRoleSelection(key, values);
      const name = modelsConfigured && role.model ? metadata[role.model]?.display_name || cfgFriendlyModel(role.model) : 'Unassigned';
      const inherited = key === 'REGEX_SME_MODEL' && role.mode === 'inherit';
      const info = walkModelAvailability(key, role);
      const title = [cfgStageLabel(key),inherited ? 'Inherits SPL Writer' : '',role.model,info].filter(Boolean).join(' · ');
      const logo = modelsConfigured && role.model ? cfgLibraryLogo({metadata:{...metadata[role.model],model_id:role.model}}) : cfgLibraryRoleIcon(stage,key);
      return '<button type="button" class="wm-role" data-walk-role="'+cfgEscape(key)+'" aria-pressed="'+(key === walkModelKey)+'" title="'+cfgEscape(title)+'"><span class="wm-role-logo">'+logo+'</span><span class="wm-role-copy"><strong>'+cfgEscape(cfgStageLabel(key))+'</strong><span>'+cfgEscape(inherited ? 'Inherits SPL Writer' : name)+'</span>'+(expanded ? '<small>'+cfgEscape(info)+'</small>' : '')+'</span></button>';
    }).join('');
    return '<section class="wm-stage" data-stage="'+stage.id+'" style="--wm-accent:'+cfgEscape(stage.color)+'"><h2>'+cfgLibraryIcon(stage)+cfgEscape(stage.label)+'</h2><p>'+cfgEscape(family?.description || '')+'</p><div class="wm-role-list">'+cards+'</div><button class="wm-more btn-secondary" type="button" data-walk-family="'+stage.id+'" aria-expanded="'+expanded+'">'+(expanded ? 'Show overview' : 'View roles')+' <span aria-hidden="true">'+(expanded ? '▴' : '›')+'</span></button></section>';
  }).join('');
  if (pillars._rendered !== html) {
    const active = document.activeElement;
    const focusKey = active?.dataset.walkRole, focusFamily = active?.dataset.walkFamily;
    pillars.innerHTML = html;
    pillars._rendered = html;
    if (focusKey || focusFamily) pillars.querySelector(focusKey ? '[data-walk-role="'+CSS.escape(focusKey)+'"]' : '[data-walk-family="'+CSS.escape(focusFamily)+'"]')?.focus({preventScroll:true});
  }
  const stage = stages.find(stage=>stage.id === cfgLibraryCategoryFor(walkModelKey));
  cfg$('walk-model-role-detail').style.setProperty('--wm-accent', stage?.color || 'var(--aurora-focus)');
  cfg$('wm-role-name').textContent = cfgStageLabel(walkModelKey);
  const steps = walkModelGraph[walkModelKey] || [];
  cfg$('wm-role-steps').textContent = steps.map(step=>step.label).join(' / ') || 'Graph step unavailable';
  cfg$('wm-role-steps').title = steps.map(step=>step.node).join(' / ');
  cfg$('wm-role-provider').textContent = modelsConfigured ? cfgConnection(selected.connection_id)?.display_name || selected.connection_id || 'Ollama' : 'No saved provider';
  cfg$('wm-role-tag').textContent = modelsConfigured ? selected.model || 'Unassigned' : 'Unassigned';
  cfg$('wm-role-proof').textContent = [selected.mode==='inherit'?'Inherits SPL Writer':'',modelsConfigured ? walkModelAvailability(walkModelKey, selected) : 'Connect a model provider'].filter(Boolean).join(' · ');
  cfg$('wm-role-routing').textContent = [steps.map(step=>step.node).join(' / '),cfgRoleDescriptions[walkModelKey]].filter(Boolean).join(' · ');
  cfg$('walk-change-model').disabled = !modelsConfigured || walkModelSaving;
  cfg$('cfg-library-assigned').textContent = (modelsConfigured ? walkModelKeys().filter(key=>cfgRoleSelection(key,cfgSavedModelValues).model).length : 0)+' assigned roles';
}

function walkModelsDiscard() {
  walkAskDraft = null;
  const mode = cfgSavedModelValues.REGEX_SME_MODE || 'inherit';
  walkModelKeys().forEach(key => {
    const selection = cfgRoleSelection(key, cfgSavedModelValues);
    const value = cfgModelConnections.length ? cfgAssignmentToken(selection.connection_id,selection.model) : selection.model;
    cfgSetValue(cfgEnvKeyToAdvancedInput[key],key === 'REGEX_SME_MODEL' && mode === 'inherit' ? '' : value);
  });
  cfgSetValue('cfg-regex-mode', mode);
  cfgSetValue('cfg-regex-host', cfgSavedModelValues.REGEX_SME_HOST || '');
  walkModelError = '';
  cfgMarkDraftState();
  walkModelsUpdate();
}

async function walkModelsSave() {
  if (walkModelSaving) return false;
  const submitted = walkModelInputs();
  const keys = walkModelDirtyKeys(submitted);
  const ask = walkAskDraft;
  if (!keys.length && !ask) return true;
  walkModelSaving = true;
  walkModelError = '';
  try {
    const problem = keys.length && cfgDraftModelError(submitted);
    if (problem) throw new Error(problem);
    const payload = {scope:'models', values:{}, previous_assignments:{}};
    const named = Boolean(cfgModelConnections.length);
    if (ask) {
      payload.ask_model = ask;
      payload.previous_ask_model = {connection_id:walkAskSaved.connection_id,model_id:walkAskSaved.model_id};
    }
    if (named && keys.length) payload.role_assignments = {};
    keys.forEach(key => {
      if (key in cfgEnvKeyToAdvancedInput) {
        if (named && submitted.role_assignments[key]) payload.role_assignments[key] = submitted.role_assignments[key];
        if (cfgSavedRoleAssignments[key]) payload.previous_assignments[key] = cfgSavedRoleAssignments[key];
        if (!named) payload.values[key] = submitted[key];
      } else payload.values[key] = submitted[key];
    });
    if ('REGEX_SME_MODE' in payload.values) payload.previous_regex_mode = cfgSavedModelValues.REGEX_SME_MODE || 'inherit';
    const response = await legionActivityFetch('/api/config/runtime',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const data = await response.json();
    if (!response.ok || (keys.length && data.model_activation?.status !== 'active')) throw new Error(data.error || 'Could not activate the model assignments.');
    if (data.ask_model) walkAskSaved = data.ask_model;
    if (walkAskDraft === ask) walkAskDraft = null;
    // Reconcile just these inputs. Independent section drafts and edits made during the save survive.
    const latest = walkModelInputs();
    const advanced = {...(data.values || {}),...data.effective_model_assignments,role_assignments:data.role_assignments || {}};
    cfgSavedRoleAssignments = advanced.role_assignments;
    cfgSavedModelValues = advanced;
    cfgApplyModelActivation(data);
    walkModelVersion = data.health?.config_version || '';
    walkConnectionsSnapshot(data);
    walkModelGraph = data.model_role_steps || walkModelGraph;
    const savedPairs = {};
    walkModelKeys().forEach(key => {
      const saved = cfgRoleSelection(key, advanced);
      const inherited = key === 'REGEX_SME_MODEL' && saved.mode === 'inherit';
      cfgSavedPayloadState[key] = inherited ? '' : saved.model;
      if (named && !inherited && saved.model) savedPairs[key] = {connection_id:saved.connection_id,model_id:saved.model};
      if (latest[key] === submitted[key] && latest.role_assignments?.[key]?.connection_id === submitted.role_assignments?.[key]?.connection_id) {
        cfgSetValue(cfgEnvKeyToAdvancedInput[key],inherited ? '' : named ? cfgAssignmentToken(saved.connection_id,saved.model) : saved.model);
      }
    });
    if (named) cfgSavedPayloadState.role_assignments = savedPairs;
    for (const [key,id] of [['REGEX_SME_MODE','cfg-regex-mode'],['REGEX_SME_HOST','cfg-regex-host']]) {
      cfgSavedPayloadState[key] = advanced[key] || (key === 'REGEX_SME_MODE' ? 'inherit' : '');
      if (latest[key] === submitted[key]) cfgSetValue(id,cfgSavedPayloadState[key]);
    }
    cfgSavedFingerprint = cfgPayloadFingerprint(cfgSavedPayloadState);
    cfgApplySavedHealth(data.health);
    cfgMarkDraftState();
    window.dispatchEvent(new Event('legion:configuration-saved'));
    return true;
  } catch (error) {
    walkModelError = error.message + ' Your model edits are retained.';
    throw new Error(walkModelError);
  } finally {
    walkModelSaving = false;
    walkModelsUpdate();
    walkSync();
  }
}
