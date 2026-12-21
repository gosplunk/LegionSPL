// The settings renderer supplies the saved provider registry, role pairs and health service.
const wcGuide = {
  ollama: ['Ollama server', 'Server address', 'http://ollama-host:11434', 'local models', 'Ollama native API'],
  vllm: ['Served model API', 'API base URL', 'http://vllm-host:8000/v1', 'served model IDs', 'OpenAI-compatible API'],
  llama_cpp: ['GGUF server', 'API base URL', 'http://llama-host:8080/v1', 'served model IDs', 'llama.cpp server'],
  lm_studio: ['Desktop server', 'API base URL', 'http://desktop-host:1234/v1', 'loaded model IDs', 'LM Studio local server'],
  localai: ['Local API server', 'API base URL', 'http://localai-host:8080/v1', 'served model IDs', 'LocalAI API'],
  openai_compatible: ['Custom API base URL', 'API base URL', 'https://model-host/v1', 'served model IDs', 'OpenAI-compatible API']
};
const wcIcons = {
  box: '<path d="m16 2 12 7v14l-12 7-12-7V9Zm0 14 12-7M16 16 4 9m12 7v14"/>',
  search: '<circle cx="13" cy="13" r="9"/><path d="m20 20 9 9"/>'
};
const wcStatus = {new:'Set up', saved:'Saved · unverified', verified:'✓ Connected', stale:'◷ Recheck', failed:'! Check failed', checking:'Checking…', unknown:'Verification unavailable'};
let wcSetup = {}, wcSavedSplunk = {}, wcHealth = null, wcEditor = null, wcAdding = false, wcSaving = false;
let wcHealthVersion, wcRoot, wcOptional, wcFocusReturn, wcHealthTimer;
const wcObserved = new Map();
const wcChecks = new Map();
const wcProbeTasks = new Map();

function walkConnectionsSnapshot(data) {
  if (data.connection_setup) {
    wcSetup = {...data.connection_setup};
    if (wcIsSwitch(wcEditor) && !wcSaving && wcEditor.switchRevision!==wcSetup.switch_revision) {
      wcResetSwitchProof(wcEditor,true);
      wcEditor.outdated=true;
      wcSwitchInputs(wcEditor);
    }
  }
  if (!data.connection_setup && data.model_connections) wcSetup.provider_ids = data.model_connections.map(row => row.id);
  if (data.values) {
    wcSavedSplunk = Object.fromEntries(['SPLUNK_MCP_URL','SPLUNK_BASE_URL','SPLUNK_WEB_URL','SPLUNK_LAB_BEARER_TOKEN'].map(key => [key, data.values[key] || '']));
  }
  if (data.health) {wcHealth = data.health; wcHealthVersion = data.health.config_version; walkModelVersion = wcHealthVersion;}
}
function wcProviders() {
  return cfgModelConnections.filter(row => wcSetup.provider_ids?.includes(row.id));
}
function walkConnectionsHasProvider() { return wcProviders().some(row => row.enabled !== false); }
function wcTime(snapshot) {
  return Date.parse(snapshot?.checked_at || '') || 0;
}
function wcHealthRow(id) {
  if (!wcHealthVersion || wcHealth?.config_version !== wcHealthVersion) return null;
  if (id === 'splunk') return wcHealth.checks?.find(row => row.id === 'splunk-mcp');
  const connection = cfgConnection(id);
  return wcHealth.connections?.find(row => row.connection_id === id && row.provider === connection?.provider_type &&
    row.host?.replace(/\/+$/, '') === connection.base_url.replace(/\/+$/, ''));
}
function wcEvidence(id) {
  if (wcHealth?.config_version && wcHealth.config_version !== wcHealthVersion) return 'unknown';
  const local = wcChecks.get(id);
  const version = id === 'splunk' ? wcSetup.splunk_revision : wcSetup.provider_revision;
  const row = wcHealthRow(id);
  const serverTime = wcTime(wcHealth);
  const ttl = (wcHealth?.stale_after_seconds || 120) * 1000;
  if (local?.version === version && Date.now() - local.time < ttl &&
      (!row || wcHealth?.checking || local.time >= serverTime)) return local.status;
  if (wcHealth?.unavailable) return 'unknown';
  if (wcHealth?.checking) return 'checking';
  if (!row || !serverTime) return serverTime && wcHealth?.status === 'unknown' ? 'unknown' : 'saved';
  if (wcHealth.stale || Date.now() - serverTime >= ttl) return 'stale';
  if (row.status === 'pass') return 'verified';
  return ['error','fail','warning'].includes(row.status) ? 'failed' : 'unknown';
}
const walkLastVerification = new Map();
function walkVerificationDetail(section, health, snapshot, version) {
  if ((snapshot?.config_version && version && snapshot.config_version !== version) || snapshot?.config_changed) {
    return 'Saved configuration changed. Reload Settings to review it.';
  }
  if (snapshot?.checked_at && !snapshot.checking && !snapshot.stale && !snapshot.unavailable) {
    const labels = {verified:'Verified', failed:'Check failed', unknown:'Availability unknown'};
    if (labels[health]) walkLastVerification.set(section, {version, label:labels[health], at:snapshot.checked_at});
  }
  const last = walkLastVerification.get(section);
  return ['checking','unknown'].includes(health) && last && last.version === version
    ? 'Last check: ' + last.label + ' · ' + new Date(last.at).toLocaleTimeString() : '';
}
function wcDirty() {
  if (!wcEditor) return false;
  const e = wcEditor;
  if (e.kind === 'splunk') return Object.keys(e.row).some(key => e.row[key] !== e.original[key]);
  return e.remove || !e.saved || cfgProviderFingerprint(e.row) !== cfgProviderFingerprint(e.saved);
}
function walkConnectionsState() {
  const rows = wcProviders().filter(row => row.enabled !== false);
  const ready = rows.length > 0 && !!wcSetup.splunk_saved;
  const evidence = rows.map(row => wcEvidence(row.id));
  if (wcSetup.splunk_saved) evidence.push(wcEvidence('splunk'));
  const health = !evidence.length ? 'new' : wcHealth?.checking && wcHealth.config_version === wcHealthVersion ? 'checking'
    : evidence.includes('failed') ? 'failed' : evidence.includes('unknown') ? 'unknown' : evidence.includes('stale') ? 'stale'
    : ready && evidence.every(status => status === 'verified') ? 'verified' : 'saved';
  const dirty = wcDirty();
  return {dirty, ready, health, verificationDetail:walkVerificationDetail('connections',health,wcHealth,wcHealthVersion), busy:wcSaving || !!wcEditor?.probing, message: dirty ? '1 unsaved connection' : evidence.length ? 'All changes saved' : 'No saved connections',...(wcIsSwitch(wcEditor)?wcSwitchState(wcEditor):{})};
}
function wcBadge(id) {
  const status = wcEvidence(id);
  return '<span class="wc-badge" data-wc-health="'+status+'">'+wcStatus[status]+'</span>';
}
function wcIcon(name) {
  const preset = cfgRunnerPresets.find(item => item.id === name);
  const svg = preset ? cfgRunnerIcon(preset) : '<svg viewBox="0 0 32 32" aria-hidden="true">'+wcIcons[name]+'</svg>';
  return '<span class="wc-icon" style="--wc-accent:'+(preset?.color || '#22d5ed')+'">'+svg+'</span>';
}
function wcButton(action, text, primary = false) {
  return '<button type="button" class="'+(primary ? 'wc-primary' : 'wc-button')+'" data-wc-action="'+action+'">'+text+'</button>';
}
function wcRoles(id) {
  return [...new Set([...Object.entries(cfgSavedRoleAssignments),...Object.entries(cfgActiveRoleAssignments)].filter(([,role]) => role.connection_id === id && role.model_id).map(([key]) => cfgStageLabel(key)))];
}
function wcInventory(row) {
  const latest = wcObserved.get(row.id);
  const health = wcHealthRow(row.id);
  if (latest?.version === wcSetup.provider_revision && latest.time >= wcTime(wcHealth)) return latest.ids;
  if (health?.discovery?.status === 'pass') return health.model_ids;
  return null;
}
function wcSummary() {
  const services = wcProviders().map(row => '<div>'+wcIcon(cfgRunner(row))+'<strong>'+cfgEscape(row.display_name)+'</strong>'+wcBadge(row.id)+'</div>');
  if (wcSetup.splunk_saved) services.push('<div>'+wcIcon('search')+'<strong>Splunk Search</strong>'+wcBadge('splunk')+'</div>');
  return services.length ? '<div class="wc-summary">'+services.join('')+'</div>' : '';
}
function wcChoices() {
  return '<section class="wc-card"><header>'+wcIcon('box')+'<div><h2>Model provider</h2><p>Supplies the models that plan, write and review SPL.</p></div>'+
    wcButton('choose','＋ Add model provider',true)+'</header><div class="wc-choice-area"><h3>Choose a provider</h3><div class="wc-choices">'+
    cfgRunnerPresets.map(p => '<button type="button" data-wc-runner="'+p.id+'">'+wcIcon(p.id)+'<span><strong>'+p.name+'</strong><small>'+wcGuide[p.id][0]+'</small></span></button>').join('')+
    '</div></div></section>';
}
function wcSavedCard(row) {
  const runner = cfgRunner(row), guide = wcGuide[runner], ids = wcInventory(row), roles = wcRoles(row.id);
  const status = wcProbeTasks.has(row.id) ? 'Checking endpoint…' : wcChecks.get(row.id)?.feedback || '';
  return '<section class="wc-card" data-wc-id="'+cfgEscape(row.id)+'"><header>'+wcIcon(runner)+'<div><div class="wc-title"><h2>'+cfgEscape(row.display_name)+'</h2>'+wcBadge(row.id)+'</div><p>'+guide[4]+'</p></div>'+wcButton('edit','Edit')+'</header>'+
    '<div class="wc-saved-body"><div class="wc-address"><strong>'+guide[1]+'</strong><code>'+cfgEscape(row.base_url)+'</code></div>'+
    '<div class="wc-inventory"><b>'+(ids ? ids.length+' '+(ids.length===1?guide[3].replace(/s$/,''):guide[3])+' discovered' : row.model_ids?.length ? row.model_ids.length+' saved model IDs' : 'Inventory not checked')+'</b>'+wcButton('refresh','⟳　Refresh inventory')+'</div>'+
    '<div class="wc-actions">'+wcButton('roles',roles.length+' role'+(roles.length===1?'':'s')+' use this connection →')+wcButton('generation','▷　Test generation')+'</div><p class="wc-feedback" role="status">'+cfgEscape(status)+'</p></div></section>';
}
function wcSplunkCard() {
  return '<section class="wc-card wc-splunk"><header>'+wcIcon('search')+'<div><div class="wc-title"><h2>Splunk Search</h2>'+(wcSetup.splunk_saved ? wcBadge('splunk') : '')+'</div><p>Search and metadata access</p></div>'+
    wcButton('splunk',wcSetup.splunk_saved ? 'Manage' : 'Connect Splunk',!wcSetup.splunk_saved)+'</header></section>';
}
function wcField(label,key,value,placeholder='',type='text') {
  return '<label class="wc-field"><span>'+label+'</span><input data-wc-field="'+key+'" type="'+type+'" value="'+cfgEscape(value)+'" placeholder="'+cfgEscape(placeholder)+'" spellcheck="false" autocomplete="'+(type==='password' ? 'new-password' : 'off')+'"></label>';
}
function wcRunnerField(runner) {
  return '<label class="wc-field"><span>Provider</span><select data-wc-field="runner">'+cfgRunnerPresets.map(p=>'<option value="'+p.id+'" '+(p.id===runner?'selected':'')+'>'+p.name+'</option>').join('')+'</select></label>';
}
function wcProviderForm(e) {
  if (wcIsSwitch(e)) return wcSwitchForm(e);
  const row = e.row, runner = cfgRunner(row), preset = cfgRunnerPresets.find(p => p.id === runner), guide = wcGuide[runner];
  const title = e.saved ? 'Edit '+e.saved.display_name : 'New '+preset.name+' connection';
  const roles = e.saved ? wcRoles(row.id) : [];
  return '<section class="wc-card wc-editor" style="--wc-accent:'+preset.color+'"><header>'+wcIcon(runner)+'<h2>'+cfgEscape(title)+'</h2><span class="wc-draft" '+(wcDirty()?'':'hidden')+'>● Unsaved draft</span></header>'+
    wcRunnerField(runner)+
    wcField('Connection name','display_name',row.display_name,'Connection name')+
    wcField(guide[1],'base_url',row.base_url,guide[2],'url')+
    (runner==='ollama' ? '' : wcField('API key (optional)','api_key',row.api_key || '',row.api_key_configured && row.api_key_action!=='clear'?'Saved key · enter to replace':'Optional API key','password'))+
    (row.api_key_configured && row.api_key_action!=='clear' && runner!=='ollama' ? wcButton('clear-key','Clear saved key') : '')+
    '<label class="wc-field"><span>'+(runner==='ollama'?'Local model': 'Served model ID')+'</span><input data-wc-field="model" list="wc-model-ids" value="'+cfgEscape(e.model)+'" placeholder="Test the endpoint or enter an exact model ID"><datalist id="wc-model-ids">'+
    [...new Set([...(e.inventory || []),...(row.model_ids || [])])].map(id=>'<option value="'+cfgEscape(id)+'"></option>').join('')+'</datalist></label>'+
    (runner==='ollama' ? '' : '<details class="wc-extra"><summary>Manual model IDs</summary><label class="wc-field"><span>One model ID per line</span><textarea data-wc-field="model_ids" rows="2">'+cfgEscape((row.model_ids || []).join('\n'))+'</textarea></label></details>')+
    '<div class="wc-actions wc-editor-actions"><span class="wc-roles">'+(roles.length ? cfgEscape(roles.join(' · ')) : 'No roles assigned')+'</span>'+wcButton('probe','▷　Test endpoint',true)+(e.model?wcButton('test','Test generation'):'')+'</div>'+
    '<p class="wc-feedback" role="status">'+cfgEscape(e.feedback || '')+'</p>'+
    (e.saved && !roles.length ? wcButton('remove',e.remove?'Keep connection':'Remove connection') : '')+'</section>';
}
function wcSplunkForm(e) {
  const row = e.row;
  return '<section class="wc-card wc-editor" style="--wc-accent:#26d0ed"><header>'+wcIcon('search')+'<h2>Splunk Search</h2></header>'+
    wcField('Splunk MCP address','SPLUNK_MCP_URL',row.SPLUNK_MCP_URL,'https://splunk-host:8089/services/mcp','url')+
    wcField('Bearer token','SPLUNK_LAB_BEARER_TOKEN',row.SPLUNK_LAB_BEARER_TOKEN===wcTokenMask?'':row.SPLUNK_LAB_BEARER_TOKEN,row.SPLUNK_LAB_BEARER_TOKEN===wcTokenMask?'Saved token · enter to replace':'Paste a bearer token','password')+
    '<details class="wc-extra"><summary>Optional addresses</summary>'+wcField('Management address','SPLUNK_BASE_URL',row.SPLUNK_BASE_URL,'https://splunk-host:8089','url')+
    wcField('Splunk Web address','SPLUNK_WEB_URL',row.SPLUNK_WEB_URL,'https://splunk-host:8000','url')+'</details><div class="wc-actions">'+wcButton('probe','Test connection',true)+'</div>'+
    '<p class="wc-feedback" role="status">'+cfgEscape(e.feedback || '')+'</p></section>';
}
const wcTokenMask = '__KEEP_EXISTING_SPLUNK_TOKEN__';
function walkConnectionsUpdate() {
  if (!wcRoot) return;
  const heading = wcRoot.parentNode.querySelector('.cfg-section-heading');
  heading.querySelector('.cfg-step-objective').textContent = wcIsSwitch(wcEditor) ? 'Verify a new server for your investigation roles.' : wcEditor?.kind==='provider' ? 'Configure a model server.' : walkConnectionsHasProvider() ? 'Where Legion runs models and searches your data.' : 'Connect a model server and Splunk to begin.';
  heading.querySelector('[data-wc-action=add]').hidden = !!wcEditor || wcAdding || !wcProviders().length;
  wcOptional.hidden = !!wcEditor;
  if (wcEditor) wcRoot.innerHTML = (wcIsSwitch(wcEditor)?'':wcSummary())+(wcEditor.kind==='splunk'?wcSplunkForm(wcEditor):wcProviderForm(wcEditor));
  else wcRoot.innerHTML = (wcAdding ? wcSummary() : wcSwitchReceiptCard())+(!wcProviders().length || wcAdding ? wcChoices() : wcProviders().map(wcSavedCard).join(''))+(!wcAdding ? wcSplunkCard() : '');
  if (wcIsSwitch(wcEditor)) wcSwitchInputs(wcEditor);
  if (wcEditor && !wcDirty() || wcAdding && !wcEditor) {
    wcRoot.insertAdjacentHTML('beforeend','<div class="wc-back">'+wcButton('cancel','Back to connections')+'</div>');
  }
  wcRoot.querySelectorAll('button[data-wc-action=refresh]').forEach(button=>button.disabled=wcProbeTasks.has(button.closest('[data-wc-id]').dataset.wcId));
  if (wcEditor) wcRoot.querySelectorAll('[data-wc-action=probe],[data-wc-action=test]').forEach(button=>button.disabled=wcEditor.probing);
}
function wcSync(render = true, focus = '') {
  if (render) walkConnectionsUpdate();
  if (focus) wcRoot.querySelector(focus)?.focus();
  walkSync();
}
function walkConnectionsDiscard() {
  if (wcSaving) return;
  const selector = wcFocusReturn;
  wcEditor = null;
  wcAdding = false;
  wcSync(true);
  if (selector) cfg$('connect').querySelector(selector)?.focus();
}
function wcStartProvider(runner,saved,generation=false) {
  // On first setup the legacy primary's stable identity owns the default role
  // mappings. Claim that slot only for its native Ollama connection.
  const firstSlot = !wcProviders().length && runner==='ollama' && cfgModelConnections.find(row=>row.legacy);
  const draftId = 'connection-'+Array.from(crypto.getRandomValues(new Uint8Array(12)),n=>n.toString(16).padStart(2,'0')).join('');
  const id = saved?.id || firstSlot?.id || draftId;
  const preset = cfgRunnerPresets.find(p=>p.id===runner);
  const inventory = saved ? wcInventory(saved) : [];
  wcSwitchReceipt=null;
  wcEditor = {kind:'provider', saved, hasSwitchRoles:!!wcSetup.switch_roles?.[id]?.length, switchRevision:wcSetup.switch_revision, mapping:{}, selectedRoles:new Set(), revision:0, configRevision:wcSetup.provider_revision, model:generation ? (inventory?.[0] || saved?.model_ids?.[0] || '') : '',
    inventory, row:saved ? {...saved, model_ids:[...(saved.model_ids || [])]} : {
      id,runner,provider_type:cfgRunnerProvider(runner),display_name:runner==='ollama' && firstSlot ? 'Primary Ollama' : preset.name,base_url:'',model_ids:[],enabled:true},
    draftId, feedback:''};
  wcSync(true,generation?'[data-wc-field=model]':'[data-wc-field=display_name]');
}
function wcStartSplunk() {
  const original = wcSetup.splunk_saved ? {...wcSavedSplunk} : Object.fromEntries(Object.keys(wcSavedSplunk).map(key => [key,'']));
  wcEditor = {kind:'splunk',original,row:{...original},revision:0,configRevision:wcSetup.splunk_revision};
  wcSync(true,'[data-wc-field=SPLUNK_MCP_URL]');
}
function wcInput(input) {
  const e = wcEditor, key = input.dataset.wcField;
  if (!e || !key) return;
  e.revision++;
  e.probing = false;
  e.feedback = '';
  const row = e.row;
  if (key==='runner') {
    wcResetSwitchProof(e,true);
    const preset = cfgRunnerPresets.find(p=>p.id===input.value);
    if (!e.saved && (row.display_name===cfgRunnerPresets.find(p=>p.id===row.runner)?.name || row.display_name==='Primary Ollama')) row.display_name=preset.name;
    if (!e.saved) row.id = input.value==='ollama' && !wcProviders().length && wcSetup.implicit_provider_id ? wcSetup.implicit_provider_id : e.draftId;
    row.runner=input.value;
    row.provider_type=cfgRunnerProvider(row.runner);
    row.base_url='';
    row.api_key='';
    row.api_key_action=row.api_key_configured?'clear':'retain';
    row.model_ids=[];
    e.model='';
    e.inventory=[];
    wcSync(true,'[data-wc-field=runner]');
    return;
  }
  if (key==='model') e.model = input.value;
  else if (key==='model_ids') row.model_ids=[...new Set(input.value.split('\n').map(id=>id.trim()).filter(Boolean))];
  else row[key] = input.value;
  if (key==='api_key') row.api_key_action = input.value ? 'replace' : row.api_key_configured?'clear':'retain';
  if (key==='base_url' || key==='SPLUNK_MCP_URL') {
    const secret = key==='base_url'?'api_key':'SPLUNK_LAB_BEARER_TOKEN';
    if (key==='base_url') {
      row.api_key_action = row.api_key_configured?'clear':'retain';
      row.model_ids=[]; e.inventory=[]; e.model='';
      wcRoot.querySelector('#wc-model-ids')?.replaceChildren();
      const manualIds=wcRoot.querySelector('[data-wc-field=model_ids]');
      if (manualIds) manualIds.value='';
      const modelInput = wcRoot.querySelector('[data-wc-field=model]');
      if (modelInput) modelInput.value='';
    }
    row[secret]='';
    const field = wcRoot.querySelector('[data-wc-field="'+secret+'"]');
    if (field) {field.value='';field.placeholder=key==='base_url'?'Optional API key':'Enter a token for this endpoint';}
  }
  if (wcIsSwitch(e)) {
    wcResetSwitchProof(e,true);
    wcSwitchInputs(e);
    wcSync(false);
    return;
  }
  wcRoot.querySelector('.wc-feedback').textContent='';
  const badge=wcRoot.querySelector('.wc-draft');
  if (badge) badge.hidden=!wcDirty();
  let test=wcRoot.querySelector('[data-wc-action=test]');
  if (!test && e.model) {
    wcRoot.querySelector('.wc-editor-actions').insertAdjacentHTML('beforeend',wcButton('test','Test generation'));
    test=wcRoot.querySelector('[data-wc-action=test]');
  }
  if (test) test.hidden=!e.model;
  wcRoot.querySelectorAll('[data-wc-action=test],[data-wc-action=probe]').forEach(button=>button.disabled=false);
  wcSync(false);
}
async function wcRequest(path,payload) {
  const response=await legionActivityFetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const data=await response.json();
  if (!response.ok) {
    const error=new Error(data.error || 'The request failed. Try again.');
    error.status=response.status;
    throw error;
  }
  return data;
}
function wcRecord(id,version,status,feedback,time) {
  wcChecks.set(id,{version,status,feedback,time});
}
async function wcProbe(action, saved) {
  const e = saved ? null : wcEditor;
  const isSplunk = e?.kind==='splunk';
  const row = {...(saved || e.row)};
  const id = isSplunk?'splunk':row.id;
  const version = e?.configRevision || wcSetup.provider_revision;
  const rev = e?.revision;
  const task = {};
  if (e) { if (e.probing) return; e.probing=true; e.feedback='Checking endpoint…'; }
  else { if (wcProbeTasks.has(id)) return; wcProbeTasks.set(id,task); }
  wcSync();
  try {
    const data = isSplunk ? await wcRequest('/api/config/validate',{scope:'splunk',values:row,connection_draft:true,expected_revision:version}) :
      await wcRequest('/api/config/model-providers',{action,connection:row,...(action==='test'?{model_id:e.model}:{})});
    if (e && (wcEditor!==e || e.revision!==rev)) return;
    if (version !== (isSplunk ? wcSetup.splunk_revision : wcSetup.provider_revision)) return;
    const time=Date.now();
    const good = isSplunk ? data.checks?.find(check=>check.name==='splunk_mcp')?.status==='ok' :
      data.checks?.[action==='test'?'generation':'discovery']?.status==='pass';
    let feedback;
    if (isSplunk) feedback = good?'Splunk MCP authentication verified.':'Splunk MCP check failed. Check the address and token.';
    else {
      const checks = Object.entries(data.checks || {}).filter(([,check])=>check.status!=='skipped');
      const checkLabels = {connectivity:'Endpoint',discovery:'Discovery',generation:'Generation',structured_output:'Structured output',role_output_contract:'Role output'};
      const statusLabels = {pass:'passed',error:'failed',fail:'failed',unknown:'unknown'};
      feedback = checks.map(([key,check])=>(checkLabels[key] || key)+' '+(statusLabels[check.status] || check.status)).join(' · ')+'.';
      if (!good) feedback += action==='test'?' Check the model ID and endpoint.':' Check the server address and credentials.';
      if (data.checks?.discovery?.status==='pass') {
        const ids = data.model_ids || [];
        if (e) {e.inventory=ids; e.row.model_ids=ids;}
        else wcObserved.set(id,{version,ids,time});
        feedback = ids.length+' '+wcGuide[cfgRunner(row)][3]+' discovered. '+feedback;
      }
      if (e && action==='test' && good && !e.row.model_ids.includes(e.model)) e.row.model_ids=[...e.row.model_ids,e.model];
    }
    if (e) e.feedback=feedback;
    if (saved || (isSplunk && !wcDirty()) || (e?.saved && cfgProviderCheckIdentity(row)===cfgProviderCheckIdentity(e.saved))) wcRecord(id,version,good?'verified':'failed',feedback,time);
  } catch(error) {
    if (e && (wcEditor!==e || e.revision!==rev)) return;
    if (e) e.feedback=error.message;
    else wcRecord(id,version,'failed',error.message,Date.now());
  } finally {
    if (e && wcEditor===e && e.revision===rev) { e.probing=false; wcSync(true,'[data-wc-action=probe]'); }
    if (!e && wcProbeTasks.get(id)===task) {wcProbeTasks.delete(id); if (!wcEditor) wcSync(); else walkSync();}
  }
}
async function walkConnectionsSave() {
  if (wcSaving || !wcEditor || !wcDirty()) return;
  if (wcEditor.probing) throw new Error('Wait for the connection check to finish before saving.');
  const e = wcEditor;
  wcSaving = true;
  wcRoot.inert = true;
  try {
    if (wcIsSwitch(e)) {
      await wcSubmitSwitch(e);
      wcSync();
      return;
    }
    let data;
    if (e.kind==='splunk') {
      if (!e.row.SPLUNK_MCP_URL.trim()) throw new Error('Enter the Splunk MCP address.');
      data=await wcRequest('/api/config/runtime',{scope:'splunk_connection',values:e.row,expected_revision:e.configRevision});
      cfgApplySecretState(data.secret_state);
      for (const [key,id] of Object.entries({SPLUNK_MCP_URL:'cfg-splunk-mcp',SPLUNK_BASE_URL:'cfg-splunk-base',SPLUNK_WEB_URL:'cfg-splunk-web',SPLUNK_LAB_BEARER_TOKEN:'cfg-splunk-token'})) {
        cfgSetValue(id,data.values[key]); cfgSavedPayloadState[key]=data.values[key];
      }
      cfgTokenMasked=!!data.secret_state?.splunk_token_present; cfgShowMaskedTokenEditor(); cfgRefreshTokenState();
      cfgSavedFingerprint=cfgPayloadFingerprint(cfgSavedPayloadState);
    } else {
      const row=e.row;
      if (!row.base_url.trim() && !e.remove) throw new Error('Enter the model server address.');
      const rows=cfgModelConnections.filter(item=>item.id!==row.id && item.id!==wcSetup.implicit_provider_id);
      if (!e.remove) {
        // Keep the registry order so adding or editing a secondary preserves the primary.
        const index=cfgModelConnections.findIndex(item=>item.id===row.id);
        rows.splice(index<0?rows.length:index,0,row);
      }
      data=await wcRequest('/api/config/model-providers',{action:'save',connections:rows,expected_revision:e.configRevision});
    }
    walkConnectionsSnapshot(data);
    cfgApplyProviderConfiguration(data);
    cfgMarkDraftState();
    wcEditor=null; wcAdding=false;
    window.dispatchEvent(new Event('legion:configuration-saved'));
    wcSync();
  } catch(error) {
    e.feedback=error.message;
    wcSync();
    throw error;
  } finally {
    wcRoot.inert=false;
    wcSaving=false;
    if (wcIsSwitch(wcEditor)) {
      const target=e.result?.state==='mapping_required'?'.wc-switch-map h3':'.wc-switch-feedback';
      wcRoot.querySelector(target)?.focus();
    }
  }
}
function walkConnectionsInit() {
  if (wcRoot) return;
  const panel=cfg$('connect').querySelector('.cfg-panel'), heading=panel.querySelector('.cfg-section-heading');
  wcRoot=document.createElement('div'); wcRoot.id='wc-content'; heading.after(wcRoot);
  heading.insertAdjacentHTML('beforeend',wcButton('add','＋　Add provider'));
  wcOptional=document.createElement('details'); wcOptional.className='wc-optional';
  wcOptional.innerHTML='<summary>Optional integrations <span> /　Splunk Companion App</span></summary>';
  wcRoot.after(wcOptional); wcOptional.append(cfg$('cfg-companion'),cfg$('cfg-inference-nodes'));
  panel.querySelector('.cfg-service-list').hidden=true;
  cfg$('cfg-connection-options').hidden=true;
  panel.classList.add('wc-ready');
  panel.addEventListener('click',event=>{
    const button=event.target.closest('[data-wc-action],[data-wc-runner]');
    if (!button || wcSaving) return;
    const runner=button.dataset.wcRunner;
    const id=button.closest('[data-wc-id]')?.dataset.wcId;
    const saved=cfgConnection(id);
    if (runner) { wcFocusReturn='[data-wc-runner='+runner+']';wcStartProvider(runner);return; }
    const action=button.dataset.wcAction;
    if (action==='select-unmatched') wcSelectUnmatched();
    if (action==='apply-mapping') wcBulkMapping();
    if (action==='add' || action==='choose') {wcAdding=true;wcFocusReturn='[data-wc-action=add]';wcSync(true,'[data-wc-runner]');}
    if (action==='edit' || action==='generation') {wcFocusReturn='[data-wc-id="'+id+'"] [data-wc-action=edit]';wcStartProvider(cfgRunner(saved),saved,action==='generation');}
    if (action==='splunk') {wcFocusReturn='[data-wc-action=splunk]';wcStartSplunk();}
    if (action==='cancel') {
      if (!wcDirty() || window.confirm('Discard your unsaved connection edits?')) walkConnectionsDiscard();
    }
    if (action==='roles') cfg$('cfg-lane-nav').querySelector('[data-section=models]').click();
    if (action==='refresh') wcProbe('discover',saved);
    if (action==='probe' || action==='test') wcProbe(action==='probe'?'discover':'test');
    if (action==='clear-key') {wcEditor.row.api_key_action='clear';wcEditor.row.api_key='';wcEditor.revision++;wcSync();}
    if (action==='remove') {wcEditor.remove=!wcEditor.remove;wcEditor.revision++;wcEditor.feedback=wcEditor.remove?'Save connections to remove this provider.':'';wcSync();}
  });
  wcRoot.addEventListener('input',event=>wcInput(event.target));
  wcRoot.addEventListener('change',event=>wcChangeMapping(event.target));
  wcRoot.addEventListener('toggle',event=>{
    if (wcIsSwitch(wcEditor) && event.target.matches('.wc-switch-roles')) wcEditor.impactOpen=event.target.open;
  },true);
  window.LegionHealth?.subscribe(snapshot=>{
    if (!snapshot?.config_version && !snapshot?.unavailable) return;
    // A forced refresh first republishes its last snapshot with checking=true.
    // The commit response already contains health scoped to the newly saved values.
    if (snapshot.checking && wcHealthVersion && snapshot.config_version!==wcHealthVersion) return;
    wcHealth=snapshot;
    if (wcIsSwitch(wcEditor) && !wcSaving && wcHealthVersion && snapshot.config_version!==wcHealthVersion) {
      wcResetSwitchProof(wcEditor,true);
      wcEditor.outdated=true;
      wcSwitchInputs(wcEditor);
    }
    if (!wcEditor) wcSync();
    else {
      const badge=wcRoot.querySelector('[data-switch-current-status]');
      if (badge) badge.innerHTML=wcBadge(wcEditor.saved.id);
      walkSync();
    }
  });
  wcHealthTimer=window.setInterval(()=>{if (!document.hidden) {
    if (!wcEditor) wcRefreshBadges();
    else {
      const badge=wcRoot.querySelector('[data-switch-current-status]');
      if (badge) badge.innerHTML=wcBadge(wcEditor.saved.id);
    }
    walkSync();
  }},10000);
  window.addEventListener('pagehide',()=>clearInterval(wcHealthTimer),{once:true});
  wcSync();
}
// Health alerts and bookmarks may target a control from the earlier Settings form.
function walkConnectionsFocusTarget(id) {
  if (!wcRoot || wcSaving || wcDirty()) return false;
  if (['cfg-splunk-mcp','cfg-splunk-token','cfg-splunk-base','cfg-splunk-web'].includes(id)) {
    wcStartSplunk();
    const key = {'cfg-splunk-mcp':'SPLUNK_MCP_URL','cfg-splunk-token':'SPLUNK_LAB_BEARER_TOKEN',
      'cfg-splunk-base':'SPLUNK_BASE_URL','cfg-splunk-web':'SPLUNK_WEB_URL'}[id];
    const control = wcRoot.querySelector('[data-wc-field="'+key+'"]');
    if (control.closest('details')) control.closest('details').open=true;
    control.focus();
    return true;
  }
  if (id==='cfg-model-providers' || id==='cfg-ollama-host') {
    (wcRoot.querySelector('[data-wc-action=edit]') || wcRoot.querySelector('[data-wc-runner]'))?.focus();
    return true;
  }
  return false;
}
function wcRefreshBadges() {
  wcRoot.querySelectorAll('[data-wc-id]').forEach(card=>{
    const badge=card.querySelector('[data-wc-health]');
    const status=wcEvidence(card.dataset.wcId);
    badge.dataset.wcHealth=status;badge.textContent=wcStatus[status];
  });
  const badge=wcRoot.querySelector('.wc-splunk [data-wc-health]');
  if (badge) {const status=wcEvidence('splunk');badge.dataset.wcHealth=status;badge.textContent=wcStatus[status];}
}
