// A switch keeps the connection identity. The server checks and commits the role plan in one request.
let wcSwitchReceipt = null;

function wcIsSwitch(editor) {
  return editor?.saved && editor.hasSwitchRoles && cfgRunner(editor.saved) === 'ollama' && cfgRunner(editor.row) === 'vllm';
}

function wcSwitchRoleCount(roles) {
  return new Set(roles.map(row => row.role)).size;
}

function wcSwitchOptions(ids, selected) {
  return '<option value="">Choose a served model</option>' + ids.map(id =>
    '<option value="'+cfgEscape(id)+'" '+(id===selected?'selected':'')+'>'+cfgEscape(id)+'</option>').join('');
}

function wcSwitchChecks(result) {
  const labels = [
    ['connectivity','Endpoint reachable','Endpoint'],
    ['discovery','Models discovered','Discovery'],
    ['generation','Generation passed','Generation'],
    ['role_checks','Role checks passed','Role checks']
  ];
  return '<ul class="wc-switch-checks" aria-label="Verification results">'+labels.map(([key,pass,title])=>{
    const check=result?.checks?.[key];
    const failed=['error','fail'].includes(check?.status);
    const status=check?.status==='pass'?'pass':failed?'error':'pending';
    const label=status==='pass'?pass:failed?title+' failed':title+' pending';
    return '<li data-check="'+key+'" data-status="'+status+'"><span aria-hidden="true">'+
      (status==='pass'?'✓':failed?'!':'○')+'</span>'+label+'</li>';
  }).join('')+'</ul>';
}

function wcSwitchMapping(e) {
  if (!e.plan?.model_ids?.length || !e.plan.roles?.length) return '';
  const rows = e.plan.roles;
  const ids = e.plan.model_ids;
  const rowChoice = row => {
    const key = row.mapping_key || row.role;
    if (row.inherits_from) return '<span class="wc-inherit">Inherits '+cfgEscape(cfgStageLabel(row.inherits_from))+'</span>';
    return '<select data-switch-map="'+cfgEscape(key)+'" aria-label="vLLM model for '+cfgEscape(row.label)+'">'+
      wcSwitchOptions(ids,e.mapping[key])+'</select>';
  };
  return '<section class="wc-switch-map"><h3 tabindex="-1">Map roles to vLLM models</h3>'+
    '<p>Exact matches are filled in. Choose a served model for each remaining role.</p>'+
    '<div class="wc-switch-bulk">'+wcButton('select-unmatched','Select unmatched roles')+'<label>Model for selected roles<select data-switch-bulk>'+
    wcSwitchOptions(ids,e.bulkModel)+'</select></label>'+wcButton('apply-mapping','Apply to selected roles')+'</div>'+
    '<table><thead><tr><th scope="col">Role</th><th scope="col">Current model</th><th scope="col">Available vLLM model</th></tr></thead><tbody>'+
    rows.map(row=>{
      const key=row.mapping_key || row.role;
      const label=cfgEscape(row.label);
      return '<tr><th scope="row">'+(row.inherits_from?label:'<label><input type="checkbox" data-switch-select="'+
        cfgEscape(key)+'" '+(e.selectedRoles.has(key)?'checked':'')+' aria-label="Select '+label+' for bulk mapping">'+label+'</label>')+
        '</th><td data-label="Current model"><code>'+cfgEscape(row.current_model)+'</code></td><td data-label="vLLM model">'+rowChoice(row)+'</td></tr>';
    }).join('')+'</tbody></table></section>';
}

function wcSwitchProposed(e) {
  if (e.conflict || e.outdated) return 'Review required';
  if (e.result?.state==='mapping_required') return 'Mapping required';
  if (e.result?.state==='failed') return 'Verification failed';
  return 'Awaiting verification';
}

function wcSwitchReason(reason) {
  const descriptions = {
    provider_authentication_failed:'vLLM rejected the API key.',
    provider_timeout:'The vLLM request timed out.',
    provider_connection_failed:'Legion could not reach the vLLM endpoint.',
    provider_response_model_mismatch:'The response named a different model from the requested served ID.',
    provider_response_contract_invalid:'The generated response did not match the required output format.',
    provider_malformed_structured_output:'The model returned invalid JSON.',
    role_analytical_plan_invalid:'The generated analytical plan failed the planner’s validator.'
  };
  return descriptions[reason] || String(reason || 'Check failed').replaceAll('_',' ');
}

function wcSwitchFeedback(e) {
  const result=e.result;
  const failures=result?.failures || [];
  const messages = Object.values(result?.checks || {}).filter(check=>['error','fail'].includes(check.status))
    .map(check=>check.message).filter(Boolean);
  return wcSwitchChecks(result)+'<div class="wc-switch-feedback" role="status" tabindex="-1">'+
    (e.feedback?'<p>'+cfgEscape(e.feedback)+'</p>':'')+
    (failures.length?'<ul>'+failures.map(f=>'<li><strong>'+cfgEscape(f.label || f.role)+'</strong> · <code>'+
      cfgEscape(f.model_id)+'</code> — '+cfgEscape(wcSwitchReason(f.reason))+'</li>').join('')+'</ul>':
      messages.map(msg=>'<p>'+cfgEscape(wcSwitchReason(msg))+'</p>').join(''))+'</div>';
}

function wcSwitchForm(e) {
  const name=cfgEscape(e.saved.display_name);
  const current=cfgConnection(e.saved.id);
  const roles=e.plan?.roles || wcSetup.switch_roles?.[e.row.id] || [];
  const count=wcSwitchRoleCount(roles);
  const preset=cfgRunnerPresets.find(p=>p.id==='vllm');
  return '<section class="wc-card wc-editor wc-switch" style="--wc-accent:'+preset.color+'"><header>'+wcIcon('vllm')+
    '<h2>Switch '+name+' to vLLM</h2><span class="wc-draft">● Unsaved draft</span></header>'+
    '<div class="wc-switch-comparison"><div><strong>Currently serving: '+cfgEscape(current?.display_name || 'Connection removed')+'</strong>'+
    (current?'<span data-switch-current-status>'+wcBadge(current.id)+'</span>':'')+
    '<code>'+cfgEscape(current?.base_url || '')+'</code></div><div><strong>Proposed: vLLM</strong>'+
    '<span class="wc-badge wc-proposed-state" data-state="'+cfgEscape(e.result?.state || '')+'">'+wcSwitchProposed(e)+'</span></div></div>'+
    '<details class="wc-switch-roles" '+(e.impactOpen?'open':'')+'><summary>'+count+' role'+(count===1?'':'s')+' will move</summary>'+
    '<ul>'+roles.map(r=>'<li>'+cfgEscape(r.label)+(r.inherits_from?' · inherits '+cfgEscape(cfgStageLabel(r.inherits_from)):'')+'</li>').join('')+
    '</ul></details><p class="wc-serving-note">'+(e.conflict?'Review the new saved settings before starting another switch.':name+' continues serving until verification and save succeed.')+'</p>'+
    wcRunnerField('vllm')+wcField('API base URL','base_url',e.row.base_url,wcGuide.vllm[2],'url')+
    wcField('API key (optional)','api_key',e.row.api_key || '','Key for this vLLM endpoint','password')+
    '<div class="wc-switch-results">'+wcSwitchFeedback(e)+'</div>'+wcSwitchMapping(e)+'</section>';
}

function wcResetSwitchProof(e, resetPlan) {
  e.result=null;
  e.feedback='';
  if (resetPlan) {
    e.plan=null;
    e.mapping={};
    e.selectedRoles=new Set();
    e.bulkModel='';
  }
}

function wcSwitchInputs(e) {
  const root=wcRoot.querySelector('.wc-switch');
  if (!root) return;
  const proposed=root.querySelector('.wc-proposed-state');
  proposed.textContent=wcSwitchProposed(e);
  proposed.dataset.state=e.result?.state || '';
  root.querySelector('.wc-switch-results').innerHTML=wcSwitchFeedback(e);
  if (!e.plan) root.querySelector('.wc-switch-map')?.remove();
  const current=root.querySelector('[data-switch-current-status]');
  if (current) current.innerHTML=wcBadge(e.saved.id);
  const bulk=root.querySelector('[data-wc-action=apply-mapping]');
  if (bulk) {
    bulk.disabled=!e.selectedRoles.size || !e.bulkModel;
    bulk.textContent=e.selectedRoles.size?'Apply to '+e.selectedRoles.size+' selected '+(e.selectedRoles.size===1?'role':'roles'):'Apply to selected roles';
    root.querySelector('[data-wc-action=select-unmatched]').disabled=!e.plan.roles.some(r=>!r.inherits_from && !e.mapping[r.mapping_key || r.role]);
  }
}

function wcSelectUnmatched() {
  const e=wcEditor;
  if (!wcIsSwitch(e) || !e.plan) return;
  e.selectedRoles.clear();
  for (const box of wcRoot.querySelectorAll('[data-switch-select]')) {
    box.checked=!e.mapping[box.dataset.switchSelect];
    if (box.checked) e.selectedRoles.add(box.dataset.switchSelect);
  }
  wcSwitchInputs(e);
}

function wcChangeMapping(input) {
  const e=wcEditor;
  if (!wcIsSwitch(e) || !e.plan) return;
  if (input.hasAttribute('data-switch-map')) {
    e.mapping[input.dataset.switchMap]=input.value;
    wcResetSwitchProof(e,false);
  } else if (input.hasAttribute('data-switch-select')) {
    if (input.checked) e.selectedRoles.add(input.dataset.switchSelect);
    else e.selectedRoles.delete(input.dataset.switchSelect);
  } else if (input.hasAttribute('data-switch-bulk')) {
    e.bulkModel=input.value;
  } else return;
  wcSwitchInputs(e);
  walkSync();
}

function wcBulkMapping() {
  const e=wcEditor;
  if (!wcIsSwitch(e) || !e.selectedRoles.size || !e.bulkModel) return;
  for (const select of wcRoot.querySelectorAll('[data-switch-map]')) {
    if (e.selectedRoles.has(select.dataset.switchMap)) {
      select.value=e.bulkModel;
      e.mapping[select.dataset.switchMap]=e.bulkModel;
    }
  }
  wcResetSwitchProof(e,false);
  wcSwitchInputs(e);
  walkSync();
}

function wcSwitchState(e) {
  const missing=e.plan?.roles?.filter(r=>!r.inherits_from && !e.mapping[r.mapping_key || r.role]).length || 0;
  return {
    saveLabel:'Verify and switch',savingLabel:'Verifying…',
    saveDisabled:!e.row.base_url.trim() || !!e.conflict || missing>0,
    message:e.conflict?'Serving connection changed. Discard to return to the saved view.':
      e.outdated?'Saved settings changed. Verify again to review the latest roles.':
      missing?'Choose models for '+missing+' remaining '+(missing===1?'assignment':'assignments'):
      e.result?.state==='failed'?'Verification failed · draft retained':'Switch pending verification',
    savingMessage:'Checking the vLLM endpoint and affected roles…'
  };
}

function wcSwitchReceiptCard() {
  const receipt=wcSwitchReceipt;
  if (!receipt || receipt.revision!==wcSetup.switch_revision) return '';
  const count=wcSwitchRoleCount(receipt.roles);
  return '<section class="wc-card wc-switch-receipt" role="status"><header>'+wcIcon('vllm')+
    '<div><h2>Switched to vLLM</h2><p>New investigations use '+cfgEscape(receipt.name)+
    ' for '+count+' '+(count===1?'role':'roles')+'. In-flight investigations keep their assignments.</p></div></header>'+
    wcSwitchChecks(receipt)+'</section>';
}

function wcApplySwitchSnapshot(data) {
  const previous=walkModelInputs();
  const draftKeys=walkModelDirtyKeys(previous);
  const previousHost=cfgReadValue('cfg-ollama-host');
  const hostWasEdited=previousHost!==cfgSavedHost;
  cfgApplyProviderConfiguration(data);
  cfgSavedModelValues={...data.values,...data.effective_model_assignments,role_assignments:cfgSavedRoleAssignments};
  cfgApplyModelActivation(data);
  walkModelGraph=data.model_role_steps || walkModelGraph;
  cfgPopulateModelOptions(data.ollama_available_models || []);
  walkModelsDiscard();
  const inputs=walkModelInputs();
  for (const key of [...walkModelKeys(),'REGEX_SME_MODE','REGEX_SME_HOST','role_assignments'])
    cfgSavedPayloadState[key]=inputs[key];
  cfgSetValue('cfg-ollama-host',data.values.OLLAMA_HOST);
  cfgSavedHost=cfgReadValue('cfg-ollama-host');
  cfgSavedPayloadState.OLLAMA_HOST=cfgSavedHost;
  if (hostWasEdited) cfgSetValue('cfg-ollama-host',previousHost);
  for (const key of draftKeys) {
    const pair=previous.role_assignments?.[key];
    const control=cfgEnvKeyToAdvancedInput[key] || {REGEX_SME_MODE:'cfg-regex-mode',REGEX_SME_HOST:'cfg-regex-host'}[key];
    if (control) cfgSetValue(control,pair?cfgAssignmentToken(pair.connection_id,pair.model_id):previous[key]);
  }
  cfgSavedFingerprint=cfgPayloadFingerprint(cfgSavedPayloadState);
  cfgApplySavedHealth(data.health);
  cfgMarkDraftState();
}

async function wcRefreshSwitchSource(e) {
  const response=await legionActivityFetch('/api/config/runtime');
  if (!response.ok) throw new Error('Could not refresh the saved role assignments. Try again.');
  const data=await response.json();
  wcApplySwitchSnapshot(data);
  const saved=cfgConnection(e.row.id);
  wcResetSwitchProof(e,true);
  e.conflict=!saved || cfgRunner(saved)!=='ollama' || saved.enabled===false;
  if (!e.conflict) e.saved=saved;
  e.outdated=false;
  e.switchRevision=wcSetup.switch_revision;
  e.feedback=e.conflict?'Another operator changed the serving connection. Your draft is retained for review.':
    'The saved configuration changed. Review the updated roles, then verify again.';
}

async function wcSubmitSwitch(e) {
  if (e.switchRevision!==wcSetup.switch_revision || e.outdated) {
    await wcRefreshSwitchSource(e);
    return;
  }
  if (e.conflict) throw new Error('The serving connection changed. Discard to review the saved settings.');
  // Only submit the fields edited here. Other saved options may have changed in another tab.
  const row={
    id:e.saved.id,runner:'vllm',provider_type:cfgRunnerProvider('vllm'),
    display_name:e.saved.display_name==='Primary Ollama'?'Primary vLLM':e.saved.display_name,
    base_url:e.row.base_url,api_key:e.row.api_key || '',api_key_action:e.row.api_key?'replace':'clear'
  };
  let result;
  try {
    result=await wcRequest('/api/config/model-providers',{action:'verify_switch',connection:row,expected_revision:e.switchRevision,mapping:e.mapping});
  } catch(err) {
    if (err.status!==409) throw err;
    await wcRefreshSwitchSource(e);
    return;
  }
  e.result=result;
  if (result.state==='switched') {
    wcApplySwitchSnapshot(result.snapshot);
    wcSwitchReceipt={name:row.display_name,roles:result.roles,checks:result.checks,revision:wcSetup.switch_revision};
    wcRecord(row.id,wcSetup.provider_revision,'verified','Switch verified.',Date.now());
    wcObserved.set(row.id,{version:wcSetup.provider_revision,ids:result.model_ids,time:Date.now()});
    wcEditor=null;
    wcAdding=false;
    window.dispatchEvent(new Event('legion:configuration-saved'));
  } else {
    if (!['mapping_required','failed'].includes(result.state)) throw new Error('Unexpected verification response. Review the serving connection before retrying.');
    if (result.model_ids?.length) {
      e.plan=result;
      e.mapping={};
      for (const r of result.roles || []) if (!r.inherits_from && r.model_id) e.mapping[r.mapping_key || r.role]=r.model_id;
    }
    e.feedback=result.state==='mapping_required'?'Choose a vLLM model for the unmatched roles, then verify and switch.':
      'Verification failed. '+e.saved.display_name+' is still serving.';
  }
}
