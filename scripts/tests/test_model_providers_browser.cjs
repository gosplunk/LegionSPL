#!/usr/bin/env node
/** Real authenticated provider/runner Settings templates and assets, isolated API fixtures.
 * .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-models-picker
 * node scripts/tests/test_model_providers_browser.cjs /tmp/legion-models-picker
 * Every request is intercepted; no saved installation settings are modified.
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const root=path.resolve(process.argv[2]||'/tmp/legion-models-picker');
const out=path.resolve(process.argv[3]||'/home/operator/LegionSPL/output/playwright/model-providers');
const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),origin='http://settings-fixture.invalid';
const keys=[...new Set(meta.model_role_families.flatMap(f=>f.assignments.flatMap(s=>[s.env_key,...(s.mirror_keys||[])])))];
const writer='OLLAMA_MODEL_QUERY_WRITER',planner='OLLAMA_MODEL_QUERY_PLANNER';
const checks=[],captures=[],sessions=[];fs.mkdirSync(out,{recursive:true});
const check=(name,condition,detail)=>{if(!condition)console.error('FAIL:',name,detail??'');checks.push({name,pass:!!condition,...(detail===undefined?{}:{detail})});};
const row=(s,key)=>s.p.locator(`[data-stage-key="${key}"]`),status=(s,key)=>row(s,key).locator('.cfg-stage-availability');
const clone=x=>JSON.parse(JSON.stringify(x));
const endpoint=value=>{const u=new URL(value);return `${u.protocol}//${u.hostname}${u.port?':'+u.port:''}${u.pathname.replace(/\/$/,'')}`;};
// The approved Model Library is primary; these regressions exercise the
// preserved individual-role controls inside Advanced model configuration.
async function openAdvancedModels(page){
 const advanced=page.locator('#cfg-model-installation-advanced');
 await advanced.waitFor({state:'attached'});
 if(!await advanced.evaluate(el=>el.open))await advanced.locator(':scope > summary').click();
 await page.locator('#cfg-family-grid [data-stage-picker]').first().waitFor({state:'attached'});
}
async function fixture(browser,options={}){
 const values={OLLAMA_HOST:'http://fixture-model-host:11434',SPLUNK_BASE_URL:'https://fixture-splunk:8089',SPLUNK_WEB_URL:'https://fixture-splunk:8000',SPLUNK_MCP_URL:'https://fixture-splunk:8089/services/mcp',SPLUNK_LAB_BEARER_TOKEN:'__KEEP_EXISTING_SPLUNK_TOKEN__',REGEX_SME_MODE:'inherit',REGEX_SME_MODEL:'',...Object.fromEntries(keys.map(k=>[k,'shared-active:latest'])),...(options.health==='missing'?{[writer]:'missing-active:latest'}:{}),...(options.values||{})};
 const connections=[{id:'local',display_name:'Local Ollama',provider_type:'ollama',runner:'ollama',base_url:values.OLLAMA_HOST,model_ids:['shared-active:latest','alternate:latest'],api_key_configured:false},{id:'vllm',display_name:'Lab vLLM',provider_type:'openai_compatible',...(options.compatibleRunner ? {runner:options.compatibleRunner} : {}),base_url:'http://vllm.fixture/proxy/v1',model_ids:['shared-active:latest','org/exact-model.v2'],api_key_configured:true,enabled:options.disabledProvider!==true}];
 let roles=Object.fromEntries(keys.map(key=>[key,{connection_id:'local',model_id:values[key]}]));let activeRoles=clone(roles);
 const session={requests:[],saves:[],errors:[],saveMode:options.saveMode||'success'};sessions.push(session);
 let active={...clone(values),...(options.activeValues||{})};const inventory=[...new Set(['shared-active:latest','alternate:latest',...[...keys,'REGEX_SME_MODEL'].map(k=>active[k]).filter(v=>v&&v!=='missing-active:latest')])];
 function health(){return {connections:connections.map(c=>({connection_id:c.id,host:endpoint(c.base_url),status:options.health==='provider'?'error':'pass',connectivity:{status:options.health==='provider'?'error':'pass'},discovery:{status:'pass'},model_ids:c.model_ids})),status:options.health==='missing'||options.health==='provider'?'error':'healthy',stale:!!options.stale,checking:false,checked_at:new Date(Date.now()-(options.stale?3600000:0)).toISOString(),config_version:'fixture-1',stale_after_seconds:120,issue_count:0,checks:[{id:'host-0',status:options.health==='provider'?'error':'pass',label:'Model host',message:options.health==='provider'?'Model host unavailable':'Model inventory responded'},{id:'splunk-mcp',status:'pass',message:'Authenticated fixture connection'}],models:keys.map(key=>({key,connection_id:activeRoles[key]?.connection_id,model:activeRoles[key]?.model_id || active[key],host:endpoint(values.OLLAMA_HOST),status:!active[key]?'unassigned':options.health==='provider'?'unknown':options.health==='missing'&&key===writer?'missing':'available'})),hosts:[{host:endpoint(values.OLLAMA_HOST),status:options.health==='provider'?'error':'pass',models:options.health==='provider'?[]:inventory}],environment:{present:true,ready:true},regex_sme:{mode:active.REGEX_SME_MODE||'inherit',model:active.REGEX_SME_MODE==='explicit'?active.REGEX_SME_MODEL:active[writer],endpoint:endpoint(values.OLLAMA_HOST),status:options.health==='provider'?'unknown':options.health==='missing'&&active.REGEX_SME_MODE!=='explicit'?'missing':'available'}};}
 function runtime(){return {model_connections:clone(connections),role_assignments:clone(roles),active_role_assignments:clone(activeRoles),values:clone(values),effective_model_assignments:Object.fromEntries(keys.map(k=>[k,values[k]])),active_model_assignments:{...Object.fromEntries(keys.map(k=>[k,active[k]])),REGEX_SME_MODEL:active.REGEX_SME_MODE==='explicit'?active.REGEX_SME_MODEL:active[writer]},model_activation:{status:options.activation||'active',scope:options.scope||'new_investigations_in_this_process',roles:Object.fromEntries([...keys,'REGEX_SME_MODEL'].map(k=>[k,{endpoint:endpoint(connections.find(c=>c.id===activeRoles[k==='REGEX_SME_MODEL'&&active.REGEX_SME_MODE!=='explicit'?writer:k]?.connection_id)?.base_url || active.OLLAMA_HOST),mode:k==='REGEX_SME_MODEL'?(active.REGEX_SME_MODE||'inherit'):'explicit'}]))},model_role_families:meta.model_role_families,recommended_model_assignments:options.recommendations||Object.fromEntries(keys.map(k=>[k,k===planner?'shared-active:latest':'missing-recommendation:latest'])),ollama_available_models:inventory,expected_models:['shared-active:latest'],secret_state:{splunk_token_present:true},health:health(),environment_profile_refresh:{state:'ready',overall_percent:100,summary:{ready:true}},personalization:{state:'ready'},model_stack:{}};}
 const c=await browser.newContext({viewport:options.viewport||{width:1600,height:1100},reducedMotion:'reduce',...(options.touch?{hasTouch:true,isMobile:true}:{})});
 await c.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url());session.requests.push({method:request.method(),path:u.pathname});
  const json=(x,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(x)});
  if(u.origin!==origin)return route.fulfill({contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()}}'});
  if(u.pathname==='/ops/inference-nodes')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'inference_ops.html'))});
  if(u.pathname==='/api/ops/inference-nodes')return json({nodes:[{node:{id:'vllm',display_name:'Lab vLLM',provider_type:'openai_compatible',base_url:'http://vllm.fixture/proxy/v1'},ollama:{reachable:false,supported:false},telemetry:{configured:false,supported:false},tasks:{active:[{model:'org/exact-model.v2',role:'query_writer'}]}}]});
  if(u.pathname==='/configure')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'configure.html'))});
  if(u.pathname.startsWith('/brand/')||u.pathname.startsWith('/assets/legion/')){const name=u.pathname.replace(/^\/(brand|assets\/legion)\//,'');if(!Object.hasOwn(meta.legion_public_assets,name))return route.fulfill({status:404,body:''});return route.fulfill({contentType:meta.legion_public_assets[name],body:fs.readFileSync(path.join(root,'brand',name))});}
  if(u.pathname==='/api/config/runtime'){
   if(request.method()==='POST'){
    const data=request.postDataJSON();session.saves.push(data.values);
    if(session.saveMode==='save-fail')return json({error:'Synthetic persistence failure'},500);
    Object.assign(values,data.values);if(data.role_assignments)roles=clone(data.role_assignments);
    if(session.saveMode==='activation-fail')return json({...runtime(),ok:false,error:'Synthetic activation failure',model_activation:{status:'failed',scope:'new_investigations_in_this_process',error:'Synthetic activation failure',roles:Object.fromEntries([...keys,'REGEX_SME_MODEL'].map(k=>[k,{endpoint:endpoint(connections.find(c=>c.id===activeRoles[k==='REGEX_SME_MODEL'&&active.REGEX_SME_MODE!=='explicit'?writer:k]?.connection_id)?.base_url || active.OLLAMA_HOST),mode:k==='REGEX_SME_MODEL'?'inherit':'explicit'}]))}},500);
    active=clone(values);activeRoles=clone(roles);return json({...runtime(),ok:true,validation:{checks:[],summary:{ok:1,warn:0,error:0}}});
   }
   return json(runtime());
  }
  if(u.pathname==='/api/config/model-providers'){const data=request.postDataJSON();session.providerRequests??=[];session.providerRequests.push(data);if(data.action==='discover')return json({connection_id:data.connection.id,model_ids:session.discoveryMode==='unavailable'?[]:['org/exact-model.v2','org/discovered-model'],checks:{connectivity:{status:'pass',message:'Authenticated synthetic endpoint'},discovery:{status:session.discoveryMode==='unavailable'?'unsupported':'pass',message:session.discoveryMode==='unavailable'?'Discovery unavailable; manual entry supported':'Synthetic discovery succeeded'},generation:{status:'unknown',message:'Not run'},structured_output:{status:'unknown',message:'Not run'}}});if(data.action==='test')return json({connection_id:data.connection.id,model_ids:['org/exact-model.v2'],checks:{connectivity:{status:'pass',message:'Authenticated synthetic endpoint'},discovery:{status:'unsupported',message:'Manual model entry supported'},generation:{status:'pass',message:'Synthetic generation succeeded'},structured_output:{status:'pass',message:'Schema qualified'}}});if(session.providerMode==='fail')return json({error:'Synthetic provider persistence failure'},500);connections.splice(0,connections.length,...data.connections.map(c=>({...c,api_key:undefined,api_key_action:undefined,api_key_configured:c.api_key_action==='clear'?false:c.api_key_action==='replace'||c.api_key_configured})));values.OLLAMA_HOST=connections.find(c=>c.id==='local')?.base_url || values.OLLAMA_HOST;return json({...runtime()});}
  if(u.pathname==='/api/config/validate')return json({ok:true,checks:[],summary:{ok:1,warn:0,error:0},expected_models:['shared-active:latest'],ollama_available_models:inventory});
  if(u.pathname==='/api/config/health')return json(health());
  if(u.pathname==='/api/config/env-refresh')return json({refresh:{state:'ready',overall_percent:100,summary:{ready:true}}});
  if(u.pathname==='/api/session/status')return json({username:'fixture',role:'admin',onboarding_seen:true,activity:{state:'idle'}});
  if(u.pathname==='/api/runtime/ops-summary')return json({connected:true,connection_state:'connected',models_loaded_names:[]});
  if(request.method()!=='GET')return route.fulfill({status:405,body:'Fixture denies undeclared mutations'});
  return json({items:[],models:[],records:[],values:{},status:'ready'});
 });
 const p=await c.newPage();p.on('pageerror',error=>session.errors.push(error.message));
 await p.goto(origin+'/configure?section=models',{waitUntil:'domcontentloaded'});await p.locator('[data-stage-picker]').first().waitFor({state:'attached'});await openAdvancedModels(p);await p.waitForTimeout(350);
 return {c,p,session,get active(){return active;},values};
}
async function screen(s,name){const file=name+'.png';await s.p.screenshot({path:path.join(out,file),fullPage:true});captures.push(file);}
async function text(s,key){return status(s,key).innerText();}
async function select(s,key,value){
 await openAdvancedModels(s.p);const trigger=row(s,key).locator('.cfg-stage-search-trigger');
 if(await trigger.count()){
  await trigger.click();const dialog=s.p.locator('#cfg-library-role-editor');
  if(key==='REGEX_SME_MODEL'&&!value)await dialog.locator('.lmp-inherit').click();
  else{await dialog.locator('.lmp-search').fill('');await dialog.locator(`.lmp-option[data-token="${value}"]`).click();}
  await s.p.locator('#cfg-library-apply').click();await dialog.waitFor({state:'hidden'});
 }else await row(s,key).locator('select').selectOption(value);
}
async function save(s){await s.p.locator('#cfg-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-save')?.textContent==='Save changes');await s.p.waitForTimeout(100);}

async function openProvider(s,id){await s.p.locator(`[data-provider-connection="${id}"]`).click();return s.p.locator(`[data-connection-id="${id}"]`);}
async function chooseRunner(card,value){await card.locator(`.cfg-runner-card[data-runner="${value}"]`).click();}
async function runnerChecks(browser){
 const s=await fixture(browser);await s.p.locator('[data-section="connections"]').click();
 const local=s.p.locator('[data-connection-id="local"]'),card=await openProvider(s,'vllm');
 const runner=card.locator('[data-provider-field="runner"]');
 check('Authoritative model count comes from discovery evidence',await local.locator('[data-provider-model-count]').textContent()==='2 models discovered');
 check('Active role count uses real confirmed mappings',await local.locator('.cfg-provider-role-link').textContent()===`${keys.length} roles assigned →`);
 check('Assigned roles are available in a collapsed compact disclosure',await local.locator('.cfg-provider-assignment').evaluate(el=>el.tagName==='DETAILS'&&!el.open&&/Assigned to/.test(el.querySelector('summary').textContent)));
 check('Saved connection state is explicit',await card.locator('[data-provider-draft-state]').innerText()==='Saved configuration');
 check('Saved Ollama connection keeps Ollama runner',await local.locator('[data-provider-field="runner"]').inputValue()==='ollama');
 check('Legacy compatible connection is not guessed as vLLM from its name or ID',await runner.inputValue()==='openai_compatible');
 const presets=['ollama','vllm','llama_cpp','lm_studio','localai','openai_compatible'];
 check('All six runner choices use accessible native radio inputs',await card.locator('input[type="radio"]').count()===6&&JSON.stringify(await card.locator('.cfg-runner-card').evaluateAll(nodes=>nodes.map(n=>n.dataset.runner)))===JSON.stringify(presets));
 check('Desktop runner chooser uses three columns',await card.locator('.cfg-runner-grid').evaluate(n=>getComputedStyle(n).gridTemplateColumns.split(' ').length===3));
 check('Only the selected connection editor is visible',await s.p.locator('.cfg-provider-card:visible').count()===1);
 check('Named connection tabs expose every configured connection',await s.p.locator('[data-provider-connection]').count()===2);
 check('Graphical runner cards preserve native accessible names',await card.getByRole('radio',{name:/vLLM/}).count()===1&&await card.getByRole('radio',{name:/Other/}).isChecked());
 check('Manual model inventory is in a collapsed disclosure',await card.locator('[data-provider-field="model_ids"]').evaluate(el=>{const d=el.closest('details');return !!d&&!d.open&&/Advanced/i.test(d.querySelector('summary')?.textContent||'');}));
 const originalUrl=await card.locator('[data-provider-field="base_url"]').inputValue();
 const before=s.session.requests.filter(r=>r.method==='POST').length;
 await chooseRunner(card,'vllm');
 check('Choosing vLLM preserves existing endpoint and credentials',await card.locator('[data-provider-field="base_url"]').inputValue()===originalUrl&&await card.locator('[data-provider-field="api_key_action"]').inputValue()==='retain');
 check('Selected runner is not a connectivity claim',await card.locator('.cfg-provider-health').innerText()==='Not checked');
 check('Runner change shows affected roles and unsaved row state',/Unsaved/.test(await card.locator('[data-provider-draft-state]').innerText()));
 check('Runner edit is draft only until explicit save',s.session.requests.filter(r=>r.method==='POST').length===before&&await s.p.locator('#cfg-provider-save').isEnabled());
 await card.locator('[data-provider-revert]').click();
 check('Per-card revert restores saved runner and clears pending state',await runner.inputValue()==='openai_compatible'&&await s.p.locator('#cfg-provider-save').isDisabled());
 await card.locator('[data-provider-discover]').click();await s.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Synthetic discovery succeeded'));
 check('Discovery calls discovery action without choosing or generating a model',s.session.providerRequests.at(-1).action==='discover'&&!s.session.providerRequests.at(-1).model_id&&await card.locator('[data-provider-field="test_model"]').inputValue()==='');
 check('Discovery exposes exact returned IDs for explicit test selection',(await card.locator('[data-provider-field="test_model"] option').allTextContents()).some(text=>text.includes('org/discovered-model')));
 await card.locator('[data-provider-field="test_model"]').selectOption('org/discovered-model');await card.locator('[data-provider-test]').click();await s.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Schema qualified'));
 check('Generation uses selected discovered model rather than first saved ID',s.session.providerRequests.at(-1).action==='test'&&s.session.providerRequests.at(-1).model_id==='org/discovered-model');
 await card.locator('[data-provider-field="test_model"]').selectOption('org/exact-model.v2');
 check('Changing test model invalidates prior qualification',!/Schema qualified/.test(await card.locator('.cfg-provider-checks').textContent()));
 await chooseRunner(card,'vllm');await card.locator('[data-provider-field="test_model"]').selectOption('org/exact-model.v2');await card.locator('[data-provider-test]').click();await s.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Schema qualified'));
 check('vLLM preset uses compatible transport and explicit runner metadata',s.session.providerRequests.at(-1).connection.provider_type==='openai_compatible'&&s.session.providerRequests.at(-1).connection.runner==='vllm');
 await s.p.locator('#cfg-provider-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.startsWith('Connections saved.'));
 check('Saving retains explicit vLLM runner metadata',s.session.providerRequests.at(-1).connections.find(c=>c.id==='vllm').runner==='vllm');
 await s.p.reload({waitUntil:'domcontentloaded'});await s.p.locator('[data-section="connections"]').click();await openProvider(s,'vllm');
 check('Reload preserves vLLM runner and saved endpoint',await runner.inputValue()==='vllm'&&await card.locator('[data-provider-field="base_url"]').inputValue()===originalUrl);
 await screen(s,'providers-vllm-selected');
 const vr=card.getByRole('radio',{name:/vLLM/});await vr.focus();await s.p.keyboard.press('ArrowRight');
 check('Arrow keys change the selected native radio runner',await runner.inputValue()==='llama_cpp');
 await card.locator('[data-provider-revert]').click();
 for(const preset of presets){
  await chooseRunner(card,preset);
  check(preset+': selected runner preserves endpoint',await runner.inputValue()===preset&&await card.locator('[data-provider-field="base_url"]').inputValue()===originalUrl);
  if(await s.p.locator('#cfg-provider-save').isEnabled()){
   await s.p.locator('#cfg-provider-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.startsWith('Connections saved.'));
  }
  await s.p.reload({waitUntil:'domcontentloaded'});await s.p.locator('[data-section="connections"]').click();await openProvider(s,'vllm');
  check(preset+': save and reload retain exact preset and correct transport',await runner.inputValue()===preset&&s.session.providerRequests.filter(r=>r.action==='save').at(-1).connections.find(c=>c.id==='vllm').provider_type===(preset==='ollama'?'ollama':'openai_compatible'));
 }
 await s.c.close();
 const manual=await fixture(browser,{compatibleRunner:'vllm'});await manual.p.locator('[data-section="connections"]').click();const mc=await openProvider(manual,'vllm');manual.session.discoveryMode='unavailable';
 await mc.locator('[data-provider-discover]').click();await manual.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Discovery unavailable'));
 await mc.locator('[data-provider-field="test_model"]').selectOption('__manual__');await mc.locator('[data-provider-field="test_model_manual"]').fill('tenant/model@revision:Q8');await mc.locator('[data-provider-test]').click();await manual.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Schema qualified'));
 check('Unavailable discovery still permits exact manually selected model generation',manual.session.providerRequests.at(-1).model_id==='tenant/model@revision:Q8');
 await screen(manual,'providers-manual-generation');
 await manual.p.evaluate(()=>{const now=Date.now();Date.now=()=>now+121000;});await mc.locator('[data-provider-field="test_model_manual"]').dispatchEvent('input');
 check('Expired successful qualification cannot keep Connected or schema claims',await mc.locator('.cfg-provider-health').innerText()==='Not checked'&&/expired/.test(await mc.locator('.cfg-provider-checks').textContent())&&!/Schema qualified/.test(await mc.locator('.cfg-provider-checks').textContent()));await manual.c.close();
 const guard=await fixture(browser);await guard.p.locator('[data-section="connections"]').click();const gc=await openProvider(guard,'vllm'),url=gc.locator('[data-provider-field="base_url"]'),keyAction=gc.locator('[data-provider-field="api_key_action"]'),keyInput=gc.locator('[data-provider-field="api_key"]');
 const savedUrl=await url.inputValue();await url.fill('http://different.fixture/v1');
 check('Endpoint edit automatically clears saved-key retention',await keyAction.inputValue()==='clear'&&await keyAction.locator('[value="retain"]').evaluate(el=>el.disabled)&&/will not be sent/.test(await gc.locator('.cfg-provider-key-help').innerText()));
 await url.fill(savedUrl);
 check('Restoring original endpoint restores retain and no pending changes',await keyAction.inputValue()==='retain'&&await guard.p.locator('#cfg-provider-save').isDisabled());
 await keyAction.selectOption('replace');await keyInput.fill('synthetic-unsaved-replacement');await url.fill('http://different.fixture/second/v1');
 check('Editing endpoint after entering replacement erases that replacement',await keyInput.inputValue()===''&&await keyAction.inputValue()==='clear');
 await gc.locator('[data-provider-revert]').click();
 check('Revert restores original generic runner, endpoint, and key intent',await gc.locator('[data-provider-field="runner"]').inputValue()==='openai_compatible'&&await url.inputValue()===savedUrl&&await keyAction.inputValue()==='retain'&&await guard.p.locator('#cfg-provider-save').isDisabled());
 const initialCount=await guard.p.locator('.cfg-provider-card').count();await guard.p.locator('#cfg-provider-add').click();const added=guard.p.locator('.cfg-provider-card').last(),addedRunner=added.locator('[data-provider-field="runner"]'),addedUrl=added.locator('[data-provider-field="base_url"]');
 await chooseRunner(added,'vllm');
 check('vLLM example is a placeholder and never an automatically saved URL',await addedUrl.inputValue()===''&&/8000.*v1/.test(await addedUrl.getAttribute('placeholder')));
 await chooseRunner(added,'ollama');
 check('Ollama example is a placeholder and switching does not submit a connection',await addedUrl.inputValue()===''&&/11434/.test(await addedUrl.getAttribute('placeholder'))&&(guard.session.providerRequests || []).length===0);
 await added.locator('[data-provider-revert]').click();check('Reverting a new unsaved connection removes only that draft',await guard.p.locator('.cfg-provider-card').count()===initialCount&&await guard.p.locator('#cfg-provider-save').isDisabled());await guard.c.close();
 const touch=await fixture(browser,{viewport:{width:390,height:844},touch:true});await touch.p.locator('[data-section="connections"]').tap();const tc=await openProvider(touch,'vllm');
 for(const preset of presets){await tc.locator(`.cfg-runner-card[data-runner="${preset}"]`).tap();check('Touch selects '+preset,await tc.locator('[data-provider-field="runner"]').inputValue()===preset);}
 check('Touch layout has no horizontal overflow',await touch.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 check('All narrow runner cards remain within the viewport',await tc.locator('.cfg-runner-card').evaluateAll(nodes=>nodes.every(n=>{const r=n.getBoundingClientRect();return r.left>=0&&r.right<=innerWidth&&n.scrollWidth<=n.clientWidth&&[...n.querySelectorAll('.cfg-runner-copy strong,.cfg-runner-copy>span')].every(t=>t.scrollWidth<=t.clientWidth);})));
 check('Narrow runner chooser uses one readable column',await tc.locator('.cfg-runner-grid').evaluate(n=>getComputedStyle(n).gridTemplateColumns.split(' ').length===1));
 await screen(touch,'providers-narrow');await touch.c.close();
 const stale=await fixture(browser,{stale:true});await stale.p.locator('[data-section="connections"]').click();check('Stale saved health does not show Connected',await stale.p.locator('.cfg-provider-card:visible .cfg-provider-health').innerText()==='Not checked');await stale.c.close();
 const unavailable=await fixture(browser,{health:'provider'});await unavailable.p.locator('[data-section="connections"]').click();check('Selected Ollama runner does not override failed connectivity',await unavailable.p.locator('.cfg-provider-card:visible .cfg-provider-health').innerText()==='Connection failed');await unavailable.c.close();

}

(async()=>{
 const browser=await chromium.launch({headless:process.env.RUNNER_HEADFUL!=='1',executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox']});
 const token=(c,m)=>'@connection:'+encodeURIComponent(c)+':'+encodeURIComponent(m);
 try{
  const s=await fixture(browser);
  check('Provider fixture loads without script errors',s.session.errors.length===0,s.session.errors);
  check('Initial assigned connection and model are active',await text(s,writer)==='Assigned');
  check('Selector displays connection identity',/Local Ollama/.test(await row(s,writer).innerText()));
  check('Model choices are grouped by named connection',await row(s,writer).locator('optgroup').count()===2);
  check('Identical model IDs have distinct assignment values',await row(s,writer).locator('option').evaluateAll(options=>new Set(options.filter(o=>o.textContent.includes('shared-active:latest')).map(o=>o.value)).size)===2);
  await select(s,writer,token('vllm','shared-active:latest'));
  check('Changing only connection is unsaved',await text(s,writer)==='Unsaved');
  check('Inherited regex follows draft connection without Active',await text(s,'REGEX_SME_MODEL')==='Unsaved'&&/Lab vLLM/.test(await row(s,'REGEX_SME_MODEL').innerText()));
  check('Current assignment preserves original connection',/Currently assigned:.*Local Ollama/.test(await row(s,writer).innerText()));
  await select(s,writer,token('local','shared-active:latest'));
  check('Reverting connection clears pending state',await text(s,writer)==='Assigned'&&await s.p.locator('#cfg-save').isDisabled());
  await select(s,writer,token('vllm','org/exact-model.v2'));await save(s);
  check('Successful save sends exact connection and native model ID',s.session.saves.at(-1).role_assignments[writer].connection_id==='vllm'&&s.session.saves.at(-1).role_assignments[writer].model_id==='org/exact-model.v2');
  // Save completion and the matching health render are separate async updates.
  await s.p.waitForFunction(key=>document.querySelector(`[data-stage-key="${key}"] .cfg-stage-availability`)?.dataset.assignmentState==='active',writer,{timeout:5000});
  check('Successful activation displays compatible assignment Active',await text(s,writer)==='Assigned',await row(s,writer).innerText());
  check('Regex inherit preserves compatible connection after save',await text(s,'REGEX_SME_MODEL')==='Assigned'&&/Lab vLLM/.test(await row(s,'REGEX_SME_MODEL').innerText()));
  await select(s,'REGEX_SME_MODEL',token('local','alternate:latest'));await save(s);
  check('Explicit regex retains own connection',s.session.saves.at(-1).role_assignments.REGEX_SME_MODEL.connection_id==='local'&&s.session.saves.at(-1).REGEX_SME_MODE==='explicit');
  await screen(s,'model-providers-models');
  await s.p.locator('[data-section="connections"]').click();
  await screen(s,'providers-desktop');
  check('Connections hides duplicate global Save when there are no runtime edits',await s.p.locator('#cfg-save').isHidden());
  check('Connections heading is provider neutral',await s.p.locator('#cfg-ollama-heading').innerText()==='Model providers');
  const card=await openProvider(s,'vllm');
  check('Saved key is represented only by presence',await card.locator('[data-provider-field="api_key"]').inputValue()===''&&await card.locator('[data-provider-field="api_key_action"] option').first().innerText()==='Retain saved key');
  check('Assigned provider deletion is disabled',await card.locator('[data-provider-delete]').isDisabled());
  check('Compatible lifecycle is endpoint managed',/managed by this endpoint/.test(await card.locator('.cfg-provider-lifecycle').textContent()));
  const beforeGeneration=(s.session.providerRequests || []).length;await card.locator('[data-provider-test]').click();
  check('Generation waits for an explicitly selected model',await card.locator('[data-provider-field="test_model"]').inputValue()===''&&(s.session.providerRequests || []).length===beforeGeneration&&/Choose a model/.test(await card.locator('.cfg-provider-checks').textContent()));
  await card.locator('[data-provider-field="test_model"]').selectOption('org/exact-model.v2');
  check('Choosing a generation model does not dirty saved connection settings',await s.p.locator('#cfg-provider-save').isDisabled()&&await card.locator('[data-provider-draft-state]').innerText()==='Saved configuration');
  await card.locator('[data-provider-test]').click();await s.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Schema qualified'));
  check('Independent qualification states are visible',await card.locator('.cfg-provider-checks div').count()===4);
  check('Generation test uses chosen native model ID',s.session.providerRequests.at(-1).model_id==='org/exact-model.v2');
  check('Successful synthetic generation does not invent unsaved configuration',await s.p.locator('#cfg-provider-save').isDisabled()&&await card.locator('[data-provider-draft-state]').innerText()==='Saved configuration'&&/Connected/.test(await card.locator('.cfg-provider-health').innerText()));
  await card.locator('[data-provider-field="test_model"]').selectOption('shared-active:latest');
  check('Test-only model change keeps saved configuration and connectivity while invalidating generation',await s.p.locator('#cfg-provider-save').isDisabled()&&await card.locator('[data-provider-draft-state]').innerText()==='Saved configuration'&&/Connected/.test(await card.locator('.cfg-provider-health').innerText())&&!/Schema qualified/.test(await card.locator('.cfg-provider-checks').textContent())&&/selected model/.test(await card.locator('.cfg-provider-check-freshness').innerText()));
  await card.locator('[data-provider-field="test_model"]').selectOption('org/exact-model.v2');
  await screen(s,'model-providers-connections');
  await card.locator('[data-provider-field="base_url"]').fill('http://vllm.fixture/changed/v1');
  check('Endpoint edit removes previously confirmed Connected badge',await card.locator('.cfg-provider-health').innerText()==='Not checked');
  check('Connection edits invalidate test result',/Test again/.test(await card.locator('.cfg-provider-check-freshness').innerText()));
  await card.locator('[data-provider-field="api_key_action"]').selectOption('replace');
  check('Replace opens empty password editor',await card.locator('[data-provider-field="api_key"]').isVisible()&&await card.locator('[data-provider-field="api_key"]').getAttribute('type')==='password');
  await card.locator('[data-provider-field="api_key_action"]').selectOption('clear');
  check('Clear is explicit and does not expose credentials',await card.locator('[data-provider-field="api_key"]').isHidden());
  check('Changed endpoint cannot silently reuse a saved API key',await card.locator('[data-provider-field="api_key_action"] option[value="retain"]').evaluate(option=>option.disabled));
  await card.locator('[data-provider-field="api_key_action"]').selectOption('replace');await card.locator('[data-provider-field="api_key"]').fill('fixture-only-new-key');
  await s.p.locator('#cfg-provider-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.startsWith('Connections saved.'));
  check('Saving connections uses replace semantics without returning key',s.session.providerRequests.at(-1).connections.find(c=>c.id==='vllm').api_key_action==='replace'&&await card.locator('[data-provider-field="api_key"]').inputValue()==='');
  check('Connection-only save refreshes baseline without phantom role edits',await s.p.locator('#cfg-save').isDisabled());
  await s.p.locator('[data-section="models"]').click();await select(s,writer,token('local','alternate:latest'));await s.p.locator('[data-section="connections"]').click();
  check('Connections retains global Save for pending runtime assignments',await s.p.locator('#cfg-save').isVisible()&&await s.p.locator('#cfg-save').isEnabled());
  await card.locator('[data-provider-field="display_name"]').fill('Lab vLLM renamed');await s.p.locator('#cfg-provider-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.includes('edits remain unsaved'));
  await s.p.locator('[data-section="models"]').click();
  check('Connection save preserves pending model assignments',await text(s,writer)==='Unsaved'&&await row(s,writer).locator('select').inputValue()===token('local','alternate:latest'));
  await s.p.locator('[data-section="connections"]').click();s.session.providerMode='fail';await card.locator('[data-provider-field="display_name"]').fill('Unsaved connection name');await s.p.locator('#cfg-provider-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.includes('Synthetic provider persistence failure'));
  check('Connection save failure preserves draft and actionable error',await card.locator('[data-provider-field="display_name"]').inputValue()==='Unsaved connection name'&&await s.p.locator('#cfg-provider-save').isEnabled());
  await card.locator('[data-provider-field="display_name"]').fill('Lab vLLM renamed');s.session.providerMode='success';await card.locator('[data-provider-field="test_model"]').selectOption('org/exact-model.v2');await card.locator('[data-provider-test]').click();await s.p.waitForFunction(()=>document.querySelector('[data-connection-id="vllm"] .cfg-provider-checks').textContent.includes('Schema qualified'));
  await s.c.close();
  const fail=await fixture(browser,{saveMode:'save-fail'});await select(fail,writer,token('vllm','org/exact-model.v2'));await save(fail);
  check('Failure retains provider draft and prior active identity',await text(fail,writer)==='Unsaved'&&/Currently assigned:.*Local Ollama/.test(await row(fail,writer).innerText()));await fail.c.close();
  const disabled=await fixture(browser,{disabledProvider:true});await disabled.p.locator('[data-section="connections"]').click();await disabled.p.locator('[data-connection-id="local"] [data-provider-field="display_name"]').fill('Renamed local');await disabled.p.locator('#cfg-provider-save').click();await disabled.p.waitForFunction(()=>document.querySelector('#cfg-provider-status').textContent.startsWith('Connections saved.'));check('Saving unrelated connection edits preserves disabled providers',disabled.session.providerRequests.at(-1).connections.find(c=>c.id==='vllm').enabled===false);await disabled.c.close();
  const narrow=await fixture(browser,{viewport:{width:390,height:844}});check('Provider model identity fits narrow viewport',await narrow.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await narrow.p.locator('[data-section="connections"]').click();check('Connection editor fits narrow viewport',await narrow.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await narrow.c.close();
  const ops=await fixture(browser);await ops.p.goto(origin+'/ops/inference-nodes');await ops.p.locator('#infops-name').waitFor();await ops.p.waitForTimeout(100);
  check('Compatible Ops shows unavailable telemetry without false lifecycle claims',/Endpoint-managed/.test(await ops.p.locator('#infops-metrics').innerText())&&!/CPU-only|Ollama offline|Idle.*loaded/.test(await ops.p.locator('.infops-shell').innerText()));
  check('Compatible Ops preserves active model and connection identity',/org\/exact-model.v2/.test(await ops.p.locator('#infops-models').innerText())&&/Lab vLLM/.test(await ops.p.locator('#infops-models').innerText()));
  check('Compatible Ops never opens Ollama management or logs',ops.session.requests.every(r=>!r.path.includes('/api/ops/ollama')));await ops.c.close();
  await runnerChecks(browser);
  check('All provider fixture browser sessions have no script errors',sessions.every(s=>s.errors.length===0),sessions.flatMap(s=>s.errors));
 }finally{await browser.close();}
 const report={scope:'Isolated synthetic provider API fixtures. No live provider or production configuration mutation.',checks,captures,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};fs.writeFileSync(path.join(out,'verification.json'),JSON.stringify(report,null,2));console.log(JSON.stringify(report,null,2));if(report.failed)process.exitCode=1;
})().catch(error=>{console.error(error);process.exitCode=1;});
