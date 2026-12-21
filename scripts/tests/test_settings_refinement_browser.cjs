/* Actual authenticated templates and assets, every HTTP request intercepted.
 * Synthetic save/repair fixtures exist only in memory. No live credentials,
 * model work, environment rebuilds or production mutation are used.
 * Export first: .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-settings-refinement-after
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const argv=process.argv.slice(2),arg=(n,d)=>{const i=argv.indexOf(n);return i<0?d:argv[i+1];};
const phase=arg('--phase','after'),root=path.resolve(arg('--fixture-root',`/tmp/legion-settings-refinement-${phase}`));
const out=path.resolve(arg('--out','/home/operator/LegionSPL/output/playwright/settings-refinement'));
const origin='http://settings-fixture.invalid',checks=[],records=[],sessions=[],captures=[];
fs.mkdirSync(out,{recursive:true});
const check=(name,pass,detail)=>checks.push({name,pass:!!pass,...(detail===undefined?{}:{detail})});
const clone=x=>JSON.parse(JSON.stringify(x));
const roleKeys={
 'OLLAMA_MODEL_QUERY_PLANNER':'cfg-model-planner','OLLAMA_MODEL_ANALYST_REVIEWER':'cfg-model-analyst',
 'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK':'cfg-model-planner-fallback','OLLAMA_MODEL_QUERY_WRITER':'cfg-model-query-writer',
 'OLLAMA_MODEL_QUERY_REPAIR':'cfg-model-repair','OLLAMA_MODEL_EVIDENCE_REVIEWER':'cfg-model-evidence',
 'OLLAMA_MODEL_SECURITY_REVIEWER':'cfg-model-security','OLLAMA_MODEL_PEER_REVIEWER':'cfg-model-peer1',
 'OLLAMA_MODEL_PEER_REVIEWER_2':'cfg-model-peer2','OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER':'cfg-model-continuation',
 'OLLAMA_MODEL_FINAL_SUMMARY':'cfg-model-summary'};
const values={OLLAMA_HOST:'http://fixture-model-host:11434',SPLUNK_BASE_URL:'https://fixture-splunk:8089',
 SPLUNK_WEB_URL:'https://fixture-splunk:8000',SPLUNK_MCP_URL:'https://fixture-splunk:8089/services/mcp',
 SPLUNK_LAB_BEARER_TOKEN:'__KEEP_EXISTING_SPLUNK_TOKEN__',ENV_PROFILE_AUTO_REFRESH_ENABLED:'1',ENV_PROFILE_REFRESH_INTERVAL_MINUTES:'120',
 SOC_UI_SESSION_TIMEOUT_MIN:'60',SOC_UI_SESSION_REMEMBER_TIMEOUT_MIN:'10080',
 ...Object.fromEntries(Object.keys(roleKeys).map(k=>[k,'fixture-assigned:latest']))};
const summary={ready:true,index_count:7,sourcetype_count:19,field_count:314,refreshed_at:new Date(Date.now()-15*60000).toISOString()};
const runtime={values,effective_model_assignments:Object.fromEntries(Object.keys(roleKeys).map(k=>[k,values[k]])),
 secret_state:{splunk_token_present:true,splunk_token_masked:'********'},
 ollama_available_models:['fixture-assigned:latest'],expected_models:['fixture-assigned:latest'],
 recommended_model_assignments:Object.fromEntries(Object.keys(roleKeys).map(k=>[k,'fixture-optional:latest'])),
 model_assignment_readiness:{ready:true,required:11,available:11,missing:[],missing_models:[]},
 environment_profile_status:'ready',environment_profile_refresh:{state:'ready',overall_percent:100,summary},
 personalization:{state:'ready'},inference_nodes:[],model_stack:{},runtime_mode:'fixture'};
const ops={connected:true,connection_state:'connected',models_loaded:1,models_loaded_names:['fixture-assigned:latest'],
 compute_target:'gpu',cpu_metrics_available:true,gpu_metrics_available:true,cpu_utilization_pct:12,gpu_utilization_pct:7,
 gpu_vram_used_gb:1,gpu_vram_total_gb:8,updated_at:1792411200,keep_warm_available:true,keep_warm_enabled:false};
// Health payload fixtures are intentionally independent of live saved settings.
function health(kind='healthy'){
 const action=(section,target,label)=>({label,href:`/configure?section=${section}#${target}`});
 const host={id:'host-0',status:'pass',label:'Model host',message:'Installed model inventory responded.',action:action('connections','cfg-ollama-host','Review host address')};
 const mcp={id:'splunk-mcp',status:'pass',label:'Splunk MCP',message:'Authenticated protocol connection confirmed.',action:action('connections','cfg-splunk-mcp','Review MCP endpoint')};
 const assigned={id:'assigned-models',status:'pass',label:'Assigned models',message:'Assigned models are installed. Inference and SPL accuracy were not tested.',action:action('models','cfg-model-planner','Review assignments')};
 const environment={id:'environment',status:'pass',label:'Environment profile',message:'Present and within configured refresh interval.',action:action('environment','cfg-env-refresh','Build or refresh profile')};
 let checks=[host,mcp,assigned,environment];
 const hosts=[{host:values.OLLAMA_HOST,label:'Model host',required:true,status:'pass',models:['fixture-assigned:latest']}];
 const models=Object.keys(roleKeys).map(key=>({key,model:'fixture-assigned:latest',host:values.OLLAMA_HOST,status:'available'}));
 if(kind==='missing'||kind==='partial'){
  checks=checks.filter(c=>c.id!=='assigned-models');
  checks.push({id:'model-OLLAMA_MODEL_QUERY_WRITER',status:'error',label:'Generation model unavailable',message:'The assigned generation model is not installed on its configured host.',action:action('models','cfg-model-query-writer','Review assignment')});
  Object.assign(models.find(m=>m.key==='OLLAMA_MODEL_QUERY_WRITER'),{status:'missing',model:'fixture-missing-generation:latest'});
 }
 if(kind==='warning'||kind==='partial')Object.assign(environment,{status:'warning',message:'The environment profile is overdue for its configured 120-minute refresh.'});
 if(kind==='host-error'){
  Object.assign(host,{status:'error',message:'The model host is unavailable; model availability is unknown.'});
  hosts[0].status='error';hosts[0].models=[];models.forEach(m=>m.status='unknown');checks=checks.filter(c=>c.id!=='assigned-models');
 }
 if(kind==='auth-error')Object.assign(mcp,{status:'error',message:'Splunk MCP authentication failed. Replace the access token.',action:action('connections','cfg-splunk-token','Review token')});
 if(kind==='unknown'){
  Object.assign(host,{status:'unknown',message:'The check could not finish. Availability is unknown.'});
  hosts[0].status='unknown';hosts[0].models=[];models.forEach(m=>m.status='unknown');checks=checks.filter(c=>c.id!=='assigned-models');
 }
 const issues=checks.filter(c=>['error','warning'].includes(c.status));
 return{status:checks.some(c=>c.status==='error')?'error':checks.some(c=>c.status==='warning')?'warning':checks.some(c=>c.status==='unknown')?'unknown':'healthy',
 checking:false,checked_at:kind==='stale'?'2020-01-01T00:00:00Z':new Date().toISOString(),config_version:'fixture-1',stale_after_seconds:120,issue_count:issues.length,checks,
 models,hosts,environment:{...summary,present:true,last_successful_refresh:['warning','partial'].includes(kind)?new Date(Date.now()-3*3600000).toISOString():summary.refreshed_at,auto_refresh_enabled:true,refresh_interval_minutes:120,overdue:kind==='warning'||kind==='partial'}};
}
async function context(browser,{pagePath='/configure',viewport={width:1600,height:1000},kind='healthy',healthDelay=0,environmentMode='ready',...options}={}){
 const c=await browser.newContext({viewport,reducedMotion:'reduce',...options});
 const session={requests:[],errors:[],healthCount:0,saves:[],repairs:[],healthKind:kind};sessions.push(session);
 const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
 const state={runtime:{...clone(runtime),model_role_families:meta.model_role_families||[]},health:health(kind)};
 const groups=meta.model_role_families||[];
 state.runtime.recommended_model_assignments={};
 for(const group of groups)for(const slot of group.assignments){
  for(const key of[slot.env_key,...(slot.mirror_keys||[])])state.runtime.recommended_model_assignments[key]='fixture-recommended-'+group.id+':latest';
 }
 state.runtime.ollama_pull_commands=['ollama pull fixture-recommended-generation:latest'];
 state.runtime.splunk_mcp_config_json=JSON.stringify({mcpServers:{splunk:{url:values.SPLUNK_MCP_URL,headers:{Authorization:'Bearer ********'}}}},null,2);
 state.runtime.connectivity_checks={ollama_tags:'curl http://fixture-model-host:11434/api/tags',splunk_mcp:'Protocol-aware check: masked bearer token'};
 state.runtime.host_restart_command='make dev';state.runtime.docker_wrapper_restart_command='make docker-deploy-up';state.runtime.docker_deploy_restart_command='make docker-deploy-up';
 if(environmentMode!=='ready'){
  state.runtime.environment_profile_refresh.state='in_progress';
  state.runtime.environment_profile_refresh.overall_percent=38;
  if(environmentMode==='rebuild-existing')state.health.environment.ready=false;
  if(environmentMode==='initial-partial'){
   Object.assign(state.health.environment,{ready:false,present:true,last_successful_refresh:null,refreshed_at:null});
   state.runtime.environment_profile_refresh.summary={ready:false,index_count:2,sourcetype_count:3,field_count:11};
   state.runtime.environment_profile_status='in_progress';
  }
 }
 if(kind==='missing'||kind==='partial'){
  state.runtime.values.OLLAMA_MODEL_QUERY_WRITER='fixture-missing-generation:latest';
  state.runtime.effective_model_assignments.OLLAMA_MODEL_QUERY_WRITER='fixture-missing-generation:latest';
 }
 await c.addInitScript(()=>{
  window.__fixtureClipboard='';
  Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{window.__fixtureClipboard=String(text);}}});
  const original=document.execCommand?.bind(document);
  document.execCommand=(command,...args)=>{if(command==='copy'){window.__fixtureClipboard=document.activeElement?.value||getSelection()?.toString()||'';return true;}return original?.(command,...args);};
 });
 await c.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url()),entry={method:req.method(),path:u.pathname,search:u.search};session.requests.push(entry);
  const json=(data,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(data)});
  if(u.origin!==origin)return route.fulfill({status:200,contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()}}'});
  if(['/configure','/mcp','/investigation'].includes(u.pathname))return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,u.pathname.slice(1)+'.html'))});
  if(u.pathname.startsWith('/brand/')||u.pathname.startsWith('/assets/legion/')){
   const name=u.pathname.replace(/^\/(brand|assets\/legion)\//,'');
   if(!Object.hasOwn(meta.legion_public_assets,name))return route.fulfill({status:404,body:'Unregistered fixture asset'});
   return route.fulfill({contentType:meta.legion_public_assets[name],body:fs.readFileSync(path.join(root,'brand',name))});
  }
  if(u.pathname.startsWith('/favicon'))return route.fulfill({contentType:'image/svg+xml',body:fs.readFileSync(path.join(root,'brand/favicon.svg'))});
  if(u.pathname==='/api/config/health'){
   session.healthCount++;if(healthDelay)await new Promise(resolve=>setTimeout(resolve,healthDelay));
   if(session.healthKind==='timeout')return route.abort('timedout');
   return json(state.health);
  }
  if(u.pathname==='/api/config/runtime'){
   if(req.method()==='POST'){
    const posted=req.postDataJSON();session.saves.push(clone(posted));const next=posted.values||{};
    Object.assign(state.runtime.values,next);
    state.runtime.effective_model_assignments=Object.fromEntries(Object.keys(roleKeys).map(k=>[k,state.runtime.values[k]]));
    if(next.SPLUNK_LAB_BEARER_TOKEN)state.runtime.secret_state.splunk_token_present=true;
    if(next.SPLUNK_LAB_BEARER_TOKEN==='')state.runtime.secret_state.splunk_token_present=false;
    state.runtime.values.SPLUNK_LAB_BEARER_TOKEN=state.runtime.secret_state.splunk_token_present?'__KEEP_EXISTING_SPLUNK_TOKEN__':'';
    return json({...state.runtime,health:state.health,ok:true,validation:{checks:[],expected_models:['fixture-assigned:latest'],ollama_available_models:['fixture-assigned:latest']}});
   }
   return json({...state.runtime,health:state.health});
  }
  if(u.pathname==='/api/config/validate'||u.pathname==='/api/config/test-connection')return json({ok:true,summary:{ok:2,warn:0,error:0},connectivity_checks:state.runtime.connectivity_checks,checks:[{name:'ollama_api',status:'ok',detail:'Fixture model inventory reached.'},{name:'splunk_mcp',status:'ok',detail:'Fixture protocol authenticated.'}],ollama_available_models:['fixture-assigned:latest'],expected_models:['fixture-assigned:latest'],environment_profile_status:'ready'});
  if(u.pathname==='/api/config/mcp-probe')return json({status:'ok',detail:'Isolated bounded probe fixture passed.',rows:[],elapsed_ms:12});
  if(u.pathname==='/api/config/env-refresh'){
   if(req.method()!=='GET')session.repairs.push({path:u.pathname,payload:req.postDataJSON()});
   return json({ok:true,refresh:state.runtime.environment_profile_refresh});
  }
  if(req.method()!=='GET')return route.fulfill({status:405,body:'Fixture denies undeclared mutation.'});
  if(u.pathname==='/api/runtime/ops-summary')return json(ops);
  if(u.pathname==='/api/session/status')return json({username:'synthetic-review',role:'admin',onboarding_seen:true,activity:{state:'idle'},expires_in_seconds:3600,timeout_minutes:60});
  if(u.pathname==='/api/config/dependencies')return json({items:[],checks:[]});
  if(u.pathname==='/api/config/inference-nodes')return json({nodes:[],inference_nodes:[]});
  return json({items:[],models:[],records:[],values:{},status:'ready'});
 });
 const p=await c.newPage();p.on('pageerror',e=>session.errors.push(e.message));
 await p.goto(origin+pagePath,{waitUntil:'domcontentloaded'});await p.evaluate(()=>document.fonts.ready);await p.waitForTimeout(250);
 return{c,p,session,state};
}
async function metrics(s){return s.p.evaluate(()=>{
 const rect=e=>e?e.getBoundingClientRect().toJSON():null;
 const style=sel=>{const e=document.querySelector(sel);if(!e)return null;const s=getComputedStyle(e);return Object.fromEntries(['width','padding','margin','backgroundColor','color','fontSize','fontFamily','border','borderRadius'].map(k=>[k,s[k]]));};
 return{left:rect(document.querySelector('.sidebar-rail')),right:rect(document.querySelector('.runtime-rail')),
  rightPanel:rect(document.querySelector('#runtime-rail-panel')),rightExpanded:document.querySelector('.runtime-rail')?.dataset.expanded,
  styles:Object.fromEntries(['.runtime-rail','.runtime-rail-tab','.runtime-rail-panel','.runtime-rail-head','.runtime-ops-row'].map(sel=>[sel,style(sel)])),
  orbCount:document.querySelectorAll('.sidebar-rail .legion-orb').length,
  railLinks:[...document.querySelectorAll('.sidebar-rail a.rail-item')].map(e=>({href:e.getAttribute('href'),text:e.textContent.trim()})),
  viewport:{width:innerWidth,height:innerHeight,scrollWidth:document.documentElement.scrollWidth}};
 });}
async function screen(s,name){const file=`${phase}-${name}.png`;await s.p.screenshot({path:path.join(out,file),fullPage:false});captures.push(file);}
async function railRecord(s,label){const collapsed=await metrics(s);const toggle=s.p.locator('#runtime-rail-toggle');if(await toggle.isVisible()&&await toggle.isEnabled())await toggle.click();await s.p.waitForTimeout(400);const expanded=await metrics(s);if(await toggle.isVisible()&&await toggle.isEnabled())await toggle.click();await s.p.waitForTimeout(400);records.push({label,collapsed,expanded});return{collapsed,expanded};}
async function baseline(browser){for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024}]){const s=await context(browser,{viewport});await screen(s,`connections-${viewport.width}`);await railRecord(s,`configure-${viewport.width}`);await s.c.close();}}

const sectionTargets={connections:'connect',models:'models',environment:'ground',advanced:'validate'};
async function section(s,name){await s.p.locator(`.cfg-lane-tab[data-section="${name}"]`).click();await s.p.waitForTimeout(60);}
async function waitReady(s){await s.p.waitForFunction(()=>document.querySelector('#legion-alert-bell')?.dataset.healthStatus==='healthy');}
async function capture(s,name){await s.p.screenshot({path:path.join(out,name+'.png'),fullPage:false});captures.push(name+'.png');if(name==='models'){await s.p.screenshot({path:path.join(out,'models-full.png'),fullPage:true});captures.push('models-full.png');}}
async function compareRails(s,label){
 const pair=await railRecord(s,label);
 const before=JSON.parse(fs.readFileSync(path.join(out,'before-verification.json'))).records.find(x=>x.label===label);
 for(const state of['collapsed','expanded']){
  check(`${label}/${state}: right rail geometry and styles preserved`,JSON.stringify(pair[state].right)===JSON.stringify(before[state].right)&&JSON.stringify(pair[state].styles)===JSON.stringify(before[state].styles));
  check(`${label}/${state}: left rail, navigation order and original orb preserved`,pair[state].left.width===before[state].left.width&&JSON.stringify(pair[state].railLinks)===JSON.stringify(before[state].railLinks)&&pair[state].orbCount===1);
 }
}
async function captureLatest(browser){
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024}]){
  const s=await context(browser,{viewport});await waitReady(s);
  await section(s,'models');await capture(s,viewport.width===1600?'models':`models-${viewport.width}`);
  await section(s,'environment');if(viewport.width===1600)await capture(s,'environment');
  await section(s,'advanced');await capture(s,viewport.width===1600?'advanced-collapsed':`advanced-collapsed-${viewport.width}`);
  await s.p.locator('#cfg-task-access>summary').click();await capture(s,viewport.width===1600?'advanced-expanded':`advanced-expanded-${viewport.width}`);
  check(`${viewport.width}: capture sections remain overflow-free`,(await metrics(s)).viewport.scrollWidth<=viewport.width);await s.c.close();
 }
}
async function draft(s){return s.p.evaluate(ids=>Object.fromEntries(Object.entries(ids).map(([key,id])=>[key,document.getElementById(id).value])),roleKeys);}
async function target(s,id,sectionName='models'){
 await s.p.evaluate(({id,sectionName})=>{history.pushState(null,'',`/configure?section=${sectionName}#${id}`);dispatchEvent(new PopStateEvent('popstate'));},{id,sectionName});
 await s.p.locator('#'+id).waitFor({state:'visible'});
}
async function crossPageStageRepair(browser){
 const s=await context(browser,{pagePath:'/mcp',kind:'missing'});
 await s.p.waitForFunction(()=>document.querySelector('#legion-alert-bell')?.dataset.healthStatus==='error');
 await s.p.locator('#legion-alert-bell').click();
 await s.p.locator('.legion-alert-repair[href*="#cfg-model-query-writer"]').click();
 await s.p.waitForURL('**/configure?section=models#cfg-model-query-writer');
 await s.p.waitForFunction(()=>document.activeElement?.id==='cfg-model-query-writer',{},{timeout:6000});
 check('Cross-page missing-model repair opens newly mounted actual stage group and focuses assignment',await s.p.locator('#cfg-model-query-writer').isVisible()&&await s.p.locator('#cfg-role-generation-overrides').getAttribute('open')!==null&&await s.p.locator('#cfg-model-query-writer').evaluate(e=>e.closest('.cfg-role-overrides')?.id==='cfg-role-generation-overrides'));
 check('Cross-page stage repair leaves draft values intact and starts no expensive action',await s.p.locator('#cfg-model-query-writer').inputValue()==='fixture-missing-generation:latest'&&s.session.requests.every(r=>r.method==='GET'));
 check('Cross-page stage repair reuses saved-health cache',s.session.healthCount===1,s.session.healthCount);
 await s.c.close();
}
async function acceptance(browser){
 await crossPageStageRepair(browser);
 const sourceBefore=JSON.parse(fs.readFileSync('/tmp/legion-settings-refinement-before/render-metadata.json')).source_sha256;
 const metadata=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
 for(const name of['assets/legion/legion.css','assets/legion/orb.js','assets/legion/orb-activity.js'])check(name+': shared shell bytes unchanged',sourceBefore[name]===metadata.source_sha256[name]);
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024}]){
  const s=await context(browser,{viewport});await waitReady(s);await compareRails(s,`configure-${viewport.width}`);
  await section(s,'models');
  check(`${viewport.width}: four coherent primary role groups`,await s.p.locator('[data-role-group]').count()===4);
  check(`${viewport.width}: main Models view has concise availability and saved-health labels`,await s.p.locator('#cfg-readiness-copy').isVisible()&&await s.p.locator('#cfg-saved-availability').isVisible());
  check(`${viewport.width}: group customizations initially closed`,await s.p.locator('.cfg-role-overrides[open]').count()===0);
  for(const family of metadata.model_role_families){
   const expected=family.assignments.flatMap(slot=>[slot.env_key,...(slot.mirror_keys||[])]).map(key=>roleKeys[key]).sort();
   const actual=await s.p.locator(`[data-role-group="${family.id}"] .cfg-role-stage-list input.cfg-model-input`).evaluateAll(nodes=>nodes.map(n=>n.id).sort());
   check(`${viewport.width}/${family.id}: stage membership matches actual role specification`,JSON.stringify(actual)===JSON.stringify(expected),{actual,expected});
  }
  await capture(s,viewport.width===1600?'models':`models-${viewport.width}`);
  await section(s,'environment');
  check(`${viewport.width}: successful profile exposes actual Data Domains route`,await s.p.locator('#cfg-open-data-domains').isVisible()&&await s.p.locator('#cfg-open-data-domains').getAttribute('href')==='/environment');
  if(viewport.width===1600)await capture(s,'environment');
  await section(s,'advanced');
  check(`${viewport.width}: Advanced has four initially collapsed task categories`,await s.p.locator('#validate .cfg-task').count()===4&&await s.p.locator('#validate .cfg-task[open]').count()===0);
  await capture(s,viewport.width===1600?'advanced-collapsed':`advanced-collapsed-${viewport.width}`);
  const health=s.session.healthCount,mutations=s.session.requests.filter(r=>r.method!=='GET').length;
  for(const task of['cfg-task-access','cfg-task-diagnostics','cfg-task-helpers','cfg-setup-artifacts']){
   await s.p.locator('#'+task+'>summary').click();
   check(`${viewport.width}/${task}: user disclosure opens only selected task`,await s.p.locator('#validate .cfg-task[open]').count()===1&&await s.p.locator('#'+task).getAttribute('open')!==null);
   check(`${viewport.width}/${task}: no horizontal overflow`,(await metrics(s)).viewport.scrollWidth<=viewport.width);
  }
  check(`${viewport.width}: browsing task categories starts no tests, saves or health checks`,s.session.healthCount===health&&s.session.requests.filter(r=>r.method!=='GET').length===mutations);
  await s.p.locator('#cfg-task-access>summary').click();
  await capture(s,viewport.width===1600?'advanced-expanded':`advanced-expanded-${viewport.width}`);
  await s.c.close();
 }
 {
  const s=await context(browser);await waitReady(s);await section(s,'advanced');await s.p.locator('#cfg-setup-artifacts>summary').click();
  await s.p.locator('#cfg-artifact-select').selectOption('cfg-mcp-json');
  check('Selecting technical artifacts is view-only and does not create an unsaved draft',await s.p.locator('#cfg-draft-state').innerText().then(t=>t.includes('Saved configuration confirmed'))&&s.session.requests.every(r=>r.method==='GET'));
  await section(s,'connections');await s.p.locator('#cfg-ollama-host').fill('http://fixture-changed-host:11434');await s.p.locator('#cfg-save').click();
  await s.p.waitForFunction(()=>document.querySelector('#cfg-save')?.textContent==='Save changes'&&document.querySelector('#cfg-draft-state')?.textContent.includes('Saved configuration confirmed'));
  check('Successful save exits Saving state and restores generic saved footer',s.session.saves.length===1&&await s.p.locator('#cfg-sticky-status').innerText().then(t=>!/Saving/i.test(t)&&/Saved/i.test(t)));
  await s.c.close();
 }
 // Each group's recommendation only updates that family's draft assignments.
 for(const group of metadata.model_role_families){
  const s=await context(browser);await waitReady(s);await section(s,'models');
  const before=await draft(s),healthCount=s.session.healthCount,scoped=new Set(group.assignments.flatMap(slot=>[slot.env_key,...(slot.mirror_keys||[])]));
  s.p.on('dialog',d=>d.accept());await s.p.locator(`[data-use-recommended="${group.id}"]`).click();const after=await draft(s);
  check(`${group.id}: scoped recommendation updates all family and inherited stages only`,Object.entries(after).every(([key,value])=>scoped.has(key)?value===s.state.runtime.recommended_model_assignments[key]:value===before[key]),{scoped:[...scoped],after});
  check(`${group.id}: drafts distinguish current availability from saved healthy configuration`,await s.p.locator('#cfg-readiness-copy').innerText().then(t=>t.includes('Draft'))&&await s.p.locator('#cfg-saved-availability').innerText().then(t=>t.includes('11/11'))&&await s.p.locator('#legion-alert-bell').getAttribute('data-health-status')==='healthy');
  check(`${group.id}: recommendation stays draft-only`,s.session.saves.length===0&&s.session.requests.every(r=>r.method==='GET')&&s.session.healthCount===healthCount);
  check(`${group.id}: feedback local and footer generic`,await s.p.locator('#cfg-model-feedback').innerText().then(t=>!!t)&&await s.p.locator('#cfg-sticky-status').innerText().then(t=>/unsaved/i.test(t)&&!t.includes(group.title)));
  await s.c.close();
 }
 {
  const s=await context(browser);await waitReady(s);await target(s,'cfg-model-repair');await s.p.locator('#cfg-model-repair').fill('fixture-explicit-override:latest');
  const before=await draft(s);let cancelled=false;
  s.p.once('dialog',async d=>{cancelled=true;await d.dismiss();});await s.p.locator('[data-use-recommended="generation"]').click();
  check('Scoped replacement explicitly confirms custom overrides; Cancel preserves all values',cancelled&&JSON.stringify(before)===JSON.stringify(await draft(s)));
  let accepted=false;s.p.once('dialog',async d=>{accepted=true;await d.accept();});await s.p.locator('[data-use-recommended="generation"]').click();
  check('Confirmed scoped replacement includes explicit child override',accepted&&(await draft(s)).OLLAMA_MODEL_QUERY_REPAIR===s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_QUERY_REPAIR);
  await target(s,'cfg-model-analyst');await s.p.locator('#cfg-model-analyst').fill('fixture-explicit-analyst:latest');
  const custom=await draft(s);let globalCancelled=false;s.p.once('dialog',async d=>{globalCancelled=true;await d.dismiss();});await s.p.locator('#cfg-family-reset').click();
  check('Global recommended stack replacement also confirms and cancellation preserves overrides',globalCancelled&&JSON.stringify(custom)===JSON.stringify(await draft(s)));
  s.p.once('dialog',d=>d.accept());await s.p.locator('#cfg-family-reset').click();
  check('Global action remains available and fills all model assignments in draft',Object.entries(await draft(s)).every(([key,value])=>value===s.state.runtime.recommended_model_assignments[key])&&s.session.saves.length===0);
  await section(s,'connections');check('Model edits preserve unrelated connection values',await s.p.locator('#cfg-ollama-host').inputValue()===values.OLLAMA_HOST);
  await s.c.close();
 }
 for(const mode of['ready','rebuild-existing','initial-partial']){
  const s=await context(browser,{environmentMode:mode});await waitReady(s);await section(s,'environment');const link=s.p.locator('#cfg-open-data-domains');
  check(`${mode}: explorer availability requires confirmed successful profile`,mode==='initial-partial'?await link.isHidden():await link.isVisible());
  check(`${mode}: opening Environment does not start build`,!s.session.requests.some(r=>r.method==='POST'&&r.path==='/api/config/env-refresh'));
  if(mode==='initial-partial'){
   s.state.runtime.environment_profile_refresh={state:'ready',overall_percent:100,summary};Object.assign(s.state.health.environment,{ready:true,present:true,last_successful_refresh:summary.refreshed_at});
   await s.p.evaluate(()=>window.LegionHealth.refresh({force:true}));await link.waitFor({state:'visible'});
   check('Successful initial profile automatically exposes Data Domains without rebuilding',await link.getAttribute('href')==='/environment'&&!s.session.requests.some(r=>r.method==='POST'&&r.path==='/api/config/env-refresh'));
  }
  await s.c.close();
 }
 // Advanced controls, copy redaction and exact deep links remain operational.
 {
  const s=await context(browser);await waitReady(s);await section(s,'advanced');
  await s.p.locator('#cfg-task-access>summary').click();await s.p.locator('#cfg-session-timeout').fill('75');
  check('Session summary reflects current draft controls',await s.p.locator('#cfg-task-access-summary').innerText().then(t=>t.includes('75')));
  await s.p.locator('#cfg-task-helpers>summary').click();await s.p.locator('#cfg-edge-enabled').selectOption('1');await s.p.locator('#cfg-edge-host').fill('http://fixture-edge:11434');
  check('Optional helper summary reflects current draft toggle',await s.p.locator('#cfg-task-helpers-summary').innerText().then(t=>t.includes('enabled')));
  await s.p.locator('#cfg-task-diagnostics>summary').click();const before=s.session.requests.filter(r=>r.method==='POST').length;await s.p.locator('#cfg-validate').click();await s.p.waitForTimeout(100);
  check('Draft diagnostics run only after explicit action and remain in their task',s.session.requests.filter(r=>r.method==='POST').length===before+1&&s.session.requests.filter(r=>r.method==='POST').at(-1).path==='/api/config/validate'&&await s.p.locator('#cfg-task-diagnostics-summary').innerText().then(t=>!/Not run/.test(t)));
  await s.p.locator('#cfg-mcp-probe').click();await s.p.waitForTimeout(80);
  check('Existing bounded MCP query probe stays available',s.session.requests.some(r=>r.method==='POST'&&r.path==='/api/config/mcp-probe'));
  await s.p.locator('#cfg-setup-artifacts>summary').click();
  for(const id of['cfg-ollama-pulls','cfg-checks','cfg-mcp-json','cfg-restart']){
   await s.p.locator('#cfg-artifact-select').selectOption(id);await s.p.locator('#cfg-artifact-copy').click();
   check(`${id}: artifact selector shows one viewer and Copy uses its contents`,await s.p.locator('.cfg-artifact-code:visible').count()===1&&await s.p.evaluate(id=>window.__fixtureClipboard===document.getElementById(id).textContent,id));
  }
  await s.p.evaluate(()=>{document.getElementById('cfg-mcp-json').textContent='Authorization: Bearer synthetic-fixture-secret';});await s.p.locator('#cfg-artifact-select').selectOption('cfg-mcp-json');await s.p.locator('#cfg-artifact-copy').click();
  check('Artifact display and copied content redact fixture credentials',!await s.p.locator('#cfg-mcp-json').innerText().then(t=>t.includes('synthetic-fixture-secret'))&&await s.p.evaluate(()=>!window.__fixtureClipboard.includes('synthetic-fixture-secret')&&window.__fixtureClipboard.includes('redacted')));
  check('Unrelated Advanced drafts survive task expansion and diagnostics',await s.p.locator('#cfg-session-timeout').inputValue()==='75'&&await s.p.locator('#cfg-edge-host').inputValue()==='http://fixture-edge:11434');
  await s.c.close();
 }
 for(const id of['cfg-session-timeout','cfg-validate','cfg-edge-host','cfg-mcp-json']){
  const s=await context(browser,{pagePath:'/configure?section=advanced#'+id});await waitReady(s);
  check(`${id}: deep link expands task and focuses exact target`,await s.p.locator('#'+id).isVisible()&&await s.p.locator('#'+id).evaluate(e=>document.activeElement===e));
  if(id==='cfg-mcp-json')check('Artifact deep link selects the target viewer',await s.p.locator('#cfg-artifact-select').inputValue()===id&&await s.p.locator('.cfg-artifact-code:visible').count()===1);
  check(`${id}: deep navigation causes no validation, probe, save or rebuild`,s.session.requests.every(r=>r.method==='GET'));
  await s.c.close();
 }
}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox'],ignoreDefaultArgs:['--hide-scrollbars']});const version=browser.version();
 try{if(phase==='before')await baseline(browser);else if(argv.includes('--captures-only'))await captureLatest(browser);else if(argv.includes('--repair-only'))await crossPageStageRepair(browser);else await acceptance(browser);}catch(error){check('Browser acceptance completes',false,error.stack);}finally{await browser.close();}
 check('No JavaScript errors',sessions.every(s=>!s.errors.length),sessions.flatMap(s=>s.errors));
 const report={scope:'Actual authenticated exported templates/assets. Every request intercepted; no production configuration or expensive operations.',phase,browser:version,source:JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),captures,capture_sha256:Object.fromEntries(captures.map(file=>[file,crypto.createHash('sha256').update(fs.readFileSync(path.join(out,file))).digest('hex')])),records,sessions,checks,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};
 const reportName=argv.includes('--captures-only')?'capture-verification.json':argv.includes('--repair-only')?'repair-verification.json':`${phase}-verification.json`;
 fs.writeFileSync(path.join(out,reportName),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({passed:report.passed,failed:report.failed,failures:checks.filter(c=>!c.pass),report:path.join(out,reportName)}));if(report.failed)process.exitCode=1;
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
