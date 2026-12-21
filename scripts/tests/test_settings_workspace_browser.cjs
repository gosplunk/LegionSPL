/* Actual authenticated templates and assets, every HTTP request intercepted.
 * Synthetic save/repair fixtures exist only in memory. No live credentials,
 * model work, environment rebuilds or production mutation are used.
 * Export first: .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-settings-workspace-after
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const argv=process.argv.slice(2),arg=(n,d)=>{const i=argv.indexOf(n);return i<0?d:argv[i+1];};
const phase=arg('--phase','after'),root=path.resolve(arg('--fixture-root',`/tmp/legion-settings-workspace-${phase}`));
const out=path.resolve(arg('--out','/home/operator/LegionSPL/output/playwright/settings-workspace'));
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
async function context(browser,{pagePath='/configure',viewport={width:1600,height:1000},kind='healthy',healthDelay=0,...options}={}){
 const c=await browser.newContext({viewport,reducedMotion:'reduce',...options});
 const session={requests:[],errors:[],healthCount:0,saves:[],repairs:[],healthKind:kind};sessions.push(session);
 const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
 const state={runtime:{...clone(runtime),model_role_families:meta.model_role_families||[]},health:health(kind)};
 if(kind==='missing'||kind==='partial'){
  state.runtime.values.OLLAMA_MODEL_QUERY_WRITER='fixture-missing-generation:latest';
  state.runtime.effective_model_assignments.OLLAMA_MODEL_QUERY_WRITER='fixture-missing-generation:latest';
 }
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
  if(u.pathname==='/api/config/validate'||u.pathname==='/api/config/test-connection')return json({ok:true,checks:[{name:'ollama_tags',ok:true},{name:'splunk_mcp',ok:true}],ollama_available_models:['fixture-assigned:latest'],expected_models:['fixture-assigned:latest'],environment_profile_status:'ready'});
  if(u.pathname==='/api/config/env-refresh'){
   if(req.method()!=='GET')session.repairs.push({path:u.pathname,payload:req.postDataJSON()});
   return json({ok:true,refresh:{state:'ready',overall_percent:100,summary}});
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
async function section(s,name){await s.p.locator(`.cfg-lane-tab[data-section="${name}"]`).click();await s.p.waitForTimeout(40);}
async function bellState(s){return s.p.locator('#legion-alert-bell').getAttribute('data-health-status');}
async function waitHealth(s,expected){await s.p.waitForFunction(state=>document.querySelector('#legion-alert-bell')?.dataset.healthStatus===state,expected,{timeout:6000});}
async function openBell(s){await s.p.locator('#legion-alert-bell').click();await s.p.locator('#legion-alert-panel').waitFor({state:'visible'});}
async function captureLatest(browser){
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024},{width:390,height:844}]){
  const s=await context(browser,{viewport,kind:viewport.width===1600?'partial':'healthy'});await waitHealth(s,viewport.width===1600?'error':'healthy');
  await screen(s,`connections-alerts-closed-${viewport.width}`);
  if(viewport.width===1600){
   await openBell(s);await screen(s,'connections-alert-popover');await s.p.keyboard.press('Escape');
   await section(s,'models');await screen(s,'models-missing-assignment');
   await section(s,'environment');await screen(s,'environment');
  }
  records.push({scope:'Isolated synthetic screenshot only',viewport,health:s.session.healthKind,metrics:await metrics(s)});await s.c.close();
 }
 const s=await context(browser);await waitHealth(s,'healthy');await screen(s,'healthy-bell');await s.c.close();
}
async function acceptance(browser){
 const before=JSON.parse(fs.readFileSync(path.join(out,'before-verification.json')));
 const beforeSources=JSON.parse(fs.readFileSync('/tmp/legion-settings-workspace-before/render-metadata.json')).source_sha256;
 const afterSources=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))).source_sha256;
 for(const name of['assets/legion/legion.css','assets/legion/orb.js','assets/legion/orb-activity.js','assets/legion/playbook-map.js','assets/legion/playbook-map.css'])check(`${name}: existing shell asset unchanged`,beforeSources[name]===afterSources[name]);
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024},{width:390,height:844}]){
  const s=await context(browser,{viewport,kind:viewport.width===1600?'partial':'healthy'});
  await waitHealth(s,viewport.width===1600?'error':'healthy');
  const label=`configure-${viewport.width}`,measurement=await railRecord(s,label),old=before.records.find(x=>x.label===label);
  if(old){
   for(const state of['collapsed','expanded']){
    check(`${label}/${state}: right rail computed presentation unchanged`,JSON.stringify(measurement[state].styles)===JSON.stringify(old[state].styles),{before:old[state].styles,after:measurement[state].styles});
    check(`${label}/${state}: right rail geometry and left width preserved`,JSON.stringify(measurement[state].right)===JSON.stringify(old[state].right)&&measurement[state].left.width===old[state].left.width,{before:old[state],after:measurement[state]});
   }
  }
  check(`${label}: one original orb`,measurement.collapsed.orbCount===1);
  if(old)check(`${label}: existing navigation order and logout retained`,JSON.stringify(measurement.collapsed.railLinks)===JSON.stringify(old.collapsed.railLinks));
  check(`${label}: no horizontal page overflow`,measurement.collapsed.viewport.scrollWidth<=viewport.width,measurement.collapsed.viewport);
  check(`${label}: one visible primary save`,await s.p.locator('#cfg-save:visible').count()===1);
  check(`${label}: all settings sections directly accessible`,await s.p.locator('.cfg-lane-tab[data-section]').count()===4);
  await screen(s,`connections-alerts-closed-${viewport.width}`);
  const railBefore=(await metrics(s)).left;
  await openBell(s);
  const pop=await s.p.locator('#legion-alert-panel').boundingBox(),railAfter=(await metrics(s)).left;
  check(`${label}: alert panel overlays within viewport without changing rail`,pop.x>=0&&pop.y>=0&&pop.x+pop.width<=viewport.width+1&&pop.y+pop.height<=viewport.height+1&&JSON.stringify(railBefore)===JSON.stringify(railAfter),pop);
  if(viewport.width===1600)await screen(s,'connections-alert-popover');
  await s.p.keyboard.press('Escape');
  check(`${label}: Escape closes alerts and restores bell focus`,await s.p.locator('#legion-alert-panel').isHidden()&&await s.p.locator('#legion-alert-bell').evaluate(e=>document.activeElement===e));
  await openBell(s);await s.p.locator('.cfg-page-card h1').click();
  check(`${label}: outside click dismisses popover`,await s.p.locator('#legion-alert-panel').isHidden());
  await section(s,'environment');
  check(`${label}: environment counts reflect profile`,await s.p.locator('#ground').innerText().then(t=>t.includes('314')&&t.includes('19')&&t.includes('7')));
  if(viewport.width===1600)await screen(s,'environment');
  await section(s,'models');
  if(viewport.width===1600){
   await screen(s,'models-missing-assignment');
   check('Confirmed missing assignment cannot show 100 percent availability',await s.p.locator('#cfg-readiness-pct').innerText().then(t=>!t.includes('100%')));
   check('Missing assignment and Models badge use same health result',await s.p.locator('#cfg-section-count-models').innerText()==='1'&&await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_WRITER"] .cfg-stage-availability').getAttribute('data-availability')==='missing');
  }
  check(`${label}: model section summary labels availability without asserting inference accuracy`,await s.p.locator('#models').innerText().then(t=>/availab|installed|missing/i.test(t))&&await s.p.locator('#cfg-readiness-copy').getAttribute('title').then(t=>/accuracy|inference/i.test(t)));
  await s.c.close();
 }
 // Edits and secrets stay in the same mounted form through section changes.
 {
  const s=await context(browser);await waitHealth(s,'healthy');
  check('Healthy bell has descriptive label and no issue count badge',/all applicable checks passed/.test(await s.p.locator('#legion-alert-bell').getAttribute('aria-label'))&&await s.p.locator('#legion-alert-bell .legion-alert-count').isHidden());
  check('Saved token is masked, readonly and truthfully retained',await s.p.locator('#cfg-splunk-token').evaluate(e=>e.type==='password'&&e.readOnly)&&await s.p.locator('#cfg-token-state').innerText().then(t=>/retain|keep|saved/i.test(t)&&!t.includes('will be cleared')));
  await screen(s,'healthy-bell');
  const initialHealth=s.session.healthCount;
  await s.p.locator('#cfg-ollama-host').fill('http://unsaved-fixture-host:11434');
  await s.p.locator('#cfg-token-toggle').click();await s.p.locator('#cfg-splunk-token').fill('synthetic-replacement-only');
  for(const name of['models','environment','advanced','connections'])await section(s,name);
  await s.p.evaluate(()=>{history.pushState(null,'','/configure?section=models#cfg-model-repair');dispatchEvent(new PopStateEvent('popstate'));});
  await s.p.locator('.cfg-stage-row[data-stage-key="OLLAMA_MODEL_QUERY_REPAIR"] [data-stage-details]').click();
  await s.p.locator('#cfg-model-details-value').fill('fixture-custom-repair:latest');await s.p.locator('#cfg-model-details-apply').click();await section(s,'connections');
  check('Unrelated drafts and replacement token survive all section switches',await s.p.locator('#cfg-ollama-host').inputValue()==='http://unsaved-fixture-host:11434'&&await s.p.locator('#cfg-splunk-token').inputValue()==='synthetic-replacement-only');
  check('Section changes cause no additional health request',s.session.healthCount===initialHealth,{before:initialHealth,after:s.session.healthCount});
  await s.p.locator('#cfg-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-save')?.disabled===false);await s.p.waitForTimeout(250);
  const first=s.session.saves.at(-1)?.values;
  check('Explicit save preserves addresses, model assignments and replacement semantics',first?.OLLAMA_HOST==='http://unsaved-fixture-host:11434'&&first?.SPLUNK_BASE_URL===values.SPLUNK_BASE_URL&&first?.OLLAMA_MODEL_QUERY_WRITER===values.OLLAMA_MODEL_QUERY_WRITER&&first?.SPLUNK_LAB_BEARER_TOKEN==='synthetic-replacement-only'&&first?.OLLAMA_MODEL_QUERY_REPAIR==='fixture-custom-repair:latest'&&first?.ENV_PROFILE_REFRESH_INTERVAL_MINUTES==='120',first?Object.keys(first):null);
  check('Successful save rechecks saved configuration',s.session.healthCount>initialHealth);
  await s.p.locator('#cfg-ollama-host').fill('http://fixture-model-host:11434');await s.p.locator('#cfg-save').click();await s.p.waitForTimeout(300);
  const second=s.session.saves.at(-1)?.values;
  check('Ordinary save never submits a masked token placeholder or replacement text',second&&(!Object.hasOwn(second,'SPLUNK_LAB_BEARER_TOKEN')||second.SPLUNK_LAB_BEARER_TOKEN==='__KEEP_EXISTING_SPLUNK_TOKEN__'),second?.SPLUNK_LAB_BEARER_TOKEN);
  await s.p.locator('#cfg-token-clear').click();await s.p.locator('#cfg-save').click();await s.p.waitForTimeout(300);
  check('Explicit token clearing remains possible',s.session.saves.at(-1)?.values.SPLUNK_LAB_BEARER_TOKEN==='');
  check('No automatic environment rebuild on load, tabs or saves',s.session.repairs.length===0);
  await section(s,'environment');const healthBeforeRepair=s.session.healthCount;
  await s.p.locator('#cfg-env-refresh').click();await s.p.waitForTimeout(250);
  check('Explicit environment refresh remains operational and rechecks health',s.session.repairs.length===1&&s.session.healthCount>healthBeforeRepair,{repairs:s.session.repairs.length,healthBeforeRepair,healthAfter:s.session.healthCount});
  await s.c.close();
 }
 // Each repair link starts on another authenticated page and focuses its exact control.
 for(const [kind,target,selected]of[['host-error','cfg-ollama-host','connections'],['auth-error','cfg-splunk-token','connections'],['missing','cfg-model-query-writer','models'],['warning','cfg-env-refresh','environment']]){
  const s=await context(browser,{pagePath:'/mcp',kind});await waitHealth(s,kind==='warning'?'warning':'error');await openBell(s);
  const beforeCount=s.session.healthCount;await s.p.locator(`.legion-alert-repair[href*="#${target}"]`).click();
  await s.p.waitForURL(`**/configure?section=${selected}#${target}`);await s.p.waitForFunction(id=>document.activeElement?.id===id,target,{timeout:2500}).catch(()=>{});
  const focus=await s.p.evaluate(id=>({active:document.activeElement?.id,target:id,panel:document.querySelector('#'+id)?.closest('.cfg-lane-panel')?.id,hidden:document.querySelector('#'+id)?.getBoundingClientRect().height,errors:window.__qaErrors}),target);
  check(`${kind}: exact repair control receives focus`,focus.active===target,focus);
  check(`${kind}: repair link activates correct section and focuses exact control`,await s.p.locator('#'+sectionTargets[selected]).isVisible()&&await s.p.locator('#'+target).isVisible());
  check(`${kind}: cross-page repair navigation does not rebuild or save`,!s.session.repairs.length&&!s.session.saves.length);
  check(`${kind}: fresh health cache prevents route navigation storm`,s.session.healthCount<=beforeCount+1,{before:beforeCount,after:s.session.healthCount});
  await s.c.close();
 }
 for(const [kind,expected]of[['healthy','healthy'],['warning','warning'],['missing','error'],['host-error','error'],['partial','error'],['unknown','unknown'],['stale','unknown'],['timeout','unknown']]){
  const s=await context(browser,{kind});await waitHealth(s,expected);await openBell(s);
  const active=await s.p.locator('.legion-alert-issue').count();
  check(`${kind}: highest severity and active issue count agree`,active===s.state.health.checks.filter(c=>['error','warning'].includes(c.status)).length||kind==='timeout',{state:await bellState(s),active});
  if(kind==='healthy')check('Optional recommendation missing does not fail active assignments',await bellState(s)==='healthy'&&!active);
  if(kind==='host-error')check('Host root cause shown without claiming all models missing',await s.p.locator('.legion-alert-body').innerText().then(t=>t.includes('availability is unknown')&&!t.includes('not installed')));
  if(['host-error','unknown','stale','timeout'].includes(kind))check(`${kind}: model summary availability stays unknown`,await s.p.locator('#cfg-readiness-pct').innerText()==='Unknown');
  if(kind==='partial')check('Partial failure lists blocking model error before environment warning',await s.p.locator('.legion-alert-issue').first().getAttribute('class').then(c=>c.includes('legion-alert-error'))&&active===2);
  if(kind==='missing'){
   s.state.health.checks.push(clone(s.state.health.checks.find(c=>c.status==='error')));
   await s.p.evaluate(()=>window.LegionHealth.refresh({force:true}));await waitHealth(s,'error');
   check('Duplicate issue IDs count once',await s.p.locator('.legion-alert-issue').count()===1);
   s.state.health=health('healthy');await s.p.evaluate(()=>window.LegionHealth.refresh({force:true}));await waitHealth(s,'healthy');
   check('Resolved issues clear automatically after recheck',await s.p.locator('.legion-alert-issue').count()===0&&await s.p.locator('#legion-alert-bell .legion-alert-count').isHidden());
  }
  await s.c.close();
 }
 {
  const s=await context(browser,{healthDelay:1200});
  check('Pending health is checking and popover stays closed',await bellState(s)==='checking'&&await s.p.locator('#legion-alert-panel').isHidden());
  await s.p.evaluate(()=>{window.LegionHealth.refresh();window.LegionHealth.refresh();window.LegionHealth.refresh();});
  await waitHealth(s,'healthy');check('Concurrent refreshes deduplicate',s.session.healthCount===1,s.session.healthCount);
  await s.c.close();
 }
}

async function firstDiscovery(browser) {
 const s=await context(browser,{pagePath:'/configure?section=connections'});
 let validate, attempts=0;
 await s.p.route('**/api/config/validate', async route=>{
   validate=route.request().postDataJSON();
   await route.fulfill({json:{ok:true,checks:[{name:'splunk_mcp',status:'ok'}],environment_profile_status:'in_progress'}});
 });
 await s.p.route('**/api/config/env-refresh',async route=>{
   if(route.request().method()==='POST') attempts++;
   const coverage=[null,{status:'partial',label:'Partial coverage',message:'Discovery inspected 2 of 3 listed indexes.'},{status:'empty',label:'No event sources',message:'No event sources were observed in the discovery window.'},{status:'complete',label:'',message:''}];
   const refresh=attempts ? {state:'ready',summary:{...summary,discovery_coverage:coverage[Math.min(attempts,3)]}} : {state:'error',detail:'Connection lost during discovery.',failure:{detail:'Check the saved connection and retry.'},summary:{ready:false}};
   await route.fulfill({json:{refresh}});
 });
 await s.p.locator('#cfg-splunk-details > summary').click();
 await s.p.locator('#cfg-test-splunk').click();
 await s.p.waitForFunction(()=>document.querySelector('#cfg-test-splunk')?.disabled===false);
 check('Testing the activated connection validates saved settings without sending editable draft values',validate?.use_saved===true && validate?.scope==='splunk' && !Object.hasOwn(validate,'values'),validate && Object.keys(validate));
 await section(s,'environment');
 await s.p.getByRole('button',{name:'Retry discovery'}).waitFor();
 check('An interrupted first build is actionable from the normal settings page',await s.p.locator('#cfg-env-refresh-state').innerText()==='Needs attention');
 await s.p.getByRole('button',{name:'Retry discovery'}).click();
 await s.p.getByRole('link',{name:'Open Data Domains'}).waitFor();
 check('The operator can retry with one click through the ordinary refresh API',attempts===1 && await s.p.locator('#cfg-env-refresh-state').innerText()==='Partial coverage');
 check('Partial discovery identifies the number of indexes inspected',/2 of 3/.test(await s.p.locator('#cfg-ground-copy').innerText()));
 await s.p.getByRole('button',{name:'Retry discovery'}).click();
 await s.p.waitForFunction(()=>document.querySelector('#cfg-env-refresh-state').textContent==='No event sources');
 check('Empty native discovery is distinct from complete coverage',/No event sources/.test(await s.p.locator('#cfg-ground-copy').innerText()));
 await s.p.getByRole('button',{name:'Retry discovery'}).click();
 await s.p.waitForFunction(()=>document.querySelector('#cfg-env-refresh-state').textContent==='Complete');
 check('A later complete refresh clears the coverage exception',attempts===3 && await s.p.getByRole('button',{name:'Refresh Data Domains'}).isVisible());
 await s.c.close();
}

(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox'],ignoreDefaultArgs:['--hide-scrollbars']});const version=browser.version();
 try{if(phase==='before')await baseline(browser);else if(argv.includes('--captures-only'))await captureLatest(browser);else if(argv.includes('--first-discovery-only'))await firstDiscovery(browser);else {await firstDiscovery(browser);await acceptance(browser);}}catch(error){check('Browser acceptance completes',false,error.stack);}finally{await browser.close();}
 check('No JavaScript errors',sessions.every(s=>!s.errors.length),sessions.flatMap(s=>s.errors));
  check('All mutations confined to explicitly isolated fixture save/validation/repair routes',sessions.every(s=>s.requests.filter(r=>r.method!=='GET').every(r=>['/api/config/runtime','/api/config/validate','/api/config/test-connection','/api/config/env-refresh','/api/config/health'].includes(r.path))));
 const report={scope:'Actual authenticated exported templates/assets, all HTTP intercepted, synthetic saved configuration only. No live changes or model/Splunk/training work.',phase,browser:version,source:JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),captures,capture_sha256:Object.fromEntries(captures.map(file=>[file,crypto.createHash('sha256').update(fs.readFileSync(path.join(out,file))).digest('hex')])),records,sessions,checks,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};
 const reportName=argv.includes('--captures-only')?'capture-verification.json':`${phase}-verification.json`;
 fs.writeFileSync(path.join(out,reportName),JSON.stringify(report,null,2)+'\n');
 console.log(JSON.stringify({phase,passed:report.passed,failed:report.failed,failures:checks.filter(c=>!c.pass),report:path.join(out,reportName)}));if(report.failed)process.exitCode=1;
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
