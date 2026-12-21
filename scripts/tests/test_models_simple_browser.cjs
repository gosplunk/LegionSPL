/* Actual authenticated templates and assets, every HTTP request intercepted.
 * Synthetic save/repair fixtures exist only in memory. No live credentials,
 * model work, environment rebuilds or production mutation are used.
 * Export first: .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-models-simple-after
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),childProcess=require('node:child_process');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const argv=process.argv.slice(2),arg=(n,d)=>{const i=argv.indexOf(n);return i<0?d:argv[i+1];};
const phase=arg('--phase','after'),root=path.resolve(arg('--fixture-root',`/tmp/legion-models-simple-${phase}`));
const out=path.resolve(arg('--out','/home/operator/LegionSPL/output/playwright/models-simple'));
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
async function context(browser,{pagePath='/configure',viewport={width:1600,height:1000},kind='healthy',healthDelay=0,environmentMode='ready',currentValues={},usingRecommended=[],actualRecommendations=false,issueKey=null,missingRecommended=false,...options}={}){
 const c=await browser.newContext({viewport,reducedMotion:'reduce',...options});
 const session={requests:[],errors:[],healthCount:0,saves:[],repairs:[],healthKind:kind};sessions.push(session);
 const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
 const state={runtime:{...clone(runtime),model_role_families:meta.model_role_families||[]},health:health(kind)};
 for(const key of Object.keys(roleKeys))state.runtime.recommended_model_assignments[key]=actualRecommendations?meta.recommended_model_assignments[key]:'fixture-recommended-'+key.toLowerCase()+':latest';
 Object.assign(state.runtime.values,currentValues);Object.assign(state.runtime.effective_model_assignments,currentValues);
 for(const key of usingRecommended){state.runtime.values[key]=state.runtime.recommended_model_assignments[key];state.runtime.effective_model_assignments[key]=state.runtime.recommended_model_assignments[key];}
 if(kind==='healthy'){
  state.health.models=Object.keys(roleKeys).map(key=>({key,model:state.runtime.values[key],host:values.OLLAMA_HOST,status:'available'}));
  state.health.hosts[0].models=[...new Set(Object.values(state.runtime.effective_model_assignments))];
  state.runtime.ollama_available_models=state.health.hosts[0].models;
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
 if(kind==='missing'||kind==='partial'){
  const key=issueKey||'OLLAMA_MODEL_QUERY_WRITER';
  if(key!=='OLLAMA_MODEL_QUERY_WRITER'){
   state.runtime.values.OLLAMA_MODEL_QUERY_WRITER=values.OLLAMA_MODEL_QUERY_WRITER;
   state.runtime.effective_model_assignments.OLLAMA_MODEL_QUERY_WRITER=values.OLLAMA_MODEL_QUERY_WRITER;
  }
  const model=missingRecommended?state.runtime.recommended_model_assignments[key]:'fixture-missing-'+key.toLowerCase()+':latest';
  state.runtime.values[key]=model;state.runtime.effective_model_assignments[key]=model;
  state.health.models=Object.keys(roleKeys).map(k=>({key:k,model:state.runtime.values[k],host:values.OLLAMA_HOST,status:k===key?'missing':'available'}));
  state.health.hosts[0].models=[...new Set(state.health.models.filter(row=>row.status==='available').map(row=>row.model))];
  state.runtime.ollama_available_models=state.health.hosts[0].models;
  state.health.checks=state.health.checks.filter(c=>!c.id.startsWith('model-'));
  state.health.checks.push({id:'model-'+key,status:'error',label:'Assigned stage model missing',message:'The assigned model is not installed on the configured host.',action:{label:'Review assignment',href:'/configure?section=models#'+roleKeys[key]}});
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
   session.healthCount++;if(healthDelay<0)await new Promise(resolve=>{session.releaseHealth=resolve;});else if(healthDelay)await new Promise(resolve=>setTimeout(resolve,healthDelay));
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
    return json({...state.runtime,active_model_assignments:{...state.runtime.effective_model_assignments,REGEX_SME_MODEL:state.runtime.effective_model_assignments.OLLAMA_MODEL_QUERY_WRITER},model_activation:{status:'active',scope:'new_investigations_in_this_process',roles:Object.fromEntries([...Object.keys(roleKeys),'REGEX_SME_MODEL'].map(k=>[k,{endpoint:state.runtime.values.OLLAMA_HOST,mode:k==='REGEX_SME_MODEL'?'inherit':'explicit'}]))},health:state.health,ok:true,validation:{checks:[],expected_models:['fixture-assigned:latest'],ollama_available_models:['fixture-assigned:latest']}});
   }
   return json({...state.runtime,active_model_assignments:{...state.runtime.effective_model_assignments,REGEX_SME_MODEL:state.runtime.effective_model_assignments.OLLAMA_MODEL_QUERY_WRITER},model_activation:{status:'active',scope:'new_investigations_in_this_process',roles:Object.fromEntries([...Object.keys(roleKeys),'REGEX_SME_MODEL'].map(k=>[k,{endpoint:state.runtime.values.OLLAMA_HOST,mode:k==='REGEX_SME_MODEL'?'inherit':'explicit'}]))},health:state.health});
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

const originalModelRows='.cfg-stage-row:not([data-stage-key="REGEX_SME_MODEL"])';
const sectionTargets={connections:'connect',models:'models',environment:'ground',advanced:'validate'};
async function section(s,name){await s.p.locator(`.cfg-lane-tab[data-section="${name}"]`).click();await s.p.waitForTimeout(70);}
async function ready(s){await s.p.waitForFunction(()=>document.querySelector('#legion-alert-bell')?.dataset.healthStatus==='healthy');}
async function draft(s){return s.p.evaluate(ids=>Object.fromEntries(Object.entries(ids).map(([key,id])=>[key,document.getElementById(id).value])),roleKeys);}
async function shot(s,name,fullPage=false){const file=name+'.png';await s.p.screenshot({path:path.join(out,file),fullPage});captures.push(file);}
async function compareRails(s,label){
 const after=await railRecord(s,label),before=JSON.parse(fs.readFileSync(path.join(out,'before-verification.json'))).records.find(r=>r.label===label);
 for(const state of['collapsed','expanded']){
  check(`${label}/${state}: right rail computed style and geometry identical`,JSON.stringify(after[state].right)===JSON.stringify(before[state].right)&&JSON.stringify(after[state].styles)===JSON.stringify(before[state].styles));
  check(`${label}/${state}: narrow left rail width, links and original orb preserved`,after[state].left.width===before[state].left.width&&after[state].orbCount===1&&JSON.stringify(after[state].railLinks)===JSON.stringify(before[state].railLinks));
 }
}
function preservedSource(){
 const before=JSON.parse(fs.readFileSync('/tmp/legion-models-simple-before/render-metadata.json')),after=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
 for(const name of['legion.css','orb.js','orb-activity.js','health-alerts.js','health-alerts.css'])check(name+': shared asset byte identity preserved',before.source_sha256['assets/legion/'+name]===after.source_sha256['assets/legion/'+name]);
 const beforeHTML=fs.readFileSync('/tmp/legion-models-simple-before/configure.html','utf8'),afterHTML=fs.readFileSync(path.join(root,'configure.html'),'utf8');
 for(const [name,start,end]of[['Splunk MCP connection','<section class="cfg-service-block" aria-labelledby="cfg-splunk-heading">','<details class="cfg-advanced cfg-connect-advanced" id="cfg-connection-options">'],['Environment','<section id="ground"','<div id="cfg-sticky-footer"'],['Advanced','<section id="validate"','<section id="ground"']]){
  const get=s=>s.slice(s.indexOf(start),s.indexOf(end));check(name+' HTML preserved byte-for-byte',get(beforeHTML)===get(afterHTML));
 }
 const funcs=['cfgUpdateAdvancedSummaries','cfgRedactArtifact','cfgShowArtifact','cfgSelectArtifactFromRoute','cfgInitAdvanced','cfgRenderEnvRefresh','cfgUpdateDataDomainsAction','cfgPollEnvRefresh','cfgRenderEnvStages'];
 function body(html,name){
  const candidates=['  function '+name+'(','  async function '+name+'('].map(marker=>html.indexOf(marker)).filter(i=>i>=0);
  if(!candidates.length)return null;
  const tail=html.slice(Math.min(...candidates));
  const ends=['\n  function ','\n  async function '].map(marker=>tail.indexOf(marker,1)).filter(i=>i>=0);
  const closed=tail.indexOf('\n  }\n');return closed>=0?tail.slice(0,closed+5):ends.length?tail.slice(0,Math.min(...ends)):tail;
 }
 for(const name of funcs)check(name+': established task function preserved byte-for-byte',body(beforeHTML,name)!==null&&body(beforeHTML,name)===body(afterHTML,name));
 const py="import ast,json,sys; a=ast.parse(open(sys.argv[1]).read()); b=ast.parse(open(sys.argv[2]).read()); f=lambda t:{n.name:ast.dump(n,include_attributes=False) for n in t.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))}; x,y=f(a),f(b); print(json.dumps({'changed':[k for k in x if x[k]!=y.get(k)],'added':[k for k in y if k not in x],'count':len(x)}))";
 const source=JSON.parse(childProcess.execFileSync('python3',['-c',py,'/tmp/legion-models-simple-before/web_ui_server.py','/home/operator/LegionSPL/scripts/web_ui_server.py'],{encoding:'utf8'}));
 check('Changes since historical fixture remain in configuration, provider health, and runtime assignment display',source.changed.every(name=>['_saved_health_snapshot','_config_snapshot','_validate_runtime_config','_analyst_runtime_models_payload','_runtime_rail_script','_configure_page_body','_inference_nodes_ops_page_body','_mcp_page_body'].includes(name))&&source.added.every(name=>name==='_model_activation_snapshot'),source);records.push({kind:'source-preservation',...source});
}
async function waitState(s,expected){await s.p.waitForFunction(value=>document.querySelector('#legion-alert-bell')?.dataset.healthStatus===value,expected,{timeout:6000});}
async function details(s,key,{advanced=false}={}){
 if(advanced){await s.p.locator('#cfg-model-installation-advanced').evaluate(e=>e.open=true);await s.p.locator(`#cfg-stage-details-list [data-stage-details="${key}"]`).click();}
 else await s.p.locator(`.cfg-stage-row[data-stage-key="${key}"] [data-stage-details]`).click();
 await s.p.locator('#cfg-model-details').waitFor({state:'visible'});
}
async function captureLatest(browser){
 const matches=Object.keys(roleKeys).filter(k=>!['OLLAMA_MODEL_QUERY_WRITER','OLLAMA_MODEL_QUERY_REPAIR'].includes(k));
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024}]){
  const s=await context(browser,{viewport,usingRecommended:matches,actualRecommendations:true});await ready(s);await section(s,'models');
  if(viewport.width===1600){await shot(s,'models');await shot(s,'models-full',true);}else await shot(s,'models-'+viewport.width);
  await s.c.close();
 }
}
async function acceptance(browser){
 preservedSource();
 for(const viewport of[{width:1600,height:1000},{width:1024,height:900},{width:768,height:1024}]){
  const s=await context(browser,{viewport});await ready(s);await compareRails(s,`configure-${viewport.width}`);await section(s,'models');
  check(`${viewport.width}: eleven original roles plus optional Regex SME and two concise headers`,await s.p.locator('.cfg-stage-row[data-stage-key]:visible').count()===12&&JSON.stringify(await s.p.locator('.cfg-stage-table thead th').allTextContents())===JSON.stringify(['Role','Assigned model']));
  check(`${viewport.width}: installation and technical options initially collapsed`,await s.p.locator('#cfg-model-installation-advanced').getAttribute('open')===null);
  for(const [key,id]of Object.entries(roleKeys)){
   const row=s.p.locator(`[data-stage-key="${key}"]`);
   check(`${viewport.width}/${key}: existing repair ID is one visible native selector with no duplicate editor and one role information button`,await row.locator('select').count()===1&&await row.locator('#'+id).isVisible()&&await row.locator('input').count()===0&&await row.locator('button:not([data-stage-details]):not(.cfg-role-info)').count()===0&&await row.locator('.cfg-role-info').count()===1);
  }
  check(`${viewport.width}: rendering preserves all saved assignments`,JSON.stringify(await draft(s))===JSON.stringify(Object.fromEntries(Object.keys(roleKeys).map(k=>[k,values[k]]))));
  check(`${viewport.width}: custom available assignments stay neutral with compact missing recommendation suggestions`,await s.p.locator('.cfg-stage-selector.is-recommended').count()===0&&await s.p.locator(originalModelRows+' .cfg-stage-suggestion:visible').count()===11&&await s.p.locator(originalModelRows+' .cfg-stage-availability[data-availability="available"]').count()===11&&await s.p.locator('#legion-alert-bell').getAttribute('data-health-status')==='healthy');
  check(`${viewport.width}: no horizontal overflow`,(await metrics(s)).viewport.scrollWidth<=viewport.width);
  const unchanged=await draft(s),health=s.session.healthCount;
  await s.p.locator('#cfg-model-planner').click();await s.p.keyboard.press('Escape');
  await details(s,'OLLAMA_MODEL_QUERY_PLANNER');const modal=await s.p.locator('#cfg-model-details').boundingBox();
  check(`${viewport.width}: local model details stays within viewport`,modal.x>=0&&modal.y>=0&&modal.x+modal.width<=viewport.width+1&&modal.y+modal.height<=viewport.height+1,modal);
  await s.p.locator('#cfg-model-details-close').click();
  check(`${viewport.width}: opening dropdown and Details changes no assignment or check/save state`,JSON.stringify(await draft(s))===JSON.stringify(unchanged)&&s.session.requests.every(r=>r.method==='GET')&&s.session.healthCount===health&&await s.p.locator('#cfg-draft-state').innerText().then(t=>t.includes('Saved configuration confirmed')));
  await s.c.close();
 }
 // Distinct configured values expose accidental parent/child mirroring or render mutation.
 {
  const currentValues=Object.fromEntries(Object.keys(roleKeys).map((key,i)=>[key,`fixture-distinct-stage-${i}:latest`]));
  const s=await context(browser,{currentValues});await ready(s);await section(s,'models');for(const sectionName of['environment','advanced','connections','models'])await section(s,sectionName);
  check('Eleven distinct saved values survive mounting and section changes unchanged',JSON.stringify(await draft(s))===JSON.stringify(currentValues));await s.c.close();
 }
 {
  const planner='fixture-installed-planner:latest',analyst='fixture-installed-analyst:latest';
  const s=await context(browser,{currentValues:{OLLAMA_MODEL_QUERY_PLANNER:planner,OLLAMA_MODEL_ANALYST_REVIEWER:analyst}});await ready(s);
  s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_QUERY_PLANNER=analyst;
  await s.p.reload({waitUntil:'domcontentloaded'});await s.p.waitForTimeout(300);await section(s,'models');
  const previous=s.state.health;const failed=health('host-error');failed.models=previous.models.map(row=>({...row,status:'unknown'}));s.state.health=failed;
  await s.p.evaluate(()=>window.LegionHealth.refresh({force:true}));await waitState(s,'error');
  const suggestion=await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_PLANNER"] .cfg-stage-suggestion-text').innerText();
  await s.p.locator('#cfg-model-planner').selectOption(analyst);
  check('Host failure invalidates cached availability for a new draft selection and its recommendation',await s.p.locator('#cfg-model-planner').inputValue()===analyst&&await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_PLANNER"] .cfg-stage-availability').getAttribute('data-assignment-state')==='pending'&&await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_PLANNER"] .cfg-stage-model-health').innerText().then(t=>/provider unavailable/i.test(t))&&/unknown/i.test(suggestion)&&!/available|not installed/i.test(suggestion));
  await s.c.close();
 }
 for(const [key,id]of Object.entries(roleKeys)){
  const s=await context(browser);await ready(s);await section(s,'models');const before=await draft(s),health=s.session.healthCount;
  await s.p.locator('#'+id).selectOption(s.state.runtime.recommended_model_assignments[key]);const after=await draft(s);
  check(`${key}: selecting recommendation updates this stage only`,Object.entries(after).every(([k,v])=>v===(k===key?s.state.runtime.recommended_model_assignments[key]:before[k])));
  const row=s.p.locator(`[data-stage-key="${key}"]`);
  check(`${key}: exact match displays recommended styling and inline badge, with suggestion hidden`,await row.locator('.cfg-stage-selector.is-recommended').count()===1&&await row.locator('.cfg-selector-recommended').isVisible()&&await row.locator('.cfg-stage-suggestion').isHidden());
  check(`${key}: stage selection remains unsaved and causes no network work`,s.session.requests.every(r=>r.method==='GET')&&!s.session.saves.length&&s.session.healthCount===health&&await s.p.locator('#cfg-readiness-copy').innerText().then(t=>t.includes('pending change'))&&await s.p.locator('#cfg-model-configuration').getAttribute('data-state')==='pending');
  await s.c.close();
 }
 {
  const key='OLLAMA_MODEL_ANALYST_REVIEWER',s=await context(browser,{usingRecommended:[key]});await ready(s);await section(s,'models');
  check('Recommended badge reflects configured equality instead of selection history',await s.p.locator(`[data-stage-key="${key}"] .cfg-selector-recommended`).isVisible()&&await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_PLANNER"] .cfg-selector-recommended').isHidden());
  await details(s,key,{advanced:true});check('Advanced details access retains full matching identifiers',await s.p.locator('#cfg-model-details-assigned').innerText()===s.state.runtime.recommended_model_assignments[key]);await s.p.keyboard.press('Escape');await s.c.close();
 }
 for(const [kind,expected]of[['healthy','healthy'],['missing','error'],['partial','error'],['host-error','error'],['unknown','unknown'],['stale','unknown'],['timeout','unknown']]){
  const s=await context(browser,{kind});await waitState(s,expected);await section(s,'models');
  if(['unknown','stale','timeout','host-error'].includes(kind))check(`${kind}: rows distinguish provider failure from unknown health without false missing-model claims`,await s.p.locator(originalModelRows+` .cfg-stage-availability[data-availability="${kind==='host-error'?'unavailable':'unknown'}"]`).count()===11&&await s.p.locator(originalModelRows+' .cfg-stage-suggestion-text').allTextContents().then(texts=>texts.every(t=>!/not installed/i.test(t))));
  else if(kind==='missing'||kind==='partial')check(`${kind}: only confirmed missing assignment fails its row`,await s.p.locator(originalModelRows+' .cfg-stage-availability[data-availability="missing"]').count()===1&&await s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_WRITER"] .cfg-stage-availability').getAttribute('data-availability')==='missing');
  else check('Absent optional recommendations stay separate from healthy assigned models',await s.p.locator(originalModelRows+' .cfg-stage-availability[data-availability="available"]').count()===11&&await s.p.locator(originalModelRows+' .cfg-stage-suggestion-text').allTextContents().then(t=>t.every(text=>/not installed/i.test(text))));
  await s.c.close();
 }
 {
  const s=await context(browser,{kind:'missing',missingRecommended:true});await waitState(s,'error');await section(s,'models');const row=s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_WRITER"]');
  check('Assigned recommendation can be matched yet missing; match badge never asserts availability',await row.locator('.cfg-selector-recommended').isVisible()&&await row.locator('.cfg-stage-availability').getAttribute('data-availability')==='missing'&&await row.locator('.cfg-stage-suggestion').isHidden());await s.c.close();
 }
 {
  const s=await context(browser,{healthDelay:-1});await section(s,'models');
  check('Pending health is checking and model row availability stays unknown',await s.p.locator('#legion-alert-bell').getAttribute('data-health-status')==='checking'&&await s.p.locator(originalModelRows+' .cfg-stage-availability[data-availability="unknown"]').count()===11);
  s.session.releaseHealth();await ready(s);await s.c.close();
 }
 {
  const s=await context(browser);await ready(s);await section(s,'models');s.p.on('dialog',dialog=>dialog.accept());await s.p.locator('#cfg-family-reset').click();
  check('Explicit recommended stack changes all eleven draft assignments',Object.entries(await draft(s)).every(([key,v])=>v===s.state.runtime.recommended_model_assignments[key])&&await s.p.locator('.cfg-stage-selector.is-recommended').count()===11&&!s.session.saves.length);await s.c.close();
 }
 {
  const long='hf.co/fixture-organization/model-with-a-long-exact-unmodified-custom-quantization-build-Q8_0-GGUF:latest',csv='fixture-fallback-alpha:latest, fixture-fallback-beta:latest';
  const custom={OLLAMA_MODEL_ANALYST_REVIEWER:long,OLLAMA_MODEL_QUERY_REPAIR:'custom-repair:latest',OLLAMA_MODEL_QUERY_PLANNER_FALLBACK:csv};
  const s=await context(browser,{kind:'unknown',currentValues:custom});await section(s,'models');
  check('Long identifiers and fallback CSV remain exact native option values',await draft(s).then(d=>Object.entries(custom).every(([key,value])=>d[key]===value)));
  await details(s,'OLLAMA_MODEL_ANALYST_REVIEWER');
  check('Details exposes complete current and recommended identifiers plus exact manual command',await s.p.locator('#cfg-model-details-assigned').innerText()===long&&await s.p.locator('#cfg-model-details-recommended').innerText()===s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_ANALYST_REVIEWER&&await s.p.locator('#cfg-model-details-command').innerText()==='ollama pull '+s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_ANALYST_REVIEWER);
  await s.p.locator('#cfg-model-details-value').fill(long+'-cancelled');await s.p.keyboard.press('Escape');
  check('Cancelling custom details editor leaves the saved assignment intact',await s.p.locator('#cfg-model-analyst').inputValue()===long);
  await details(s,'OLLAMA_MODEL_ANALYST_REVIEWER');await s.p.locator('#cfg-model-details-copy').click();
  check('Copy command uses full recommendation and starts no download',await s.p.evaluate(()=>window.__fixtureClipboard)==='ollama pull '+s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_ANALYST_REVIEWER&&s.session.requests.every(r=>r.method==='GET'));
  await s.p.evaluate(()=>{delete navigator.clipboard;document.execCommand=command=>{const active=document.activeElement;window.__fixtureDialogFallback={command,parent:active?.parentElement?.id,value:active?.value,start:active?.selectionStart,end:active?.selectionEnd};return command==='copy'&&active?.tagName==='TEXTAREA'&&active.parentElement?.id==='cfg-model-details'&&active.selectionStart===0&&active.selectionEnd===active.value.length;};});
  await s.p.locator('#cfg-model-details-copy').click();
  const fallback=await s.p.evaluate(()=>({...window.__fixtureDialogFallback,focus:document.activeElement?.id}));
  check('HTTP clipboard fallback selects the full command inside active modal and restores Copy focus',fallback.parent==='cfg-model-details'&&fallback.value==='ollama pull '+s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_ANALYST_REVIEWER&&fallback.start===0&&fallback.end===fallback.value.length&&fallback.focus==='cfg-model-details-copy'&&await s.p.locator('#cfg-model-details-status').innerText().then(t=>t.includes('Command copied')),fallback);
  await s.p.locator('#cfg-model-details-value').fill(long+'-edited');await s.p.locator('#cfg-model-details-apply').click();
  await details(s,'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK');await s.p.locator('#cfg-model-details-value').fill(csv+', fixture-fallback-third:latest');await s.p.locator('#cfg-model-details-apply').click();
  await section(s,'connections');await s.p.locator('#cfg-ollama-host').fill('http://unrelated-saved-host:11434');await s.p.locator('#cfg-token-toggle').click();await s.p.locator('#cfg-splunk-token').fill('synthetic-replacement-for-fixture');
  await section(s,'environment');await s.p.locator('#cfg-env-auto-refresh-interval').selectOption('120');await section(s,'models');
  await s.p.locator('#cfg-model-query-writer').selectOption(s.state.runtime.recommended_model_assignments.OLLAMA_MODEL_QUERY_WRITER);
  check('Primary selector preserves custom child assignment and other-section drafts',await s.p.locator('#cfg-model-repair').inputValue()===custom.OLLAMA_MODEL_QUERY_REPAIR&&await s.p.locator('#cfg-ollama-host').inputValue()==='http://unrelated-saved-host:11434'&&await s.p.locator('#cfg-splunk-token').inputValue()==='synthetic-replacement-for-fixture');
  await s.p.locator('#cfg-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-save')?.textContent==='Save changes'&&document.querySelector('#cfg-draft-state')?.textContent.includes('Saved configuration confirmed'));
  const sent=s.session.saves.at(-1)?.values;
  check('Save persists exact custom identifiers, CSV order, stage isolation and token replacement',sent&&sent.OLLAMA_MODEL_ANALYST_REVIEWER===long+'-edited'&&sent.OLLAMA_MODEL_QUERY_PLANNER_FALLBACK===csv+', fixture-fallback-third:latest'&&sent.OLLAMA_MODEL_QUERY_REPAIR===custom.OLLAMA_MODEL_QUERY_REPAIR&&sent.SPLUNK_LAB_BEARER_TOKEN==='synthetic-replacement-for-fixture');
  await s.p.reload({waitUntil:'domcontentloaded'});await s.p.waitForTimeout(300);await section(s,'models');
  check('Reload restores saved exact identifiers and fallback list from fixture persistence',await s.p.locator('#cfg-model-analyst').inputValue()===long+'-edited'&&await s.p.locator('#cfg-model-planner-fallback').inputValue()===csv+', fixture-fallback-third:latest'&&await s.p.locator('#cfg-model-repair').inputValue()===custom.OLLAMA_MODEL_QUERY_REPAIR);
  check('Reload never returns saved token text to the browser',await s.p.locator('#cfg-splunk-token').inputValue()!=='synthetic-replacement-for-fixture');await s.c.close();
 }
 // Every stage keeps its existing exact repair target across authenticated pages.
 for(const [key,id]of Object.entries(roleKeys)){
  const s=await context(browser,{pagePath:'/mcp',kind:'missing',issueKey:key});await waitState(s,'error');await s.p.locator('#legion-alert-bell').click();await s.p.locator(`.legion-alert-repair[href*="#${id}"]`).click();await s.p.waitForURL('**/configure?section=models#'+id);await s.p.waitForFunction(target=>document.activeElement?.id===target,id,{timeout:6000});
  check(`${key}: repair from another page focuses existing native selector without side effects`,await s.p.locator('#'+id).isVisible()&&await s.p.locator('#'+id).evaluate(e=>e.tagName==='SELECT')&&s.session.requests.every(r=>r.method==='GET')&&s.session.healthCount===1);await s.c.close();
 }
 await captureLatest(browser);
}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox'],ignoreDefaultArgs:['--hide-scrollbars']});const version=browser.version();
 try{if(phase==='before')await baseline(browser);else if(argv.includes('--captures-only'))await captureLatest(browser);else await acceptance(browser);}catch(error){check('Browser acceptance completes',false,error.stack);}finally{await browser.close();}
 check('No JavaScript errors',sessions.every(s=>!s.errors.length),sessions.flatMap(s=>s.errors));
 const report={scope:'Actual authenticated templates/assets, all HTTP requests intercepted. Synthetic current values and availability only. No live changes or model/environment work.',phase,browser:version,source:JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),captures,capture_sha256:Object.fromEntries(captures.map(file=>[file,crypto.createHash('sha256').update(fs.readFileSync(path.join(out,file))).digest('hex')])),checks,records,sessions,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};
 const reportName=argv.includes('--captures-only')?'capture-verification.json':phase+'-verification.json';
 fs.writeFileSync(path.join(out,reportName),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({passed:report.passed,failed:report.failed,failures:checks.filter(c=>!c.pass),report:path.join(out,reportName)}));if(report.failed)process.exitCode=1;
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
