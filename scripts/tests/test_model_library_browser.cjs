#!/usr/bin/env node
/** Actual Settings templates with intercepted deterministic APIs. No production writes. */
'use strict';
const fs=require('node:fs'),path=require('node:path'),{execFileSync}=require('node:child_process');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),root=path.resolve(process.argv[2]||'/tmp/legion-model-library-ui');
const out=path.resolve(process.argv[3]||path.join(repo,'output/playwright/model-library-option-b'));
const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),origin='http://settings-fixture.invalid';
const keys=[...new Set(meta.model_role_families.flatMap(f=>f.assignments.flatMap(s=>[s.env_key,...(s.mirror_keys||[])])))];
const writer='OLLAMA_MODEL_QUERY_WRITER',regex='REGEX_SME_MODEL',summary='OLLAMA_MODEL_FINAL_SUMMARY';
const ids={reasoning:'TechyShishy/ministral-3:3b-reasoning-2512-q4_K_M',fallback:'ministral-3:3b',writer:'granite4:3b',peer:'gemma3:4b',analysis:'hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF:latest',unassigned:'llama3.1:8b'};
const metadata=JSON.parse(execFileSync(path.join(repo,'.venv/bin/python'),['-c','import json,sys; from scripts.model_library_metadata import model_library_metadata_map; print(json.dumps(model_library_metadata_map(json.load(sys.stdin))))'],{cwd:repo,input:JSON.stringify([...Object.values(ids),'missing/model','org/unknown-model'])}));
const clone=x=>JSON.parse(JSON.stringify(x)),token=(c,m)=>'@connection:'+encodeURIComponent(c)+':'+encodeURIComponent(m);
const checks=[],captures=[],sessions=[];fs.mkdirSync(out,{recursive:true});
const check=(name,condition,detail)=>{if(!condition)console.error('FAIL:',name,detail??'');checks.push({name,pass:!!condition,...(detail===undefined?{}:{detail})});};
async function fixture(browser,options={}){
 const assignments={};for(const f of meta.model_role_families)for(const a of f.assignments)for(const key of [a.env_key,...a.mirror_keys||[]])assignments[key]=f.id==='planning'?(key.endsWith('FALLBACK')?ids.fallback:ids.reasoning):f.id==='generation'?ids.writer:f.id==='peer_review'?ids.peer:ids.analysis;
 const values={OLLAMA_HOST:'http://fixture-model-host:11434',SPLUNK_BASE_URL:'https://fixture-splunk:8089',SPLUNK_WEB_URL:'https://fixture-splunk:8000',SPLUNK_MCP_URL:'https://fixture-splunk:8089/services/mcp',SPLUNK_LAB_BEARER_TOKEN:'__KEEP_EXISTING_SPLUNK_TOKEN__',REGEX_SME_MODE:'inherit',REGEX_SME_MODEL:'',...assignments,...options.values};
 const connections=[{id:'local',display_name:'Primary Ollama',provider_type:'ollama',runner:'ollama',base_url:values.OLLAMA_HOST,model_ids:Object.values(ids),api_key_configured:false},...(options.multiple?[{id:'remote',display_name:'Lab vLLM',provider_type:'openai_compatible',runner:'vllm',base_url:'http://fixture-vllm/proxy/v1',model_ids:[ids.writer,'org/unknown-model'],api_key_configured:true}]:[])];
 let roles=Object.fromEntries(keys.map(k=>[k,{connection_id:'local',model_id:values[k]}])),active=clone(values),activeRoles=clone(roles);
 const session={requests:[],saves:[],errors:[],mode:options.saveMode||'success'};sessions.push(session);
 const effectiveRoles=()=>({...activeRoles,[regex]:active.REGEX_SME_MODE==='explicit'?(activeRoles[regex]||{connection_id:'local',model_id:active[regex]}):activeRoles[writer]});
 function health(){return {status:options.unavailable?'error':'healthy',checking:false,checked_at:options.noHealth?null:new Date(Date.now()-(options.stale?3600000:0)).toISOString(),stale_after_seconds:120,connections:connections.map(c=>({connection_id:c.id,host:c.base_url,status:options.unavailable?'error':'pass',connectivity:{status:options.unavailable?'error':'pass'},discovery:{status:'pass'},model_ids:c.model_ids})),checks:[{id:'host-0',status:options.unavailable?'error':'pass'},{id:'splunk-mcp',status:'pass'}],models:Object.entries(effectiveRoles()).map(([key,a])=>({key,connection_id:a.connection_id,model:a.model_id,status:options.unavailable?'unknown':connections.find(c=>c.id===a.connection_id)?.model_ids.includes(a.model_id)?'available':'missing'})),regex_sme:{mode:active.REGEX_SME_MODE,connection_id:effectiveRoles()[regex].connection_id,model:effectiveRoles()[regex].model_id,endpoint:connections.find(c=>c.id===effectiveRoles()[regex].connection_id)?.base_url,status:options.unavailable?'unknown':'available'},environment:{present:true,ready:true}};}
 function runtime(){return {model_connections:clone(connections),role_assignments:clone(roles),active_role_assignments:clone(effectiveRoles()),model_library_metadata:metadata,values:clone(values),effective_model_assignments:Object.fromEntries(keys.map(k=>[k,values[k]])),active_model_assignments:{...Object.fromEntries(keys.map(k=>[k,active[k]])),[regex]:effectiveRoles()[regex].model_id},model_activation:{status:options.activation||'active',scope:'new_investigations_in_this_process',roles:Object.fromEntries(Object.entries(effectiveRoles()).map(([k,a])=>[k,{endpoint:connections.find(c=>c.id===a.connection_id)?.base_url,mode:k===regex?active.REGEX_SME_MODE:'explicit'}]))},model_role_families:meta.model_role_families,recommended_model_assignments:{...assignments,...options.recommendedAssignments},ollama_available_models:connections[0].model_ids,expected_models:Object.values(ids),secret_state:{splunk_token_present:true},health:health(),environment_profile_refresh:{state:'ready',overall_percent:100,summary:{ready:true}},personalization:{state:'ready'},model_stack:{}};}
 const c=await browser.newContext({viewport:options.viewport||{width:1513,height:1040},reducedMotion:'reduce',...(options.touch?{hasTouch:true,isMobile:true}:{})});
 await c.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url());session.requests.push({method:request.method(),path:u.pathname,body:request.postData()});
  const json=(x,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(x)});
  if(u.origin!==origin)return route.fulfill({contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()}}'});
  if(u.pathname==='/configure')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'configure.html'))});
  if(u.pathname.startsWith('/brand/')||u.pathname.startsWith('/assets/legion/')){const name=u.pathname.replace(/^\/(brand|assets\/legion)\//,'');if(!Object.hasOwn(meta.legion_public_assets,name))return route.fulfill({status:404,body:''});return route.fulfill({contentType:meta.legion_public_assets[name],body:fs.readFileSync(path.join(root,'brand',name))});}
  if(u.pathname==='/api/config/runtime'){
   if(request.method()==='POST'){const data=request.postDataJSON();session.saves.push(data);if(session.mode==='save-fail')return json({error:'Synthetic persistence failure'},500);Object.assign(values,data.values);if(data.role_assignments)roles=clone(data.role_assignments);if(session.mode==='activation-fail')return json({...runtime(),ok:false,error:'Synthetic activation failure',model_activation:{...runtime().model_activation,status:'failed'}},500);active=clone(values);activeRoles=clone(roles);return json({...runtime(),ok:true,validation:{checks:[],summary:{ok:1,warn:0,error:0}}});}return json(runtime());
  }
  if(u.pathname==='/api/config/health')return json(health());
  if(u.pathname==='/api/config/validate')return json({ok:true,checks:[],summary:{ok:1,warn:0,error:0},ollama_available_models:connections[0].model_ids});
  if(u.pathname==='/api/config/env-refresh')return json({refresh:{state:'ready',overall_percent:100,summary:{ready:true}}});
  if(u.pathname==='/api/session/status')return json({username:'fixture',role:'admin',onboarding_seen:true,activity:{state:'idle'}});
  if(u.pathname==='/api/runtime/ops-summary')return json({connected:true,connection_state:'connected',models_loaded_names:[]});
  if(request.method()!=='GET')return route.fulfill({status:405,body:'Fixture denies undeclared mutation'});return json({items:[],models:[],records:[],values:{},status:'ready'});
 });
 const p=await c.newPage();p.on('pageerror',e=>session.errors.push(e.message));await p.goto(origin+'/configure?section=models',{waitUntil:'domcontentloaded'});await p.locator('#cfg-library-grid article').first().waitFor();await p.waitForTimeout(250);return {p,c,session,get active(){return active;}};
}
const modelCard=(s,connection,model)=>s.p.locator(`#cfg-model-library article[data-model-token="${token(connection,model)}"]`);
async function inspect(s,connection,model){await modelCard(s,connection,model).locator('[data-library-inspect]').click();}
async function edit(s,role,model){
 await s.p.locator('[data-library-all-roles]').click();await s.p.locator('#cfg-library-edit-role').selectOption(role);
 const dialog=s.p.locator('#cfg-library-role-editor'),search=dialog.locator('.lmp-search');
 if(await search.count()){
  if(role===regex&&!model)await dialog.locator('.lmp-inherit').click();
  else{await search.fill('');await dialog.locator(`.lmp-option[data-token="${model}"]`).click();}
 }else await s.p.locator('#cfg-library-edit-model').selectOption(model);
 await s.p.locator('#cfg-library-apply').click();
}
async function save(s){await s.p.locator('#cfg-save').click();await s.p.waitForFunction(()=>document.querySelector('#cfg-save').textContent==='Save changes');await s.p.waitForTimeout(100);}
async function screen(s,name,fullPage=false){const scroll=await s.p.evaluate(()=>scrollY);if(fullPage)await s.p.evaluate(()=>window.scrollTo({top:document.documentElement.scrollHeight,behavior:'instant'}));await s.p.screenshot({path:path.join(out,name+'.png'),fullPage});if(fullPage)await s.p.evaluate(y=>window.scrollTo({top:y,behavior:'instant'}),scroll);captures.push(name+'.png');}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox']});
 try{
  if(process.env.LIBRARY_MOBILE_ONLY==='1'){const m=await fixture(browser,{viewport:{width:390,height:844},touch:true});await screen(m,'model-library-mobile-diagnostic',true);console.log(JSON.stringify(await m.p.evaluate(()=>({viewport:{innerWidth,innerHeight,scrollWidth:document.documentElement.scrollWidth},nodes:[...document.querySelectorAll('#cfg-library-grid,#cfg-library-inspector,.cfg-library-workspace,.cfg-library-model-card,#cfg-sticky-footer,#cfg-library-filters,.cfg-shell,.cfg-library-summary')].map(n=>({selector:n.id||n.className,bounds:n.getBoundingClientRect().toJSON(),display:getComputedStyle(n).display,position:getComputedStyle(n).position,grid:getComputedStyle(n).gridTemplateColumns,scrollWidth:n.scrollWidth}))})),null,2));await m.c.close();return;}
  const s=await fixture(browser);await screen(s,'model-library-desktop');await s.p.setViewportSize({width:1513,height:1500});await screen(s,'model-library-desktop-expanded');await s.p.setViewportSize({width:1513,height:1040});await screen(s,'model-library-desktop-full',true);
  check('Assigned and spare inventories are separated on initial load',await s.p.locator('#cfg-library-grid article').count()===5&&await s.p.locator('#cfg-library-spare-grid article').count()===1);
  check('All assigned filter excludes spare models',await s.p.locator('[data-library-category=all] strong').innerText()==='All assigned'&&await s.p.locator('[data-library-category=all] [data-filter-count]').innerText()==='5');
  check('Library has its own truthful unassigned model count',/\bof 1 models$/.test(await s.p.locator('#cfg-library-spare-count').innerText()));
  const initialStyles=await s.p.locator('#cfg-library-grid article').evaluateAll(nodes=>nodes.map(n=>({categories:n.dataset.categories,border:getComputedStyle(n).borderColor,background:getComputedStyle(n).backgroundImage,selected:n.classList.contains('is-selected')})));
  check('Category order keeps planning models adjacent',initialStyles.map(n=>n.categories).join(',')==='planning,planning,generation,peer_review,analysis');
  const roleColors=await s.p.evaluate(()=>{const probe=document.createElement('span');document.body.append(probe);const result={};for(const role of ['planning','peer','analysis']){probe.style.color=`var(--aurora-role-${role})`;result[role]=getComputedStyle(probe).color;}probe.remove();return result;});
  check('Unselected assigned cards retain category borders and tinted surfaces',initialStyles.filter(n=>!n.selected).every(n=>n.background.includes('color(srgb')||n.background.includes('rgb'))&&initialStyles[0].border===roleColors.planning&&initialStyles[3].border===roleColors.peer&&initialStyles[4].border===roleColors.analysis);
  check('Selection has a visible textual indicator in addition to category',await s.p.locator('#cfg-library-grid .cfg-library-inspected').count()===1&&/Inspecting/.test(await modelCard(s,'local',ids.writer).innerText()));
  check('All twelve logical roles are counted',/12 roles assigned/.test(await s.p.locator('#cfg-library-assigned').innerText()));
  check('Writer is initially inspected with three logical roles',await modelCard(s,'local',ids.writer).locator('[data-library-inspect]').getAttribute('aria-pressed')==='true'&&await s.p.locator('#cfg-library-inspector [data-library-role]').count()===3);
  check('Unassigned inventory remains available',/Unassigned/.test(await modelCard(s,'local',ids.unassigned).innerText()));
  check('Inheritance is explicit in card and inspector',/inherited/i.test(await modelCard(s,'local',ids.writer).locator(`[data-library-role="${regex}"]`).textContent())&&/Inherited from SPL Writer/.test(await s.p.locator('#cfg-library-inspector').innerText()));
  const initialMutations=s.session.requests.filter(r=>r.method==='POST').length;
  await inspect(s,'local',ids.unassigned);
  check('Inspection changes only selected card, not assignments',await modelCard(s,'local',ids.unassigned).locator('[data-library-inspect]').getAttribute('aria-pressed')==='true'&&await modelCard(s,'local',ids.unassigned).locator('[data-library-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled()&&s.session.requests.filter(r=>r.method==='POST').length===initialMutations);
  for(const category of ['planning','generation','peer_review','analysis']){
   await s.p.locator(`[data-library-category="${category}"]`).click();
   check(category+': unassigned models remain accessible',await modelCard(s,'local',ids.unassigned).isVisible());
   const count=await s.p.locator('#cfg-library-grid article').count();check(category+': filter count matches assigned cards',(await s.p.locator(`[data-library-category="${category}"] [data-filter-count]`).innerText())===String(count));
   check(category+': no spare models enter assigned grid',await s.p.locator('#cfg-library-grid .is-spare').count()===0&&await s.p.locator('#cfg-library-spare-grid article').count()===1);
   const filterStyle=await s.p.locator(`[data-library-category="${category}"]`).evaluate(n=>({border:getComputedStyle(n).borderColor,category:n.style.getPropertyValue('--category'),background:getComputedStyle(n).backgroundImage}));check(category+': selected filter retains category styling',filterStyle.background.includes('gradient')&&filterStyle.category.length>0);
  }
  await s.p.locator('[data-library-category="all"]').click();
  check('All twelve saved role chips are reachable',await s.p.locator('#cfg-library-grid [data-library-role]').count()===12);
  check('Final Summary is preserved rather than hidden permanently',await modelCard(s,'local',ids.analysis).locator(`[data-library-role="${summary}"]`).isVisible());
  await inspect(s,'local',ids.analysis);check('All four analysis roles appear in inspector',await s.p.locator('#cfg-library-inspector [data-library-role]').count()===4);
  await s.p.locator('[data-library-all-roles]').click();
  check('Editor offers all twelve roles including Final Summary and Regex',await s.p.locator('#cfg-library-edit-role option').count()===13&&await s.p.locator(`#cfg-library-edit-role option[value="${summary}"]`).count()===1&&await s.p.locator(`#cfg-library-edit-role option[value="${regex}"]`).count()===1);
  await s.p.keyboard.press('Escape');check('Escape closes role editor',!(await s.p.locator('#cfg-library-role-editor').isVisible()));
  await inspect(s,'local',ids.writer);await edit(s,writer,token('local',ids.unassigned));
  check('Changing writer produces a draft without replacing active chips',await modelCard(s,'local',ids.writer).locator(`[data-library-role="${writer}"]`).count()===1&&await modelCard(s,'local',ids.unassigned).locator(`[data-library-draft-role="${writer}"]`).count()===1&&await s.p.locator('#cfg-save').isEnabled());
  check('Inherited Regex follows draft while active membership stays saved',await modelCard(s,'local',ids.unassigned).locator(`[data-library-draft-role="${regex}"]`).count()===1&&await modelCard(s,'local',ids.writer).locator(`[data-library-role="${regex}"]`).count()===1);
  check('Unsaved status is explicit',/Unsaved/.test(await s.p.locator('#cfg-library-saved-state').innerText()));await screen(s,'model-library-draft');
  await s.p.locator('#cfg-library-revert').click();
  check('Revert clears drafts without saving',await s.p.locator('#cfg-library-grid [data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);
  await edit(s,writer,token('local',ids.unassigned));await save(s);
  check('Successful save moves saved Writer and inherited Regex memberships',await modelCard(s,'local',ids.unassigned).locator(`[data-library-role="${writer}"]`).count()===1&&await modelCard(s,'local',ids.unassigned).locator(`[data-library-role="${regex}"]`).count()===1&&await s.p.locator('#cfg-save').isDisabled());
  await s.p.reload();await s.p.locator('#cfg-library-grid article').first().waitFor();check('Reload uses confirmed saved configuration',await modelCard(s,'local',ids.unassigned).locator(`[data-library-role="${writer}"]`).count()===1);
  await inspect(s,'local',ids.writer);const focus=modelCard(s,'local',ids.unassigned).locator('[data-library-inspect]');await focus.focus();await s.p.keyboard.press('Enter');
  check('Model inspection is keyboard operable',await focus.getAttribute('aria-pressed')==='true');
  const info=s.p.locator('#cfg-library-inspector .cfg-role-info').first();await info.focus();
  check('Role tooltip opens on keyboard focus',await s.p.locator('#cfg-role-tooltip').isVisible());await s.p.keyboard.press('Escape');check('Escape dismisses role tooltip',await s.p.locator('#cfg-role-tooltip').isHidden());
  await info.hover();const tip=await s.p.locator('#cfg-role-tooltip').boundingBox();check('Tooltip is clamped within desktop viewport',tip&&tip.x>=0&&tip.y>=0&&tip.x+tip.width<=1513&&tip.y+tip.height<=1040);
  await s.p.keyboard.press('Escape');const beforeHealth=s.session.requests.length;await s.p.locator('#cfg-library-check').click();await s.p.waitForTimeout(100);
  check('Availability check refreshes health rather than generating',s.session.requests.slice(beforeHealth).some(r=>r.path==='/api/config/health')&&!s.session.requests.some(r=>r.path==='/api/config/model-providers'||r.path.startsWith('/api/ask')));
  check('Availability distinguishes inventory evidence from generation qualification',/availability evidence/i.test(await s.p.locator('#cfg-library-availability').getAttribute('title'))&&/generation qualification separately/i.test(await s.p.locator('#cfg-library-availability').getAttribute('title')));
  check('Official and neutral local logos load',await s.p.locator('#cfg-model-library img').evaluateAll(nodes=>nodes.filter(n=>!n.closest('details:not([open])')).every(n=>n.complete&&n.naturalWidth>0)));
  await s.c.close();
  for(const mode of ['save-fail','activation-fail']){
   const f=await fixture(browser,{saveMode:mode});await edit(f,writer,token('local',ids.unassigned));await save(f);
   check(mode+': keeps draft and old active membership',await modelCard(f,'local',ids.writer).locator(`[data-library-role="${writer}"]`).count()===1&&await modelCard(f,'local',ids.unassigned).locator(`[data-library-draft-role="${writer}"]`).count()===1);
   check(mode+': displays actionable failure without claiming saved',/failed/i.test(await f.p.locator('#cfg-library-saved-state').innerText())&&await f.p.locator('#cfg-save').isEnabled()&&await f.p.locator('#cfg-library-error').isVisible()&&/Synthetic/.test(await f.p.locator('#cfg-library-error').innerText()));await f.c.close();
  }
  const multi=await fixture(browser,{multiple:true});
  check('Same native model ID on two connections creates separate cards',await multi.p.locator('#cfg-model-library article').count()===8&&await modelCard(multi,'local',ids.writer).count()===1&&await modelCard(multi,'remote',ids.writer).count()===1);
  check('Unknown provider model uses neutral metadata',await modelCard(multi,'remote','org/unknown-model').locator('.cfg-library-logo').getAttribute('data-family')==='unknown');
  await edit(multi,writer,token('remote',ids.writer));await save(multi);
  check('Role save preserves exact connection and model identity',multi.session.saves.at(-1).role_assignments[writer].connection_id==='remote'&&multi.session.saves.at(-1).role_assignments[writer].model_id===ids.writer);
  check('Regex inheritance follows the writer connection as well as ID',await modelCard(multi,'remote',ids.writer).locator(`[data-library-role="${regex}"]`).count()===1&&await modelCard(multi,'local',ids.writer).locator(`[data-library-role="${regex}"]`).count()===0);
  await edit(multi,regex,token('local',ids.peer));await save(multi);await inspect(multi,'local',ids.peer);
  check('Explicit Regex uses its own assignment with no implicit fallback',await modelCard(multi,'local',ids.peer).locator(`[data-library-role="${regex}"]`).count()===1&&/no implicit fallback/.test(await multi.p.locator('#cfg-library-inspector').innerText()));
  await edit(multi,regex,'');await save(multi);check('Switching Regex back to inherit restores Writer connection',await modelCard(multi,'remote',ids.writer).locator(`[data-library-role="${regex}"]`).count()===1);await screen(multi,'model-library-multiple-connections');await multi.c.close();
  const missing=await fixture(browser,{values:{[writer]:'missing/model'}});check('Missing active models remain inspectable',await modelCard(missing,'local','missing/model').isVisible()&&/Missing/i.test(await modelCard(missing,'local','missing/model').innerText()));await inspect(missing,'local','missing/model');check('Missing model is not Active despite saved assignment',await missing.p.locator('#cfg-library-inspector .cfg-library-role-status[data-state=active]').count()===0);await missing.c.close();
  const explicit=await fixture(browser,{values:{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:'missing/model'}});check('Missing explicit Regex stays on its own card',await modelCard(explicit,'local','missing/model').locator(`[data-library-role="${regex}"]`).count()===1&&await modelCard(explicit,'local',ids.writer).locator(`[data-library-role="${regex}"]`).count()===0);await explicit.c.close();
  for(const config of [{stale:true},{noHealth:true},{unavailable:true},{activation:'unconfirmed'}]){
   const u=await fixture(browser,config);const label=JSON.stringify(config);
   check(label+': inventory stays visible',await u.p.locator('#cfg-model-library article').count()===6);
   if(config.activation)check(label+': saved membership does not claim active',await modelCard(u,'local',ids.writer).locator(`[data-library-role="${writer}"]`).count()===1&&await u.p.locator('#cfg-library-inspector .cfg-library-role-status[data-state=active]').count()===0);
   else check(label+': no unqualified Installed badges',!(await u.p.locator('#cfg-library-grid .cfg-library-availability').allTextContents()).some(t=>/Installed/.test(t)));
   await u.c.close();
  }
  const mixed=await fixture(browser,{values:{[summary]:ids.reasoning},recommendedAssignments:{[summary]:ids.unassigned}});
  const mixedCard=modelCard(mixed,'local',ids.reasoning);
  check('Cross-category model has all categories and segmented accent',await mixedCard.getAttribute('data-categories')==='planning analysis'&&await mixedCard.evaluate(n=>getComputedStyle(n,':before').backgroundImage.includes('gradient')));
  await inspect(mixed,'local',ids.reasoning);check('Inspector represents multiple categories without choosing one',await mixed.p.locator('#cfg-library-inspector').getAttribute('data-categories')==='planning analysis');
  check('Recommended spare stays in lower library',await mixed.p.locator('#cfg-library-spare-grid .cfg-library-recommended').count()===1&&await mixed.p.locator('#cfg-library-grid .is-spare').count()===0);
  await screen(mixed,'model-library-multiple-categories',true);await mixed.c.close();
  const moving=await fixture(browser);const peers=['OLLAMA_MODEL_PEER_REVIEWER','OLLAMA_MODEL_PEER_REVIEWER_2'];
  await modelCard(moving,'local',ids.unassigned).locator('[data-library-card-assign]').click();check('Spare Assign role opens existing draft editor',await moving.p.locator('#cfg-library-role-editor').isVisible());await moving.p.keyboard.press('Escape');
  for(const role of peers)await edit(moving,role,token('local',ids.unassigned));
  check('Drafts preserve saved section membership',await moving.p.locator('#cfg-library-spare-grid [data-library-draft-role]').count()===2&&await moving.p.locator('#cfg-library-grid [data-library-role=OLLAMA_MODEL_PEER_REVIEWER]').count()===1);
  await moving.p.locator('#cfg-library-revert').click();check('Revert restores draft chips and membership',await moving.p.locator('#cfg-library-spare-grid [data-library-draft-role]').count()===0&&await moving.p.locator('#cfg-library-grid article').count()===5);
  for(const role of peers)await edit(moving,role,token('local',ids.unassigned));await save(moving);
  check('Successful activation swaps section membership',await moving.p.locator(`#cfg-library-grid article[data-model-token="${token('local',ids.unassigned)}"]`).count()===1&&await moving.p.locator(`#cfg-library-spare-grid article[data-model-token="${token('local',ids.peer)}"]`).count()===1);
  check('Counts update from saved assignments after activation',await moving.p.locator('[data-library-category=peer_review] [data-filter-count]').innerText()==='1'&&/\bof 1 models$/.test(await moving.p.locator('#cfg-library-spare-count').innerText()));await moving.c.close();
  const mobile=await fixture(browser,{viewport:{width:390,height:844},touch:true});await modelCard(mobile,'local',ids.writer).locator('[data-library-inspect]').tap();await mobile.p.locator('#cfg-library-inspector .cfg-role-info').first().tap();
  check('Role tooltip works on touch',await mobile.p.locator('#cfg-role-tooltip').isVisible());const mt=await mobile.p.locator('#cfg-role-tooltip').boundingBox();check('Mobile tooltip stays within viewport',mt&&mt.x>=0&&mt.y>=0&&mt.x+mt.width<=390&&mt.y+mt.height<=844);await mobile.p.keyboard.press('Escape');
  check('Narrow library does not overflow horizontally',await mobile.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await screen(mobile,'model-library-narrow',true);await modelCard(mobile,'local',ids.unassigned).locator('[data-library-card-assign]').tap();check('Phone spare model can open the assignment editor',await mobile.p.locator('#cfg-library-role-editor').isVisible());await mobile.p.keyboard.press('Escape');await screen(mobile,'model-library-narrow-spares');await mobile.p.evaluate(()=>window.scrollTo({top:0,left:0,behavior:'instant'}));await screen(mobile,'model-library-narrow-viewport');await mobile.c.close();
  check('Every isolated session has no browser errors',sessions.every(s=>s.errors.length===0),sessions.flatMap(s=>s.errors));
 }finally{await browser.close();}
 const report={scope:'Actual templates with isolated synthetic APIs. No live qualification or production writes.',checks,captures,passed:checks.filter(x=>x.pass).length,failed:checks.filter(x=>!x.pass).length};fs.writeFileSync(path.join(out,'verification.json'),JSON.stringify(report,null,2));console.log(JSON.stringify(report,null,2));if(report.failed)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1;});
