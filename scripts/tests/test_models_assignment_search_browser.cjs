#!/usr/bin/env node
/** Real Settings templates; fully intercepted multi-provider inventory and saves.
 * No production requests, configuration writes, model downloads or generation.
 */
'use strict';
const fs=require('node:fs'),path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),fixtureRoot=path.resolve(process.argv[2]||'/tmp/legion-assignment-search-after');
const out=path.resolve(process.argv[3]||path.join(repo,'docs/images/screenshots/models-assignment-search-20261021'));
fs.mkdirSync(out,{recursive:true});
const source=fs.readFileSync(path.join(__dirname,'test_model_library_browser.cjs'),'utf8').replace(/^#![^\n]*\n/,'').split('(async()=>{')[0];
const shared=new Function('require','__dirname','process',source+'\nreturn {fixture,modelCard,inspect,token,ids};')(require,__dirname,{...process,argv:[process.argv[0],process.argv[1],fixtureRoot,out]});
const clone=x=>JSON.parse(JSON.stringify(x)),origin='http://settings-fixture.invalid';
const writer='OLLAMA_MODEL_QUERY_WRITER',regex='REGEX_SME_MODEL',checks=[],captures=[],errors=[],external=[];
const check=(name,pass,detail)=>{checks.push({name,pass:!!pass,...(detail===undefined?{}:{detail})});if(!pass)console.error('FAIL',name,detail||'');};
async function setup(browser,{viewport={width:1513,height:1040},pageSize='6',saveMode='success',literalComma=false}={}){
 const s=await shared.fixture(browser,{viewport,multiple:true,touch:viewport.width<500});
 const base=await s.p.evaluate(async()=>await(await fetch('/api/config/runtime')).json());
 const connections=clone(base.model_connections),metadata=clone(base.model_library_metadata);
 for(let i=1;i<=126;i++){
  const model=`fixture/Vector-Model-${String(i).padStart(3,'0')}-${i%2?'Q4_K_M':'Q8_0'}`,c=connections[i%3===0?1:0];c.model_ids.push(model);
  metadata[model]={model_id:model,display_name:`Fixture Vector ${String(i).padStart(3,'0')}`,publisher:'',family:'unknown',description:'Explicitly synthetic test model; not installed production inventory.',logo_path:'/brand/models/unknown.svg',icon_asset_key:'model.unknown',icon_identity_level:'fallback',icon_classification:'fallback',icon_provenance:'Synthetic test inventory',icon_presentation_surface:'dark',is_custom:true};
 }
 if(literalComma)connections[1].model_ids.push('org/exact,artifact');
 let values=clone(base.values),roles=clone(base.role_assignments),activeValues=clone(base.values),activeRoles=clone(base.role_assignments),mode=saveMode;
 const effective=()=>({...activeRoles,[regex]:activeValues.REGEX_SME_MODE==='explicit'?activeRoles[regex]:activeRoles[writer]});
 function health(){return {...clone(base.health),checked_at:new Date().toISOString(),connections:connections.map(c=>({connection_id:c.id,host:c.base_url,status:'pass',connectivity:{status:'pass'},discovery:{status:'pass'},model_ids:c.model_ids})),models:Object.entries(effective()).map(([key,a])=>({key,connection_id:a.connection_id,model:a.model_id,status:connections.find(c=>c.id===a.connection_id)?.model_ids.includes(a.model_id)?'available':'missing'})),regex_sme:{mode:activeValues.REGEX_SME_MODE,connection_id:effective()[regex].connection_id,model:effective()[regex].model_id,status:'available'}};}
 function runtime(){return {...clone(base),values:clone(values),model_connections:clone(connections),role_assignments:clone(roles),active_role_assignments:clone(effective()),model_library_metadata:metadata,active_model_assignments:{...Object.fromEntries(Object.entries(activeRoles).map(([k,a])=>[k,a.model_id])),[regex]:effective()[regex].model_id},effective_model_assignments:Object.fromEntries(Object.entries(roles).filter(([k])=>k!==regex).map(([k,a])=>[k,a.model_id])),model_activation:{status:'active',scope:'new_investigations_in_this_process',roles:Object.fromEntries(Object.entries(effective()).map(([k,a])=>[k,{endpoint:connections.find(c=>c.id===a.connection_id)?.base_url,mode:k===regex?activeValues.REGEX_SME_MODE:'explicit'}]))},ollama_available_models:connections[0].model_ids,health:health()};}
 await s.c.route('**/api/config/runtime',async route=>{
  if(route.request().method()==='GET')return route.fulfill({contentType:'application/json',body:JSON.stringify(runtime())});
  const data=route.request().postDataJSON();s.session.saves.push(data);
  if(mode==='save-fail')return route.fulfill({status:500,contentType:'application/json',body:JSON.stringify({error:'Synthetic persistence failure: retry or revert; active assignments preserved.'})});
  if(mode==='activation-fail')return route.fulfill({status:500,contentType:'application/json',body:JSON.stringify({...runtime(),ok:false,error:'Synthetic activation failure: active assignments preserved.',model_activation:{...runtime().model_activation,status:'failed'}})});
  Object.assign(values,data.values);if(data.role_assignments)roles=clone(data.role_assignments);activeValues=clone(values);activeRoles=clone(roles);
  return route.fulfill({contentType:'application/json',body:JSON.stringify({...runtime(),ok:true,validation:{checks:[],summary:{ok:1,warn:0,error:0}}})});
 });
 await s.c.route('**/api/config/health*',route=>route.fulfill({contentType:'application/json',body:JSON.stringify(health())}));
 await s.c.route('**/api/config/validate',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({ok:true,checks:[],summary:{ok:1,warn:0,error:0},ollama_available_models:connections[0].model_ids})}));
 s.p.on('pageerror',e=>errors.push(e.message));s.p.on('request',r=>{if(new URL(r.url()).origin!==origin)external.push(r.url());});
 await s.p.evaluate(size=>{localStorage.setItem('legion:models:library-page-size',size);for(const key of Object.keys(sessionStorage))if(key.startsWith('legion:saved-health:'))sessionStorage.removeItem(key);},pageSize);
 await s.p.reload({waitUntil:'domcontentloaded'});await s.p.locator('#cfg-library-grid article').first().waitFor();
 await s.p.evaluate(()=>{const note=document.createElement('p');note.textContent='SYNTHETIC API FIXTURE · no production configuration or generation';note.style.cssText='color:#ffd069;font-size:11px;margin:0 0 8px';document.querySelector('#cfg-inference-hardware').before(note);});
 return {...s,connections,metadata,setSaveMode:v=>{mode=v;},getSaveMode:()=>mode,snapshot:()=>({values:clone(values),roles:clone(roles),activeRoles:clone(effective())})};
}
async function screen(s,name){await s.p.screenshot({path:path.join(out,name+'.png')});captures.push(name+'.png');}
async function save(s){const response=s.p.waitForResponse(r=>r.url().endsWith('/api/config/runtime')&&r.request().method()==='POST');await s.p.locator('#cfg-save').click();await response;await s.p.waitForFunction(failure=>document.querySelector('#cfg-save').textContent==='Save changes'&&(failure?!document.querySelector('#cfg-library-error').hidden:document.querySelector('#cfg-save').disabled),s.getSaveMode()!=='success');}
async function openRole(s,key){await s.p.locator('[data-library-all-roles]').click();await s.p.locator('#cfg-library-edit-role').selectOption(key);const d=s.p.locator('#cfg-library-role-editor');await d.locator('.lmp-search').waitFor();return d;}
async function choose(d,value,query=''){const input=d.locator('.lmp-search');await input.fill(query);await d.locator('.lmp-option').evaluateAll((nodes,v)=>{const n=nodes.find(n=>n.dataset.token===v);if(!n)throw new Error('Requested exact connection/model missing from full picker results: '+v);},value);await d.locator(`.lmp-option[data-token="${value}"]`).click();}
async function applyRole(s,key,value,query=''){const d=await openRole(s,key);if(key===regex&&!value)await d.locator('.lmp-inherit').click();else await choose(d,value,query);await s.p.locator('#cfg-library-apply').click();}
async function verifyPagination(s){
 const cards=s.p.locator('#cfg-library-spare-grid article'),size=s.p.locator('#cfg-library-page-size');
 check('Legacy stored six is ignored; default renders fifty spare models',await cards.count()===50&&await size.inputValue()==='50');
 check('Page-size choices are25,50,100',JSON.stringify(await size.locator('option').evaluateAll(n=>n.map(n=>n.value)))===JSON.stringify(['25','50','100']));
 check('Large library count is complete and excludes saved assignments',/\b129\b/.test(await s.p.locator('#cfg-library-spare-count').innerText())&&await s.p.locator('#cfg-library-grid article').count()===5);
 check('Discovery catalog is absent from the Models page',await s.p.locator('#cfg-discovery-catalog,.vi-catalog-card,[data-vi-catalog-query]').count()===0);
 for(const n of [25,50,100]){
  await size.selectOption(String(n));check(n+': page size applies without changing configuration',await cards.count()===n&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);
  await s.p.reload();await cards.first().waitFor();check(n+': page size survives reload',await size.inputValue()===String(n)&&await cards.count()===n);
 }
 await size.selectOption('25');await s.p.locator('#cfg-library-pager button').last().click();await s.p.locator('#cfg-library-pager button').last().click();
 check('Pagination advances through the full unassigned inventory',/Page 3 of 6/.test(await s.p.locator('#cfg-library-pager').innerText())&&await cards.count()===25);
 await s.p.locator('#cfg-library-search').fill('Vector Model 126');
 check('Search filters the entire inventory before pagination',await cards.count()===1&&await cards.first().getAttribute('data-model-token')===shared.token('remote','fixture/Vector-Model-126-Q8_0')&&/Page 1 of 1/.test(await s.p.locator('#cfg-library-pager').innerText()));
 check('Search leaves saved role assignments visible',await s.p.locator('#cfg-library-grid article').count()===5&&await s.p.locator('[data-library-role]').count()>=12);
 await s.p.locator('#cfg-library-search').fill('');await size.selectOption('50');
 await s.p.locator('#cfg-library-pager button').last().click();await s.p.locator('#cfg-library-pager button').last().click();await size.selectOption('100');
 check('Changing page size clamps page and never produces an empty valid page',await cards.count()>0&&await cards.count()<=100&&/of 2/.test(await s.p.locator('#cfg-library-pager').innerText()));
 await s.p.locator('#cfg-library-search').fill('no-such-synthetic-model');check('Empty library search is explicit and disables pagination',await cards.count()===0&&await s.p.locator('#cfg-library-pager button:enabled').count()===0&&/\b0\b/.test(await s.p.locator('#cfg-library-spare-count').innerText()));
 await s.p.locator('#cfg-library-search').fill('');await size.selectOption('50');
 check('Search and pagination do not create assignment drafts',await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled());
}
async function verifyIndividual(s){
 const target='fixture/Vector-Model-126-Q8_0',targetToken=shared.token('remote',target),d=await openRole(s,writer),input=d.locator('.lmp-search');
 check('Individual role picker exposes the entire inventory',await d.locator('.lmp-option').count()===134&&/134 models/.test(await d.locator('.lmp-count').innerText()));
 for(const [name,query]of[['display name','vector model 126'],['exact native ID',target],['quantization plus connection','126 q8_0 lab vllm']]){
  await input.fill(query);check('Individual search: '+name,await d.locator('.lmp-option').count()===1&&await d.locator('.lmp-option').getAttribute('data-token')===targetToken);
 }
 await input.fill('lab vllm');check('Connection search preserves its full exact inventory',await d.locator('.lmp-option').count()===44&&(await d.locator('.lmp-model-identity').allTextContents()).every(t=>t.includes('Lab vLLM')));
 await input.fill('granite4:3b');check('Identical native IDs remain separate across connections',await d.locator('.lmp-option').count()===2&&new Set(await d.locator('.lmp-option').evaluateAll(n=>n.map(n=>n.dataset.token))).size===2);
 await input.fill('unmatchable-query');check('Empty picker search remains truthful without selecting a replacement',await d.locator('.lmp-option').count()===0&&await d.locator('.lmp-empty').isVisible()&&await s.p.locator('#cfg-library-edit-model').inputValue()===shared.token('local',shared.ids.writer));
 await input.fill('126 q8_0 lab vllm');await input.press('ArrowDown');
 check('Keyboard highlight is distinct from selected value and draft',await d.locator('.lmp-option.is-highlighted').getAttribute('aria-selected')==='false'&&await input.getAttribute('aria-activedescendant')===await d.locator('.lmp-option.is-highlighted').getAttribute('id')&&await s.p.locator('#cfg-library-edit-model').inputValue()===shared.token('local',shared.ids.writer)&&await s.p.locator('#cfg-save').isDisabled());
 await input.press('Enter');check('Enter chooses the exact highlighted model without saving or applying',await s.p.locator('#cfg-library-edit-model').inputValue()===targetToken&&await s.p.locator('[data-library-draft-role]').count()===0&&s.session.saves.length===0);
 await screen(s,'individual-search-desktop');await input.press('Escape');check('Escape cancels pending picker choice without changing draft',await d.isHidden()&&await s.p.locator('#cfg-save').isDisabled()&&await s.p.locator('[data-library-draft-role]').count()===0);
 await s.p.locator('#cfg-library-search').fill(target);await applyRole(s,writer,targetToken,'126 q8_0 lab vllm');
 check('Individual Apply creates draft while saved assignments remain effective',await shared.modelCard(s,'local',shared.ids.writer).locator(`[data-library-role="${writer}"]`).count()===1&&await s.p.locator(`[data-library-draft-role="${writer}"]`).count()===1&&await s.p.locator('#cfg-save').isEnabled());
 check('Inherited Regex follows both draft connection and model',await s.p.locator(`[data-library-draft-role="${regex}"]`).count()===1&&await shared.modelCard(s,'local',shared.ids.writer).locator(`[data-library-role="${regex}"]`).count()===1);
 await s.p.locator('#cfg-library-revert').click();check('Individual revert clears complete draft without saving',await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);await s.p.locator('#cfg-library-search').fill('');
}
const categories={planning:['OLLAMA_MODEL_QUERY_PLANNER','OLLAMA_MODEL_ANALYST_REVIEWER','OLLAMA_MODEL_QUERY_PLANNER_FALLBACK'],generation:[writer,'OLLAMA_MODEL_QUERY_REPAIR',regex],peer_review:['OLLAMA_MODEL_PEER_REVIEWER','OLLAMA_MODEL_PEER_REVIEWER_2'],analysis:['OLLAMA_MODEL_SECURITY_REVIEWER','OLLAMA_MODEL_EVIDENCE_REVIEWER','OLLAMA_MODEL_AGENTIC_CONTINUATION_REVIEWER','OLLAMA_MODEL_FINAL_SUMMARY']};
async function openBulk(s,category='planning'){
 await s.p.locator('#cfg-library-assign-category').click();const d=s.p.locator('#cfg-library-role-editor');await s.p.locator('#cfg-library-edit-category').selectOption(category);await d.locator('.lmp-search').waitFor();return d;
}
async function bulk(s,category,value,{explicit=false,cancel=false}={}){
 const d=await openBulk(s,category);if(category==='generation')await s.p.locator('#cfg-library-bulk-regex-mode').selectOption(explicit?'explicit':'inherit');await choose(d,value,'granite4:3b lab vllm');
 if(cancel)await s.p.locator('#cfg-library-cancel').click();else await s.p.locator('#cfg-library-apply').click();
}
async function verifyBulk(s){
 const target=shared.token('remote',shared.ids.writer),d=await openBulk(s,'generation');await choose(d,target,'granite4:3b lab vllm');
 check('Bulk category choices cover all four actual role categories',JSON.stringify(await s.p.locator('#cfg-library-edit-category option').evaluateAll(n=>n.map(n=>n.value)))===JSON.stringify(Object.keys(categories)));
 check('Generation bulk defaults Regex to inheritance',await s.p.locator('#cfg-library-bulk-regex-mode').inputValue()==='inherit'&&/Inherited from SPL Writer/i.test(await s.p.locator('#cfg-library-bulk-preview').innerText()));
 check('Bulk preview accounts for Writer Repair and Regex before applying',await s.p.locator('#cfg-library-bulk-preview').innerText().then(t=>/SPL Writer/.test(t)&&/Query Repair/.test(t)&&/Regex/.test(t))&&await s.p.locator('#cfg-save').isDisabled()&&await s.p.locator('[data-library-draft-role]').count()===0);
 await verifyModalHelp(s,'Desktop bulk');await screen(s,'bulk-generation-desktop');await s.p.locator('#cfg-library-cancel').click();check('Bulk Cancel leaves all active assignments and draft untouched',await d.isHidden()&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);
 await openBulk(s,'planning');await choose(d,target,'granite4:3b lab vllm');
 const rejected='OLLAMA_MODEL_QUERY_PLANNER_FALLBACK';await s.p.locator(`[data-stage-picker="${rejected}"]`).evaluate((node,t)=>{const option=[...node.options].find(o=>o.value===t);if(!option)throw new Error('Atomic-preflight fixture target option missing');option.remove();},target);
 await s.p.locator('#cfg-library-apply').click();check('One rejected role blocks the whole bulk transaction',await d.isVisible()&&await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);
 check('Bulk preflight identifies the affected role with useful error',/Planner Fallback/i.test(await s.p.locator('#cfg-library-editor-error').innerText()));await s.p.locator('#cfg-library-cancel').click();await s.p.reload();await s.p.locator('#cfg-library-grid article').first().waitFor();
 await s.p.locator('#cfg-library-search').fill(shared.ids.writer);
 for(const category of Object.keys(categories)){
  await bulk(s,category,target);const draftKeys=await shared.modelCard(s,'remote',shared.ids.writer).locator('[data-library-draft-role]').evaluateAll(nodes=>nodes.map(n=>n.dataset.libraryDraftRole));check(category+': complete category is drafted atomically',categories[category].every(key=>(draftKeys.includes(key)))&&await s.p.locator('#cfg-library-role-editor').isHidden()&&await s.p.locator('#cfg-save').isEnabled());
 }
 check('Combined category draft retains old saved sections until confirmation',await s.p.locator('#cfg-library-grid article').count()===5&&await s.p.locator('#cfg-library-grid [data-library-role]').count()===12&&await shared.modelCard(s,'remote',shared.ids.writer).locator('[data-library-draft-role]').count()===12);
 await s.p.locator('#cfg-library-revert').click();check('Bulk Revert restores all categories and inherited Regex',await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);
 for(const category of Object.keys(categories))await bulk(s,category,target);await save(s);
 const saved=s.session.saves.at(-1),allKeys=Object.values(categories).flat().filter(k=>k!==regex);
 check('Single confirmed save preserves connection and exact model for every bulk role',allKeys.every(key=>saved.role_assignments[key]?.connection_id==='remote'&&saved.role_assignments[key]?.model_id===shared.ids.writer));
 check('Bulk default keeps Regex inherited through Writer rather than explicit duplication',saved.values.REGEX_SME_MODE==='inherit'&&!saved.role_assignments[regex]&&s.snapshot().activeRoles[regex].connection_id==='remote'&&s.snapshot().activeRoles[regex].model_id===shared.ids.writer);
 check('Successful bulk activation updates assigned section and truthful role count',await s.p.locator('#cfg-library-grid article').count()===1&&/12 roles assigned/.test(await s.p.locator('#cfg-library-assigned').innerText()));
 await s.p.reload();await s.p.locator('#cfg-library-grid article').first().waitFor();check('Bulk save survives reload without pending changes',await s.p.locator('#cfg-library-grid article').count()===1&&await s.p.locator('#cfg-save').isDisabled());
 await s.p.locator('#cfg-library-search').fill(shared.ids.writer);await bulk(s,'generation',target,{explicit:true});await save(s);
 check('Explicit bulk Regex records its dedicated connection/model without fallback',s.session.saves.at(-1).values.REGEX_SME_MODE==='explicit'&&s.session.saves.at(-1).role_assignments[regex]?.connection_id==='remote'&&s.session.saves.at(-1).role_assignments[regex]?.model_id===shared.ids.writer);
 await shared.inspect(s,'remote',shared.ids.writer);check('Dedicated Regex remains visibly distinct from inherited assignment',/no implicit fallback/.test(await s.p.locator('#cfg-library-inspector').innerText()));
}
async function verifyFailures(browser){
 for(const mode of ['save-fail','activation-fail']){
  const s=await setup(browser,{saveMode:mode});await s.p.locator('#cfg-library-search').fill(shared.ids.writer);await bulk(s,'planning',shared.token('remote',shared.ids.writer));await save(s);
  check(mode+': preserves all old effective assignments',categories.planning.every(key=>s.snapshot().activeRoles[key].connection_id==='local')&&await s.p.locator('#cfg-library-grid article').count()===5);
  check(mode+': retains whole bulk draft and actionable error',await shared.modelCard(s,'remote',shared.ids.writer).locator('[data-library-draft-role]').count()===3&&await s.p.locator('#cfg-save').isEnabled()&&/Synthetic/.test(await s.p.locator('#cfg-library-error').innerText()));
  await s.p.locator('#cfg-library-revert').click();check(mode+': user can revert safely after failure',await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled());await s.c.close();
 }
}
async function verifyMobile(browser){
 const s=await setup(browser,{viewport:{width:390,height:844}});await checkHeader(s,'Narrow');await s.p.locator('#cfg-library-spares-heading').evaluate(n=>n.scrollIntoView({block:'start'}));await screen(s,'library-narrow');
 check('Narrow library has no horizontal document overflow',await s.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 const d=await openRole(s,writer);await d.locator('.lmp-search').fill('foundation-sec');await screen(s,'individual-search-narrow');
 check('Narrow searchable picker keeps long model identity readable',await d.locator('.lmp-option').count()===1&&await d.locator('.lmp-model-identity').evaluate(n=>n.scrollWidth<=n.clientWidth+1));
 check('Individual dialog and picker controls fit narrow viewport',await d.locator('.lmp-search,.lmp-results,.lmp-option').evaluateAll(nodes=>nodes.every(n=>{const b=n.getBoundingClientRect();return b.x>=0&&b.right<=innerWidth;})));
 await d.locator('.lmp-option').first().tap();check('Touch selects without implicitly applying an assignment',await s.p.locator('#cfg-save').isDisabled()&&await s.p.locator('[data-library-draft-role]').count()===0);await d.locator('.lmp-search').focus();await s.p.keyboard.press('Escape');
 await openBulk(s,'generation');await d.locator('.lmp-search').fill('granite4:3b lab vllm');await d.locator('.lmp-option').tap();await screen(s,'bulk-generation-narrow');
 check('Bulk preview remains accessible on narrow screen',/Regex/.test(await s.p.locator('#cfg-library-bulk-preview').innerText())&&await d.evaluate(n=>n.getBoundingClientRect().x>=0&&n.getBoundingClientRect().right<=innerWidth));
 check('Bulk preview content has no horizontal clipping',await s.p.locator('#cfg-library-bulk-preview').evaluate(n=>n.scrollWidth<=n.clientWidth+1)&&await d.evaluate(n=>n.scrollWidth<=n.clientWidth+1));
 await s.p.locator('#cfg-library-bulk-preview .cfg-role-info').first().scrollIntoViewIfNeeded();await verifyModalHelp(s,'Narrow bulk');await s.p.locator('#cfg-library-cancel').scrollIntoViewIfNeeded();await screen(s,'bulk-generation-narrow-actions');check('Bulk actions remain reachable within narrow viewport',await s.p.locator('#cfg-library-apply,#cfg-library-cancel').evaluateAll(nodes=>nodes.every(n=>{const b=n.getBoundingClientRect();return b.x>=0&&b.right<=innerWidth&&b.y>=0&&b.bottom<=innerHeight;})));
 await s.p.locator('#cfg-library-cancel').tap();check('Touch bulk cancellation preserves saved assignments',await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);await s.c.close();
}
async function verifyLegacy(browser){
 const s=await shared.fixture(browser);const base=await s.p.evaluate(async()=>await(await fetch('/api/config/runtime')).json());
 delete base.model_connections;delete base.role_assignments;delete base.active_role_assignments;
 function refresh(){base.active_model_assignments={...Object.fromEntries(Object.keys(base.active_model_assignments).filter(k=>k!==regex).map(k=>[k,base.values[k]])),[regex]:base.values.REGEX_SME_MODE==='explicit'?base.values.REGEX_SME_MODEL:base.values[writer]};base.effective_model_assignments=Object.fromEntries(Object.keys(base.active_model_assignments).filter(k=>k!==regex).map(k=>[k,base.values[k]]));base.health.checked_at=new Date().toISOString();delete base.health.connections;base.health.hosts=[{host:base.values.OLLAMA_HOST,status:'pass',models:base.ollama_available_models}];base.health.models=Object.entries(base.active_model_assignments).map(([key,model])=>({key,model,status:'available',host:base.values.OLLAMA_HOST}));base.health.regex_sme={mode:base.values.REGEX_SME_MODE,model:base.active_model_assignments[regex],status:'available',endpoint:base.values.OLLAMA_HOST};}
 refresh();await s.c.route('**/api/config/runtime',route=>{if(route.request().method()==='POST'){const data=route.request().postDataJSON();s.session.saves.push(data);Object.assign(base.values,data.values);refresh();return route.fulfill({contentType:'application/json',body:JSON.stringify({...base,ok:true})});}return route.fulfill({contentType:'application/json',body:JSON.stringify(base)});});await s.c.route('**/api/config/health*',route=>route.fulfill({contentType:'application/json',body:JSON.stringify(base.health)}));
 await s.p.evaluate(()=>{for(const k of Object.keys(sessionStorage))if(k.startsWith('legion:saved-health:'))sessionStorage.removeItem(k);});await s.p.reload();await s.p.locator('#cfg-library-grid article').first().waitFor();
 await s.p.locator('#cfg-library-spare-grid [data-library-card-assign]').click();await s.p.locator('#cfg-library-edit-role').selectOption(writer);
 check('Legacy Assign card opens searchable picker with plain native model IDs',await s.p.locator('#cfg-library-edit-model').inputValue()===shared.ids.unassigned&&await s.p.locator('#cfg-library-model-picker .lmp-option').evaluateAll(n=>n.every(n=>!n.dataset.token.startsWith('@connection:'))));
 await s.p.locator('#cfg-library-apply').click();check('Legacy individual assignment remains a draft until Save',await s.p.locator('#cfg-save').isEnabled()&&s.session.saves.length===0);await s.p.locator('#cfg-library-revert').click();
 await openBulk(s,'planning');await choose(s.p.locator('#cfg-library-role-editor'),shared.ids.unassigned,shared.ids.unassigned);await s.p.locator('#cfg-library-apply').click();
 check('Legacy bulk accepts native IDs for every category role',await s.p.locator('#cfg-library-role-editor').isHidden()&&await s.p.locator('#cfg-save').isEnabled());
 const response=s.p.waitForResponse(r=>r.url().endsWith('/api/config/runtime')&&r.request().method()==='POST');await s.p.locator('#cfg-save').click();await response;await s.p.waitForFunction(()=>document.querySelector('#cfg-save').disabled);
 const saved=s.session.saves.at(-1);check('Legacy save preserves plain Ollama IDs and existing routing',categories.planning.every(k=>saved.values[k]===shared.ids.unassigned)&&!saved.role_assignments&&base.values.OLLAMA_HOST==='http://fixture-model-host:11434');
 await s.c.close();
}
async function checkHeader(s,label){check(label+': header actions remain within workspace',await s.p.locator('#cfg-library-check,#cfg-library-assign-category').evaluateAll(nodes=>nodes.every(n=>{const b=n.getBoundingClientRect(),rail=document.querySelector('.runtime-rail').getBoundingClientRect();return b.x>=0&&b.right<=rail.x+1;})));}

async function verifyModalHelp(s,label){
 const button=s.p.locator('#cfg-library-bulk-preview .cfg-role-info').first();await button.focus();const tip=s.p.locator('#cfg-role-tooltip');await tip.waitFor({state:'visible'});const b=await tip.boundingBox();
 check(label+': role explanation is painted in the modal top layer',await tip.evaluate(n=>n.closest('dialog')?.open)&&await s.p.evaluate(({x,y})=>!!document.elementFromPoint(x,y)?.closest('#cfg-role-tooltip'),{x:b.x+b.width/2,y:b.y+b.height/2}));
 check(label+': role explanation remains within viewport',b.x>=0&&b.y>=0&&b.x+b.width<=s.p.viewportSize().width&&b.y+b.height<=s.p.viewportSize().height);await screen(s,label.startsWith('Desktop')?'bulk-role-help-desktop':'bulk-role-help-narrow');await s.p.locator('#cfg-library-role-editor .lmp-search').focus();await tip.waitFor({state:'hidden'});
}
async function verifyCompositeAndComma(browser){
 const composite='small:tag,large:tag',s=await shared.fixture(browser,{values:{OLLAMA_MODEL_QUERY_PLANNER_FALLBACK:composite}}),value=shared.token('local',composite);
 let d=await openRole(s,'OLLAMA_MODEL_QUERY_PLANNER_FALLBACK');await d.locator('.lmp-search').fill(composite);
 check('Existing Ollama fallback list stays selectable only for fallback role',await d.locator(`.lmp-option[data-token="${value}"]`).count()===1&&await d.locator(`.lmp-option[data-token="${value}"]`).getAttribute('aria-disabled')==='false');await s.p.keyboard.press('Escape');
 d=await openRole(s,'OLLAMA_MODEL_QUERY_PLANNER');await d.locator('.lmp-search').fill(composite);const row=d.locator(`.lmp-option[data-token="${value}"]`);
 check('Ollama fallback composite does not become an eligible Planner model',await row.count()===0||await row.getAttribute('aria-disabled')==='true');await s.p.keyboard.press('Escape');
 d=await openBulk(s,'planning');await d.locator('.lmp-search').fill(composite);const group=d.locator(`.lmp-option[data-token="${value}"]`);
 check('Planning bulk cannot spread a fallback composite into unrelated roles',await group.count()===0||await group.getAttribute('aria-disabled')==='true');await s.p.locator('#cfg-library-cancel').click();check('Inspecting fallback-list eligibility never creates a draft',await s.p.locator('#cfg-save').isDisabled()&&s.session.saves.length===0);await s.c.close();
 const manual=await shared.fixture(browser,{values:{OLLAMA_MODEL_QUERY_PLANNER_FALLBACK:composite}});const savedManual=await manual.p.evaluate(async()=>await(await fetch('/api/config/runtime')).json());savedManual.model_connections[0].model_ids.push(composite);
 await manual.c.route('**/api/config/runtime',route=>route.request().method()==='GET'?route.fulfill({contentType:'application/json',body:JSON.stringify(savedManual)}):route.fulfill({status:405,body:'No writes in eligibility fixture'}));await manual.c.route('**/api/config/health*',route=>route.fulfill({contentType:'application/json',body:JSON.stringify(savedManual.health)}));await manual.p.evaluate(()=>{for(const k of Object.keys(sessionStorage))if(k.startsWith('legion:saved-health:'))sessionStorage.removeItem(k);});await manual.p.reload();await manual.p.locator('#cfg-library-grid article').first().waitFor();
 d=await openRole(manual,'OLLAMA_MODEL_QUERY_PLANNER');await d.locator('.lmp-search').fill(composite);check('Manual model ID does not masquerade as discovery proof for fallback chain',await d.locator(`.lmp-option[data-token="${value}"]`).count()===0||await d.locator(`.lmp-option[data-token="${value}"]`).getAttribute('aria-disabled')==='true');await manual.p.keyboard.press('Escape');
 d=await openBulk(manual,'planning');await d.locator('.lmp-search').fill(composite);check('Manually listed fallback chain remains ineligible for planning bulk',await d.locator(`.lmp-option[data-token="${value}"]`).count()===0||await d.locator(`.lmp-option[data-token="${value}"]`).getAttribute('aria-disabled')==='true');await manual.p.locator('#cfg-library-cancel').click();await manual.c.close();
 const c=await setup(browser,{literalComma:true});const native='org/exact,artifact',token=shared.token('remote',native);d=await openRole(c,writer);await d.locator('.lmp-search').fill(native);
 check('Compatible literal comma ID remains an eligible exact artifact',await d.locator('.lmp-option').count()===1&&await d.locator('.lmp-option').getAttribute('data-token')===token&&await d.locator('.lmp-option').getAttribute('aria-disabled')==='false');await choose(d,token,native);await c.p.locator('#cfg-library-apply').click();await save(c);
 check('Compatible comma ID saves unchanged with its own connection',c.session.saves.at(-1).role_assignments[writer].connection_id==='remote'&&c.session.saves.at(-1).role_assignments[writer].model_id===native);await c.c.close();
 const broken=await shared.fixture(browser,{multiple:true,values:{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:''}});await bulk(broken,'planning',shared.token('remote',shared.ids.writer));check('Unrelated invalid explicit Regex does not prevent staging a planning category',await broken.p.locator('#cfg-library-role-editor').isHidden()&&await broken.p.locator('[data-library-draft-role=OLLAMA_MODEL_QUERY_PLANNER]').count()===1&&await broken.p.locator('#cfg-regex-mode').inputValue()==='explicit'&&broken.session.saves.length===0);await broken.c.close();
}

async function verifyAdvancedDescriptions(s){
 const rows=await s.p.locator('.cfg-stage-row').evaluateAll(nodes=>nodes.map(n=>{const trigger=n.querySelector('.cfg-stage-search-trigger'),refs=(trigger.getAttribute('aria-describedby')||'').split(/\s+/).filter(Boolean);return {selected:n.querySelector('.cfg-stage-selected-name').textContent.trim(),status:n.querySelector('.cfg-stage-availability').textContent.trim(),descriptions:refs.map(id=>document.getElementById(id)?.textContent.trim()||'')};}));
 check('Advanced searchable controls describe actual selected model and assignment status',rows.length===12&&rows.every(r=>r.selected&&r.status&&r.descriptions.length===2&&r.descriptions.includes(r.selected)&&r.descriptions.includes(r.status)));
}

(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox']});let sessions=[];
 try{
  const s=await setup(browser);sessions.push(s.session);await s.p.evaluate(()=>scrollTo(0,0));await screen(s,'models-desktop');await verifyAdvancedDescriptions(s);await checkHeader(s,'Desktop');await verifyPagination(s);await s.p.locator('#cfg-library-spares-heading').evaluate(n=>n.scrollIntoView({block:'start'}));await screen(s,'library-desktop');await verifyIndividual(s);await verifyBulk(s);
  check('Models interactions never request Discovery data',!s.session.requests.some(r=>r.path.startsWith('/api/config/model-catalog')));
  check('Models assignment never invokes provider generation or investigations',!s.session.requests.some(r=>r.method==='POST'&&(r.path.startsWith('/api/ask')||r.path==='/api/config/model-providers')));await s.c.close();await verifyFailures(browser);await verifyLegacy(browser);await verifyCompositeAndComma(browser);await verifyMobile(browser);
  check('All assets remain local; no external browser requests',external.length===0,external);check('No uncaught browser errors',errors.length===0,errors);
 }finally{await browser.close();}
 const report={scope:'Actual Settings templates with intercepted synthetic134-model/2-provider inventory, activation and save outcomes. No production endpoint/configuration/generation requests.',passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length,checks,captures,external_requests:external,source:JSON.parse(fs.readFileSync(path.join(fixtureRoot,'render-metadata.json'))).source_sha256};fs.writeFileSync(path.join(out,'verification.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({passed:report.passed,failed:report.failed,captures},null,2));if(report.failed)process.exitCode=1;
})().catch(e=>{fs.writeFileSync(path.join(out,'verification.json'),JSON.stringify({scope:'Intercepted synthetic UI fixture; aborted before all checks.',passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length+1,error:String(e),checks,captures},null,2)+'\n');console.error(e);process.exitCode=1;});
