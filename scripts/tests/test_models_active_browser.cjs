#!/usr/bin/env node
/** Real authenticated Models template and assets, isolated API fixtures.
 * .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-models-picker
 * node scripts/tests/test_models_active_browser.cjs /tmp/legion-models-picker
 * Every request is intercepted; no saved installation settings are modified.
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const root=path.resolve(process.argv[2]||'/tmp/legion-models-picker');
const out=path.resolve(process.argv[3]||'/home/operator/LegionSPL/output/playwright/models-picker');
const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json'))),origin='http://settings-fixture.invalid';
const keys=[...new Set(meta.model_role_families.flatMap(f=>f.assignments.flatMap(s=>[s.env_key,...(s.mirror_keys||[])])))];
const writer='OLLAMA_MODEL_QUERY_WRITER',planner='OLLAMA_MODEL_QUERY_PLANNER';
const checks=[],captures=[],sessions=[];fs.mkdirSync(out,{recursive:true});
const check=(name,condition,detail)=>{checks.push({name,pass:!!condition,...(detail===undefined?{}:{detail})});};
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
 const session={requests:[],saves:[],errors:[],saveMode:options.saveMode||'success'};sessions.push(session);
 let active={...clone(values),...(options.activeValues||{})};const inventory=[...new Set(['shared-active:latest','alternate:latest',...[...keys,'REGEX_SME_MODEL'].map(k=>active[k]).filter(v=>v&&v!=='missing-active:latest')])];
 function health(){return {status:options.health==='missing'||options.health==='provider'?'error':'healthy',checking:false,checked_at:new Date().toISOString(),config_version:'fixture-1',stale_after_seconds:120,issue_count:0,checks:[{id:'host-0',status:options.health==='provider'?'error':'pass',label:'Model host',message:options.health==='provider'?'Model host unavailable':'Model inventory responded'},{id:'splunk-mcp',status:'pass',message:'Authenticated fixture connection'}],models:keys.map(key=>({key,model:active[key],host:endpoint(values.OLLAMA_HOST),status:!active[key]?'unassigned':options.health==='provider'?'unknown':options.health==='missing'&&key===writer?'missing':'available'})),hosts:[{host:endpoint(values.OLLAMA_HOST),status:options.health==='provider'?'error':'pass',models:options.health==='provider'?[]:inventory}],environment:{present:true,ready:true},regex_sme:{mode:active.REGEX_SME_MODE||'inherit',model:active.REGEX_SME_MODE==='explicit'?active.REGEX_SME_MODEL:active[writer],endpoint:endpoint(values.OLLAMA_HOST),status:options.health==='provider'?'unknown':options.health==='missing'&&active.REGEX_SME_MODE!=='explicit'?'missing':'available'}};}
 function runtime(){return {values:clone(values),effective_model_assignments:Object.fromEntries(keys.map(k=>[k,values[k]])),active_model_assignments:{...Object.fromEntries(keys.map(k=>[k,active[k]])),REGEX_SME_MODEL:active.REGEX_SME_MODE==='explicit'?active.REGEX_SME_MODEL:active[writer]},model_activation:{status:options.activation||'active',scope:options.scope||'new_investigations_in_this_process',roles:Object.fromEntries([...keys,'REGEX_SME_MODEL'].map(k=>[k,{endpoint:endpoint(active.OLLAMA_HOST),mode:k==='REGEX_SME_MODEL'?(active.REGEX_SME_MODE||'inherit'):'explicit'}]))},model_role_families:meta.model_role_families,recommended_model_assignments:options.recommendations||Object.fromEntries(keys.map(k=>[k,k===planner?'shared-active:latest':'missing-recommendation:latest'])),ollama_available_models:inventory,expected_models:['shared-active:latest'],secret_state:{splunk_token_present:true},health:health(),environment_profile_refresh:{state:'ready',overall_percent:100,summary:{ready:true}},personalization:{state:'ready'},model_stack:{}};}
 const c=await browser.newContext({viewport:options.viewport||{width:1600,height:1100},reducedMotion:'reduce',...(options.touch?{hasTouch:true,isMobile:true}:{})});
 await c.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url());session.requests.push({method:request.method(),path:u.pathname});
  const json=(x,status=200)=>route.fulfill({status,contentType:'application/json',body:JSON.stringify(x)});
  if(u.origin!==origin)return route.fulfill({contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()}}'});
  if(u.pathname==='/configure')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'configure.html'))});
  if(u.pathname.startsWith('/brand/')||u.pathname.startsWith('/assets/legion/')){const name=u.pathname.replace(/^\/(brand|assets\/legion)\//,'');if(!Object.hasOwn(meta.legion_public_assets,name))return route.fulfill({status:404,body:''});return route.fulfill({contentType:meta.legion_public_assets[name],body:fs.readFileSync(path.join(root,'brand',name))});}
  if(u.pathname==='/api/config/runtime'){
   if(request.method()==='POST'){
    const data=request.postDataJSON();session.saves.push(data.values);
    if(session.saveMode==='save-fail')return json({error:'Synthetic persistence failure'},500);
    Object.assign(values,data.values);
    if(session.saveMode==='activation-fail')return json({...runtime(),ok:false,error:'Synthetic activation failure',model_activation:{status:'failed',scope:'new_investigations_in_this_process',error:'Synthetic activation failure',roles:Object.fromEntries([...keys,'REGEX_SME_MODEL'].map(k=>[k,{endpoint:endpoint(active.OLLAMA_HOST),mode:k==='REGEX_SME_MODEL'?'inherit':'explicit'}]))}},500);
    active=clone(values);return json({...runtime(),ok:true,validation:{checks:[],summary:{ok:1,warn:0,error:0}}});
   }
   return json(runtime());
  }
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
async function screen(s,name){const file=name+'.png';await s.p.screenshot({path:path.join(out,file),fullPage:['models-picker-assigned','models-picker-reference'].includes(name)});captures.push(file);}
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
async function save(s){
 const response=s.p.waitForResponse(r=>new URL(r.url()).pathname==='/api/config/runtime'&&r.request().method()==='POST');
 await s.p.locator('#cfg-save').click();await response;
 await s.p.waitForFunction(mode=>{
  const button=document.querySelector('#cfg-save'),state=document.querySelector('[data-stage-key="OLLAMA_MODEL_QUERY_WRITER"] .cfg-stage-availability')?.textContent.trim();
  if(button?.textContent!=='Save changes')return false;
  return mode==='success'?state==='Assigned'&&button.disabled:state==='Unsaved'&&/fail/i.test(document.querySelector('#cfg-status')?.textContent||'');
 },s.session.saveMode,{timeout:10000});
}
async function tooltipChecks(browser){
 const s=await fixture(browser);const icons=s.p.locator('#cfg-family-grid .cfg-role-info');
 check('All current logical roles have information buttons',await icons.count()===12,await icons.count());
 if(!await icons.count()){await s.c.close();return;}
 const first=icons.first(),tip=s.p.locator('#cfg-role-tooltip');
 await first.hover();check('Hover shows role explanation',await tip.isVisible()&&await tip.innerText().then(t=>t.length>70));
 await s.p.keyboard.press('Escape');check('Escape dismisses hovered tooltip',await tip.isHidden());
 await first.focus();check('Keyboard focus shows role explanation',await tip.isVisible());
 await s.p.keyboard.press('Escape');check('Escape dismisses focused tooltip',await tip.isHidden());
 await first.click();check('Click opens role explanation',await tip.isVisible());
 await screen(s,'models-picker-tooltip');
 const last=icons.last();await last.scrollIntoViewIfNeeded();await last.focus();
 const bounds=await tip.boundingBox(),viewport=s.p.viewportSize();check('Lower-edge tooltip remains within viewport',bounds&&bounds.x>=0&&bounds.y>=0&&bounds.x+bounds.width<=viewport.width&&bounds.y+bounds.height<=viewport.height,bounds);
 await s.c.close();
 const touch=await fixture(browser,{viewport:{width:390,height:844},touch:true,values:{[writer]:'hf.co/fixture-org/a-very-long-model-with-custom-quantization-and-full-provider-identity-Q8_0:latest'}});const button=touch.p.locator('#cfg-family-grid .cfg-role-info').last();await button.tap();
 const tt=touch.p.locator('#cfg-role-tooltip');check('Touch tap opens role explanation',await tt.isVisible());const b=await tt.boundingBox();check('Narrow viewport tooltip is clamped within edges',b&&b.x>=0&&b.y>=0&&b.x+b.width<=390&&b.y+b.height<=844,b);
 check('390px viewport contains long model selectors without horizontal overflow',await touch.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 const layout=await row(touch,writer).locator('.cfg-stage-selector').evaluate(el=>{const select=el.querySelector('select'),trigger=el.querySelector('.cfg-stage-search-trigger'),status=el.querySelector('.cfg-stage-availability'),r=el.getBoundingClientRect(),sr=status.getBoundingClientRect(),pr=(trigger||select).getBoundingClientRect();return {statusInside:sr.x>=r.x&&sr.right<=r.right,overlay:pr.x<=r.x+2&&pr.right>=r.right-2,selectAppearance:trigger?'searchable':getComputedStyle(select).appearance,singleChevron:(trigger?select.hidden&&el.querySelectorAll('.cfg-stage-search-trigger').length===1:getComputedStyle(select).appearance==='none'&&getComputedStyle(select).backgroundImage==='none')&&parseFloat(getComputedStyle(el,'::after').borderRightWidth)>0};});
 check('Long model name preserves visible status and full searchable selector overlay',layout.statusInside&&layout.overlay&&layout.selectAppearance==='searchable'&&layout.singleChevron,layout);
 await screen(touch,'models-picker-touch-tooltip');await touch.p.locator('#models .cfg-models-heading h2').tap();check('Outside tap dismisses role explanation',await tt.isHidden());await touch.c.close();
}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox']});
 try{
  const s=await fixture(browser);
  check('Initial page load never posts assignment changes',s.session.saves.length===0&&s.session.requests.every(r=>r.method==='GET'));
  check('Initial saved available assignment is active',/^Assigned$/.test(await text(s,writer)));
  check('Same physical model satisfies all configured roles',await s.p.locator('.cfg-stage-availability').allTextContents().then(t=>t.every(x=>/^Assigned$/.test(x))));
  check('Assigned recommendation retains both independent badges',await row(s,planner).locator('.cfg-selector-recommended').isVisible()&&/^Assigned$/.test(await text(s,planner)));
  check('Missing recommended alternative leaves active assignment healthy',/^Assigned$/.test(await text(s,writer))&&await row(s,writer).locator('.cfg-stage-suggestion-text').innerText().then(t=>/not installed/i.test(t)));
  check('Summary describes assigned roles rather than availability',await s.p.locator('#cfg-readiness-copy').innerText().then(t=>/roles assigned/.test(t)&&!/assignments available/.test(t)));
  check('Advanced two-column table preserves the complete current role list',JSON.stringify(await s.p.locator('.cfg-stage-table thead th').allTextContents())===JSON.stringify(['Role','Assigned model'])&&await s.p.locator('.cfg-stage-row').count()===keys.length+1);
  check('Assignment status belongs inside each selector',await s.p.locator('.cfg-stage-selector > .cfg-stage-availability').count()===keys.length+1&&await s.p.locator('.cfg-stage-controls').count()===0);
  check('Active banner reports the actual displayed role count',await s.p.locator('#cfg-readiness-copy').innerText().then(t=>new RegExp(`${keys.length+1} roles assigned`).test(t))&&await s.p.locator('#cfg-model-configuration-title').innerText()==='Configuration confirmed'&&await s.p.locator('#cfg-model-configuration-saved').innerText()==='All changes saved');
  check('Save begins disabled with no pending changes',await s.p.locator('#cfg-save').isDisabled());
  await screen(s,'models-picker-assigned');
  const trigger=row(s,writer).locator('.cfg-stage-search-trigger');await trigger.focus();await s.p.keyboard.press('Tab');await s.p.keyboard.press('Shift+Tab');check('Searchable selector keeps a visible keyboard focus ring',await trigger.evaluate(el=>document.activeElement===el&&el.matches(':focus-visible')&&getComputedStyle(el).outlineStyle!=='none'&&parseFloat(getComputedStyle(el).outlineWidth)>=1));await s.p.keyboard.press('Enter');
  const keyboardSearch=s.p.locator('#cfg-library-role-editor .lmp-search');await keyboardSearch.fill('alternate:latest');await keyboardSearch.press('ArrowDown');await keyboardSearch.press('Enter');await s.p.locator('#cfg-library-apply').click();
  check('Shared model selector works from the keyboard',await row(s,writer).locator('select').inputValue()==='alternate:latest');
  check('Draft selection is unsaved and keeps active model visible',/^Unsaved$/.test(await text(s,writer))&&await row(s,writer).innerText().then(t=>/shared-active:latest/.test(t)));
  check('Valid pending model choice enables Save',await s.p.locator('#cfg-save').isEnabled());
  check('Inherited draft follows selected writer and cannot appear active',/^Unsaved$/.test(await text(s,'REGEX_SME_MODEL'))&&await row(s,'REGEX_SME_MODEL').locator('.cfg-stage-selected-name').innerText().then(t=>/Alternate/.test(t))&&await row(s,'REGEX_SME_MODEL').locator('.cfg-stage-active-model').innerText().then(t=>/Currently assigned:.*shared-active:latest/.test(t)));
  check('Other roles sharing old physical model stay active',/^Assigned$/.test(await text(s,planner)));
  check('Draft banner clearly reports unsaved changes',await s.p.locator('#cfg-model-configuration-title').innerText()==='Unsaved changes'&&await s.p.locator('#cfg-model-configuration-saved').innerText().then(t=>t!=='All changes saved'));
  check('Pending changes are summarized separately',await s.p.locator('#cfg-readiness-copy').innerText().then(t=>/pending/i.test(t)));
  await screen(s,'models-picker-unsaved');
  await select(s,writer,'shared-active:latest');
  check('Reverting a selection clears pending status and disables Save',/^Assigned$/.test(await text(s,writer))&&/^Assigned$/.test(await text(s,'REGEX_SME_MODEL'))&&await s.p.locator('#cfg-save').isDisabled()&&await s.p.locator('#cfg-readiness-copy').innerText().then(t=>!/pending/.test(t))&&s.session.saves.length===0);
  await select(s,writer,'alternate:latest');await save(s);
  check('Successful save and activation confirms new active assignment',s.active[writer]==='alternate:latest'&&/^Assigned$/.test(await text(s,writer)));
  await s.p.reload({waitUntil:'domcontentloaded'});await openAdvancedModels(s.p);await s.p.waitForTimeout(350);
  check('Reload restores confirmed active assignment',await row(s,writer).locator('select').inputValue()==='alternate:latest'&&/^Assigned$/.test(await text(s,writer)));await s.c.close();
  for(const mode of ['save-fail','activation-fail']){
   const f=await fixture(browser,{saveMode:mode});await select(f,writer,'alternate:latest');await save(f);
   check(mode+': prior runtime assignment preserved with error',f.active[writer]==='shared-active:latest'&&/^Unsaved$/.test(await text(f,writer))&&await row(f,writer).innerText().then(t=>/shared-active:latest/.test(t))&&await f.p.locator('#cfg-status').innerText().then(t=>/failure/i.test(t)));
   check(mode+': unchanged confirmed assignment remains active',/^Assigned$/.test(await text(f,planner)));
   await screen(f,'models-picker-'+mode);await f.c.close();
  }
  const dedicated=await fixture(browser,{values:{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:'alternate:latest'}});check('Dedicated Regex assignment remains independent and active',/^Assigned$/.test(await text(dedicated,'REGEX_SME_MODEL'))&&await row(dedicated,'REGEX_SME_MODEL').getAttribute('data-resolution-mode')==='explicit'&&await row(dedicated,'REGEX_SME_MODEL').innerText().then(t=>/Dedicated/.test(t)));await screen(dedicated,'models-picker-dedicated');await dedicated.c.close();
  const missing=await fixture(browser,{health:'missing'});check('Missing active model is distinguished',/missing/i.test(await text(missing,writer))&&!/^Assigned$/.test(await text(missing,writer)));check('Missing model count describes affected roles rather than physical models',await missing.p.locator('#cfg-readiness-copy').innerText().then(t=>/2 roles: model missing/.test(t)));check('Missing models prevent an all-active green banner',await missing.p.locator('#cfg-model-configuration-title').innerText().then(t=>t!=='Configuration confirmed'));await screen(missing,'models-picker-missing');await missing.c.close();
  const provider=await fixture(browser,{health:'provider'});check('Unavailable provider is distinguished from missing model',/provider|host/i.test(await text(provider,writer))&&!/missing/i.test(await text(provider,writer)));check('Unavailable provider count describes affected roles rather than physical providers',await provider.p.locator('#cfg-readiness-copy').innerText().then(t=>new RegExp(`${keys.length+1} roles: provider unavailable`).test(t)));await screen(provider,'models-picker-provider-unavailable');await provider.c.close();
  const unknown=await fixture(browser,{activation:'unconfirmed'});check('Unknown runtime activation is never called active',!/^Assigned$/.test(await text(unknown,writer)));check('Unconfirmed runtime prevents an all-active green banner',await unknown.p.locator('#cfg-model-configuration-title').innerText().then(t=>t!=='Configuration confirmed'));await unknown.c.close();
  const mismatch=await fixture(browser,{values:{[writer]:'alternate:latest'},activeValues:{[writer]:'shared-active:latest'},activation:'mismatch'});check('Saved selection differing from process runtime does not imply activation',!/^Assigned$/.test(await text(mismatch,writer))&&await row(mismatch,writer).innerText().then(t=>/shared-active:latest/.test(t)));await mismatch.c.close();
  const normalized=await fixture(browser,{values:{OLLAMA_HOST:'http://fixture-user:fixture-secret@FIXTURE-MODEL-HOST:11434/?fixture=query'}});check('Public endpoint identity confirms assignment without exposing URL credentials',/^Assigned$/.test(await text(normalized,writer))&&await row(normalized,writer).locator('.cfg-stage-active-model').getAttribute('title').then(t=>!/fixture-secret|fixture=query/.test(t||'')));await normalized.c.close();
  const unassigned=await fixture(browser,{values:{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:''}});check('Explicit empty role is unassigned rather than available or active',/Unassigned/.test(await text(unassigned,'REGEX_SME_MODEL'))&&!/^Assigned$/.test(await text(unassigned,'REGEX_SME_MODEL')));check('Banner count follows actual unassigned role state',await unassigned.p.locator('#cfg-readiness-copy').innerText().then(t=>new RegExp(`${keys.length}.*roles assigned`).test(t)));await select(unassigned,writer,'alternate:latest');check('Invalid explicit empty Regex prevents saving other draft changes',await unassigned.p.locator('#cfg-save').isDisabled());await unassigned.c.close();
  const unknownScope=await fixture(browser,{scope:'unreported_legacy_scope'});check('Scope explanation requires authoritative supported scope',(await unknownScope.p.locator('#cfg-model-configuration-scope').isHidden()||await unknownScope.p.locator('#cfg-model-configuration-scope').innerText().then(t=>!/new investigations/i.test(t))));await unknownScope.c.close();
  const reference=await fixture(browser,{recommendations:meta.recommended_model_assignments,values:{...meta.recommended_model_assignments,[writer]:'granite4:3b',OLLAMA_MODEL_QUERY_REPAIR:'granite4:3b'}});await screen(reference,'models-picker-reference');await reference.c.close();
  await tooltipChecks(browser);
 }catch(error){check('Acceptance completes',false,error.stack);}finally{await browser.close();}
 check('No browser JavaScript errors',sessions.every(s=>!s.errors.length),sessions.flatMap(s=>s.errors));
 const report={scope:'Preserved Advanced model configuration controls beneath the primary Model Library; real rendered authenticated Models UI; every API/asset request intercepted. Synthetic configuration and runtime activation only. No live settings mutated.',checks,captures,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length};
 fs.writeFileSync(path.join(out,'verification.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify(report,null,2));if(report.failed)process.exitCode=1;
})().catch(error=>{console.error(error);process.exitCode=1;});
