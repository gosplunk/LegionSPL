#!/usr/bin/env node
/** Optional Regex SME: real rendered Models UI, fully intercepted requests.
 * .venv/bin/python scripts/tests/render_settings_workspace_fixture.py --out /tmp/legion-regex-ui
 * node scripts/tests/test_regex_models_browser.cjs /tmp/legion-regex-ui
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const root=path.resolve(process.argv[2]||'/tmp/legion-regex-ui');
const meta=JSON.parse(fs.readFileSync(path.join(root,'render-metadata.json')));
const roleKeys=[...new Set(meta.model_role_families.flatMap(f=>f.assignments.flatMap(s=>[s.env_key,...(s.mirror_keys||[])])))];
// The approved Model Library is primary; these regressions exercise the
// preserved individual-role controls inside Advanced model configuration.
async function openAdvancedModels(page){
 const advanced=page.locator('#cfg-model-installation-advanced');
 await advanced.waitFor({state:'attached'});
 if(!await advanced.evaluate(el=>el.open))await advanced.locator(':scope > summary').click();
 await page.locator('#cfg-family-grid [data-stage-picker]').first().waitFor();
}
async function fixture(browser,regex={}){
 const values={OLLAMA_HOST:'http://fixture-model-host:11434',SPLUNK_BASE_URL:'https://fixture-splunk:8089',SPLUNK_WEB_URL:'https://fixture-splunk:8000',SPLUNK_MCP_URL:'https://fixture-splunk:8089/services/mcp',SPLUNK_LAB_BEARER_TOKEN:'__KEEP_EXISTING_SPLUNK_TOKEN__',...Object.fromEntries(roleKeys.map(k=>[k,'writer:latest'])),...regex};
 const saves=[],errors=[];
 const health={status:'healthy',checking:false,checked_at:new Date().toISOString(),config_version:'fixture-1',stale_after_seconds:120,issue_count:0,checks:[],models:roleKeys.map(key=>({key,model:values[key],host:values.OLLAMA_HOST,status:values[key]==='missing:latest'?'missing':'available'})),hosts:[{host:values.OLLAMA_HOST,status:'pass',models:['writer:latest','specialist:latest']}],environment:{present:true,ready:true},regex_sme:{mode:values.REGEX_SME_MODE||'inherit',model:values.REGEX_SME_MODEL,endpoint:values.REGEX_SME_HOST||values.OLLAMA_HOST,status:values.REGEX_SME_MODEL==='missing:latest'?'missing':'available'}};
 const runtime=()=>({values,active_model_assignments:{...Object.fromEntries(roleKeys.map(k=>[k,values[k]])),REGEX_SME_MODEL:values.REGEX_SME_MODE==='explicit'?values.REGEX_SME_MODEL:values.OLLAMA_MODEL_QUERY_WRITER},model_activation:{status:'active',scope:'new_investigations_in_this_process',roles:Object.fromEntries([...roleKeys,'REGEX_SME_MODEL'].map(k=>[k,{endpoint:k==='REGEX_SME_MODEL'?(values.REGEX_SME_HOST||values.OLLAMA_HOST):values.OLLAMA_HOST,mode:k==='REGEX_SME_MODEL'?(values.REGEX_SME_MODE||'inherit'):'explicit'}]))},effective_model_assignments:Object.fromEntries(roleKeys.map(k=>[k,values[k]])),model_role_families:meta.model_role_families,recommended_model_assignments:Object.fromEntries(roleKeys.map(k=>[k,'writer:latest'])),ollama_available_models:['writer:latest','specialist:latest'],expected_models:['writer:latest'],secret_state:{splunk_token_present:true},health,environment_profile_refresh:{state:'ready',overall_percent:100,summary:{ready:true}},personalization:{state:'ready'},model_stack:{}});
 const c=await browser.newContext({viewport:{width:1600,height:1100},reducedMotion:'reduce'});
 await c.route('**/*',async route=>{
  const request=route.request(),u=new URL(request.url());const json=(x)=>route.fulfill({contentType:'application/json',body:JSON.stringify(x)});
  if(u.origin!=='http://settings-fixture.invalid')return route.fulfill({contentType:'text/javascript',body:'export default {initialize(){},run(){return Promise.resolve()}}'});
  if(u.pathname==='/configure')return route.fulfill({contentType:'text/html',body:fs.readFileSync(path.join(root,'configure.html'))});
  if(u.pathname.startsWith('/brand/')){const name=u.pathname.slice('/brand/'.length);if(!Object.hasOwn(meta.legion_public_assets,name))return route.fulfill({status:404,body:''});return route.fulfill({contentType:meta.legion_public_assets[name],body:fs.readFileSync(path.join(root,'brand',name))});}
  if(u.pathname==='/api/config/runtime'){
   if(request.method()==='POST'){const data=request.postDataJSON();saves.push(data.values);Object.assign(values,data.values);return json({...runtime(),ok:true,validation:{checks:[],summary:{ok:1,warn:0,error:0}}});}
   return json(runtime());
  }
  if(u.pathname==='/api/config/validate')return json({ok:true,checks:[],summary:{ok:1,warn:0,error:0},expected_models:['writer:latest'],ollama_available_models:['writer:latest','specialist:latest']});
  if(u.pathname==='/api/config/health')return json(health);
  if(u.pathname==='/api/config/env-refresh')return json({refresh:{state:'ready',overall_percent:100,summary:{ready:true}}});
  if(u.pathname==='/api/session/status')return json({username:'fixture',role:'admin',onboarding_seen:true,activity:{state:'idle'}});
  if(u.pathname==='/api/runtime/ops-summary')return json({connected:true,connection_state:'connected',models_loaded_names:['writer:latest']});
  if(request.method()!=='GET')return route.fulfill({status:405,body:'Fixture denies undeclared mutations'});
  return json({items:[],models:[],records:[],values:{},status:'ready'});
 });
 const p=await c.newPage();p.on('pageerror',error=>errors.push(error.message));
 await p.goto('http://settings-fixture.invalid/configure?section=models',{waitUntil:'domcontentloaded'});
 await p.locator('[data-stage-key="REGEX_SME_MODEL"] [data-stage-picker]').waitFor({state:'attached'});
 await openAdvancedModels(p);
 await p.waitForTimeout(300);
 return {c,p,values,saves,errors,row:p.locator('[data-stage-key="REGEX_SME_MODEL"]')};
}
(async()=>{
 const browser=await chromium.launch({headless:true});
 try{
  const s=await fixture(browser);
  assert.equal(await s.row.getAttribute('data-resolution-mode'),'inherit');
  assert.match(await s.row.locator('.cfg-stage-selected-name').textContent(),/Writer/);assert.equal(await s.row.locator('.cfg-selector-inherited').isVisible(),true);assert.match(await s.row.locator('.cfg-selector-inherited').textContent(),/Inherited from SPL Writer/);
  assert.match(await s.row.locator('.cfg-stage-availability').textContent(),/^Assigned$/);
  assert.equal(await s.row.locator('select option[value=""]').textContent(),'Use SPL Writer model');
  assert.match(await s.p.locator('#cfg-readiness-copy').textContent(),/roles assigned/);
  const before=await s.p.locator('#cfg-model-query-writer').inputValue();
  await s.row.locator('select').selectOption('specialist:latest');
  assert.equal(await s.row.getAttribute('data-resolution-mode'),'explicit');
  assert.match(await s.row.locator('.cfg-stage-selected-name').textContent(),/Specialist/);assert.equal(await s.row.locator('.cfg-selector-inherited').isHidden(),true);
  await s.p.locator('#cfg-save').click();
  await s.p.waitForTimeout(250); assert.equal(s.saves.length,1,await s.p.locator('#cfg-status').textContent());
  assert.equal(s.saves.at(-1).REGEX_SME_MODE,'explicit');assert.equal(s.saves.at(-1).REGEX_SME_MODEL,'specialist:latest');
  assert.equal(s.saves.at(-1).OLLAMA_MODEL_QUERY_WRITER,before);
  await s.row.locator('select').selectOption('');
  await s.p.locator('#cfg-save').click();await s.p.waitForTimeout(100);
  assert.equal(s.saves.at(-1).REGEX_SME_MODE,'inherit');assert.equal(s.saves.at(-1).REGEX_SME_MODEL,'');
  assert.equal(s.saves.at(-1).OLLAMA_MODEL_QUERY_WRITER,before);
  assert.deepEqual(s.errors,[]);
  await s.p.screenshot({path:path.join(root,'regex-inherited.png'),fullPage:true});
  await s.c.close();
  const d=await fixture(browser,{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:'specialist:latest'});
  assert.match(await d.row.locator('.cfg-stage-selected-name').textContent(),/Specialist/);assert.equal(await d.row.locator('.cfg-selector-inherited').isHidden(),true);
  assert.match(await d.row.locator('.cfg-stage-availability').textContent(),/^Assigned$/);
  await d.p.screenshot({path:path.join(root,'regex-dedicated.png'),fullPage:true});
  await d.row.locator('[data-stage-details]').click();
  assert.equal(await d.p.locator('#cfg-regex-endpoint-editor').isVisible(),true);
  await d.p.locator('#cfg-regex-host').fill('http://dedicated-model-host:11434');
  await d.p.locator('#cfg-model-details-apply').click();
  await d.p.locator('#cfg-save').click();await d.p.waitForTimeout(100);
  assert.equal(d.saves.at(-1).REGEX_SME_HOST,'http://dedicated-model-host:11434');
  assert.equal(d.saves.at(-1).REGEX_SME_MODE,'explicit');
  assert.deepEqual(d.errors,[]);await d.c.close();
  const m=await fixture(browser,{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:'missing:latest'});
  assert.match(await m.row.locator('.cfg-stage-availability').textContent(),/missing/i);assert.equal(await m.row.getAttribute('data-resolution-mode'),'explicit');assert.deepEqual(m.errors,[]);await m.c.close();
  const unavailableWriter=await fixture(browser,{OLLAMA_MODEL_QUERY_WRITER:'missing:latest'});
  assert.equal(await unavailableWriter.row.getAttribute('data-resolution-mode'),'inherit');
  assert.match(await unavailableWriter.row.locator('.cfg-stage-availability').textContent(),/missing/i);
  assert.equal(await unavailableWriter.row.locator('.cfg-selector-inherited').isVisible(),true);
  await unavailableWriter.c.close();
  const empty=await fixture(browser,{REGEX_SME_MODE:'explicit',REGEX_SME_MODEL:''});
  assert.match(await empty.row.locator('.cfg-stage-availability').textContent(),/Unassigned/);assert.match(await empty.row.textContent(),/Dedicated/);await empty.c.close();
  console.log('PASS: inherited, dedicated, missing explicit assignment, role switching, endpoint persistence, unchanged writer, browser errors, screenshots.');
 }finally{await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
