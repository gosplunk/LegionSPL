#!/usr/bin/env node
/** Actual Models UI, observed exact inventory, fully intercepted snapshot APIs.
 * No production requests, settings writes, generation, or model downloads.
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{execFileSync}=require('node:child_process');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),fixtureRoot=path.resolve(process.argv[2]||'/tmp/legion-artwork-after');
const out=path.resolve(process.argv[3]||path.join(repo,'docs/images/screenshots/model-artwork-20261021'));
const inventoryPath=path.resolve(process.argv[4]||path.join(repo,'docs/model-artwork-coverage-20261021.json'));
const phase=process.argv[5]||'after';fs.mkdirSync(out,{recursive:true});
const inventoryBytes=fs.readFileSync(inventoryPath),inventory=JSON.parse(inventoryBytes),inventoryHash=crypto.createHash('sha256').update(inventoryBytes).digest('hex'),observed=inventory.endpoint_evidence,stamp=observed.retrieved_at;
const manifestPath=phase==='before'?path.join(fixtureRoot,'brand/identities/manifest.json'):path.join(repo,'assets/legion/identities/manifest.json');
const manifestBytes=fs.readFileSync(manifestPath),manifest=JSON.parse(manifestBytes),manifestHash=crypto.createHash('sha256').update(manifestBytes).digest('hex'),origin='http://settings-fixture.invalid';
const source=fs.readFileSync(path.join(__dirname,'test_model_library_browser.cjs'),'utf8').replace(/^#![^\n]*\n/,'').split('(async()=>{')[0];
const shared=new Function('require','__dirname','process',source+'\nreturn {fixture,modelCard,inspect,token};')(require,__dirname,{...process,argv:[process.argv[0],process.argv[1],fixtureRoot,out]});
const modelIds=[...new Set(observed.connections.flatMap(c=>c.installed))];
const metadataCode=phase==='before'?`import json,sys,importlib.util;from pathlib import Path
root=Path(sys.argv[1]);spec=importlib.util.spec_from_file_location('artwork_before',root/'model_library_metadata_before.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.CATALOG_PATH=root/'brand/models/catalog.json';m.SOURCES_PATH=root/'brand/models/sources.json';m.SNAPSHOT_PATH=root/'brand/models/huggingface-top100.json'
m._visual_manifest=lambda:json.loads((root/'brand/identities/manifest.json').read_text())
m.local_model_icon_path=lambda p: root/('brand/'+p.removeprefix('/brand/').removeprefix('/assets/legion/'))
print(json.dumps(m.model_library_metadata_map(json.load(sys.stdin))))`:'import json,sys;from scripts.model_library_metadata import model_library_metadata_map;print(json.dumps(model_library_metadata_map(json.load(sys.stdin))))';
const metadata=JSON.parse(execFileSync(path.join(repo,'.venv/bin/python'),['-c',metadataCode,fixtureRoot],{cwd:repo,input:JSON.stringify(modelIds)}));
const checks=[],captures=[],external=[],errors=[];const check=(name,pass,detail)=>{checks.push({name,pass:!!pass,...(detail===undefined?{}:{detail})});if(!pass)console.error('FAIL',name,detail||'');};
const clone=x=>JSON.parse(JSON.stringify(x));
async function setup(browser,viewport={width:1513,height:1040}){
 const s=await shared.fixture(browser,{viewport,touch:viewport.width<500});
 const base=await s.p.evaluate(async()=>await(await fetch('/api/config/runtime')).json());
 const connections=observed.connections.map(c=>({id:c.connection_id,display_name:c.display_name,provider_type:c.provider,runner:c.runner,base_url:'http://observed-snapshot.invalid/'+c.connection_id,enabled:c.enabled,model_ids:c.installed,api_key_configured:false}));
 const values={...base.values,OLLAMA_HOST:connections.find(c=>c.provider_type==='ollama')?.base_url||'',REGEX_SME_MODE:observed.roles.REGEX_SME_MODEL?.mode||'inherit'};
 for(const [key,value] of Object.entries(observed.roles))values[key]=key==='REGEX_SME_MODEL'&&value.mode==='inherit'?'':value.model;
 const assignments=Object.fromEntries(Object.entries(observed.roles).map(([key,v])=>[key,{connection_id:v.connection_id,model_id:key==='REGEX_SME_MODEL'&&v.mode==='inherit'?'':v.model}]));
 const effective=Object.fromEntries(Object.entries(observed.roles).map(([key,v])=>[key,{connection_id:v.connection_id,model_id:v.model}]));
 const health={status:'healthy',checking:false,checked_at:stamp,stale_after_seconds:120,connections:connections.map(c=>({connection_id:c.id,host:c.base_url,status:'pass',connectivity:{status:'pass'},discovery:{status:observed.connections.find(r=>r.connection_id===c.id).discovery_status},model_ids:c.model_ids})),models:Object.entries(observed.roles).map(([key,v])=>({key,connection_id:v.connection_id,model:v.model,status:'available'})),checks:[{id:'splunk-mcp',status:'pass'}],regex_sme:{mode:values.REGEX_SME_MODE,...effective.REGEX_SME_MODEL,model:observed.roles.REGEX_SME_MODEL.model,status:'available'},environment:{present:true,ready:true}};
 const runtime={...base,values,model_connections:connections,role_assignments:assignments,active_role_assignments:{},model_library_metadata:metadata,active_model_assignments:{},effective_model_assignments:Object.fromEntries(Object.entries(observed.roles).filter(([key])=>key!=='REGEX_SME_MODEL').map(([key,v])=>[key,v.model])),model_activation:{status:'unconfirmed',scope:'active_http_snapshot_not_captured',roles:{}},health,ollama_available_models:modelIds};
 const providers=Object.fromEntries(Object.entries(manifest.assets).filter(([key])=>key.startsWith('provider.')).map(([key,value])=>[key.slice(9),value]));
 const evidence={checked_at:stamp,providers,hardware:{schema_version:1,endpoint_count:connections.length,hosts:connections.map(c=>({connection_id:c.id,display_name:c.display_name,provider_type:c.provider_type,runner:c.runner,hardware_kind:'unknown',identity:{logo_url:'/assets/legion/identities/hardware/unknown.svg'},source_label:'Hardware not reported in observed snapshot',devices:[],freshness:{state:'unavailable'},execution:{mode:'unknown'},badges:[],residency:{state:c.provider_type==='ollama'?'reported':'unknown',source:'Read-only endpoint snapshot at '+stamp,model_ids:observed.connections.find(v=>v.connection_id===c.id).loaded_model_ids||[]},qualifications:{}}))}};
 await s.c.route('**/api/config/runtime',route=>route.request().method()==='GET'?route.fulfill({contentType:'application/json',body:JSON.stringify(runtime)}):route.fulfill({status:405,body:'Artwork snapshot forbids configuration writes'}));
 await s.c.route('**/api/config/health*',route=>route.fulfill({contentType:'application/json',body:JSON.stringify(health)}));
 await s.c.route('**/api/config/model-identities',route=>route.fulfill({contentType:'application/json',body:JSON.stringify(evidence)}));
 await s.c.route('**/api/runtime/ops-summary',route=>route.fulfill({contentType:'application/json',body:JSON.stringify({connected:true,connection_state:'connected',models_loaded:evidence.hardware.hosts[0].residency.model_ids.length,models_loaded_names:evidence.hardware.hosts[0].residency.model_ids,telemetry:{configured:false}})}));
 s.p.on('request',r=>{if(new URL(r.url()).origin!==origin)external.push(r.url());});s.p.on('pageerror',e=>errors.push(e.message));
 await s.p.evaluate(()=>{for(const key of Object.keys(sessionStorage))if(key.startsWith('legion:saved-health:'))sessionStorage.removeItem(key);});await s.p.clock.install({time:new Date(stamp)});await s.p.reload({waitUntil:'domcontentloaded'});await s.p.locator('#cfg-library-grid article').first().waitFor();await s.p.waitForFunction(()=>document.querySelector('#cfg-inference-hardware').textContent.includes('Hardware not reported in observed snapshot'));
 await shared.inspect(s,observed.roles.OLLAMA_MODEL_QUERY_WRITER.connection_id,observed.roles.OLLAMA_MODEL_QUERY_WRITER.model);await s.p.clock.runFor(250);
 await s.p.evaluate(stamp=>{const n=document.createElement('p');n.className='artwork-snapshot-label';n.textContent='SNAPSHOT FIXTURE · observed '+stamp+' · exact installed IDs / saved roles · activation unconfirmed · no live qualification';n.style.cssText='color:#ffd069;font-size:10px;line-height:14px;margin:0 0 6px';if(innerWidth>1000)n.style.cssText+=';position:absolute;left:280px;top:3px;pointer-events:none;z-index:150';document.querySelector('#cfg-inference-hardware').before(n);},stamp);
 return {...s,connections};
}
async function screen(s,name,fullPage=false){if(['models-desktop-reference','models-desktop-rail-closed','models-narrow'].includes(name))await s.p.evaluate(()=>scrollTo(0,0));const file=phase+'-'+name+'.png';await s.p.screenshot({path:path.join(out,file),fullPage});captures.push(file);}
async function rail(s,open){if((await s.p.locator('#runtime-rail-toggle').getAttribute('aria-expanded')==='true')!==open){await s.p.locator('#runtime-rail-toggle').click();await s.p.clock.fastForward(400);}}
(async()=>{
 const browser=await chromium.launch({headless:true,executablePath:process.env.CHROME_BIN||'/opt/google/chrome/chrome',args:['--no-sandbox']});
 try{
  const s=await setup(browser);await rail(s,true);await screen(s,'models-desktop-reference');await rail(s,false);await screen(s,'models-desktop-rail-closed');
  check('Exact observed installed inventory is complete',await s.p.locator('#cfg-library-grid [data-library-role]').count()===12&&await s.p.locator('#cfg-library-grid article').count()===7&&/51 models/.test(await s.p.locator('#cfg-library-spare-count').innerText()));
  check('Saved assignments do not claim live activation',/unconfirmed/i.test(await s.p.locator('#cfg-library-assigned').innerText())&&await s.p.locator('.cfg-library-role-status[data-state=active]:visible').count()===0);
  check('Discovery snapshot does not imply generation qualification',new RegExp('^'+modelIds.length+' available').test(await s.p.locator('#cfg-library-availability').innerText())&&await s.p.locator('[data-vi-qualification=checked]').count()===0);
  check('Snapshot replay has no invented pending assignment',await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-library-revert').isHidden());
  check('Unknown hardware remains unknown in snapshot',/Hardware unknown/.test(await s.p.locator('#cfg-inference-hardware summary').innerText()));
  const observations=[],detailAssets=new Set();
  for(const c of observed.connections)for(const id of c.installed){
   const assigned=Object.values(observed.roles).some(r=>r.connection_id===c.connection_id&&r.model===id);
   await s.p.locator('#cfg-library-search').fill(assigned?'':id);await s.p.clock.runFor(250);const card=shared.modelCard(s,c.connection_id,id);await card.waitFor();await card.locator('[data-library-inspect]').focus();await s.p.keyboard.press('Enter');await s.p.clock.runFor(250);
   const cardImage=card.locator('.vi-model-logo img'),inspector=s.p.locator('#cfg-library-inspector .vi-model-logo img');await cardImage.evaluate(n=>n.decode());await inspector.evaluate(n=>n.decode());
   const actual=await cardImage.getAttribute('src'),detail=await inspector.getAttribute('src'),expected=metadata[id].logo_path;
   const surface=await card.locator('.vi-model-logo').getAttribute('data-surface'),expectedSurface=metadata[id].icon_presentation_surface||(['granite','sentence_transformers'].includes(metadata[id].family)?'light':'dark');
   observations.push({connection_id:c.connection_id,model_id:id,expected_icon:expected,card_icon:actual,inspector_icon:detail,surface,expected_surface:expectedSurface,identity_level:metadata[id].icon_identity_level,publisher:metadata[id].publisher});
   if(process.env.ARTWORK_DETAILS==='1'&&['model.ornith','model.liquid','model.openai','model.deepseek','model.huggingface','model.tii','model.nomic','model.bigcode'].includes(metadata[id].icon_asset_key)&&!detailAssets.has(metadata[id].icon_asset_key)){const key=metadata[id].icon_asset_key;detailAssets.add(key);for(const [part,node] of [['card',card],['inspector',s.p.locator('#cfg-library-inspector')]]){const file=phase+'-'+key+'-'+part+'.png';await node.evaluate(n=>n.scrollIntoView({block:'center'}));await s.p.clock.runFor(100);await node.screenshot({path:path.join(out,file)});captures.push(file);}}
   check('Shared model identity: '+id,actual===expected&&detail===expected&&surface===expectedSurface,{expected,actual,inspector:detail,surface,expectedSurface});
   if(phase==='after'&&metadata[id].icon_asset_key==='model.tii')check('TII full publisher lockup preserves minimum online width',(await cardImage.boundingBox()).width>=40&&(await inspector.boundingBox()).width>=40);
  }
  await s.p.locator('#cfg-library-search').fill('');const writer=observed.roles.OLLAMA_MODEL_QUERY_WRITER;await shared.inspect(s,writer.connection_id,writer.model);
  await s.p.locator('.cfg-library-model-details>summary').click();check('Exact identifier and artwork provenance remain accessible',await s.p.locator('.cfg-library-model-details').innerText().then(t=>t.includes(writer.model)&&t.includes('Artwork source')&&t.includes('Usage terms')));await screen(s,'model-details');await s.p.locator('.cfg-library-model-details>summary').click();
  await s.p.locator('[data-library-all-roles]').click();await s.p.locator('#cfg-library-edit-role').selectOption('OLLAMA_MODEL_QUERY_WRITER');check('Assignment bridge preserves exact connection/model identity',await s.p.locator('#cfg-library-edit-model').inputValue()===shared.token(writer.connection_id,writer.model));check('All observed installed identifiers remain selectable',await s.p.locator('#cfg-library-edit-model option').evaluateAll(nodes=>nodes.map(n=>n.value)).then(values=>observed.connections.every(c=>c.installed.every(id=>values.includes(shared.token(c.connection_id,id))))));await s.p.clock.runFor(100);
  if(phase==='after'){
   const modern=await s.p.locator('#cfg-library-model-picker .lmp-search').count()>0,preview=s.p.locator(modern?'#cfg-library-model-picker .lmp-option[aria-selected=true] img':'#vi-library-picker-identity img');
   const pick=async token=>{if(modern){await s.p.locator('#cfg-library-model-picker .lmp-search').fill('');await s.p.locator(`#cfg-library-model-picker .lmp-option[data-token="${token}"]`).click();}else await s.p.locator('#cfg-library-edit-model').selectOption(token);};
   check('Role editor uses the shared writer artwork and surface',await preview.getAttribute('src')===metadata[writer.model].logo_path&&await preview.locator('..').getAttribute('data-asset')===metadata[writer.model].icon_asset_key);
   const alternate=observed.connections.flatMap(c=>c.installed.map(id=>({connection_id:c.connection_id,model:id}))).find(v=>metadata[v.model].icon_asset_key!==metadata[writer.model].icon_asset_key);
   if(!modern)await s.p.locator('#cfg-library-edit-model').focus();await pick(shared.token(alternate.connection_id,alternate.model));await s.p.clock.runFor(100);
   check('Changing a picker updates its artwork without applying a draft',await preview.getAttribute('src')===metadata[alternate.model].logo_path&&await s.p.locator('[data-library-draft-role]').count()===0&&await s.p.locator('#cfg-save').isDisabled());
   check('Model dropdown retains keyboard focus after artwork refresh',await s.p.locator(modern?'#cfg-library-model-picker .lmp-search':'#cfg-library-edit-model').evaluate(n=>n===document.activeElement));
   const tii=observed.connections.flatMap(c=>c.installed.map(id=>({connection_id:c.connection_id,model:id}))).find(v=>metadata[v.model].icon_asset_key==='model.tii');
   await pick(shared.token(tii.connection_id,tii.model));await s.p.clock.runFor(100);
   check('TII assignment preview retains full lockup and minimum online width',await preview.getAttribute('src')===metadata[tii.model].logo_path&&(await preview.boundingBox()).width>=40);
   await screen(s,'assignment-preview');await s.p.locator('#cfg-library-edit-role').selectOption('REGEX_SME_MODEL');await s.p.clock.runFor(100);
   check('Inherited Regex picker retains inheritance with shared Writer artwork accessible',await s.p.locator('#cfg-library-edit-model').inputValue()===''&&(modern?await s.p.locator('#cfg-library-model-picker .lmp-inherit').getAttribute('aria-pressed')==='true'&&await s.p.locator(`#cfg-library-model-picker .lmp-option[data-token="${shared.token(writer.connection_id,writer.model)}"] img`).getAttribute('src')===metadata[writer.model].logo_path:await preview.getAttribute('src')===metadata[writer.model].logo_path));
  }
  await s.p.keyboard.press('Escape');
  if(phase==='after'){
   await s.p.locator('#cfg-model-installation-advanced>summary').click();await s.p.clock.runFor(100);
   const writerIcon=s.p.locator('[data-stage-key="OLLAMA_MODEL_QUERY_WRITER"] .vi-assignment-logo img'),regexIcon=s.p.locator('[data-stage-key="REGEX_SME_MODEL"] .vi-assignment-logo img');
   check('Advanced Writer and inherited Regex use identical shared artwork',await writerIcon.getAttribute('src')===metadata[writer.model].logo_path&&await regexIcon.getAttribute('src')===metadata[writer.model].logo_path);
   await s.p.locator('#cfg-model-installation-advanced>summary').click();
  }
  check('Artwork inspection does not create a draft or save',await s.p.locator('#cfg-save').isDisabled()&&!s.session.requests.some(r=>r.method==='POST'&&r.path==='/api/config/runtime'));
  await s.p.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));await screen(s,'models-desktop-full',true);await s.c.close();
  fs.writeFileSync(path.join(out,phase+'-observed-icons.json'),JSON.stringify(observations,null,2)+'\n');
  const m=await setup(browser,{width:390,height:844});await screen(m,'models-narrow');check('Actual inventory remains within narrow viewport',await m.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await m.p.locator('#cfg-library-spares-heading').evaluate(n=>n.scrollIntoView({block:'start'}));await screen(m,'models-narrow-library');await m.p.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));await screen(m,'models-narrow-full',true);await m.c.close();
  check('No external requests are needed',external.length===0,external);check('No uncaught browser errors',errors.length===0,errors);
 }finally{await browser.close();}
 const report={scope:'Actual Models templates and offline assets. Exact observed installed IDs/role assignments replayed as explicitly labeled historical snapshot; clock starts at observation and advances only for controlled fixture animations. No production endpoint, configuration, inference or generation requests.',phase,observation_time:stamp,inventory_sha256:inventoryHash,manifest_sha256:manifestHash,passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass).length,checks,captures,external_requests:external};fs.writeFileSync(path.join(out,phase+'-verification.json'),JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({passed:report.passed,failed:report.failed,captures},null,2));if(report.failed)process.exitCode=1;
})().catch(e=>{console.error(e);process.exitCode=1;});
