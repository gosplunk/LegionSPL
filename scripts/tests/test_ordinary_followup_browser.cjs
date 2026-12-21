/* Actual-template intercepted requests. No authenticated HTTP, inference or search. */
'use strict';
const fs=require('fs'),path=require('path');
const {chromium}=require('/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),arg=(n,d)=>process.argv.includes(n)?process.argv[process.argv.indexOf(n)+1]:d;
const root=path.resolve(arg('--fixture-root','/tmp/legion-recorded-followup-final'));
const out=path.resolve(arg('--out',path.join(repo,'output/playwright/ordinary-followup')));fs.mkdirSync(out,{recursive:true});
const prefix=fs.readFileSync(path.join(__dirname,'test_investigation_trail_browser.cjs'),'utf8').split('(async()=>{const browser=')[0].replace('/home/operator/LegionSPL/docs/migration/investigation-trail-20261014/synthetic-completed-result.json',path.join(repo,'docs/migration/investigation-trail-20261014/synthetic-completed-result.json')).replace('window.__qaNodes={};window.__qaCases={};',"window.__qaNodes=JSON.parse(sessionStorage.getItem('__qaSavedNodes')||'{}');window.__qaCases=JSON.parse(sessionStorage.getItem('__qaSavedCases')||'{}');");
const fake={...process,argv:['node','fixture','--fixture-root',root,'--out',out,'--phase','followup']};
const h=new Function('require','process','__dirname',prefix+'\nreturn{context,fixture,register,label,fail,finishContext};')(require,fake,__dirname);
const checks=[],posts=[];function check(name,pass){checks.push({name,pass:!!pass});if(!pass)console.error('FAIL '+name);}
async function saved(browser,width){
 const s=await h.context(browser,{viewport:{width,height:width===1440?900:844}}),r=h.fixture('complete','saved-historical');
 r.request_id='saved-fixture-request';r.mode={requested_mode:'demo',effective_mode:'demo',demo_effective:true};
 r.request_time_bounds={earliest_time:'1534755878',latest_time:'1534778280'};Object.assign(r.query_args,r.request_time_bounds);
 await h.register(s,r);await s.p.evaluate(()=>{sessionStorage.setItem('__qaSavedNodes',JSON.stringify(window.__qaNodes));sessionStorage.setItem('__qaSavedCases',JSON.stringify(window.__qaCases));});
 await s.p.goto('http://investigation-trail.invalid/investigation?case_id='+r.case_context.case_id+'&node_id='+r.case_context.node_id,{waitUntil:'domcontentloaded'});
 await s.p.waitForFunction(()=>window.LegionInvestigationTrail.selectedEntry()?.nodeId==='saved-historical');return s;
}
async function post(s,question){await s.p.locator('#question').fill(question);await s.p.locator('#run').click();await s.p.waitForFunction(()=>window.__qaWork.length===1);const data=await s.p.evaluate(()=>window.__qaWork.at(-1).payload);posts.push(data);await h.fail(s,'CANCELLED','Synthetic fixture ends this intercepted request without execution.');return data;}
(async()=>{const browser=await chromium.launch({headless:true,executablePath:'/opt/google/chrome/chrome',args:['--no-sandbox']});try{
 for(const width of [1440,390]){
  let s=await saved(browser,width);
  check(width+': refreshed historical parent has inherited composer environment and saved-time default',await s.p.locator('#invest-demo-mode').isChecked()&&/Historical Dataset.*saved time by default/.test(await s.p.locator('#trail-composer-scope').innerText()));
  check(width+': selected historical context does not dispatch automatically',await s.p.evaluate(()=>window.__qaWork.length===0));
  await h.label(s,'SYNTHETIC historical follow-up contract; no live inference or search');await s.p.screenshot({path:path.join(out,'saved-followup-'+width+'.png')});
  let p=await post(s,'Show related activity for the same host.');
  check(width+': actual ordinary POST preserves historical mode and saved parent',p.mode==='demo'&&p.parent_node_id==='saved-historical'&&!p.followup_mode_override);
  check(width+': client does not manufacture time bounds; server resolves saved default',!Object.hasOwn(p,'earliest_time')&&!Object.hasOwn(p,'latest_time'));
  await h.finishContext(s);
  s=await saved(browser,width);p=await post(s,'Show related activity in the last 24 hours.');
  check(width+': explicit question time survives unchanged without inherited client API bounds',p.question==='Show related activity in the last 24 hours.'&&!Object.hasOwn(p,'earliest_time')&&p.mode==='demo');await h.finishContext(s);
  s=await saved(browser,width);await s.p.locator('#trail-settings-open').click();await s.p.locator('#invest-demo-mode').uncheck();await s.p.locator('[data-dialog-close=investigation-settings]').click();
  check(width+': explicit environment change is visibly reflected',/Current Environment/.test(await s.p.locator('#trail-composer-scope').innerText()));p=await post(s,'Show related activity.');
  check(width+': deliberate environment change is explicit in actual POST',p.mode==='live'&&p.followup_mode_override===true);await h.finishContext(s);
  s=await saved(browser,width);await s.p.locator('#trail-new-investigation').click();
  check(width+': New restores independent global environment and clears saved relation',!await s.p.locator('#invest-demo-mode').isChecked()&&await s.p.evaluate(()=>window.LegionInvestigationTrail.selectedEntry()===null));p=await post(s,'Show application errors in the last hour.');
  check(width+': New POST has no historical parent, inherited window or mode override',p.mode==='live'&&!p.case_id&&!p.parent_node_id&&!p.followup_mode_override&&!Object.hasOwn(p,'earliest_time'));await h.finishContext(s);
 }
 fs.writeFileSync(path.join(out,'report.json'),JSON.stringify({label:'Synthetic actual-template intercepted POST fixtures; no authenticated HTTP or live search',checks,posts},null,2));console.log(JSON.stringify({passed:checks.filter(x=>x.pass).length,failed:checks.filter(x=>!x.pass)}));if(checks.some(x=>!x.pass))process.exitCode=1;
 }finally{await browser.close();}})().catch(e=>{console.error(e.stack);process.exitCode=1;});
