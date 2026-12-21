/* Actual inline preview with intercepted synthetic results; no live service. */
'use strict';
const fs=require('fs'),path=require('path');
const {chromium}=require('/home/operator/.legion-legacy-live-20261012/node_modules/playwright');
const repo=path.resolve(__dirname,'../..'),arg=(n,d)=>process.argv.includes(n)?process.argv[process.argv.indexOf(n)+1]:d;
const root=path.resolve(arg('--fixture-root','/tmp/legion-investigation-preview-final2'));
const out=path.resolve(arg('--out',path.join(repo,'output/playwright/investigation-preview')));fs.mkdirSync(out,{recursive:true});
const prefix=fs.readFileSync(path.join(__dirname,'test_investigation_trail_browser.cjs'),'utf8').split('(async()=>{const browser=')[0].replace('/home/operator/LegionSPL/docs/migration/investigation-trail-20261014/synthetic-completed-result.json',path.join(repo,'docs/migration/investigation-trail-20261014/synthetic-completed-result.json'));
const fake={...process,argv:['node','fixture','--fixture-root',root,'--out',out,'--phase','preview']};
const h=new Function('require','process','__dirname',prefix+'\nreturn{context,begin,complete,fixture,label,tab,finishContext};')(require,fake,__dirname);
const checks=[];function check(name,pass){checks.push({name,pass:!!pass});if(!pass)console.error('FAIL '+name);}
const raw='<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>3</EventID></System><EventData>'+('native-content '.repeat(200))+'</EventData></Event>';
(async()=>{const browser=await chromium.launch({headless:true,executablePath:'/opt/google/chrome/chrome',args:['--no-sandbox']});try{
 for(const width of[1440,390])for(const kind of['native','aggregate','raw-only']){
  const s=await h.context(browser,{viewport:{width,height:width===1440?900:844}}),r=h.fixture('complete','preview-'+kind);
  r.spl_results_preview=r.sample_rows=kind==='native'?[{_bkt:'bookkeeping',_cd:'opaque',_raw:raw,_serial:1,_time:'2026-10-23T10:00:00Z',host:'fixture-host',index:'fixture',linecount:1,source:'fixture-source',sourcetype:'fixture-native'}]:kind==='aggregate'?[{_bkt:'internal',host:'fixture-host',service:'api',count:0,p95:null}]:[{_raw:raw}];
  r.evidence.top_entities=r.spl_results_preview;r.rows_returned=r.total_rows=1;if(kind==='aggregate')r.result_columns=['service','count','p95'];
  await h.begin(s,'Synthetic '+kind+' evidence preview');r.request_id=await s.p.evaluate(()=>window.__qaWork.at(-1).id);await h.complete(s,r);
  const preview=s.p.locator('#trail-evidence-preview'),columns=await preview.locator('th').allTextContents();
  if(kind==='native'){check(width+': native inline columns show actual time/host/source before bookkeeping',JSON.stringify(columns)===JSON.stringify(['_time','host','index','source','sourcetype','Inspect']));check(width+': native preview invents no extracted EventID',!columns.includes('EventID'));}
  if(kind==='aggregate'){check(width+': actual aggregate projection retains count and group',JSON.stringify(columns.slice(0,3))===JSON.stringify(['service','count','p95']));check(width+': zero/null cells remain zero/unknown',await preview.locator('tbody td').nth(1).innerText()==='0'&&await preview.locator('tbody td').nth(2).innerText()==='—');}
  if(kind==='raw-only'){const text=await preview.locator('tbody td').first().innerText();check(width+': raw-only row is explicitly bounded with full-value instruction',text.length<240&&text.includes('[preview; Inspect for full value]'));}
  await preview.scrollIntoViewIfNeeded();await h.label(s,'SYNTHETIC actual-template preview; no inference or search');await s.p.screenshot({path:path.join(out,kind+'-preview-'+width+'.png')});
  check(width+': '+kind+' preview avoids horizontal document overflow',await s.p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  await preview.locator('.it-row-details summary').click();const inspected=JSON.parse(await preview.locator('.it-row-json').innerText());check(width+': '+kind+' existing Inspect retains full original row',JSON.stringify(inspected)===JSON.stringify(r.spl_results_preview[0]));
  if(kind==='native'){await h.tab(s,'evidence');await s.p.locator('#trail-full-evidence .it-row-details summary').first().click();check(width+': Full Evidence inspector still retains complete native XML',JSON.parse(await s.p.locator('#trail-full-evidence .it-row-json').first().innerText())._raw===raw);}
  await h.finishContext(s);
 }
 fs.writeFileSync(path.join(out,'report.json'),JSON.stringify({label:'Synthetic intercepted actual-template preview; no authenticated HTTP or live inference/search',checks},null,2));console.log(JSON.stringify({passed:checks.filter(c=>c.pass).length,failed:checks.filter(c=>!c.pass)}));if(checks.some(c=>!c.pass))process.exitCode=1;
 }finally{await browser.close();}})().catch(e=>{console.error(e.stack);process.exitCode=1;});
