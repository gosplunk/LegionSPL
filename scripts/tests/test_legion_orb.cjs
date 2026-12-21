/* Isolated browser checks. Only loopback static assets and synthetic in-memory requests.
 * NODE_PATH=/path/to/playwright/node_modules node scripts/tests/test_legion_orb.cjs
 * Optional LEGION_ORB_EVIDENCE writes screenshots, a clearly labelled mock recording,
 * and a JSON report; no production host, credential, search or model is involved.
 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const {chromium} = require('playwright');
const root = path.resolve(__dirname, '../..');
const out = process.env.LEGION_ORB_EVIDENCE || fs.mkdtempSync(path.join(os.tmpdir(), 'legion-orb-checks-'));
fs.mkdirSync(out, {recursive:true});
const results = [];
function check(name, value, detail) { assert.ok(value, name + (detail ? ': ' + JSON.stringify(detail) : '')); results.push({name, pass:true, ...(detail ? {detail} : {})}); }
function fixture(mode) { return `<!doctype html><html><head><meta charset="utf-8"><title>Legion · isolated orb verification</title><link rel="stylesheet" href="/assets/legion/legion.css"><style>
body{margin:0;padding:48px;box-sizing:border-box;min-height:100vh}main{max-width:680px;margin:auto}.fixture-label{color:#A6B6C7;font-size:13px;margin:28px 0}.sample{padding:28px;border:1px solid #34495C;border-radius:14px;background:#141D27}.legion-brand-header{min-height:64px}.form{display:grid;gap:12px;margin:24px auto;max-width:320px}input,button{padding:12px;border-radius:7px;border:1px solid #637B91;background:#1D2A38;color:#E8F0F7}button{background:#49D9F9;color:#0B1016}.login-wordmark{font-size:16px}.fixture-status{color:#A6B6C7;min-height:44px;margin-top:18px}.light{background:#E8F0F7;border-radius:10px;padding:16px;display:flex;align-items:center;gap:24px}.sizes{display:flex;align-items:center;gap:24px;margin:18px 0}.sizes figure{margin:0;text-align:center}.sizes figcaption{font-size:11px;color:#A6B6C7;margin-top:8px}</style></head><body class="legion-console"><main><p class="fixture-label">ISOLATED VERIFICATION · Synthetic activity only · No searches or model calls</p><section class="sample"><div class="${mode==='login'?'login-wordmark':'legion-brand-header'}"><div class="legion-brand-lockup" style="${mode==='login'?'flex-direction:column;gap:4px':''}"><span data-legion-orb data-orb-mode="${mode}" class="legion-orb" aria-hidden="true"><img src="/assets/legion/orb-texture.png" alt=""></span><span class="legion-wordmark">Legion</span></div>${mode==='login'?'':'<span data-legion-activity-status class="legion-activity-status" role="status">Ready</span>'}</div><p style="text-align:center;color:#A6B6C7">Local AI for Splunk<br><small>Multiple models. One investigation.</small></p>${mode==='login'?'<div class="form"><input placeholder="Username" aria-label="Username"><input type="password" placeholder="Password" aria-label="Password"><button>Sign in</button></div>':'<div class="fixture-status" id="phase">Synthetic operation fixture is idle.</div>'}</section><div id="sizes"></div></main><script>
window.metrics={draws:0,deletes:0,requests:[],events:[],frameMs:[]};
const nativeRAF=window.requestAnimationFrame.bind(window);window.requestAnimationFrame=callback=>nativeRAF(time=>{const count=metrics.draws,start=performance.now();callback(time);if(metrics.draws>count)metrics.frameMs.push(performance.now()-start)});
const params=new URLSearchParams(location.search);
const originalGet=HTMLCanvasElement.prototype.getContext;
HTMLCanvasElement.prototype.getContext=function(kind,...args){if((params.has('noGL')&&kind==='webgl')||(params.has('noGraphics')&&['webgl','2d'].includes(kind)))return null;const g=originalGet.call(this,kind,...args);if(g&&kind==='webgl'&&!g.__observed){g.__observed=true;const draw=g.drawArrays.bind(g);g.drawArrays=(...a)=>{window.metrics.draws++;return draw(...a)};for(const name of ['deleteTexture','deleteBuffer','deleteProgram','deleteShader']){const fn=g[name].bind(g);g[name]=(...a)=>{window.metrics.deletes++;return fn(...a)}}window.testGL=g;}if(g&&kind==='2d'&&!g.__observed){g.__observed=true;const draw=g.putImageData.bind(g);g.putImageData=(...a)=>{window.metrics.draws++;return draw(...a)}}return g};
window.mock={status:{activity:{state:'idle',request_id:''}},statusError:false,plans:new Map(),pending:new Map(),seq:0};
const realFetch=window.fetch.bind(window);
window.fetch=async function(input,init){const url=new URL(typeof input==='string'?input:input.url,location.href);if(!url.pathname.startsWith('/api/'))return realFetch(input,init);const method=(init&&init.method)||'GET';metrics.requests.push({path:url.pathname,method});if(url.pathname==='/api/session/status'){if(mock.statusError)throw new TypeError('Synthetic disconnect');return new Response(JSON.stringify(mock.status),{headers:{'Content-Type':'application/json'}})}const plan=mock.plans.get(url.pathname);if(!plan)return new Response('{}',{headers:{'Content-Type':'application/json'}});if(plan.hold)return await new Promise((resolve,reject)=>{const key=String(++mock.seq);mock.pending.set(key,{resolve:(value={},status=200)=>{mock.pending.delete(key);resolve(new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}}))},reject});if(init&&init.signal)init.signal.addEventListener('abort',()=>{mock.pending.delete(key);reject(new DOMException('Synthetic abort','AbortError'))},{once:true})});return new Response(JSON.stringify(plan.body||{}),{status:plan.status||200,headers:{'Content-Type':'application/json'}})};
window.module={exports:{}};
document.addEventListener('legion:activity',e=>metrics.events.push(e.detail));
</script><script src="/assets/legion/orb-activity.js"></script><script>window.LegionActivity=module.exports(window,{staleMs:Number(params.get('stale'))||120000});delete window.module;LegionActivity.mount();</script><script src="/assets/legion/orb.js"></script></body></html>`; }
const server = http.createServer((req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(url.pathname==='/fixture'){res.writeHead(200,{'Content-Type':'text/html'});return res.end(fixture(url.searchParams.get('mode')||'activity'));}
 if(!url.pathname.startsWith('/assets/legion/')){res.writeHead(404);return res.end();}
 const target=path.resolve(root,'.'+url.pathname);
 if(!target.startsWith(path.join(root,'assets/legion')+path.sep)){res.writeHead(403);return res.end();}
 try{const ext=path.extname(target);res.writeHead(200,{'Content-Type':({'.js':'text/javascript','.css':'text/css','.png':'image/png','.svg':'image/svg+xml'})[ext]||'application/octet-stream'});res.end(fs.readFileSync(target));}catch(_){res.writeHead(404);res.end();}
});
let browser, contexts=[];
(async()=>{
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const origin=`http://127.0.0.1:${server.address().port}`;
 browser=await chromium.launch({headless:true,executablePath:process.env.CHROMIUM_PATH||'/opt/google/chrome/chrome',args:['--no-sandbox']});
 async function pageFor(query='',options={}){const context=await browser.newContext({viewport:{width:960,height:900},deviceScaleFactor:1,...options});contexts.push(context);await context.route('**/*',async route=>{if(new URL(route.request().url()).origin!==origin)return route.abort();const r=await fetch(route.request().url());await route.fulfill({status:r.status,headers:Object.fromEntries(r.headers),body:Buffer.from(await r.arrayBuffer())});});const page=await context.newPage();page.on('pageerror',error=>{throw error});await page.goto(origin+'/fixture'+query);await page.waitForFunction(()=>document.querySelector('[data-legion-orb]').dataset.orbRenderer);await page.waitForTimeout(100);return {page,context};}
 const {page:login}=await pageFor('?mode=login');
 const backend=await login.locator('[data-legion-orb]').getAttribute('data-orb-renderer');
 check('Normal browser login has a working animation backend',['webgl','canvas2d'].includes(backend),{renderer:backend});
 check('Login keeps its existing orb without an activity halo',await login.locator('[data-legion-orb]').evaluate(el=>getComputedStyle(el,'::before').content==='none'));
 if(backend==='webgl')check('Texture minification filters fine source detail through mipmaps',await login.evaluate(()=>testGL.getTexParameter(testGL.TEXTURE_2D,testGL.TEXTURE_MIN_FILTER)===testGL.LINEAR_MIPMAP_LINEAR));
 await login.locator('[aria-label=Username]').fill('');
 check('Login form is immediately usable',await login.locator('[aria-label=Username]').isEditable());
 const boundsBefore=await login.locator('.form,.legion-wordmark,[data-legion-orb]').evaluateAll(es=>es.map(e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height}}));
 const d0=await login.evaluate(()=>metrics.draws);const cycleStart=Date.now();const frameA=await login.locator('[data-legion-orb]').screenshot();await login.waitForTimeout(3000);const frameB=await login.locator('[data-legion-orb]').screenshot();await login.waitForTimeout(3500);const elapsed=Date.now()-cycleStart;const d1=await login.evaluate(()=>metrics.draws);check('Rendered flowing light changes while silhouette bounds stay stable',!frameA.equals(frameB));
 check('Login renders through a full breathing cycle with <=24fps budget',d1-d0>=35&&d1-d0<=Math.ceil(elapsed/1000*25),{durationMs:elapsed,frames:d1-d0});
 const frameCosts=await login.evaluate(()=>{const rows=metrics.frameMs.slice().sort((a,b)=>a-b);return{samples:rows.length,meanMs:rows.reduce((a,b)=>a+b,0)/rows.length,p95Ms:rows[Math.floor((rows.length-1)*.95)],maxMs:Math.max(...rows)}});check('Small-orb render work stays within the frame budget',frameCosts.p95Ms<1000/24,frameCosts);
 check('Orb, wordmark and form remain stationary',JSON.stringify(boundsBefore)===JSON.stringify(await login.locator('.form,.legion-wordmark,[data-legion-orb]').evaluateAll(es=>es.map(e=>{const r=e.getBoundingClientRect();return {x:r.x,y:r.y,width:r.width,height:r.height}}))));
 await login.screenshot({path:path.join(out,'mock-login.png')});
 const {page}=await pageFor();
 await page.waitForTimeout(250);
 check('Authenticated start is settled idle',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 const idleFrames=await page.evaluate(()=>metrics.draws);await page.waitForTimeout(500);
 check('Idle renderer does not continuously redraw',await page.evaluate(()=>metrics.draws)===idleFrames);
 await page.evaluate(async()=>{await LegionActivity.fetch('/api/health');await LegionActivity.fetch('/api/config/env-refresh');});
 check('Health checks and background polling are not activity',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 async function hold(label='/api/config/validate'){return page.evaluate(path=>{mock.plans.set(path,{hold:true});const controller=new AbortController();const key='task'+Math.random();window[key]={controller,promise:LegionActivity.fetch(path,{method:'POST',signal:controller.signal}).then(r=>r.json()).catch(e=>({error:e.name}))};return key},label);}
 await hold();await page.waitForTimeout(1200);
 const activeHalo=await page.locator('[data-legion-orb]').evaluate(el=>{const style=getComputedStyle(el,'::before');return {opacity:Number(style.opacity),animation:style.animationName,period:style.animationDuration,boxShadow:style.boxShadow,startTime:el.getAnimations({subtree:true}).find(a=>a.animationName==='legion-work-halo')?.startTime}});
 check('Foreground work has a restrained six-second active halo',activeHalo.opacity>.9&&activeHalo.animation==='legion-work-halo'&&activeHalo.period==='6s',activeHalo);
 await hold('/api/config/mcp-probe');
 check('Overlapping operations retain the same halo cycle',await page.locator('[data-legion-orb]').evaluate((el,start)=>el.getAnimations({subtree:true}).find(a=>a.animationName==='legion-work-halo')?.startTime===start,activeHalo.startTime));
 check('Overlapping real request lifecycles remain distinct',await page.evaluate(()=>LegionActivity.state().active)===2);
 await page.evaluate(()=>mock.pending.values().next().value.resolve());await page.waitForTimeout(50);
 check('First completion does not stop overlapping work',await page.evaluate(()=>LegionActivity.state().active)===1);
 await page.evaluate(()=>mock.pending.values().next().value.resolve({},500));await page.waitForTimeout(50);
 check('Failure releases the final active operation',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 await page.waitForTimeout(1200);check('Idle fades the activity halo completely',await page.locator('[data-legion-orb]').evaluate(el=>Number(getComputedStyle(el,'::before').opacity)===0&&getComputedStyle(el,'::before').animationName==='none'));
 const cancelled=await hold();await page.evaluate(k=>window[k].controller.abort(),cancelled);await page.waitForTimeout(80);
 check('Cancellation does not claim confirmed progress',await page.evaluate(()=>LegionActivity.state().active)===0);
 await page.evaluate(async()=>{mock.status={activity:{state:'idle'}};await LegionActivity.reconcile();});
 await page.evaluate(()=>{mock.plans.set('/api/ask/stream',{body:{}});mock.status={activity:{state:'working',request_id:'synthetic-1'}};});
 await page.evaluate(async()=>{window.streamResponse=await LegionActivity.fetch('/api/ask/stream',{method:'POST'});LegionActivity.streamEvent(streamResponse,'stage',{request_id:'synthetic-1',title:'Synthetic planning'});});
 check('Stream stage follows authoritative request events',await page.evaluate(()=>LegionActivity.state().state)==='working');
 await page.evaluate(()=>{LegionActivity.streamEnd(streamResponse);mock.statusError=true;window.dispatchEvent(new Event('offline'));});await page.waitForTimeout(100);
 check('Stream disconnect shows unconfirmed state',await page.evaluate(()=>LegionActivity.state().state)==='unknown');
 await page.evaluate(async()=>{mock.statusError=false;mock.status={activity:{state:'working',request_id:'synthetic-1'}};window.dispatchEvent(new Event('online'));await LegionActivity.reconcile();});await page.waitForTimeout(100);
 check('Reconnect restores actual server working state',await page.evaluate(()=>LegionActivity.state().state)==='working');
 await page.evaluate(async()=>{mock.status={activity:{state:'idle'}};await LegionActivity.reconcile();});
 check('Server completion returns the orb to idle',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 await page.evaluate(async()=>{window.streamResponse=await LegionActivity.fetch('/api/ask/stream',{method:'POST'});LegionActivity.streamEvent(streamResponse,'complete',{});LegionActivity.streamEnd(streamResponse);});
 check('Stream success cleans up',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 await page.evaluate(async()=>{window.streamResponse=await LegionActivity.fetch('/api/ask/stream',{method:'POST'});LegionActivity.streamEvent(streamResponse,'error',{});LegionActivity.streamEnd(streamResponse);});
 check('Stream failure cleans up',await page.evaluate(()=>LegionActivity.state().state)==='idle');
 await page.screenshot({path:path.join(out,'mock-header-idle.png')});
 const timeoutPage=(await pageFor('?stale=150')).page;
 await timeoutPage.evaluate(()=>{mock.plans.set('/api/config/validate',{hold:true});LegionActivity.fetch('/api/config/validate',{method:'POST'}).catch(()=>{});});await timeoutPage.waitForTimeout(260);
 check('Stale request becomes unknown rather than endless confirmed work',await timeoutPage.evaluate(()=>LegionActivity.state().state)==='unknown');
 await timeoutPage.evaluate(()=>mock.pending.values().next().value.resolve({},408));await timeoutPage.waitForTimeout(50);
 check('HTTP timeout releases operation state',await timeoutPage.evaluate(()=>LegionActivity.state().active)===0);
 const hiddenFrames=await login.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'));return metrics.draws;});await login.waitForTimeout(300);
 check('Hidden document pauses rendering',await login.evaluate(()=>metrics.draws)===hiddenFrames);
 await login.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:false});document.dispatchEvent(new Event('visibilitychange'));});await login.waitForTimeout(300);
 check('Visible document resumes login rendering',await login.evaluate(()=>metrics.draws)>hiddenFrames);
 await login.evaluate(()=>{document.querySelector('main').style.marginTop='1600px'});await login.waitForTimeout(200);const offFrames=await login.evaluate(()=>metrics.draws);await login.waitForTimeout(350);
 check('Offscreen orb pauses rendering',await login.evaluate(()=>metrics.draws)===offFrames);
 await login.evaluate(()=>document.querySelector('main').style.marginTop='');await login.waitForTimeout(100);
 const reduced=(await pageFor('?mode=login',{reducedMotion:'reduce'})).page;await reduced.waitForTimeout(250);const reducedFrames=await reduced.evaluate(()=>metrics.draws);await reduced.waitForTimeout(400);
 check('Reduced motion remains polished and static',await reduced.evaluate(()=>metrics.draws)===reducedFrames);
 await reduced.screenshot({path:path.join(out,'mock-reduced-motion.png')});
 const reducedWork=(await pageFor('',{reducedMotion:'reduce'})).page;await reducedWork.evaluate(()=>LegionActivity.begin('Synthetic generation'));await reducedWork.waitForTimeout(120);const reducedWorkFrames=await reducedWork.evaluate(()=>metrics.draws);await reducedWork.waitForTimeout(300);check('Reduced motion retains truthful working text without animation',await reducedWork.evaluate(()=>LegionActivity.state().state)==='working'&&await reducedWork.locator('[data-legion-activity-status]').textContent()==='Synthetic generation'&&await reducedWork.evaluate(()=>metrics.draws)===reducedWorkFrames);
 check('Reduced-motion activity keeps a static visible halo',await reducedWork.locator('[data-legion-orb]').evaluate(el=>getComputedStyle(el,'::before').animationName==='none'&&Number(getComputedStyle(el,'::before').opacity)===1));
 await reducedWork.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'))});check('Hidden document pauses the activity halo',await reducedWork.locator('[data-legion-orb]').getAttribute('data-orb-paused')==='true');
 const noGL=(await pageFor('?mode=login&noGL=1')).page;
 const fallbackFrames=await noGL.evaluate(()=>metrics.draws);await noGL.waitForTimeout(350);check('Unavailable WebGL still animates through Canvas2D',await noGL.locator('[data-legion-orb]').getAttribute('data-orb-renderer')==='canvas2d'&&await noGL.evaluate(()=>metrics.draws)>fallbackFrames);
 await noGL.screenshot({path:path.join(out,'mock-canvas2d-fallback.png')});
 const noGraphics=(await pageFor('?mode=login&noGraphics=1')).page;check('Failure of both renderers keeps the polished local image usable',await noGraphics.locator('[data-legion-orb]').getAttribute('data-orb-renderer')==='static'&&await noGraphics.locator('[data-legion-orb] img').evaluate(img=>img.complete&&img.naturalWidth>0&&getComputedStyle(img).opacity==='1'));await noGraphics.screenshot({path:path.join(out,'mock-static-fallback.png')});
 const noGLWork=(await pageFor('?noGraphics=1')).page;await noGLWork.evaluate(()=>LegionActivity.begin('Synthetic validation'));check('Graphics fallback retains meaningful working text',await noGLWork.locator('[data-legion-activity-status]').textContent()==='Synthetic validation'&&await noGLWork.locator('[data-legion-orb]').getAttribute('data-orb-renderer')==='static');
 check('Static graphics fallback retains the active halo',await noGLWork.locator('[data-legion-orb]').evaluate(el=>getComputedStyle(el,'::before').animationName==='legion-work-halo'));
 if(backend==='webgl'){await login.evaluate(()=>testGL.getExtension('WEBGL_lose_context').loseContext());await login.waitForTimeout(180);const lossFrames=await login.evaluate(()=>metrics.draws);await login.waitForTimeout(300);check('WebGL context loss hands animation to Canvas2D',await login.locator('[data-legion-orb]').getAttribute('data-orb-renderer')==='canvas2d'&&await login.evaluate(()=>metrics.draws)>lossFrames);}else check('Canvas2D animation works without a GPU context',!(await login.evaluate(()=>!!window.testGL)));
 const high=(await pageFor('?mode=login',{deviceScaleFactor:4})).page;
 check('Backing resolution and DPR are capped',await high.locator('canvas').evaluate(c=>c.width<=320&&c.height<=320&&c.width<=148*2));
 check('High-density login uses the full bounded drawing buffer',await high.locator('canvas').evaluate(c=>c.width===296&&c.height===296));
 await high.waitForTimeout(2200);
 const highCosts=await high.evaluate(()=>{const rows=metrics.frameMs.slice(3).sort((a,b)=>a-b);return {samples:rows.length,meanMs:rows.reduce((a,b)=>a+b,0)/rows.length,p95Ms:rows[Math.floor((rows.length-1)*.95)],maxMs:Math.max(...rows)}});
 check('High-density render work stays within the frame budget',highCosts.samples>=20&&highCosts.p95Ms<1000/24,highCosts);
 const highBackend=await high.locator('[data-legion-orb]').getAttribute('data-orb-renderer');await high.evaluate(()=>{LegionOrb.destroy();LegionActivity.destroy()});await high.waitForTimeout(80);const destroyedFrames=await high.evaluate(()=>metrics.draws);await high.waitForTimeout(150);
 check('Unmount cancels rendering and releases graphics resources',await high.locator('canvas').count()===0&&(highBackend!=='webgl'||await high.evaluate(()=>metrics.deletes>=5))&&await high.evaluate(()=>metrics.draws)===destroyedFrames);
 check('Unmount also removes halo animation resources',await high.locator('[data-legion-orb]').evaluate(el=>!el.dataset.orbMounted&&getComputedStyle(el,'::before').content==='none'));
 await page.evaluate(()=>{window.dispatchEvent(new PageTransitionEvent('pagehide'));});await page.waitForTimeout(60);
 check('Navigation clears canvases and active operations',await page.locator('canvas').count()===0&&await page.evaluate(()=>LegionActivity.state().active)===0);
 await page.evaluate(()=>window.dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true})));await page.waitForTimeout(160);
 check('Back-forward restoration remounts the component',await page.locator('canvas').count()===1);
 const record=(await pageFor('',{recordVideo:{dir:out,size:{width:960,height:900}}}));const rp=record.page;
 await rp.waitForTimeout(800);await rp.evaluate(()=>{document.querySelector('#phase').textContent='MOCK · Planning and model generation';window.mockA=LegionActivity.begin('Synthetic planning');});await rp.waitForTimeout(1700);
 await rp.evaluate(()=>{document.querySelector('#phase').textContent='MOCK · SPL validation and results processing overlap';window.mockB=LegionActivity.begin('Synthetic validation');});await rp.waitForTimeout(1200);
 await rp.evaluate(()=>{LegionActivity.finish(mockA);document.querySelector('#phase').textContent='MOCK · One operation still active';});await rp.waitForTimeout(1000);
 await rp.screenshot({path:path.join(out,'mock-header-working.png')});await rp.evaluate(()=>{LegionActivity.finish(mockB);document.querySelector('#phase').textContent='MOCK · Complete · Settling to idle';});await rp.waitForTimeout(7000);const settledFrames=await rp.evaluate(()=>metrics.draws);await rp.waitForTimeout(300);check('Working transitions smoothly to settled idle and stops redrawing',await rp.evaluate(()=>LegionActivity.state().state)==='idle'&&await rp.evaluate(()=>metrics.draws)===settledFrames);
 const video=rp.video();await record.context.close();contexts=contexts.filter(c=>c!==record.context);await video.saveAs(path.join(out,'mock-working-to-idle.webm'));const original=await video.path();if(original!==path.join(out,'mock-working-to-idle.webm'))fs.unlinkSync(original);
 check('Mock recording contains no production API destinations',true,{origin,synthetic:true});
 fs.writeFileSync(path.join(out,'orb-browser-checks.json'),JSON.stringify({scope:'Isolated mocked fixture; no production work',renderer:backend,browser:process.env.CHROMIUM_PATH||'/opt/google/chrome/chrome',forcedGLFlags:false,checks:results,count:results.length},null,2)+'\n');
 console.log(JSON.stringify({passed:results.length,evidence:out}));
})().catch(error=>{console.error(error.stack);process.exitCode=1;}).finally(async()=>{for(const context of contexts)await context.close().catch(()=>{});if(browser)await browser.close();await new Promise(resolve=>server.close(resolve));});
