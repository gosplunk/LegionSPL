/* Compare normal orb pixels and clocks against an explicit pre-change source.
 * Frames and networking are isolated; WebGL uses software SwiftShader here.
 * --before /path/to/orb.js [--out /path/to/report.json] [--compare-nav-hover]
 */
'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {chromium}=require(process.env.PLAYWRIGHT_MODULE||'playwright');
const args=process.argv.slice(2),arg=name=>{const i=args.indexOf(name);return i<0?null:args[i+1];};
const repo=path.resolve(__dirname,'../..'),baseline=arg('--before');
if(!baseline)throw new Error('Provide --before with the approved pre-change orb.js source.');
const source={before:fs.readFileSync(baseline),after:fs.readFileSync(path.join(repo,'assets/legion/orb.js'))};
const results=[],errors=[];let browser;
function check(name,pass,detail){results.push({name,pass,...(detail?{detail}:{})});}
function html(mode,variant){
 const orb=`<span data-legion-orb data-orb-mode="${mode}" class="legion-orb"><img src="/texture.png"></span>`;
 const control=mode==='login'?`<div class="login-shell"><div class="login-wordmark"><div class="login-orb-control" role="group" tabindex="0" aria-label="Legion constellation">${orb}</div></div></div>`:`<div class="sidebar-rail"><button class="rail-logo">${orb}</button></div>`;
 return `<!doctype html><style>body{background:#141d27}.legion-orb{position:relative;display:block;width:${mode==='login'?148:48}px;height:${mode==='login'?148:48}px}.legion-orb>img,.legion-orb>canvas,.legion-orb-constellation{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}.legion-orb-canvas{z-index:1}.legion-orb-constellation{z-index:2;opacity:0}.rail-logo{display:block;width:56px;height:60px}.login-orb-control{display:inline-flex;position:relative;width:148px;height:148px;padding:0;border:0}</style>${control}<script src="/${variant}.js"></script>`;
}
async function make(variant,mode,renderer,dpr){
 const c=await browser.newContext({viewport:{width:400,height:400},deviceScaleFactor:dpr});const p=await c.newPage();p.on('pageerror',e=>errors.push(e.message));
 await c.addInitScript(({renderer})=>{let serial=0;const frames=new Map();window.requestAnimationFrame=f=>{const id=++serial;frames.set(id,f);return id};window.cancelAnimationFrame=id=>frames.delete(id);window.ResizeObserver=class{observe(){}disconnect(){}};window.IntersectionObserver=class{observe(){}disconnect(){}};window.__tick=now=>{const row=[...frames];frames.clear();for(const [,f]of row)f(now);};if(renderer==='canvas2d'){const original=HTMLCanvasElement.prototype.getContext;HTMLCanvasElement.prototype.getContext=function(kind,...args){return kind==='webgl'?null:original.call(this,kind,...args);};}}, {renderer});
 await c.route('**/*',r=>{const u=new URL(r.request().url());if(r.request().method()!=='GET')throw new Error('No writes allowed');if(u.pathname==='/texture.png')return r.fulfill({contentType:'image/png',body:fs.readFileSync(path.join(repo,'assets/legion/orb-texture.png'))});if(u.pathname.endsWith('.js'))return r.fulfill({contentType:'text/javascript',body:source[variant]});return r.fulfill({contentType:'text/html',body:html(mode,variant)});});
 await p.goto('http://normal-preservation.invalid/');await p.waitForFunction(()=>['webgl','canvas2d'].includes(document.querySelector('[data-legion-orb]').dataset.orbRenderer));
 return{c,p};
}
async function tick(s,now){return s.p.evaluate(now=>{window.__tick(now);const el=document.querySelector('[data-legion-orb]'),canvas=el.querySelector('.legion-orb-canvas'),layer=el.querySelector('[data-orb-layer="constellation"]'),state=window.LegionOrb.inspect(el);return{pixels:canvas.toDataURL(),layerPixels:layer instanceof HTMLCanvasElement?layer.toDataURL():null,phase:state.phase,clock:state.clock,energy:state.energy,frames:state.frames,renderer:state.renderer,reveal:state.constellation?.reveal,constellation:state.constellation};},now);}
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
(async()=>{
 browser=await chromium.launch({headless:true,executablePath:process.env.LEGION_BROWSER||'/opt/google/chrome/chrome',args:['--no-sandbox','--use-angle=swiftshader','--enable-unsafe-swiftshader']});
 for(const renderer of ['canvas2d','webgl'])for(const dpr of [1,2])for(const mode of ['activity','login']){
  const a=await make('before',mode,renderer,dpr),b=await make('after',mode,renderer,dpr);let left=await tick(a,100),right=await tick(b,100);
  check(`${renderer} DPR${dpr} ${mode}: requested renderer exercised`,left.renderer===renderer&&right.renderer===renderer,{before:left.renderer,after:right.renderer});
  check(`${renderer} DPR${dpr} ${mode}: initial normal pixels exact`,left.pixels===right.pixels,{before:sha(left.pixels),after:sha(right.pixels),backend:right.renderer});
  if(mode==='activity'){await a.p.evaluate(()=>LegionOrb.setState('working'));await b.p.evaluate(()=>LegionOrb.setState('working'));}
  for(let i=1;i<=30;i++){left=await tick(a,100+i*50);right=await tick(b,100+i*50);}
  check(`${renderer} DPR${dpr} ${mode}: normal motion pixels and timing exact`,left.pixels===right.pixels&&left.phase===right.phase&&left.clock===right.clock&&left.energy===right.energy,{before:sha(left.pixels),after:sha(right.pixels),phase:right.phase,clock:right.clock,energy:right.energy});
  await a.c.close();await b.c.close();
 }
 for(const renderer of ['canvas2d','webgl']){
  const s=await make('after','activity',renderer,1),normal=await tick(s,100);await s.p.locator('.rail-logo').dispatchEvent('pointerenter',{pointerType:'mouse'});await s.p.waitForTimeout(220);let shown;
  for(let i=1;i<=24;i++)shown=await tick(s,100+i*50);
  check(`${renderer}: hover redraws composition without advancing idle activity timing`,shown.pixels!==normal.pixels&&shown.reveal===1&&shown.clock===normal.clock&&shown.phase===normal.phase&&shown.energy===0);
  // Read WebGL in the frame that finishes the dissolve: its non-preserved
  // drawing buffer can be cleared after compositing once the idle loop stops.
  await s.p.locator('.rail-logo').dispatchEvent('pointerleave',{pointerType:'mouse'});let restored;for(let i=25;i<=44;i++){restored=await tick(s,100+i*50);if(restored.reveal===0)break;}
  check(`${renderer}: hover exit restores exact normal pixels`,restored.reveal===0&&restored.pixels===normal.pixels&&restored.clock===normal.clock,{before:sha(normal.pixels),after:sha(restored.pixels)});await s.c.close();
 }
 if(args.includes('--compare-nav-hover'))for(const renderer of ['canvas2d','webgl'])for(const dpr of [1,2])for(const busy of [false,true]){
  const a=await make('before','activity',renderer,dpr),b=await make('after','activity',renderer,dpr);await tick(a,100);await tick(b,100);
  if(busy){await a.p.evaluate(()=>LegionOrb.setState('working'));await b.p.evaluate(()=>LegionOrb.setState('working'));}
  await Promise.all([a.p.locator('.rail-logo').dispatchEvent('pointerenter',{pointerType:'mouse'}),b.p.locator('.rail-logo').dispatchEvent('pointerenter',{pointerType:'mouse'})]);await a.p.waitForTimeout(220);
  const label=`${renderer} DPR${dpr} authenticated ${busy?'working':'idle'} hover`;
  const compare=(stage,left,right)=>{
   const animation=v=>({phase:v.phase,clock:v.clock,energy:v.energy,frames:v.frames,constellation:Object.fromEntries(['intent','reveal','clock','frames','nodes','connections','pulses','parallax','timerPending','renderer','backingSize'].map(k=>[k,v.constellation?.[k]]))});
   check(`${label}: ${stage} core, constellation pixels and timing exact`,left.renderer===renderer&&right.renderer===renderer&&left.pixels===right.pixels&&left.layerPixels===right.layerPixels&&JSON.stringify(animation(left))===JSON.stringify(animation(right)),{coreBefore:sha(left.pixels),coreAfter:sha(right.pixels),layerBefore:sha(left.layerPixels||''),layerAfter:sha(right.layerPixels||''),reveal:right.reveal});
  };
  let left,right;for(let i=1;i<=20;i++){left=await tick(a,100+i*50);right=await tick(b,100+i*50);}compare('full reveal',left,right);
  for(let i=21;i<=120;i++){left=await tick(a,100+i*50);right=await tick(b,100+i*50);}compare('five-second independent flow',left,right);
  await Promise.all([a.p.locator('.rail-logo').dispatchEvent('pointerleave',{pointerType:'mouse'}),b.p.locator('.rail-logo').dispatchEvent('pointerleave',{pointerType:'mouse'})]);
  for(let i=121;i<=140;i++){left=await tick(a,100+i*50);right=await tick(b,100+i*50);if(left.reveal===0&&right.reveal===0)break;}compare('dissolve completion',left,right);await a.c.close();await b.c.close();
 }
 check('no JavaScript errors',errors.length===0,errors);
 const report={scope:'Isolated virtual-frame source comparison. Login uses the real login-orb-control mount. Optional paired authenticated hover comparison covers core and constellation layers, independent flow and dissolve. No external network, activity requests, or production. Software WebGL only.',browser:{executable:process.env.LEGION_BROWSER||'/opt/google/chrome/chrome',version:await browser.version(),softwareGLFlags:['--use-angle=swiftshader','--enable-unsafe-swiftshader']},beforeSourceSHA256:sha(source.before),afterSourceSHA256:sha(source.after),textureSHA256:sha(fs.readFileSync(path.join(repo,'assets/legion/orb-texture.png'))),checks:results,passed:results.filter(r=>r.pass).length,failed:results.filter(r=>!r.pass).length};
 if(arg('--out'))fs.writeFileSync(arg('--out'),JSON.stringify(report,null,2)+'\n');
 console.log(JSON.stringify({passed:report.passed,failed:report.failed,failedChecks:results.filter(r=>!r.pass)}));if(report.failed)process.exitCode=1;
})().catch(e=>{console.error(e.stack);process.exitCode=1;}).finally(async()=>{if(browser)await browser.close();});
