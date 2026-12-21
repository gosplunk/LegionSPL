#!/usr/bin/env node
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const baseUrl = process.env.AGTSMITH_UI_BASE_URL || 'http://127.0.0.1:8787';
const user = process.env.AGTSMITH_UI_USER || '';
const password = process.env.AGTSMITH_UI_PASS || '';
const token = process.env.AGTSMITH_NODE_E2E_TOKEN || 'inference-node-e2e-token-2026-secure';
const outputDir = path.resolve('output/playwright/inference-nodes-20260818');
fs.mkdirSync(outputDir, { recursive: true });
if (!user || !password) throw new Error('AGTSMITH_UI_USER and AGTSMITH_UI_PASS are required');

const definitions = [
  {id:'windows-gpu',name:'Windows GPU',port:19510,os:'windows',host:'DESKTOP-AI',cpu:17.2,gpus:[{provider:'nvidia',index:0,name:'NVIDIA GeForce RTX 4070',utilization_pct:68,memory_utilization_pct:73,vram_used_mib:8450,vram_total_mib:12288,temperature_c:64,power_draw_w:151}],models:['Foundation-Sec-8B','granite4:3b']},
  {id:'linux-gpu',name:'Linux GPU',port:19511,os:'linux',host:'ollama-linux',cpu:24.8,gpus:[{provider:'nvidia',index:0,name:'NVIDIA RTX A4000',utilization_pct:41,memory_utilization_pct:54,vram_used_mib:7812,vram_total_mib:16384,temperature_c:57,power_draw_w:112},{provider:'nvidia',index:1,name:'NVIDIA Tesla T4',utilization_pct:8,memory_utilization_pct:11,vram_used_mib:2048,vram_total_mib:15360,temperature_c:46,power_draw_w:null}],models:['qwen3:14b']},
  {id:'linux-cpu',name:'Linux CPU',port:19512,os:'linux',host:'cpu-worker',cpu:23.1,gpus:[],models:['granite4:3b']},
];

function snapshot(def){return {schema_version:1,telemetry_version:'1.0.0-e2e',node:{id:def.id,display_name:def.name,hostname:def.host,os:def.os,os_release:'e2e',architecture:'amd64'},ollama:{reachable:true,version:'0.11.4',models_installed:16,installed_models:[],models_loaded:def.models.map((name,i)=>({name,size_bytes:4_000_000_000,size_vram_bytes:def.gpus.length&&i===0?3_200_000_000:0,expires_at:new Date(Date.now()+300000).toISOString()})),detail:'ok'},compute:{cpu:{available:true,provider:def.os==='windows'?'windows_get_system_times':'linux_proc_stat',utilization_pct:def.cpu,logical_cores:16,reason:''},accelerators_available:def.gpus.length>0,accelerator_provider:def.gpus.length?'nvidia':'none',accelerator_reason:def.gpus.length?'':'nvidia_smi_not_found',accelerators:def.gpus},logs:{available:true,provider:def.os==='windows'?'windows_file':'systemd',detail:'ollama'},timestamp:new Date().toISOString()}}
function startServer(def){return new Promise((resolve)=>{const server=http.createServer((req,res)=>{if(req.headers.authorization!==`Bearer ${token}`&&req.url?.startsWith('/v1/')){res.writeHead(401,{'content-type':'application/json'});res.end('{"error":"unauthorized"}');return}if(req.url==='/api/version'){res.writeHead(200,{'content-type':'application/json'});res.end('{"version":"0.11.4"}');return}if(req.url==='/api/tags'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({models:Array.from({length:16},(_,i)=>({name:`model-${i}`}))}));return}if(req.url==='/api/ps'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({models:def.models.map((name,i)=>({name,size:4_000_000_000,size_vram:def.gpus.length&&i===0?3_200_000_000:0,expires_at:new Date(Date.now()+300000).toISOString()}))}));return}if(req.url==='/v1/health'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({node_id:def.id,status:'online',timestamp:new Date().toISOString(),ollama_reachable:true,telemetry_version:'1.0.0-e2e'}));return}if(req.url==='/v1/snapshot'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(snapshot(def)));return}if(req.url?.startsWith('/v1/logs/stream')){res.writeHead(200,{'content-type':'text/event-stream','cache-control':'no-cache','connection':'keep-alive'});res.write(`event: status\ndata: {"state":"connected","detail":"simulated_${def.os}"}\n\n`);res.write(`event: log\ndata: ${JSON.stringify({line:`Ollama ready on ${def.name}`,level:'info',ts:new Date().toISOString()})}\n\n`);const heartbeat=setInterval(()=>res.write(': heartbeat\n\n'),1000);req.on('close',()=>clearInterval(heartbeat));return}res.writeHead(404);res.end()});server.listen(def.port,'0.0.0.0',()=>resolve(server))})}

const servers=[];let browser;let initialLegacy=false;const consoleErrors=[];const checks=[];
try{
  for(const def of definitions) servers.push(await startServer(def));
  browser=await chromium.launch({headless:true,args:['--no-sandbox']});
  const context=await browser.newContext({viewport:{width:1920,height:1080}});const page=await context.newPage();
  page.on('console',(msg)=>{if(msg.type()==='error')consoleErrors.push(msg.text())});page.on('pageerror',(err)=>consoleErrors.push(String(err)));
  await page.goto(`${baseUrl}/login`,{waitUntil:'domcontentloaded'});await page.locator('input[name="username"], #username').first().fill(user);await page.locator('input[name="password"], #password').first().fill(password);await page.locator('button[type="submit"], input[type="submit"]').first().click();await page.waitForLoadState('networkidle');
  const config=await page.evaluate(async()=>await (await fetch('/api/config/runtime')).json());initialLegacy=Array.isArray(config.inference_nodes)&&config.inference_nodes.length===1&&config.inference_nodes[0].legacy===true;if(!initialLegacy)throw new Error('Refusing to replace a non-legacy inference-node registry during E2E');
  const nodes=definitions.map((def)=>({id:def.id,display_name:def.name,enabled:true,ollama:{url:`http://127.0.0.1:${def.port}`},telemetry:{url:`http://127.0.0.1:${def.port}`,token,verify_tls:true},labels:[def.os,def.gpus.length?'nvidia':'cpu-only']}));nodes.push({id:'offline-node',display_name:'Powered-off Node',enabled:true,ollama:{url:'http://127.0.0.1:19519'},telemetry:{url:'http://127.0.0.1:19519',token,verify_tls:true},labels:['linux','offline']});
  const saved=await page.evaluate(async(nodes)=>{const r=await fetch('/api/config/inference-nodes',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({nodes})});return {ok:r.ok,body:await r.json()}},nodes);if(!saved.ok)throw new Error(JSON.stringify(saved.body));
  await page.goto(`${baseUrl}/admin/ollama-ops`,{waitUntil:'domcontentloaded'});await page.waitForSelector('.infops-node[data-node-id="windows-gpu"]',{timeout:25000});await page.waitForTimeout(3000);
  const overflow1920=await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth);if(overflow1920)throw new Error('horizontal overflow at 1920');checks.push('no_overflow_1920');
  await page.locator('.infops-node[data-node-id="windows-gpu"]').click();await page.waitForTimeout(500);await page.screenshot({path:path.join(outputDir,'multi-node-windows-gpu-1920x1080.png'),fullPage:true});checks.push('windows_gpu_detail');
  await page.locator('.infops-node[data-node-id="linux-gpu"]').click();await page.waitForTimeout(500);if(await page.locator('#infops-accelerators .infops-item').count()!==2)throw new Error('multi-GPU rows missing');await page.screenshot({path:path.join(outputDir,'linux-multi-gpu-1920x1080.png'),fullPage:true});checks.push('multi_gpu_detail');
  await page.setViewportSize({width:1440,height:900});await page.locator('.infops-node[data-node-id="linux-cpu"]').click();await page.waitForTimeout(500);const overflow1440=await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth);if(overflow1440)throw new Error('horizontal overflow at 1440');await page.screenshot({path:path.join(outputDir,'cpu-only-1440x900.png'),fullPage:true});checks.push('cpu_only_1440');
  await page.goto(`${baseUrl}/investigation`,{waitUntil:'domcontentloaded'});await page.locator('#runtime-rail-toggle').click();await page.waitForTimeout(2500);await page.screenshot({path:path.join(outputDir,'runtime-rail-inference-node-1440x900.png'),fullPage:true});checks.push('runtime_rail');
  if(consoleErrors.length)throw new Error(`console errors: ${consoleErrors.join(' | ')}`);checks.push('no_console_errors');
  fs.writeFileSync(path.join(outputDir,'verification.json'),JSON.stringify({checks,console_errors:consoleErrors,viewports:['1920x1080','1440x900'],nodes:nodes.map((n)=>n.id)},null,2));
} finally {
  if(browser&&initialLegacy){try{const context=browser.contexts()[0];const pages=context?.pages()||[];const page=pages[0];if(page)await page.evaluate(async()=>{await fetch('/api/config/inference-nodes',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({nodes:[]})})})}catch(error){console.error(`registry restore failed: ${error}`)}}
  if(browser)await browser.close();for(const server of servers){server.closeAllConnections?.();await new Promise((resolve)=>server.close(resolve))}
}
console.log(JSON.stringify({status:'ok',checks,output_dir:outputDir}));
