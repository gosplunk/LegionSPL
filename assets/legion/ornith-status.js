/* One read-only status interpretation for the Ornith page, drawer and rail. */
(function(root){'use strict';
const active=new Set(['starting','launching','loading','running','saving','stopping']);
const terminals=new Set(['completed','failed','stopped','paused','cancelled']);
function age(at,now){if(!Number.isFinite(at))return 'time not recorded';let n=Math.max(0,Math.floor(now-at));return n<60?n+'s ago':n<3600?Math.floor(n/60)+'m ago':Math.floor(n/3600)+'h ago';}
function reason(code){return ({OTHER_GPU_WORKLOAD_PRESENT:'Another GPU workload is present. Wait until the GPU is available.',OTHER_COMPUTE_PROCESS_PRESENT:'Another GPU process needs review. Keep other applications intact.',INSUFFICIENT_GPU_HEADROOM:'Not enough free GPU memory. At least 19 GiB is required.',INSUFFICIENT_DISK_SPACE:'Not enough free local storage.',JUPITER_AGENT_OFFLINE:'Jupiter is not reporting. Restore its existing worker connection.',ORNITH_TRIAL_HOOK_NOT_INSTALLED:'The installed trial adapter is not currently verified.',OWNED_PROCESS_EXIT_UNCONFIRMED_DO_NOT_RELAUNCH:'The trainer exit is unconfirmed. Inspect the existing attempt before continuing.'})[code]||String(code||'The existing attempt needs inspection.').replaceAll('_',' ').toLowerCase();}
function interpret(t,connection={},now=Date.now()/1000){
 t=t||{};let r=t.raw||{},phase=t.status||'review',native=(r.state||'').toLowerCase(),metrics=r.metrics_history||[],events=r.events||[];
 let progress=metrics.reduce((at,m)=>Math.max(at,m.at||0),0)||null,step=Math.max(Number.isFinite(r.step)?r.step:0,...metrics.map(m=>Number.isFinite(m.step)?m.step:0));
 let lastEvent=events.reduce((at,e)=>Math.max(at,e.at||0),0)||null,lastAt=lastEvent||progress||t.preparation?.updated_at||t.launch?.updated_at||null;
 let browser=connection.connected===true&&Number.isFinite(connection.lastRead)&&now-connection.lastRead/1000<=35,worker=t.connected===true&&Number.isFinite(t.observed_at)&&now-t.observed_at<=35;
 let complete=native==='completed'&&r.owned_process_alive===false||r.result?.trial_complete===true;
 let ended=complete||terminals.has(native)&&r.owned_process_alive===false;
 let live=browser&&worker&&r.owned_process_alive===true;
 let out={state:phase,title:'Review trial',detail:'Prepare the admitted files; training will not start.',action:'prepare',actionLabel:'Prepare training trial',enabled:browser&&worker&&!!t.can_prepare,completed:step,elapsed:Number.isFinite(r.elapsed_seconds)?r.elapsed_seconds:null,lastProgressAt:progress,lastConfirmedAt:lastAt,confirmedAlive:false,workerKnown:browser&&worker,terminal:ended};
 if(complete)return {...out,state:'completed',title:'Training complete',detail:'Four-update trial ended. Answer quality has not been evaluated.',action:'compare',actionLabel:'Compare answers',enabled:true};
 if(ended){let title=native==='paused'?'Paused':native==='stopped'?'Stopped':native==='cancelled'?'Cancelled':'Blocked';return {...out,state:native,title,detail:native==='failed'?reason(r.code):'Checkpoint and process exit are retained.',action:native==='paused'&&browser&&worker?'resume':'details',actionLabel:native==='paused'&&browser&&worker?'Resume remaining updates':'Inspect attempt',enabled:native==='paused'?browser&&worker&&!(t.availability_blockers||[]).length:true};}
 if(!browser||!worker||phase==='unknown'||native==='unknown'||active.has(native)&&!live){let last=native==='prepared'?'Ready to train':native==='running'?'Training':native==='starting'?'Loading model':phase==='preparing'?'Preparing files':native||phase;return {...out,state:'unknown',title:'Connection lost',detail:'Current status unknown. Last confirmed: '+last+' · '+age(t.observed_at||lastAt,now)+'.',action:connection.authRequired?'signin':'reconnect',actionLabel:connection.authRequired?'Sign in':'Check connection',enabled:true};}
 if(phase==='preparing')return {...out,state:'preparing',title:'Preparing files',detail:'Training has not started.',action:'watch',actionLabel:'View activity',enabled:true};
 if(phase==='checking')return {...out,state:'checking',title:'Checking launch',detail:'Waiting for the existing request; training is not confirmed.',action:'watch',actionLabel:'View activity',enabled:true};
 if(live&&terminals.has(native))return {...out,state:'saving',title:'Finishing trial',detail:'Final state recorded; waiting for confirmed process exit.',action:'watch',actionLabel:'View activity',enabled:true,confirmedAlive:true};
 if(live&&active.has(native)){
  // This recipe saves after every update. A metric committed beyond status.step
  // proves the update finished but its checkpoint boundary has not committed yet.
  let saving=native==='saving'||native==='running'&&step>(r.step??0);
  let loading=['starting','launching','loading'].includes(native),running=!loading&&!saving&&r.training_started===true;
  if(!loading&&!saving&&!running)return {...out,state:'unknown',title:'Connection lost',detail:'Process observed; training phase is unconfirmed.',action:'watch',actionLabel:'Inspect activity',enabled:true};
  return {...out,state:saving?'saving':loading?'loading':'running',title:saving?'Saving checkpoint':loading?'Loading model':'Training',detail:saving?'Update '+step+' finished; waiting for its complete checkpoint.':loading?(step?'Restoring checkpoint; no new update confirmed.':'Training updates have not started.'):'Update '+Math.min(step+1,4)+' of 4.',action:'watch',actionLabel:'View activity',enabled:true,confirmedAlive:true};
 }
 let blocks=[...(t.blockers||[]),...(phase==='prepared'?t.availability_blockers||[]:[])];
 if(blocks.length||phase==='blocked')return {...out,state:'blocked',title:'Blocked',detail:reason(blocks[0]||r.code),action:'reconnect',actionLabel:'Check readiness',enabled:true};
 if(phase==='prepared')return {...out,state:'prepared',title:'Ready to train',detail:'Files are prepared. Training has not started.',action:'start',actionLabel:'Start training',enabled:!!t.can_start};
 return out;
}
const api={interpret,age};if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.LegionOrnithStatus=api;
})(typeof window!=='undefined'?window:globalThis);
