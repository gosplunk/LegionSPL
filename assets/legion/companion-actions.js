/* Small explicit handoff alongside existing case actions. Opening never executes. */
(() => {
  'use strict';
  let base='', subscribed=false;
  function sync(){const entry=window.LegionInvestigationTrail?.selectedEntry(), host=document.querySelector('#gw-case-memory .gw-actions');if(!host||!entry?.caseId)return;let link=host.querySelector('[data-companion-save]');if(!link){link=document.createElement('a');link.className='gw-link';link.dataset.companionSave='true';link.textContent='Save to Splunk';host.append(link);}const href=base+'/companion/publish?case_id='+encodeURIComponent(entry.caseId);if(link.href!==href)link.href=href;}
  fetch('/companion/link',{credentials:'same-origin'}).then(r=>r.ok?r.json():null).then(result=>{if(!result?.enabled)return;base=result.origin;const observer=new MutationObserver(sync);const host=document.getElementById('gw-case-memory');if(host)observer.observe(host,{childList:true,subtree:true});if(window.LegionInvestigationTrail){window.LegionInvestigationTrail.subscribe(sync);subscribed=true;}sync();}).catch(()=>{});
})();
