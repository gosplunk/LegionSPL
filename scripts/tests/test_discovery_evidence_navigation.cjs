'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const source=fs.readFileSync('scripts/web_ui_server.py','utf8');
const start=source.indexOf('    function trailOpenEvidence(reference) {'),end=source.indexOf('\n    function renderTrailResult',start);
assert(start>=0&&end>start);
function controller(hidden){
 const events=[],details={hidden,open:false,scrollIntoView:()=>events.push('scroll-discovery')};
 const context={trailSetTab:value=>events.push('tab:'+value),$:id=>{assert.equal(id,'trail-discovery-details');return details;},trailStatus:value=>events.push('status:'+value)};
 vm.createContext(context);vm.runInContext(source.slice(start,end),context);
 return {events,details,open:context.trailOpenEvidence};
}
test('general evidence action opens discovery without looking up a nonexistent row reference',()=>{
 const c=controller(false);c.open();assert.deepEqual(c.events,['tab:evidence','scroll-discovery']);assert.equal(c.details.open,true);
});
test('general evidence action remains valid when a historical result has no discovery packet',()=>{
 const c=controller(true);c.open();assert.deepEqual(c.events,['tab:evidence']);assert.equal(c.details.open,false);
});
