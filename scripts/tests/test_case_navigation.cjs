/* Actual Cases page controller, with deferred read-only API fixtures.
 * Verifies stale-response isolation; no Investigation/model/search is mocked. */
'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),vm=require('node:vm'),path=require('node:path');
const {execFileSync}=require('node:child_process');
const source=path.resolve(__dirname,'../web_ui_server.py');
const html=execFileSync('python3',['-c',"import ast,sys;tree=ast.parse(open(sys.argv[1]).read());f=next(n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='_cases_workspace_page_body');v=next(n.value for n in ast.walk(f) if isinstance(n,ast.Return));assert all(isinstance(x,ast.Constant) or isinstance(x,ast.FormattedValue) and ast.unparse(x.value)=='html.escape(case_store_backend())' for x in v.values);print(''.join(x.value if isinstance(x,ast.Constant) else 'test-store-label' for x in v.values))",source],{encoding:'utf8'});
const script=html.match(/<script>([\s\S]*?)<\/script>/)[1];
function harness(){
 const elements=new Map(),requests=[];
 const document={getElementById(id){if(!elements.has(id))elements.set(id,{textContent:'',innerHTML:'',attrs:{},tabIndex:0,setAttribute(k,v){this.attrs[k]=v;},removeAttribute(k){delete this.attrs[k];if(k==='href')delete this.href;},querySelectorAll(){return[];}});return elements.get(id);}};
 const context=vm.createContext({document,URLSearchParams,location:{search:''},history:{replaceState(){}},window:{addEventListener(){}},legionActivityFetch(url){assert(url.startsWith('/api/case'));return new Promise(resolve=>requests.push({url,resolve}));}});
 vm.runInContext(script,context);
 const flush=async()=>{for(let i=0;i<12;i++)await Promise.resolve();};
 const reply=async(url,data,ok=true)=>{const index=requests.findIndex(r=>r.url===url);assert(index>=0,'Missing read '+url);requests.splice(index,1)[0].resolve({ok,json:async()=>data});await flush();};
 const invoke=expression=>vm.runInContext(expression,context);
 const link=document.getElementById('case-open-investigation');
 return {document,requests,link,invoke,reply,flush};
}
const list={items:[{case_id:'a'},{case_id:'b'},{case_id:'c'}]};
const record=(id,nodes=['n1'])=>({case:{case_id:id,status:'complete',timeline:nodes.map(node_id=>({node_id,question:id+node_id}))}});
const node=(c,n)=>({case_id:c,node_id:n,result:{question:c+n,summary:c+n,case_context:{case_id:c,node_id:n}}});
async function loaded(h,c='a'){
 const pending=h.invoke(`selectCase('${c}')`);await h.reply('/api/cases?limit=100',list);await h.reply('/api/case?case_id='+c,record(c));await h.reply(`/api/case-node?case_id=${c}&node_id=n1`,node(c,'n1'));await h.reply('/api/case?case_id='+c,record(c));await pending;
}
test('old Investigation link and result are cleared before a new case read resolves',async()=>{
 assert.match(html,/<a id="case-open-investigation"[^>]*aria-disabled="true"/);
 assert.doesNotMatch(html,/<a id="case-open-investigation"[^>]*href=/);
 const h=harness();await loaded(h);assert.equal(h.link.href,'/investigation?case_id=a&node_id=n1');
 const pending=h.invoke("selectCase('b')");assert.equal(h.link.href,undefined);assert.equal(h.link.attrs['aria-disabled'],'true');assert.equal(h.link.tabIndex,-1);assert.equal(h.document.getElementById('case-node-summary').textContent,'Loading selected case…');
 await h.reply('/api/cases?limit=100',list);await h.reply('/api/case?case_id=b',record('b'));assert.equal(h.link.href,undefined);
 await h.reply('/api/case-node?case_id=b&node_id=n1',node('b','n1'));assert.equal(h.link.href,'/investigation?case_id=b&node_id=n1');assert.equal(h.link.attrs['aria-disabled'],'false');await h.reply('/api/case?case_id=b',record('b'));await pending;
});
test('out-of-order case responses cannot replace the newer selection',async()=>{
 const h=harness();const a=h.invoke("selectCase('a')");await h.reply('/api/cases?limit=100',list);
 const b=h.invoke("selectCase('b')");await h.reply('/api/cases?limit=100',list);await h.reply('/api/case?case_id=b',record('b'));await h.reply('/api/case-node?case_id=b&node_id=n1',node('b','n1'));await h.reply('/api/case?case_id=b',record('b'));await b;
 await h.reply('/api/case?case_id=a',record('a'));await a;assert.equal(h.link.href,'/investigation?case_id=b&node_id=n1');assert.equal(h.requests.length,0);
});
test('out-of-order nodes and mismatched or failed reads never enable a stale link',async()=>{
 const h=harness();await loaded(h);const old=h.invoke("selectNode('old')"),newer=h.invoke("selectNode('new')");assert.equal(h.link.href,undefined);
 await h.reply('/api/case-node?case_id=a&node_id=new',node('a','new'));await h.reply('/api/case?case_id=a',record('a',['old','new']));await newer;
 await h.reply('/api/case-node?case_id=a&node_id=old',node('a','old'));await old;assert.equal(h.link.href,'/investigation?case_id=a&node_id=new');
 const mismatch=h.invoke("selectNode('bad')");await h.reply('/api/case-node?case_id=a&node_id=bad',node('b','bad'));await mismatch;assert.equal(h.link.href,undefined);assert.match(h.document.getElementById('case-node-summary').textContent,/Unable to load/);
 const failed=h.invoke("selectNode('failed')");await h.reply('/api/case-node?case_id=a&node_id=failed',{error:'denied'},false);await failed;assert.equal(h.link.href,undefined);assert.equal(h.requests.length,0);
});
