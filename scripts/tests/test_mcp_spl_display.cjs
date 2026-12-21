/* Executed SPL presentation only: no queries, models, DOM history or network. */
'use strict';
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const source=fs.readFileSync(path.resolve(__dirname,'../../assets/legion/mcp-response.js'),'utf8'),window={};
vm.runInNewContext(source,{window,document:{},URL,URLSearchParams,WeakMap,Map,Set,location:{origin:'http://offline.invalid',href:'http://offline.invalid/investigation'}});
const api=window.LegionMcpResponse,checks=[];
function test(name,fn){try{fn();checks.push({name,pass:true});}catch(error){checks.push({name,pass:false,error:error.message});}}
const cases=[
  ['plain command','search index=fixture | stats count','index=fixture | stats count'],
  ['case insensitive','SeArCh index=fixture | stats count','index=fixture | stats count'],
  ['command separator whitespace','search\n\tindex=fixture\n| stats count','index=fixture\n| stats count'],
  ['existing indentation preserved',' \tsearch index=fixture  | stats count  ',' \tindex=fixture  | stats count  '],
  ['quotes and spaces inside values','search message="search a  b" label=\'search\' | stats count','message="search a  b" label=\'search\' | stats count'],
  ['quoted pipe and escapes','search message="a|b \\"search\\"" | eval x="search|value"','message="a|b \\"search\\"" | eval x="search|value"'],
  ['outer command only with subsearch','search index=fixture [search index=other | fields host] | stats count','index=fixture [search index=other | fields host] | stats count'],
  ['later search stage preserved','search index=fixture | search message="search" | stats count','index=fixture | search message="search" | stats count'],
  ['leading pipe search untouched','| search index=fixture | stats count','| search index=fixture | stats count'],
  ['already implicit search unchanged','index=fixture search="value" | stats count','index=fixture search="value" | stats count'],
  ['field named search unchanged','search="value" index=fixture','search="value" index=fixture'],
  ['spaced field equality unchanged','search = "value" index=fixture','search = "value" index=fixture'],
  ['spaced field inequality unchanged','search != "value" index=fixture','search != "value" index=fixture'],
  ['field membership unchanged','search IN ("one","two") index=fixture','search IN ("one","two") index=fixture'],
  ['actual command before field named search','search search="value" index=fixture','search="value" index=fixture'],
  ['second bare search cannot become a command','search search index=fixture','search search index=fixture'],
  ['second spaced search field stays unambiguous','search search = "value"','search search = "value"'],
  ['quoted first token unchanged','"search" index=fixture','"search" index=fixture'],
  ['prefix is not command','search_name="value" index=fixture','search_name="value" index=fixture'],
  ['bare command with no expression unchanged','search','search'],
  ['empty initial stage unchanged','search \n| stats count','search \n| stats count'],
  ['generating command unchanged','| makeresults | eval message="search"','| makeresults | eval message="search"'],
  ['tstats generating command unchanged','| tstats count where index=fixture by host','| tstats count where index=fixture by host'],
  ['inputlookup generating command unchanged','| inputlookup inventory.csv | search status="search"','| inputlookup inventory.csv | search status="search"'],
  ['leading subsearch unchanged','[search index=fixture | fields host]','[search index=fixture | fields host]'],
  ['Unicode field value unchanged','search label="検索 search 雲" | stats count','label="検索 search 雲" | stats count'],
];
for(const[name,input,expected]of cases)test(name,()=>assert.equal(api.displaySpl(input),expected));
function payload(extra={}){const q='search index=fixture message="search | literal" | stats count';return{selected_tool:'splunk_run_query',execution_status:'complete',generated_spl:q,query_args:{query:q,earliest_time:'123',latest_time:'456'},summary:'Original search answer: search  search.',splunk_search_url_base:'https://splunk.invalid/en-US/app/search/search',...extra};}
test('executed response display normalizes while recorded query remains exact',()=>{const data=payload();assert.equal(api.displayQuery(data),'index=fixture message="search | literal" | stats count');assert.equal(api.query(data),data.generated_spl);});
test('partial execution uses the same displayed equivalent',()=>assert.equal(api.displayQuery(payload({execution_status:'incomplete'})),'index=fixture message="search | literal" | stats count'));
test('later response failure does not hide prior executed equivalent',()=>assert.equal(api.displayQuery(payload({outcome:{code:'failed'}})),'index=fixture message="search | literal" | stats count'));
for(const kind of ['proposed','rejected','blocked','clarification','cancelled','failed'])test(kind+' unconfirmed query is not rewritten',()=>{const data=payload({execution_status:'not_executed',outcome:{code:kind}});assert.equal(api.displayQuery(data),data.generated_spl);});
test('metadata display is not normalized as executed SPL',()=>{const data=payload({selected_tool:'splunk_list_indexes'});assert.equal(api.displayQuery(data),data.generated_spl);});
test('candidate display guard stays authoritative',()=>assert.equal(api.displayQuery(payload({candidate_display_allowed:false})),''));
test('payload answers, original SPL, execution metadata and bounds stay unchanged',()=>{const data=payload(),before=JSON.stringify(data);api.displayQuery(data);const link=new URL(api.splunkUrl(data));assert.equal(JSON.stringify(data),before);assert.equal(link.searchParams.get('q'),data.generated_spl);assert.equal(link.searchParams.get('earliest'),'123');assert.equal(link.searchParams.get('latest'),'456');});
test('nested executed response uses equivalent display without changing nested data',()=>{const result=payload(),before=JSON.stringify(result);assert.equal(api.displayQuery({result}),'index=fixture message="search | literal" | stats count');assert.equal(JSON.stringify(result),before);});
const report={total:checks.length,passed:checks.every(check=>check.pass),source_sha256:crypto.createHash('sha256').update(source).digest('hex'),checks};
console.log(JSON.stringify(report,null,2));if(!report.passed)process.exitCode=1;
