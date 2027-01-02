'use strict';
// Unit-test the rendered script with in-memory view dependencies.
const {readFileSync}=require('node:fs'), assert=require('node:assert/strict'),vm=require('node:vm');
const page=readFileSync(process.argv[2],'utf8');
const initial=JSON.parse(page.match(/type="application\/json">(.+?)<\/script>/s)[1]);
const source=page.match(/<script nonce="[^"]+">([\s\S]+?)<\/script>/)[1];
class Element {
  constructor(){this.value='';this.dataset={}; this.style={}; this.classList={toggle(){},contains(){return false}};this.events={};this.innerHTML='';}
  querySelector(){return new Element()}
  querySelectorAll(){return []}
  showModal(){this.open=true}
  close(){this.open=false}
  addEventListener(k,cb){this.events[k]=cb}
  focus(){}
  click(){}
  getBoundingClientRect(){return {left:0}}
}
const fields=new Map();
const $=id=>{if(!fields.has(id))fields.set(id,new Element());return fields.get(id);};
const document=new Element();document.getElementById=$;document.createElement=()=>new Element();document.documentElement=new Element();document.documentElement.dataset.theme='dark';
$('initial').textContent=JSON.stringify(initial);$('graph').clientWidth=658;$('graph').clientHeight=192;
const context={document,window:{addEventListener(){},scrollTo(){}},console,setTimeout(){},clearTimeout(){},URL,Blob};
// Expose the live service helpers only inside this test's VM.
vm.runInNewContext(source.replace('function webHealth(r){',
 'window.live={webCertificate,webProbeAdvice,webHealth,webTotals,webRulePanel,webScreenPanel,watchDifference,webStartObservation};function webHealth(r){'),context);

// Gateway snapshots use UTC. A review result has a check time but no running listener.
const live=context.window.live;
const pendingStart={routes:[],paused:{},failed:{}};
const startRow={host:'site.example',listen:'8443',running:true};
assert.equal(live.webStartObservation(pendingStart,'8443').retry,true);
assert.match(live.webStartObservation(pendingStart,'8443').message,/earlier start may still finish/);
const observed=live.webStartObservation({...pendingStart,routes:[startRow]},'8443');
assert.equal(observed.retry,false);
assert.match(observed.message,/Running service site.example uses gateway port 8443/);
assert.match(observed.message,/does not identify which request created it/);
assert.equal(live.webStartObservation({...pendingStart,routes:[startRow]},'8444').retry,true);
assert.equal(live.webStartObservation({...pendingStart,routes:[{...startRow,running:false}]},'8443').retry,false);
assert.match(live.webStartObservation({...pendingStart,paused:{fixture:startRow}},'8443').message,/Paused service/);
assert.match(live.webStartObservation({...pendingStart,failed:{fixture:'Stopped'}},'8443').message,/There are stopped services/);
assert.throws(()=>live.webStartObservation({routes:null},'8443'));
const watchRow={running:true,instance:'first',received:3,delivered:2,blocked:1,errors:0};
assert.equal(live.watchDifference(watchRow,null).state,'ready');
assert.equal(live.watchDifference(null,watchRow).state,'inactive');
assert.equal(live.watchDifference({...watchRow,running:false},watchRow).state,'inactive');
assert.equal(live.watchDifference({...watchRow,instance:'second',received:20},watchRow).state,'changed');
assert.equal(live.watchDifference({...watchRow,received:2},watchRow).state,'changed');
assert.equal(live.watchDifference({...watchRow,received:undefined},watchRow).state,'unknown');
assert.equal(live.watchDifference({...watchRow,received:4},watchRow).delta.received,1);
assert.equal(live.watchDifference({...watchRow,blocked:2},watchRow).delta.blocked,1);

const listenerCounts=(routes,failed={},paused={})=>Array.from(live.webTotals({routes,failed,paused}),pair=>pair[1]);
assert.deepEqual(listenerCounts([]),[0,0,0,0,0,0,0,0,0]);
const activeRoute={running:true,mode:'block',delivered:3,matches:2,blocked:1,errors:0,check_state:'responding'};
assert.deepEqual(listenerCounts([activeRoute,{...activeRoute,mode:'monitor',blocked:0,errors:1},
 {...activeRoute,running:false}],{saved:'Port busy'}),[2,2,0,2,1,9,6,2,1]);
assert.deepEqual(listenerCounts([],{saved:'Unavailable'}),[0,1,0,1,0,0,0,0,0]);
assert.deepEqual(listenerCounts([],{}, {saved:{host:"example.test"}}),[0,0,1,0,0,0,0,0,0]);
assert.equal(listenerCounts([{...activeRoute,check_state:'stale'}, {...activeRoute,check_state:'failed'},
 {...activeRoute,check_state:'review'}, {...activeRoute,check_state:'unknown'}, {...activeRoute,problem:'Failed request'}])[3],5);
const ruleCard={...activeRoute,profile:'forms',id:'fixture',reasons:{rule:0,uninspected:0},
 rules:[{id:'example',method:'POST',path:'/orders',kind:'json',required:['order_id']}]};
assert.match(live.webRulePanel(ruleCard),/order_id/);
assert.doesNotMatch(live.webRulePanel(ruleCard),/Add rule|Remove rule/);
assert.match(live.webRulePanel({...ruleCard,mode:'monitor'}),/web:remove-rule:fixture~example/);
const indicatorCard={...ruleCard,screen:'basic-v1',screening:{requests:5,matches:1,unavailable_bodies:2,
 indicators:{path_traversal:1,script_markup:0,sql_union:1}}};
assert.match(live.webScreenPanel(indicatorCard),/Matching requests blocked/);
assert.match(live.webScreenPanel(indicatorCard),/Bodies unavailable<\/dt><dd>2/);
assert.doesNotMatch(live.webScreenPanel(indicatorCard),/Turn off basic indicators/);
assert.match(live.webScreenPanel({...indicatorCard,mode:'monitor'}),/Turn off basic indicators/);
assert.match(live.webScreenPanel({...indicatorCard,screen:null,mode:'monitor'}),/Enable basic indicators/);
assert.match(live.webScreenPanel({...indicatorCard,running:false}),/Listener stopped/);
const snapshot='2026-12-15T23:59:59+00:00';
const expiry=expires=>live.webCertificate({expires},snapshot);
assert.match(expiry('2026-12-14'),/expired/);
assert.match(expiry('2026-12-15'),/today/);
assert.match(expiry('2026-12-16'),/tomorrow/);
assert.match(expiry('2027-01-14'),/30 days/);
assert.doesNotMatch(expiry('2027-01-15'),/manual/);
assert.doesNotMatch(expiry('<unsafe>'),/<unsafe>/);
assert.equal(live.webProbeAdvice(200),'');
for(const [checked,expected] of [[302,/did not follow/],[401,/credentials/],[403,/sign-in/],
 [404,/selected path was not found.*health endpoint/],[405,/HEAD/],[429,/Rate limited/],[400,/server logs/]]){
 assert.match(live.webHealth({checked,running:true,check_state:'review'}),expected);
}
assert.doesNotMatch(live.webHealth({check_error:'Unavailable',checked:302,running:true,check_state:'failed'}),/Redirect/);
assert.match(live.webHealth({checked:200,running:true,check_state:'responding'}),/Destination responding/);
assert.match(live.webHealth({checked:200,running:true,check_state:'stale'}),/Check stale/);
assert.doesNotMatch(live.webHealth({checked:200,running:true,check_state:'stale'}),/Destination responding|HTTP 200/);
assert.match(live.webHealth({running:true,check_state:'unknown'}),/Status unknown/);
assert.match(live.webHealth({running:false,check_state:'responding'}),/Checks inactive/);

const click=action=>document.events.click({target:{closest(){return {dataset:{action}}}}});
assert.equal($('versionNumber').textContent,'v'+initial.releases.versions[0].version);
click('versions');
assert.match($('sheetBody').innerHTML,/Earlier Git revisions/);
assert.match($('sheetBody').innerHTML,/Exported version/);
click('close');
assert.match($('metrics').innerHTML,/<b>134</);
assert.match($('outcomes').innerHTML,/<b>113</);
assert.match($('outcomes').innerHTML,/<b>15</);
assert.match($('outcomes').innerHTML,/<b>6</);
assert.equal(($('attention').innerHTML.match(/class="finding"/g)||[]).length,4);
assert.equal(($('graph').innerHTML.match(/class="chartHit"/g)||[]).length,12);
assert.doesNotMatch($('graph').innerHTML,/NaN|undefined/);
for(const [name,text] of [['service','Protection settings'],['visit:workflows','6 of 6 passed'],['visit:traffic','Monitor history'],['visit:history','Policy revisions'],['rules','Projected monitor matches']]){
 click(name);assert.equal($('workspacePage').hidden,false);
 assert.ok($('workspacePage').innerHTML.includes(text),name);
 assert.doesNotMatch($('workspacePage').innerHTML,/NaN|undefined|data-action="save"/);
}
click('custom');
assert.match($('workspacePage').innerHTML,/Offline report/);
assert.doesNotMatch($('workspacePage').innerHTML,/data-action="previewCustom"/);
click('intel');
assert.match($('workspacePage').innerHTML,/CVE-2099-0001/);
assert.match($('workspacePage').innerHTML,/Unverified or alternate listener paths/);
assert.match($('workspacePage').innerHTML,/unconfirmed/);
assert.equal(initial.intel.leads,124);
assert.match($('workspacePage').innerHTML,/5.32% · 30 days/);
assert.match($('workspacePage').innerHTML,/HIGH/);
click('signalEvidence');assert.match($('sheetBody').innerHTML,/atlas-likelihood/);click('close');
click('buildEvidence');assert.match($('sheetBody').innerHTML,/demo-1/);click('close');
assert.equal(initial.intel.earliest.profile_revision,1);
assert.match($('workspacePage').innerHTML,/0 . 2 verified/);
click('decisions');assert.match($('sheetBody').innerHTML,/Policy digest/);click('close');
click('reviewScope');assert.match($('sheetBody').innerHTML,/Known collection gaps/);click('close');
click('latest');assert.match($('sheetTitle').textContent,/Last observed/);click('close');
click('earliest');assert.match($('sheetBody').innerHTML,/example.org\/atlas\/portal/);click('close');
for(const [index,source] of initial.intel.sources.entries()){
 click('source:'+index);assert.ok($('sheetBody').innerHTML.includes(source.sha256));click('close');
}
click('visit:updates');
assert.match($('workspacePage').innerHTML,/Signed advisory feeds/);
assert.match($('workspacePage').innerHTML,/No checks recorded/);
assert.doesNotMatch($('workspacePage').innerHTML,/data-action="feedRecovery"/);
assert.match($('workspacePage').innerHTML,/Verified/);
assert.doesNotMatch($('workspacePage').innerHTML,/data-action="feedPreview"/);
click('feedProof:0');assert.match($('sheetBody').innerHTML,/Content ID for recalls/);click('close');
click('certificates');
assert.match($('workspacePage').innerHTML,/Inventory only/);
assert.match($('workspacePage').innerHTML,/Serving HTTPS/);
assert.match($('workspacePage').innerHTML,/Verified origin/);
for(const [index,cert] of initial.certificates.entries()){
 click('identity:'+index);assert.ok($('sheetBody').innerHTML.includes(cert.sha256));click('close');
}
click('service');click('toggle:0');click('toggle:1');click('toggle:2');click('rules');
click('methodReplay');
assert.match($('sheetBody').innerHTML,/Projected decisions/);
assert.match($('sheetBody').innerHTML,/Unexpected preview write/);
assert.match($('sheetBody').innerHTML,/Missed cases/);
assert.deepEqual(initial.methodImpact.totals,{newly_denied:0,newly_allowed:5,unchanged:119,unevaluable:16});
assert.equal(initial.methodImpact.missed,1);
click('close');
const summary=$('workspacePage').innerHTML;
assert.match(summary,/Draft/);
const counts=[...summary.matchAll(/<tr><td>All<\/td><td>(\d+)<\/td><td>(\d+)<\/td><td>(\d+)<\/td><td>(\d+)<\/td>/g)][0];
assert.deepEqual(counts.slice(1).map(Number),[0,11,113,10]);
assert.doesNotMatch(summary,/data-action="save"/);
click('discard');click('honeypot');
assert.match($('workspacePage').innerHTML,/Evidence timeline/);
assert.match($('workspacePage').innerHTML,/Awaiting local evidence/);
assert.doesNotMatch($('workspacePage').innerHTML,/sensor:compare/);
assert.match($('workspacePage').innerHTML,/Private collector/);
assert.match($('workspacePage').innerHTML,/pr0tect community/);
for(const channel of ['community','private']){
 click('report:'+channel);assert.match($('sheetBody').innerHTML,/pr0tect-counts-v1/);
 assert.doesNotMatch($('sheetBody').innerHTML,/data-action="send/);click('close');
}
click('dashboard');
assert.equal($('workspacePage').hidden,true);
for(const name of ['gateway','log:revision-1','log:finding-large','rule:WEB-001','rule:WEB-003','rule:WEB-002','requests','log:alerts','log:large','row:1-1','log:latency','log:batch-5','policy','test','about','search','outcomes','alerts']){
 click(name);assert.ok($('sheet').open);assert.ok($('sheetBody').innerHTML.length>40,name);assert.doesNotMatch($('sheetBody').innerHTML,/NaN|undefined/);click('close');
}
click('theme');assert.equal(document.documentElement.dataset.theme,'light');
for(const test of ['preview','publish','host','medium','large','method','media','mixed']){
 click('test');click('run:'+test);assert.match($('sheetTitle').textContent,/Replay complete/);click('close')
}
for(const n of [6,12,24]){
 $('range').events.change({target:{value:n}});
 assert.doesNotMatch($('metrics').innerHTML+ $('outcomes').innerHTML+ $('graph').innerHTML,/undefined|NaN/);
}
click('series:0');click('series:3');click('series:2');
console.log('Dashboard rendering logic, panels, themes, chart, ranges review, revision history and 8 replay actions passed');

// Execute the actual embedded calculator independently from the DOM.
const sizingSource=readFileSync(__dirname+'/../pr0tect/ui/sizing.js','utf8');
assert.ok(source.includes(sizingSource));
const model={};
vm.runInNewContext(sizingSource,model);
const plan=(name,details={})=>model.sizeGateway({...model.sizingDefaults(name),...details});
const small=plan('small'),large=plan('large');
assert.deepEqual([small.estimate.cpu,small.estimate.ram,small.demand.rps,small.demand.connections],[2,4,7,32]);
assert.deepEqual([large.estimate.cpu,large.estimate.ram,large.demand.rps,large.demand.connections],[40,80,2000,2000]);
assert.equal(large.demand.logGiB,741.58);
assert.equal(large.demand.transferMbps,1048.58);
assert.ok(large.estimate.limits.includes('connection-limit'));
assert.equal(large.approved,false);
assert.equal(small.pool.workers,1);
assert.deepEqual([large.pool.workers,large.pool.defaultLimit,large.pool.maxLimit,large.pool.perWorker],[10,320,2000,200]);
assert.equal(plan('large',{ram:64}).pool.workerShortfall,2);
assert.equal(plan('large',{ram:64}).pool.perWorker,250);
assert.equal(plan('large',{cpu:4096,ram:4096}).pool.workers,128);
assert.equal(plan('large',{cpu:160,ram:2048}).pool.perWorker,50);
assert.deepEqual(plan('large',{cpu:160,ram:2048}).demand,large.demand);
assert.deepEqual(plan('large',{cpu:160,ram:2048}).estimate,large.estimate);
assert.equal(plan('office',{cpu:1,ram:1}).estimate.limits.join(','),'cpu,ram,above-default');
const direct={source:'direct',rate:50,connections:40,margin:0};
assert.equal(plan('office',direct).estimate.cpu,2);
for(const [rate,connections,count] of [[51,40,1],[251,10,2],[1,201,2],[250,200,1],[1,401,3]]){
 const result=plan('small',{...direct,rate,connections});
 assert.equal(result.estimate.cpu,4*count);
 assert.equal(result.estimate.limits.includes('connection-limit'),connections>200);
}
const own=plan('small',{...direct,custom:true,testCpu:6,testRam:16,testRate:40,testConn:12});
assert.deepEqual([own.estimate.cpu,own.estimate.ram,own.estimate.count],[24,64,4]);
for(const invalid of ['',NaN,0,-1,0.5,1e9,'5.0','0x10',true,[],[2],'1e2','<script>']){
 assert.ok(plan('large',{cpu:invalid}).errors.cpu);
}
assert.ok(plan('large',{custom:true,testConn:201}).errors.testConn);
assert.ok(plan('large',{margin:201}).errors.margin);
assert.equal(plan('large',{days:1,duty:100,bytes:1024}).demand.dailyEvents,172800000);
assert.equal(plan('small',{source:'direct',users:''}).inputs.users,undefined);
assert.equal(plan('small',{users:1,rpm:1}).demand.rps,1);
click('sizing');
assert.match($('workspacePage').innerHTML,/Sizing wizard/);
assert.match($('workspacePage').innerHTML,/Small test/);
assert.match($('workspacePage').innerHTML,/Automatic sizing/);
assert.doesNotMatch($('workspacePage').innerHTML,/NaN|undefined|data-sz="detect"/);
console.log('VM sizing passed for compact, high-core, custom, overload and invalid cases');
assert.doesNotMatch($('navigation').innerHTML,/Software updates/);
context.window.setInterval=()=>0;
$("modeLabel").parentElement=new Element();
initial.token='test-session';
initial.software={history:[{action:'install',at:'2026-12-15',version:'<unsafe>',revision:'c'.repeat(40)}],current:'a'.repeat(40),channel:'codex/p1-service-inventory',rollback:'b'.repeat(40),
 next_launch:{state:'running',revision:'a'.repeat(40),version:initial.releases.versions[0].version,launcher:'run'}};
$('initial').textContent=JSON.stringify(initial);
vm.runInNewContext(source,context);
click('software');
assert.match($('workspacePage').innerHTML,/Check GitHub/);
assert.match($('workspacePage').innerHTML,/Review rollback/);

click('versions');
assert.match($('sheetBody').innerHTML,/Update staged/);
assert.match($('sheetBody').innerHTML,/Rollback target/);
assert.doesNotMatch($('sheetBody').innerHTML,/<unsafe>/);
click('close');


// Test running, staged and unavailable next-start builds separately.
assert.match($('workspacePage').innerHTML,/Next start · Same build/);
function softwareView(next_launch, extra={}){
 initial.software={...initial.software,next_launch,...extra};
 $('initial').textContent=JSON.stringify(initial);
 vm.runInNewContext(source,context);
 click('software');
 return $('workspacePage').innerHTML;
}
let view=softwareView({state:'staged',revision:'d'.repeat(40),launcher:'trial',version:'0.1.0-dev.2'},{restart:true});
assert.match(view,/Next start · Change staged/);
assert.match(view,/Startup trial/);
assert.match(view,/Restart to switch builds/);
assert.match(view,/a{40}/);
assert.match(view,/d{40}/);
view=softwareView({state:'staged',revision:'d'.repeat(40),launcher:'trial',version:'0.1.0-dev.2'},{restart:true,ui_restart:true});
assert.match(view,/Restart now/);
assert.doesNotMatch(view,/sudo systemctl|terminal code/);
view=softwareView({state:'unavailable'},{restart:false,previous_unavailable:true,rollback:null});
assert.match(view,/Do not restart/);
assert.match(view,/Previous package unavailable/);
assert.doesNotMatch(view,/Review rollback|Check GitHub|Restart to switch builds/);
assert.match(view,/Refresh build status/);
view=softwareView({state:'staged',revision:'d'.repeat(40),launcher:'trial',version:'0.1.0-dev.2'},
 {restart:true,restart_pending:true,ui_restart:true});
assert.match(view,/Restart requested/);
assert.match(view,/Refresh build status/);
assert.doesNotMatch(view,/Restart now|Check GitHub/);
view=softwareView({state:'running',revision:'a'.repeat(40),launcher:'run',version:'0.1.0-dev.2'},
 {restart:false,restart_pending:false,previous_unavailable:false,
 history:[{action:'different',at:'2027-01-02',revision:'a'.repeat(40),version:'0.1.0-dev.2'}]});
assert.match(view,/last startup selected a different build/);
assert.match(view,/Check GitHub/);

context.window.fetch=()=>{throw Error('Unexpected network access')};
for(const host of [null,{cpu:0,ram:0},{cpu:2,ram:4},{cpu:40,ram:128}]){
 initial.machine=host;
 initial.managed=true;
 $('initial').textContent=JSON.stringify(initial);
 vm.runInNewContext(source,context);
 click('about');
 assert.match($('sheetBody').innerHTML,/Hardware and capacity/);
 click('hardware');
 const result=$('sheetBody').innerHTML;
 assert.match(result,/Open sizing wizard/);
 assert.doesNotMatch(result,/undefined|NaN/);
 if(!host) assert.match(result,/Hardware information unavailable/);
 else if(!host.cpu) assert.match(result,/Insufficient whole CPU or RAM/);
 else{
  for(const name of ['Portal','JSON API','Downloads'])assert.match(result,new RegExp(name));
  assert.match(result,/20 estimated connections \/ 16 live listener slots/);
  assert.match(result,/Exceeds one listener/);
 }
 click('sizing');
 assert.match($('workspacePage').innerHTML,/Sizing wizard/);
}
console.log('Software launch status and hardware planning checks passed');
