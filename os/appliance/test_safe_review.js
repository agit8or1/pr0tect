'use strict';
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const html=fs.readFileSync(__dirname+'/dashboard.html','utf8');
const start=html.indexOf('function normalized(value)'),end=html.indexOf('const series=new Map();',start);
assert(start>=0&&end>start);
const harness=`
const nodes=new Map();
function elem(){return {children:[],textContent:'',hidden:false,disabled:false,open:false,append(...x){this.children.push(...x)},replaceChildren(){this.children=[]}}}
const $=id=>{if(!nodes.has(id))nodes.set(id,elem());return nodes.get(id)},el=elem,txt=(id,v)=>$(id).textContent=v;
let state={revision:1,role:'admin',managementScope:'private'},revision=1,baseline=null,draft=null,reviewRevision=1,until=0,reviewOffline=false,lastSample=Date.now(),interval=8;
`;
const tests=`
assert.equal(sameConfig({b:2,a:1},{a:1,b:2}),true);
assert.equal(sameConfig([1,2],[2,1]),false);
paintReview({gateway:'192.0.2.1',rules:[{port:443}],futureKey:'private-value'},{gateway:'192.0.2.2',rules:[{port:8443}],futureKey:'changed-private-value'});
const rows=$('reviewRows').children.map(r=>r.children.map(c=>c.textContent));
assert.deepEqual(JSON.parse(JSON.stringify(rows)),[['WAN gateway','192.0.2.1','192.0.2.2'],['Firewall rules','1 entry','1 entry · contents changed'],['Other settings','Prior values','Changed · see editor']]);
assert(!JSON.stringify(rows).includes('private-value'));
assert($('reviewRisk').textContent.includes('Management access may be interrupted'));
assert.equal(reviewReason(),'');reviewControls();assert.equal($('apply').disabled,false);
state.revision=2;reviewControls();assert($('preview').disabled&&$('apply').disabled&&$('review').hidden);assert.equal(draft,undefined);
state.revision=1;reviewOffline=true;assert(reviewReason().includes('unavailable'));
reviewOffline=false;state.role='viewer';assert(reviewReason().includes('private administrator'));
state.role='admin';state.managementScope='wan-recovery';assert(reviewReason().includes('private administrator'));
state.managementScope='private';state.remaining=120;assert(reviewReason().includes('active network'));
state.remaining=0;lastSample=Date.now()-60000;assert(reviewReason().includes('stale'));
console.log('PASS normalized diff, redaction, revision, offline, role, trial, freshness');
`;
vm.runInNewContext(harness+html.slice(start,end)+tests,{assert,console,Date});
