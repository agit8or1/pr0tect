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
vm.runInNewContext(source,context);
const click=action=>document.events.click({target:{closest(){return {dataset:{action}}}}});
assert.match($('metrics').innerHTML,/<b>134</);
assert.match($('outcomes').innerHTML,/<b>113</);
assert.match($('outcomes').innerHTML,/<b>15</);
assert.match($('outcomes').innerHTML,/<b>6</);
assert.equal(($('attention').innerHTML.match(/class="finding"/g)||[]).length,4);
assert.equal(($('graph').innerHTML.match(/class="chartHit"/g)||[]).length,12);
assert.doesNotMatch($('graph').innerHTML,/NaN|undefined/);
for(const name of ['service','gateway','rules','rule:WEB-001','rule:WEB-003','rule:WEB-002','requests','log:alerts','log:large','row:1-1','log:latency','log:batch-5','policy','test','about','search','outcomes','alerts']){
 click(name);assert.ok($('sheet').open);assert.ok($('sheetBody').innerHTML.length>40,name);assert.doesNotMatch($('sheetBody').innerHTML,/NaN|undefined/);click('close');
}
click('theme');assert.equal(document.documentElement.dataset.theme,'light');
for(const test of ['preview','publish','host','large','method','media','mixed']){
 click('test');click('run:'+test);assert.match($('sheetTitle').textContent,/Replay complete/);click('close')
}
for(const n of [6,12,24]){
 $('range').events.change({target:{value:n}});
 assert.doesNotMatch($('metrics').innerHTML+ $('outcomes').innerHTML+ $('graph').innerHTML,/undefined|NaN/);
}
click('series:0');click('series:3');click('series:2');
console.log('Dashboard rendering logic, panels, themes, chart, ranges and 7 replay actions passed');
