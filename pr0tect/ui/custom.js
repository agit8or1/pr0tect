// Customer-defined monitor rules. All previews are computed by the gateway's evaluator.
let editor=null, customReview=null;
const ruleKinds={json:'JSON field validation',request:'Method and route',body_over:'Body size above limit',media_type:'Content type'};
const customKey=id=>id.startsWith('USR-');
function describeCustom(r){
 const endpoint=r.method+' '+r.route;
 if(r.kind==='body_over')return endpoint+' · over '+r.bytes+' bytes';
 if(r.kind==='media_type')return endpoint+' · '+r.value;
 if(r.kind==='request')return endpoint+' · any request';
 const parts=Object.entries(r.schema.properties).map(([k,v])=>k+' ('+v.type+(r.schema.required.includes(k)?', required':'')+')');
 return endpoint+' · '+parts.join(', ')+(r.schema.additionalProperties?' · extra fields allowed':' · flag extra fields');
}
function detailCustom(id){
 const item=data.custom.find(entry=>entry.id===id), list=rows().filter(r=>r.matches.includes(id));
 show('Custom rule',`<code>${esc(id)}</code><h3>${item?esc(describeCustom(item.rule)):'Earlier policy revision'}</h3>
 <p>${list.length===1?'1 match':list.length+' matches'} in this window. ${list.filter(r=>r.paused).length} paused.</p>`+
 button('custom','Manage rules')+respond(list.slice().reverse().find(r=>r.finding))+list.reverse().map(rowItem).join(''));
}
function fieldLine(name='',type='string',required=true){
 return `<div class="customField">
 <input class="fieldName" aria-label="Field name" maxlength="48" placeholder="Field name" value="${esc(name)}">
 <select aria-label="Field type">${['string','integer','number','boolean','object','array','null'].map(t=>`<option ${t===type?'selected':''}>${t}</option>`).join('')}</select>
 <label><input class="fieldRequired" type="checkbox" ${required?'checked':''}> Required</label>
 <button title="Remove field" aria-label="Remove field" data-action="dropField">${icon('close')}</button></div>`;
}
function editingRule(){
 const item=editor&&data.custom.find(e=>e.id===editor);
 const r=item?.rule||{method:'POST',route:'/publish',kind:'json'}, schema=r.schema;
 const list=(items,value)=>items.map(t=>`<option ${t===value?'selected':''}>${esc(t)}</option>`).join('');
 return `<section class="surface customForm"><div class="heading"><h2>${item?'Edit rule':'Create a rule'}</h2>${item?headerLink('resetCustom','New rule'):monitorLabel()}</div>
 <p>Review synthetic results before saving. The gateway keeps only the rule ID and redacted request details.</p>
 <div class="customPair"><label>Method<select id="ruleMethod">${list(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS'],r.method)}</select></label>
 <label>Exact route<select id="rulePath">${list(data.routes.map(v=>v.path),r.route)}</select></label></div>
 <label>Watch for<select id="ruleKind">${Object.entries(ruleKinds).map(([k,v])=>`<option value="${k}" ${k===r.kind?'selected':''}>${v}</option>`).join('')}</select></label>
 <div id="type-json" ${r.kind==='json'?'':'hidden'}>
 <div class="heading"><b>Expected JSON object</b>${headerLink('addField','Add field')}</div>
 <div id="jsonFields">${schema?Object.entries(schema.properties).map(([key,prop])=>fieldLine(key,prop.type,schema.required.includes(key))).join(''):fieldLine('state')}</div>
 <label class="customCheck"><input type="checkbox" id="ruleExtra" ${!schema||schema.additionalProperties?'checked':''}> Allow extra fields</label>
 <p>Missing required fields, unexpected types, invalid JSON or a different media type produce a match. Encoded bodies and bodies over 64 KiB leave a gap.</p></div>
 <div id="type-request" ${r.kind==='request'?'':'hidden'}><p>Every request for this method and route will match, including legitimate requests. Query values are ignored.</p></div>
 <label id="type-body_over" ${r.kind==='body_over'?'':'hidden'}>Limit in bytes<input id="ruleSize" type="number" min="0" max="1048575" step="1" value="${r.bytes??8192}"></label>
 <label id="type-media_type" ${r.kind==='media_type'?'':'hidden'}>Exact media type<input id="ruleMedia" maxlength="113" value="${esc(r.value||'text/plain')}"></label>
 <div id="customError" role="alert"></div>
 ${button('previewCustom','Preview matches','primary wide')}
 <small>Request handling stays unchanged until an administrator separately confirms a pause.</small></section>`;
}
function customPage(){
 const list=rows(), items=data.custom||[], current=list.filter(r=>r.revision===data.revision);
 const locked=data.controls?.paused||data.controls?.armed;
 const rowsHtml=items.map(({id,rule})=>{
   const total=current.filter(r=>r.matches.includes(id)).length;
   return `<div class="customRow"><div class="grow"><b>${esc(ruleKinds[rule.kind])}</b>
   <small>${esc(describeCustom(rule))}</small><small>${esc(id)}</small></div>
   <div class="customActions">${button('rule:'+id,total===1?'1 match':total+' matches','link')}${live&&!locked?button('editCustom:'+id,'Edit')+button('removeCustom:'+id,'Remove'):''}</div></div>`;
 }).join('');
 return `<div class="crumb">${headerLink('rules','Rule review')}Custom rules</div>
 <div class="titlebar"><div><div class="headline"><h1>Custom rules</h1><span class="badge blue">Revision ${data.revision}</span></div>
 <p>${esc(data.host)} · Atlas · ${items.length} of ${data.customLimit} rules</p></div><div class="actions">${button('requests','Request log')+button('test',live?'Run test':'Replay test','primary')}</div></div>
 ${locked?'<div class="notice">Resolve active pauses and triggers before changing policy.'+button('response','Traffic controls')+'</div>':''}
 <div class="split customLayout">
 ${live&&!locked?editingRule():'<section class="surface"><h2>Custom policies</h2><p>'+(live?'Editing is locked while traffic controls are active.':'Offline report. Changes require a live local dashboard.')+'</p></section>'}
 <div class="stack"><section class="surface"><div class="heading"><h2>Active rules</h2><span class="badge teal">${items.length} monitoring</span></div><p>${current.length} requests from the current revision within the selected runs.</p>
 ${rowsHtml||'<div class="empty">No custom rules yet. The three built-in checks still apply.</div>'}</section>
 <section class="surface"><h2>Test JSON validation</h2><p>Compare a valid publish request with a missing field and a field of the wrong type.</p>
 ${['publish','missing','wrongtype'].filter(k=>live||captured.some(r=>r.case===k)).map(k=>button('run:'+k,scenarios[k][0],'ghost wide')).join('')}</section></div></div>`;
}
function buildCustom(){
 const r={method:$('ruleMethod').value,route:$('rulePath').value,kind:$('ruleKind').value};
 if(r.kind==='body_over'){
   if(!/^\d{1,7}$/.test($('ruleSize').value)||Number($('ruleSize').value)>1048575)throw Error('Choose a limit from 0 to 1048575 bytes.');
   r.bytes=Number($('ruleSize').value);
 }
 if(r.kind==='media_type')r.value=$('ruleMedia').value.trim().toLowerCase();
 if(r.kind==='json'){
   const properties=Object.create(null),required=[];
   for(const row of $('jsonFields').children){
     const name=row.querySelector('.fieldName').value.trim();
     if(!/^[A-Za-z_][A-Za-z0-9_-]{0,47}$/.test(name)||Object.hasOwn(properties,name))throw Error('Choose unique field names starting with a letter or underscore.');
     properties[name]={type:row.querySelector('select').value};
     if(row.querySelector('.fieldRequired').checked)required.push(name);
   }
   if(!Object.keys(properties).length)throw Error('Add at least one field.');
   r.schema={type:'object',properties,required,additionalProperties:$('ruleExtra').checked};
 }
 return r;
}
async function customChange(command,remove=null){
 if(!live||busy)return;
 const save=command==='confirm';
 busy=true;
 try{
  const payload=save?{ticket:customReview}:{revision:data.revision,run:runs.at(-1)?.id??0,remove:remove||editor,add:remove?null:buildCustom()};
  if(!save)customReview=null;
  const res=await fetch('/api/custom/'+command,{method:'POST',headers:{'Content-Type':'application/json','X-Pr0tect-Session':data.token},
    body:JSON.stringify(payload),credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!res.ok)throw Error(res.status===400?'Check for a duplicate rule, a second JSON contract on the same endpoint, an invalid value or the rule limit.':'The review expired, has no changes or is locked. Refresh to verify the current revision.');
  const info=await res.json();
  if(save){
   customReview=editor=null;hydrate(info);visit('custom');toast('Saved revision '+info.revision+' in monitor mode.');return;
  }
  customReview=info.ticket;
  const examples=info.samples.map(t=>`<div class="customRow"><b>${esc(t.name)}</b><span class="badge ${t.result==='clear'?'teal':'amber'}">${esc(t.result)}</span></div>`).join('');
  const change=remove?'Remove':editor?'Replace':'Add';
  const target=payload.add||data.custom.find(x=>x.id===remove).rule;
  const legend=items=>items.map(v=>v.startsWith('USR-')?v.slice(0,12):v).join(', ')||'Clear';
  const cases=Object.entries(info.after).map(([k,v])=>`<div class="customCase"><b>${esc(scenarios[k][0])}</b><small>${esc(legend(info.before[k].matches))} → ${esc(legend(v.matches))}${v.gaps.length?' · incomplete':''}</small></div>`).join('');
  show('Review custom rule',`<h3>${change} · ${esc(ruleKinds[target.kind])}</h3><p>${esc(describeCustom(target))}</p>
  <p>Revision ${data.revision} → ${data.revision+1} · ${info.count} custom rules · Monitor only</p>
  <h3>${remove?'Current':'Proposed'} rule tests</h3>${examples}
  <h3>All checks · before and after</h3>${cases}
  <p>Fixed synthetic requests only. No traffic was sent. Confirm within 90 seconds.</p>
  <code>${esc(info.digest)}</code><div class="customActions">${button('commitCustom',remove?'Confirm removal':'Save monitor rule','primary')}${button('close','Cancel')}</div>`);
 }catch(error){
   if(save||!$('customError'))show('Check the current revision','<p>'+esc(error.message)+'</p>'+button('close','Close'));
   else $('customError').textContent=error.message;
 }finally{busy=false;}
}
document.addEventListener('change',event=>{
 if(event.target.id==='ruleKind'){
  for(const k of Object.keys(ruleKinds))$('type-'+k).hidden=k!==event.target.value;
 }
});
