let reviewedPlan=null, clientCopy=null, clientFailure=false, clientRequest=0, templateReview=null, planRequest=0;
function downloadLocal(name,format,content){
 const html=format==='html',pem=format==='pem';
 const url=URL.createObjectURL(new Blob([html||pem?content:JSON.stringify(content,null,2)],{type:html?'text/html':pem?'application/x-pem-file':'application/json'}));
 const a=document.createElement('a');a.href=url;a.download='pr0tect-'+name+(html?'.html':pem?'.pem':'.json');a.click();
 setTimeout(()=>URL.revokeObjectURL(url),3000);
}
async function customerRequest(path,body){
 const result=await fetch('/api/'+path,{method:'POST',credentials:'same-origin',redirect:'error',
  headers:{'X-Pr0tect-Session':data.token,'Content-Type':'application/json'},body,signal:AbortSignal.timeout(10000)});
 if(!result.ok)throw Error('Request refused');
 return await result.json();
}
function clientPage(){
 return `<div class="titlebar"><div><h1>Client report</h1>
 <p>All services in this workspace · Local snapshot · Fictional lab</p></div>
 <div class="actions">${button('client','Refresh')}${clientCopy?button('clientSave:json','JSON')+button('clientSave:html','Save HTML','primary'):''}</div></div>
 ${clientCopy?clientCopy.fragment:'<div class="notice">'+(clientFailure?'Could not verify the workspace. Refresh to try again.':'Reviewing service records…')+'</div>'}`;
}
async function loadClient(){
 if(!live)return;
 const request=++clientRequest;
 clientCopy=null;clientFailure=false;visit('client');
 try{
  const result=await customerRequest('client-report');
  if(request===clientRequest)clientCopy=result;
 }catch{if(request===clientRequest)clientFailure=true;}
 if(page==='client'&&request===clientRequest)render();
}
function templatePage(){
 templateReview=null;planRequest++;
 const fields=[['template','Template limit','16384'],['customer','Customer override',''],['service','Service override','']];
 const routes=data.routes.map(r=>`<option value="${esc(r.path)}">${esc(r.path)} · ${r.max_bytes} bytes now</option>`).join('');
 return `<div class="titlebar"><div><h1>Policy templates</h1><p>Atlas · Preview only · Policy revision ${data.revision}</p></div>
 <div class="actions">${button('rules','Review policy')}</div></div>
 <div class="split customLayout"><div class="stack">
 <section class="surface customForm" id="planFields"><h2>Compare upload limits</h2>
 <p>Model an inherited limit for the portal. Leave an override blank to inherit its parent value.</p>
 <label>Route<select id="planRoute">${routes}</select></label>
 ${fields.map(([key,label,value])=>`<label>${label} in bytes<input id="plan-${key}" type="number" min="0" max="1048576" value="${value}" placeholder="Inherit"></label>`).join('')}
 <div class="notice">Service overrides take priority over customer settings, which take priority over the template.</div>
 ${button('planReview','Preview settings','primary wide')}</section>
 <section class="surface customForm"><h2>Review a saved plan</h2>
 <p>Use a local JSON file for multiple settings or rollout groups. Only services in this workspace are eligible.</p>
 <label class="dropPlan">Choose a plan<input type="file" id="planFile" accept=".json,application/json"></label>
 </section></div>
 <section class="surface"><div class="heading"><h2>Proposed settings</h2>${monitorLabel()}</div>
 <div id="planResult" aria-live="polite"><p>Preview the current template or choose a file to compare each change. No policy will be saved.</p></div></section></div>`;
}
function planBody(){
 const path=$('planRoute').value;
 function value(key){
  const field=$('plan-'+key);
  if(key!=='template'&&!field.value&&!field.validity.badInput)return {};
  if(!/^\d{1,7}$/.test(field.value)||Number(field.value)>1048576)throw Error('Invalid size');
  return {[path]:{max_bytes:Number(field.value)}};
 }
 return JSON.stringify({version:1,name:'portal-limits',tenant:'atlas',template:value('template'),overrides:value('customer'),
  waves:[[{service:'portal',profile_revision:data.profileRevision,policy_revision:data.revision,overrides:value('service')}]]});
}
function planDetails(review){
 const display=x=>x===null?'Inherit':Array.isArray(x)?x.join(', ')||'Any':String(x);
 const services=review.services.map(r=>`<div class="planService"><h3>Group ${r.wave} · ${esc(r.service)}</h3>
 <p>Profile ${r.profile_revision} · Policy ${r.policy_revision} · ${r.changed} changed</p>
 ${r.settings.map(f=>`<div class="planField"><b>${esc(f.route)} · ${esc(f.field.replaceAll('_',' '))}</b>
 <span class="badge ${f.changed?'amber':'teal'}">${f.changed?'Change':'Unchanged'}</span></div>
 ${dl([['Current',f.current===null?'Default':display(f.current)],['Template',display(f.template)],['Customer',display(f.customer)],
 ['Proposed',display(f.proposed)+' · '+f.source]])}`).join('')}</div>`).join('');
 return `<p>${esc(review.name)} · ${review.changed_services} of ${review.services.length} service${review.services.length===1?'':'s'} would change. Nothing applied.</p>
 ${services}${reviewedPlan?button('planFileSave','Save template plan','primary wide'):''}${button('planSave','Save review JSON','ghost wide')}`;
}
async function previewTemplate(file){
 if(!live||page!=='templates')return;
 const number=++planRequest;
 templateReview=null;
 $('planResult').textContent='Validating settings…';
 try{
  if(file&&file.size>131072)throw Error('Size limit');
  const body=file?await file.arrayBuffer():planBody();
  if(number!==planRequest||page!=='templates')return;
  const result=await customerRequest('template-preview',body);
  if(page!=='templates'||number!==planRequest)return;
  templateReview=result;reviewedPlan=file?null:JSON.parse(body);
  $('planResult').innerHTML=planDetails(result);
 }catch{
  if(page==='templates'&&number===planRequest)$('planResult').textContent=file?
    'Check the plan format, customer, routes and current profile and policy revisions. Plans are limited to 128 KiB.':
    'Choose whole numbers from 0 through 1048576 and check the current revision.';
 }
}
document.addEventListener('input',event=>{
 if(page==='templates'&&event.target.closest('#planFields')){
  planRequest++;templateReview=null;$('planResult').textContent='Settings changed. Preview again to review the result.';
 }
});
document.addEventListener('change',event=>{
 if(event.target.id==='planFile'&&event.target.files.length){
  const file=event.target.files[0];event.target.value='';previewTemplate(file);
 }
});
