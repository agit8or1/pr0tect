// Only a live disposable workspace can offer test listeners.
let onboarding=null;
function serviceList(){
 return `<section class="surface onboard"><div class="heading"><h2>Service monitors</h2>
 ${button('wizard:new','+ Add service','primary')}</div>
 <p>Atlas · Local HTTPS lab · Additional monitors last until this demo closes.</p>
 ${data.services.map(r=>`<div class="setting"><span class="tile">${icon('server')}</span>
 <div class="grow"><b>${esc(r.hostname)}</b> <span class="badge ${r.port?'teal':'muted'}">${r.port?'Monitoring':'Stopped'}</span>
 <small>${esc(r.service)} · GET ${esc(r.path)} · ${r.port?'127.0.0.1:'+r.port:'No listener'}</small>
 <small>${r.error?esc(r.error):'Last check '+esc(timeLabel(r.checked))+' · HTTP '+r.status}</small></div>
 <div class="wizActions">${r.port?button('wizard:retest:'+r.service,'Test again')+button('wizard:stop:'+r.service,'Stop'):button('wizard:start:'+r.service,'Start & test')}</div></div>`).join('')}</section>`;
}
function wizardPage(){
 const w=onboarding;
 if(!w||!live||!data.services)return '<p>Open the live lab to add a service.</p>';
 const f=w.fields,r=w.result;
 const field=(key,label,max)=>`<label>${label}<input id="ws-${key}" autocomplete="off" maxlength="${max}" value="${esc(f[key])}" required></label>`;
 const choose=(key,label,list)=>`<label>${label}<select id="ws-${key}">${list.map(v=>`<option ${v===f[key]?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
 const index=w.step;
 const title=['Service details','Connection test','Review and start'][index];
 const summary=dl([['Service',f.service],['Owner',f.owner],['Server',f.product+' · '+f.build],['Gateway',f.hostname],['Origin',data.origin],['Route','GET '+f.path]]);
 let content='';
 if(!index){
  content=`<h2>Which service do you want to monitor?</h2><p>Choose a unique name and the host clients will use in this lab.</p>
  <div class="customPair">${field('service','Service ID',63)}${field('owner','Owner',120)}</div>
  ${field('hostname','Gateway hostname',253)}<small>Use a .test or .example name. No DNS changes will be made.</small>
  <div class="customPair">${choose('product','Web server',['IIS','Apache','Nginx'])}${field('build','Observed build',120)}</div>
  ${choose('path','Health check path',['/preview','/_pr0tect_lab/ready','/redirect'])}
  <small>Choose a stable 2xx response. The redirect example demonstrates a failed check.</small>`;
 }else if(index===1){
  content=`<h2>Test before saving</h2><p>pr0tect will send requests directly to the synthetic origin and through a temporary HTTPS monitor.</p>
  ${['Verify TLS trust, hostname and expiry','Compare status and response body','Reject an unrelated host and confirm the audit entry','Compare six web workflows, including a 256 KiB test upload'].map((s,i)=>`<div class="setting"><span class="tile">${i+1}</span><span class="grow">${s}</span></div>`).join('')}`;
 }else{
  content=`<div class="heading"><h2>Test results</h2><span class="badge teal">Passed</span></div>
  ${[['Origin certificate','Trusted · expires '+r.expires.slice(0,10)],['Direct and gateway responses','HTTP '+r.status+' · bodies match'],['Unrelated hostname','HTTP '+r.refused+' · refused'],['Monitor decision','Recorded without a rule match'],['Compatibility',r.workflows.length+' of 6 passed']].map(([k,v])=>`<div class="setting"><span class="tile">${icon('ok')}</span><div class="grow"><b>${k}</b><small>${esc(v)}</small></div></div>`).join('')}
  <details><summary>Workflows and certificate details</summary><p>${r.workflows.map(esc).join(' · ')}</p><small>SHA-256</small><code>${esc(r.fingerprint)}</code></details>
  <p>Saving starts a local monitor and checks the route again. Approval expires in two minutes.</p>`;
 }
 return `<div class="crumb">${headerLink('service','Services')}Add service</div>
 <div class="titlebar"><div><div class="headline"><h1>Add service</h1>${monitorLabel()}</div><p>Atlas · Step ${index+1} of 3 · ${title}</p></div></div>
 <div class="wizSteps">${['Details','Test','Review'].map((s,i)=>`<span class="${i<=index?'reached':''}" ${i===index?'aria-current="step"':''}>${i+1} &nbsp; ${s}</span>`).join('')}</div>
 <div class="split onboard"><section class="surface customForm">${content}
 <div role="status" aria-live="polite" id="wizStatus">${w.error?`<div class="notice">${esc(w.error)}</div>`:''}</div>
 <div class="wizActions">${w.waiting?'<span class="badge blue">Checking the gateway…</span>':button('wizard:cancel','Cancel')+(index?button('wizard:back',index===2?'Edit details':'Back'):'')+button('wizard:next',['Continue','Run tests','Save & start monitor'][index],'primary')}</div>
 </section><div class="stack"><section class="surface"><h2>${index?'Configuration':'What will change'}</h2>
 ${index?summary:'<p>A separate listener will monitor GET and HEAD on the selected path. Existing services keep their own settings.</p>'}
 </section><section class="surface"><h2>Local test only</h2><p>All three server profiles use the same synthetic HTTPS origin. These results do not verify a public route or enable blocking. The demo discards changes when it closes.</p></section></div></div>`;
}
async function wizardAction(action,id){
 if(!live||!data.services||busy)return;
 if(action==='new'){
  const name='app-'+(data.services.length+1);
  onboarding={step:0,fields:{service:name,owner:'Web operations',hostname:name+'.atlas.example',product:'IIS',build:'demo-1',path:'/preview'}};
  visit('addService');return;
 }
 const w=onboarding;
 if((action==='cancel'||action==='back')&&w?.result){
  busy=true;
  try{
   const res=await fetch('/api/service/cancel',{method:'POST',headers:{'Content-Type':'application/json','X-pr0tect-session':data.token},body:JSON.stringify({ticket:w.result.ticket})});
   if(!res.ok||!(await res.json()).cancelled)throw Error();
  }catch{toast('Cancellation unconfirmed. The review expires after two minutes.');}
  finally{busy=false;}
 }
 if(action==='cancel'){onboarding=null;visit('service');return;}
 if(action==='back'){w.step=0;w.result=null;w.error='';render();return;}
 let payload={service:id};
 if(action==='next'){
  if(!w.step){
   for(const k of Object.keys(w.fields)){
    const el=$('ws-'+k);if(!el.reportValidity())return;
    w.fields[k]=el.value.trim();
   }
   w.step=1;w.error='';render();return;
  }
  action=w.step===1?'test':'save';
  payload=action==='test'?w.fields:{ticket:w.result.ticket};
  w.waiting=true;w.error='';render();
 }
 busy=true;
 try{
  const response=await fetch('/api/service/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-pr0tect-session':data.token},body:JSON.stringify(payload)});
  if(!response.ok)throw Error();
  const result=await response.json();
  if(result.error){
   if(w&&page==='addService'){w.error=result.error;w.step=1;w.result=null;}else toast(result.error);
  }else if(action==='test'){
   w.result=result;w.step=2;
  }else{
   data.services=result.services;
   if(action==='save'){onboarding=null;if(page==='addService')visit('service');}
   const item=data.services.find(r=>r.service===(id||w?.fields.service));
   toast(item?.error||(action==='stop'?'Monitor stopped.':action==='save'?'Service saved and monitoring.':'Health check passed.'));
  }
 }catch{
  const msg='Could not confirm the result. Reload Services to check the current state.';
  if(w&&page==='addService'){w.error=msg;w.step=1;}else toast(msg);
 }finally{
  busy=false;if(w)w.waiting=false;
  if(page==='service'||page==='addService')render();
 }
}
