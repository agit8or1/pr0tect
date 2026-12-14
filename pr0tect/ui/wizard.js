// Only a live disposable workspace can offer test listeners.
let onboarding=null,attentionOnly=false;
function needsReview(r){return Boolean(r.error||r.schedule_error||r.health?.attention||r.upstream_issues?.some(i=>i.state!=='maintenance'));}
function certNotice(h){
 if(!h?.certificate||h.certificate==='current')return '';
 const expired=h.certificate==='expired';
 return `<p class="certNotice">Approved certificate ${expired?'expired':'expires'} ${esc(timeLabel(h.expires))}. Verify the replacement with the service owner.</p>`;
}
async function saveHealthReport(){
 busy=true;
 try{
  const result=await customerRequest('service/status','{}');
  if(!Array.isArray(result.services))throw Error();
  data.services=result.services;
  const services=result.services.map(r=>{
   const h=r.health;
   const row={service:r.service,listener:r.port?'running':'stopped',attention:needsReview(r),
    state:r.error?'manual_check_failed':r.schedule_error?'schedule_failed':h?.state||'unchecked'};
   for(const field of ['requires','required_by','upstream_issues'])row[field]=r[field];
   if(h)for(const key of ['window','checked','last_good','reason','failures','failure_since','last_recovery_seconds','recent','expires','certificate','guidance'])row[key]=h[key];
   return row;
  });
  downloadLocal('service-health','json',{as_of:new Date().toISOString(),total:services.length,
   attention:services.filter(r=>r.attention).length,services});
  if(page==='service')render();
 }catch{toast('Could not refresh health results. No report saved.');}
 finally{busy=false;}
}
const healthLabels={unchecked:'Unchecked',maintenance:'Maintenance',healthy:'Healthy',failing:'First failure',down:'Down',paused:'Paused',unknown:'Unknown',stale:'Stale',stopped:'Checks off',recovered:'Recovered'};
const healthReasons={maintenance:'Checks suspended for maintenance',origin_tls:'Origin TLS failed',origin_unavailable:'Origin unavailable',certificate_changed:'Origin certificate changed',origin_status:'Origin status changed',gateway_tls:'Gateway TLS failed',gateway_unavailable:'Gateway unavailable',response_changed:'Gateway response differs',policy_mismatch:'Monitor decision changed',paused:'Traffic controls active',configuration_changed:'Configuration changed',timeout:'Check timed out',check_unavailable:'Check unavailable',ok:'Responses match',stopped:'Schedule stopped'};
function healthBadge(h){
 if(!h)return '';
 const tone=h.state==='healthy'?'teal':h.state==='down'?'coral':'amber';
 return `<span class="badge ${tone}">${esc(healthLabels[h.state]||'Unknown')}</span>`;
}
function healthLine(r){
 const h=r.health;
 if(r.error||r.schedule_error)return esc(r.error||r.schedule_error);
 if(!h)return 'Last manual check '+esc(timeLabel(r.checked))+' · HTTP '+r.status;
 if(h.state==='stale')return 'Last update '+esc(timeLabel(h.checked));
 return esc(healthReasons[h.reason]||'Check unavailable')+' · '+esc(timeLabel(h.checked))+' · every '+h.interval+'s';
}
function windowText(h){
 const w=h?.window;
 if(w?.invalid)return 'Invalid maintenance window · checks continue';
 return w?(w.active?'Maintenance until '+timeLabel(w.end):'Maintenance scheduled for '+timeLabel(w.start)):'';
}
function planWindow(id){
 const row=data.services.find(r=>r.service===id);
 if(!row?.health)return;
 const w=row.health.window;
 show('Planned maintenance',`<h2>${esc(row.hostname)}</h2>
 <p>Pause checks for this service only. Traffic continues. When the window ends, the monitor checks the service again. Turning checks off or stopping this demo monitor cancels the window.</p>
 ${w?(w.invalid?'<p>Invalid window. Automatic checks continue.</p>':dl([['Status',w.active?'Active':'Scheduled'],['Start',timeLabel(w.start)],['End',timeLabel(w.end)]]))+
 button('wizard:maintenance:'+id+':cancel',w.active?'End maintenance now':'Cancel window','primary wide'):
 `<div class="windowForm"><label>Start time in UTC<input type="datetime-local" id="windowStart"></label>
 <small>Leave blank to start now or choose a time within 30 days.</small>
 <label>Duration in minutes<input id="windowMinutes" type="number" min="1" max="1440" step="1" value="30" required></label>
 ${button('wizard:maintenance:'+id+':save','Schedule maintenance','primary wide')}</div>`}
 <p role="alert" id="windowError"></p>${button('wizard:health:'+id,'Back to health history')}`);
}
function serviceHealth(id){
 const r=data.services.find(x=>x.service===id);
 if(!r?.port)return;
 const h=r.health;
 show('Automatic health checks',`<div class="heading"><b>${esc(r.hostname)}</b>${healthBadge(h)}</div>
 <p>Compare GET ${esc(r.path)} directly and through the live gateway. A failed automatic check leaves the listener running. Stopping the monitor clears this schedule.</p>
 <div class="healthChoices">${[[0,'Off'],[30,'30 sec'],[60,'1 min'],[300,'5 min']].map(([n,label])=>button('wizard:schedule:'+id+':'+n,label,(h?.interval||0)===n?'primary':'ghost')).join('')}</div>
 ${h?`<div class="windowAction">${button('wizard:plan:'+id,h.window?'Manage maintenance':'Plan maintenance')}<small>${esc(windowText(h))}</small></div>`:''}
 ${h?.guidance?`<p class="healthAdvice">${esc(h.guidance)}</p>`:''}
 ${certNotice(h)}
 ${h?dl([[h.state==='maintenance'?'Last update':'Last check',timeLabel(h.checked)],
 ['Recent checks',h.recent?.total?h.recent.passed+' of '+h.recent.total+' passed':'No samples'],
 ...(h.failure_since?[['First failure',timeLabel(h.failure_since)]]:[]),
 ...(h.last_recovery_seconds!=null?[['Last recovery',h.last_recovery_seconds+' s after first failure']]:[]),
 ...(h.expires?[['Approved certificate expires',timeLabel(h.expires)]]:[]),['Last success',h.last_good?timeLabel(h.last_good):'None'],['Result',healthReasons[h.reason]||'Unavailable'],['Consecutive failures',h.failures??'Unknown'],['Check duration',h.ms==null?'Unknown':h.ms+' ms']])+(h.window?.active?'':button('wizard:check:'+id,'Check now','primary wide'))+
 '<h3>Recent changes</h3>'+(h.history||[]).map(e=>`<div class="setting"><div class="grow"><b>${esc(healthLabels[e.event]||'Unknown')}</b><small>${esc(healthReasons[e.reason])} · ${esc(timeLabel(e.at))}</small></div></div>`).join(''):'<p>Automatic checks are off. Choose an interval to run the first check now.</p>'}`);
}
let serviceRefresh=false,serviceVersion=0;
async function refreshMonitors(){
 if((data.protection&&page==='service')||!live||!data.services||!['service','labServices'].includes(page)||busy||serviceRefresh||document.hidden||$('sheet').open)return;
 const version=serviceVersion;
 serviceRefresh=true;
 try{
  const result=await customerRequest('service/status','{}');
  if(version!==serviceVersion||!['service','labServices'].includes(page)||busy||!result.services)return;
  const changed=JSON.stringify(data.services)!==JSON.stringify(result.services);
  const prior=new Map(data.services.map(r=>[r.service,r.health?.state]));
  data.services=result.services;
  const panel=$('monitorList');
  if(panel&&(changed||panel.dataset.error)){
   const notices=[];
   for(const r of data.services){
    const previous=prior.get(r.service);
    if(r.health?.state==='down'&&previous!=='down')notices.push(r.service+' is down');
    if(r.health?.state==='healthy'&&['down','failing'].includes(previous))notices.push(r.service+' recovered');
   }
   panel.outerHTML=serviceList();
   if(notices.length)toast(notices.join(' · '));
  }
 }catch{
  const panel=$('monitorList');
  if(panel&&version===serviceVersion){
   panel.dataset.error='yes';
   $('monitorMessage').textContent='Refresh failed. Showing last known results. Check the dashboard connection.';
   panel.querySelectorAll('[data-health]').forEach(el=>el.textContent='Status unknown');
  }
 }finally{serviceRefresh=false;}
}
if(live&&data.services)window.setInterval(refreshMonitors,5000);
function upstreamNotes(row){
 return (row.upstream_issues||[]).map(i=>`<small class="depNote">${i.direct?'Dependency':'Indirect dependency'} · ${esc(i.service)} · ${esc(healthLabels[i.state]||'Unknown')}</small>`).join('');
}
function editDependencies(id){
 const row=data.services.find(r=>r.service===id);
 if(!row)return;
 const choices=data.services.filter(r=>r.service!==id).map(r=>{
  const state=r.error||r.schedule_error?'unknown':r.health?.state||'unchecked';
  return `<label class="depOption"><input type="checkbox" name="dependency" value="${esc(r.service)}" ${row.requires.includes(r.service)?'checked':''}>
  <span class="grow"><b>${esc(r.service)}</b><small>${esc(r.hostname)}</small></span><small>${esc(healthLabels[state]||'Unknown')}</small></label>`;
 }).join('');
 show('Service dependencies',`<h2>${esc(row.service)}</h2>
 <p>Select services that ${esc(row.service)} needs. A problem upstream may explain an outage. Each monitor keeps its own result and alerts.</p>
 <div id="depChoices">${choices}</div>
 ${row.required_by.length?'<h3>Required by</h3><p>'+esc(row.required_by.join(', '))+'</p>':''}
 ${upstreamNotes(row)}
 <p role="alert" id="depError"></p>${button('wizard:dependencies:'+id,'Save dependencies','primary wide')}`);
}
async function runMailLab(){
 busy=true;
 show('Mail checks','<p role="status" id="mailBusy">Testing three local mail protocols…</p>');
 try{
  const result=await customerRequest('service/mail','{}');
  if(!$('sheet').open||!$('mailBusy'))return;
  if(!result.passed)throw Error();
  const {smtp,imap,pop3}=result.protocols;
  const timings=(p)=>dl([['Login including TLS',p.login_ms+' ms'],['Sync one item',p.sync_ms+' ms']]);
  show('Mail checks',`<div class="heading"><h2>Local mail lab</h2><span class="badge teal">Passed</span></div>
  <p>No external mail was sent. The relay sees connection metadata only.</p>
  <h3>SMTP</h3>
  ${dl([['STARTTLS',smtp.tls],['Invalid commands',smtp.sequence_refusals+' refused'],['Simulated queue delay','Detected and cleared']])}
  <h3>IMAP · ${esc(imap.tls)}</h3>${timings(imap)}
  <h3>POP3 · ${esc(pop3.tls)}</h3>${timings(pop3)}
  <p>Times reflect a temporary mailbox on this device.</p>
  ${button('wizard:mail','Run again','primary wide')}`);
 }catch{
  if($('sheet').open&&$('mailBusy'))show('Mail checks','<p role="alert">Local mail check failed.</p>'+button('wizard:mail','Retry','primary wide'));
 }finally{busy=false;}
}
async function runDnsLab(){
 busy=true;
 show('DNS checks','<p role="status" id="dnsBusy">Checking UDP, TCP and the local policy…</p>');
 try{
  const result=await customerRequest('service/dns','{}');
  if(!$('sheet').open||!$('dnsBusy'))return;
  if(!result.passed)throw Error();
  const r=result;
  show('DNS checks',`<div class="heading"><h2>Local DNS lab</h2><span class="badge teal">Passed</span></div>
  <p>${r.udp+r.tcp} exchanges with a temporary resolver on this device. No external DNS requests were sent.</p>
  <h3>Transport</h3>
  ${dl([['UDP',r.udp+' exchanges'],['TCP',r.tcp+' exchanges'],['Extended UDP reply',r.edns_bytes.toLocaleString()+' bytes']])}
  <h3>Policy and reply checks</h3>
  ${dl([['Unapproved type',r.refused+' refused'],['Wrong reply ID',r.mismatched+' rejected'],['Large reply','Retried over TCP'],['Complete answer',r.answers+' records · '+r.retry_bytes.toLocaleString()+' bytes']])}
  <p>The test listeners have closed. Your DNS settings are unchanged.</p>
  ${button('wizard:dns','Run again','primary wide')}`);
 }catch{
  if($('sheet').open&&$('dnsBusy'))show('DNS checks','<p role="alert">Could not verify the local resolver. Check UDP and TCP availability, then retry.</p>'+button('wizard:dns','Retry','primary wide'));
 }finally{busy=false;}
}
function serviceList(){
 const queue=data.services.filter(needsReview);
 const rows=attentionOnly?queue:[...queue,...data.services.filter(r=>!needsReview(r))];
 return `<section class="surface onboard" id="monitorList"><div class="heading monitorHeading"><h2>Service monitors</h2>
 <div class="wizActions">${button('wizard:mail','Test mail')}${button('wizard:dns','Test DNS')}${button('wizard:new','+ Add service','primary')}</div></div>
 <p id="monitorMessage" role="status">Atlas · Local HTTPS lab · Additional monitors last until this demo closes.</p>
 ${data.services.length?`<div class="monitorTools">
 ${button('wizard:all','All · '+data.services.length,attentionOnly?'ghost':'primary')}
 ${button('wizard:attention','Needs attention · '+queue.length,attentionOnly?'primary':'ghost')}
 ${button('wizard:report','Save JSON')}</div>`:''}
 ${attentionOnly&&!rows.length?'<p>No monitors need attention.</p>':''}
 ${rows.map(r=>`<div class="setting"><span class="tile">${icon('server')}</span>
 <div class="grow"><b>${esc(r.hostname)}</b> <span class="badge ${r.port?'teal':'muted'}">${r.port?'Monitoring':'Stopped'}</span>
 <small>${esc(r.service)} · GET ${esc(r.path)} · ${r.port?'127.0.0.1:'+r.port:'No listener'}</small>
 <div data-health>${healthBadge(r.health)}<small>${healthLine(r)}</small><small>${esc(windowText(r.health))}</small>${certNotice(r.health)}</div>${upstreamNotes(r)}</div>
 <div class="wizActions">${data.services.length>1?button('wizard:links:'+r.service,'Dependencies'+(r.requires?.length?' · '+r.requires.length:'')):''}${r.port?button('wizard:health:'+r.service,r.health?'Health history':'Auto checks')+(r.health?.window?.active?'':button('wizard:retest:'+r.service,'Test again'))+button('wizard:stop:'+r.service,'Stop'):button('wizard:start:'+r.service,'Start & test')}</div></div>`).join('')}</section>`;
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
  <label>Automatic checks after startup<select id="ws-interval">
  <option value="0">Off</option><option value="30">Every 30 seconds</option>
  <option value="60">Every minute</option><option value="300">Every 5 minutes</option></select></label>
  <small>When enabled, compare the approved path immediately and repeat until the monitor stops.</small>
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
 </section><section class="surface"><h2>Local test only</h2><p>All three server profiles use the same synthetic HTTPS origin. These results do not verify a public route or enable blocking. ${data.managed?'Service settings, schedules and dependencies survive restarts. Maintenance windows and history reset.':'The demo discards changes when it closes.'}</p></section></div></div>`;
}
async function wizardAction(action,id,seconds){
 if(!live||!data.services||busy)return;
 if(action==='mail'){serviceVersion++;await runMailLab();return;}
 if(action==='dns'){serviceVersion++;await runDnsLab();return;}
 if(action==='report'){serviceVersion++;await saveHealthReport();return;}
 if(action==='all'||action==='attention'){attentionOnly=action==='attention';render();return;}
 if(action==='links'){editDependencies(id);return;}
 if(action==='plan'){planWindow(id);return;}
 if(action==='health'){serviceHealth(id);return;}
 serviceVersion++;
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
 if(action==='dependencies')payload.requires=Array.from(document.querySelectorAll('#depChoices input:checked'),el=>el.value);
 if(action==='maintenance'){
  payload.minutes=0;
  if(seconds==='save'){
   if(!$('windowMinutes').reportValidity()||!$('windowStart').reportValidity())return;
   payload.minutes=Number($('windowMinutes').value);
   const start=$('windowStart').value;
   if(start)payload.start=start+':00Z';
  }
 }
 if(action==='schedule')payload.seconds=Number(seconds);
 if(action==='next'){
  if(!w.step){
   for(const k of Object.keys(w.fields)){
    const el=$('ws-'+k);if(!el.reportValidity())return;
    w.fields[k]=el.value.trim();
   }
   w.step=1;w.error='';render();return;
  }
  action=w.step===1?'test':'save';
  payload=action==='test'?w.fields:{ticket:w.result.ticket,seconds:Number($('ws-interval').value)};
  w.waiting=true;w.error='';render();
 }
 busy=true;
 try{
  const response=await fetch('/api/service/'+action,{method:'POST',headers:{'Content-Type':'application/json','X-pr0tect-session':data.token},body:JSON.stringify(payload)});
  if(!response.ok)throw Error();
  const result=await response.json();
  if(result.error){
   if(action==='dependencies'&&$('depError'))$('depError').textContent=result.error;
   else if(action==='maintenance'&&$('windowError'))$('windowError').textContent=result.error;
   else if(w&&page==='addService'){w.error=result.error;w.step=1;w.result=null;}else toast(result.error);
  }else if(action==='test'){
   w.result=result;w.step=2;
  }else{
   data.services=result.services;
   if(action==='save'){attentionOnly=false;onboarding=null;if(page==='addService')visit('service');}
   const item=data.services.find(r=>r.service===(id||w?.fields.service));
   if(action==='dependencies'){
    if($('sheet').open&&$('depChoices'))$('sheet').close();
    toast('Dependencies saved.');
   }else if(['maintenance','schedule','check'].includes(action)){
    if($('sheet').open)$('sheet').close();
    if(page==='service')serviceHealth(id);
    if(action==='maintenance'&&item?.health?.window)toast(windowText(item.health));
    else toast(item?.schedule_error||(item?.health?healthLabels[item.health.state]:'Automatic checks off.'));
   }else if(action==='save'&&item?.health)toast('Service saved. Automatic checks · '+healthLabels[item.health.state]);
   else toast(item?.error||item?.schedule_error||(action==='stop'?'Monitor stopped.':action==='save'?'Service saved and monitoring.':'Health check passed.'));
  }
 }catch{
  const msg='Could not confirm the result. Reload Services to check the current state.';
  if(w&&page==='addService'){w.error=msg;w.step=1;}else toast(msg);
 }finally{
  busy=false;if(w)w.waiting=false;
  if(page==='service'||page==='addService')render();
 }
}

// Managed listeners are separate from the Atlas demonstrations.
let liveReview=null, livePending=false, liveEdit=null;
function liveSummary(s){
 return '<p><b>'+esc(s.host)+':'+s.port+'</b> → '+esc(s.address)+':'+s.upstream+' · TLS name '+esc(s.identity)+'</p>'+
 '<p>Allow '+esc(s.allow)+' · Deny '+esc(s.deny||'none')+' · '+s.rate+' connections/min per IP'+
 (s.kind==='https'?' · '+esc(s.methods):' · TLS relay')+'</p>'+
 '<small>Certificate expires '+esc(s.expires)+' · SHA-256 <code>'+esc(s.fingerprint)+'</code></small>';
}
function liveServices(){
 const p=data.protection, rows=p.services;
 const actions=(s,k,t)=>button('protect:'+k+':'+s.name,t);
 return '<div class="titlebar"><div><h1>Protected services</h1><p>Live listeners on '+esc(p.bind)+' · Counters since start</p></div>'+
 '<div class="wizActions">'+button('protect:status','Refresh')+button('protect:new','+ Add service','primary')+'</div></div>'+
 (p.failed.length?'<p class="notice">Could not restore '+esc(p.failed.join(', '))+'. Check saved certificates and service files.</p>':'')+
 (rows.map(s=>'<section class="surface realRoute"><div class="heading"><h2>'+esc(s.name)+'</h2><span class="badge '+(s.running?'teal':'muted')+'">'+(s.running?'Listening':'Stopped')+'</span></div>'+
 liveSummary(s)+'<p>'+esc(s.error)+'</p><div class="sensorStats">'+['forwarded','blocked','errors'].map(k=>'<div><strong>'+(s.counts[k]||0)+'</strong>'+k+'</div>').join('')+'</div>'+
 '<div class="wizActions">'+actions(s,'probe','Test origin')+actions(s,'certificate','Download certificate')+
 (s.running?actions(s,'stop','Stop'):actions(s,'start','Test & start')+actions(s,'edit','Edit')+actions(s,'remove','Remove'))+'</div></section>').join('')||
 '<section class="surface realRoute"><h2>No live listeners</h2><p>Add an HTTPS application or an immediate TLS service. Test the origin before routing clients through this VM.</p></section>')+
 '<section class="surface realRoute"><h2>Route clients through pr0tect</h2><p>Point DNS or firewall NAT at the listener. Restrict direct origin access to the gateway. Only connections through this VM are filtered. Keep management port 8787 private.</p>'+
 button('visit:labServices','Open synthetic service lab')+'</section>';
}
function liveWizard(){
 const back=button('service','Back to services');
 if(liveReview)return '<div class="titlebar"><h1>Review live service</h1>'+back+'</div><section class="surface realRoute"><h2>'+esc(liveReview.result)+'</h2>'+
 liveSummary(liveReview.service)+'<p>Enabling opens this port on '+esc(data.protection.bind)+' and saves the configuration across restarts. This test does not verify your external DNS or firewall.</p>'+
 button('protect:enable','Enable protection','primary')+'</section>';
 const field=(k,t,v='',type='text')=>'<label>'+t+'<input id="lr-'+k+'" type="'+type+'" value="'+esc(liveEdit?.[k]??v)+'" autocomplete="off"></label>';
 return '<div class="titlebar"><h1>'+(liveEdit?'Edit stopped service':'Add a live service')+'</h1>'+back+'</div><div class="split realRoute">'+
 '<section class="surface"><h2>1. Listener and origin</h2><div class="customForm">'+
 field('name','Service ID · lowercase, digits, hyphens')+
 '<label>Protocol<select id="lr-kind"><option value="https">HTTPS · HTTP/1.1</option><option value="tls">TLS relay · immediate TLS with SNI</option></select></label>'+
 field('host','Client-facing DNS name')+field('port','VM listener port','8443','number')+field('address','Private origin IPv4')+
 field('upstream','Origin TLS port','443','number')+field('identity','Origin certificate DNS name · defaults to client name')+
 field('path','HTTPS health path · GET','/')+'</div><p>HTTPS supports 1 MiB requests and 4 MiB responses. No upgrades, streaming or compressed requests. TLS relay terminates and re-encrypts traffic without inspecting application data. No STARTTLS or client certificates.</p></section>'+
 '<section class="surface"><h2>2. Access and certificates</h2><div class="customForm">'+
 field('allow','Allow IPv4 addresses or CIDRs · required')+field('deny','Deny IPv4 addresses or CIDRs · optional')+
 field('rate','Connections per minute per IP','120','number')+field('methods','Allowed HTTPS methods','GET HEAD POST')+
 field('ca','Optional origin CA bundle · PEM','','file')+field('cert','Listener certificate chain · PEM','','file')+
 field('key','Matching unencrypted private key · PEM','','file')+'</div>'+
 '<p>Use a trusted management connection. '+(liveEdit?'Blank file fields retain the existing certificates and key.':'Leave the listener files blank to generate a 90-day self-signed certificate for private testing.')+' Verify its fingerprint before trusting it. Keys stay on this VM.</p>'+
 '<p id="lr-result" role="status"></p>'+button('protect:test','Test origin & review','primary')+'</section></div>';
}
async function protectAction(key,name){
 if(livePending||!data.protection)return;
 if(key==='new'||key==='edit'){
  liveEdit=key==='edit'?data.protection.services.find(s=>s.name===name):null;
  liveReview=null;visit('liveWizard');
  if(liveEdit){$('lr-name').readOnly=true;$('lr-kind').value=liveEdit.kind;}
  return;
 }
 if(['remove','stop'].includes(key)&&!window.confirm((key==='remove'?'Delete the saved configuration and key for ':'Disconnect clients and stop ')+name+'?'))return;
 livePending=true;
 const previous=page;
 try{
  let body=name?{name}:{};
  if(key==='test'){
   for(const k of ['name','kind','address','identity','host','path','port','upstream','allow','deny','rate','methods']){
    const v=$('lr-'+k).value.trim();
    body[k]=['port','upstream','rate'].includes(k)?Number(v):v;
   }
   body.identity=body.identity||body.host;
   for(const k of ['ca','cert','key']){
    const file=$('lr-'+k).files[0];
    if(file&&file.size>32768)throw Error('Each PEM file must be under 32 KiB.');
    body[k]=file?await file.text():'';
   }
   $('lr-result').textContent='Verifying origin and certificates…';
   if(liveEdit)key='revise';
  }
  if(key==='enable')body={ticket:liveReview.ticket};
  const r=await customerRequest('live/'+key,JSON.stringify(body));
  if(r.error)throw Error(r.error);
  if(r.services)data.protection=r;
  if(page!==previous)return;
  if(key==='test'||key==='revise'){liveReview=r;render();return;}
  if(key==='certificate'){downloadLocal(name,'pem',r.pem);return;}
  liveReview=null;visit('service');
  if(r.result)toast(r.result);
 }catch(e){
  if($('lr-result'))$('lr-result').textContent=e.message;
  else toast(e.message);
 }finally{livePending=false;}
}
