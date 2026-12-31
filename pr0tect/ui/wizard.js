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
 if(!live||!data.services||page!=='service'||busy||serviceRefresh||document.hidden||$('sheet').open)return;
 const version=serviceVersion;
 serviceRefresh=true;
 try{
  const result=await customerRequest('service/status','{}');
  if(version!==serviceVersion||page!=='service'||busy||!result.services)return;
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
 <div class="wizActions">${button('wizard:mail','Test mail')}${button('wizard:dns','Test DNS')}${button('wizard:new',data.web?'+ Add lab monitor':'+ Add service','primary')}</div></div>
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

// Installed Web services have their own routes, counts and actions.
let webTicket=null, webBusy=false;
const webMethods=r=>r.profile==='forms'?'GET, HEAD and POST':'GET and HEAD';
const webPolicy=r=>webMethods(r)+' · Up to 64 KiB per request body'+(r.rules?.length?' · '+r.rules.length+' request rules':'')+(r.sources?' · Source controls active':'')+(r.screen?' · Basic request indicators':'');
function webProbeAdvice(status){
 if(status<300)return '';
 if([301,302,303,307,308].includes(status))return 'Redirect received. The check did not follow it. Verify the destination in a browser.';
 if(status===401||status===403)return 'Access restricted. The check sent no credentials. Test an authorized sign-in.';
 if(status===404)return 'The selected path was not found. Verify the site name or use a known health endpoint.';
 if(status===405)return 'The selected endpoint may not support HEAD. Choose a known health endpoint, or verify the application separately from a test client.';
 if(status===429)return 'Rate limited. Wait before checking again and review server limits.';
 return 'Check the site name and server logs before directing clients here.';
}
function webCertificate(r,asOf){
 const date=esc(r.expires);
 const days=(Date.parse(r.expires)-Date.parse(asOf.slice(0,10)))/86400000;
 const label='Gateway certificate expires '+date+' UTC';
 if(!Number.isFinite(days))return 'Check the gateway certificate expiry manually.';
 if(days<0||r.problem?.startsWith('Gateway certificate expired'))return '<strong role="alert">Gateway certificate expired '+date+' UTC.</strong>';
 if(days>30)return label;
 const when=days===0?'today':days===1?'tomorrow':'in '+days+' days';
 return '<strong>'+label+' ('+when+').</strong> Check issuer delivery or use Replace certificate before expiry.';
}
function webHealth(r){
 const checked=r.checked_at?' · '+esc(timeLabel(r.checked_at)):'';
 let label='Status unknown', tone='amber', result='Waiting for the first automatic check. Choose Check server to test now.';
 if(!r.running){label='Checks inactive';result='Restore the listener before relying on automatic checks.';}
 else if(r.check_state==='stale'){label='Status unknown · Check stale';result='No completed check in the last three minutes. Choose Check server to retry.';}
 else if(r.check_state==='failed'){label='Check failed';tone='coral';result=esc(r.check_error||'Could not verify the destination. Choose Check server to retry.');}
 else if(r.check_state==='responding'){label='Destination responding';tone='teal';result='Last check · HTTP '+esc(r.checked)+' · The root path answered.';}
 else if(r.check_state==='review'){label='Review destination response';result='Last check · HTTP '+esc(r.checked)+' · '+webProbeAdvice(r.checked);}
 const traffic=r.last?'Last client request · '+esc(timeLabel(r.last)):
  r.running?'No client requests seen. Choose Verify client traffic to check your test connection.':'Client traffic unknown. Restore the listener first.';
 return `<p><span class="badge ${tone}">${label}</span> · ${result}${checked}</p><p>${traffic}</p>`;
}
// This observation reads counters only. It never probes the website or
// changes a policy. A paused/restarted listener cannot reuse a baseline.
let webObservation=null;
const watchCounters=['received','delivered','blocked','errors'];
function watchDifference(row,baseline){
 if(!row?.running)return {state:'inactive'};
 if(typeof row.instance!=='string'||!row.instance||watchCounters.some(k=>!Number.isSafeInteger(row[k])||row[k]<0))return {state:'unknown'};
 if(!baseline)return {state:'ready',delta:Object.fromEntries(watchCounters.map(k=>[k,0]))};
 if(row.instance!==baseline.instance||watchCounters.some(k=>row[k]<baseline[k]))return {state:'changed'};
 return {state:'ready',delta:Object.fromEntries(watchCounters.map(k=>[k,row[k]-baseline[k]]))};
}
function watchCurrent(w){return w&&webObservation===w&&page==='web'&&$('sheet').open&&$('watchDetails')===w.panel;}
function openWebWatch(id){
 const row=data.web.routes.find(r=>r.id===id);
 if(!row?.running)return;
 show('Verify client traffic',`<p>Watch one service while you open it from an isolated test client. pr0tect does not send any requests to the service itself.</p>
 <p id="watchMessage" role="status">Getting a fresh starting count…</p><div id="watchDetails"></div>
 <div class="wizActions">${button('web:watch-refresh','Refresh now')}${button('web:watch-reset','Start new observation')}</div>`);
 webObservation={id,panel:$('watchDetails'),baseline:null,busy:false,ended:false};
 refreshWebWatch();
}
async function refreshWebWatch(reset=false){
 const w=webObservation;
 if(!watchCurrent(w)||w.busy||(!reset&&w.ended)||document.hidden)return;
 if(reset){w.baseline=null;w.ended=false;$('watchMessage').textContent='Getting a fresh starting count…';w.panel.innerHTML='';}
 w.busy=true;
 try{
  const result=await customerRequest('web/status','{}');
  if(!watchCurrent(w))return;
  if(!Array.isArray(result.routes)||typeof result.address!=='string'||typeof result.as_of!=='string')throw Error();
  const row=result.routes.find(r=>r.id===w.id), value=watchDifference(row,w.baseline);
  if(value.state!=='ready'){
   const message=value.state==='inactive'?'The listener is no longer active. Close this panel and refresh Web services.':
    value.state==='changed'?'Listener restarted or its counters reset. Start a new observation.':'Current status unknown. Refresh now to retry.';
   w.ended=value.state!=='unknown';
   $('watchMessage').textContent=message;w.panel.innerHTML='';return;
  }
  if(!w.baseline)w.baseline={instance:row.instance,...Object.fromEntries(watchCounters.map(k=>[k,row[k]])),at:result.as_of};
  const delta=value.delta, url=row.protocol+'://'+row.host+':'+row.listen+'/';
  const message=delta.received?'Client requests reached this listener during the observation.':
   delta.errors?'No accepted HTTP request yet; request errors increased. Check client routing, TLS, hostname and limits.':'Waiting for a client request. Open the test address after the starting count is ready.';
  if($('watchMessage').textContent!==message)$('watchMessage').textContent=message;
  w.panel.innerHTML=`<h3>${esc(row.host)}</h3>
 <p>On your isolated test client, arrange test-only name resolution for <b>${esc(row.host)}</b> to <b>${esc(result.address)}</b> (not the destination). Then open this address in a browser:</p>
 <p><code>${esc(url)}</code></p>
 <p>${row.protocol==='http'?'HTTP is unencrypted. Do not send credentials.':'Verify the certificate and hostname in the browser. Do not bypass certificate warnings.'} Use a normal test page or request; this panel does not change DNS, firewall rules or routing.</p>
 ${dl([['Current protection',row.mode==='block'?'Blocking':'Monitoring only'],['Starting count at',timeLabel(w.baseline.at)],['Last update',timeLabel(result.as_of)],['Accepted HTTP requests',delta.received],['Responses relayed',delta.delivered],['Denied by policy',delta.blocked],['Other errors',delta.errors]])}
 <p>These are changes in independent counters, not a transaction trace. Other clients and in-flight requests can also change them. A positive count does not identify your test request or prove application correctness. Destination health checks and demo traffic are excluded.</p>
 <p>Results refresh every three seconds while the panel is visible. Close this panel and choose Refresh to update the services list. If no request appears, verify the test client uses the name and port above, not the destination directly.</p>`;
 }catch{
  if(watchCurrent(w)){$('watchMessage').textContent='Current status unknown. Could not refresh. Refresh now to retry.';w.panel.innerHTML='';}
 }finally{w.busy=false;}
}
if(live&&data.web){
 window.setInterval(()=>refreshWebWatch(),3000);
 $('sheet').addEventListener('close',()=>{if(webObservation&&!watchCurrent(webObservation))webObservation=null;});
}
const webNeedsAttention=r=>!r.running||r.check_state!=='responding'||Boolean(r.problem);
function webTotals({routes,failed,paused={}}){
 const total=key=>routes.reduce((sum,r)=>sum+r[key],0);
 const running=routes.filter(r=>r.running);
 return [
  ['Listening',running.length],
  ['Stopped unexpectedly',routes.length-running.length+Object.keys(failed).length],
  ['Paused',Object.keys(paused).length],
  ['Needs attention',routes.filter(webNeedsAttention).length+Object.keys(failed).length],
  ['Enforcing policy',running.filter(r=>r.mode==='block').length],
  ['Responses relayed',total('delivered')],
  ['Matched policy',total('matches')],
  ['Denied by policy',total('blocked')],
  ['Request errors',total('errors')]
 ];
}
function webSourcePanel(r){
 const config=r.sources||{allow:[],reputation:[],countries:{},allow_countries:[]};
 const editing=r.mode==='monitor', id=esc(r.id), reason=r.reasons;
 const field=(key,label,lines)=>`<label>${label}<textarea id="source-${key}-${id}" rows="3" spellcheck="false" ${editing?'':'readonly'}>${esc(lines.join('\n'))}</textarea></label>`;
 return `<details class="customForm"><summary>Source controls · ${r.sources?'Configured':'Off'}</summary>
 <p>Uses the connecting IPv4 address. Forwarded headers are ignored. Behind a proxy these controls apply to the proxy. Use one entry per line, up to 256 per field.</p>
 ${field('allow','Allowed IPv4 networks in CIDR format (empty allows all)',config.allow)}
 ${field('reputation','Reputation deny list in CIDR format',config.reputation)}
 ${field('map','Local GeoIP mappings (CIDR, two-letter country code)',Object.entries(config.countries).map(([net,country])=>net+','+country))}
 ${field('codes','Allowed country codes (empty disables country filtering)',config.allow_countries)}
 <p>A country list also matches unmapped clients. A reputation match takes precedence over a network allow entry. In blocking mode any match is refused.</p>
 <p>Since startup · Outside allowed networks ${esc(reason.source_allow??0)} · Reputation ${esc(reason.source_reputation??0)} · Country ${esc(reason.source_country??0)} · Unmapped ${esc(reason.unmapped??0)}</p>
 ${editing?button('web:sources:'+id,'Save source controls','primary'):'<p>Switch to monitoring to edit source controls.</p>'}</details>`;
}
function webSourceInput(id){
 const lines=key=>$('source-'+key+'-'+id).value.split(/\r?\n/).map(line=>line.trim()).filter(Boolean);
 const countries=Object.create(null);
 for(const line of lines('map')){
  const pair=line.split(',').map(value=>value.trim());
  if(pair.length!==2||!pair[0]||!pair[1]||pair[0] in countries)throw Error('Use one distinct network and country code per mapping, separated by a comma.');
  countries[pair[0]]=pair[1].toUpperCase();
 }
 return {allow:lines('allow'),reputation:lines('reputation'),countries,allow_countries:lines('codes').map(code=>code.toUpperCase())};
}
function webScreenPanel(r){
 const id=esc(r.id), active=Boolean(r.screen), counts=r.screening;
 const mode=!r.running?'Inactive · Listener stopped':!active?'Off':r.mode==='block'?'On · Matching requests blocked':'On · Matches recorded';
 return `<details class="customForm"><summary>Request indicators · ${mode}</summary>
 <p>Basic pack v1 checks three specific patterns: parent-directory segments, script markup and the SQL UNION SELECT phrase. It checks the request address and supported JSON, form or text bodies up to 64 KiB. It is not a full WAF or a CVE signature feed.</p>
 <p>Unsupported, encoded or malformed bodies can be unavailable for inspection. The pack does not deny a request solely because its body was unavailable. Other policies may still deny it. Headers and responses are outside this pack.</p>
 ${dl([['Requests screened',counts.requests],['Requests with indicators',counts.matches],['Bodies unavailable',counts.unavailable_bodies],['Parent-directory segments',counts.indicators.path_traversal],['Script markup',counts.indicators.script_markup],['SQL phrase',counts.indicators.sql_union]])}
 <p>Counts since listener start, including earlier settings. A request may match more than one indicator. Review normal workflows for false positives before enabling blocking.</p>
 ${r.mode==='monitor'?button('web:screen:'+id,active?'Turn off basic indicators':'Enable basic indicators','primary'):'<p>Switch to monitoring to edit this pack. This suspends blocking for the entire service.</p>'}
 </details>`;
}
function webRulePanel(r){
 const id=esc(r.id), editable=r.mode==='monitor';
 const rules=r.rules||[];
 return `<details class="customForm"><summary>Request rules (${rules.length})</summary>
 <p>Rules use the exact, case-sensitive path before the query string. Alternate spellings and encoded paths need separate protection. Test normal requests before enabling blocking.</p>
 ${rules.map(rule=>`<p><b>${esc(rule.method)} ${esc(rule.path)}</b> · ${rule.kind==='json'?'Require JSON with a string field named '+esc(rule.required[0]):'Match every request'}
 ${editable?button('web:remove-rule:'+id+'~'+esc(rule.id),'Remove rule'):''}</p>`).join('')}
 <p>Since listener start · Requests matching a rule: ${esc(r.reasons.rule??0)} · JSON bodies unavailable for inspection: ${esc(r.reasons.uninspected??0)}. Blocking refuses both.</p>
 ${editable?`<label>Exact path<input id="path-${id}" maxlength="128" placeholder="/orders"></label>
 <label>Match<select id="kind-${id}"><option value="GET">All GET requests</option><option value="HEAD">All HEAD requests</option>
 ${r.profile==='forms'?'<option value="POST">All POST requests</option><option value="json">POST with missing or invalid JSON field</option>':''}</select></label>
 ${r.profile==='forms'?`<label>Required string field for JSON only<input id="field-${id}" maxlength="48" placeholder="order_id"></label>
 <p>JSON requires application/json and an uncompressed object up to 64 KiB. Extra fields are allowed.</p>`:''}
 ${button('web:add-rule:'+id,'Add rule','primary')}`:'<p>Switch to monitoring to edit rules.</p>'}</details>`;
}
function webReplacement(id){
 const key=esc(id);
 return `<details class="customForm"><summary>Replace certificate</summary>
 <p>Issuer hook route ID <code>${key}</code>. The gateway checks for queued renewals every minute.</p>
 <p>Choose a new PEM chain for this website and its matching unencrypted private key. New connections will use the replacement. A stopped or paused listener stays inactive until you retry or resume it.</p>
 <div class="customPair"><label>New certificate chain<input type="file" id="chain-${key}"></label>
 <label>New private key<input type="file" id="key-${key}"></label></div>
 ${button('web:replace:'+key,'Save certificate','primary')}</details>`;
}
function originTrustLabel(state){
 return state==='private'?'Saved private CA':state==='system'?'System trust store':'Unknown · Refresh before changing trust';
}
function destinationTrust(id,r){
 if(r.protocol==='http')return '';
 const key=esc(id);
 return `<details><summary>Advanced · Destination TLS trust</summary>
 <p>Current trust: ${originTrustLabel(r.origin_trust)}. This verifies the server certificate on the gateway-to-destination connection. It does not replace the certificate your clients see.</p>
 <label>Destination certificate trust<select id="dest-trust-${key}">
 <option value="keep">Keep current trust (recommended)</option><option value="replace">Use a new private CA</option><option value="system">Use the system trust store</option></select></label>
 <label id="dest-ca-row-${key}" hidden>New private CA PEM file<input type="file" id="dest-ca-${key}"></label>
 <p>Upload only public CA certificates, never a private key. The system trust store may trust more issuers. All choices verify the saved DNS name and certificate; a failed check saves nothing.</p></details>`;
}
function webHome(){
 const {routes,failed,paused={},address,as_of}=data.web;
 return `<div class="titlebar"><div><h1>Web services</h1>
 <p>Gateway ${esc(address)} · Snapshot ${esc(timeLabel(as_of))}</p>
 <p>Choose Refresh for current results. Active services check their destination about once a minute. Checks, lab traffic and decoys are excluded from client counts.</p></div>
 <div class="wizActions">${button('web:status','Refresh')}${button('web:new','+ Add service','primary')}</div></div>
 <div role="status" id="webMessage"></div>
 <section class="surface onboard" aria-label="Live web totals">
 <h2>Live web totals</h2>
 ${dl(webTotals(data.web))}
 <p>Needs attention includes stopped listeners, unverified destination checks and last traffic warnings. Paused services are separate. A successful destination check is not proof of client access or application security.</p>
 <p>Each listener counts from its latest start. Paused and removed services do not contribute to the traffic totals. Policy matches include both monitored and blocked requests.</p></section>
 ${!routes.length&&!Object.keys(failed).length&&!Object.keys(paused).length?`<section class="surface"><h2>No services connected</h2>
 <p>Choose Add service to check your first website. Start in monitoring mode to see what would be blocked. You control when clients reach the gateway.</p>
 <p>Have the website name and private server IP ready. HTTPS also requires a certificate chain and private key.</p></section>`:''}
 ${Object.entries(paused).map(([id,r])=>`<section class="surface onboard"><div class="heading"><h2>${esc(r.host)}</h2>
 <span class="badge amber">Paused · No traffic</span></div>
 <p>${esc(address)}:${esc(r.listen)} → ${esc(r.address)}:${esc(r.port)} · ${r.protocol==='http'?'HTTP · Unencrypted':'HTTPS'}</p>
 <p>Listener closed. No requests are forwarded or blocked. The destination, certificate and rules are saved. This service stays paused after a restart.</p>
 <p>Saved health check: HEAD ${esc(r.probe_path||'/')}</p>
 <p>Saved mode: ${r.mode==='block'?'Blocking':'Monitoring only'}. Resume service checks the destination and opens the reserved gateway port in that mode.</p>
 ${r.mode==='block'?'<p>If legitimate traffic was blocked, choose Resume in monitoring to reopen with the same rules but no policy blocking. Invalid protocol traffic is still refused. Verify normal traffic before enabling blocking again.</p>':''}
 ${r.problem?'<strong role="alert">Resume failed · '+esc(r.problem)+'</strong>':''}
 ${r.destination_status?'<p>Destination check before saving · HTTP '+esc(r.destination_status)+' · '+esc(timeLabel(r.destination_checked))+' '+webProbeAdvice(r.destination_status)+'</p>':''}
 <details class="customForm"><summary>Change destination</summary>
 <p>Move this website to another private server or repair destination certificate trust. Its name, client-facing certificate, gateway port and protection rules stay unchanged. Check and save sends a credential-free HEAD request to the selected health path. The listener stays paused until you resume it.</p>
 <div class="customPair"><label>Destination IPv4 address<input id="dest-address-${esc(id)}" value="${esc(r.address)}" placeholder="10.0.0.20" autocomplete="off"></label>
 <label>Destination port<input id="dest-port-${esc(id)}" value="${esc(r.port)}" inputmode="numeric" autocomplete="off"></label></div>
 <label>Destination health path<input id="dest-probe-path-${esc(id)}" value="${esc(r.probe_path||'/')}" autocomplete="off" placeholder="/health"></label>
 <small>Use / or a known safe endpoint that supports HEAD. No query, fragment or secrets. Only health checks use this path.</small>
 ${destinationTrust(id,r)}
 ${button('web:destination:'+esc(id),'Check and save destination','primary')}
 <p role="status" id="destination-message-${esc(id)}"></p></details>
 <details class="customForm"><summary>Change gateway port</summary>
 <p>Choose a free port on the gateway if the saved port is occupied. This only checks and saves the port, not client access. The service stays paused. Update test client routing before resuming.</p>
 <label>New gateway port<input id="listen-port-${esc(id)}" value="${esc(r.listen)}" inputmode="numeric" autocomplete="off"></label>
 <small>Use 1024–65535, excluding management port 8787. A free port can become busy before resume.</small>
 ${button('web:listener-port:'+esc(id),'Check and save gateway port','primary')}
 <p role="status" id="listen-message-${esc(id)}"></p></details>
 ${data.web.renewals?.[id]?'<p>'+esc(data.web.renewals[id])+'</p>':''}
 ${r.protocol==='http'?'':webReplacement(id)}
 <div class="wizActions">${button('web:resume:'+esc(id),'Resume service','primary')}${r.mode==='block'?button('web:resume-monitor:'+esc(id),'Resume in monitoring'):''}${button('web:remove:'+esc(id),'Remove permanently')}</div></section>`).join('')}
 ${Object.entries(failed).map(([id,reason])=>`<section class="surface"><h2>Stopped · Blocking inactive</h2><p>${esc(reason)}</p>
 <p>Retry checks the server and reopens the saved port with the same settings. If the port is occupied, choose Keep paused to change it without deleting the service. Remove deletes the settings and key.</p>
 ${data.web.renewals?.[id]?'<p>'+esc(data.web.renewals[id])+'</p>':''}
 ${data.web.failed_http?.includes(id)?'HTTP · Unencrypted':webReplacement(id)}
 <div class="wizActions">${button('web:retry:'+esc(id),'Retry start','primary')}${button('web:pause:'+esc(id),'Keep paused')}${button('web:remove:'+esc(id),'Remove permanently')}</div></section>`).join('')}
 ${routes.map(r=>`<section class="surface onboard"><div class="heading"><h2>${esc(r.host)}</h2>
 <span class="badge ${r.running&&r.mode==='block'?'teal':'amber'}">${!r.running?'Stopped':r.mode==='block'?'Blocking':'Monitoring only'}</span></div>
 <p>${esc(address)}:${esc(r.listen)} → ${esc(r.address)}:${esc(r.port)} · ${r.protocol==='http'?'HTTP · Unencrypted on both connections':'HTTPS · '+webCertificate(r,as_of)}</p>
 ${r.protocol==='http'?'':'<p>Destination TLS trust: '+originTrustLabel(r.origin_trust)+'</p>'}
 <p>${esc(webPolicy(r))}. ${!r.running?'Blocking inactive. Restore the service before directing clients here.':r.mode==='block'?'Requests outside this policy are refused.':'Requests that break this policy are counted and forwarded. Policy blocking is off.'}</p>
 ${r.problem?'<strong role="alert">'+(r.running?'Last traffic warning · ':'')+esc(r.problem)+'</strong>':''}
 ${webHealth(r)}
 <small>Destination check: HEAD ${esc(r.probe_path||'/')} · No credentials; client traffic is separate.</small>
 ${dl([['Accepted HTTP requests',r.received??'Unknown'],['Forwarded',r.delivered],['Policy matches',r.matches+' · Method '+r.reasons.method+' · Size '+r.reasons.size],['Blocked by policy',r.blocked],['Other errors',r.errors]])}
 ${webSourcePanel(r)}
 ${r.screen?`<p>Basic indicators · ${esc(r.screening.matches)} matches in ${esc(r.screening.requests)} screened requests.
 ${r.screening.unavailable_bodies?`<strong>${esc(r.screening.unavailable_bodies)} bodies unavailable for inspection.</strong> Review the request indicators below.`:'No unavailable bodies recorded.'}</p>`:''}
 ${webScreenPanel(r)}
 ${webRulePanel(r)}
 ${data.web.renewals?.[r.id]?'<p>'+esc(data.web.renewals[r.id])+'</p>':''}
 ${r.protocol==='http'?'':webReplacement(r.id)}
 <div class="wizActions">${r.running?button('web:watch:'+r.id,'Verify client traffic'):''}${button('web:check:'+r.id,'Check server')}${button('web:pause:'+r.id,'Pause service')}${button('web:remove:'+r.id,'Remove permanently')}${button('web:'+(r.mode==='block'?'monitor':'block')+':'+r.id,r.mode==='block'?'Switch to monitoring':'Enable blocking','primary')}</div></section>`).join('')}`;
}
document.addEventListener('change',event=>{
 if(event.target.id.startsWith('dest-trust-')){
  const id=event.target.id.slice('dest-trust-'.length);
  const replace=event.target.value==='replace';
  $('dest-ca-row-'+id).hidden=!replace;
  if(!replace)$('dest-ca-'+id).value='';
  for(const field of [event.target,$('dest-ca-'+id)]){
   field.removeAttribute('aria-invalid');field.removeAttribute('aria-describedby');
  }
  return;
 }
 if(event.target.id!=='wProtocol')return;
 const plain=event.target.value==='http';
 $('wIdentity').hidden=plain;
 $('wIssuer').hidden=plain;
 $('wWarning').hidden=!plain;
 $('wProbe').textContent=plain?'Check connection sends an unencrypted HEAD request to the selected health path on the private server.':'Check connection verifies TLS and sends one HEAD request to the selected health path on the destination.';
 if(plain)for(const field of ['wCert','wKey','wCA'])$(field).value='';
 if($('wPort').value===(plain?'443':'80'))$('wPort').value=plain?'80':'443';
 if($('wListen').value===(plain?'8443':'8080'))$('wListen').value=plain?'8080':'8443';
});
function webForm(){
 return `<div class="crumb">${headerLink('web:home','Web services')}Add service</div>
 <div class="titlebar"><div><h1>Add web service</h1><p>1. Public address &nbsp; → &nbsp; 2. Destination &nbsp; → &nbsp; 3. Check connection &nbsp; → &nbsp; 4. Review</p></div></div>
 <section class="surface onboard"><div id="webFields" class="customForm">
 <h2>Connect your website</h2><p>Enter the public name people use, such as app.example.com. For the destination, enter the private IPv4 address of the server hosting the site, such as 10.0.0.20. For HTTPS the server certificate must cover the public name.</p>
 <label>Connection protocol<select id="wProtocol"><option value="https">HTTPS on both connections</option><option value="http">HTTP on both connections (unencrypted)</option></select></label>
 <p id="wWarning" role="alert" hidden>HTTP exposes traffic between clients, the gateway and the server. Use only for isolated tests without passwords, session cookies or sensitive data.</p>
 <div class="customPair"><label>Public DNS name<input id="wHost" placeholder="app.example.com" autocomplete="off"></label>
 <label>Private server IP<input id="wAddress" placeholder="10.0.0.20" autocomplete="off"></label></div>
 <h2>What should pr0tect do?</h2>
 <div class="customPair"><label>Mode<select id="wMode"><option value="monitor">Monitor only (recommended first)</option><option value="block">Block violations</option></select></label>
 <label>Allowed requests<select id="wProfile"><option value="read">Read only (GET, HEAD)</option><option value="forms">Forms (GET, HEAD, POST)</option></select></label></div>
 <p>Monitoring forwards requests and counts which ones blocking would refuse. Blocking refuses other methods and bodies over 64 KiB. Both modes reject invalid requests, upgrades and requests over 1 MiB. Responses are limited to 4 MiB.</p>
 <label class="customCheck"><input id="wScreen" type="checkbox" checked> Check basic request indicators (recommended with monitoring)</label>
 <p>Checks three patterns: parent-directory segments, script markup and a SQL phrase. This limited pack is not comprehensive exploit or CVE protection.</p>
 <div id="wIdentity"><h2>Gateway certificate</h2><p>Use separate PEM files: the website certificate first, then intermediates in the chain file; the matching unencrypted private key in the key file. The gateway saves the key in private service storage. Only upload it over a trusted management connection.</p>
 <div class="customPair"><label>Certificate chain<input type="file" id="wCert"></label><label>Matching private key<input type="file" id="wKey"></label></div></div>
 <details><summary>Advanced · Ports, health path and private certificate authority</summary>
 <div class="customPair"><label>Server port<input id="wPort" value="443"></label><label>Gateway port<input id="wListen" value="8443"></label></div>
 <label>Destination health path<input id="wProbePath" value="/" placeholder="/health" autocomplete="off"></label>
 <small>Use a safe, credential-free endpoint that supports HEAD, such as /health. Leave / unless your site has a dedicated health page. Do not include queries or secrets.</small>
 <label id="wIssuer">Private CA for server verification (optional, public CA certificates only)<input type="file" id="wCA"></label></details>
 <p id="wProbe">Check connection verifies TLS and sends one HEAD request to the selected health path on the destination.</p>
 <p>It also checks whether the selected gateway port can be bound, without listening or reserving it. The port may become busy before you start.</p>
 <p>Once started, pr0tect repeats the destination check about once a minute without credentials or client traffic. Failed checks report a warning; they do not change forwarding or blocking.</p>
 <div class="wizActions">${button('web:home','Cancel')}<span id="webTestAction">${button('web:test','Check connection','primary')}</span></div></div>
 <div id="webReview" hidden></div><p id="webMessage" role="status"></p>
 <div id="webStartCheck" hidden>
 <h2>Check whether the service started</h2>
 <p>The start response was not confirmed. Do not repeat Start or direct clients here until you check the saved services. Your entries are still in this form.</p>
 <p id="webStartMessage" role="status"></p>
 <div class="wizActions">${button('web:start-status','Check saved services','primary')}<span id="webStartView" hidden>${button('web:home','View saved services')}</span></div></div></section>`;
}
async function webFile(id,optional=false){
 const f=$(id).files[0];
 if(!f&&optional)return '';
 if(!f||!f.size||f.size>20000)throw Object.assign(Error('Choose a nonempty PEM file up to 20 KB for '+$(id).parentElement.textContent.trim()+'.'),{input:id});
 return f.text();
}
async function releaseWebReview(ticket){
 const result=await customerRequest('web/cancel',JSON.stringify({id:ticket}));
 if(result.cancelled!==true)throw Error();
}
const webCancelWarning='Could not confirm review cancellation. The unused review expires within two minutes.';
function leaveWebReview(){
 // The ordinary navigation path drops the review too. Never cancel a
 // start already submitted to the gateway; its outcome may be uncertain.
 if(!webTicket||webBusy)return;
 const ticket=webTicket;webTicket=null;
 releaseWebReview(ticket).catch(()=>toast(webCancelWarning));
}
function webStartObservation(snapshot,port){
 // A status snapshot is not an acknowledgement of a prior mutation, and
 // stopped entries do not necessarily have structured port information.
 if(!Array.isArray(snapshot.routes)||!snapshot.paused||!snapshot.failed)throw Error();
 const active=snapshot.routes.find(row=>String(row.listen)===port);
 const paused=Object.values(snapshot.paused).find(row=>String(row.listen)===port);
 const row=active||paused;
 if(row){
  const state=paused?'Paused':row.running?'Running':'Stopped';
  return {retry:false,message:state+' service '+row.host+' uses gateway port '+port+' in this snapshot. This does not identify which request created it. View saved services to review the destination and protection mode before verifying client traffic.'};
 }
 return {retry:true,message:'No active or paused service using gateway port '+port+' appears in this snapshot. '+(Object.keys(snapshot.failed).length?'There are stopped services: review them before starting again. ':'')+'The earlier start may still finish. If uncertain, wait for the original review to expire (within two minutes) and check again. Check connection only prepares a new review; it does not start a listener.'};
}
async function inspectUnconfirmedStart(){
 const panel=$('webStartCheck'), notice=$('webStartMessage');
 if(!panel||panel.hidden)return;
 webBusy=true;
 $('webTestAction').hidden=true;
 $('webStartView').hidden=true;
 notice.textContent='Reading saved services…';
 try{
  const snapshot=await customerRequest('web/status',JSON.stringify({}));
  const observation=webStartObservation(snapshot,panel.dataset.port);
  data.web=snapshot;
  if(!panel.isConnected)return;
  notice.textContent=observation.message;
  $('webTestAction').hidden=!observation.retry;
  $('webStartView').hidden=false;
 }catch{
  if(panel.isConnected)notice.textContent='Current service status is unknown. Check your management connection and choose Check saved services again. Do not repeat Start.';
 }finally{webBusy=false;}
}
async function webAction(command,id){
 if(!data.web||webBusy)return;
 if(command==='start-status'){await inspectUnconfirmedStart();return;}
 if(command==='watch'){openWebWatch(id);return;}
 if(command==='watch-refresh'||command==='watch-reset'){await refreshWebWatch(command==='watch-reset');return;}
 if(['new','home','back'].includes(command)){
  const ticket=webTicket;webTicket=null;
  const from=page, previousNotice=$('webMessage');
  let warning='';
  if(ticket){
   webBusy=true;
   if(previousNotice)previousNotice.textContent='Cancelling unused review…';
   try{
    await releaseWebReview(ticket);
   }catch{warning=webCancelWarning;}
   finally{webBusy=false;}
  }
  if(page!==from||(previousNotice&&!previousNotice.isConnected))return;
  if(command==='back'){
   if(page!=='webAdd'||!$('webFields'))return;
   $('webFields').hidden=false;$('webReview').hidden=true;$('webMessage').textContent=warning;
  }else{
   visit(command==='new'?'webAdd':'web');
   if(warning&&$('webMessage'))$('webMessage').textContent=warning;
  }
  return;
 }
 let notice=command==='destination'?$('destination-message-'+id):command==='listener-port'?$('listen-message-'+id):$('webMessage');
 if(!notice)return;
 let ruleId;
 if(command==='remove-rule')[id,ruleId]=id.split('~');
 const r=data.web.routes.find(row=>row.id===id);
 const pausedRow=data.web.paused?.[id];
 if(command==='remove-rule'&&(!r||!confirm('Remove this rule from '+r.host+'?')))return;
 if(command==='pause'&&!confirm('Close the listener for '+(r?.host||data.web.failed[id]||id)+'? Clients using it will lose access. Settings and the key stay saved. Resume is required to reopen it.'))return;
 if(command==='resume-monitor'&&(!pausedRow||pausedRow.mode!=='block'||!confirm('Check the destination and reopen '+pausedRow.host+' in monitoring mode? Policy violations will be recorded but not blocked. Invalid protocol traffic is still refused. This saves monitoring as the new mode. DNS and firewall settings stay unchanged.')))return;
 if(command==='resume'&&(!pausedRow||!confirm('Check the destination and reopen '+pausedRow.host+' in '+(pausedRow.mode==='block'?'blocking':'monitoring')+' mode? DNS and firewall settings stay unchanged.')))return;
 if(command==='remove'&&!confirm('Stop '+(r?.host||pausedRow?.host||id)+' and delete its configuration and key? Clients using this listener will lose access.'))return;
 if(command==='block'&&(!r||!confirm('Block requests outside this policy for '+r.host+'? '+webPolicy(r))))return;
 if(command==='monitor'&&(!r||!confirm('Stop blocking policy violations for '+r.host+'? Requests will still be checked.')))return;
 if(command==='test'){
  // An unconfirmed start must be reviewed through a read-only status check
  // before another preflight can be requested from this form.
  if($('webTestAction').hidden)return;
  for(const field of $('webFields').querySelectorAll('[aria-invalid]')){
   field.removeAttribute('aria-invalid');field.removeAttribute('aria-describedby');
  }
 }
 webBusy=true;
 notice.textContent=command==='apply'?'Starting listener…':'Checking…';
 try{
  let body=id?{id}:{};
  if(command==='test'){
   const plain=$('wProtocol').value==='http';
   body={...(plain?{protocol:'http'}:{}),host:$('wHost').value.trim().toLowerCase(),address:$('wAddress').value.trim(),
    ...($('wScreen').checked?{screen:'basic-v1'}:{}),mode:$('wMode').value,profile:$('wProfile').value,listen:$('wListen').value.trim(),port:$('wPort').value.trim(),probe_path:$('wProbePath').value.trim(),
    cert:plain?'':await webFile('wCert'),key:plain?'':await webFile('wKey'),ca:plain?'':await webFile('wCA',true)};
  }
  if(command==='screen')body={id,enabled:!r.screen};
  if(command==='destination'){
   if(!pausedRow)return;
   for(const input of [$('dest-address-'+id),$('dest-port-'+id),$('dest-probe-path-'+id),$('dest-trust-'+id),$('dest-ca-'+id)].filter(Boolean)){
    input.removeAttribute('aria-invalid');input.removeAttribute('aria-describedby');
   }
   body={id,address:$('dest-address-'+id).value.trim(),port:$('dest-port-'+id).value.trim(),probe_path:$('dest-probe-path-'+id).value.trim()};
   const trust=$('dest-trust-'+id)?.value||'keep';
   if(trust!=='keep'){
    body.trust=trust;
    body.ca=trust==='replace'?await webFile('dest-ca-'+id):'';
   }
   const trustMessage=trust==='replace'?' Replace the saved destination CA with the selected public CA bundle.':trust==='system'?' Replace the saved destination CA with the system trust store, which may trust more issuers.':' Keep current destination trust.';
   if(!confirm('Check and save the destination for '+pausedRow.host+' at '+body.address+':'+body.port+' using HEAD '+body.probe_path+'?'+(pausedRow.protocol==='http'?'':trustMessage)+' The listener stays paused; the gateway certificate and protection settings are kept.')){
    notice.textContent='';return;
   }
  }
  if(command==='listener-port'){
   if(!pausedRow)return;
   const input=$('listen-port-'+id);
   input.removeAttribute('aria-invalid');input.removeAttribute('aria-describedby');
   body={id,listen:input.value.trim()};
   if(!confirm('Check and replace the saved gateway port for '+pausedRow.host+' with '+body.listen+'? The listener stays paused. Client routing and firewall changes are your responsibility.')){
    notice.textContent='';return;
   }
  }
  if(command==='sources')body={id,sources:webSourceInput(id)};
  if(command==='remove-rule')body={id,rule:ruleId};
  if(command==='add-rule'){
   const kind=$('kind-'+id).value;
   body={id,path:$('path-'+id).value.trim(),kind:kind==='json'?'json':'request',
    method:kind==='json'?'POST':kind,field:kind==='json'?$('field-'+id).value.trim():''};
  }
  if(command==='replace'){
   for(const input of [$('chain-'+id),$('key-'+id)]){
    input.removeAttribute('aria-invalid');
    input.removeAttribute('aria-describedby');
   }
   body={id,cert:await webFile('chain-'+id),key:await webFile('key-'+id)};
   if(!confirm('Replace the gateway certificate for '+(r?.host||pausedRow?.host||data.web.failed[id])+'?')){notice.textContent='';return;}
   notice.textContent='Saving certificate…';
  }
  if(command==='apply')body={id:webTicket};
  if(command==='resume-monitor')body={id,mode:'monitor'};
  const result=await customerRequest('web/'+(command==='resume-monitor'?'resume':command),JSON.stringify(body));
  if(result.error){
   if(result.status&&notice.isConnected){
    data.web=result.status;
    visit('web');notice=$('webMessage');
   }
   const input=command==='replace'?{cert:'chain-'+id,key:'key-'+id}[result.field]:command==='destination'?{address:'dest-address-'+id,port:'dest-port-'+id,probe_path:'dest-probe-path-'+id,ca:$('dest-trust-'+id)?.value==='replace'?'dest-ca-'+id:'dest-trust-'+id,cert:'chain-'+id}[result.field]:
    command==='listener-port'?(result.field==='listen'?'listen-port-'+id:null):
    {host:'wHost',address:'wAddress',port:'wPort',listen:'wListen',probe_path:'wProbePath',cert:'wCert',key:'wKey',ca:'wCA'}[result.field];
   throw Object.assign(Error(result.error),{input,rejected:true});
  }
  if(command==='test'){
   if(!notice.isConnected){
    // Navigation while a check runs may discard its form. Release the
    // returned review, or let it expire if the request cannot be confirmed.
    try{await releaseWebReview(result.ticket);}catch{}
    return;
   }
   webTicket=result.ticket;
   const row=result.review;
   $('webStartCheck').dataset.port=String(row.listen);
   $('webStartCheck').hidden=true;
   $('webStartView').hidden=true;
   $('webStartMessage').textContent='';
   $('webFields').hidden=true;
   $('webReview').hidden=false;
   $('webReview').innerHTML=`<h2>Review · Server reached · HTTP ${row.checked}</h2>
    <p>${row.protocol==='http'?'<strong>HTTP is unencrypted on both connections. Do not send secrets.</strong>':'Server TLS verified.'} ${webProbeAdvice(row.checked)} The gateway port passed a bind-only check, not a client access test. Starting checks the server again and must bind the port successfully, then saves the route and opens the listener. DNS and firewall settings stay unchanged.</p>
    ${dl([['Website',row.host],['Listen on',data.web.address+':'+row.listen],['Send to',row.address+':'+row.port],['Destination check','HEAD '+(row.probe_path||'/')],['Policy',webPolicy(row)],['Action',row.mode==='block'?'Block violations':'Record violations only']])}
    ${row.protocol==='http'?'':'<p>'+webCertificate(row,row.checked_at)+'</p>'}
    <p>Only traffic routed through this listener is checked. ${row.screen?'The basic pack checks three request indicators. Unsupported bodies are counted separately and are not denied solely for missing inspection. Test normal workflows before enforcing.':'Basic request indicator pack is off.'} No comprehensive CVE protection is included.</p>
    <div class="wizActions">${button('web:home','Cancel review')}${button('web:back','Edit settings')}${button('web:apply',row.mode==='block'?'Start blocking':'Start monitoring','primary')}</div>`;
   notice.textContent='Review expires in two minutes.';
   $('webReview').scrollIntoView({block:'start'});
  }else{
   data.web=result;webTicket=null;
   if(!notice.isConnected)return;
   visit('web');
   $('webMessage').textContent=command==='sources'?'Source controls saved. Test allowed and restricted clients before blocking.':
    command==='screen'?'Request indicator setting saved. Test normal traffic before blocking.':
    command==='add-rule'?'Rule saved. Test it in monitoring mode.':
    command==='remove-rule'?'Rule removed.':command==='replace'?
    (result.paused?.[id]?'Certificate saved. Service remains paused.':result.failed[id]?'Certificate saved. Choose Retry start.':'Certificate saved. Verify the new certificate from a fresh client connection.'):
    command==='destination'?'Destination saved. '+(body.trust?'TLS trust updated. ':'')+'Service stays paused. Choose Resume service when ready.':
    command==='listener-port'?'Gateway port saved. Service stays paused. Review client routing before resuming.':
    command==='pause'?'Service paused. Configuration remains saved.':command==='resume-monitor'?'Service resumed in monitoring. Policy violations are recorded, not blocked. Verify client traffic before enabling blocking.':command==='resume'?'Service resumed. Choose Verify client traffic to check your test connection.':
    command==='check'?'Server reached · HTTP '+result.routes.find(row=>row.id===id).checked:command==='apply'?'Listener started. Choose Verify client traffic to check your test connection.':'Services refreshed.';
  }
 }catch(e){
  if(command==='apply'&&notice.isConnected){
   $('webFields').hidden=false;$('webReview').hidden=true;webTicket=null;
   if(!e.rejected){
    $('webTestAction').hidden=true;
    $('webStartCheck').hidden=false;
    $('webStartView').hidden=true;
    $('webStartMessage').textContent='';
   }
  }
  if(!notice.isConnected)return;
  const field=e.input&&$(e.input);
  if(field){
   field.closest('details')?.setAttribute('open','');
   field.setAttribute('aria-invalid','true');field.setAttribute('aria-describedby',notice.id);
   field.focus();
  }
  notice.textContent=e.message==='Request refused'||e.name==='TimeoutError'||e.name==='TypeError'?'Could not confirm the result. Refresh services before retrying.':e.message;
  if(command==='test'||command==='apply'){
   notice.textContent=(command==='test'?'Connection check failed. ':e.rejected?'Listener did not start. ':'Start unconfirmed. ')+notice.textContent;
   if(command==='apply'&&!e.rejected)notice.textContent='Start unconfirmed. Choose Check saved services below before trying again.';
   else if(field||e.rejected)notice.textContent+=' Choose Check connection to retry.';
  }
  if(command==='destination'&&field)notice.textContent+=' Correct the setting and choose Check and save destination again.';
  if(command==='listener-port'&&field)notice.textContent+=' Correct the port and choose Check and save gateway port again.';
  if(command==='replace'&&field)notice.textContent+=' Correct the file and choose Save certificate again.';
  notice.scrollIntoView({block:'nearest'});
 }finally{webBusy=false;}
}
