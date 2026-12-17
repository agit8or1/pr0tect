function serviceImpact(groups){
 if(!groups.length)return '<p>No HTTPS services configured.</p>';
 const policy=p=>p.level==null?'Level unavailable':
  (p.mode==='monitor'?'Monitor':'Block')+' · Level '+p.level+' · '+(p.response?'Requests and responses':'Requests only');
 return '<h3>OWASP checks by service</h3><p>Configured policy levels, including stopped services. Request conditions and exceptions still apply.</p>'+
 groups.map(g=>{
  const delta=g.changes;
  const ids=delta?Object.entries(delta).map(([label,list])=>list.length?
   '<p>'+esc(label)+' · '+esc(list.join(', '))+'</p>':'').join(''):'';
  const summary=delta?delta.added.length+' added · '+delta.removed.length+' removed · '+delta.revised.length+' revised':'Comparison unavailable';
  return `<article class="serviceImpact"><strong>${esc(g.services.join(', '))} · ${g.before??'Unavailable'} → ${g.after??'Unavailable'}</strong>
   <p>${esc(policy(g.previous))} → ${esc(policy(g.proposed))}</p>
   ${ids?'<details><summary>'+summary+' · Show IDs</summary>'+ids+'</details>':'<p>'+summary+'</p>'}</article>`;
 }).join('');
}

let reviewTicket=null;
function rulesetView(s){
 const state=s.rulesets,m=s.manifest,w=state.workers[''];
 const services=data.protection.services.filter(x=>x.kind==='https');
 const list=(name,value)=>`<details><summary>${esc(name)}</summary><pre class="ruleData">${esc(JSON.stringify(value,null,2))}</pre></details>`;
 return `<section class="surface"><h2>Ruleset management</h2><p>${esc(w.engine||'No worker report')} · ${esc(w.source||'Unknown source')} ${esc(w.package||'')} · ${fmt(w.loaded)} request files loaded.
 ${fmt(w.accepted_ids)} IDs occur in accepted files. Effective and active ID counts are unknown. The default pool inspects requests. Dedicated service pools can also inspect responses.</p>
 <p>Latest stable release ${esc(state.stable?.version||'Unknown')} · Last stable check ${when(state.stable_checked)} · Last applied update ${when(state.updated)}</p>
 <p>Selected for manual preview · ${esc(state.latest?.channel||'No selection')} ${esc(state.latest?.version||'')}</p>
 <p>To expand coverage, preview the latest signed OWASP rules. The gateway tests them in separate workers. Review the changes before approving activation.</p>
 <div class="actions">${button('crs:guided','Check & test latest rules','primary')}</div>
 <p class="amber">${esc(state.error)}</p><div class="actions">${button('crs:lts','Check 4.x LTS')} ${button('crs:check','Check latest')}
 ${button('crs:stage','Verify & preview update')}${state.rollback?button('crs:rollback','Preview rollback'):''}</div>
 <p>Preview uses isolated workers and synthetic requests. No requests reach your origins. Review changes before applying.</p>
 ${list('Worker health and policy history',state)}${list('File hashes, loaded configuration and overrides',m)}</section>
 <section class="surface"><h2>HTTPS policy</h2>
 <p>Start new sites in monitoring before routing public traffic. Monitor records matches and permits WAF findings. Blocking enforces the score threshold. Listener and custom blocks still apply in both modes.</p>
 ${services.length?`<div class="customForm">
 <label>Service<select id="policyService">${services.map(x=>'<option>'+esc(x.name)+'</option>').join('')}</select></label>
 <label>Mode<select id="policyMode"><option value="block">Blocking</option><option value="monitor">Monitoring only</option></select></label>
 <label>Paranoia level<select id="policyLevel">${[1,2,3,4].map(n=>'<option>'+n+'</option>').join('')}</select></label>
 <label>Inbound threshold<input id="policyThreshold" type="number" min="1" max="20" value="5"></label>
 <label>Outbound threshold · 0 means off<input id="policyOutbound" type="number" min="0" max="20" value="0"></label></div>
 <p>Set outbound to 4 to inspect origin responses before delivery. The origin still receives the request. Compressed or incomplete responses are withheld in blocking mode. Use monitoring first. Each exchange holds a worker until the origin replies.</p>
 <p>Higher levels inspect more patterns and may flag legitimate traffic. Higher thresholds allow more suspicious activity before blocking. Review false positives first.</p>
 <details><summary>One scoped exception</summary><p>Skip one attack rule on one exact route. Specify an argument to remove only that target. Clear all fields to remove the exception.</p>
 <div class="customForm"><label>Rule ID<input id="policyRule"></label><label>Path<input id="policyRoute"></label><label>Argument<input id="policyArg"></label></div></details>
 <div class="actions">${button('crs:policy','Test & preview policy')+button('crs:reset','Preview restoring defaults')}</div>`:button('protect:new','Add an HTTPS service')}
 <div id="reviewResult" aria-live="polite"></div></section>`;
}
function loadPolicy(){
 if(!$('policyService'))return;
 const p=settingsData.rulesets.policies[$('policyService').value]||{level:1,mode:'block',threshold:5};
 for(const field of ['Mode','Threshold','Outbound','Level','Rule','Route','Arg'])$('policy'+field).value=p[field.toLowerCase()]??(field==='Outbound'?0:'');
}
document.addEventListener('change',e=>{if(e.target.id==='policyService')loadPolicy();});
function signaturePanel(){
 const r=data.ops?.rules;
 if(!r)return '';
 const w=r.workers[''];
 return `<section class="surface softwarePanel"><h2>OWASP signatures · CRS ${esc(w.package||'Unknown')}</h2>
 <p>${fmt(data.ops.coverage?.tagged)} loaded attack signatures. Updating the gateway keeps this ruleset. ${r.newer?'CRS '+esc(r.stable.version)+' is available for testing.':''}</p>
 <div class="actions">${button('crs:start','Check & update signatures','primary')}${button('prefs:rulesets','Policies & rollback')}</div></section>`;
}
async function startSignatureUpdate(){
 document.querySelector('dialog.coverageDetail[open]')?.close();
 menu(false);
 const dialog=document.createElement('dialog');
 dialog.className='opsDetail';
 dialog.setAttribute('aria-label','Update OWASP signatures');
 dialog.innerHTML='<form method="dialog"><button class="ghost">Close</button></form><h2>Update OWASP signatures</h2><div id="signatureProgress" role="status"></div>';
 document.body.append(dialog);
 dialog.onclose=()=>dialog.remove();
 dialog.showModal();
 const area=dialog.querySelector('#signatureProgress');
 area.textContent='Checking the latest signed release and testing it in isolated workers. Running rules stay in place until you approve.';
 try{
  const preview=await customerRequest('settings/crs-preview','{}',120000);
  if(!dialog.open)return;
  if(preview.error)throw Error(preview.error);
  if(preview.current){
   area.textContent='CRS '+preview.version+' is already installed. No newer release was found.';
   return;
  }
  const {ticket,...report}=preview;
  const a=report.changes.attacks;
  area.innerHTML=`<h2>CRS ${esc(report.version)} passed validation</h2>
   <p>Default worker · Loaded attack signatures <b>${a.before} → ${a.after}</b> · ${a.added.length} added · ${a.removed.length} removed</p>
   ${serviceImpact(report.impact)}
   <p>Review changed rules for your services. Approval replaces the rules across the gateway and keeps the previous configuration for rollback. Approval expires in five minutes.</p>
   <details><summary>Tests, policies and changed IDs</summary><pre class="ruleData">${esc(JSON.stringify(report,null,2))}</pre></details>
   <button class="primary" id="applySignatures">Approve and apply CRS ${esc(report.version)}</button>`;
  area.querySelector('#applySignatures').onclick=async()=>{
   area.textContent='Rechecking file integrity, worker readiness and regression tests before switching…';
   try{
    const result=await customerRequest('settings/crs-approve',JSON.stringify({ticket}),120000);
    if(result.error&&!result.workers)throw Error(result.error);
    if(['dashboard','software'].includes(page))await refresh();
    const state=await customerRequest('settings/read','{}',30000);
    const workers=Object.values(state.rulesets?.workers||{});
    if(!state.coverage||!workers.length||workers.some(w=>!w.ready||w.package!==report.version))
     throw Error('Could not confirm all worker pools. Check Ruleset management before retrying.');
    area.textContent='Verified CRS '+report.version+' across '+workers.length+' worker pool(s). Dashboard coverage now includes '+state.coverage.tagged+' loaded attack signatures. '+(result.error||'');
   }catch(e){area.textContent=e.message+' Check the current worker status in Ruleset management.';}
  };
 }catch(e){area.textContent='Preview failed. '+e.message+' No update was applied.';}
 finally{if(['dashboard','software'].includes(page))refresh();}
}
async function rulesetAction(action){
 if(action==='start')return startSignatureUpdate();
 const target=$('reviewResult');
 if(!target||target.dataset.pending)return;
 let body={};
 if(action==='policy'){
  for(const field of ['policyThreshold','policyOutbound']){
   if(!$(field).value||!$(field).reportValidity()){target.textContent='Enter a valid threshold.';return;}
  }
  body.service=$('policyService').value;
  body.policy={mode:$('policyMode').value,level:+$('policyLevel').value,threshold:+$('policyThreshold').value,outbound:+$('policyOutbound').value,
    rule:$('policyRule').value.trim(),route:$('policyRoute').value.trim(),arg:$('policyArg').value.trim()};
 }
 if(action==='reset'){action='policy';body={service:$('policyService').value,policy:null};}
 if(action==='approve'){
  if(!reviewTicket||!confirm('Apply this reviewed configuration to the gateway now?'))return;
  body.ticket=reviewTicket;
 }
 target.dataset.pending='yes';target.textContent='Validating…';target.scrollIntoView({block:'nearest'});
 try{
  if(action==='guided'){
   action='preview';
   target.textContent='Checking the latest signed release and testing worker compatibility. Current rules stay in place…';
  }
  const result=await customerRequest('settings/crs-'+action,JSON.stringify(body),120000);
  if(result.error)throw Error(result.error);
  if(!target.isConnected)return;
  if(result.current){
   target.textContent='CRS '+result.version+' is already installed. No newer release was found.';
   return;
  }
  if(result.ticket){
   reviewTicket=result.ticket;delete result.ticket;
   const a=result.changes.attacks;
   target.innerHTML='<h2>OWASP CRS '+esc(result.version)+'</h2><p>Default worker · Loaded attack signatures '+a.before+' → '+a.after+' · '+a.added.length+' added · '+a.removed.length+' removed. Individual services may load different rules. Paranoia level and exclusions affect enforcement.</p>'+serviceImpact(result.impact)+'<h2>Review before applying</h2><p>Check the proposed modes and exclusions below. Changed IDs include definition changes. Approval expires in five minutes.</p><details><summary>Tests, policies and changed IDs</summary><pre class="ruleData">'+esc(JSON.stringify(result,null,2))+'</pre></details>'+button('crs:approve','Approve and apply','primary');
   target.scrollIntoView({block:'nearest'});
  }else{
   reviewTicket=null;toast(['check','lts'].includes(action)?'Release check complete.':'Validated selection applied.');visit('settings');
  }
 }catch(err){target.textContent=err.message;}
 finally{delete target.dataset.pending;}
}
