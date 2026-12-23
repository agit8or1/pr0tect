let page='dashboard', draft=data.mask;
const settings=[
 ['Read-only preview','/preview','GET and HEAD','Also allow POST','layers'],
 ['Upload limit','/publish','8 KiB','128 KiB','upload'],
 ['JSON only','/publish','application/json','Also allow text/plain','code']
];
const bit=(mask,i)=>Boolean(mask&(1<<i));
const ruleValue=(mask,i)=>settings[i][bit(mask,i)?2:3];
const currentPage=()=>['web','webAdd'].includes(page)?'web:home':page==='updates'?'intel':['service','workflows','traffic','history','addService'].includes(page)?'service':page;
const timeLabel=value=>value.replace('T',' ').replace('Z',' UTC');
const monitorLabel=()=>'<span class="badge monitor"><span class="dot"></span>Monitor only</span>';
const headerLink=(action,label)=>`<button class="link" data-action="${action}">${esc(label)}${icon('right')}</button>`;
function visit(name){
 if(page==='webAdd'&&name!=='webAdd')leaveWebReview();
 if($('sheet').open)$('sheet').close();
 page=name;render();window.scrollTo({top:0});
}
function hydrate(snapshot){
 if(snapshot.revision!==data.revision)draft=snapshot.mask;
 Object.assign(data,snapshot);runs=data.runs.slice();
}
function servicePage(){
 const changed=draft!==data.mask, filtered=rows(), count=groupCount(filtered,2);
 const recent=selected().map(batch=>groupCount(batch.items,2));
 const tabs=[['service','Overview'],['workflows','Compatibility'],['traffic','Traffic'],['history','History']];
 const title=`<div class="crumb">${headerLink('dashboard','Dashboard')}Services</div>
 ${page==='service'&&live&&data.services?serviceList():''}
 <div class="titlebar"><div><div class="headline"><h1>IIS portal</h1>${monitorLabel()}</div>
 <p>${esc(data.host)} · Atlas</p></div><div class="actions">${button('policy','Current policy')}
 ${button('rules',changed?'Review changes':'Rule review','primary')}</div></div>
 <div class="tabs">${tabs.map(([name,label])=>`<button data-action="visit:${name}" aria-current="${page===name?'page':'false'}">${label}</button>`).join('')}</div>`;
 if(page==='history'){
   return title+`<section class="surface"><h2>Policy revisions</h2><p>Restoring built-in settings keeps the current custom rules. Saving creates another revision.</p>`+
    [...data.history].reverse().map(h=>`<div class="setting"><span class="tile">${icon('repeat')}</span>
    <div class="grow"><b>Revision ${h.revision} ${h.revision===data.revision?'<span class="badge teal">Active</span>':''}</b>
    <small>${esc(timeLabel(h.at))}${h.after?' · After run #'+h.after:' · Initial policy'} · ${h.custom||0} custom</small>
    <small>${settings.map((_,i)=>ruleValue(h.mask,i)).join(' · ')}</small></div>
    ${h.mask===data.mask?'<span class="muted">Current settings</span>':button('restore:'+h.mask,'Review restore')}</div>`).join('')+'</section>';
 }
 if(page==='workflows')return title+workflowPage();
 if(page==='traffic')return title+`<section class="surface"><div class="heading"><h2>Monitor history</h2>${headerLink('requests','Request log')}</div><p>${filtered.length} requests across the last ${selected().length} runs. Each revision keeps its original outcomes.</p>`+
 [...data.history].reverse().map(h=>{
   const list=filtered.filter(row=>row.revision===h.revision);
   if(!list.length)return '';
   return `<button class="setting" data-action="log:revision-${h.revision}"><span class="tile">${icon('clock')}</span>
    <span class="grow"><b>Revision ${h.revision}</b><small>${timeLabel(list[0].at)} – ${timeLabel(list.at(-1).at)}</small>
    <small>${list.length} requests · ${groupCount(list,2)} matched · ${groupCount(list,3)} refused · ${list.filter(r=>r.gaps.length).length} with gaps</small></span>${icon('right')}</button>`;
 }).join('')+'</section>';
 const switches=settings.map(([name,path,,,symbol],i)=>`<div class="setting"><span class="tile">${icon(symbol)}</span><div class="grow"><b>${name}</b><small>${path} · ${esc(ruleValue(draft,i))}</small></div>
 <button role="switch" class="switch" data-action="toggle:${i}" aria-label="${name}" aria-checked="${bit(draft,i)}">${bit(draft,i)?'On':'Off'}</button></div>`).join('');
 return title+`<div class="notice">${icon('info')}<span>${changed?'Draft only. Review the impact before saving changes.':'This service records rule matches and forwards traffic in monitor mode.'}</span>${changed?button('discard','Discard draft'):''}</div>
 <div class="split"><section class="surface"><div class="heading"><h2>Protection settings</h2><span class="badge ${changed?'amber':'blue'}">${changed?'Draft':'Rev '+data.revision}</span></div>
 ${switches}
 <button class="setting" data-action="gateway"><span class="tile">${icon('lock')}</span><span class="grow"><b>Upstream TLS</b><small>Verified identity · ${esc(data.origin)}</small></span><span class="teal">${icon('ok')}</span>${icon('right')}</button>
 <button class="setting" data-action="visit:workflows"><span class="tile">${icon('clip')}</span><span class="grow"><b>Workflow checks</b><small>Synthetic HTTPS origin</small></span><strong class="blue">${data.workflows?data.workflows.passed+' / '+data.workflows.results.length:'Details'}</strong>${icon('right')}</button>
 </section><div class="stack"><section class="surface"><h2>Service details</h2>${dl([['Customer','Atlas'],['Profile','IIS portal v1'],['Origin','Synthetic lab'],['Certificate expiry',data.expires.slice(0,10)]])}</section>
 <section class="surface"><div class="heading"><h2>Advisory review</h2>${headerLink('intel','Threat intel')}</div><p>${data.intel?esc(data.intel.id)+' · '+data.intel.leads+' earlier requests on a listed build':'No advisory review recorded'}</p></section>
 <section class="surface"><h2>Monitor results</h2><p>Last ${recent.length} runs</p><div class="resultStat amber"><b>${count}</b><span>matches</span>${spark(recent,'svc')}</div>${headerLink('visit:traffic','View by revision')}</section></div></div>`;
}
function workflowPage(){
 const info=data.workflows;
 if(!info)return '<div class="notice">No recorded compatibility run.</div>';
 return `<section class="surface"><div class="heading"><h2>Workflow results <span class="badge ${info.passed===info.results.length?'teal':'amber'}">${info.passed} of ${info.results.length} passed</span></h2>${live?button('recheck','Run checks','primary'):''}</div>
 <p>${esc(info.profile)} · Revision ${info.policy_revision} · ${timeLabel(info.at)} · Synthetic HTTPS origin</p>
 <div class="scroll"><table><thead><tr><th>Workflow</th><th>Direct</th><th>Gateway</th><th>Result</th></tr></thead>
 <tbody>${info.results.map(item=>`<tr><td>${esc(item.label)}</td><td>${item.direct} · ${item.direct_ms} ms</td><td>${item.gateway} · ${item.gateway_ms} ms</td>
 <td><span class="badge ${item.passed?'teal':'coral'}">${item.passed?'Passed':'Check '+Object.keys(item.checks).filter(k=>!item.checks[k]).join(', ')}</span></td></tr>`).join('')}</tbody></table></div>
 <p>Checks compare status, headers and response bodies. The separate IIS 10.0 lab passed six checks on Windows Server 2022. Excluded workflows include ${esc(info.exclusions.join(', '))}.</p></section>`;
}
function compareRows(list, active, proposed){
 const totals={added:0,removed:0,same:0,unknown:0}, routes={};
 for(const row of list){
   const before=active.cases[row.case], after=proposed.cases[row.case], route=before?.route||'Routing';
   const tally=routes[route]??={added:0,removed:0,same:0,unknown:0};
   let key='unknown';
   if(before&&after&&!row.gaps.length&&!before.gaps.length&&!after.gaps.length)
    key=Boolean(before.matches.length)===Boolean(after.matches.length)?'same':after.matches.length?'added':'removed';
   totals[key]++;tally[key]++;
 }
 return {totals,routes};
}
function reviewPage(){
 const list=rows(), active=data.options[data.mask], proposed=data.options[draft];
 const {totals,routes}=compareRows(list,active,proposed), changed=data.mask!==draft;
 const available=live&&changed&&data.history.length<data.maxRevisions&&!busy;
 const steps=['Service','Settings','Impact','Review'];
 const result=`<div class="scroll"><table><thead><tr><th>Route</th><th>New</th><th>Cleared</th><th>Same</th><th>Unknown</th></tr></thead>
 <tbody>${[...Object.entries(routes),['All',totals]].map(([name,r])=>`<tr><td>${esc(name)}</td><td>${r.added}</td><td>${r.removed}</td><td>${r.same}</td><td>${r.unknown}</td></tr>`).join('')}</tbody></table></div>`;
 return `<div class="crumb">${headerLink('service','IIS portal')}Rule review</div>
 <div class="titlebar"><div class="headline"><h1>Rule review</h1><span class="badge ${changed?'amber':'teal'}">${changed?'Draft':'Current policy'}</span></div>${button('service','Edit settings')}</div>
 <div class="steps">${steps.map((label,i)=>`<span><b>${i===3?'4':icon('check')}</b>${label}</span>`).join('')}</div>
 <div class="split review"><section class="surface"><div class="heading"><h2>IIS request validation</h2>${headerLink('custom','Custom rules')}</div><p>Active revision ${data.revision} · ${esc(data.ruleset)} · ${list.length} recorded requests</p>
 ${rules.map(([id,name],i)=>`<button class="setting" data-action="rule:${id}"><span class="tile">${icon('shield')}</span><span class="grow"><b>${name} <small class="inline">${id}</small></b><small>${settings[i][1]} · ${esc(ruleValue(data.mask,i))}${bit(data.mask,i)!==bit(draft,i)?' → '+esc(ruleValue(draft,i)):''}</small></span><span class="badge ${bit(data.mask,i)===bit(draft,i)?'teal':'amber'}">${bit(data.mask,i)===bit(draft,i)?'Same':'Changed'}</span>${icon('right')}</button>`).join('')}
 <h3>Projected monitor matches</h3>${result}<p>New and cleared counts compare both policies on the same selected requests. Unknown includes refused hosts and inspection gaps.</p></section>
 <div class="stack"><section class="surface"><h2>Policy scope</h2>${dl([['Service',data.host],['Mode','Monitor only'],['Window','Last '+selected().length+' runs'],['New matches',totals.added],['Cleared',totals.removed]])}
 <p>${!live?'Offline preview. Settings can be compared here. Saving requires a live session.':data.history.length>=data.maxRevisions?'This session has reached its revision limit.':changed?'Save to this temporary service only. Earlier revisions remain in History.':'The selected settings match the active revision.'}</p>
 ${available?button('save','Save monitor policy','primary wide'):''}
 ${changed?button('discard','Discard draft','ghost wide'):button('service','Review settings','ghost wide')}
 ${headerLink('visit:history','Revision history')}</section>
 <section class="surface"><div class="heading"><h2>Method replay</h2><span class="badge blue">Offline</span></div>
 <p>Test ${data.methodImpact.proposed.includes('POST')?'allowing':'removing'} POST on /preview against ${data.methodImpact.samples} retained requests. This comparison changes only WEB-001.</p>
 ${button('methodReplay','Review method impact','ghost wide')}</section>
 <section class="surface"><h3>Candidate SHA-256</h3><code>${esc(proposed.digest)}</code></section></div></div>`;
}
async function changeSession(save){
 if(!live||busy||save&&draft===data.mask)return;
 const path=save?'/api/policy/'+data.revision+'/'+runs.at(-1).id+'/'+draft:'/api/workflows';
 const headers={'X-Pr0tect-Session':data.token};
 if(save)headers['X-Pr0tect-Review']=data.options[draft].digest;
 busy=true;show(save?'Saving monitor policy':'Checking workflows','<p role="status">Verifying the local service…</p>');
 try{
  const response=await fetch(path,{method:'POST',headers,signal:AbortSignal.timeout(30000)});
  if(!response.ok)throw new Error();
  hydrate(await response.json());
  busy=false;visit(save?'history':'workflows');
  toast(save?'Revision '+data.revision+' is active in monitor mode.':'Compatibility results updated.');
 }catch{
  show('Unable to confirm this change','<p>Reload the dashboard to check the current revision and results before trying again.</p>'+button('close','Close'));
 }finally{busy=false;}
}
function communityReview(s){
 const r=s.community;
 if(!r)return '';
 const labels={reviewable:'Ready for review',disputed:'Disputed',storage_full:'Review capacity reached',insufficient_sample:'Small sample',unconfirmed:'Unconfirmed',insufficient_local:'Awaiting local evidence',local_mismatch:'Different pattern'};
 return `<section class="surface"><div class="heading"><h2>Community review</h2>
 <span class="badge ${r.state==='reviewable'?'teal':'amber'}">${labels[r.state]||'Quarantined'}</span></div>
 <p>Fictional aggregate · Two reviewer groups signed the example. Compare their finding with authenticated local observations.</p>
 ${dl([['Sample majority',r.signal||'None'],['Reviewer groups',r.groups],['Local majority',r.local||'Unconfirmed'],['Local observations',r.observations]])}
 <p>Checks need at least ${r.minimum} observations and a clear majority. A match never changes traffic policy.</p>
 ${live&&s.active?button('sensor:compare','Add 10 local tests and compare','ghost wide'):''}
 </section>`;
}
function decoyPage(){
 const s=data.decoy;
 const rows=s.recent.map(item=>`<button class="setting" data-action="evidence:${item.id}">
   <span class="badge blue">${item.method}</span><span class="grow"><b>${esc(item.path_class)} · HTTP ${item.status}</b>
   <small>${timeLabel(item.at)} · Peer ${item.source.slice(0,8)}</small></span>${icon('right')}</button>`).join('');
 return `<div class="crumb">${headerLink('dashboard','Dashboard')}Atlas · IIS portal</div>
 <div class="titlebar"><div class="headline"><h1>Honeypot</h1><span class="badge ${s.active?'teal':'muted'}"><span class="dot"></span>${s.active?'Listening':'Off'}</span></div>
 <div class="actions">${live?button('sensor:refresh','Refresh')+button(s.active?'sensor:stop':'sensor:start',s.active?'Stop sensor':'Start sensor','primary'):monitorLabel()}</div></div>
 <div class="notice">${icon('info')}<span>This honeypot records test traffic separately and never forwards requests to your servers. A capture alone does not confirm an attack.</span></div>
 <div class="split"><div class="stack"><section class="surface">
 <div class="heading"><h2>Evidence timeline</h2>${live&&s.active?button('sensor:sample','Test capture','primary'):''}</div>
 <div class="sensorStats"><div><strong>${s.count}</strong>Retained</div><div><strong>${s.sources}</strong>Daily peer IDs</div><div><strong>${s.dropped}</strong>Pending drops</div></div>
 ${rows||'<div class="empty">No recorded observations. Ordinary gateway requests stay separate.</div>'}
 ${s.count>25?'<p>Showing the latest 25 retained events.</p>':''}
 ${live&&s.count?button('sensor:export','Export evidence','ghost wide'):''}
 </section></div><div class="stack">
 <section class="surface"><h2>Evidence controls</h2>
 ${dl([['Scope','Atlas · IIS portal'],['Retention',s.retention_days+' days / '+s.limit+' events'],['Source','Daily pseudonym'],['Verification','SHA-256 + HMAC']])}
 <p>Raw addresses, URLs, headers and bodies are excluded. This temporary workspace and its verification key disappear on shutdown.</p></section>
 ${communityReview(s)}
 <section class="surface"><h2>Optional reporting</h2><p>Separate approvals. Automatic reporting is off.</p>
 ${['private','community'].map(k=>`<button class="setting" data-action="report:${k}"><span class="tile">${icon(k==='private'?'lock':'globe')}</span><span class="grow"><b>${k==='private'?'Private collector':'pr0tect community'}</b><small>Preview counts only</small></span><span class="badge muted">Off</span>${icon('right')}</button>`).join('')}</section></div></div>`;
}
function reportPreview(key){
 const label=key==='private'?'Private collector':'pr0tect community';
 show(label,`<span class="badge monitor">Reporting off</span><h3>Outgoing fields</h3>
 <p>Only these counts are eligible for sharing. The recipient can see the sender’s network address.</p>
 <pre class="box">${esc(JSON.stringify(data.decoy.report,null,2))}</pre>
 <p>Each destination requires its own administrator approval. This temporary dashboard has no send capability.</p>`+button('close','Close'));
}
function evidenceDetail(id){
 const item=data.decoy.recent.find(item=>item.id===id);
 if(!item)return;
 show('Observation details',dl([['Captured',timeLabel(item.at)],['Event ID',item.id],['Peer ID',item.source],
 ['Method',item.method],['Path class',item.path_class],['Body bytes',item.body_bytes??'Unknown'],['Response','HTTP '+item.status],
 ['Profile revision',item.profile_revision],['Earlier drops',item.lost_before]])+button('close','Close'));
}
async function sensorAction(key){
 if(!live||busy)return;
 busy=true;
 try{
   const response=await fetch('/api/decoy/'+key,{method:'POST',headers:{'X-Pr0tect-Session':data.token},signal:AbortSignal.timeout(10000)});
   if(!response.ok)throw new Error();
   const result=await response.json();
   if(key==='export'){
     const a=document.createElement('a'), url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));
     a.href=url;a.download='pr0tect-evidence-'+result.sha256.slice(0,12)+'.json';a.click();
     setTimeout(()=>URL.revokeObjectURL(url),3000);
     show('Evidence export',`<p>${result.manifest.entries.length} records · Manifest SHA-256</p><code>${esc(result.sha256)}</code><p>Local export only. Nothing was reported.</p>`+button('close','Close'));
   }else{
     data.decoy=result;render();
     toast(({start:'Isolated sensor started.',stop:'Sensor stopped. Evidence retained.',sample:'Test observation recorded.',compare:'Local comparison updated.',refresh:'Evidence updated.'})[key]);
   }
 }catch{
   show('Sensor unavailable','<p>Refresh the evidence timeline to check its current state.</p>'+button('close','Close'));
 }finally{busy=false;}
}

function certificatePage(){
 const list=data.certificates, attention=list.filter(c=>c.status!=='current').length;
 const roles={serving:'Serving HTTPS',upstream:'Verified origin',unknown:'Inventory only'};
 return `<div class="crumb">${headerLink('dashboard','Dashboard')}Certificates</div>
 <div class="titlebar"><div><h1>Certificates</h1><p>Atlas · Public X.509 identities across services</p></div>${button('gateway','Gateway health')}</div>
 <section class="surface"><div class="heading"><h2>Expiry queue</h2>
 <span class="badge ${attention?'amber':'teal'}">${attention} to review</span></div>
 <p>Sorted by expiry. Select a certificate for its issuer, names and fingerprint.</p>
 ${list.map((c,index)=>`<button class="setting" data-action="identity:${index}">
 <span class="tile">${icon(c.purpose==='issuer'?'shield':'lock')}</span><span class="grow"><b>${esc(c.names[0]||c.subject)}</b>
 <small>${esc(c.service)} · ${esc(c.protocol.toUpperCase())}${c.port?' · '+c.port:''} · ${roles[c.deployment]}</small></span>
 <span class="grow"><b>${esc(c.expires.slice(0,10))}</b><small>${esc(c.issuer)}</small></span>
 <span class="badge ${c.status==='current'?'teal':c.status==='renew_soon'?'amber':'coral'}">${esc(c.status.replaceAll('_',' '))}</span>${icon('right')}</button>`).join('')}
 </section><div class="notice">${icon('info')}<span>Only the gateway serves a local identity. An origin check records the last verified TLS handshake. Inventory entries alone leave deployment and trust unknown.</span></div>`;
}
function identityDetail(index){
 const c=data.certificates[index];
 show('Certificate details',dl([['Label',c.label],['Owner service',c.service],['Purpose',c.purpose],['Subject',c.subject],
  ['DNS and IP names',c.names.join(', ')||'None recorded'],['Issuer',c.issuer],['Valid from',timeLabel(c.valid_from)],
  ['Expires',timeLabel(c.expires)],['Days left',Math.max(0,c.days_left)],['Deployment',c.deployment],
  ['Verification',c.verification],['Observed',timeLabel(c.observed_at)]])+
  '<h3>SHA-256</h3><div class="box"><code>'+esc(c.sha256)+'</code></div>'+
  (c.previous?'<h3>Previous SHA-256</h3><div class="box"><code>'+esc(c.previous)+'</code></div>':''));
}

function intelPage(){
 const r=data.intel;
 if(!r)return '<section class="surface"><h2>Threat intel</h2><p>No advisory review recorded.</p></section>';
 const missing=Object.entries(r.gaps);
 const lead=r.earliest;
 const coverage=r.coverage;
 return `<div class="crumb">${headerLink('service','IIS portal')}Threat intel</div>
 <div class="titlebar"><div><div class="headline"><h1>${esc(r.id)}</h1><span class="badge blue">Synthetic advisory</span></div>
 <p>Atlas · ${esc(data.host)} · Review captured ${esc(timeLabel(r.as_of))}</p></div>${button('visit:traffic','Traffic history')}</div>
 <div class="notice">${icon('info')}<span>${esc(r.conclusion)}</span></div>
 ${data.signedFeeds?.length?`<div class="heading"><span class="badge ${data.signedFeeds.some(s=>s.state!=='current'||s.sync?.attention)?'amber':'teal'}">${data.signedFeeds.some(s=>s.state!=='current'||s.sync?.attention)?'Signed feed needs attention':'Signed feed verified'} · ${live?'Local status':'At capture'}</span>${headerLink('visit:updates','Offline updates')}</div>`:''}
 <div class="split"><div class="stack"><section class="surface">
 <div class="heading"><h2>Earlier activity</h2><span class="badge amber">${r.leads?'Review needed':'No qualifying lead'}</span></div>
 <p>Retained requests before import, including compatibility tests. This review stays fixed as new traffic arrives.</p>
 <div class="sensorStats"><div><strong>${r.reviewed}</strong>Reviewed</div>
 <div><strong>${r.leads}</strong>Listed build</div><div><strong>${r.unknown}</strong>Unresolved</div></div>
 ${r.unaffected?'<p>'+r.unaffected+' requests on unaffected versions</p>':''}
 ${lead?`<button class="setting" data-action="earliest"><span class="tile">${icon('clock')}</span><span class="grow">
 <b>First observed · ${esc(lead.method)} ${esc(lead.route)}</b>
 <small>${esc(timeLabel(lead.at))} · Inventory revision ${lead.profile_revision}</small></span>${icon('right')}</button>`:'<p>No matching activity in the retained metadata.</p>'}
 ${r.latest?`<button class="setting" data-action="latest"><span class="tile">${icon('clock')}</span><span class="grow">
 <b>Last observed · ${esc(r.latest.method)} ${esc(r.latest.route)}</b>
 <small>${esc(timeLabel(r.latest.at))} · Inventory revision ${r.latest.profile_revision}</small></span>${icon('right')}</button>`:''}
 <div class="heading"><h3>Evidence gaps</h3>${headerLink('reviewScope','Time window')}</div>${missing.length?dl(missing):'<p>No recorded gaps. Capture completeness remains unknown.</p>'}
 </section><section class="surface"><div class="heading"><h2>Advisory sources</h2><span class="muted">Local snapshots</span></div>
 ${r.sources.map((s,i)=>`<button class="setting" data-action="source:${i}"><span class="tile">${icon('layers')}</span>
 <span class="grow"><b>${s.kind==='kev'?'KEV catalog':s.kind==='epss'?'Likelihood · EPSS':'Vendor advisory · OSV'}</b>
 <small>${esc(s.source)} · Rev ${s.revision} · ${esc(s.status)}</small></span>${icon('right')}</button>`).join('')}
 </section></div><div class="stack"><section class="surface"><div class="heading"><h2>Service exposure</h2>${headerLink('buildEvidence','Build evidence')}</div>
 ${dl([['Version status',r.version_status],['Policy mode',r.policy],['Mitigation',r.mitigation],['Investigation',r.investigation],['Patch status',r.patch]])}
 <p>${esc(r.reason)}</p>${headerLink('decisions','Decision evidence')}</section>
 <section class="surface"><div class="heading"><h2>Listener coverage</h2>
 <span class="badge amber">${coverage.passed} / ${coverage.total} verified</span></div>
 ${coverage.paths.map(p=>`<div class="setting"><span class="tile">${icon(p.status==='complete'?'ok':'alert')}</span>
 <span class="grow"><b>${esc(p.host)} · ${p.port}</b><small>${esc(p.scope)} · ${esc(p.status)} · ${esc(p.reason)}</small></span></div>`).join('')}
 </section><section class="surface"><div class="heading"><h2>Advisory signals</h2>${headerLink('signalEvidence','Sources')}</div>
 ${dl([['Exploitation',r.exploitation],['Severity',r.severity],['Likelihood',r.likelihood]])}
 <p>The example catalog is fictional. A listing alone cannot identify an affected local build.</p></section></div></div>`;
}
function buildEvidence(){
 const r=data.intel;
 show('Build evidence', '<p>'+esc(timeLabel(r.as_of))+' · '+esc(r.reason)+'</p>'+
  r.instances.map(v=>'<h3>'+esc(v.instance+' · '+v.component)+'</h3>'+dl([
   ['Decision',v.status],['Package',v.package?v.ecosystem+' · '+v.package:'Unknown'],['Build',v.build],
   ['Observed',timeLabel(v.observed_at)],['Inventory source',v.source],['Reason',v.reason],
   ['Advisory',v.advisory?v.advisory+' · '+v.feed+' rev '+v.revision:'Unknown']])).join(''));
}
function signalEvidence(){
 const r=data.intel;
 show('Advisory signals','<p>EPSS estimates the chance of observed exploitation in the next 30 days across the wider population. It cannot establish a local incident.</p>'+
  r.signals.map(s=>'<h3>'+esc(s.signal)+'</h3>'+dl([['Source',s.source],['Identifier',s.id],['Revision',s.revision],
   ['Dated',s.at.slice(0,10)],['Value',s.signal==='EPSS'?(s.value*100).toFixed(2)+'%'+(s.fresh?'':' · stale'):s.value]])).join('')+
   '<p>All displayed scores and source records are fictional.</p>');
}
function sourceDetail(index){
 const s=data.intel.sources[index];
 show('Advisory source',dl([['Source',s.source],['Format',s.kind.toUpperCase()],['Revision',s.revision],['Result',s.status],
  ['Terms',s.terms],['Issued',timeLabel(s.issued)],['Imported',timeLabel(s.received)],['Checked',timeLabel(s.checked)],
  ['Age at review',s.age_seconds+' s'],['Trust at review',s.verification?feedName(s.verification.state):'Local file']])+'<h3>Snapshot SHA-256</h3><div class="box"><code>'+esc(s.sha256)+'</code></div>');
}
function reviewScope(){
 const w=data.intel.window, date=value=>value?timeLabel(value):'Unavailable';
 show('Review window',dl([['Requested start',w.start?date(w.start):'All retained requests'],['Requested end',w.end?date(w.end):'Import boundary'],
  ['Import',date(w.imported_at)],['First checked',date(w.first_checked)],['Last checked',date(w.last_checked)],
  ['Unavailable fields',w.unavailable.join(', ')||'None requested']])+'<h3>Missing fields by request</h3>'+
  (Object.keys(w.missing_fields).length?dl(Object.entries(w.missing_fields)):'<p>None observed.</p>')+
  '<h3>Known collection gaps</h3>'+w.intervals.map(i=>dl([['From',date(i.start)],['To',date(i.end)],['Reason',i.reason]])).join('')+
  '<p>The local gateway retains up to 1,000 requests per service. Earlier activity and unreported outages may be missing.</p>');
}
function decisionDetail(){
 const r=data.intel;
 show('Decision evidence',Object.entries(r.decisions).map(([name,d])=>
  '<h3>'+esc(name[0].toUpperCase()+name.slice(1))+'</h3>'+dl([['Status',d.status],['As of',timeLabel(d.at)],['Reason',d.reason]])).join('')+
  '<h3>Policy digest</h3><div class="box"><code>'+esc(r.coverage.binding.policy_digest||'Unavailable')+'</code></div>');
}
function leadDetail(key){
 const lead=data.intel[key];
 show((key==='earliest'?'First':'Last')+' observed request',dl([['Observed',timeLabel(lead.at)],['Route',lead.method+' '+lead.route],['Inventory revision',lead.profile_revision]])+
  lead.versions.map(v=>'<h3>Version evidence</h3>'+dl([['Instance',v.instance],['Package',v.ecosystem+' · '+v.package],['Build',v.build],
   ['Observation',timeLabel(v.observed_at)],['Source',v.source],['Advisory',v.advisory]])).join('')+
  '<p>This retained observation cannot establish the start of exposure or an intrusion.</p>');
}

function methodReplay(){
 const r=data.methodImpact;
 const label=value=>value===null?'Unknown':value?'Allow':'Deny';
 const lines=Object.entries(r.routes).map(([name,row])=>
  '<h3>'+esc(name)+'</h3>'+dl([['New denials',row.newly_denied],['New allowances',row.newly_allowed],
  ['Unchanged',row.unchanged],['Unevaluable',row.unevaluable]])).join('');
 const tests=r.fixtures.map(f=>{
   const missed=f.proposed_allow===true&&!f.expected_allow;
   const unexpected=f.proposed_allow===false&&f.expected_allow;
   const tag=f.proposed_allow===null?'Untested':missed?'Missed':unexpected?'False positive':'Passed';
   return `<div class="setting"><span class="grow"><b>${esc(f.label)}</b>
   <small>${esc(f.method)} ${esc(f.route)} · ${label(f.current_allow)} → ${label(f.proposed_allow)}</small></span>
   <span class="badge ${tag==='Passed'?'teal':tag==='Untested'?'muted':'amber'}">${tag}</span></div>`;
 }).join('');
 show('Method replay', '<p>WEB-001 only · Policy revision '+r.policy_revision+
  '. This read-only comparison uses all retained metadata at capture. No requests are sent.</p>'+
  dl([['Route',r.route],['Current',r.current.join(', ')],['Proposed',r.proposed.join(', ')],
      ['Samples',r.samples],['From',r.start?timeLabel(r.start):'Unknown'],['To',r.end?timeLabel(r.end):'Unknown']])+
  '<h3>Projected decisions</h3>'+dl([['New denials',r.totals.newly_denied],['New allowances',r.totals.newly_allowed],
      ['Unchanged',r.totals.unchanged],['Unevaluable',r.totals.unevaluable]])+
  '<p>Other rules may also match. Gaps, missing routes and older revisions stay unevaluable.</p>'+
  '<h3>Workflow checks</h3>'+dl([['False positives',r.false_positives],['Missed cases',r.missed],['Untested',r.untested]])+
  tests+'<h3>By route</h3>'+lines);
}

let feedTicket=null;
const feedName=state=>({current:'Verified',recalled:'Recalled',rotated:'Issuer changed',expired:'Expired',clock_error:'Check clock',awaiting:'Awaiting update'}[state]||'Unknown');
function recallChecks(s){
 const result=s.sync;
 const state=result?.attention?'Check required':result?'Verified':'No checks recorded';
 const labels={rejected:'Rejected',unavailable:'Unavailable',updated:'New list applied',unchanged:'No change',stale:'Stale list'};
 return `<section class="surface"><div class="heading"><h2>Recall checks</h2>
  <span class="badge ${result?.attention?'amber':result?'teal':'blue'}">${state}</span></div>
  ${result?dl([['Last result',labels[result.result]||'Unknown'],['Last check',timeLabel(result.checked)],
   ['Last verified',result.verified?timeLabel(result.verified):'None'],['Last failed check',result.failed?timeLabel(result.failed):'None']]):
   '<p>An administrator can opt in to HTTPS checks every five minutes. No reports or traffic data are sent.</p>'}
  ${result?.failed&&result.result==='updated'?'<p>The simulated retry applied the signed list after an outage. No network request was made.</p>':''}
  ${result?.attention?'<p>Check the connection and list age. Existing withdrawals remain in force.</p>':''}
 </section>`;
}
function updatesPage(){
 const list=data.signedFeeds||[];
 return `<div class="crumb">${headerLink('intel','Threat intel')}Offline updates</div>
 <div class="titlebar"><div><h1>Offline updates</h1><p>Atlas · Signed advisory feeds · ${live?'Local exercise':'Captured status'}</p></div>
 ${button('intel','Advisory review')}</div>
 <div class="split customLayout"><div class="stack">
 ${list.map((s,i)=>`<section class="surface">
 <div class="heading"><h2>${esc(s.source)}</h2><span class="badge ${s.state==='current'?'teal':s.state==='recalled'?'coral':'amber'}">${esc(feedName(s.state))}</span></div>
 <p>${esc(s.kind.toUpperCase())} · Vendor advisory snapshot</p>
 <div class="sensorStats"><div><strong>${s.sequence}</strong>Update</div><div><strong>${s.epoch}</strong>Key epoch</div><div><strong>${s.recall_sequence}</strong>Recall list</div></div>
 ${dl([['Signed on',s.issued?timeLabel(s.issued):'Pending'],['Update expires',s.expires?timeLabel(s.expires):'Pending'],['Issuer expires',timeLabel(s.authority_expires)]])}
 ${headerLink('feedProof:'+i,'Inspect verification details')}
 </section>${recallChecks(s)}`).join('')||'<div class="notice">No signed feeds configured.</div>'}
 </div>
 <section class="surface"><h2>Review before applying</h2>
 ${!live?'<p>This offline report shows status at capture. Changes require a live local session.</p>':
 list.map(s=>s.state==='current'?s.sequence===1?
 '<p>Review a signed replacement for the fictional vendor advisory. The gateway checks the issuer, file digest, expiry and update sequence.</p>'+button('feedPreview','Review update','primary wide'):
 '<p>The second update is installed. Review a signed notice to withdraw this snapshot from the active catalog.</p>'+button('feedPreview','Review recall','ghost wide'):
 s.state==='recalled'?'<div class="notice">The vendor snapshot has been withdrawn. The original advisory review remains available as historical evidence.</div>':
 '<div class="notice">The feed needs attention. A current signed update is required before a new trial.</div>').join('')}
 <p>These synthetic files stay on this machine. Importing an advisory never enables a blocking rule.</p></section></div>`;
}
function feedProof(i){
 const s=data.signedFeeds[i];
 const line=(label,v)=>v?`<h3>${label}</h3><div class="box"><code>${esc(v)}</code></div>`:'';
 show('Feed verification',dl([['Source',s.source],['State',feedName(s.state)],['Feed revision',s.revision||'Pending']])+
  line('Authorized Ed25519 public key',s.issuer)+line('Snapshot SHA-256',s.sha256)+line('Content ID for recalls',s.content));
}
async function feedAction(confirm,recovery=false){
 if(!live||busy||confirm&&!feedTicket)return;
 const headers={'X-Pr0tect-Session':data.token};
 if(confirm)headers['X-Pr0tect-Review']=feedTicket;
 feedTicket=null;busy=true;
 try{
  const res=await fetch('/api/updates/'+(recovery?'recovery':confirm?'confirm':'preview'),{method:'POST',headers,credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(10000)});
  if(!res.ok)throw Error();
  const result=await res.json();
  if(confirm){hydrate(result);visit('updates');toast('Local feed status updated.');return;}
  if(page!=='updates')return;
  feedTicket=result.ticket;
  const recall=result.action==='recall';
  show(recall?'Review signed recall':'Review signed update',`<h3>${esc(result.source)}</h3><p>${recall?
   'Withdraw this content from live advisory decisions. Dependent trials suspend on their next check. This recall persists across signing key changes.':
   'The signature and file digest match the authorized issuer. The captured advisory review remains unchanged.'}</p>`+
   dl(recall?[['Recall sequence',result.sequence],['Withdrawn snapshots',result.targets.length]]:
    [['Update sequence',result.sequence],['Records',result.records],['Key epoch',result.epoch],['Expires',timeLabel(result.expires)]])+
   `<h3>${recall?'Content ID':'File SHA-256'}</h3><div class="box"><code>${esc(recall?result.content:result.sha256)}</code></div>
   <p>Confirm within 90 seconds. This affects only the disposable lab.</p>`+
   button('feedConfirm',recall?'Confirm recall':'Apply signed update','primary wide')+
   (recall?'<p>To test recovery instead, simulate an outage and apply this same notice on retry. No connection leaves the lab.</p>'+
   button('feedRecovery','Simulate outage and retry','ghost wide'):'')+button('close','Cancel','ghost wide'));
 }catch{show('Check the current feed','<p>The preview expired or could not be verified. Refresh before trying again.</p>');}
 finally{busy=false;}
}
