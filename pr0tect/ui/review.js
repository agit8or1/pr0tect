let page='dashboard', draft=data.mask;
const settings=[
 ['Read-only preview','/preview','GET and HEAD','Also allow POST','layers'],
 ['Upload limit','/publish','8 KiB','128 KiB','upload'],
 ['JSON only','/publish','application/json','Also allow text/plain','code']
];
const bit=(mask,i)=>Boolean(mask&(1<<i));
const ruleValue=(mask,i)=>settings[i][bit(mask,i)?2:3];
const currentPage=()=>['service','workflows','traffic','history'].includes(page)?'service':page;
const timeLabel=value=>value.replace('T',' ').replace('Z',' UTC');
const monitorLabel=()=>'<span class="badge monitor"><span class="dot"></span>Monitor only</span>';
const headerLink=(action,label)=>`<button class="link" data-action="${action}">${esc(label)}${icon('right')}</button>`;
function visit(name){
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
 <div class="titlebar"><div><div class="headline"><h1>IIS portal</h1>${monitorLabel()}</div>
 <p>${esc(data.host)} · Atlas</p></div><div class="actions">${button('policy','Current policy')}
 ${button('rules',changed?'Review changes':'Rule review','primary')}</div></div>
 <div class="tabs">${tabs.map(([name,label])=>`<button data-action="visit:${name}" aria-current="${page===name?'page':'false'}">${label}</button>`).join('')}</div>`;
 if(page==='history'){
   return title+`<section class="surface"><h2>Policy revisions</h2><p>Restoring settings opens a draft. Saving it creates another revision.</p>`+
    [...data.history].reverse().map(h=>`<div class="setting"><span class="tile">${icon('repeat')}</span>
    <div class="grow"><b>Revision ${h.revision} ${h.revision===data.revision?'<span class="badge teal">Active</span>':''}</b>
    <small>${esc(timeLabel(h.at))}${h.after?' · After run #'+h.after:' · Initial policy'}</small>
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
 <p>Checks compare status, headers and response bodies. Real IIS versions still require testing. Excluded workflows include ${esc(info.exclusions.join(', '))}.</p></section>`;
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
 <div class="split review"><section class="surface"><h2>IIS request validation</h2><p>Active revision ${data.revision} · ${esc(data.ruleset)} · ${list.length} recorded requests</p>
 ${rules.map(([id,name],i)=>`<button class="setting" data-action="rule:${id}"><span class="tile">${icon('shield')}</span><span class="grow"><b>${name} <small class="inline">${id}</small></b><small>${settings[i][1]} · ${esc(ruleValue(data.mask,i))}${bit(data.mask,i)!==bit(draft,i)?' → '+esc(ruleValue(draft,i)):''}</small></span><span class="badge ${bit(data.mask,i)===bit(draft,i)?'teal':'amber'}">${bit(data.mask,i)===bit(draft,i)?'Same':'Changed'}</span>${icon('right')}</button>`).join('')}
 <h3>Projected monitor matches</h3>${result}<p>New and cleared counts compare both policies on the same selected requests. Unknown includes refused hosts and inspection gaps.</p></section>
 <div class="stack"><section class="surface"><h2>Policy scope</h2>${dl([['Service',data.host],['Mode','Monitor only'],['Window','Last '+selected().length+' runs'],['New matches',totals.added],['Cleared',totals.removed]])}
 <p>${!live?'Offline preview. Settings can be compared here. Saving requires a live session.':data.history.length>=data.maxRevisions?'This session has reached its revision limit.':changed?'Save to this temporary service only. Earlier revisions remain in History.':'The selected settings match the active revision.'}</p>
 ${available?button('save','Save monitor policy','primary wide'):''}
 ${changed?button('discard','Discard draft','ghost wide'):button('service','Review settings','ghost wide')}
 ${headerLink('visit:history','Revision history')}</section>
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
