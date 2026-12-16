// Authenticated management pages. Only public mitigation metadata can reach a model.
const intelPages={overview:'Overview',database:'CVE Database',library:'Threat Library',managed:'Managed Rules',
 custom:'Custom Rules',ai:'AI Rule Generator',queue:'Approval Queue',gaps:'Protection Gaps',jobs:'Schedules',history:'Update History'};
let intelTab='overview', intelState, intelOffset=0, intelRequest=0, intelSelection='';
function intelMenu(){
 return '<details id="intelMenu"><summary>Threat Intelligence</summary>'+Object.entries(intelPages).map(([k,v])=>
 `<button class="navItem" data-action="intel:${k}"><span>${v}</span></button>`).join('')+'</details>';
}
function intelSummary(i){
 if(!i)return '';
 const metrics=[['CVE records',i.cves,'database'],['KEV',i.kev,'library'],['Critical',i.critical,'gaps'],
  ['AI rules',i.ai,'ai'],['Pending',i.pending,'queue'],['Gaps',i.gaps,'gaps'],
  ['Feeds',i.failures?i.failures+' errors':i.sources+' synced','jobs']];
 return `<div class="intelSummary">${metrics.map(([label,value,k])=>`<button data-action="intel:${k}">${label} <b>${value==null?'Unknown':esc(value.toLocaleString())}</b></button>`).join('')}
 <button data-action="intel:jobs">Last sync <b>${i.last?new Date(i.last*1000).toLocaleDateString():'Never'}</b></button>
 <button data-action="intel:jobs">Next <b>${i.due?new Date(i.due*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):'Paused'}</b></button></div>`;
}
function intelFields(d){
 const field=(id,label,value='',type='text')=>`<label>${label}<input type="${type}" id="ti-${id}" value="${esc(value)}"></label>`;
 const select=(id,label,values,chosen)=>`<label>${label}<select id="ti-${id}">${values.map(v=>`<option ${chosen===v?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
 const action=(k,text)=>button('ti:'+k,text,'ghost');
 const services=data.protection.services.filter(s=>s.kind==='https').map(s=>s.name);
 if(!services.includes(intelSelection))intelSelection=services[0]||'';
 const service=select('service','HTTPS service',services,intelSelection);
 const pick=services.length?service:'<p>Add an HTTPS service to assign a rule or inventory.</p>'+button('protect:new','Add service');
 const templates=d.pack.rules.map(r=>r.name);
 const pagebody=html=>'<section class="surface intelPanel">'+html+'</section>';
 const jobs=Object.entries(d.jobs);
 if(intelTab==='overview')return pagebody(`<h2>Source health</h2><p>Public advisory records and reputation entries do not add WAF signatures. Missing sources remain unknown. Current population is retained offline.</p>
 ${Object.entries(d.urls).map(([k,v])=>`<div class="gatewayRow"><span><strong>${k.toUpperCase()}</strong> · ${fmt(d.sources[k]?.count)} records<br><small>${esc(v)} · ${when(d.sources[k]?.at)}</small></span>${action('run:'+k,'Sync')}</div>`).join('')}`);
 if(['database','library'].includes(intelTab))return pagebody(`<div class="customForm">${select('source','Source',Object.keys(d.urls),intelTab==='database'?'cve':'kev')}
 ${field('term','ID or text')}<label><input id="ti-critical" type="checkbox">CVSS ≥ 9</label><label><input id="ti-kev" type="checkbox">Known exploited</label></div>
 <div class="actions">${action('search','Search')}${action('prev','Previous')}${action('next','Next')}</div><div id="ti-results"></div>`);
 if(intelTab==='jobs')return pagebody('<p>Times are local. The scheduler runs without an open browser. Source downloads can be large. IP reputation imports require approval by starting the paused DROP job.</p>'+jobs.map(([k,j])=>`
 <article><b>${k.toUpperCase()} · ${j.paused?'Paused':j.running?'Running · '+esc(d.progress[k]||'Starting'):'Scheduled'}</b>
 <p>Last success ${when(j.last)} · Next ${j.paused?'Paused':when(j.due)} · ${esc(j.error)}</p>
 <div class="actions">${field('interval-'+k,'Minutes',j.interval/60,'number')}${action('save:'+k,'Save interval')}${action((j.error?'retry:':'run:')+k,j.error?'Retry':'Run now')}${action((j.paused?'resume:':'pause:')+k,j.paused?'Resume':'Pause')}</div></article>`).join(''));
 if(intelTab==='history')return pagebody(d.events.map(e=>`<p>${esc([when(e.at),e.actor,e.action,e.name,e.reason].join(' · '))}</p>`).join('')||'No operations recorded.');
 if(intelTab==='managed')return pagebody(`<h2>Signed path restrictions · Pack ${d.pack.version}</h2>
 <p>Development signing key. Human review required for new logic. A path restriction cannot replace a vendor update.</p>${pick}
 ${d.pack.rules.map(t=>`<article><strong>${esc(t.name+' · '+(t.cve||'Generic')+' · '+t.route+(t.prefix?'/*':''))}</strong><p>${esc(t.risk)}</p><small>${esc(t.source)}</small>
 ${services.length?action('propose:'+t.name,'Test and propose'):''}</article>`).join('')}`);
 if(intelTab==='gaps'){
  const a=d.assets[intelSelection]||{};
  return pagebody(pick+(services.length?`<div class="customForm">${['application','vendor','product','version','os','build'].map(k=>field(k,k.toUpperCase(),a[k]||'')).join('')}</div>
  <label>CycloneDX components or SPDX packages (JSON, up to 500)<textarea id="ti-sbom"></textarea></label>
  ${action('inventory','Save and correlate')}</p>`:'')+
  '<p>Showing up to 500 prioritized candidates. Version uncertainty needs manual review. Affected systems need a vendor patch. Blocking of a vulnerability is unverified.</p>'+
  d.findings.filter(r=>r.service===intelSelection).map(r=>`<article><b>${esc(r.id)} · ${r.kev?'KEV · ':''}${esc(r.status)}</b><p>${esc(r.product+' '+r.version+' · '+r.title)}</p>
  ${esc(d.pack.rules.find(t=>t.cve===r.cve)?.name||'No mapped mitigation')} · ${esc(r.source)} · CVSS ${fmt(r.score)}</article>`).join(''));
 }
 if(intelTab==='ai'){
  const c=d.config;
  return pagebody(`<p>Local uses the loopback Ollama chat API. External providers receive only public template metadata and the draft decision. Enter a conservative reserve per call. This is a local allowance, not a billing guarantee.</p>
  <div class="customForm">${select('provider','Provider',['local','openai','mistral'],c.provider)}${field('model','Generator',c.model)}${field('reviewer','Independent model',c.reviewer)}${field('token',d.has_token?'API key saved':'External API key','','password')}
  ${field('price','Reserve per call, cents',c.price,'number')}${field('budget','Monthly cap, cents',c.budget,'number')}
  <label><input type="checkbox" id="ti-enabled" ${c.enabled?'checked':''}>Enable scheduled and manual proposals</label></div>
  ${action('provider','Save provider')}<p>Monthly calls and reserves · ${esc(JSON.stringify(d.spend))}</p>
  ${pick}${select('template','Documented mitigation',templates)}${services.length?action('generate','Generate and review'):''}`);
 }
 const p=d.policies[intelSelection]||d.defaults;
 return pagebody(`<h2>Approval policy</h2>${pick}
 ${services.length?`<div class="customForm">${select('mode','Maximum automation',['manual','stage','monitor','block'],p.mode)}
 ${select('template','Preauthorized template',templates,p.template)}${field('start','Start UTC hour',p.start,'number')}${field('end','End UTC hour',p.end,'number')}
 ${field('hours','Minimum observation hours',p.hours,'number')}${field('samples','Minimum clean requests',p.samples,'number')}
 <label><input type="checkbox" id="ti-human" ${p.human?'checked':''}>Require human approval</label></div>
 <p>Automatic blocking applies only to this service and signed template. All AI decisions require human review. Shadow hits prevent promotion. Restarting resets observation.</p>${action('policy','Save policy')}`:''}
 ${d.rules.map(r=>`<article><b>${esc([r.library,r.service,r.rule.name,r.rule.method,r.rule.route,r.state].join(' · '))}</b>
 <p>${r.attached?'Service binding current':'Service changed or removed'} · ${r.observed.samples||0} observations · ${r.observed.hits||0} matches · ${r.test.controls} isolated controls · ${r.test.mean_ns} ns</p>
 <div class="actions">${r.state==='retired'?'':(r.state==='block'?action('monitor:'+r.id,'Roll back to monitor'):r.state==='monitor'?action('block:'+r.id,'Review for blocking'):action('monitor:'+r.id,'Monitor'))+action('false-positive:'+r.id,'False positive and retire')+action('retired:'+r.id,'Retire')}</div></article>`).join('')}`);
}

const intelCall=(action,body)=>customerRequest('intelligence/'+action,JSON.stringify(body),140000);
async function intelAction(action,key){
 const nonce=++intelRequest;
 const read=k=>$('ti-'+k).value.trim(),number=k=>Number(read(k)),checked=k=>$('ti-'+k).checked;
 const msg=$('intelMessage');
 if(!msg)return;
 let payload={},command=action;
 msg.textContent='Working…';
 try{
  if(['search','prev','next'].includes(action)){
   intelOffset=action==='search'?0:Math.max(0,intelOffset+(action==='next'?50:-50));
   command='search';payload={source:read('source'),offset:intelOffset,term:read('term'),critical:checked('critical'),exploited:checked('kev')};
  }else if(['pause','resume','retry','run','save'].includes(action)){
   command='schedule';payload={name:key,op:action,interval:action==='save'?number('interval-'+key)*60:undefined};
  }else if(['monitor','block','false-positive','retired'].includes(action)){
   if(!confirm('Apply this decision to the selected rule?')){msg.textContent='Cancelled';return;}
   command='decision';payload={name:key,op:action};
  }else if(action==='inventory'){
   for(const k of ['service','application','os','product','vendor','version','build','sbom'])payload[k]=read(k);
  }else if(action==='policy'){
   if(!checked('human')&&!confirm('Allow automatic decisions within this policy?')){msg.textContent='Cancelled';return;}
   payload={service:read('service'),policy:{mode:read('mode'),template:read('template'),human:checked('human'),
    start:number('start'),end:number('end'),hours:number('hours'),samples:number('samples')}};
  }else if(action==='provider'){
   payload={token:read('token'),config:{enabled:checked('enabled'),provider:read('provider'),model:read('model'),reviewer:read('reviewer'),price:number('price'),budget:number('budget')}};
  }else if(action==='suspend'){
   payload={value:!intelState.summary.suspended};
  }else if(action==='propose'||action==='generate'){
   payload={service:read('service'),name:key||read('template')};
  }
  const result=await intelCall(command,payload);
  if(nonce!==intelRequest||!msg.isConnected)return;
  if(result.error)throw Error(result.error);
  if(command==='search'){
   $('ti-results').innerHTML=result.rows.map((r,n)=>`<article><button class="link" data-intel-id="${esc(r.id)}" data-source="${esc(r.source)}">${esc(r.id)}</button> · ${fmt(r.score)} · ${esc(r.updated)}<p>${esc(r.title)}</p></article>`).join('');
   msg.textContent=result.rows.length+' results starting at '+(intelOffset+1);
   return;
  }
  intelState=result;
  data.intelligence=result.summary;
  $('intelBody').innerHTML=intelFields(result);
  $('intelSuspend').textContent=result.summary.suspended?'Resume monitoring':'Suspend patch engine';
  msg.textContent=action==='read'?'':'Saved · '+action;
  if(['database','library'].includes(intelTab))return intelAction('search');
 }catch(e){msg.textContent=e.message;}
}
function openIntel(tab){
 if(tab==='custom'){settingsTab='custom';return visit('settings');}
 intelTab=tab;page='intelligence';menu(false);
 $('gatewayView').classList.remove('ops');
 $('intelMenu').open=true;
 document.querySelectorAll('nav button').forEach(b=>{const active=b.dataset.action==='intel:'+tab;b.classList.toggle('active',active);b.setAttribute('aria-current',active?'page':'false');});
 $('gatewayView').innerHTML=`<div class="titlebar"><h1>${intelPages[tab]}</h1><div class="actions">${button('ti:read','Refresh')}<button class="ghost" id="intelSuspend" data-action="ti:suspend" disabled>Checking status</button></div></div><p id="intelMessage" role="status"></p><div id="intelBody"></div>`;
 intelAction('read').then(()=>{if($('intelSuspend')&&intelState)$('intelSuspend').disabled=false;});
 window.scrollTo(0,0);
}
document.addEventListener('change',e=>{if(e.target.id==='ti-service'){intelSelection=e.target.value;$('intelBody').innerHTML=intelFields(intelState);}});
document.addEventListener('click',async e=>{
 const target=e.target.closest('[data-intel-id]');
 if(!target)return;
 const modal=document.createElement('dialog');
 modal.className='opsDetail';
 modal.innerHTML='<form method="dialog"><button>Close</button></form><h2>Source records and revisions</h2><pre class="ruleData">Loading…</pre>';
 document.body.append(modal);modal.onclose=()=>modal.remove();modal.showModal();
 try{
  const result=await intelCall('detail',{source:target.dataset.source,key:target.dataset.intelId});
  modal.querySelector('pre').textContent=JSON.stringify(result,null,2);
 }catch(err){modal.querySelector('pre').textContent=err.message;}
});
