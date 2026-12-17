// A finite window over authenticated HTTPS event records. No synthetic samples.
let horizon=3600,grouping='Category',drills=[];
const when=t=>t?new Date(t*1000).toLocaleString():'Not recorded';
const fmt=(value,unit='')=>value==null?'Unavailable':value+unit;
function timing(rows,field,q){
 const value=percentile(rows,field,q);
 return value==null?'No samples':fmt(value,' ms');
}
function percentile(rows,field,q){
 const v=rows.map(r=>r[field]).filter(Number.isFinite).sort((a,b)=>a-b);
 return v.length?v[Math.ceil(v.length*q)-1]:null;
}
function drill(label,rows,content,cls='',explanation=''){
 const id=drills.push({label,rows,explanation})-1;
 return `<button class="${cls}" data-action="drill:${id}" aria-label="${esc(label)}">${content}</button>`;
}
function detailsFor(id){
 showEvents(drills[id]);
}
function showEvents({label,rows,explanation}){
 const modal=document.createElement('dialog');
 modal.className='opsDetail';
 modal.innerHTML=`<form method="dialog"><button class="ghost">Close</button></form><h2>${esc(label)}</h2><p>${esc(explanation)}</p>
 <p>${rows.length} retained HTTPS events · paths are private fingerprints · timestamps are local</p>`+
 rows.map(e=>`<article><b>${esc(e.service)} · ${esc(e.reason)} · ${e.status||'No response'}</b>
 <p>${when(e.time)} · ${esc(e.client)} · ${esc(e.route||'No path')} · ${fmt(e.ms,' ms')}</p>
 ${e.network_feed?'<p>Network feed · '+esc(e.network_feed)+'</p>':''}
 ${(e.patch_matches||[]).map(m=>'<p>'+esc('Virtual patch · '+m.id+' · '+(m.cve||'Generic')+' · '+(m.mode==='block'?'Blocked':'Monitor only'))+'</p>').join('')}
 ${e.upload?'<p>Upload · '+esc(e.upload)+' · '+esc(e.upload_mode)+' · '+fmt(e.upload_ms,' ms')+'</p>':''}
 ${e.origin_failure?'<p>Origin failure · '+esc(e.origin_failure)+'</p>':''}
 ${e.response?'<p>'+esc('Origin replied '+e.origin_status+' · '+(e.response==='response'?'Response inspected':'Inspection gap · '+e.response)+' · '+(e.result==='blocked'?'Withheld':'Delivered')+' · Response IDs '+(e.response_ids.join(', ')||'none reported'))+'</p>':''}
 ${e.ids?esc('CRS '+e.crs+' · '+e.mode+' · '+fmt(e.waf_ms,' ms')+' · IDs '+(e.ids.join(', ')||'none reported')):'No completed CRS inspection'}
 ${e.findings.map(f=>'<p>'+esc([f.id,f.evaluation?"Blocking evaluation":f.category,f.severity,...f.cves].join(' · '))+'</p>').join('')}
 ${e.ids?.length||e.reason.startsWith('Custom rule ')?reviewControls(e):''}</article>`).join('');
 document.body.append(modal);modal.addEventListener('close',()=>modal.remove());modal.showModal();
}
function buckets(o){
 const step=horizon===3600?60:3600;
 const series=step===60?o.series.minutes:o.series.hours;
 const current=Math.floor(o.at/step),n=horizon/step;
 const start=(current-n+1)*step;
 const bins=Array.from({length:n===60?20:24},(_,i)=>({at:start+i*horizon/(n===60?20:24),rows:[],forwarded:0,blocked:0,errors:0}));
 const index=t=>Math.max(0,Math.min(bins.length-1,Math.floor((t-start)*bins.length/horizon)));
 const totals={};
 for(const [stamp,counts] of Object.entries(series)){
  if(stamp*step<start||stamp>current)continue;
  const bin=bins[index(stamp*step)];
  for(const [key,n] of Object.entries(counts)){
   totals[key]=(totals[key]||0)+n;
   if(['forwarded','blocked','errors'].includes(key))bin[key]+=n;
  }
 }
 const events=o.events.filter(e=>e.time>=start);
 events.forEach(e=>bins[index(e.time)].rows.push(e));
 return {bins,totals,events,start:Math.max(start,o.series.since)};
}
function trafficPlot(bins){
 const peak=Math.max(1,...bins.map(x=>x.forwarded+x.blocked+x.errors));
 return '<div class="opsPlot">'+bins.map(v=>{
  const bars=['forwarded','blocked','errors'].map(k=>`<i class="${k}" style="height:${100*v[k]/peak}%"></i>`).join('');
  const text=when(v.at)+' · '+v.forwarded+' forwarded · '+v.blocked+' blocked · '+v.errors+' errors';
  return v.forwarded+v.blocked+v.errors?drill(text,v.rows,bars,'opsBin','Event detail is limited to the current in-memory log.'):'<span></span>';
 }).join('')+'</div>';
}
function isDetection(finding){return !finding.evaluation;}
function rankings(rows){
 const groups=new Map();
 function add(name,e){
  if(!groups.has(name))groups.set(name,[]);
  groups.get(name).push(e);
 }
 for(const e of rows){
  if(grouping==='WAF latency'){
   if(e.waf_ms!=null)add(e.waf_ms<5?'Under 5 ms':e.waf_ms<25?'5–25 ms':e.waf_ms<100?'25–100 ms':'100+ ms',e);
  }else if(grouping==='Review status'){
   if(e.ids?.length||e.reason.startsWith('Custom rule '))add(e.review||'Unreviewed',e);
  }else if(grouping==='Decision')add(e.reason,e);
  else if(grouping==='Service traffic')add(e.service,e);
  else if(grouping==='CVE'){
   const codes=new Set(e.findings.filter(isDetection).flatMap(f=>f.cves));
   for(const m of e.patch_matches||[])if(m.cve)codes.add(m.cve);
   for(const code of codes)add(code,e);
  }else if(grouping==='Inspection matches'){
   const seen=new Set();
   if(e.findings.some(isDetection))seen.add('OWASP');
   if(e.reason.startsWith('Custom rule '))seen.add('Custom rule');
   if(e.upload==='detected')seen.add('Malware · '+e.upload_mode);
   if(['monitor','block'].includes(e.network_feed))seen.add('IP reputation · '+e.network_feed);
   for(const m of e.patch_matches||[])seen.add('Virtual patch · '+m.mode);
   for(const engine of seen)add(engine,e);
  }
  else if(grouping==='All rule IDs')for(const id of new Set(e.ids||[]))add(id,e);
  else if(grouping==='Blocking evaluation'){
   for(const f of e.findings)if(f.evaluation)add(f.id,e);
  }
  else if(['Source','Target','Path'].includes(grouping)){
   if(e.findings.some(isDetection))add(({Source:e.client,Target:e.service,Path:e.route})[grouping],e);
  }else for(const f of e.findings){
   if(!isDetection(f))continue;
   if(grouping==='Signature')add(f.id,e);
   else if(grouping==='Attack tag')f.tags.forEach(t=>add(t,e));
   else add(grouping==='Severity'?f.severity:f.category,e);
  }
 }
 const note=grouping==='CVE'?'One request per CVE reference across OWASP and virtual patches. A match cannot confirm exploitation.':
  grouping==='Inspection matches'?'One request per matching engine and mode. A request can appear in multiple groups.':'';
 const ranked=[...groups].sort((a,b)=>b[1].length-a[1].length);
 return ranked.map(([key,list])=>drill(key,[...new Set(list)],`<span>${esc(key)}</span><meter max="${ranked[0][1].length}" value="${list.length}"></meter><b>${list.length}</b>`,'opsRank',note)).join('')||'<p>No observations in this group.</p>';
}
function signatureHeadline(o){
 const s=o.signatures;
 const count=n=>n==null?'Unavailable':n.toLocaleString();
 const part=(label,value)=>`<span>${label} <strong>${count(value)}</strong></span>`;
 return `<div class="signatureHeadline">
 <button data-action="coverage:scan" class="signatureSummary" title="Checks assigned to running HTTPS services. Open for scope and limitations.">
  <span>Total signatures <strong>${count(s.total)}</strong></span>
  ${part('Blocking',s.blocking)}${part('Monitor only',s.monitoring)}
  ${part('HTTP',s.http)}${part('Malware',s.scanner_missing?null:s.malware)}
 </button>
 <button data-action="intel:network">IP ranges · ${data.intelligence.network_count==null?'No feed':count(data.intelligence.network_count)} listed</button>
 </div>`;
}
function operations(){
 drills=[];
 const o=data.ops,p=data.protection,r=o.rules,w=r.workers[''],all=Object.values(r.workers);
 const {events,bins,totals,start}=buckets(o);
 const requests=(totals.forwarded||0)+(totals.blocked||0)+(totals.errors||0);
 const web=p.services.filter(s=>s.kind==='https'&&s.running&&!s.paused);
 const matches=events.filter(e=>e.findings.some(isDetection)),inspected=events.filter(e=>e.ids);
 const gaps=events.filter(e=>e.reason==='Inspection unavailable'||['encoded','incomplete'].includes(e.response)||(e.result==='forwarded'&&!e.ids));
 const alerts=[];
 function alertRow(level,label,reason,action,records=[]){
  alerts.push(drill(label,records,`<strong class="${level}">${level==='coral'?'Urgent':'Review'}</strong><span>${esc(label)}<small>${esc(reason)}</small></span>`,'opsAlert',when(o.at)+' · '+reason+' '+action));
 }
 if(!all.every(x=>x.ready))alertRow('coral','Inspection unavailable','Workers or rule files unavailable.','Review the worker manifest before starting HTTPS.');
 if(!web.length)alertRow('amber','No running HTTPS service','HTTP inspection has no live listener.','Add a service or check stopped listeners.');
 if(!w.ready&&w.errors.length)alertRow('coral','Worker validation',w.errors.join(' '),'Review package integrity.');
 if(o.review_error)alertRow('amber','Finding reviews unavailable',o.review_error,'Check storage permissions.');
 const av=data.intelligence;
 if(av?.network_assigned&&av.network_stale)alertRow('amber','IP reputation','Network list is stale or unavailable.','Review IP reputation and refresh DROP.');
 if(av?.kev_changes)alertRow('amber','KEV changes',av.kev_changes+' catalog changes received in seven days.','Review documented HTTP mitigations.');
 if(av?.lab_failed)alertRow('amber','Lab history',av.lab_failed+' failed tests among recent runs.','Review the latest results for each rule in Rule testing lab.');
 if(av?.pending)alertRow('amber','Pending rules',av.pending+' proposals await review.','Check the Approval Queue before monitoring.');
 if(av?.upload_enabled&&(av.upload_error||av.upload_stale||(!av.upload_signatures&&!av.upload_loading)))
  alertRow(av.upload_signatures?'amber':'coral','Upload inspection',av.upload_stale?'Daily database is stale.':'Check the scanner and service assignments.','Open Upload protection for details.');
 const malware=events.filter(e=>e.upload==='detected');
 if(malware.length)alertRow('coral','Malware in uploads',malware.length+' detections in this window.','Review the service and whether requests reached the origin.',malware);
 if(r.error)alertRow('coral','Ruleset operation failed',r.error,'Review Ruleset management.');
 const stale=!r.stable_checked||o.at-r.stable_checked>7*86400;
 if(stale)alertRow('amber','Signature check due','No successful check in seven days.','Check official releases in Ruleset management.');
 else if(r.newer)alertRow('amber','Review CRS '+r.stable.version,'A newer signature release is available.','Choose Update signatures to verify and preview it.');
 for(const [k,v] of Object.entries(o.hardware))if(v>=90)alertRow('amber',k.toUpperCase()+' pressure',v+'% in use.','Review host capacity.');
 if(gaps.length)alertRow('coral','Inspection gaps',gaps.length+' affected events.','Check worker health and confirm that the origin honors identity encoding.',gaps);
 if(data.signatures.delivery.startsWith('Failed'))alertRow('coral','Webhook failure',data.signatures.delivery,'Test alert delivery.');
 p.failed.forEach(s=>alertRow('coral',s,'Restore failed.','Inspect service settings.'));
 const sources=new Map();
 matches.forEach(e=>sources.set(e.client,(sources.get(e.client)||0)+1));
 for(const [ip,n] of sources)if(n>=5)alertRow('amber','Repeated matches · '+ip,n+' requests.','Review events before restricting access.',matches.filter(e=>e.client===ip));
 for(const s of p.services)if(s.restriction)alertRow('amber',s.name,'Temporary restriction active.','Check the service policy and expiration.');
 const recent=events.filter(e=>o.at-e.time<60);
 if(recent.length>=50&&recent.length>3*events.filter(e=>o.at-e.time>=60&&o.at-e.time<120).length)
  alertRow('amber','Traffic spike','At least 50 requests and over 3× the prior minute.','Review source rates.',recent);
 if(percentile(inspected,'waf_ms',.95)>100)alertRow('amber','Slow inspections','P95 exceeds 100 ms.','Review capacity.',inspected);
 if(p.activity.warning)alertRow("amber","Retention",p.activity.warning,"Check storage.");
 const services=p.services.map(s=>{
  const records=events.filter(e=>e.instance===s.instance);
  const policy=r.policies[s.name],engine=r.workers[s.name]||w;
  const failures=records.filter(e=>e.status>=500),blocks=records.filter(e=>e.result==='blocked');
  const missed=gaps.filter(e=>e.instance===s.instance);
  let status=s.paused?'Disabled / maintenance':!s.running?'Unavailable':s.kind!=='https'?'Unprotected':!engine.ready||missed.length?'Degraded':
   policy?.mode==='monitor'?'Monitoring only':!s.checked||o.at-s.checked>300||failures.length?'Degraded':'Blocking · route unverified';
  if(s.running&&s.kind==='https'&&(!s.checked||o.at-s.checked>300))alertRow('amber',s.name,'Origin check is missing or older than five minutes.','Run Test origin under Protected services.');
  if(!s.running||s.error)alertRow('amber',s.name,s.error||'Service stopped.','Check origin connectivity and start the service.');
  if(s.expires&&Date.parse(s.expires)-o.at*1000<30*86400000)alertRow('amber',s.name,'Certificate expires '+s.expires,'Renew the certificate.');
  if(failures.length)alertRow('coral',s.name,failures.length+' gateway or origin errors.','Check origin health and TLS trust.',failures);
  const info=[s.host,(s.bind||p.bind)+':'+s.port,'Origin '+s.address+':'+s.upstream,'Last successful probe '+when(s.checked),fmt(s.origin_ms,' ms'),
   'Certificate '+(s.expires||'Unknown'),s.kind==='https'?('CRS '+engine.package+' · '+(policy?.mode||'block')+' · PL '+fmt(engine.settings?.level)+' · threshold '+fmt(engine.settings?.threshold)+' · '+fmt(engine.loaded)+' files · outbound '+(engine.settings.outbound||'off')):'HTTP inspection unavailable',
   blocks.length+' blocks',failures.length+' errors',missed.length+' gaps','Direct-origin bypass untested. Verify routing and restrict direct access.'].join(' · ');
  return drill(s.name,records,`<span>${esc(s.name)}<small>${esc(s.host)} · :${s.port}</small></span><span>${s.kind==='https'?serviceScanCount(o.checks[s.name])+' · '+records.length+' requests':esc(s.kind)}</span><strong class="amber">${status}</strong>`,'opsService',info);
 }).join('');
 const active=web.reduce((n,s)=>n+s.active,0);
 const total=k=>all.reduce((n,x)=>n+x[k],0);
 const card=(label,rows,tone='',value=rows.length,note='')=>drill(label,rows,`<span>${label}</span><b class="${tone}">${value}</b>`,'opsCard',note);
 const count=(label,fn,key)=>card(label,events.filter(fn),'',totals[key]||0);
 const windowStart=start;
 const rps=o.at<=windowStart?null:(requests/(o.at-windowStart)).toFixed(2);
 const groups=['Category','Inspection matches','Attack tag','Severity','Signature','Blocking evaluation','All rule IDs','Source','Target','Path','CVE','Review status','Decision','Service traffic','WAF latency'];
 const healthy=all.every(x=>x.ready);
 const name=healthy?(web.length?'Inspection running':'Workers ready · no HTTPS service running'):'Inspection unavailable';
 if(page==='alerts')return '<h1>Needs attention</h1><section class="surface">'+(alerts.join('')||'<p>No current alerts.</p>')+'</section>';
 const ruleSummary=`${fmt(w.parsed)} IDs incl. setup · ${fmt(w.files)} files (${fmt(o.coverage?.responses)} response)`;
 return `<div class="opsOverview"><div class="opsHead"><div><h1>Gateway health</h1>${p.customers==null?'':button('customers',p.customers+(p.customers===1?' customer':' customers'),'link')}<span class="${healthy&&web.length?'teal':'amber'}">● ${name}</span></div>
 <div class="opsNote">HTTPS totals · ${events.length} detail records since restart<br>Since ${when(windowStart)}${events.length<requests?' · partial detail':''}</div>
 <div class="opsRange">${[[3600,'1h'],[86400,'24h'],[604800,'7d'],[2592000,'30d']].map(([n,label])=>button('range:'+n,label,horizon===n?'selected':'')).join('')}</div>
 ${button('protect:new','+ Add service','primary')}</div>
 ${signatureHeadline(o)}</div>
 <div class="opsCards">${card('Requests',events,'',requests)}<button class="opsCard scanCount" data-action="coverage:scan" title="Configured HTTP checks on running services. Open the count for a breakdown."><span>HTTP scan rules</span><b>${o.scan.total==null?'Check WAF':o.scan.total.toLocaleString()}</b></button>${card('Inspected',inspected,'blue',totals.inspected||0)}${card('Forwarded',events.filter(e=>e.result==='forwarded'),'teal',totals.forwarded||0)}
 ${card('Blocked',events.filter(e=>e.result==='blocked'),'coral',totals.blocked||0)}${card('WAF blocks',events.filter(e=>e.reason==='WAF'),'coral',totals.waf||0)}
 ${card('Matches',matches,'amber',matches.reduce((n,e)=>n+e.findings.filter(isDetection).length,0),'Each OWASP detection ID counts once per retained request in the current CRS catalog. Blocking evaluations are listed separately under Threats & trends.')}${count('Errors',e=>e.result==='errors','errors')}${card('Gaps',gaps,'',totals.gaps||0)}</div>
 <div class="opsStrip"><button data-action="prefs:rulesets"><b>${esc(w.engine||'Engine unavailable')}</b><small>${total('workers')} workers · ${total('queue')} queued · ${total('rejected')} rejected · ${total('restarts')} restarts</small></button>
 <button data-action="prefs:catalog"><b>OWASP CRS ${esc(w.package||'Unavailable')}</b><small>${ruleSummary}</small></button>
 <button data-action="prefs:rulesets"><b>${Object.keys(r.policies).length?'Per-service policies':'Inbound blocking defaults'}</b><small>${Object.keys(r.policies).length?'Review levels & thresholds':'PL '+fmt(w.settings.level)+' · threshold '+fmt(w.settings.threshold)} · Outbound ${web.filter(s=>r.workers[s.name]?.settings.response).length||'off'}</small></button>
 <button data-action="crs:start"><b>${r.newer?'Update signatures · '+esc(r.stable.version):'Check & update signatures'}</b><small>${r.updated?'Updated '+when(r.updated):'Preview before activation'}</small></button></div>
 ${coverageBar(o.coverage)}
 ${intelSummary(data.intelligence,events)}
 <div class="opsGrid">
 <section><header><h2>HTTPS traffic</h2><span class="teal">Forwarded</span><span class="coral">Blocked</span><span class="amber">Errors</span></header>
 ${requests?trafficPlot(bins):'<div class="opsEmpty">No retained HTTPS requests in this window.</div>'}
 <footer>${count('Custom',e=>e.reason.startsWith('Custom rule'),'custom')}${count('Network',e=>e.reason==='Network policy','network')}${count('Country',e=>e.reason==='Country restriction','country')}${count('Rate limited',e=>e.reason==='Rate limit','rate')}${card('Sources',events,'',new Set(events.map(e=>e.client)).size)}</footer></section>
 <section><header><h2>Threats & trends</h2>${button('reviews','Reviews','link')}<span>${sources.size} attack source${sources.size===1?'':'s'}</span><select aria-label="Group matches" id="opsGroup">${groups.map(g=>`<option ${g===grouping?'selected':''}>${g}</option>`).join('')}</select></header>
 <div class="opsScroll">${rankings(events)}</div></section>
 <section><header><h2>Service health</h2><span>${web.length} HTTPS · ${active} connections · ${new Set(gaps.map(e=>e.service)).size} with gaps</span>${button('routing','Map','link')}${button('service','Manage','link')}</header>
 <div class="opsScroll">${services||'<p>No services configured. Add an HTTPS listener and verify its origin before routing traffic.</p>'}</div></section>
 <section><header><h2>Needs attention</h2><b class="amber">${alerts.length}</b>${button('alerts','All alerts','link')}</header>
 <div class="opsScroll">${alerts.join('')||'<p>No current alerts.</p>'}</div></section></div>
 <div class="opsStrip opsFoot"><span>Host now<b>CPU ${fmt(o.hardware.cpu,'%')} · RAM ${fmt(o.hardware.ram,'%')} · Disk ${fmt(o.hardware.disk,'%')}</b></span>
 <span>Mean rate<b>${fmt(rps,' req/s')}</b></span>
 ${drill('WAF timing',inspected,'WAF median / P95 / P99<b>'+[.5,.95,.99].map(q=>timing(inspected,'waf_ms',q)).join(' / ')+'</b>')}
 ${drill('Origin timing and failures',events.filter(e=>e.upstream),'Origin P95 · '+(totals.origin_failed||0)+' failed<b>'+timing(events,'origin_ms',.95)+'</b>', '', (totals.origin_tls||0)+' origin TLS failures · '+(totals.outbound||0)+' outbound decisions · '+(totals.withheld||0)+' withheld')}
 ${drill('Gateway latency',events,'Gateway P95<b>'+timing(events,'ms',.95)+'</b>')}</div>`;
}
document.addEventListener('change',e=>{
 if(e.target.id==='opsGroup'){grouping=e.target.value;render();$('opsGroup').focus();}
});

function reviewControls(event){
 const prior=event.review||event.decision||'';
 return `<div class="findingReview" data-event="${esc(event.event_id)}" data-prior="${esc(prior)}">
 <span role="status">${esc(prior||'Unreviewed')}</span>
 ${['False positive','Confirmed','Reopened'].filter(t=>t!==prior&&(prior||t!=='Reopened')).map(t=>`<button type="button" class="link" data-verdict="${t}">${t==='Reopened'?'Reopen':t==='Confirmed'?'Confirm threat':'Mark false positive'}</button>`).join('')}</div>`;
}
function showReviews(){
 const records=data.ops.reviews;
 const modal=document.createElement('dialog');
 modal.className='opsDetail';
 modal.innerHTML=`<form method="dialog"><button class="ghost">Close</button></form><h2>Finding reviews</h2>
 <p>Last 200 reviewed findings · ${records.filter(x=>x.decision==='False positive').length} false positives. Labels never change policy. Select a matched event to start a review.</p>`+
 records.map(r=>`<article><b>${esc(r.service)} · ${esc(r.reason)} · ${when(r.time)}</b>
 <p>${esc(r.crs||'Custom')} · IDs ${esc((r.ids||[]).join(', '))} · ${esc(r.actor)} · ${when(r.reviewed)}</p>${reviewControls(r)}</article>`).join('');
 document.body.append(modal);modal.addEventListener('close',()=>modal.remove());modal.showModal();
}
document.addEventListener('click',async e=>{
 const button=e.target.closest('[data-verdict]');
 if(!button)return;
 const area=button.closest('.findingReview');
 if(area.dataset.busy)return;
 area.dataset.busy='1';
 try{
  const result=await customerRequest('settings/review',JSON.stringify({id:area.dataset.event,previous:area.dataset.prior||null,decision:button.dataset.verdict}));
  if(result.error)throw Error(result.error);
  data.ops.reviews=[result,...data.ops.reviews.filter(r=>r.event_id!==result.event_id)].slice(0,200);
  area.outerHTML=reviewControls(result);
  await refresh();
 }catch(error){area.querySelector('span').textContent=error.message;}
 finally{delete area.dataset.busy;}
});

function serviceScanCount(d){
 if(!d)return 'Unavailable';
 if(!d.running)return '0 HTTP checks';
 if(d.waf?.within==null)return 'Check WAF';
 return (d.waf.within+d.custom+(d.patches.block||0)+(d.patches.monitor||0)).toLocaleString()+' HTTP checks';
}
function matchReport(service,rows,links){
 const groups=new Map();
 for(const event of rows){
  for(const finding of event.findings){
   if(!groups.has(finding.id))groups.set(finding.id,{finding,requests:new Set()});
   groups.get(finding.id).requests.add(event);
  }
 }
 const items=[...groups.values()].sort((a,b)=>b.requests.size-a.requests.size).map(({finding,requests})=>{
  const events=[...requests].sort((a,b)=>b.time-a.time);
  const name=finding.id+' · '+(finding.evaluation?'Blocking evaluation':finding.category);
  const label=service+' · '+name;
  const index=links.push({label,rows:events,explanation:'A request can match several rules. The recorded outcome applies to the whole request.'})-1;
  return `<button type="button" class="ghost opsRank" data-observed="${index}"><span>${esc(name)}</span>
   <span>${events.length} request${events.length===1?'':'s'} · ${events.filter(e=>e.result==='blocked').length} blocked · Last ${when(events[0].time)}</span></button>`;
 }).join('');
 const decisions=[...groups.values()].filter(g=>g.finding.evaluation).length;
 const split=(groups.size-decisions)+' detection IDs · '+decisions+' blocking evaluation ID'+(decisions===1?'':'s');
 const summary=groups.size+' distinct OWASP IDs matched across '+rows.filter(e=>e.findings.length).length+' of '+rows.length+' retained requests';
 return items?`<details><summary>${summary} · View requests</summary><p>${split}</p>${items}</details>`:'<p>'+summary+'</p>';
}
function checkReport(links){
 const o=data.ops,i=data.intelligence;
 const {events}=buckets(o);
 const sections=data.protection.services.map(s=>{
  const d=o.checks[s.name];
  const title='<h3>'+esc(s.name)+' · '+esc(s.host||s.kind)+'</h3>';
  if(s.kind!=='https')return title+'<p>Network service · HTTP content inspection does not apply.</p>';
  if(!d)return title+'<p>Service data unavailable.</p>';
  if(!d.running)return title+'<p>Stopped or in maintenance. No new HTTP requests inspected.</p>';
  const w=d.waf,p=d.patches;
  const rows=events.filter(e=>e.instance===s.instance);
  const evidence=matchReport(s.name,rows,links);
  return title+(w?`<p><strong>OWASP CRS ${esc(w.package)} · ${w.mode==='monitor'?'Monitoring':'Blocking'}</strong>
   · <strong>${serviceScanCount(d)}</strong> · ${w.response?'Requests and responses':'Requests only'}</p>
   ${evidence}
   <p>${w.ids} loaded IDs include ${w.conditions} conditional rules. <b>${w.tagged} carry attack tags</b>.
   ${w.removed} attack rules removed by configuration.</p>
   <button type="button" class="ghost" data-policy-rules="${esc(s.name)}">Inspect ${esc(s.name)} rules and matches →</button>
   <p>At or below configured PL ${fmt(w.level)} · ${fmt(w.within)} attack rules with level tags.
   ${Object.entries(w.levels).map(([k,n])=>/^([1-4])$/.test(k)?'PL '+k+' · '+n:'Unspecified · '+n).join(' / ')}</p>`:
   '<p class="coral">WAF unavailable. Check worker health in Ruleset management.</p>')+
   `<p>Custom path blocks · ${d.custom}. Virtual patches · ${p.block||0} blocking, ${p.monitor||0} monitoring
   (${p.managed||0} managed, ${p['custom-cve']||0} manual, ${p.ai||0} AI) · ${d.patch_cves} distinct CVEs. ${esc(d.patch_ids.join(', '))}
   ${i.suspended?'Patch engine suspended.':''} ${d.detached?d.detached+' changed bindings require review.':''}</p>
   <p>Upload scanning · <strong>${esc(d.upload)}</strong>
   ${['block','monitor'].includes(d.upload)?i.upload_signatures?.toLocaleString()+' malware signatures for eligible bodies'+(i.upload_stale?' · Stale database':''):d.upload_mode?' · Review assignment and scanner status':' · Enable in Upload protection'}</p>`;
 }).map(x=>'<article>'+x+'</article>').join('');
 return `<p>Retained requests · ${horizon<86400?horizon/3600+'h':horizon/86400+'d'} ending ${when(o.at)} · Matches use the current CRS catalog and include blocking evaluations. ${o.limited?'Older request details may have expired.':''}</p>
 ${sections||'<p>No services configured. There is no current HTTPS traffic route.</p>'}
 <p>IPv4 reputation · ${fmt(i.network_count)} network ranges · ${i.network_assigned} assignments. Review service bindings under IP reputation.</p><p>As of ${when(o.at)}. Each rule can detect many variants. A unique threat total is unavailable.
 Rules can overlap, skip requests or apply only to certain paths, methods and paranoia levels. A loaded rule may never run on a given request.</p>
 <p>CVE records describe vulnerabilities. Only applicable, deployed checks inspect traffic. Templates await activation until assigned and approved.</p>
`;
}
function coverageBar(c){
 const checks=Object.values(data.ops.checks);
 const running=checks.filter(s=>s.running);
 const patchIds=new Set(running.flatMap(s=>s.patch_ids));
 const paths=running.reduce((sum,d)=>sum+d.custom+(d.patches.block||0)+(d.patches.monitor||0),0);
 const link=(key,label,n)=>`<button data-action="coverage:${key}">${esc(label)} <b>${fmt(n)}</b></button>`;
 return `<div class="coverageBar" aria-label="Rule inventory">
 <button data-action="coverage:policy" title="Unique attack-tagged IDs within the level of at least one running HTTPS service. Conditions and exceptions still apply."><strong>${running.length?'In policy':'Default workers'}</strong> <b>${fmt(c?.policy?.within)}</b> ${running.length?'attack rules':'in service'}</button>
 ${link('loaded','Loaded IDs',c?.ids)}
 ${link('cve','Named CVEs',c?.cves.length)}${link('linked','CVE-linked rules',c?.linked)}
 ${['rce','sqli','xss'].map(t=>link(t,t==='sqli'?'SQLi':t.toUpperCase(),c?(c.categories[t]||0):null)).join('')}
 <button data-action="intel:managed">Managed templates <b>${fmt(data.intelligence?.templates)}</b></button>
 ${button('prefs:catalog','All rules →','link')}
 <div class="coverageNames"><button data-action="coverage:checks"><b>What gets checked?</b> · ${running.filter(s=>s.waf).length}/${checks.length} HTTPS with WAF · ${paths} path checks · ${patchIds.size} CVEs with patches</button>${malwareBadge(data.intelligence)}${c?.cves.length?`<span>Rule references</span>${c.cves.slice(0,4).map(id=>button('coverage:'+id,esc(id),'link')).join('')}${c.cves.length>4?button('coverage:cve','View all CVEs','link'):''}`:''}</div></div>`;
}

async function coverageDetails(key,initialService=""){
 const dialog=document.createElement('dialog');
 dialog.className='opsDetail coverageDetail';
 dialog.setAttribute('aria-labelledby','coverageTitle');
 dialog.innerHTML='<form method="dialog"><button class="ghost">Close</button></form><h2 id="coverageTitle">Signature coverage</h2><div class="coverageBody">Reading worker inventory…</div>';
 document.body.append(dialog);
 dialog.onclose=()=>dialog.remove();
 dialog.showModal();
 const body=dialog.querySelector('.coverageBody');
 if(['checks','policy','scan'].includes(key)){
  dialog.querySelector('h2').textContent='What gets checked?';
  const c=data.ops.coverage, policy=c?.policy;
  const count=policy?`<strong>${policy.within} unique attack rules within policy</strong> · ${policy.blocking} in at least one blocking policy · ${policy.monitor_only} in monitoring only`:'Policy counts unavailable. Check worker readiness and configured levels.';
  const scan=data.ops.scan,links=[];
  const totals=data.ops.signatures;
  if(key==='scan')dialog.querySelector('h2').textContent='Total signatures · '+(totals.total?.toLocaleString()??'Unavailable');
  body.innerHTML=`<p>HTTP rules plus malware signatures assigned to running HTTPS services. Shared OWASP IDs and the scanner database count once. A signature in both modes counts under blocking. Monitoring alone never blocks.</p>
   <p>Malware · ${totals.scanner_missing?'Scanner unavailable. Check Upload protection.':totals.malware.toLocaleString()+' signatures for eligible uploads'}${data.intelligence.upload_stale?' · Stale database':''}. IP ranges and advisory records are separate.</p>
   <div class="scanBreakdown">
    ${[['HTTP checks',scan.total],['OWASP rules',scan.waf],['Custom rules',scan.custom],['Virtual patches',scan.patches]].map(([label,n])=>`<div>${label}<b>${fmt(n)}</b></div>`).join('')}
   </div>
   <p>${scan.missing?scan.missing+' service(s) missing a ready WAF. ':''}The HTTP subtotal counts OWASP IDs once and adds custom rules and virtual patches assigned to running services. It excludes advisory records, unassigned templates, IP ranges and file signatures. Which checks run depends on the request.</p>
   <p>${count}</p>
   <details><summary>How these counts work</summary><p>Counts use ready workers on running HTTPS routes. The gateway counts a rule ID once across services and excludes ID removals and missing level tags. Conditions and exceptions still apply. A rule in a blocking policy can contribute to an anomaly score without blocking on its own.</p>
   ${c?.unavailable.length?'<p>Missing workers for '+esc(c.unavailable.join(', '))+'</p>':''}
   <p>Assigned CVE checks compare incoming HTTP methods and paths. A match can be legitimate traffic. The gateway does not establish the software version or vulnerability of the origin.</p></details>`+checkReport(links);
  body.onclick=e=>{
   const observed=e.target.closest('[data-observed]');
   if(observed)return showEvents(links[observed.dataset.observed]);
   const target=e.target.closest('[data-policy-rules]');
   if(target){dialog.close();dialog.remove();coverageDetails('tagged',target.dataset.policyRules);}
  };
  return;
 }
 try{
  const s=await customerRequest('settings/read','{}');
  if(!dialog.isConnected)return;
  if(s.error)throw Error(s.error);
  const c=s.coverage;
  if(!c)throw Error('No worker pair is ready. Review Ruleset management.');
  const rows=s.signatures.filter(r=>r.loaded);
  const notes=s.manifest.comment_cves||{};
  const options=(list)=>list.map(v=>`<option>${esc(v)}</option>`).join('');
  const tags=[...new Set(rows.flatMap(r=>r.tags))].sort();
  const view=c.cves.includes(key)||['cve','linked'].includes(key)?'cve':tags.includes(key)?key:key==='tagged'?'tagged':'loaded';
  body.innerHTML=`<div class="actions">${button('crs:start','Check & update signatures','primary')}</div><p>CRS ${esc(s.manifest.package)} · ${c.ids} IDs including ${c.conditions} conditional rules in ${c.files} rule files plus setup · ${c.tagged} attack-tagged SecRule IDs</p>
  <p>${c.conditions-c.tagged} other loaded conditions lack an attack tag. They include initialization and score evaluation. Both groups are loaded. Only rules eligible on running routes contribute to the dashboard signature total.</p>
   <p>${c.services.length?'Loaded by ready HTTPS workers.':'Default workers only. No HTTPS listener is running.'}
   ${c.unavailable.length?'Unavailable: '+esc(c.unavailable.join(', '))+'.':''}
   Loading includes controls and higher paranoia levels. Policies and exclusions determine which rules run.</p>
   <div class="coverageFilters"><label>Show<select id="coverageView"><option value="loaded">All loaded IDs</option><option value="tagged">Attack signatures</option><option value="cve">CVE-linked rules</option>
   ${tags.map(t=>`<option value="${esc(t)}">${esc(t.toUpperCase())} (${c.categories[t]})</option>`).join('')}</select></label>
   <label>HTTPS service<select id="coverageService"><option value="">All ready workers</option>${options(c.services)}</select></label>
   <label>Search<input type="search" id="coverageQuery" placeholder="CVE, rule ID or description"></label></div>
   <div id="policySummary" class="policySummary"></div>
   <div id="coverageRefs"></div><strong id="coverageTotal" role="status"></strong><div id="coverageRows"></div>`;
  const select=$('coverageView'),query=$('coverageQuery'),service=$('coverageService');
  select.value=view;
  if(initialService){
   if(!c.services.includes(initialService))throw Error('This route is no longer running. Refresh the dashboard.');
   service.value=initialService;
  }
  let scope='all';
  const summary=$('policySummary');
  summary.onclick=e=>{
   const target=e.target.closest('[data-scope]');
   if(target){scope=target.dataset.scope;select.value='tagged';query.value='';draw();summary.querySelector('[aria-pressed=true]')?.focus();}
  };
  if(c.cves.includes(key))query.value=key;
  function policyNote(r){
   const names=service.value?[service.value]:c.services.length?r.services:[''];
   const higher=names.filter(n=>c.levels[n]!=null&&Number(r.level)>c.levels[n]);
   const removed=names.filter(n=>c.removals[n]?.includes(r.id));
   const show=names=>esc(names.map(n=>n||'Default').join(', '));
   return (higher.length?'<div class="amber">Above policy level · '+show(higher)+'</div>':'')+
    (removed.length?'<div class="amber">Removed by ID · '+show(removed)+'</div>':'');
  }
  function breakdown(scoped){
   const name=service.value;
   if(!name&&c.services.length){
    summary.textContent='Select an HTTPS service to see its policy limits and its own matches.';
    return;
   }
   if(c.unavailable.includes(name)){summary.textContent='Worker unavailable. Check worker health before relying on this policy.';return;}
   const level=c.levels[name],removed=new Set(c.removals[name]);
   const groups={all:'All tagged',within:'Within level',above:'Above level',unknown:'Level unknown',removed:'Removed'};
   const ids=Object.fromEntries(Object.keys(groups).map(k=>[k,new Set()]));
   for(const r of scoped){
    if(r.directive!=='SecRule'||!r.tags.length)continue;
    ids.all.add(r.id);
    const group=removed.has(r.id)?'removed':!level||!/^[1-4]$/.test(r.level)?'unknown':Number(r.level)<=level?'within':'above';
    ids[group].add(r.id);
   }
   summary.innerHTML=`<strong>${esc(name||'Default workers')} · Paranoia level ${fmt(level)}</strong>
    <div class="actions">${Object.entries(groups).map(([k,label])=>`<button type="button" class="ghost" data-scope="${k}" aria-pressed="${scope===k}">${label} · ${ids[k].size}</button>`).join('')}</div>
    Counts cover attack-tagged rules before search. Rules within the configured level can still be skipped because of request conditions or exceptions.
    ${name?'Matches count retained requests for this service instance and CRS release.':'No running HTTPS service. Matches include historical requests.'}`;
   return ids[scope];
  }
  function draw(){
   const mode=select.value,term=query.value.trim().toLowerCase();
   const scoped=rows.filter(r=>!service.value||r.services.includes(service.value));
   const totals=new Map();
   for(const r of scoped)if(r.directive==='SecRule'){
    for(const tag of new Set(r.tags))totals.set(tag,(totals.get(tag)||0)+1);
   }
   for(const option of Array.from(select.options).slice(3)){
    option.textContent=option.value.toUpperCase()+' ('+(totals.get(option.value)||0)+')';
   }
   const allowed=breakdown(scoped);
   if(select.value!=='tagged')summary.querySelectorAll('[aria-pressed]').forEach(b=>b.setAttribute('aria-pressed','false'));
   const refs=[...new Set(scoped.filter(r=>r.directive==='SecRule').flatMap(r=>r.cves))].sort();
   const found=scoped.filter(r=>(mode==='loaded'||r.directive==='SecRule'&&(mode==='tagged'?r.tags.length&&(!allowed||allowed.has(r.id)):mode==='cve'?r.cves.length:r.tags.includes(mode)))&&
    [r.id,r.label,r.severity,r.source,...r.categories,...r.tags,...r.cves,...r.refs].join(' ').toLowerCase().includes(term));
   $('coverageRefs').innerHTML=mode==='cve'?`<p>These CVEs are named in rule metadata. A generic rule can detect other attacks. A reference alone does not guarantee prevention.</p>
    <div class="actions">${refs.map(v=>`<button class="ghost" data-ref="${esc(v)}">${esc(v)}</button>`).join('')}</div>
    <details><summary>Separate references in file comments (${Object.keys(notes).length})</summary>
    <p>Includes historical notes and disabled examples. These references do not count as signatures or matches.</p>
    ${Object.keys(notes).sort().map(v=>`<p><b>${esc(v)}</b> · ${esc(notes[v].map(([file,line])=>file+' L'+line).join(', '))}</p>`).join('')}</details>`:'';
   $('coverageTotal').textContent=c.unavailable.includes(service.value)?'Worker unavailable for this service':found.length+' matching rule IDs';
   const local=found.map(r=>{
    if(!service.value)return r;
    const hit=r.by_service[service.value];
    return {...r,services:[service.value],excluded:r.excluded.filter(n=>n===service.value),
     matches:hit?.matches||0,last:hit?.last};
   });
   $('coverageRows').innerHTML=local.map(r=>`<article><strong>${esc(r.id+' · '+r.label)}</strong>
    <div>${esc([...r.cves,...r.categories,r.severity,'PL '+r.level].join(' · '))}</div>
    <small>${esc(r.source)} · ${esc(r.services.join(', ')||'No assigned listener')}</small>
    ${policyNote(r)}${r.excluded.length?'<p>Scoped exceptions · '+esc(r.excluded.join(', '))+'</p>':''}
    <details><summary>${fmt(r.matches)} retained matches · Details</summary>
    ${esc([r.directive,'Last match '+when(r.last),...r.refs,...r.exclusions].join(' · '))}</details></article>`).join('');
  }
  $('coverageRefs').onclick=e=>{if(e.target.dataset.ref){query.value=e.target.dataset.ref;draw();query.focus();}};
  select.onchange=()=>{scope='all';query.value='';draw();};
  service.onchange=()=>{scope='all';draw();};
  query.oninput=draw;
  draw();
 }catch(error){body.textContent=error.message+' Close and retry after checking worker health.';}
}
