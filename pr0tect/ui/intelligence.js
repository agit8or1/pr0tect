// Authenticated management pages. Only public mitigation metadata can reach a model.
const intelPages={inspection:'Traffic coverage',overview:'Overview',categories:'Attack categories',kev:'KEV monitoring',lab:'Rule testing lab',setup:'Sync wizard',review:'Feed changes',priorities:'Protection coverage',builder:'Build CVE check',database:'CVE Database',library:'Threat Library',managed:'Managed Rules',
 network:'IP reputation',uploads:'Upload protection',custom:'Custom Rules',ai:'AI rule assistant',queue:'Approval Queue',gaps:'Protection Gaps',jobs:'Schedules',history:'Update History'};
let intelTab='overview', intelState, intelOffset=0, intelRequest=0, intelSelection='';
let selectedCve='',findingFilter='affected',productOptions=[],serviceRows=[];
const findingLabels={uncovered:'No active check',monitoring:'Detection only',awaiting:'Pending approval',tested:'Tested template',
 kev_gap:'KEV without check',kev_open:'KEV without block',critical_gap:'Critical without check',affected:'Affected · vendor action',kev:'Known exploited',critical:'Critical',missing:'No blocking check',
 available:'Managed mitigation available',partial:'Partial restrictions',test_template:'Test signed template',review_pending:'Review pending check',inactive_check:'Inspect inactive check',unmapped:'No template or check',unknown:'Version uncertain'};

function intelSummary(i,events){
 if(!i)return '';
 const count=(source,value)=>value==null?(i.sync?.[source]||'Sync needed'):value.toLocaleString();
 const tile=(action,label,n)=>`<button data-action="${action}"><span>${label}</span><b>${esc(n)}</b></button>`;
 const running=Object.values(data.ops.checks).filter(c=>c.running);
 const cv=data.ops.traffic_cves;
 const catalog=cv.catalog.in_feed;
 const activeLabel=running.length?'CVEs on live routes':'CVEs on routes';
 const uploads=running.filter(c=>['monitor','block'].includes(c.upload));
 const modeCount=n=>n!=null?n.toLocaleString():!cv.missing&&!cv.named.length?'0':'Unavailable';
 const hits=events.filter(e=>e.patch_matches?.length);
 const blocks=hits.filter(e=>e.patch_matches.some(m=>m.mode==='block'));
 const metric=(name,rows)=>drill(name,rows,`${name} <b>${rows.length}</b>`,'link',
  'Retained HTTPS requests in the selected window. Matching a path does not confirm exploitation.');
 return `<section class="intelSummary" aria-label="Network traffic coverage">
 <div class="intelCounts">
 ${tile('intel:database','CVE feed records',count('cve',i.cves))}
 ${tile('intel:kev','Known exploited',count('kev',i.kev))}
 <button data-action="coverage:tagged"><span>Attack-tagged rules</span><div><b>${fmt(data.ops.coverage?.tagged)}</b> of ${fmt(data.ops.coverage?.conditions)} OWASP</div></button>
 <button data-action="intel:inspection"><span>${activeLabel}</span><div><b>${cv.count!=null?cv.count.toLocaleString():cv.missing?'Check WAF':cv.named.length? 'Check feed':'0'}</b> ${running.length?'of '+esc(count('cve',i.cves)):'· No HTTPS route'}</div></button>
 <button data-action="intel:inspection"><span>CVEs · blocking policy</span><div><b>${modeCount(cv.blocking)}</b> · ${modeCount(cv.monitoring)} monitor only</div></button>
 ${running.length?tile('service','HTTPS routes with WAF',running.filter(c=>c.waf).length+' / '+running.length):
 tile('intel:inspection','CVEs in rule library',catalog?catalog.length.toLocaleString():cv.catalog.codes.length+' · feed offline')}
 </div><div class="intelLinks">
 ${button('intel:uploads','Upload routes · '+uploads.length,'link')}
 ${metric('Patch matches',hits)} ${metric('Patch blocks',blocks)}
 ${button('intel:queue','Pending rules · '+i.pending,'link')}
 ${button('intel:network','IP reputation · '+i.network_assigned+' assigned','link')}
 ${button('intel:jobs','Feeds · '+(i.active_job?i.active_job.toUpperCase()+' running':i.failures?i.failures+' errors':i.sources+' synced'),'link')}
 <button data-action="intel:jobs">Last sync <b>${i.last?new Date(i.last*1000).toLocaleDateString():'Never'}</b></button>
 <button data-action="intel:jobs">Next <b>${i.due?new Date(i.due*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'}):'Paused'}</b></button>
 </div></section>`;
}

function modeSummary(cv,total){
 return cv.count.toLocaleString()+' of '+total.toLocaleString()+' CVE records named by traffic checks · '+
  cv.blocking.toLocaleString()+' on blocking policies · '+cv.monitoring.toLocaleString()+' monitor only · '+
  (total-cv.count).toLocaleString()+' without an explicit reference on a running route.';
}
function referenceLibrary(d,o,active){
 const cv=o.traffic_cves;
 const refs=o.coverage?.references||{};
 const templates=new Map();
 for(const rule of d.pack.rules){
  if(!rule.cve)continue;
  if(!templates.has(rule.cve))templates.set(rule.cve,[]);
  templates.get(rule.cve).push(rule.name);
 }
 const feed=cv.catalog.in_feed;
 const status=feed?feed.length.toLocaleString()+' library CVEs found in the feed':'CVE feed comparison unavailable';
 const rows=cv.catalog.codes.map(code=>{
  const parts=[];
  if(refs[code])parts.push('OWASP '+refs[code].join(', '));
  if(templates.has(code))parts.push('Template · '+templates.get(code).join(', '));
  if(feed&&!feed.includes(code))parts.push('Outside feed');
  parts.push(cv.named.includes(code)?'Named on a running route':cv.missing?'Route coverage incomplete':'No assigned check');
  return '<li><b>'+esc(code)+'</b> · '+esc(parts.join(' · '))+'</li>';
 }).join('');
 const ready=o.coverage?.eligible_count;
 const policy=ready==null?'OWASP count unavailable. Check worker health and policy level.':
  ready+' eligible OWASP attack rules '+(active?'across running routes.':'in the default policy.');
 return `<section id="referenceLibrary"><h3>Rule library · ${esc(status)}</h3>
 <p>${esc(policy)} ${d.pack.rules.length} signed templates available for testing. Templates require approval and assignment before inspecting traffic.</p>
 <details ${active?'':'open'}><summary>Named CVEs by source · ${cv.catalog.codes.length}</summary>
 <ul>${rows}</ul></details></section>`;
}

function trafficCoverage(d){
 const {services}=data.protection;
 const o=data.ops;
 const cv=o.traffic_cves;
 const active=Object.values(o.checks).some(c=>c.running);
 const total=d.summary.cves;
 const linked=new Set(cv.linked||[]);
 const evidence=(cv.count==null||total==null)?(cv.missing?'WAF coverage incomplete. Check worker readiness and policy levels.':'Feed comparison unavailable. Check CVE synchronization.'):
  modeSummary(cv,total);
 const rows=services.map(s=>{
  const check=o.checks[s.name];
  const live=s.running&&!s.paused;
  const state=s.paused?'Paused':live?'Listening':'Stopped';
  const title=`<strong>${esc(s.name)} · ${esc(s.kind.toUpperCase())} · ${state}</strong>
   <p>${esc(s.host||s.bind)} · Port ${s.port} · ${s.active} active</p>`;
  if(!live)return title+'<p>No incoming traffic inspected on this route.</p>';
  if(s.kind!=='https')return title+'<p>Network policy only. No HTTP, upload or encrypted payload inspection.</p>';
  if(!check?.running)return title+'<p>Inspection status unavailable. Check the listener.</p>';
  const rep=d.reputation.services[s.name];
  const ip=!rep?'off':!rep.attached?'binding changed':d.reputation.stale?'stale':rep.mode;
  const mode=check.waf?.mode;
  const refs=Object.entries(check.waf?.references||{}).map(([code,ids])=>
   '<p>'+esc(code+' · OWASP '+ids.join(', ')+' · '+mode+(cv.linked&&!linked.has(code)?' · Outside feed':''))+'</p>').join('');
  const rules=d.rules.filter(r=>r.attached&&r.service===s.name&&['block','monitor'].includes(r.state)&&!d.summary.suspended);
  return title+`<p>${serviceScanCount(check)} · WAF ${!mode?'unavailable':mode==='block'?'blocking':'monitor only'} · Responses ${check.waf?.response?'on':'off'}</p>
   <p>Upload inspection · ${esc(check.upload)} · IP reputation · ${esc(ip)} · Custom blocks · ${check.custom}</p>
   <p>${rules.length} assigned virtual patches · ${check.patch_cves} named CVEs</p>
   ${refs}
   ${rules.map(r=>`<p>${esc(r.id)} · ${esc(r.rule.cve||r.rule.name)} · ${esc(r.rule.method)} · ${esc(r.state)} · ${r.observed.hits||0} matches in ${r.observed.samples||0} checks</p>`).join('')}`;
 }).map(body=>'<article>'+body+'</article>').join('');
 return `<h2>Traffic inspection by route</h2>
 ${active?'':'<p><strong>No HTTPS route is running.</strong> Start or add an HTTPS service to inspect requests. Encrypted passthrough keeps HTTP content private.</p>'+
 button(services.some(s=>s.kind==='https')?'service':'protect:new',services.some(s=>s.kind==='https')?'Review services':'Add service','primary')}
 <p><strong>${esc(evidence)}</strong></p>
 ${referenceLibrary(d,o,active)}
 <p>CVEs describe vulnerabilities across many systems. Some require local access or have no visible HTTP signal. The gateway checks traffic against rules. It cannot test every advisory on every request.</p>
 <p>Each CVE counts once across running HTTPS routes. Blocking takes priority over monitoring. Only checks within the configured level and assigned virtual patches count. Exceptions, request conditions and scoring still apply. A reference cannot prove prevention. Generic rules can match attacks without naming a CVE.</p>
 <p>As of ${when(o.at)}. Patch counters reset on restart or a change of mode. A path match alone cannot confirm an exploit.</p>
 <div class="actions">${button('coverage:checks','Inspect HTTP rules')}${button('intel:managed','Managed rules')}${button('intel:builder','Build CVE check')}${button('intel:uploads','Uploads')}${button('intel:network','IP reputation')}</div>
 ${rows?'<label>Find a route, CVE or rule ID<input id="routeQuery" type="search"></label><p id="routeCount" role="status"></p><div id="trafficRoutes">'+rows+'</div>':''}`;
}
function buildLink(r){
 return ['cve','kev'].includes(r.source)&&/^CVE-[0-9]{4}-[0-9]{4,}$/.test(r.id)?button('intel:builder:'+r.id,'Build check','link'):'';
}
function syncLine(d,k){
 const j=d.jobs[k],count=d.sources[k]?.count;
 const elapsed=Math.max(0,d.at-(j.started||d.at));
 const state=j.running?'Running · '+(d.progress[k]||'Starting')+' · '+Math.floor(elapsed/60)+'m '+elapsed%60+'s':
  j.paused?'Paused':j.due<=d.at?'Queued':j.error?'Retry scheduled':'Scheduled';
 return k.toUpperCase()+' · '+state+(count==null?'':' · '+count.toLocaleString()+' stored');
}
function syncTimes(j){
 return 'Last success '+(j.last?when(j.last):'Never')+' · Next '+(j.paused?'Paused':j.running?'After completion':when(j.due))+
  (j.error?' · Last failure: '+j.error:'');
}
function paintSync(d){
 const banner=$('ti-live');
 if(!banner)return;
 const names=Object.keys(d.jobs),running=names.find(k=>d.jobs[k].running);
 const queued=names.filter(k=>!d.jobs[k].paused&&!d.jobs[k].running&&d.jobs[k].due<=d.at);
 const failed=names.filter(k=>d.jobs[k].error&&!d.jobs[k].running);
 banner.classList.toggle('running',!!running);
 banner.textContent=(running?syncLine(d,running):'Scheduler idle')+
  (queued.length?' · Queued '+queued.join(', ').toUpperCase():'')+
  (failed.length?' · Last attempt failed for '+failed.join(', ').toUpperCase():'')+
  ' · Updated '+new Date(d.at*1000).toLocaleTimeString();
 for(const k of names){
  const j=d.jobs[k],line=$('ti-state-'+k),times=$('ti-times-'+k);
  if(line)line.textContent=syncLine(d,k);
  const review=$('ti-review-'+k);
  if(review){
   const state=j.running?'Syncing':j.paused?'Paused':j.error?'Retry due':'Queued';
   const total=(d.review||d.summary?.review)?.[k];
   review.textContent=j.running||j.paused||j.error||total==null?state:'Ready';
   const count=document.querySelector('#intelBody [data-action="ti:list:'+k+'"]');
   count.textContent=(k==='kev'?'New KEVs':'New CVEs')+' · '+fmt(total);
  }
  if(times)times.textContent=syncTimes(j);
  for(const op of ['run','retry','pause','resume']){
   const b=document.querySelector('#intelBody [data-action="ti:'+op+':'+k+'"]');
   if(!b)continue;
   b.disabled=j.running;
   if(intelTab==='jobs'){
    const toggle=op==='pause'||op==='resume';
    b.dataset.action='ti:'+(toggle?(j.paused?'resume':'pause'):(j.error?'retry':'run'))+':'+k;
    b.textContent=toggle?(j.paused?'Resume':'Pause'):(j.error?'Retry':'Run now');
   }
  }
 }
}
let syncPolling=false;
setInterval(async()=>{
 const node=$('ti-live'),version=intelRequest;
 if(!node||syncPolling||document.hidden||page!=='intelligence')return;
 syncPolling=true;
 try{
  const res=await fetch('/api/intelligence/status',{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(6000)});
  if(!res.ok)throw Error();
  const status=await res.json();
  if(node.isConnected&&version===intelRequest)paintSync(status);
 }catch{
  if(node.isConnected&&version===intelRequest){
   node.classList.remove('running');
   node.textContent='Live status unavailable · showing last snapshot. Check connectivity or sign in again.';
  }
 }finally{syncPolling=false;}
},2000);
function restrictionPaths(rule){
 return [rule.route,...(rule.additional||[])].map(path=>'<li><code>'+esc(path+(rule.prefix?'/*':''))+'</code></li>').join('');
}
function intelFields(d){
 const field=(id,label,value='',type='text')=>`<label>${label}<input type="${type}" id="ti-${id}" value="${esc(value)}"></label>`;
 const select=(id,label,values,chosen)=>`<label>${label}<select id="ti-${id}">${values.map(v=>`<option ${chosen===v?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
 const action=(k,text)=>button('ti:'+k,text,'ghost');
 const services=data.protection.services.filter(s=>s.kind==='https').map(s=>s.name);
 if(!services.includes(intelSelection))intelSelection=services[0]||'';
 const service=select('service','HTTPS service',services,intelSelection);
 const pick=services.length?service:'<p>Add an HTTPS service to assign a rule.</p>'+button('protect:new','Add service');
 const templates=d.pack.rules.map(r=>r.name);
 const pagebody=html=>'<section class="surface intelPanel">'+html+'</section>';
 const jobs=Object.entries(d.jobs);
 if(intelTab==='inspection')return pagebody(trafficCoverage(d));
 if(intelTab==='network')return pagebody(networkPage(d,pick,services.length));
 if(intelTab==='categories')return pagebody(`<h2>OWASP category coverage</h2>
 <p>Category names come from rule metadata and message keywords. A loaded rule may be skipped by policy. No mapping means no identified CRS rule in that category. Review other engines separately.</p>
 ${pick}${services.length?`<div class="actions">${field('category','Category or rule ID','','search')}${action('categories','Show rules')}</div>`:''}
 <div id="categoryRows"></div>`);
 if(intelTab==='lab')return pagebody(labView(d,pick,services.length));
 if(intelTab==='kev')return pagebody(kevView(d));
 if(intelTab==='uploads')return pagebody(uploadPage(d.uploads,pick,services.length));
 if(intelTab==='builder')return pagebody(`<h2>Build a CVE check</h2>
 <p>Use a published CVE or CISA KEV and a documented HTTP mitigation. A matching path can include legitimate requests. This check cannot identify every exploit or replace a vendor fix.</p>
 ${field('cve','CVE identifier',selectedCve)}${action('lookup','Read advisory')}
 <div id="ti-advisory"></div>
 ${pick}
 ${services.length?`<div class="customForm">${select('verb','HTTP method',['GET','POST'])}<label>Exact paths · one per line<textarea id="ti-path" rows="4" maxlength="1024"></textarea></label></div>
 <label>Mitigation reference and reason<textarea id="ti-reason" maxlength="320"></textarea></label>
 <p>Enter up to eight paths without queries or wildcards. They share a method, approval and rollback. Tests run in isolation. A successful check enters Approval Queue. Monitoring and blocking require separate decisions.</p>
 <div class="actions">${action('build-check','Test and submit for review')}${d.config.enabled?action('label-paths','Draft with AI'):button('intel:ai','Configure AI')}</div><div id="draftOptions"></div>`:''}
 ${button('intel:queue','Approval queue')}`);
 if(intelTab==='setup')return pagebody(`
 <div id="ti-choose"><h2>1 of 2 · Choose automatic checks</h2>
 <p>The scheduler runs without an open browser. Selected jobs run now and repeat. Unselected jobs keep their current settings. Pause them in Schedules.</p>
 <div class="customForm">${jobs.filter(([k])=>(d.urls[k]&&k!=='drop')||k==='signatures').map(([k,j])=>`<label><input type="checkbox" name="feed" value="${k}" ${j.paused?'':'checked'}> ${k.toUpperCase()} · ${j.paused?'paused':'every '+j.interval/60+' min'}</label>`).join('')}</div>
 <label>Repeat selected checks <select id="ti-period"><option value="0">Recommended per source</option><option value="900">Every 15 minutes</option><option value="3600">Hourly</option><option value="21600">Every six hours</option><option value="86400">Daily</option></select></label>
 ${action('confirm','Review settings')}</div>
 <div id="ti-confirm" hidden><h2>2 of 2 · Confirm downloads</h2><p id="ti-plan"></p>
 <p>Allow several GiB for the initial sync. Signature checks do not install rules. AI generation and IP reputation approval are separate.</p>
 ${action('back','Back')}${action('setup','Enable and sync now')}</div>`);
 if(intelTab==='review')return pagebody(`<h2>Feed changes · last seven UTC dates</h2><p>For active traffic checks, use ${button('intel:inspection','Traffic coverage','link')}. These global lists are for research.</p>
 <p>CVE sync · <span id="ti-review-cve"></span> · KEV sync · <span id="ti-review-kev"></span> ${button('intel:jobs','View schedules','link')}</p>
 <p>New CVE publications and CISA Known Exploited Vulnerabilities (KEV) additions without an explicit reference in the installed CRS catalog or managed pack. Lists may overlap. Service-specific checks stay in the global review lists because they cover a single service. Generic rules may apply. Check service versions and vendor fixes before proposing a patch.</p>
 ${action('list:cve','New CVEs · '+fmt(d.summary.review?.cve))}${action('list:kev','New KEVs · '+fmt(d.summary.review?.kev))}
 ${button('intel:builder','Build CVE check')}<div id="ti-results"></div>`);
 if(intelTab==='overview')return pagebody(`${button('intel:setup','Set up automatic sync','primary')}
 ${d.summary.inventoried?`<details id="savedComparisons"><summary>Previously saved advisory comparisons</summary>
 ${button('intel:gaps','Saved records')}${button('intel:priorities','Service findings')}
 ${button('intel:priorities:uncovered','No active check · '+d.summary.gap_cves)}
 ${button('intel:priorities:kev_gap','Known exploited · '+fmt(d.summary.gap_kevs))}</details>`:''}
 <p>Honeypot · Lab only. The separate loopback sensor is unavailable in the managed gateway. Its observations are excluded here.</p><h2>Source health</h2><p>Public advisory records and reputation entries do not add WAF signatures. Missing sources remain unknown. Current population is retained offline.</p>
 ${Object.entries(d.urls).map(([k,v])=>`<div class="gatewayRow"><span><strong id="ti-state-${k}"></strong><br><small>${esc(v)} · <span id="ti-times-${k}"></span></small></span>${action('run:'+k,'Sync')}</div>`).join('')}`);
 if(['database','library'].includes(intelTab))return pagebody(`<div class="customForm">${select('source','Source',Object.keys(d.urls),intelTab==='database'?'cve':'kev')}
 ${field('term','ID or text')}<label><input id="ti-critical" type="checkbox">CVSS ≥ 9</label><label><input id="ti-kev" type="checkbox">Known exploited</label></div>
 <div class="actions">${action('search','Search')}${action('prev','Previous')}${action('next','Next')}</div><div id="ti-results"></div>`);
 if(intelTab==='jobs')return pagebody('<p>GHSA imports reviewed GitHub advisories every six hours by default. Times are local. The scheduler runs without an open browser. Source downloads can be large. IP reputation imports require approval by starting the paused DROP job.</p>'+jobs.map(([k,j])=>`
 <article><b id="ti-state-${k}"></b>
 <p id="ti-times-${k}"></p>
 <div class="actions">${field('interval-'+k,'Minutes',j.interval/60,'number')}${action('save:'+k,'Save interval')}${action((j.error?'retry:':'run:')+k,j.error?'Retry':'Run now')}${action((j.paused?'resume:':'pause:')+k,j.paused?'Resume':'Pause')}</div></article>`).join(''));
 if(intelTab==='history')return pagebody(d.events.map(e=>`<p>${esc([when(e.at),e.actor,e.action,e.name,e.reason].join(' · '))}</p>`).join('')||'No operations recorded.');
 if(intelTab==='managed'){
  const active=d.rules.filter(r=>r.service===intelSelection&&r.attached&&r.state!=='retired');
  return pagebody(`<h2>Managed rules · Pack ${d.pack.version}</h2>
  <p>${d.summary.templates} signed templates · ${d.summary.template_cves} distinct CVEs. Each group is one restriction. Templates are separate from loaded CRS signatures. Patch the application even when a restriction is blocking.</p>
  <p>Development signing keys. Review every path before deploying. The paths assume a root installation.</p>
  <div class="customForm">${pick}<label>Find a product, CVE or path<input type="search" id="ti-find-rule"></label></div>
  <p id="ti-rule-count" role="status"></p>
  ${d.pack.rules.map(t=>{
   const used=active.find(r=>r.rule.name===t.name);
   const mode=used&&(!d.summary.suspended&&data.protection.services.find(s=>s.name===intelSelection)?.running?used.state:'inactive');
   return `<article class="managedTemplate"><strong>${esc(t.product+' · '+(t.cve||'Generic')+' · '+t.name)}</strong>
   <p><b>${esc(t.method==='ANY'?'All supported methods':t.method+' only')}</b> · ${esc(t.risk)}</p><ul>${restrictionPaths(t)}</ul><small>${esc(t.source)}</small>
   <div class="actions">${services.length?(used?button('intel:queue',esc(mode+' · '+used.rule.method+' · Review')):action('propose:'+t.name,'Test and propose')):''}</div></article>`;
  }).join('')}`);
 }
 if(intelTab==='priorities'){
  const i=d.summary,missing=services.filter(name=>!d.assets[name]);
  return pagebody(`<h2>Service findings · CVE-specific checks</h2>
   <p>${i.inventoried} of ${i.services} HTTPS services inventoried · Last analysis ${when(i.analyzed)}</p>
   ${!services.length?pick:missing.length?`<p>Inventory needed for ${esc(missing.join(', '))}. ${button('intel:gaps','Add inventory')}</p>`:button('intel:gaps','Edit inventory')}
   ${i.cves==null?button('intel:jobs','Check CVE synchronization'):''}
   <p>One finding per service and CVE. A CVE counts once on the dashboard if any affected service lacks an active check. Always apply vendor fixes.</p>
   <div class="actions" id="gapActions">${['test_template','review_pending','inactive_check','unmapped'].map(k=>button('ti:group:'+k,findingLabels[k]+' · '+fmt(i[k]),findingFilter===k?'primary':'ghost')).join('')}</div>
   <p>These totals cover all inventoried services. Some issues require a vendor fix and have no safe HTTP mitigation. ${button('intel:review:cve','Unmapped feed records · 7 days','link')}</p>
   <div class="actions">${Object.entries(findingLabels).filter(([k])=>['affected','uncovered','unknown','critical'].includes(k)).map(([k,v])=>button('ti:group:'+k,v+' · '+fmt(i[({kev:'exploited',missing:'gaps'})[k]||k]),findingFilter===k?'primary':'ghost')).join('')}</div>
   <div class="customForm"><label>All filters<select id="ti-group">${Object.entries(findingLabels).map(([k,v])=>`<option value="${k}" ${findingFilter===k?'selected':''}>${esc(v)} · ${fmt(i[({kev:'exploited',missing:'gaps'})[k]||k])}</option>`).join('')}</select></label>
   ${select('scope','Service',['All services',...services],'All services')}${action('analyze','Recheck inventory')}${button('intel:queue','Approval queue')}${button('intel:builder','Build CVE check')}</div>
   <details><summary>How to read coverage</summary><p>Uncovered means there is no active CVE-specific path check. Other controls may still help. Partial indicates a blocking path restriction. Full protection and production false-positive rates are unverified.</p></details>
   <div class="actions">${field('filter','Search product, vendor, CVE, path or title','','search')}${action('group','Search')}${button('intel:lab','Rule testing lab')}</div>
   <div id="ti-findings"></div>`);
 }
 if(intelTab==='gaps'){
  const a=d.assets[intelSelection]||{};
  return pagebody(`<h2>HTTPS service inventory</h2><p>Enter the installed product and vendor as listed by the CVE publisher. Search by product prefix to pick a matching name. Include the exact version from the application.</p>`+pick+(services.length?`<div class="customForm">${['application','vendor','product','version','os','build'].map(k=>field(k,k.toUpperCase(),a[k]||'')).join('')}</div>
  ${select('exposure','Intended exposure',['Unknown','Private','Internet via firewall'],a.exposure||'Unknown')}
  <p>Exposure is administrator supplied. Verify firewall and DNS routing independently.</p>
  ${action('products','Find product names')}<div id="ti-products"></div>
  <details><summary>Software bill of materials · ${a.imports||0} imported components</summary>
  <label>Replace with CycloneDX components or SPDX packages (JSON, up to 500)<textarea id="ti-sbom"></textarea></label>
  <label><input type="checkbox" id="ti-clear">Remove previously imported components</label></details>
  <label><input type="checkbox" id="ti-stage" ${a.stage?'checked':''}>Automatically queue validated signed mitigations for this service</label>
  <p>New matches await approval. Previously authorized deployment policies still apply. Retired proposals stay retired.</p>
  ${action('inventory','Save and correlate')}${button('intel:priorities','Service findings')}`:''));
 }
 if(intelTab==='ai'){
  const c=d.config,check=d.provider_check,j=d.jobs.ai,u=d.spend[d.month]||{};
  const usd=n=>'$'+(n/100).toFixed(2);
  const status=!c.enabled?'Disabled':d.summary.suspended?'Suspended':!check?'Untested':check.ok?'Both models passed':check.model+' · '+check.reason;
  const first=!c.enabled&&!c.model&&!c.reviewer&&!d.has_token;
  const connect=first?`<h2>Connect OpenAI</h2>
  <p>Enter your key to save and test both models. GPT-5.4 mini suggests a rule and GPT-5.4 checks it. Testing makes two calls. Scheduling starts off.</p>
  <p>Local allowance of $1 per month, reserving $0.05 per call. This does not limit your provider bill. Only public rule details and draft decisions go to the models.</p>
  <div class="customForm">${field('quickkey','OpenAI API key','','password')}</div>
  ${button('ti:connect','Connect & test','primary')}`:
  `<h2>${esc(c.provider)} · ${esc(status)}</h2>
  <p>Last test ${check?when(check.at):'Never'} · Scheduled suggestions ${j.paused?'off':'on · next '+when(j.due)}</p>
  ${c.enabled?action('test-provider','Test saved models'):''}`;
  return pagebody(`${connect}
  <details id="aiOptions"><summary>${first?'Other providers or custom settings':'Connection, limits & schedule'}</summary>
  <p>Local uses the loopback Ollama chat API. External providers receive only public template metadata and the draft decision. Enter a conservative reserve per call. This is a local allowance, not a billing guarantee.</p>
  <div class="customForm">${select('provider','Provider',['local','openai','mistral'],c.provider)}${field('model','Generator',c.model)}${field('reviewer','Independent model',c.reviewer)}${field('token',d.has_token?'API key saved':'External API key','','password')}
  ${field('price','Reserve per call, cents',c.price,'number')}${field('budget','Monthly cap, cents',c.budget,'number')}
  ${field('inrate','Input cents per million tokens',d.rates[0],'number')}${field('outrate','Output cents per million tokens',d.rates[1],'number')}
  <label><input type="checkbox" id="ti-enabled" ${c.enabled?'checked':''}>Enable AI access</label>
  <label><input type="checkbox" id="ti-auto" ${j.paused?'':'checked'}>Schedule AI suggestions for applicable mitigations</label>
  ${field('period','Repeat every (minutes)',j.interval/60,'number')}</div>

  <p>Use zero for unknown token prices. Rates apply to both models. Changing models requires another test.</p>
  ${action('provider','Save provider & schedule')}</details>
  ${d.summary.inventoried?`<details id="priorFindings"><summary>Saved advisory comparisons</summary>
  <p>Search the current inventory locally. Try a vendor, CVE, RCE, SQL injection, XSS, SSRF, critical, uncovered, KEVs or uncertain. Results follow risk priority. Questions never go to a model.</p>
  <div class="customForm">${field('question','What should I review?','Review uncovered KEVs','search')}${action('research','Search inventory')}</div>
  <div id="researchRows"></div></details>`:''}
  <h2>Find a protection gap</h2>
  <p>Research synchronized advisories by vendor, product or CVE. Use a signed mitigation or provide a documented list of exact paths. AI suggestions require two models, isolated testing and human review.</p>
  <div class="actions">${button('intel:kev','Known exploits')}${button('intel:inspection','Traffic coverage')}${button('intel:lab','Test a rule')}</div>
  <h2>Draft a rule</h2>
  <p>Choose a service and a signed mitigation. You can propose it directly or ask AI to narrow it to one HTTP method. An administrator reviews the proposal before deployment.</p>
  <div class="customForm">${pick}${select('template','Mitigation',templates)}</div>
  <div class="actions">${services.length?((c.enabled?action('generate','Suggest rule'):'')+action('manual','Propose without AI')):''}
  ${button('intel:queue','Review proposals')}${button('intel:builder','Build a CVE check')}</div>
  <details><summary>Usage & estimated cost · ${u.calls||0} calls this month</summary>
  <p>${esc(d.month)} UTC · ${u.calls||0} calls · ${u.failed||0} failed · ${usd(u.reserved||0)} reserved · Current cap ${c.provider==='local'?'Local':usd(c.budget)}</p>
  <p>Reported tokens · Input ${fmt(u.input)} · Output ${fmt(u.output)} · Estimated cost ${u.priced?'$'+(u.unit_cost/1e8).toFixed(6)+' for '+u.priced+' priced calls':'unknown'}. Actual charges are available from your provider. Failed attempts retain their reserve.</p>
  </details>`);
 }
 const p=d.policies[intelSelection]||d.defaults;
 return pagebody(`<h2>Approval policy</h2>${pick}
 ${services.length?`<div class="customForm">${select('mode','Maximum automation',['manual','stage','monitor','block'],p.mode)}
 ${select('template','Preauthorized template',templates,p.template)}${field('start','Start UTC hour',p.start,'number')}${field('end','End UTC hour',p.end,'number')}
 ${field('hours','Minimum observation hours',p.hours,'number')}${field('samples','Minimum clean requests',p.samples,'number')}
 <label><input type="checkbox" id="ti-human" ${p.human?'checked':''}>Require human approval</label></div>
 <p>Automatic blocking applies only to this service and signed template. All AI decisions require human review. Shadow hits prevent promotion. Restarting resets observation.</p>${action('policy','Save policy')}`:''}
 ${d.rules.map(r=>`<article><b>${esc([r.library,r.service,r.rule.name,r.rule.method,r.state].join(' · '))}</b><ul>${restrictionPaths(r.rule)}</ul>
 ${r.rule.kind==='manual-cve'?`<p>${esc(r.rule.source.source.toUpperCase())} · ${esc(r.rule.risk)} · Exact paths only · Manual review required</p>`:''}
  ${r.review?.include?`<p>AI draft · ${esc(r.review.model)} and ${esc(r.review.reviewer)} agreed on paths ${r.review.include.join(', ')} of ${r.review.candidates.length} candidates. Estimated disruption risk · ${esc(r.review.risk)}. Verify legitimate workflows before approval.</p>
  <details><summary>Review fixture outcomes</summary>${r.test.fixtures.map(f=>`<p>${esc(f.method+' '+f.path)} · ${f.matched?'Matched':'No match'}</p>`).join('')}</details>`:''}
  <p>${r.attached?'Service binding current':'Service changed or removed'} · ${r.observed.samples||0} observations · ${r.observed.hits||0} matches · ${r.test.controls} isolated controls · Tested CRS ${esc(r.test.native?.version||'unavailable')} · ${r.test.mean_ns} ns</p>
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
  if(['research','research-next','research-prev'].includes(action)){
   command='research';
   intelOffset=action==='research'?0:Math.max(0,intelOffset+(action==='research-next'?25:-25));
   payload={question:read('question'),offset:intelOffset};
  }else if(action==='label-paths'){
   const paths=draftPaths();
   if(!paths.length||paths.length>8||new Set(paths).size!==paths.length)throw Error('Enter one to eight distinct paths first.');
   $('draftOptions').innerHTML=draftChoices(paths);
   msg.textContent='Classify each path. No model calls have been made.';return;
  }else if(action==='categories'){
   payload={service:read('service'),term:read('category')};
  }else if(action==='network-feed'){
   const remove=key.startsWith('remove-');
   payload={service:remove?key.slice(7):read('service'),mode:remove?'off':key};
   if(!confirm('Set peer filtering to '+payload.mode+' for '+payload.service+'?')){msg.textContent='No changes.';return;}
  }else if(action==='lab'){
   payload={service:read('service'),target:read('target')};
   msg.textContent='Running isolated controls. Deployment is unchanged…';
  }else if(['kev-filter','kev-next','kev-prev'].includes(action)){
   command='kev-traffic';
   const offset=Number($('kevCatalog').dataset.offset||0);
   payload={term:read('kev-term'),group:read('kev-group'),
    offset:action==='kev-filter'?0:Math.max(0,offset+(action==='kev-next'?25:-25))};
   msg.textContent='Comparing CISA entries with CVSS vectors and route policies…';
  }else if(['changes','older-kev','newer-kev'].includes(action)){
   intelOffset=action==='changes'?0:Math.max(0,intelOffset+(action==='older-kev'?50:-50));
   command='kev-changes';payload={offset:intelOffset};
  }else if(action==='uploads'){
   const remove=key.startsWith('remove-');
   if((remove||['setup','block','monitor','stop'].includes(key))&&!confirm(remove?'Remove upload inspection for '+key.slice(7)+'?':key==='setup'?'Download the private scanner and enable six-hour signature updates on this VM?':key==='stop'?'Stop local scanning and automatic updates?':'Change upload protection to '+key+' for '+read('service')+'?')){
    msg.textContent='No changes.';return;
   }
   payload={action:remove?'off':key,service:remove?key.slice(7):['monitor','block'].includes(key)?read('service'):''};
  }else if(action==='products'){
   payload={term:read('product')};
  }else if(action==='pick-product'){
   const record=productOptions[Number(key)];
   $('ti-product').value=record.product;$('ti-vendor').value=record.vendor;
   $('ti-products').replaceChildren();msg.textContent='Enter the installed version.';return;
  }else if(['group','more-findings','prev-findings'].includes(action)){
   if(action==='group')findingFilter=key||findingFilter;
   intelOffset=action==='group'?0:Math.max(0,intelOffset+(action==='more-findings'?50:-50));
   command='assessment';payload={group:findingFilter,offset:intelOffset,term:read('filter')};
   if($('ti-scope').selectedIndex>0)payload.service=read('scope');
  }else if(['prepare','assist','create-check'].includes(action)){
   const row=serviceRows[Number(key)];
   intelSelection=row.service;
   if(action==='create-check')return openIntel('builder',row.cve);
   payload={service:row.service,name:row.template};
   command=action==='assist'?'generate':'propose';
  }else if(action==='lookup'||action==='build-check'||action==='draft-check'){
   const cve=read('cve').toUpperCase();
   if(!/^CVE-[0-9]{4}-[0-9]{4,}$/.test(cve))throw Error('Enter a valid CVE identifier.');
   if(action==='lookup'){command='detail';payload={source:'cve',key:cve};}
   else payload={service:read('service'),cve,path:read('path'),method:read('verb'),reason:read('reason')};
   if(action==='draft-check'){
    payload.labels=draftPaths().map((_,i)=>({purpose:read('purpose-'+i),usage:read('usage-'+i)}));
    if(!confirm('Send the listed metadata to two models and test their proposal? This uses your AI allowance.')){msg.textContent='No changes.';return;}
    msg.textContent='Requesting independent choices and running isolated tests…';
   }
  }else if(['confirm','back','setup'].includes(action)){
   const sources=Array.from(document.querySelectorAll('#ti-choose input:checked'),el=>el.value);
   if(action==='back'||action==='confirm'){
    if(!sources.length&&action==='confirm')throw Error('Select at least one source.');
    $('ti-plan').textContent=sources.join(', ').toUpperCase()+' · '+$('ti-period').selectedOptions[0].text;
    $('ti-choose').hidden=action==='confirm';
    $('ti-confirm').hidden=action!=='confirm';
    msg.textContent='';
    return;
   }
   payload={sources,interval:number('period')};
  }else if(['list','older','newer'].includes(action)){
   intelOffset=action==='list'?0:Math.max(0,intelOffset+(action==='older'?50:-50));
   command='unmapped';payload={name:key,offset:intelOffset};
   $('ti-results').replaceChildren();
  }else if(['search','prev','next'].includes(action)){
   intelOffset=action==='search'?0:Math.max(0,intelOffset+(action==='next'?50:-50));
   command='search';payload={source:read('source'),offset:intelOffset,term:read('term'),critical:checked('critical'),exploited:checked('kev')};
  }else if(['pause','resume','retry','run','save'].includes(action)){
   command='schedule';payload={name:key,op:action,interval:action==='save'?number('interval-'+key)*60:undefined};
  }else if(['monitor','block','false-positive','retired'].includes(action)){
   if(!confirm('Apply this decision to the selected rule?')){msg.textContent='Cancelled';return;}
   command='decision';payload={name:key,op:action};
  }else if(action==='inventory'){
   payload.stage=checked('stage');payload.exposure=read('exposure');
   payload.clear_components=checked('clear');
   for(const k of ['service','application','os','product','vendor','version','build','sbom'])payload[k]=read(k);
  }else if(action==='policy'){
   if(!checked('human')&&!confirm('Allow automatic decisions within this policy?')){msg.textContent='Cancelled';return;}
   payload={service:read('service'),policy:{mode:read('mode'),template:read('template'),human:checked('human'),
    start:number('start'),end:number('end'),hours:number('hours'),samples:number('samples')}};
  }else if(action==='connect'){
   if(!read('quickkey'))throw Error('Enter your OpenAI API key first.');
   const target=$('ti-quickkey');
   const submit=document.querySelector('[data-action="ti:connect"]');
   submit.disabled=true;
   try{
    const saved=await intelCall('provider',{token:read('quickkey'),auto:false,interval:3600,rates:[0,0],
     config:{enabled:true,provider:'openai',model:'gpt-5.4-mini',reviewer:'gpt-5.4',price:5,budget:100}});
    if(saved.error)throw Error(saved.error);
    if(nonce!==intelRequest||!msg.isConnected)return;
    target.value='';
    intelState=saved;$('intelBody').innerHTML=intelFields(saved);
    msg.textContent='Key saved. Testing both models…';
    command='test-provider';
   }finally{submit.disabled=false;}
  }else if(action==='provider'){
   payload={token:read('token'),auto:checked('auto'),interval:number('period')*60,rates:[number('inrate'),number('outrate')],config:{enabled:checked('enabled'),provider:read('provider'),model:read('model'),reviewer:read('reviewer'),price:number('price'),budget:number('budget')}};
  }else if(action==='suspend'){
   payload={value:!intelState.summary.suspended};
  }else if(action==='manual'){
   command='propose';payload={service:read('service'),name:read('template')};
  }else if(action==='propose'||action==='generate'){
   payload={service:read('service'),name:key||read('template')};
  }
  if(command==='read'&&intelTab==='inspection')payload.traffic=true;
  const result=await intelCall(command,payload);
  if(nonce!==intelRequest||!msg.isConnected)return;
  if(result.error){
   if(['test-provider','generate'].includes(command)){
    const fresh=await intelCall('read',{});
    if(nonce===intelRequest&&msg.isConnected&&!fresh.error){
     intelState=fresh;$('intelBody').innerHTML=intelFields(fresh);
    }
   }
   throw Error(result.error);
  }
  if(command==='products'){
   productOptions=result.rows;
   $('ti-products').innerHTML=result.rows.map((r,n)=>button('ti:pick-product:'+n,r.vendor+' · '+r.product)).join('');
   msg.textContent=result.rows.length?'Choose a product and vendor.':'No match. Check CVE sync or try a shorter name.';return;
  }
  if(command==='research'){
   serviceRows=result.rows;
   $('researchRows').innerHTML=researchResults(result);
   msg.textContent=result.total+' inventory matches · Filters · '+result.filters.join(', ');
   return;
  }
  if(command==='categories'){
   msg.textContent=result.ready?result.service+' · CRS '+result.version+' · '+result.policy.mode+' · PL '+fmt(result.policy.level):'No ready worker on this service. Check the listener and WAF.';
   $('categoryRows').innerHTML=result.rows.map(r=>`<article><strong>${esc(r.category)}</strong> · ${r.catalog?r.catalog+' catalog rules':'No mapping'} · ${fmt(r.loaded)} loaded
    ${r.removed?' · '+r.removed+' removed':''}
    ${r.ids.length?`<details><summary>Rule IDs</summary>${esc(r.ids.join(', '))}</details>`:''}</article>`).join('')||'<p>No matching categories.</p>';
   return;
  }
  if(command==='kev-traffic'){
   renderKevCatalog(result,payload.offset);
   msg.textContent=result.totals?'CISA feed synced · '+when(result.at):'Synchronize CISA KEV under Schedules.';
   return;
  }
  if(command==='kev-changes'){
   $('kevChanges').innerHTML=(result.rows.map(r=>`<article><b>${esc(r.kind)} · ${esc(r.id)}</b> · ${when(r.at)}
    <p>${esc(r.title)}</p><p>${button('intel:builder:'+r.id,'Build HTTP check','link')}</p>
    ${r.kind==='removed'?'':`<button class="link" data-intel-id="${esc(r.id)}" data-source="kev">Source records</button>`}</article>`).join('')||'<p>No recorded changes in this window.</p>')+
    (intelOffset?button('ti:newer-kev','Previous'):'')+(intelOffset+50<result.total?button('ti:older-kev','Next'):'');
   if(action==='changes')return intelAction('kev-filter');
   msg.textContent=result.total+' changes recorded';return;
  }
  if(command==='assessment'){
   serviceRows=result.rows;
   $('ti-group').value=findingFilter;
   document.querySelectorAll('#intelBody [data-action^="ti:group:"]').forEach(b=>b.className=b.dataset.action==='ti:group:'+findingFilter?'primary':'ghost');
   $('ti-findings').innerHTML=serviceRows.map((r,n)=>`<article>
    <b>${esc(r.service)} · ${esc(r.product)} ${esc(r.version)} · ${esc(r.cve)}</b>
    <p><strong>${esc(r.coverage)}</strong> · ${r.active} active · ${r.blocking} blocking · ${r.pending_rules} pending · ${esc(r.libraries.join(', ')||'No assigned rule')}</p>
    <p>Last proposal test ${when(r.tested)} · Last rule change ${when(r.changed)}</p>
    <p>${r.kev?'Known exploited · ':''}CVSS ${fmt(r.score)} · EPSS ${r.epss==null?'Unknown':(100*r.epss).toFixed(2)+'%'} · ${esc(r.source)} · ${esc(r.status)}</p>
    <p>${esc(r.title)}</p>
    ${r.action?`<p>CISA guidance · ${esc(r.action)}</p>`:''}
    ${r.references.length?`<p>CRS catalog references · ${esc(r.references.join(', '))}. Coverage unverified.</p>`:''}
    <p>${r.mode?'Check '+esc(r.mode)+' · '+esc(r.route)+' · ':''}${r.template?esc(r.risk)+' · '+(r.validated?'Isolated controls passed':'Validation unavailable'):'No signed mitigation mapped.'}</p>
    <p>${r.status==='affected'?'Confirm vendor remediation and update the installed version.':'Confirm product identity and affected versions with the vendor.'}</p>
    <button class="link" data-intel-id="${esc(r.id)}" data-source="${esc(r.source)}">Advisory</button>
    ${r.mode?button('intel:queue','Review check'):r.status!=='affected'?'':r.template?button('ti:prepare:'+n,'Test and propose')+(intelState.config.enabled?button('ti:assist:'+n,'Suggest with AI'):''):button('ti:create-check:'+n,'Build documented check')}
    </article>`).join('')+(intelOffset?button('ti:prev-findings','Previous'):'')+(intelOffset+50<result.total?button('ti:more-findings','Next'):'');
   msg.textContent=intelState.summary.affected==null?'Waiting for a service inventory and successful CVE synchronization.':
    findingLabels[findingFilter]+' · '+result.total+' recorded service finding'+(result.total===1?'':'s')+' · '+result.distinct+' distinct CVE'+(result.distinct===1?'':'s');
   return;
  }
  if(['assist','prepare'].includes(action)||action==='propose'&&intelTab==='builder')return openIntel('queue');
  if(command==='detail'){
   const records=result.rows.filter(r=>['cve','kev'].includes(r.source));
   $('ti-advisory').innerHTML=records.map(r=>`<article><strong>${esc(r.id)} · ${esc(r.source.toUpperCase())}</strong><p>${esc(r.title)}</p><p>${esc(r.data.action||'')}</p>${(r.data.references||[]).map(ref=>`<p>${esc(ref)}</p>`).join('')}</article>`).join('');
   const mapped=intelState.pack.rules.find(t=>t.cve===payload.key);
   if(mapped){
    $('ti-advisory').insertAdjacentHTML('afterbegin',`<article><strong>Signed mitigation available · ${esc(mapped.product)}</strong>
     <p>${esc(mapped.risk)}</p><ul>${restrictionPaths(mapped)}</ul>
     ${$('ti-service')?button('ti:propose:'+mapped.name,'Test and propose signed rule','primary'):''}</article>`);
   }
   msg.textContent=records.length?'Review applicability before proposing a check.':'No synchronized record. Check Schedules.';
   return;
  }
  if(command==='build-check'||command==='draft-check'){
   data.intelligence=result.summary;
   return openIntel('queue');
  }
  if(command==='setup')return openIntel('jobs');
  if(command==='unmapped'){
   const nav=(k,label)=>button('ti:'+k+':'+key,label,'ghost');
   $('ti-results').innerHTML=result.rows.map(r=>`<article><button class="link" data-intel-id="${esc(r.id)}" data-source="${esc(r.source)}">${esc(r.id)}</button> ${buildLink(r)} · ${esc(r.day)} · ${esc(r.title)}</article>`).join('')+
    (intelOffset?nav('newer','Previous'):'')+(intelOffset+50<result.total?nav('older','Next'):'');
   msg.textContent=key.toUpperCase()+' · '+result.total+' without a mapped signature';
   return;
  }
  if(command==='search'){
   $('ti-results').innerHTML=result.rows.map((r,n)=>`<article><button class="link" data-intel-id="${esc(r.id)}" data-source="${esc(r.source)}">${esc(r.id)}</button> ${buildLink(r)} · ${fmt(r.score)} · ${esc(r.updated)}<p>${esc(r.title)}</p></article>`).join('');
   msg.textContent=result.rows.length+' results starting at '+(intelOffset+1);
   return;
  }
  if(result.traffic){
   data.protection.services=result.traffic.services;
   data.ops=result.traffic.ops;
  }
  intelState=result;
  data.intelligence=result.summary;
  $('intelBody').innerHTML=intelFields(result);
  if(intelTab==='uploads')uploadControls(result.uploads);
  paintSync(result);
  $('intelSuspend').textContent=result.summary.suspended?'Resume monitoring':'Suspend patch engine';
  msg.textContent=action==='read'?'':command==='test-provider'?'Both models returned valid JSON.':action==='generate'?'Suggestion ready in Approval Queue.':'Saved · '+action;
  if(action==='lab')msg.textContent='Lab finished. Review results below. No deployment changes.';
  if(action==='uploads')msg.textContent=['setup','sync','load'].includes(key)?'Load requested. Follow scanner status below.':'Upload settings saved.';
  if(intelTab==='categories'&&$('ti-category'))return intelAction('categories');
  if(intelTab==='kev')return intelAction('changes');
  if(intelTab==='priorities')return intelAction('group',findingFilter);
  if(['database','library'].includes(intelTab))return intelAction('search');
 }catch(e){msg.textContent=e.message;}
}
function openIntel(tab,source){
 if(tab==='priorities')findingFilter=source||'affected';
 if(tab==='builder')selectedCve=source||'';
 if(tab==='custom'){settingsTab='custom';return visit('settings');}
 intelTab=tab;page='intelligence';menu(false);
 $('gatewayView').classList.remove('ops');
 syncNavigation('intel:'+tab);
 window.scrollTo(0,0);
 $('gatewayView').innerHTML=`<div class="titlebar"><h1>${intelPages[tab]}</h1><div class="actions">${button('ti:read','Refresh')}<button class="ghost" id="intelSuspend" data-action="ti:suspend" disabled>Checking status</button></div></div>${['overview','jobs','setup','review'].includes(tab)?'<div id="ti-live" class="syncBanner"></div>':''}<p id="intelMessage" role="status"></p><div id="intelBody"></div>`;
 intelAction('read').then(()=>{if($('intelSuspend')&&intelState)$('intelSuspend').disabled=false;
  if(tab==='builder'&&intelTab===tab&&source&&$('ti-advisory'))intelAction('lookup');
  if(tab==='review'&&intelTab===tab&&source&&$('ti-results'))intelAction('list',source);});
 window.scrollTo(0,0);
}
document.addEventListener('input',e=>{
 if(e.target.id==='routeQuery'){
  const query=e.target.value.trim().toLowerCase();
  let count=0;
  for(const card of document.querySelectorAll('#trafficRoutes article')){
   card.hidden=!card.textContent.toLowerCase().includes(query);
   if(!card.hidden)count++;
  }
  $('routeCount').textContent=count?count+' matching routes':'No matching route or explicit reference.';
  return;
 }
 if(e.target.id==='ti-path'&&$('draftOptions'))$('draftOptions').replaceChildren();
 if(e.target.id!=='ti-find-rule')return;
 const query=e.target.value.trim().toLowerCase();
 let count=0;
 for(const card of document.querySelectorAll('.managedTemplate')){
  card.hidden=!card.textContent.toLowerCase().includes(query);
  if(!card.hidden)count++;
 }
 $('ti-rule-count').textContent=count+' matching templates';
});
document.addEventListener('change',e=>{if(e.target.id==='ti-group')intelAction('group',e.target.value);if(e.target.id==='ti-scope')intelAction('group',findingFilter);if(e.target.id==='ti-service'){intelSelection=e.target.value;if(intelTab==='categories')return intelAction('categories');if(['builder','ai','uploads'].includes(intelTab))return;$('intelBody').innerHTML=intelFields(intelState);}});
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

function labView(d,pick,hasServices){
 const tests=d.rules.filter(r=>r.service===intelSelection&&r.attached&&r.state!=='retired');
 const options=d.pack.rules.map(r=>`<option value="pack:${esc(r.name)}">${esc(r.product+' · '+r.name+' '+r.cve)}</option>`).join('')+
  tests.map(r=>`<option value="rule:${esc(r.id)}">${esc(r.library+' · '+r.rule.name+' · '+r.state+' · '+r.id)}</option>`).join('');
 return `<h2>Test before deployment</h2>
 <p>Uses a temporary ModSecurity engine with the selected service’s rules and blocking enabled in the lab. No requests go to the origin. Tests measure path matching and denial on synthetic fixtures. They cannot establish exploit coverage or a production false-positive rate.</p>
 <div class="customForm">${pick}${hasServices?`<label>Rule or CVE<select id="ti-target"><option value="pack">Entire signed pack</option>${options}</select></label>${button('ti:lab','Run isolated tests','primary')}`:''}</div>
 <h2>Recent lab results</h2><p>Last 50 runs across services, including prior configurations. Tests do not change approval or deployment.</p>
 ${d.lab.map(x=>{
  const t=x.report;
  return `<article><b class="${x.ok?'teal':'coral'}">${x.ok?'Passed':'Failed'}</b> · ${esc(x.service+' · '+x.name+' '+x.cve)} · ${when(x.at)} · ${fmt(x.ms,' ms')}
  ${t?`<p>${t.controls} of ${t.controls} passed · ${t.positive} positive · ${t.negative} benign · ${t.mean_ns} ns per matcher call</p>
  <p>${esc(t.native.engine)} · CRS ${esc(t.native.version)}</p>
  <details><summary>Fixture outcomes and rule hash</summary><p class="ruleData">${esc(x.digest)}</p>
  ${t.fixtures.map(f=>`<p>${esc(f.method+' '+f.path)} · expected ${f.expected?'deny':'allow'} · ${f.matched?'matched and denied':'no rule match'}</p>`).join('')}</details>`:`<p>${esc(x.error)}</p>`}</article>`;
 }).join('')||'<p>No manual tests recorded yet.</p>'}`;
}
function renderKevCatalog(result,offset){
 const list=$('kevCatalog'),t=result.totals;
 list.dataset.offset=offset;
 $('kevTotals').textContent=t?
  t.network+' network vectors · '+fmt(t.gap)+' without explicit references · '+t.library+' in library · '+
  t.active+' on running routes · '+t.uncertain+' missing or conflicting vectors'+
  (result.complete?'':' · Incomplete comparison. Check WAF workers and policy levels.'):'CISA catalog unavailable';
 if(!t){list.replaceChildren();return;}
 const pages=(offset?button('ti:kev-prev','Previous'):'')+(offset+25<result.total?button('ti:kev-next','Next'):'');
 list.innerHTML='<p>'+result.total+' results'+(result.rows.length?' · '+(offset+1)+'–'+(offset+result.rows.length):'')+'</p>'+pages+
  result.rows.map(r=>{
   const routes=r.routes.map(a=>a.service+' · '+(a.blocking?'blocking policy':'monitor only'));
   const evidence=[...r.sources,...routes].join(' · ')||(result.complete?'No explicit reference':'Coverage incomplete');
   return `<article><b>${esc(r.id)}</b> · Added ${esc(r.added||'date unavailable')} · CVSS vector · ${esc(r.vector)}
   <p>${esc(r.title)}</p><p>${esc(evidence)}</p>
   <button class="link" data-intel-id="${esc(r.id)}" data-source="kev">Source records</button>
   ${r.vector==='network'?button('intel:builder:'+r.id,'Review HTTP check','link'):''}</article>`;
  }).join('');
}

function kevView(d){
 const s=d.summary;
 return `<h2>Known exploited vulnerabilities</h2>
 <p>${fmt(s.kev)} in the CISA catalog · Last successful sync ${when(d.sources.kev?.at)}</p>
 <div class="actions">${button('intel:inspection','Traffic coverage')}${button('intel:managed','Managed rules')}${button('intel:jobs','Manage updates')}</div>
 <h3>Full catalog · network checks</h3>
 <p>The network filter uses CVSS attack vectors from the CVE List and NVD. HTTP visibility and exploit prevention require separate evidence. A generic rule may still match traffic without naming the CVE.</p>
 <div id="kevTotals"></div>
 <div class="coverageFilters"><label>CVE, vendor or product<input type="search" maxlength="100" id="ti-kev-term"></label>
 <label>Show<select id="ti-kev-group"><option value="all">All entries</option><option value="network">Network vector</option>
 <option value="gap">Network · no explicit reference</option><option value="library">In rule library</option>
 <option value="active">On running routes</option><option value="uncertain">Missing or conflicting vector</option></select></label>
 ${button('ti:kev-filter','Search catalog','primary')}</div>
 <div id="kevCatalog"></div>
 <h2>Changes received in seven days</h2>
 <p>The first import establishes a baseline. Later additions, revisions and removals appear here. Catalog entries do not count as traffic detections.</p>
 <div id="kevChanges"></div>`;
}

function networkPage(d,pick,available){
 const n=d.reputation,j=d.jobs.drop,selected=n.services[intelSelection];
 const ok=n.networks&&!n.stale;
 return `<h2>Source IP reputation</h2>
 <p>Check the immediate IPv4 peer of each eligible HTTPS request against the DROP list. A proxy or address translation can hide the client. Forwarded headers are ignored.</p>
 <p>Review <a href="https://www.spamhaus.org/drop/terms/" target="_blank" rel="noopener noreferrer">source terms</a> before enabling. On Schedules, run DROP to import and enable refresh. Scheduled checks use a daily default with a one-hour minimum.</p>
 <p><b>${fmt(n.networks)} networks</b> · Published ${when(n.published)} · ${j.paused?'Refresh paused':j.running?'Syncing':'Next refresh '+when(j.due)}
 · ${!n.networks?'No checks available':n.stale?'Stale · still using last accepted list':'Loaded'}</p>
 <p>${esc(j.error||'')}</p>${button('intel:jobs','Manage synchronization')}
 <h2>Service assignments</h2><p>Monitor before blocking. Check that the gateway sees the intended client IP. If the index is missing, requests continue through the other controls.</p>
 ${pick}
 <div class="actions">${available&&ok?button('ti:network-feed:monitor','Monitor selected service'):''}
 ${available&&ok&&selected?.attached&&selected.mode==='monitor'?button('ti:network-feed:block','Block listed peers'):''}</div>
 ${Object.entries(n.services).map(([name,r])=>`<article><b>${esc(name)} · ${!r.attached?'Binding changed':!n.networks?'Unavailable':esc(r.mode)}</b>
 <p>${r.checked||0} checked · ${r.matches||0} listed peers since assignment or restart</p>
 ${button('ti:network-feed:remove-'+name,'Remove assignment')}</article>`).join('')||'<p>No services assigned.</p>'}`;
}

function draftPaths(){
 return $('ti-path').value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
}

function draftChoices(paths){
 const choose=(id,label,items)=>`<label>${label}<select id="ti-${id}">${items.map(v=>`<option>${v}</option>`).join('')}</select></label>`;
 return `<h3>Review the candidate paths</h3>
 <p>Both models receive the public CVE identifier, HTTP method, numbered purpose and usage labels, and available risk scores and exploitation status. Paths, hostnames, advisory text and your notes stay local. Shared paths cannot be selected.</p>
 ${paths.map((path,i)=>`<article><code>${i+1} · ${esc(path)}</code><div class="customForm">
 ${choose('purpose-'+i,'Purpose',['other','administration','configuration','diagnostics','export','import','setup','upload'])}
 ${choose('usage-'+i,'Legitimate use',['shared','routine','restricted'])}</div></article>`).join('')}
 <p>Use restricted for operator-only routes, routine for ordinary workflows and shared to exclude the path. Only agreed paths enter the proposal. Nothing is deployed.</p>
 ${button('ti:draft-check','Request two reviews and test','primary')}`;
}

function researchResults(d){
 const ready=d.cve_ready&&d.analyzed&&d.inventoried;
 return `<p>${d.inventoried} of ${d.services} HTTPS services inventoried · Last assessment ${when(d.analyzed)}.</p>
 ${!ready?'<p>Coverage is unknown. Check source sync and service inventory.</p>':''}
 ${!d.kev_ready?'<p>KEV data is unavailable. Check synchronization before drawing conclusions.</p>':''}
 ${button('intel:gaps','Service inventory')}${button('intel:jobs','Check sources')}
 ${d.rows.map((r,i)=>`<article><b>${esc(r.cve+' · '+r.service+' · '+r.product+' '+r.version)}</b>
 <p>${esc(r.title)}</p><p>${esc(r.coverage)} · CVSS ${fmt(r.score)}${r.kev?' · Known exploited':''} · ${r.active} active path checks</p>
 <p>${r.status==='unknown'?'Confirm product identity and version.':esc(r.action||'Verify the vendor fix. Review application paths before restricting access.')}</p>
 <button class="link" data-intel-id="${esc(r.cve)}" data-source="cve">Source records</button>
 ${r.status!=='affected'?'':r.mode?button('intel:queue','Review check'):button('ti:create-check:'+i,r.template?'Review signed mitigation':'Build a check')}</article>`).join('')||'<p>No matching findings. Missing data or unsupported version ranges can leave gaps.</p>'}
 ${intelOffset?button('ti:research-prev','Previous'):''}${intelOffset+25<d.total?button('ti:research-next','Next'):''}`;
}
