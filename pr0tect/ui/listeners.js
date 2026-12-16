let liveReview=null, livePending=false, liveEdit=null;
function liveSummary(s){
 if(['tcp','dns','rdudp'].includes(s.kind))return '<p><b>'+esc(s.host)+' · '+(s.kind==='dns'?'UDP DNS':s.kind==='rdudp'?'RD Gateway UDP':'TCP pass-through')+'</b> · '+s.port+' → '+esc(s.address)+':'+s.upstream+'</p><p>Private sources '+esc(s.allow)+' · Deny '+esc(s.deny||'none')+' · '+s.rate+' per minute per IP</p>';
 return '<p><b>'+esc(s.host)+':'+s.port+'</b> → '+esc(s.address)+':'+s.upstream+' · TLS name '+esc(s.identity)+'</p>'+
 '<p>Allow '+esc(s.allow)+' · Deny '+esc(s.deny||'none')+' · '+s.rate+' connections/min per IP'+
 (s.kind==='https'?' · '+esc(s.methods)+' · OWASP CRS inbound · '+(s.counts.waf||0)+' WAF blocks':' · TLS relay')+'</p>'+
 '<small>'+esc(s.renewal||'Manual certificate')+' · Expires '+esc(s.expires)+' · SHA-256 <code>'+esc(s.fingerprint)+'</code></small>';
}
function liveServices(){
 const p=data.protection, rows=p.services;
 const actions=(s,k,t)=>button('protect:'+k+':'+s.name,t);
 return '<div class="titlebar"><div><h1>Protected services</h1><p>Live listeners on '+esc(p.bind)+' · '+(p.waf?'ModSecurity + OWASP CRS active for HTTPS':'HTTPS inspection unavailable')+' · Listener traffic only. Setup tests and admin visits are excluded.</p></div>'+
 '<div class="wizActions">'+button('protect:status','Refresh')+button('protect:new','+ Add service','primary')+'</div></div>'+
 (p.failed.length?'<p class="notice">Could not restore '+esc(p.failed.join(', '))+'. Check saved certificates and service files.</p>':'')+
 (rows.map(s=>'<section class="surface realRoute"><div class="heading"><h2>'+esc(s.name)+'</h2><span class="badge '+(s.running?'teal':'muted')+'">'+(s.paused?'Policy disabled':s.running?'Listening':'Stopped')+'</span></div>'+
 liveSummary(s)+'<p>'+esc(s.error)+'</p><div class="sensorStats">'+['forwarded','blocked','errors'].map(k=>'<div><strong>'+(s.counts[k]||0)+'</strong>'+k+'</div>').join('')+'</div>'+
 '<div class="wizActions">'+actions(s,'probe','Test origin')+
 (s.kind==='https'||(s.kind==='tcp'&&s.upstream===443)?button('appCheck:'+s.name,s.kind==='https'?'Exchange checks':'RD Gateway checks'):'')+(s.fingerprint?actions(s,'certificate','Download certificate'):'')+
 (s.running?actions(s,'stop','Stop'):actions(s,'start','Test & start')+actions(s,'edit','Edit')+actions(s,'remove','Remove'))+'</div></section>').join('')||
 '<section class="surface realRoute"><h2>No live listeners</h2><p>All counters start at zero. Only traffic reaching an enabled listener is counted.</p><p>Add an HTTPS application or an immediate TLS service. Test the origin before routing clients through this VM.</p></section>')+
 '<section class="surface realRoute"><h2>Route clients through pr0tect</h2><p>Point DNS or firewall NAT at the listener. Restrict direct origin access to the gateway. Only connections through this VM are filtered. Keep management port 8787 private.</p>'+
 button('firewall','Firewall instructions')+'</section>';
}
let wizardIndex=0,showAllFields=false,reviewForm=null;
const wizardTitles=['Service','Route','Backend','Access','Review'];
function liveWizard(){
 const back=button('service','Back to services');
 if(liveReview){
  const s=liveReview.service;
  return `<div class="titlebar"><h1>Confirm service</h1>${back}</div>
   <section class="surface realRoute"><h2>${esc(liveReview.result)}</h2>
   ${routeDiagram(s,true)}${liveSummary(s)}
   <p>Enabling opens ${esc(s.bind||data.protection.bind)}:${s.port} and saves the route across restarts. DNS, external firewall forwarding and application login remain unverified.</p>
   <div class="actions">${button('guide:edit','Change settings')}${button('protect:enable','Enable reviewed service','primary')}</div></section>`;
 }
 const field=(k,t,v='',type='text')=>'<label>'+t+'<input id="lr-'+k+'" type="'+type+'" value="'+esc(liveEdit?.[k]??v)+'" autocomplete="off"></label>';
 const preset=(liveEdit?'':'<label>Service preset<select id="lr-preset"><option value="">Custom service</option>'+Object.entries(extraPresets).map(([k,p])=>'<option value="'+k+'">'+esc(p[0])+'</option>').join('')+'<option value="web">HTTPS website</option><option value="exchange">Exchange web · limited HTTP profile</option><option value="rd">RD Gateway · private TCP transport</option><option value="rdudp">RD Gateway · optional UDP companion</option><option value="mail">SMTP submission · private TCP</option><option value="imap">IMAPS · private TCP</option><option value="ssh">SSH · private TCP</option><option value="dns">Private DNS · UDP</option></select></label><p id="presetHint"></p>');
 const protocol='<label>Protocol<select id="lr-kind"><option value="https">HTTPS · HTTP/1.1</option><option value="tls">TLS relay · immediate TLS with SNI</option><option value="tcp">TCP pass-through · private clients</option><option value="rdudp">RD Gateway UDP · paired private clients</option><option value="dns">DNS over UDP · private clients</option></select></label>';
 const r=liveEdit?.route||{};
 return `<div class="titlebar"><h1>${liveEdit?'Edit stopped service':'Add service'}</h1>${back}</div>
 <section class="surface realRoute" id="setupGuide">
 <div class="guideTabs">${wizardTitles.map((name,n)=>button('guide:'+n,(n+1)+' · '+name)).join('')}</div>
 <section data-step="0"><h2>What are you protecting?</h2>
 <div class="customForm">${tenantSelect('lr-network',r.network)}${preset}${field('name','Service ID · lowercase letters, numbers and hyphens')}${protocol}</div>
 <p id="lr-web-tip">HTTPS checks requests with the WAF. TLS relay verifies the upstream certificate but cannot inspect HTTP.</p>
 <p id="lr-pass-tip" hidden>Private clients only. Pass-through keeps encryption with the backend. No WAF inspection.</p>
 ${liveEdit?'':button('guide:rd','Set up RD Gateway with optional UDP')}
 <details><summary>Need a different customer or address?</summary><p>Create the customer, then register its existing private IP and allowed network on the routing map. Save your draft before leaving.</p>${button('customers','Customers')}${button('guide:network','Register network')}</details></section>
 <section data-step="1"><h2>Where do clients connect?</h2>
 <p>Use the public DNS name and the port the firewall forwards to this VM. Multiple HTTPS domains can share an address and port. The TLS name and HTTP Host must agree.</p>
 <div class="customForm">${field('host','Domain name · also used for DNS tests')}${field('port','Local listener port','8443','number')}
 <label>External port · blank uses listener port<input type="number" id="lr-public" value="${r.public_port||''}"></label>
 <label>HTTPS path<input id="lr-prefix" value="${esc(r.prefix||'/')}"></label>
 <label>Match<select id="lr-exact"><option value="">Path prefix</option><option value="yes" ${r.exact?'selected':''}>Exact path</option></select></label>
 <label>TCP routing<select id="lr-dispatch">${['dedicated','sni','source'].map((x,i)=>`<option value="${x}" ${r.dispatch===x?'selected':''}>${['Dedicated endpoint','TLS SNI passthrough','Trusted source network'][i]}</option>`).join('')}</select></label></div>
 ${button('recipe:port','Suggest unused port')}<p id="wizardConflict"></p></section>
 <section data-step="2"><h2>Where should the gateway send traffic?</h2>
 <div class="customForm">${field('address','Private backend IPv4')}${field('upstream','Backend port','443','number')}
 ${field('identity','Certificate DNS name · defaults to client domain')}${field('path','Health check path · GET','/')}</div>
 ${serviceRouteFields()}</section>
 <section data-step="3"><h2>Who may connect?</h2>
 <p>Enter client IPs or network ranges. Use a small test network first. An explicit deny takes priority.</p>
 <div class="customForm">${field('allow','Allowed IPv4 addresses or CIDRs · required')}${field('deny','Denied addresses or CIDRs · optional')}
 ${field('rate','Connections per minute per IP','120','number')}${field('methods','Allowed HTTP methods','GET HEAD POST')}</div>
 <div id="guideTls"><h2>HTTPS certificates</h2><p id="lr-cert-tip">${liveEdit?'Leave blank to keep existing files.':'Leave blank only for private tests. The VM generates a 90-day self-signed certificate.'} The backend certificate must be trusted separately. Certbot renewal uses the name pr0tect-SERVICE_ID.</p>
 <div class="customForm">${field('cert','Listener certificate chain · PEM','','file')}${field('key','Matching unencrypted key · PEM','','file')}${field('ca','Optional backend CA · PEM','','file')}</div></div></section>
 <section data-step="4"><h2>Check the route before opening a port</h2>
 <div id="guideDiagram"></div><p id="guideSummary"></p>
 <p>Testing contacts your authorized private backend and checks listener conflicts. Nothing opens until you confirm. Check external NAT and DNS separately.</p></section>
 <p id="lr-result" role="status"></p>
 <div class="guideActions">${button('guide:prev','Back')}${button('guide:next','Continue','primary')}${button('protect:test','Test origin & review','primary')}
 ${button('guide:all','Show all fields','link')}${liveEdit?'':button('recipe:draft','Save draft')+button('recipe:load','Load draft')+button('recipe:restore','Load template')}${button('recipe:save','Save template')}</div></section>`;
}
function guidePreview(){
 if(!$('guideDiagram'))return;
 const read=k=>$('lr-'+k).value.trim();
 const ctx=data.protection.topology.contexts[read('network')],bind=ctx?.address||data.protection.bind;
 const kind=read('kind'),port=+read('port'),udp=['rdudp','dns'].includes(kind);
 const other=data.protection.services.filter(s=>s.name!==liveEdit?.name&&s.port===port&&(s.bind||data.protection.bind)===bind&&udp===['rdudp','dns'].includes(s.kind));
 const note=other.length?'Port assigned to '+other.map(s=>s.name).join(', ')+'. The server checks whether these routes can share it.':'';
 $('wizardConflict').textContent=note;
 $('guideDiagram').innerHTML=routeDiagram({kind,port,bind,address:read('address'),host:read('host'),upstream:read('upstream'),allow:read('allow'),identity:read('identity'),route:{dispatch:read('dispatch')}},true);
 const policy=data.ops.rules.workers['']?.settings;
 $('guideSummary').textContent=[ctx?.tenant||'Default', 'External '+(ctx?.public||read('host'))+':'+(read('public')||port),
  kind==='https'?(read('exact')?'Exact ':'Prefix ')+read('prefix')+' · '+(policy?.mode==='monitor'?'Monitoring':policy?.mode==='block'?'Blocking':'Check default policy'):'No HTTP inspection',
  'Allowed '+read('allow'),'Limit '+read('rate')+'/min',note].filter(Boolean).join(' · ');
}
function showGuide(){
 const guide=$('setupGuide');if(!guide)return;
 for(const step of guide.querySelectorAll('[data-step]'))step.hidden=!showAllFields&&+step.dataset.step!==wizardIndex;
 guide.querySelectorAll('.guideTabs button').forEach((b,i)=>b.setAttribute('aria-current',!showAllFields&&wizardIndex===i?'step':'false'));
 const control=action=>guide.querySelector('[data-action="'+action+'"]');
 control('guide:prev').hidden=showAllFields||!wizardIndex;
 control('guide:next').hidden=showAllFields||wizardIndex===4;
 control('protect:test').hidden=!showAllFields&&wizardIndex!==4;
 control('guide:all').textContent=showAllFields?'Guided steps':'Show all fields';
 protocolFields();guidePreview();
}
function guideAction(key){
 if(livePending)return;
 if(key==='edit'&&reviewForm){
  liveReview=null;$('gatewayView').replaceChildren(reviewForm);reviewForm=null;showGuide();return;
 }
 if(['rd','network'].includes(key)){
  visit('routing');
  const d=$(key==='rd'?'net-rd':'net-local').closest('details');
  d.open=true;d.scrollIntoView({block:'start'});return;
 }
 if(key==='all')showAllFields=!showAllFields;
 else{
  const next=key==='next'?wizardIndex+1:key==='prev'?wizardIndex-1:Number(key);
  if(!Number.isInteger(next)||next<0||next>4)return;
  if(key==='next'){
   const missing=[['name'],['host','port'],['address','upstream'],['allow','rate']][wizardIndex]?.find(k=>!$('lr-'+k).value.trim());
   if(missing){$('lr-result').textContent='Complete the highlighted field to continue.';$('lr-'+missing).focus();return;}
  }
  wizardIndex=next;showAllFields=false;
 }
 $('lr-result').textContent='';showGuide();$('setupGuide').scrollIntoView({block:'start'});
}
document.addEventListener('input',e=>{if(e.target.id?.startsWith('lr-'))guidePreview()});
document.addEventListener('click',e=>{const b=e.target.closest('[data-action^="guide:"]');if(b)guideAction(b.dataset.action.split(':')[1])});
async function protectAction(key,name){
 if(livePending||!data.protection)return;
 if(key==='new'||key==='edit'){
  liveEdit=key==='edit'?data.protection.services.find(s=>s.name===name):null;
  liveReview=null;reviewForm=null;wizardIndex=0;showAllFields=false;visit('liveWizard');
  if(liveEdit){$('lr-kind').disabled=true;$('lr-name').readOnly=true;$('lr-kind').value=liveEdit.kind;}
  showGuide();return;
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
   if(['tcp','dns','rdudp'].includes(body.kind)){body.identity=body.host;body.path='/';body.methods='GET';}
   body.identity=body.identity||body.host;body.route=collectRoute();
   for(const k of ['ca','cert','key']){
    const file=['tcp','dns','rdudp'].includes(body.kind)?null:$('lr-'+k).files[0];
    if(file&&file.size>32768)throw Error('Each PEM file must be under 32 KiB.');
    body[k]=file?await file.text():'';
   }
   $('lr-result').textContent='Testing the configured origin…';
   if(liveEdit)key='revise';
  }
  if(key==='enable')body={ticket:liveReview.ticket};
  const r=await customerRequest('live/'+key,JSON.stringify(body));
  if(r.error)throw Error(r.error);
  if(r.services)data.protection=r;
  if(page!==previous)return;
  if(key==='test'||key==='revise'){
   reviewForm=document.createDocumentFragment();
   reviewForm.append(...$('gatewayView').childNodes);
   liveReview=r;render();window.scrollTo(0,0);return;
  }
  if(key==='certificate'){downloadLocal(name,'pem',r.pem);return;}
  liveReview=null;reviewForm=null;visit('service');
  if(r.result)toast(r.result);
 }catch(e){
  if($('lr-result'))$('lr-result').textContent=e.message;
  else toast(e.message);
 }finally{livePending=false;}
}

// This diagram only reads listener state. It does not resolve DNS or contact origins.
let routeSearch='',draftRoute={host:'',port:'',address:'',upstream:''};
function routeDiagram(s,draft=false){
 const web=s.kind==='https',tls=web||s.kind==='tls';
 const proto=({https:'HTTPS',tls:'TLS relay',tcp:'TCP',dns:'DNS / UDP',rdudp:'RD Gateway UDP'})[s.kind];
 const pools=data.ops.rules.workers,worker=pools[s.name]||pools[''];
 const policy=worker?.settings||{};
 const node=(symbol,title,main,hint)=>`<li><span>${icon(symbol)}${esc(title)}</span><strong>${esc(main)}</strong><small>${esc(hint)}</small></li>`;
 const gate=draft?'Review policy':!s.running?'Stopped':!worker?.ready?'WAF unavailable':policy.mode==='monitor'?'Monitoring':'Blocking';
 return `<ol class="routeFlow" aria-label="Connection path">
 ${node('server',proto+' listener',(s.bind||data.protection.bind)+':'+(s.port||'Port'),draft?'Check frontend conflicts':s.paused?'Policy disabled':s.running?'Listening':'Stopped')}
 ${node(tls?'lock':'shield',tls?'TLS termination':'Client access',tls?s.host||'Domain name':s.allow,
   web?'Match TLS name and HTTP Host':tls?'Match TLS name':s.route?.dispatch==='sni'?'TLS passthrough · '+s.host:s.route?.dispatch==='source'?'Private network selection':'Allowed networks · no host match')}
 ${node('shield',web?'HTTP inspection':'Transport policy',web?gate:proto,
   web?(draft?'ModSecurity + OWASP CRS':'PL '+fmt(policy.level)+' · Response inspection '+(policy.response?'on':'off')):'No HTTP inspection')}
 ${node('server',tls?'Encrypted origin':'Origin', (s.address||'Private IP')+':'+(s.upstream||'Port'),
   tls?'Verify TLS name · '+(s.identity||s.host||'Set in service setup'):'Forward over '+(s.kind==='tcp'?'TCP':'UDP'))}
 </ol>`;
}
function routeCards(){
 const p=data.protection;
 const rows=p.services.filter(s=>[s.name,s.host,s.port,s.address,s.upstream,s.identity,s.kind,s.tenant,s.bind,s.public_ip].join(' ').toLowerCase().includes(routeSearch.toLowerCase().trim()));
 const groups=new Map();
 for(const s of rows){
  if(Object.entries(routeFilters).some(([k,v])=>v&&routeProperty(s,k)!==v))continue;
  if(!groups.has(s.tenant))groups.set(s.tenant,[]);
  groups.get(s.tenant).push(s);
 }
 return [...groups].map(([tenant,items])=>`<details open class="tenantGroup"><summary>${esc(tenant)} · ${items.length} endpoints</summary>${items.map(s=>`<section class="surface routeCard">
  <div class="routeTitle"><span class="routeState ${routeProperty(s,'health')}">${routeProperty(s,'health')}</span><h2>${esc(s.name)}</h2><span class="${s.running?'teal':'muted'}">${s.paused?'Policy disabled':s.running?'Listening':'Stopped'}</span>
  ${button('find:'+s.name,'Manage service','link')}</div>
  <p>${esc(s.tenant)} · ${esc(s.route.network)} · ${esc(s.interface||'Default interface')} · ${esc(s.route.exact?'Exact':'Prefix')} ${esc(s.route.prefix)}</p>
  <p>${esc(s.host)} · Planned VIP ${esc(s.public_ip||'Unspecified')}:${s.route.public_port||s.port} → ${esc(s.bind)}:${s.port}</p>
  ${routeDiagram(s)}
  ${button('recipe:copy:'+s.name,'Duplicate defaults')}
  <details><summary>Planned firewall worksheet</summary><select aria-label="Firewall platform" data-sheet="${s.name}"><option>pfSense</option><option>OPNsense</option><option>Generic</option></select><textarea rows="7" readonly aria-label="NAT instructions" id="sheet-${s.name}">${esc(worksheet(s,'pfSense'))}</textarea>${button('recipe:sheet:'+s.name,'Copy worksheet')}</details>
  <details><summary>Backend health and firewall mapping</summary>
  <p>${esc(s.route.algorithm)} · ${s.pool.length} server(s)</p>
  ${s.pool.map((n,i)=>`<p>${esc(n.address)}:${n.port} · weight ${n.weight} · ${n.healthy==null?'Unchecked':n.healthy?'Healthy':'Failed'} · ${fmt(n.latency,' ms')} · ${when(n.checked)} · ${n.active||0} active ${s.pool.length>1?button('recipe:drain:'+s.name+'@'+i,n.draining?'Resume':'Drain'):''}</p>`).join('')}
  <p>${s.kind==='tcp'||s.kind==='rdudp'||s.kind==='dns'?'Private access only. Route through the tenant VPN.':'pfSense / OPNsense · Verify WAN NAT for TCP '+esc(s.public_ip||'external VIP')+':'+(s.route.public_port||s.port)+' → '+esc(s.bind)+':'+s.port+'. Preserve source addresses. Restrict origin access to the gateway.'}</p>
  ${s.route.parent?'<p>Companion of '+esc(s.route.parent)+'</p>':''}</details>
  ${s.error?'<p class="coral">'+esc(s.error)+'</p>':''}
  <div class="routeMeta"><span>Last origin check · ${when(s.checked)} · ${fmt(s.origin_ms,' ms')}</span>
  <span>${s.active} active · ${s.counts.forwarded||0} forwarded · ${s.counts.blocked||0} blocked since start</span></div>
  <details><summary>Access and certificate details</summary>
  <p>Allowed · ${esc(s.allow)} · Denied · ${esc(s.deny||'None')} · Limit ${s.rate} connections per minute per IP</p>
  ${s.expires?'<p>Certificate expires '+esc(s.expires)+' · '+esc(s.issuer)+'</p>':''}
  ${s.kind==='https'?'<p>Methods · '+esc(s.methods)+'</p>'+button('prefs:rulesets','Inspect service policies','link'):''}</details></section>`).join('')}</details>`).join('')||
   '<section class="surface"><h2>'+(p.services.length?'No matching routes':'No services configured')+'</h2><p>'+(p.services.length?'Search by service, domain, IP address or port.':'Preview a route below or add a service. No requests are routed yet.')+'</p></section>';
}
function draftDiagram(){
 const port=Number(draftRoute.port);
 const assigned=data.protection.services.find(s=>s.port===port);
 const warning=assigned?'Port assigned to '+assigned.name+'. HTTPS may share this port with a distinct domain or path.':
  draftRoute.port&&(!Number.isInteger(port)||(port<1024&&port!==443)||port>65535||port===8787)?'Choose a listener port of 443 or 1024 to 65535 except 8787.':'';
 return routeDiagram({...draftRoute,kind:'https'},true)+(warning?'<p class="amber">'+esc(warning)+'</p>':'');
}
function routingPage(){
 const p=data.protection;
 return `<div class="titlebar"><div><h1>Routing map</h1><p>${p.services.filter(s=>s.running).length} listening · ${p.services.length} configured</p></div>
 <div class="wizActions">${button('refresh','Refresh')}${button('protect:new','+ Add service','primary')}</div></div>
 <section class="surface routeIntro"><p>HTTPS services can share a frontend. The TLS name and HTTP Host must agree. The most specific allowed path selects the backend pool.</p>
 <p>DNS and firewall forwarding are external. Verify them separately. ${button('firewall','Firewall setup','link')}</p>
 ${p.failed.length?'<p class="coral">Could not restore '+esc(p.failed.join(', '))+'</p>':''}
 ${p.services.length?`<label>Find a route<input id="routeSearch" type="search" placeholder="Domain, service, IP or port" value="${esc(routeSearch)}"></label>`:''}</section>
 ${tenantPanel()}${routeTools()}<div id="viewport"><div class="stack" id="routeCards">${routeCards()}</div></div>
 <details class="surface routeCard" ${p.services.length?'':'open'}><summary>Preview a new HTTPS route</summary>
 <p>Local draft only. No DNS lookup, network test or configuration change.</p>
 <div class="customForm" id="routeDraft">${Object.entries({host:'Client domain',port:'Gateway port',address:'Private origin IPv4',upstream:'Origin port'}).map(([k,label])=>
 `<label>${label}<input data-draft="${k}" value="${esc(draftRoute[k])}" maxlength="253" autocomplete="off"></label>`).join('')}</div>
 <div id="routePreview">${draftDiagram()}</div>
 ${button('useDraft','Continue to service setup','primary')}</details>`;
}
document.addEventListener('input',event=>{
 const el=event.target;
 if(el.id==='routeSearch'){routeSearch=el.value;$('routeCards').innerHTML=routeCards();}
 if(el.dataset.draft&&Object.hasOwn(draftRoute,el.dataset.draft)){
  draftRoute[el.dataset.draft]=el.value.trim();
  $('routePreview').innerHTML=draftDiagram();
 }
});

function tenantSelect(id,selected='default'){
 const ctx=data.protection.topology?.contexts||{};
 return `<label>Tenant network<select id="${id}"><option value="default">Default · ${esc(data.protection.bind)}</option>`+
  Object.entries(ctx).map(([key,c])=>`<option value="${esc(key)}" ${key===selected?'selected':''}>${esc(c.tenant+' / '+key+' · '+c.address+' on '+c.interface)}</option>`).join('')+'</select></label>';
}
function serviceRouteFields(){
 const r=liveEdit?.route||{};
 return `<details class="routeCard" id="poolGuide"><summary>Health checks and additional servers</summary><div class="customForm">
 <label>Probe interval, seconds<input id="lr-interval" type="number" value="${r.interval||30}"></label>
 <label>Successful checks to recover<input id="lr-recovery" type="number" value="${r.recovery||1}"></label>
 <label>Client IP affinity, seconds (0 off)<input id="lr-sticky" type="number" value="${r.sticky||0}"></label>
 <label>Balance<select id="lr-algorithm"><option value="round-robin">Round robin</option><option value="weighted" ${r.algorithm==='weighted'?'selected':''}>Weighted round robin</option><option value="primary" ${r.algorithm==='primary'?'selected':''}>Primary with failover</option><option value="least" ${r.algorithm==='least'?'selected':''}>Least connections</option></select></label>
 <label>Primary weight<input id="lr-weight" type="number" min="1" max="100" value="${r.weight||1}"></label></div>
 <label>Additional HTTPS or TLS servers · private IPv4, port, weight per line<textarea id="lr-servers" rows="3">${esc((r.servers||[]).map(b=>[b.address,b.port,b.weight].join(',')).join('\n'))}</textarea></label>
 <p>Every pool member must present the configured origin TLS identity. Health checks use the configured path.</p></details>`;
}
function collectRoute(){
 const read=k=>$('lr-'+k).value.trim();
 return {dispatch:$('lr-kind').value==='tcp'?read('dispatch'):'dedicated',sticky:+read('sticky'),interval:+read('interval'),recovery:+read('recovery'),draining:liveEdit?.route?.draining||[],network:read('network'),prefix:read('kind')==='https'?read('prefix'):'/',exact:read('kind')==='https'&&!!read('exact'),algorithm:read('algorithm'),
  public_port:+read('public'),weight:+read('weight'),parent:liveEdit?.route?.parent||'',
  servers:$('poolGuide').hidden?[]:read('servers').split('\n').filter(s=>s.trim()).map(line=>{
   const parts=line.split(',').map(v=>v.trim());
   if(parts.length!==3)throw Error('Enter one address, port and weight per line.');
   return {address:parts[0],port:+parts[1],weight:+parts[2]};
  })};
}
function tenantPanel(){
 const ctx=data.protection.topology?.contexts||{};
 const field=(key,label,v='')=>`<label>${label}<input id="net-${key}" value="${v}"></label>`;
 return `<section class="surface routeCard"><details><summary>Tenant networks and virtual IPs · ${Object.keys(ctx).length}</summary>
 <p>Register an existing private address. This does not create an interface or change firewall rules. The tenant network limits which clients may enter before service policy.</p>
 ${Object.entries(ctx).map(([key,c])=>`<p>${esc(key+' · '+c.tenant+' · '+c.interface+' / '+c.address+' · '+c.network)} ${button('net:remove:'+key,'Remove')}</p>`).join('')}
 <div class="customForm">${field('name','Network ID')}${field('tenant','Tenant ID')}${field('network','Client networks')}${field('public','Firewall public IP, optional')}
 <label>Local interface and IP<select id="net-local"></select></label></div>
 <div class="actions">${button('net:list','Find local addresses')}${button('net:add','Register network','primary')}</div></details>
 <details><summary>Set up a private RD Gateway</summary><p>Each customer needs a dedicated TCP endpoint. Optional UDP stays with this backend and requires a live TCP session. Use private clients or VPN. No HTTP inspection or desktop decryption.</p>
 <div class="customForm">${tenantSelect('net-rd')}${field('rdname','TCP service ID')}${field('host','Gateway domain')}${field('address','Backend IPv4')}${field('allow','Allowed private networks')}${field('deny','Denied networks')}${field('rate','Connections per minute','60')}${field('tcp','TCP listener port','443')}${field('udp','UDP port, leave empty to disable')}</div>
 ${button('net:test','Test TCP and review','primary')}<div id="rdReview"></div></details><p role="status" id="netMessage"></p></section>`;
}
let rdTicket='',rdRevision=0;
document.addEventListener('input',e=>{
 if(e.target.id?.startsWith('net-')&&$('rdReview')){
  rdRevision++;rdTicket='';$('rdReview').replaceChildren();
 }
});
async function networkAction(action,name){
 const val=k=>$('net-'+k).value.trim(),msg=$('netMessage');
 try{
  let body={},route='network-'+action;
  if(action==='list')route='interfaces';
  if(action==='remove'){if(!confirm('Remove the unused tenant network?'))return;body.name=name;}
  if(action==='add'){
   if(!val('local'))throw Error('Find and select an interface first.');
   body={...JSON.parse(val('local')),name:val('name'),tenant:val('tenant'),network:val('network'),public:val('public')};
  }
  if(action==='test'){
   route='rd-test';rdTicket='';$('rdReview').replaceChildren();
   body={name:val('rdname'),network:val('rd'),address:val('address'),host:val('host'),allow:val('allow'),deny:val('deny'),tcp:+val('tcp'),udp:+val('udp'),rate:+val('rate')};
  }
  const revision=action==='test'?++rdRevision:rdRevision;
  if(action==='enable'){if(!rdTicket)throw Error('Test these settings first.');body.ticket=rdTicket;route='rd-enable';}
  msg.textContent='Checking…';
  const result=await customerRequest('live/'+route,JSON.stringify(body),15000);
  if(!msg.isConnected)return;
  if(result.error)throw Error(result.error);
  msg.textContent='';
  if(action==='list'){
   $('net-local').innerHTML=result.interfaces.map(i=>`<option value="${esc(JSON.stringify(i))}">${esc(i.interface+' · '+i.address)}</option>`).join('');
  }else if(action==='test'){
   if(revision!==rdRevision)throw Error('Settings changed. Test again.');
   rdTicket=result.ticket;
   $('rdReview').innerHTML=result.entries.map(s=>routeDiagram(s,true)).join('')+'<p>TCP reachable. UDP and native desktop sessions remain unverified.</p>'+button('net:enable','Enable reviewed listeners','primary');
  }else{data.protection=result;render();toast('Routing configuration saved.');}
 }catch(e){msg.textContent=e.message;}
}
const extraPresets={
 owa:['Outlook Web Access','https',443,'/owa'],sync:['Exchange ActiveSync','https',443,'/Microsoft-Server-ActiveSync'],
 iis:['IIS','https',443],apache:['Apache','https',443],nginx:['Nginx','https',443],
 api:['HTTPS REST API','https',443],wp:['WordPress','https',443],cloud:['Nextcloud','https',443,'/status.php'],
 sp:['SharePoint','https',443],smtp:['SMTP · private','tcp',25],pop:['POP3S · private','tcp',995],
 https:['Custom HTTPS','https',443],tls:['Custom TLS termination','tls',443],tcp:['Private TCP','tcp',443]
};
const routeFilters={tenant:'',kind:'',health:'',protection:''};
function routeProperty(s,k){
 if(k==='health')return !s.running||s.paused?'inactive':s.error||s.pool.every(x=>x.healthy===false||x.draining)?'failed':s.pool.some(x=>!x.healthy||x.draining)||s.kind==='rdudp'||!s.checked||Date.now()/1000-s.checked>300?'warning':'healthy';
 if(k==='protection'){
  if(!s.running||s.paused)return 'inactive';
  if(s.kind!=='https')return 'transport only';
  const workers=data.ops.rules.workers,w=workers[s.name]||workers[''];
  return !w?.ready?'unavailable':w.settings?.mode==='monitor'?'monitoring':'blocking policy';
 }
 return s[k];
}
function routeTools(){
 return '<div class="wizActions">'+Object.keys(routeFilters).map(k=>'<label>'+k+' <select data-filter="'+k+'"><option value="">All</option>'+[...new Set(data.protection.services.map(s=>routeProperty(s,k)))].map(x=>'<option '+(routeFilters[k]===x?'selected':'')+'>'+esc(x)+'</option>').join('')+'</select></label>').join('')+
 ['smaller','larger','fit','fullscreen','live'].map((op,i)=>button('recipe:'+op,['− Zoom','+ Zoom','Fit width','Full screen',mapLive?'Stop refresh':'Live refresh'][i])).join('')+'</div>';
}
function worksheet(s,brand){
 const transport=['dns','rdudp'].includes(s.kind)?'UDP':'TCP';
 return [brand+' · Planned only · verify externally',
 (brand==='Generic'?'Destination NAT':'Firewall → NAT → Port forward')+' · '+transport,
 'DNS '+s.host+' → '+(s.public_ip||'assign a firewall VIP'),
 'Source '+s.allow+' within '+(data.protection.topology.contexts[s.route.network]?.network||'service scope')+' · deny '+(s.deny||'none'),
 (s.public_ip||'VIP')+':'+(s.route.public_port||s.port)+' → '+s.bind+':'+s.port,
 'Allow only the gateway to reach '+s.pool.map(n=>n.address+':'+n.port).join(', '),
 'Preserve client IP. Return over the same firewall. Keep 8787 private.',
 ['tcp','rdudp','dns'].includes(s.kind)?'VPN only. Verify both RD transports when paired.':'Verify DNS, TLS identity and origin receipt.',
 'Confirm direct backend access is denied. Roll back by disabling this NAT and its associated allow rule, then restore prior DNS.'].join('\n');
}
let mapLive=false;
function redrawRoutes(){
 const root=$('routeCards');if(!root)return;
 const open=[...root.querySelectorAll('details')].map(el=>el.open);
 root.innerHTML=routeCards();
 root.querySelectorAll('details').forEach((el,i)=>{if(i in open)el.open=open[i]});
}
document.addEventListener('change',ev=>{
 const el=ev.target;
 if(el.dataset.filter){routeFilters[el.dataset.filter]=el.value;redrawRoutes()}
 if(el.dataset.sheet){const s=data.protection.services.find(x=>x.name===el.dataset.sheet);$('sheet-'+s.name).value=worksheet(s,el.value)}
});
setInterval(async()=>{
 if(page!=='routing'||!mapLive||document.hidden)return;
 try{const snapshot=await customerRequest('live/status','{}');if(page==='routing'&&snapshot.services){data.protection=snapshot;redrawRoutes()}}
 catch{toast('Unable to refresh routes')}
},10000);
document.addEventListener('click',async ev=>{
 const el=ev.target.closest('[data-action^="recipe:"]');if(!el)return;
 const [,op,id]=el.dataset.action.split(':'),view=$('viewport'),root=$('routeCards');
 try{
 if(op==='live'){mapLive=!mapLive;el.textContent=mapLive?'Stop refresh':'Live refresh';return}
 if(op==='fullscreen'){if(document.fullscreenElement)await document.exitFullscreen();else await view.requestFullscreen();return}
 if(['smaller','larger','fit'].includes(op)){
  root.style.zoom=op==='fit'?1:Math.min(2,Math.max(.65,Number(root.style.zoom||1)+(op==='larger'?.1:-.1)));return
 }
 if(op==='sheet'){const area=$('sheet-'+id);area.select();await navigator.clipboard.writeText(area.value);toast('Copied');return}
 if(op==='drain'){
  const [name,i]=id.split('@'),s=data.protection.services.find(x=>x.name===name);
  const r=await customerRequest('live/drain',JSON.stringify({name,index:+i,drain:!s.pool[i].draining}));
  if(r.error)throw Error(r.error);data.protection=r;redrawRoutes();return
 }
 if(op==='copy'){const s=data.protection.services.find(x=>x.name===id);protectAction('new');for(const k of ['kind','methods','rate','upstream'])$('lr-'+k).value=s[k];protocolFields();return}
 if(op==='port'){
  const ctx=data.protection.topology.contexts[$('lr-network').value],addr=ctx?.address||data.protection.bind;
  const udp=k=>['dns','rdudp'].includes(k);
  let p=8443;while(p===8787||data.protection.services.some(s=>s.port===p&&(s.bind||data.protection.bind)===addr&&udp(s.kind)===udp($('lr-kind').value)))p++;
  $('lr-port').value=p;guidePreview();return;
 }
 const fields=['kind','upstream','methods','rate','algorithm','weight','recovery','interval','sticky'];
 if(op==='draft'||op==='load'){
  const name=prompt('Private draft ID · lowercase, digits and hyphens. Certificate files are never saved.');
  if(!name)return;
  const keys=[...fields,'network','name','host','port','address','path','identity','public','dispatch','prefix','exact','allow','deny','servers'];
  const body={name};if(op==='draft')body.fields=Object.fromEntries(keys.map(k=>[k,$('lr-'+k).value]));
  const r=await customerRequest('customers/draft',JSON.stringify(body));
  if(r.error)throw Error(r.error);
  if(op==='load'){
   if(!r.fields?.name&&!r.fields?.kind)throw Error('Draft not found.');
   for(const k of keys)if(k in r.fields)$('lr-'+k).value=r.fields[k];
   for(const k of ['cert','key','ca'])$('lr-'+k).value='';
   showAllFields=true;showGuide();
  }
  toast(op==='draft'?'Private draft saved':'Loaded. Re-select certificate files before testing.');return;
 }
 if(op==='save'){localStorage.setItem('pr0tect-profile',JSON.stringify(Object.fromEntries(fields.map(k=>[k,$('lr-'+k).value]))));toast('Browser template saved without network or identity fields');return}
 if(op==='restore'&&!liveEdit){
  const tpl=JSON.parse(localStorage.getItem('pr0tect-profile'));if(!tpl)throw Error('Save a template on this browser first.');
  fields.forEach(k=>$('lr-'+k).value=tpl[k]);protocolFields()
 }else if(op==='restore')throw Error('Load templates when creating a service.');
 }catch(err){toast(err.message)}
});
let mapDrag;
document.addEventListener('pointerdown',ev=>{
 const v=$('viewport');if(!v||!v.contains(ev.target)||ev.target.closest('button,input,select,textarea,summary'))return;
 mapDrag=[ev.clientX,ev.clientY,v.scrollLeft,v.scrollTop];v.setPointerCapture(ev.pointerId)
});
document.addEventListener('pointermove',ev=>{if(mapDrag&&$('viewport'))$('viewport').scrollTo(mapDrag[2]+mapDrag[0]-ev.clientX,mapDrag[3]+mapDrag[1]-ev.clientY)});
for(const x of ['pointerup','pointercancel'])document.addEventListener(x,()=>mapDrag=null);
