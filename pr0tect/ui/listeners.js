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
 (rows.map(s=>'<section class="surface realRoute"><div class="heading"><h2>'+esc(s.name)+'</h2><span class="badge '+(s.running?'teal':'muted')+'">'+(s.running?'Listening':'Stopped')+'</span></div>'+
 liveSummary(s)+'<p>'+esc(s.error)+'</p><div class="sensorStats">'+['forwarded','blocked','errors'].map(k=>'<div><strong>'+(s.counts[k]||0)+'</strong>'+k+'</div>').join('')+'</div>'+
 '<div class="wizActions">'+actions(s,'probe','Test origin')+
 (s.kind==='https'||(s.kind==='tcp'&&s.upstream===443)?button('appCheck:'+s.name,s.kind==='https'?'Exchange checks':'RD Gateway checks'):'')+(s.fingerprint?actions(s,'certificate','Download certificate'):'')+
 (s.running?actions(s,'stop','Stop'):actions(s,'start','Test & start')+actions(s,'edit','Edit')+actions(s,'remove','Remove'))+'</div></section>').join('')||
 '<section class="surface realRoute"><h2>No live listeners</h2><p>All counters start at zero. Only traffic reaching an enabled listener is counted.</p><p>Add an HTTPS application or an immediate TLS service. Test the origin before routing clients through this VM.</p></section>')+
 '<section class="surface realRoute"><h2>Route clients through pr0tect</h2><p>Point DNS or firewall NAT at the listener. Restrict direct origin access to the gateway. Only connections through this VM are filtered. Keep management port 8787 private.</p>'+
 button('firewall','Firewall instructions')+'</section>';
}
function liveWizard(){
 const back=button('service','Back to services');
 if(liveReview)return '<div class="titlebar"><h1>Review live service</h1>'+back+'</div><section class="surface realRoute"><h2>'+esc(liveReview.result)+'</h2>'+
 liveSummary(liveReview.service)+'<p>Enabling opens this port on '+esc(data.protection.bind)+' and saves the configuration across restarts. This test does not verify your external DNS or firewall.</p>'+
 button('protect:enable','Enable protection','primary')+'</section>';
 const field=(k,t,v='',type='text')=>'<label>'+t+'<input id="lr-'+k+'" type="'+type+'" value="'+esc(liveEdit?.[k]??v)+'" autocomplete="off"></label>';
 return '<div class="titlebar"><h1>'+(liveEdit?'Edit stopped service':'Add a live service')+'</h1>'+back+'</div><div class="split realRoute">'+
 '<section class="surface"><h2>1. Listener and origin</h2><div class="customForm">'+
 (liveEdit?'':'<label>Service preset<select id="lr-preset"><option value="">Custom service</option><option value="web">HTTPS website</option><option value="exchange">Exchange web · limited HTTP profile</option><option value="rd">RD Gateway · private TCP transport</option><option value="rdudp">RD Gateway · optional UDP companion</option><option value="mail">SMTP submission · private TCP</option><option value="imap">IMAPS · private TCP</option><option value="ssh">SSH · private TCP</option><option value="dns">Private DNS · UDP</option></select></label><p id="presetHint"></p>')+
 field('name','Service ID · lowercase, digits, hyphens')+
 '<label>Protocol<select id="lr-kind"><option value="https">HTTPS · HTTP/1.1</option><option value="tls">TLS relay · immediate TLS with SNI</option><option value="tcp">TCP pass-through · private clients</option><option value="rdudp">RD Gateway UDP · paired private clients</option><option value="dns">DNS over UDP · private clients</option></select></label>'+
 field('host','Service DNS name · also used for DNS tests')+field('port','VM listener port','8443','number')+field('address','Private origin IPv4')+
 field('upstream','Origin port','443','number')+field('identity','Origin certificate DNS name · defaults to client name')+
 field('path','HTTPS health path · GET','/')+'</div><p id="lr-web-tip">Keep the new listener private. Blocking is the default. Before routing public traffic, preview monitoring under Settings → Ruleset management. Review matches and test blocking before you switch. HTTPS supports 1 MiB requests and 4 MiB responses. No upgrades, streaming or compressed requests. TLS relay terminates and re-encrypts traffic without inspecting application data. Use TCP pass-through for end-to-end encryption or STARTTLS.</p><p id="lr-pass-tip" hidden>Only private source networks are permitted. TCP pass-through preserves the client protocol and does not inspect payloads or add encryption. RD Gateway UDP requires a matching private TCP service on origin port 443. Only clients with an open TCP stream from the same source IP can open a UDP association. DNS forwards bounded single-question UDP lookups to port 53. Use the configured host for the test lookup.</p></section>'+
 '<section class="surface"><h2>2. Access and certificates</h2><div class="customForm">'+
 field('allow','Allow IPv4 addresses or CIDRs · required')+field('deny','Deny IPv4 addresses or CIDRs · optional')+
 field('rate','Connections or DNS requests per minute per IP','120','number')+field('methods','Allowed HTTPS methods','GET HEAD POST')+
 field('ca','Optional origin CA bundle · PEM','','file')+field('cert','Listener certificate chain · PEM','','file')+
 field('key','Matching unencrypted private key · PEM','','file')+'</div>'+
 '<p id="lr-cert-tip">For automatic renewal, configure a Certbot certificate named pr0tect-SERVICE_ID on the VM first. Use a trusted management connection. '+(liveEdit?'Blank file fields retain the existing certificates and key.':'Leave the listener files blank to generate a 90-day self-signed certificate for private testing.')+' Verify its fingerprint before trusting it. Keys stay on this VM.</p>'+
 serviceRouteFields()+'<p id="lr-result" role="status"></p>'+button('protect:test','Test origin & review','primary')+'</section></div>';
}
async function protectAction(key,name){
 if(livePending||!data.protection)return;
 if(key==='new'||key==='edit'){
  liveEdit=key==='edit'?data.protection.services.find(s=>s.name===name):null;
  liveReview=null;visit('liveWizard');
  if(liveEdit){$('lr-kind').disabled=true;$('lr-name').readOnly=true;$('lr-kind').value=liveEdit.kind;}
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
  if(key==='test'||key==='revise'){liveReview=r;render();return;}
  if(key==='certificate'){downloadLocal(name,'pem',r.pem);return;}
  liveReview=null;visit('service');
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
 ${node('server',proto+' listener',(s.bind||data.protection.bind)+':'+(s.port||'Port'),draft?'Check frontend conflicts':s.running?'Listening':'Stopped')}
 ${node(tls?'lock':'shield',tls?'TLS termination':'Client access',tls?s.host||'Domain name':s.allow,
   web?'Match TLS name and HTTP Host':tls?'Match TLS name':'Allowed networks · no host match')}
 ${node('shield',web?'HTTP inspection':'Transport policy',web?gate:proto,
   web?(draft?'ModSecurity + OWASP CRS':'PL '+fmt(policy.level)+' · Response inspection '+(policy.response?'on':'off')):'No HTTP inspection')}
 ${node('server',tls?'Encrypted origin':'Origin', (s.address||'Private IP')+':'+(s.upstream||'Port'),
   tls?'Verify TLS name · '+(s.identity||s.host||'Set in service setup'):'Forward over '+(s.kind==='tcp'?'TCP':'UDP'))}
 </ol>`;
}
function routeCards(){
 const p=data.protection;
 const rows=p.services.filter(s=>[s.name,s.host,s.port,s.address,s.upstream,s.identity,s.kind,s.tenant,s.bind,s.public_ip].join(' ').toLowerCase().includes(routeSearch.toLowerCase().trim()));
 return rows.map(s=>`<section class="surface routeCard">
  <div class="routeTitle"><h2>${esc(s.name)}</h2><span class="${s.running?'teal':'muted'}">${s.running?'Listening':'Stopped'}</span>
  ${button('find:'+s.name,'Manage service','link')}</div>
  <p>${esc(s.tenant)} · ${esc(s.route.network)} · ${esc(s.interface||'Default interface')} · ${esc(s.route.exact?'Exact':'Prefix')} ${esc(s.route.prefix)}</p>
  ${routeDiagram(s)}
  <details><summary>Backend health and firewall mapping</summary>
  <p>${esc(s.route.algorithm)} · ${s.pool.length} server(s)</p>
  ${s.pool.map(n=>`<p>${esc(n.address)}:${n.port} · weight ${n.weight} · ${n.healthy==null?'Unchecked':n.healthy?'Healthy':'Failed'} · ${fmt(n.latency,' ms')} · ${when(n.checked)}</p>`).join('')}
  <p>${s.kind==='tcp'||s.kind==='rdudp'||s.kind==='dns'?'Private access only. Route through the tenant VPN.':'pfSense / OPNsense · Verify WAN NAT for TCP '+esc(s.public_ip||'external VIP')+':'+(s.route.public_port||s.port)+' → '+esc(s.bind)+':'+s.port+'. Preserve source addresses. Restrict origin access to the gateway.'}</p>
  ${s.route.parent?'<p>Companion of '+esc(s.route.parent)+'</p>':''}</details>
  ${s.error?'<p class="coral">'+esc(s.error)+'</p>':''}
  <div class="routeMeta"><span>Last origin check · ${when(s.checked)} · ${fmt(s.origin_ms,' ms')}</span>
  <span>${s.active} active · ${s.counts.forwarded||0} forwarded · ${s.counts.blocked||0} blocked since start</span></div>
  <details><summary>Access and certificate details</summary>
  <p>Allowed · ${esc(s.allow)} · Denied · ${esc(s.deny||'None')} · Limit ${s.rate} connections per minute per IP</p>
  ${s.expires?'<p>Certificate expires '+esc(s.expires)+' · '+esc(s.issuer)+'</p>':''}
  ${s.kind==='https'?'<p>Methods · '+esc(s.methods)+'</p>'+button('prefs:rulesets','Inspect service policies','link'):''}</details></section>`).join('')||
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
 ${tenantPanel()}<div class="stack" id="routeCards">${routeCards()}</div>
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
 return `<details class="routeCard"><summary>Tenant, HTTP route and backend pool</summary>
 <p>Each hostname on a shared frontend belongs to one tenant context. The most specific matching path wins. All paths for the same hostname use one certificate. Select a unique VIP for pass-through.</p>
 <div class="customForm">${tenantSelect('lr-network',r.network)}
 <label>External NAT port, optional<input type="number" id="lr-public" value="${r.public_port||''}"></label>
 <label>HTTPS route<input id="lr-prefix" value="${esc(r.prefix||'/')}"></label>
 <label>Match<select id="lr-exact"><option value="">Path prefix</option><option value="yes" ${r.exact?'selected':''}>Exact path</option></select></label>
 <label>Balance<select id="lr-algorithm"><option value="round-robin">Round robin</option><option value="weighted" ${r.algorithm==='weighted'?'selected':''}>Weighted round robin</option></select></label>
 <label>Primary weight<input id="lr-weight" type="number" min="1" max="100" value="${r.weight||1}"></label></div>
 <label>Additional HTTPS or TLS servers · private IPv4, port, weight per line<textarea id="lr-servers" rows="3">${esc((r.servers||[]).map(b=>[b.address,b.port,b.weight].join(',')).join('\n'))}</textarea></label>
 <p>Every pool member must present the configured origin TLS identity. Health checks use the configured path.</p></details>`;
}
function collectRoute(){
 const read=k=>$('lr-'+k).value.trim();
 return {network:read('network'),prefix:read('prefix'),exact:!!read('exact'),algorithm:read('algorithm'),
  public_port:+read('public'),weight:+read('weight'),parent:liveEdit?.route?.parent||'',
  servers:read('servers').split('\n').filter(s=>s.trim()).map(line=>{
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
let rdTicket='';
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
   route='rd-test';
   body={name:val('rdname'),network:val('rd'),address:val('address'),host:val('host'),allow:val('allow'),deny:val('deny'),tcp:+val('tcp'),udp:+val('udp'),rate:+val('rate')};
  }
  if(action==='enable'){body.ticket=rdTicket;route='rd-enable';}
  msg.textContent='Checking…';
  const result=await customerRequest('live/'+route,JSON.stringify(body),15000);
  if(!msg.isConnected)return;
  if(result.error)throw Error(result.error);
  msg.textContent='';
  if(action==='list'){
   $('net-local').innerHTML=result.interfaces.map(i=>`<option value="${esc(JSON.stringify(i))}">${esc(i.interface+' · '+i.address)}</option>`).join('');
  }else if(action==='test'){
   rdTicket=result.ticket;
   $('rdReview').innerHTML=result.entries.map(s=>routeDiagram(s,true)).join('')+'<p>TCP reachable. UDP and native desktop sessions remain unverified.</p>'+button('net:enable','Enable reviewed listeners','primary');
  }else{data.protection=result;render();toast('Routing configuration saved.');}
 }catch(e){msg.textContent=e.message;}
}
