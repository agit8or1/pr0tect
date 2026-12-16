function hourly(){
 const {hours,warning}=data.protection.activity;
 const total=h=>(h.forwarded||0)+(h.blocked||0)+(h.errors||0);
 const high=Math.max(1,...hours.map(total));
 const fmt=h=>new Date(h.hour*3600000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
 const bars=hours.map(h=>{
  const desc=fmt(h)+' · '+(h.forwarded||0)+' forwarded · '+(h.blocked||0)+' blocked · '+(h.errors||0)+' errors';
  return '<div tabindex="0" role="img" aria-label="'+esc(desc)+'" title="'+esc(desc)+'">'+
   ['forwarded','blocked','errors'].map(k=>'<span class="'+k+'" style="height:'+100*(h[k]||0)/high+'%"></span>').join('')+'</div>';
 }).join('');
 return '<section class="panel"><div class="panelTitle"><h2>Service activity · 24 hours</h2>'+button('events','Traffic log','link')+'</div>'+
 '<div class="hourKey">'+['forwarded','blocked','errors'].map((k,i)=>'<span class="'+['teal','coral','amber'][i]+'">'+hours.reduce((n,h)=>n+(h[k]||0),0).toLocaleString()+' '+k+'</span>').join('')+'</div>'+
 '<div class="hourBars">'+bars+'</div><div class="hourScale"><span>'+fmt(hours[0])+'</span><span>Hourly totals · all services</span><span>Now</span></div>'+
 (warning?'<p class="warning">'+esc(warning)+'</p>':'')+'</section>';
}
let logData=null,logBusy=false,logPage=0;
function logView(){
 return '<div class="titlebar"><h1>Traffic log</h1><div class="actions">'+button('log:reload','Refresh')+button('log:export','Export JSON')+'</div></div>'+
 '<section class="surface"><div class="customForm"><label>Search<input id="logQuery" type="search" placeholder="Client IP, service or reason"></label>'+
 '<label>Outcome<select id="logOutcome"><option value="">All outcomes</option><option value="blocked">Blocked</option><option value="waf">WAF blocks</option><option value="upload">Upload checks</option><option value="malware">Malware matches</option><option value="errors">Errors</option><option value="forwarded">Forwarded</option></select></label></div>'+
 '<p>Latest 1,000 listener decisions since startup. Client addresses reflect the connecting peer. Exports contain IP addresses.</p>'+
 '<div id="logRows" aria-live="polite">Loading…</div></section><section class="surface"><h2>Individual IP blocks</h2><div id="logBlocks"></div></section>';
}
function matching(){
 const term=$('logQuery').value.trim().toLowerCase(), outcome=$('logOutcome').value;
 return logData.events.filter(e=>(!outcome||(outcome==='waf'?e.reason==='WAF':outcome==='upload'?!!e.upload:outcome==='malware'?e.upload==='detected':e.result===outcome))&&
  [e.service,e.kind,e.client,e.reason,e.upload||'',...(e.ids||[]),e.status||''].join(' ').toLowerCase().includes(term));
}
function singleIPs(s){
 return s.deny.split(/[,\s]+/).filter(ip=>ip&&(!ip.includes('/')||ip.endsWith('/32'))).map(ip=>ip.split('/')[0]);
}
function showLog(){
 if(!logData||page!=='events')return;
 const rows=matching(), services=logData.services;
 logPage=Math.max(0,Math.min(logPage,Math.ceil(rows.length/20)-1));
 const offset=20*logPage;
 $('logRows').innerHTML=rows.slice(offset,offset+20).map(e=>{
  const s=services.find(s=>s.instance===e.instance);
  const action=s&&!singleIPs(s).includes(e.client)?button('block:'+e.service+':'+e.client,'Block IP'):'';
  return '<div class="logLine"><time>'+esc(new Date(e.time*1000).toLocaleString())+'</time><span>'+esc(e.service)+' · '+esc(e.kind.toUpperCase())+'</span><code>'+esc(e.client)+'</code>'+
   '<strong class="'+({blocked:'coral',forwarded:'teal',errors:'amber'})[e.result]+'">'+esc(e.result)+(e.status?' · '+e.status:'')+'</strong><span>'+esc(e.reason)+(e.upload?'<br>Upload · '+esc(e.upload)+' · '+esc(e.upload_mode)+' · '+esc(e.upload_ms)+' ms':'')+(e.response?'<br>Origin '+esc(e.origin_status)+' · '+esc(e.response)+' · '+(e.result==='blocked'?'withheld':'delivered'):'')+(e.ids?.length?'<br>IDs '+esc(e.ids.join(', ')):'')+'</span>'+action+'</div>';
 }).join('')+(rows.length?'<div class="actions">'+(offset?button('log:prev','Previous'):'')+(offset+1)+'–'+Math.min(offset+20,rows.length)+' of '+rows.length+(offset+20<rows.length?button('log:next','Next'):'')+'</div>':'<p>No matching decisions.</p>');
 $('logBlocks').innerHTML=services.flatMap(s=>singleIPs(s).map(ip=>'<div class="gatewayRow">'+esc(s.name)+' · '+esc(ip)+button('unblock:'+s.name+':'+ip,'Unblock')+'</div>')).join('')||'<p>No single-address deny rules. Manage network ranges in Protected services.</p>';
}
async function logAction(action,name,client){
 if(logBusy||page!=='events')return;
 if(action==='prev'||action==='next'){logPage+=action==='prev'?-1:1;return showLog();}
 if(action==='export'){
  if(logData)downloadLocal('traffic','json',matching());
  return;
 }
 const change=action==='block'||action==='unblock';
 const s=logData?.services.find(s=>s.name===name);
 if(change&&(!s||!confirm((action==='block'?'Block new connections from ':'Remove the individual block for ')+client+' on '+name+'? This persists after restart. Shared addresses can affect multiple users.')))return;
 logBusy=true;
 try{
  const r=await customerRequest('live/'+(change?action:'events'),JSON.stringify(change?{name,client,expected:s.version}:{}));
  if(r.error)throw Error(r.error);
  const {events,...state}=r;
  data.protection=state;
  if(page!=='events')return;
  logData=r;logPage=0;showLog();
  if(change)toast('Saved network policy for '+name);
 }catch(e){
  if(page==='events'){
   if(!logData)$('logRows').textContent='Could not load traffic. Refresh to try again.';
   toast(e.message);
  }
 }finally{logBusy=false;}
}
document.addEventListener('input',e=>{
 if(['logQuery','logOutcome'].includes(e.target.id)){logPage=0;showLog();}
});

let editingPolicy=null, policyBusy=false;
function policyView(){
 const s=editingPolicy;
 return '<div class="titlebar"><h1>Network policy · '+esc(s.name)+'</h1>'+button('rules','Cancel')+'</div>'+
 '<section class="surface"><h2>'+esc(s.kind.toUpperCase())+' · '+esc(s.host)+'</h2>'+
 '<p>Changes apply to new connections without restarting the listener. Existing streams stay open. Deny rules take priority. Shared IP addresses can affect several users.</p>'+
 '<div class="customForm">'+
 '<label>Allowed IPv4 networks<input id="policyAllow" value="'+esc(s.allow)+'"></label>'+
 '<label>Denied IPv4 networks<input id="policyDeny" value="'+esc(s.deny)+'"></label>'+
 '<label>Per IP per minute<input id="policyRate" type="number" min="1" max="5000" value="'+s.rate+'"></label>'+
 (s.kind==='https'?'<label>HTTP methods<input id="policyMethods" value="'+esc(s.methods)+'"></label>':'')+'</div>'+
 '<p>Separate addresses or networks with commas. TCP and DNS allow only private ranges.'+(s.kind==='https'?' Separate methods with spaces and include GET. WAF inspection stays enabled.':'')+'</p>'+
 '<p role="status" id="policyStatus"></p>'+button('applyPolicy','Apply policy','primary')+'</section>';
}
async function applyPolicy(){
 if(policyBusy||page!=='policy')return;
 const s=editingPolicy;
 const changes={name:s.name,expected:s.version,allow:$('policyAllow').value.trim(),deny:$('policyDeny').value.trim(),
  rate:Number($('policyRate').value),methods:$('policyMethods')?.value.trim().toUpperCase()??s.methods};
 if(!confirm('Apply the new access policy to '+s.name+' immediately?'))return;
 policyBusy=true;
 try{
  const result=await customerRequest('live/policy',JSON.stringify(changes));
  if(result.error)throw Error(result.error);
  data.protection=result;
  if(page==='policy'&&editingPolicy===s)visit('rules');
  toast('Policy saved for '+s.name);
 }catch(e){
  if(page==='policy'&&editingPolicy===s)$('policyStatus').textContent=e.message;
 }finally{policyBusy=false;}
}

async function showHistory(){
 $('gatewayView').innerHTML='<div class="titlebar"><h1>Admin history</h1>'+button('history','Refresh')+'</div><section class="surface"><p>Last 500 recorded actions on this gateway. A selected build takes effect when the gateway starts.</p><div id="changeList">Loading…</div></section>';
 const container=$('changeList');
 try{
  const {changes,warning}=await customerRequest('history','{}');
  if(!container.isConnected)return;
  const entries=changes.map(e=>'<div class="logLine"><time>'+esc(new Date(e.stamp*1000).toLocaleString())+'</time><b>'+esc(e.actor)+'</b><span>'+esc(e.operation)+'</span><code title="'+esc(e.subject)+'">'+esc(e.subject.length===40?e.subject.slice(0,12):e.subject)+'</code><span class="'+(e.outcome==='failed'?'coral':'muted')+'">'+esc(e.outcome)+'</span></div>').join('');
  container.innerHTML=(warning?'<p class="warning">'+esc(warning)+'</p>':'')+(entries||'<p>No changes recorded.</p>');
 }catch{container.textContent='Could not load admin history. Refresh to try again.';}
}

let restrictionReview=null, restrictionBusy=false;
function restrictionView(){
 const s=editingPolicy, r=s.restriction;
 if(r)return '<section class="surface"><h2>Temporary restriction</h2><p>Until '+esc(new Date(r.expires*1000).toLocaleString())+' · Unix '+r.expires+'</p><p>Networks · '+esc(r.networks||'None')+'</p><p>Countries · '+esc(r.countries||'None')+'</p>'+button('restriction:rollback','Roll back restriction')+'<p id="restrictionStatus" role="status"></p></section>';
 return '<section class="surface"><h2>Temporary restriction</h2><p>Block new clients matching either list on this service only. Use your own reviewed reputation list. Country codes use the local Admin security mappings. Unmapped addresses do not match. If all mappings disappear while a country rule is active, the gateway refuses new clients until rollback or expiry. No changes are sent to external firewalls.</p>'+
 '<div class="customForm"><label>Reputation IPv4 addresses or networks<input id="repNetworks" maxlength="8192" placeholder="Comma-separated addresses or CIDRs"></label>'+
 '<label>Countries to block<input id="repCountries" maxlength="8192" placeholder="Two-letter codes"></label>'+
 '<label>Minutes from preview<input id="repMinutes" type="number" min="1" max="60" value="15"></label></div>'+
 button('restriction:preview','Preview impact')+'<div id="restrictionStatus" role="status"></div></section>';
}
async function restrictionAction(action){
 if(page!=='policy'||restrictionBusy)return;
 const s=editingPolicy, status=$('restrictionStatus');
 const payload={name:s.name,expected:s.version};
 if(action==='preview'){
  restrictionReview=null;
  Object.assign(payload,{networks:$('repNetworks').value.trim(),countries:$('repCountries').value.trim(),minutes:Number($('repMinutes').value)});
 }else if(action!=='rollback'){
  if(!restrictionReview)return;
  payload.ticket=restrictionReview.ticket;
 }
 restrictionBusy=true;
 status.textContent='Checking restriction…';
 try{
  const result=await customerRequest('live/'+action+'-restriction',JSON.stringify(payload));
  if(result.error)throw Error(result.error);
  if(!status.isConnected)return;
  if(action==='preview'){
   restrictionReview=result;
   const r=result.restriction;
   status.innerHTML='<p>'+result.matches+' of '+result.observed+' distinct recent clients match. This sample cannot predict all affected users.</p>'+
    '<p>Block networks · '+esc(r.networks||'None')+'<br>Block countries · '+esc(r.countries||'None')+'<br>Ends · '+esc(new Date(r.expires*1000).toLocaleString())+'</p>'+
    '<p>Approve within three minutes. Shared IPs may affect multiple users.</p>'+button('restriction:reject','Reject')+button('restriction:approve','Approve restriction','primary');
   return;
  }
  restrictionReview=null;
  data.protection=result;editingPolicy=result.services.find(x=>x.name===s.name);
  render();toast(action==='approve'?'Temporary restriction active':action==='reject'?'Preview rejected':'Restriction rolled back');
 }catch(e){status.textContent=e.message;}
 finally{restrictionBusy=false;}
}
document.addEventListener('input',event=>{
 if(event.target.id?.startsWith('rep')&&restrictionReview){
  restrictionReview=null;$('restrictionStatus').textContent='Preview the new values before approval.';
 }
});

let checkedService=null, appReport=null;
function applicationView(){
 const s=checkedService;
 return '<div class="titlebar"><h1>'+esc(s.name)+' · '+(s.kind==='https'?'Exchange':'RD Gateway')+'</h1>'+button('service','Back to services')+'</div>'+
 '<section class="surface"><h2>Origin checks</h2><p>'+(s.kind==='https'?
 'Use only with an Exchange origin. Send three direct GET requests to the OWA, Autodiscover and ActiveSync health pages. A 200 response does not verify a mailbox.':
 'Open a TCP connection to the configured origin and check for a paired UDP listener. Test client sign-in and reconnection separately.')+
 ' Record the actual server and client versions. No credentials are sent.</p><div class="customForm">'+
 '<label>Server build<input id="serverBuild" inputmode="decimal" placeholder="Numeric version"></label>'+
 '<label>Client version<input id="clientBuild" inputmode="decimal" placeholder="Numeric version"></label></div>'+
 button('runChecks','Run origin checks','primary')+'<div id="checkReport" role="status"></div></section>'+
 '<section class="surface"><h2>Observe client traffic</h2><p>Enter the versions above and start before connecting a test client. Counts cover all clients on this listener for up to two hours. Use an isolated service. Results stay in memory until replaced or the gateway restarts.</p>'+
 '<div id="observation" role="status">Reading listener…</div></section>';
}
async function runApplicationChecks(){
 const s=checkedService, area=$('checkReport');
 if(!s||!area||area.dataset.busy)return;
 area.dataset.busy='1';area.textContent='Checking…';appReport=null;
 try{
  const report=await customerRequest('live/application-check',JSON.stringify({name:s.name,expected:s.version,
   product:s.kind==='https'?'exchange':'rd',build:$('serverBuild').value.trim(),client:$('clientBuild').value.trim()}));
  if(!area.isConnected)return;
  if(report.error)throw Error(report.error);
  appReport={...report,gateway:data.software?.current||'source'};
  area.innerHTML='<h3>Server '+esc(report.server_build)+' · client '+esc(report.client_version)+'</h3>'+
   (report.checks?report.checks.map(c=>'<div class="gatewayRow">'+esc(c.component)+'<b class="'+(c.accessible?'teal':'amber')+'">'+(c.http?'HTTP '+c.http:'No response')+' · '+c.milliseconds+' ms</b></div>').join(''):
   '<p>TCP origin reachable. UDP companion '+(report.udp_companion_listening?'listening':'not listening')+'. Desktop contents are outside inspection scope.</p>')+
   '<p>Still unverified · '+esc(report.unverified.join(', '))+'</p>'+button('exportChecks','Export results');
 }catch(e){area.textContent=e.message;}
 finally{delete area.dataset.busy;}
}

let clientReport=null;
function observationView(o){
 const refresh=button('observe:read','Refresh counts');
 if(!o)return '<p>No client observation recorded.</p>'+button('observe:start','Start observation','primary')+refresh;
 const live=o.state==='observing';
 const row=(label,value)=>'<div class="gatewayRow"><span>'+esc(label)+'</span><b>'+esc(String(value))+'</b></div>';
 let html='<h3>'+esc(o.state)+' · '+o.elapsed_seconds+' seconds</h3><p>Server '+esc(o.server_build)+' · client '+esc(o.client_version)+' · versions entered by operator</p>';
 if(o.workflows){
  const labels={owa:'OWA pages',sign_in:'OWA sign-in',sign_out:'OWA sign-out',autodiscover:'Autodiscover',sync_options:'ActiveSync OPTIONS',sync_post:'ActiveSync POST'};
  for(const [key,label] of Object.entries(labels)){
   const c=o.workflows[key];
   html+=row(label,c.success+' OK · '+c.redirect+' redirects · '+c.challenge+' HTTP 401 · '+c.denied+' denied locally · '+c.other+' other');
  }
  html+='<p>Confirm sign-in, message readback, sign-out, returned settings and both sync stages on the client. A successful HTTP response alone cannot confirm these steps.</p>';
 }else{
  const t=o.transport;
  html+=row('New TCP connections',t.opened)+row('Still open at last count',t.active)+row('Traffic in both directions',t.bidirectional)+
   row('Longest TCP connection',t.longest_seconds+' seconds')+row('Closed TCP connections',t.closed)+row('Idle timeouts',t.idle_timeouts)+
   row('Paired UDP datagrams',t.udp_sent+' to origin · '+t.udp_received+' to client')+
   '<p>Confirm sign-in, reconnection and negotiated UDP on the native client. A new TCP connection may belong to another user. Desktop contents are outside inspection scope.</p>';
 }
 return html+'<div class="actions">'+refresh+(live?button('observe:stop','Stop observation'):button('observe:start','Replace with new observation'))+
  button('exportObservation','Export counts')+'</div>';
}
async function observeClients(action){
 const area=$('observation'), s=checkedService;
 if(!s||!area||area.dataset.busy)return;
 area.dataset.busy='1';
 const request={name:s.name,expected:s.version,action};
 if(action!=='read')request.previous=clientReport?.observation?.run||null;
 if(action==='start'){
  request.build=$('serverBuild').value.trim();
  request.client=$('clientBuild').value.trim();
 }
 area.textContent='Reading listener…';
 try{
  const result=await customerRequest('live/application-observe',JSON.stringify(request));
  if(!area.isConnected)return;
  if(result.error)throw Error(result.error);
  clientReport={...result,gateway:data.software?.current||'source'};
  area.innerHTML=observationView(result.observation);
 }catch(e){
  area.innerHTML='<p>'+esc(e.message)+'</p>'+button('observe:read','Refresh counts');
 }finally{delete area.dataset.busy;}
}
