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
 '<label>Outcome<select id="logOutcome"><option value="">All outcomes</option><option value="blocked">Blocked</option><option value="waf">WAF blocks</option><option value="errors">Errors</option><option value="forwarded">Forwarded</option></select></label></div>'+
 '<p>Latest 1,000 listener decisions since startup. Client addresses reflect the connecting peer. Exports contain IP addresses.</p>'+
 '<div id="logRows" aria-live="polite">Loading…</div></section><section class="surface"><h2>Individual IP blocks</h2><div id="logBlocks"></div></section>';
}
function matching(){
 const term=$('logQuery').value.trim().toLowerCase(), outcome=$('logOutcome').value;
 return logData.events.filter(e=>(!outcome||(outcome==='waf'?e.reason==='WAF':e.result===outcome))&&
  [e.service,e.kind,e.client,e.reason,e.status||''].join(' ').toLowerCase().includes(term));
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
   '<strong class="'+({blocked:'coral',forwarded:'teal',errors:'amber'})[e.result]+'">'+esc(e.result)+(e.status?' · '+e.status:'')+'</strong><span>'+esc(e.reason)+'</span>'+action+'</div>';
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
