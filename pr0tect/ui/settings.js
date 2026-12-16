let settingsTab='users',settingsData=null;
const settingsLinks=[['users','Users & sessions'],['tls','TLS certificates'],['custom','Custom rules'],['catalog','Signatures'],['rulesets','Ruleset management'],['ai','AI traffic reports'],['alerts','Alerting']];
function signatureStats(){
 const s=data.signatures;
 if(!s)return '';
 const cards=[
  ['RCE signatures',s.rce,'rce','Tagged attack-rce'],
  ['CVE references',s.cves,'cve',s.linked+' rules name these CVEs'],
  ['Code injection',s.injection,'injection','PHP and Node.js'],
  ['SQL injection',s.categories.sqli||0,'sqli','Tagged attack-sqli'],
  ['Cross-site scripting',s.categories.xss||0,'xss','Tagged attack-xss'],
  ['New signatures',s.new,'new','CRS additions · 7 days'],['Created signatures',s.created,'custom',s.enabled+' enabled now · creations over 7 days'],['Custom blocks',s.hits,'custom','Since gateway startup']];
 return '<section class="panel"><div class="panelTitle"><h2>Signature coverage</h2>'+button('prefs:catalog','Browse all '+s.total,'link')+'</div><div class="totals sigTotals">'+cards.map(([name,n,target,hint])=>'<div><button data-action="prefs:'+target+'">'+name+'<strong>'+n+'</strong><small>'+hint+'</small></button></div>').join('')+'</div><p>'+(!data.protection.waf?'Inspection unavailable. ':!data.protection.services.some(x=>x.running&&x.kind==='https')?'No HTTPS listener running. ':'')+'Installed counts include higher paranoia levels. Actual coverage depends on the active policy.</p></section>';
}
function settingsShell(){
 const current=['new','rce','cve','injection','sqli','xss'].includes(settingsTab)?'catalog':settingsTab;
 return '<div class="titlebar"><h1>Settings</h1>'+button('prefs:'+settingsTab,'Reload')+'</div><div class="actions prefNav">'+settingsLinks.map(([id,label])=>button('prefs:'+id,label,id===current?'primary':'ghost')).join('')+'</div><div id="prefBody" class="stack" aria-live="polite">Loading…</div><section class="surface"><h2>Gateway administration</h2><div class="actions">'+button('security','Admin access & MFA')+button('service','Service policies')+button('firewall','Firewall & setup')+button('software','Software updates')+button('history','Audit history')+'</div></section>';
}
function teamView(s){
 const link=s.link?'<label>Private link · shown once · expires in 15 minutes<input readonly id="inviteLink" value="'+esc(location.origin+s.link)+'"></label>':'';
 return '<section class="surface"><h2>Administrators</h2><p>Each administrator has full gateway access and must set up a password and authenticator. Share invitations privately.</p>'+
 s.users.map(u=>'<div class="gatewayRow"><span>'+esc(u.name)+(u.name===s.operator?' · You':'')+'<br><small>'+(u.enabled?'Active':'Disabled')+' · '+u.sessions+' sessions</small></span><div class="actions">'+(u.name===s.operator?button('security','Session settings'):(u.sessions?button('account:revoke:'+u.name,'Sign out'):'')+button('account:'+(u.enabled?'disable':'enable')+':'+u.name,u.enabled?'Disable':'Enable'))+'</div></div>').join('')+
 '</section><section class="surface"><h2>Invite administrator</h2><div class="customForm"><label>Username<input id="inviteName" maxlength="63" autocomplete="off" placeholder="alex"></label>'+button('account:invite','Create invitation','primary')+'</div>'+link+
 s.invites.map(i=>'<div class="gatewayRow"><span>'+esc(i.name)+' · expires '+new Date(i.expires*1000).toLocaleTimeString()+'</span>'+button('account:cancel:'+i.name,'Cancel invitation')+'</div>').join('')+'</section>';
}
function tlsView(){
 return '<section class="surface"><h2>Front-end TLS</h2><p>HTTPS decrypts client traffic for HTTP inspection and encrypts it again to the verified origin. An immediate TLS relay terminates both connections without HTTP inspection. TCP pass-through preserves end-to-end encryption when the endpoints use TLS.</p>'+button('protect:new','Add listener','primary')+'</section>'+
 data.protection.services.map(s=>{
 if(!s.fingerprint)return '<section class="surface"><h2>'+esc(s.name)+'</h2><p>'+esc(s.kind.toUpperCase())+' · No listener certificate or HTTP inspection</p></section>';
 return '<section class="surface"><h2>'+esc(s.host)+' · '+s.port+'</h2><p>'+esc(s.name)+' · '+(s.running?'Listening':'Stopped')+' · '+(s.kind==='https'?'HTTPS inspection':'TLS relay')+'</p><p>Issuer '+esc(s.issuer)+' · expires '+esc(s.expires)+(s.self_issued?' · Self-issued':'')+'<br>SHA-256 <code>'+esc(s.fingerprint)+'</code></p><p>Verified origin name '+esc(s.identity)+' · '+(s.origin_ca?'Custom CA':'System trust')+' · TLS 1.2 minimum</p><p>'+esc(s.renewal||'Manual')+' · Certbot name pr0tect-'+esc(s.name)+'</p><div class="actions">'+button('protect:certificate:'+s.name,'Download leaf certificate')+button('protect:probe:'+s.name,'Test origin')+'</div>'+
 '<details><summary>Replace front-end certificate</summary><p>New connections switch immediately. Use a trusted management connection. For Certbot renew the managed bundle instead.</p><div class="customForm"><label>Full chain · PEM<input type="file" id="chain-'+s.name+'"></label><label>Unencrypted key · PEM<input type="file" id="key-'+s.name+'"></label></div>'+button('rotate:'+s.name,'Validate & replace')+'</details></section>';
 }).join('');
}
function preferenceView(s){
 if(settingsTab==='rulesets')return rulesetView(s);
 if(settingsTab==='users')return teamView(s);
 if(settingsTab==='tls')return tlsView();
 if(settingsTab==='custom'){
  const services=data.protection.services.filter(x=>x.kind==='https');
  return '<section class="surface"><h2>Create a blocking signature</h2><p>Match the exact decoded path before the WAF. Query strings are ignored. Rules start disabled. Enabling a rule takes effect immediately.</p>'+
   (services.length?'<div class="customForm"><label>Name<input id="ruleName" maxlength="64"></label><label>HTTPS listener<select id="ruleService">'+services.map(x=>'<option>'+esc(x.name)+'</option>').join('')+'</select></label><label>Method<select id="ruleMethod">'+['ANY','GET','HEAD','POST','OPTIONS','PUT','PATCH','DELETE'].map(m=>'<option>'+m+'</option>').join('')+'</select></label><label>Path<input id="rulePath" maxlength="256" placeholder="/private"></label></div>'+button('prefSave:create','Create disabled rule','primary'):button('protect:new','Add an HTTPS listener'))+
   '</section><section class="surface"><h2>Custom signatures</h2><label>Show<select id="patchState"><option value="">All</option><option value="true">Enabled</option><option value="false">Disabled</option></select></label>'+(s.rules.map(r=>'<div data-enabled="'+r.enabled+'" class="gatewayRow patchRow"><span>'+esc(r.name)+' · '+(r.enabled?'Enabled':'Disabled')+'<br>'+esc(r.service)+' · '+r.method+' <code>'+esc(r.path)+'</code><br><small>'+new Date(r.created*1000).toLocaleString()+' · '+r.hits+' blocks since startup · '+esc(r.id)+'</small></span><div class="actions">'+button('prefSave:toggle:'+r.id,r.enabled?'Disable':'Enable')+(r.enabled?'':button('prefSave:delete:'+r.id,'Delete'))+'</div></div>').join('')||'<p>No custom signatures yet.</p>')+'</section>';
 }
 if(['catalog','new','rce','cve','injection','sqli','xss'].includes(settingsTab)){
  const match={
   new:r=>r.added*1000>=Date.now()-604800000,
   cve:r=>r.cves.length>0,
   injection:r=>r.tags.some(t=>['injection-php','injection-nodejs'].includes(t)),
   catalog:()=>true
  };
  const rows=s.signatures.filter(match[settingsTab]|| (r=>r.tags.includes(settingsTab)));
  const choices=(id,label,items)=>'<label>'+label+'<select id="'+id+'"><option value="">All</option>'+[...new Set(items)].sort().map(t=>'<option>'+esc(t)+'</option>').join('')+'</select></label>';
  const filters=[['catalog','All'],['rce','RCE'],['cve','CVE references'],['injection','PHP / Node.js'],['sqli','SQLi'],['xss','XSS'],['new','Added in 7 days']];
  return '<section class="surface"><h2>CRS rule IDs · <span id="sigCount" aria-live="polite">'+rows.length+'</span></h2>'+
   '<p>Includes setup, control and response IDs. Loaded means the worker accepted the file. The engine does not expose effective per-rule enablement. Matches count logged IDs in the last 1,000 listener events since startup, up to 30 days. Setup and response entries are included in the inventory. One rule can match many vulnerabilities. Only CVEs named in rule metadata appear here. Categories can overlap. PL means paranoia level. Higher levels may be inactive.</p>'+
   '<div class="actions">'+filters.map(([id,label])=>button('prefs:'+id,label,id===settingsTab?'primary':'')).join('')+'</div>'+
   '<p>'+button('prefs:custom','Custom virtual patches')+' '+button('prefs:rulesets','Ruleset management')+'</p>'+
   '<div class="customForm">'+choices('sigCategory','Category',rows.flatMap(r=>[...r.tags,...r.categories]))+
   choices('sigSeverity','Severity',rows.map(r=>r.severity))+choices('sigPL','Paranoia level',rows.map(r=>r.level))+
   choices('sigState','File or policy',['Loaded','Not loaded','Removed by ID','Scoped exclusion','Target exclusions'])+
   '<label>Search by ID, CVE, category or description<input type="search" id="filterSignatures"></label></div>'+
   '<p id="sigEmpty" '+(rows.length?'hidden':'')+'>No matching signatures.</p>'+
   rows.map(r=>`<div class="gatewayRow sigRow" data-id="${r.id}"><span>${esc(r.id+' · '+r.label)}<br>
   <small>${esc([r.severity,...r.tags,...r.categories,...r.cves,r.source,r.version||s.manifest.package].join(' · '))}</small>
   <details><summary>Rule details</summary>${esc([r.directive,'Chain links '+r.chain,'Last observed '+when(r.last),'Assigned listeners '+(r.services.join(', ')||'none'),'Scoped exceptions '+(r.excluded.join(', ')||'none'),...r.refs,...r.exclusions].join(' · '))}</details></span>
   <b>PL ${esc(r.level)} · ${r.removed?'Removed by ID':r.loaded?'Loaded':'Not loaded'}<br>${fmt(r.matches)} matches</b></div>`).join('')+'</section>';
 }
 const ai=settingsTab==='ai',saved=ai?s.has_key:s.has_hook;
 return '<section class="surface"><h2>'+ (ai?'OpenAI traffic reports</h2>'+button('intel:ai','Set up AI rule suggestions')+'<h2>Traffic analysis':'Webhook alerts')+'</h2><p>'+(ai?'Analyze the last 24 hourly buckets on demand. Only aggregate forwarded, blocked, WAF and error counts are sent to OpenAI. Advice cannot change policy. Usage may incur API charges.':'Send a JSON event and aggregate count to a public HTTPS endpoint when blocked traffic reaches the threshold in a rolling minute. Last automatic delivery · '+esc(s.delivery))+'</p>'+
 '<div class="customForm"><label>Status<select id="prefEnabled"><option value="off">Off</option><option value="on" '+(s[settingsTab]?'selected':'')+'>On</option></select></label><label>'+(ai?'API key':'HTTPS webhook URL')+'<input type="password" autocomplete="new-password" id="prefSecret" placeholder="'+(saved?'Saved · leave blank to retain':'Not configured')+'"></label>'+
 (ai?'<label>Model<input id="aiModel" value="'+esc(s.model)+'"></label>':'<label>Blocked requests per minute<input type="number" min="1" max="1000" value="'+s.threshold+'" id="alertThreshold"></label><label>Cooldown in minutes<input type="number" min="1" max="1440" value="'+s.cooldown+'" id="alertCooldown"></label>')+
 '</div><p><label><input type="checkbox" id="prefClear"> Remove stored credential when saving with status off</label></p><div class="actions">'+button('prefSave:'+settingsTab,'Save settings','primary')+(ai?button('prefSave:ai-check','Test AI API')+button('intel:ai','Rule suggestions, usage & scheduling'):'')+button('prefSave:'+(ai?'analyze':'test'),ai?'Analyze traffic now':'Send test event')+'</div>'+(ai?'<p>Traffic analysis · <span id="aiHealth">'+esc(s.ai_health)+'</span>. Rule suggestions have separate credentials and usage accounting.</p>':'')+'<p>Test actions use the saved configuration. Credentials are stored on this VM in a service-only file.</p><div id="prefMessage" role="status"></div></section>';
}
document.addEventListener('input',e=>{
 if(e.target.id==='patchState')document.querySelectorAll('.patchRow').forEach(row=>row.hidden=!!e.target.value&&row.dataset.enabled!==e.target.value);
 if(['filterSignatures','sigCategory','sigSeverity','sigPL','sigState'].includes(e.target.id)){
  const term=document.querySelector('#filterSignatures').value.trim().toLowerCase();
  const tag=document.querySelector('#sigCategory').value;
  const index=new Map(settingsData.signatures.map(r=>[r.id,r]));
  const level=$('sigPL').value,severity=$('sigSeverity').value,state=$('sigState').value;
  let count=0;
  document.querySelectorAll('.sigRow').forEach(r=>{
   const item=index.get(r.dataset.id);
   const flags=[item.loaded?'Loaded':'Not loaded',item.removed?'Removed by ID':'',item.excluded.length?'Scoped exclusion':'',item.exclusions.length?'Target exclusions':''];
   r.hidden=!!((tag&&![...item.tags,...item.categories].includes(tag))||(level&&item.level!==level)||(severity&&item.severity!==severity)||(state&&!flags.includes(state)))||!r.textContent.toLowerCase().includes(term);
   if(!r.hidden)count++;
  });
  document.querySelector('#sigCount').textContent=count;
  document.querySelector('#sigEmpty').hidden=count>0;
 }
});
async function preferenceAction(cmd,key,name){
 const area=$('prefBody');
 if(!area||area.dataset.busy)return;
 area.dataset.busy='1';
 try{
  let route='settings/'+key,body={};
  if(cmd==='load'){
   if(['tls','custom','rulesets'].includes(settingsTab)){
    const response=await fetch('/api/state',{cache:'no-store'});
    if(!response.ok)throw Error('Cannot read gateway state.');
    const state=await response.json();
    data.protection=state.protection;
    data.signatures=state.signatures;
   }
   route='settings/'+(settingsTab==='users'?'users':'read');
  }else if(cmd==='account'){
   body.name=name||$('inviteName').value.trim();
   if(name&&!confirm(key+' · '+name+'?'))return;
  }else if(cmd==='rotate'){
   const s=data.protection.services.find(x=>x.name===key);
   const cert=$('chain-'+key).files[0],privateFile=$('key-'+key).files[0];
   if(!cert||!privateFile||Math.max(cert.size,privateFile.size)>32768)throw Error('Select two PEM files, up to 32 KiB each.');
   if(!confirm('Replace the front-end certificate for '+s.host+'?'))return;
   route='live/replace-certificate';
   body={name:key,expected:s.version,fingerprint:s.fingerprint,cert:await cert.text(),key:await privateFile.text()};
  }else{
   body.revision=settingsData.revision;
   if(key==='ai'||key==='alerts'){
    Object.assign(body,{enabled:$('prefEnabled').value==='on',clear:$('prefClear').checked,secret:$('prefSecret').value.trim()});
    if(key==='ai')body.model=$('aiModel').value.trim();
    else Object.assign(body,{threshold:Number($('alertThreshold').value),cooldown:Number($('alertCooldown').value)});
   }else if(key==='create'){
    Object.assign(body,{name:$('ruleName').value.trim(),method:$('ruleMethod').value,service:$('ruleService').value,path:$('rulePath').value.trim()});
   }else if(name){
    if(!confirm('Apply this rule change immediately?'))return;
    body.id=name;
   }
  }
  if(!area.isConnected)return;
  if($('prefMessage'))$('prefMessage').textContent='Working…';
  const result=await customerRequest(route,JSON.stringify(body));
  if(!area.isConnected)return;
  if($('aiHealth')&&result.ai_health)$('aiHealth').textContent=result.ai_health;
  if($('aiHealth')&&result.error&&['analyze','ai-check'].includes(key))$('aiHealth').textContent='Check failed';
  if(result.error)throw Error(result.error);
  if(result.message){$('prefMessage').textContent=result.message;return;}
  if(cmd==='rotate')data.protection=result;
  else settingsData=result;
  area.innerHTML=preferenceView(settingsData);
  if(settingsTab==='rulesets')loadPolicy();
  if(cmd!=='load')toast('Changes saved.');
 }catch(e){
  if(!area.isConnected)return;
  if(cmd==='load')area.textContent=e.message;
  else if($('prefMessage'))$('prefMessage').textContent=e.message;
  else toast(e.message);
 }finally{delete area.dataset.busy;}
}
