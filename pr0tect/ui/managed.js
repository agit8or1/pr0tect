const $=id=>document.getElementById(id);
const data=JSON.parse($('initial').textContent), live=true;
const esc=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const button=(action,label,cls='ghost')=>'<button class="'+cls+'" data-action="'+action+'">'+esc(label)+'</button>';
let page=location.pathname==='/customers'?'customers':'dashboard',toastTimer;
$('gatewayBuild').textContent='v'+(data.version||'dev');
$('gatewayRevision').textContent=data.software?.current?.slice(0,10)||'Source checkout';
$('gatewayBuild').parentElement.title=$('gatewayBuild').textContent+' · '+$('gatewayRevision').textContent;
const request=window.fetch.bind(window);
window.fetch=async(...args)=>{
 const response=await request(...args);
 if(response.status===401)window.location.replace('/');
 return response;
};
window.addEventListener('pageshow',e=>{if(e.persisted)window.location.reload();});
function toast(text){
 $('toast').textContent=text;$('toast').hidden=false;
 clearTimeout(toastTimer);toastTimer=setTimeout(()=>{$('toast').hidden=true;},6500);
}
function totals(){
 const rows=data.protection.services;
 const items=[['Listening',rows.filter(s=>s.running).length+' / '+rows.length],
  ...['forwarded','blocked','errors'].map(k=>[k[0].toUpperCase()+k.slice(1),rows.reduce((n,s)=>n+(s.counts[k]||0),0)])];
 return '<div class="totals">'+items.map(([k,v])=>'<div>'+k+'<strong>'+v+'</strong></div>').join('')+'</div>';
}
const icons = {
 cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
 grid:'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
 layers:'m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5',
 server:'M3 4h18v6H3zM3 14h18v6H3zM6 7h.1M9 7h.1M6 17h.1M9 17h.1',
 search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6',
 bell:'M18 9a6 6 0 0 0-12 0c0 7-3 6-3 8h18c0-2-3-1-3-8M10 20q2 3 4 0M12 2v1',
 sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5',
 moon:'M21 14A9 9 0 0 1 10 3a9.2 9.2 0 1 0 11 11Z',
 building:'M5 21V3h10v18m0-13h5v13M2 21h20M8 7h.5m3 0h.5M8 11h.5m3 0h.5M9 21v-5h2v5',
 menu:'M3 6h18M3 12h18M3 18h18',chevron:'m6 9 6 6 6-6',right:'m9 6 6 6-6 6',
 back:'M20 12H4m7-7-7 7 7 7',arrow:'M4 12h16m-7-7 7 7-7 7',close:'M6 6l12 12M6 18 18 6',
 expand:'M14 4h6v6M4 14v6h6M13 11l7-7M11 13l-7 7',
 clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2',
 play:'M6 4v16l14-8z',flow:'M2 12h4l3-8 5 16 3-8h5',
 check:'m5 12 4 4L19 6',ok:'M22 12A10 10 0 1 1 12 2a10 10 0 0 1 10 10M8 12l3 3 5-6',
 alert:'m12 3 10 17H2zM12 9v4m0 3v.1',ban:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M6 6l12 12',
 shield:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z',safe:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6ZM8 12l3 3 5-6',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
 clip:'M8 5H5v16h14V5h-3M9 3h6v4H9ZM8 12h8M8 16h6',
 info:'M22 12A10 10 0 1 1 12 2a10 10 0 0 1 10 10M12 11v5M12 7.5v.2',
 logs:'M4 5h16M4 10h16M4 15h16M4 20h10',
 download:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',
 globe:'M22 12A10 10 0 1 1 12 2a10 10 0 0 1 10 10M2 12h20M12 2q-9 10 0 20 9-10 0-20',
 upload:'M4 16v5h16v-5M12 16V3M7 8l5-5 5 5',code:'m8 7-5 5 5 5M16 7l5 5-5 5M14 4l-4 16',
 repeat:'M21 4v6h-6M3 20v-6h6M5 9a8 8 0 0 1 15-1M19 15a8 8 0 0 1-15 1',
};
const icon = name => `<i aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linejoin="round" stroke-linecap="round"><path d="${icons[name]}"/></svg></i>`;
document.querySelectorAll('[data-icon]').forEach(i=>i.outerHTML=icon(i.dataset.icon));
// Keep all tools searchable, but only show siblings of the current page.
const navGroups=[
 ['Monitor',['dashboard','Dashboard','grid'],['alerts','Alerts','bell'],['events','Traffic','logs']],
 ['Protection',['service','Services','server'],['routing','Routing','flow'],['rules','Rules','shield'],['intel:priorities','Coverage','globe'],['intel:overview','Threat feeds','download'],['intel:ai','AI & approvals','cpu']],
 ['Manage',['customers','Customers','grid'],['settings','Settings','lock'],['software','Updates','download']]
];
const workspaces={
 events:[['events','Traffic log'],['traffic','Summary']],
 service:[['service','Services'],['protect:new','Add service'],['prefs:tls','Certificates']],
 routing:[['routing','Routing map'],['firewall','Firewall setup']],
 rules:[['rules','WAF & policies'],['prefs:catalog','Signatures'],['prefs:rulesets','Rulesets'],['prefs:custom','Custom rules'],['intel:managed','Managed rules'],['intel:uploads','Uploads'],['intel:network','IP reputation']],
 'intel:priorities':[['intel:priorities','Coverage'],['intel:gaps','Service inventory'],['intel:categories','Attack categories'],['intel:kev','Known exploits']],
 'intel:overview':[['intel:overview','Overview'],['intel:database','CVE database'],['intel:library','Threat library'],['intel:review','Changes'],['intel:setup','Set up sync'],['intel:jobs','Schedules'],['intel:history','Update history']],
 'intel:ai':[['intel:ai','AI assistant'],['intel:builder','Build CVE check'],['intel:lab','Test rules'],['intel:queue','Approvals']],
 settings:[['prefs:users','Users & sessions'],['security','Admin security'],['prefs:ai','AI reports'],['prefs:alerts','Notifications'],['history','Audit history'],['sizing','VM sizing']]
};
function syncNavigation(id){
 const path=id==='customers'?'/customers':'/';
 if(location.pathname!==path)window.history.replaceState(null,'',path);
 document.title=id==='customers'?'Customers · pr0tect':'pr0tect · Gateway administration';
 const parent=Object.keys(workspaces).find(k=>workspaces[k].some(([action])=>action===id))
   ||({policy:'service',appCheck:'service'}[id])||id;
 for(const link of $('navigation').querySelectorAll('button')){
  const selected=link.dataset.action===parent;
  link.classList.toggle('active',selected);
  if(selected)link.setAttribute('aria-current',parent===id?'page':'location');
  else link.removeAttribute('aria-current');
 }
 const bar=$('workspaceLinks'),links=workspaces[parent]||[];
 bar.hidden=!links.length;
 bar.innerHTML=links.map(([action,label])=>
  `<button data-action="${action}"${id===action?' aria-current="page"':''}>${esc(label)}</button>`).join('');
}
$('navigation').innerHTML=navGroups.map(([title,...links])=>'<h3>'+title+'</h3>'+links.map(([id,label,sym])=>
 '<button class="navItem" data-action="'+id+'" title="'+label+'" aria-label="'+label+'">'+icon(sym)+'<span>'+esc(label)+'</span></button>').join('')).join('');

const planner=sizingWizard($('gatewayView'),data.machine);
function menu(open){
 $('sidebar').classList.toggle('open',open);
 $('shade').hidden=!open;
 $('toggle').setAttribute('aria-expanded',String(open));
}
function row(label,value,target='service',tone=''){
 return '<button class="gatewayRow" data-action="'+target+'"><span>'+esc(label)+'</span><b class="'+tone+'">'+esc(value)+'</b></button>';
}
function searchResults(){
 const value=$('query').value.toLowerCase().trim();
 const aliases={software:'software updates',alerts:'needs attention',service:'protected services',traffic:'traffic summary',history:'admin history',firewall:'firewall & setup','intel:ai':'OpenAI rule generator API models','protect:new':'wizard RD Gateway setup routing'};
 const pages=[];
 for(const [group,...items] of navGroups)for(const [id,label] of items){
  for(const [action,title] of workspaces[id]||[[id,label]]){
   const [kind,key]=action.split(':');
   const full=kind==='intel'?intelPages[key]:kind==='prefs'?settingsLinks.find(([k])=>k===key)?.[1]:null;
   if([title,full,label,group,aliases[action],kind==='intel'?'Threat intelligence':''].join(' ').toLowerCase().includes(value))
    pages.push(row(full||title,label===title?group:label,action));
  }
 }
 const services=data.protection.services.filter(s=>[s.name,s.host,s.kind,String(s.port)].some(v=>v.toLowerCase().includes(value)));
 $('results').innerHTML=services.map(s=>row(s.name,s.host+' · '+s.port,'find:'+s.name)).join('')+pages.join('')||'<p>No matches</p>';
}
function overview(){
 if(page==='dashboard'||page==='alerts')return operations();
 if(page==='routing')return routingPage();
 const p=data.protection, rows=p.services, listening=rows.filter(s=>s.running).length;
 const count=k=>rows.reduce((n,s)=>n+(s.counts[k]||0),0);
 const panel=(title,link,label,body)=>'<section class="panel"><div class="panelTitle"><h2>'+title+'</h2><button class="link" data-action="'+link+'">'+label+icon('arrow')+'</button></div>'+body+'</section>';
 const title=name=>'<div class="titlebar"><div class="headline"><h1>'+name+'</h1></div><div class="actions">'+button('refresh','Refresh')+button('protect:new','+ Add service','primary')+'</div></div>';
 const traffic=rows.map(s=>row(s.name+' · '+s.kind.toUpperCase(),(s.counts.forwarded||0)+' forwarded · '+(s.counts.blocked||0)+' blocked · '+(s.counts.errors||0)+' errors')).join('')||'<p>No listener traffic recorded.</p>';
 const counters=[['Listening',listening,'server','blue','service'],['Forwarded',count('forwarded'),'flow','teal','traffic'],['Blocked',count('blocked'),'ban','coral','traffic'],['WAF blocks',count('waf'),'shield','violet','rules'],['Errors',count('errors'),'alert','amber','alerts']];
 const metrics='<section class="metrics">'+counters.map(([label,value,sym,color,link])=>'<button class="metric '+color+'" data-action="'+link+'"><span class="metricLabel">'+icon(sym)+'<span>'+label+'</span></span><span class="metricValue"><b>'+value+'</b></span></button>').join('')+'</section>';
 const note='<small class="muted">Listener totals since start · WAF blocks are included in blocked traffic. Admin visits and origin tests are excluded.</small>';
 if(page==='traffic')return title('Traffic')+metrics+note+hourly()+panel('By service','service','Services',traffic);
 if(page==='certs')return title('Certificates')+panel('Listener certificates','service','Manage services',rows.filter(s=>s.fingerprint).map(s=>row(s.name+' · '+s.host,'Expires '+s.expires+' · '+(s.renewal||'Manual'))).join('')||'<p>No TLS certificates configured.</p>');
 if(page==='rules')return title('WAF & policies')+button('prefs:rulesets','Ruleset management & service policies')+signatureStats()+panel('HTTPS inspection','service','Manage services',
 '<p>'+(p.waf?'ModSecurity and OWASP CRS loaded.':'Inspection unavailable.')+' Only HTTPS listeners inspect HTTP content. Select a service to edit its live policy.</p>'+rows.map(s=>row(s.name+' · '+s.kind.toUpperCase(),(s.kind==='https'?s.methods+' · '+(s.counts.waf||0)+' WAF blocks':'No HTTP inspection')+' · '+s.rate+'/min per IP · '+(s.restriction?'Restricted · ':'')+'Edit','editPolicy:'+s.name)).join(''));
 return operations();
}
// Only deliberate input extends idle time. Background polling never does.
let nextActivity=0;
function recordActivity(event){
 const now=performance.now();
 if(!event.isTrusted||document.hidden||now<nextActivity)return;
 nextActivity=now+30000;
 customerRequest('security/activity','{}').catch(()=>{nextActivity=0;});
}
for(const name of ['keydown','pointerdown','wheel','touchmove','input']){
 document.addEventListener(name,recordActivity,{capture:true,passive:true});
}
async function refresh(){
 const before=page;
 try{
  const res=await fetch('/api/state',{cache:'no-store',signal:AbortSignal.timeout(6000)});
  if(!res.ok)throw Error();
  const state=await res.json();
  if(page!==before)return;
  data.intelligence=state.intelligence;data.ops=state.ops;data.protection=state.protection;data.signatures=state.signatures;
  $('freshness').textContent='Updated '+new Date().toLocaleTimeString();
  render();
 }catch{$('freshness').textContent='Offline · showing last snapshot';}
}
setInterval(()=>{if(!document.hidden&&['dashboard','traffic','alerts','certs','rules'].includes(page))refresh();},10000);
document.addEventListener('keydown',e=>{if(e.key==='Escape')menu(false);
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!['liveWizard','security','software','sizing','policy'].includes(page)){
  e.preventDefault();menu(false);visit('search');
 }});
function firewall(){
 const bind=esc(data.protection.bind);
 return '<div class="titlebar"><h1>Firewall &amp; setup</h1>'+button('protect:new','+ Add service','primary')+'</div>'+
 '<section class="surface"><h2>1. Keep administration private</h2><p>Place this gateway on a separate DMZ network. Allow TCP 8787 to '+bind+' only from your admin VLAN or VPN. Never forward 8787 from the internet.</p></section>'+
 '<section class="surface"><h2>2. Forward only the service port</h2><p>Start with one trusted test source. Use destination NAT and preserve the client IP. Allow the VM to reach each origin only on its configured port.</p>'+
 (data.protection.services.map(s=>'<h3>'+esc(s.name)+' · '+(s.running?'Listening':'Stopped')+'</h3><p>Client DNS '+esc(s.host)+' → firewall public IP → '+bind+':'+s.port+' → '+esc(s.address)+':'+s.upstream+(['dns','rdudp'].includes(s.kind)?' over UDP':' over TCP')+'</p>').join('')||
 '<p>Add a service to see its actual firewall mapping here.</p>')+
 '<p>HTTPS sites can share one TCP port using SNI and Host. Assign dedicated addresses or ports to private RD Gateway pairs.</p></section>'+
 '<section class="surface"><h2>3. Verify the client path</h2><p>Use the real hostname from an allowed test client. Check the certificate and response. Refresh Services and confirm the forwarded count increased. Confirm a denied test cannot reach the origin. Remove direct origin access, including IPv6 bypasses.</p>'+
 '<p>Keep a rollback plan. No firewall, DNS or NAT settings are changed by this app.</p>'+
 '<a href="https://github.com/agit8or1/pr0tect/blob/main/docs/OPERATIONS.md" target="_blank" rel="noopener noreferrer">Open the installation and operations guide</a></section>';
}
function render(){
 if(page==='intelligence')return openIntel(intelTab);
 $('gatewayView').classList.toggle('ops',page==='dashboard');
 syncNavigation(page==='settings'?'prefs:'+currentPreference():page==='liveWizard'?'protect:new':page);
 if(page==='customers')return mountCustomers($('gatewayView'),data.token);
 if(page==='settings'){$('gatewayView').innerHTML=settingsShell();preferenceAction('load');return;}
 if(page==='history'){showHistory();return;}
 if(page==='appCheck'){ $('gatewayView').innerHTML=applicationView();observeClients('read');return; }
 if(page==='policy'){ $('gatewayView').innerHTML=policyView()+restrictionView();return; }
 if(page==='events'){
  $('gatewayView').innerHTML=logView();logData=null;logAction('reload');return;
 }
 logData=null;
 if(page==='sizing')return planner.open();
 if(page==='search'){
  $('gatewayView').innerHTML='<h1>Search</h1><section class="surface customForm"><label>Service, hostname, port or page<input id="query" type="search" autocomplete="off"></label><div id="results"></div></section>';
  $('query').addEventListener('input',searchResults);
  $('query').focus();searchResults();return;
 }
 $('gatewayView').innerHTML=page==='service'?totals()+liveServices():page==='liveWizard'?liveWizard():
  page==='security'?securityPage():page==='software'?softwarePage():page==='firewall'?firewall():overview();
}
function visit(name){if(name!=='liveWizard'){reviewForm=null;liveReview=null;}if(page==='events')logData=null;page=name;render();window.scrollTo(0,0);}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-action]');
 if(!el)return;
 const [cmd,key,name]=el.dataset.action.split(':');
 if(cmd==='customers'){menu(false);return visit('customers');}
 if(cmd==='intel')return openIntel(key,name);
 if(cmd==='ti')return intelAction(key,name);
 if(cmd==='range'){horizon=+key;render();return;}
 if(cmd==='coverage')return coverageDetails(key);
 if(cmd==='reviews')return showReviews();
 if(cmd==='drill')return detailsFor(+key);
 if(cmd==='crs')return rulesetAction(key);
 if(cmd==='menu')return menu($('shade').hidden);
 menu(false);
 if(cmd==='settings'||cmd==='prefs'){settingsTab=key||'users';return visit('settings');}
 if(['prefSave','account','rotate'].includes(cmd))return preferenceAction(cmd,key,name);
 if(cmd==='certs'){settingsTab='tls';return visit('settings');}
 if(cmd==='net')return networkAction(key,name);
 if(cmd==='routing'){visit('routing');return refresh();}
 if(cmd==='useDraft'){if(livePending)return;protectAction('new');for(const [k,v] of Object.entries(draftRoute))if(v)$('lr-'+k).value=v;showAllFields=true;showGuide();return;}
 if(cmd==='dashboard'){visit('dashboard');return refresh();}
 if(cmd==='search')return visit('search');
 if(cmd==='find'){
  visit('service');
  const route=[...document.querySelectorAll('.realRoute h2')].find(el=>el.textContent===key);
  route?.scrollIntoView({block:'center'});
  return;
 }
 if(cmd==='editPolicy'){
  editingPolicy=data.protection.services.find(s=>s.name===key);
  if(editingPolicy)visit('policy');
  return;
 }
 if(cmd==='appCheck'){
  checkedService=data.protection.services.find(s=>s.name===key);
  if(checkedService){appReport=null;visit('appCheck');}
  return;
 }
 if(cmd==='observe')return observeClients(key);
 if(cmd==='exportObservation'&&clientReport)return downloadLocal('client-traffic','json',clientReport);
 if(cmd==='runChecks')return runApplicationChecks();
 if(cmd==='exportChecks'&&appReport)return downloadLocal('service-check','json',appReport);
 if(cmd==='restriction')return restrictionAction(key);
 if(cmd==='applyPolicy')return applyPolicy();
 if(cmd==='history')return visit('history');
 if(cmd==='events')return visit('events');
 if(cmd==='log')return logAction(key);
 if(cmd==='block'||cmd==='unblock')return logAction(cmd,key,name);
 if(cmd==='refresh')return refresh();
 if(['dashboard','alerts','traffic','rules','certs','sizing'].includes(cmd))visit(cmd);
 if(cmd==='protect')protectAction(key,name);
 if(cmd==='service')visit('service');
 if(cmd==='firewall')visit('firewall');
 if(cmd==='security')securityAction(key);
 if(cmd==='software')softwareAction(key);
 if(cmd==='theme'){
  const root=document.documentElement;
  root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';
 }
});
render();
function protocolFields(){
 const kind=$('lr-kind')?.value;
 if(!kind)return;
 const pass=['tcp','dns','rdudp'].includes(kind);
 $('guideTls').hidden=pass;
 $('poolGuide').hidden=pass;
 $('lr-dispatch').closest('label').hidden=kind!=='tcp';
 for(const key of ['prefix','exact'])$('lr-'+key).closest('label').hidden=kind!=='https';
 guidePreview();
 $('lr-web-tip').hidden=pass;
 $('lr-cert-tip').hidden=pass;
 $('lr-pass-tip').hidden=!pass;
 for(const name of ['identity','ca','cert','key'])$('lr-'+name).closest('label').hidden=pass;
 for(const name of ['path','methods']){
  const field=$('lr-'+name);
  if(field)field.closest('label').hidden=kind!=='https';
 }
}
document.addEventListener('change',event=>{if(event.target.id==='lr-kind'){
 const fixed={dns:'53',rdudp:'3391'};
 if(fixed[event.target.value]||['53','3391'].includes($('lr-upstream').value))$('lr-upstream').value=fixed[event.target.value]||'443';
 protocolFields();
}});
document.addEventListener('click',event=>{if(event.target.closest('[data-action^="protect:"]'))protocolFields();});
const servicePresets={
 web:['https',443,8443,'/','Use a valid health path on the application.'],
 exchange:['https',443,8443,'/owa/','Limited HTTP/1.1 inspection. An OWA health check does not verify mailbox login, Autodiscover, ActiveSync or attachments. Connection-bound authentication and streaming are unsupported. Test a disposable mailbox before routing users.'],
 rd:['tcp',443,8443,'/','Private clients only. Preserves end-to-end TLS. The probe checks TCP reachability only. RD Gateway login, desktop content and optional UDP are outside this check.'],
 rdudp:['rdudp',3391,3391,'/','Add the RD Gateway TCP service first. Use matching host and origin. The preview verifies the TCP pairing only. Check UDP separately.'],
 mail:['tcp',587,1587,'/','The mail client and origin negotiate STARTTLS. No message inspection.'],
 imap:['tcp',993,1993,'/','Preserves end-to-end TLS. No mailbox content inspection.'],
 ssh:['tcp',22,2222,'/','Verify the origin host key with your SSH client. Only source and connection controls apply.'],
 dns:['dns',53,1053,'/','Use a private resolver and a test name in a zone you control.']
};
document.addEventListener('change',event=>{
 if(event.target.id!=='lr-preset')return;
 const preset=servicePresets[event.target.value];
 if(!preset){$('presetHint').textContent='';return;}
 const [kind,port,listen,path,hint]=preset;
 $('lr-kind').value=kind;$('lr-port').value=listen;$('lr-upstream').value=port;$('lr-path').value=path;
 $('lr-methods').value=event.target.value==='exchange'?'GET HEAD POST OPTIONS':'GET HEAD POST';
 $('presetHint').textContent=hint;
 protocolFields();
});
for(const [id,[label,kind,port,path]] of Object.entries(extraPresets)){
 servicePresets[id]=[kind,port,port<1024?8000+port:port,path||'/',kind==='https'?'Bounded HTTP/1.1 WAF. Verify application compatibility and response policy before deployment.':kind==='tcp'?'Private network and rate restrictions only. No payload inspection.':'TLS termination and upstream verification. No WAF.'];
}
