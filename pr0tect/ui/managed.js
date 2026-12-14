const $=id=>document.getElementById(id);
const data=JSON.parse($('initial').textContent), live=true;
const esc=value=>String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const button=(action,label,cls='ghost')=>'<button class="'+cls+'" data-action="'+action+'">'+esc(label)+'</button>';
let page='service',toastTimer;
$('gatewayBuild').textContent='Live gateway · '+(data.software?.current.slice(0,10)||'source');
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
function firewall(){
 const bind=esc(data.protection.bind);
 return '<div class="titlebar"><h1>Firewall &amp; setup</h1>'+button('protect:new','+ Add service','primary')+'</div>'+
 '<section class="surface"><h2>1. Keep administration private</h2><p>Place this gateway on a separate DMZ network. Allow TCP 8787 to '+bind+' only from your admin VLAN or VPN. Never forward 8787 from the internet.</p></section>'+
 '<section class="surface"><h2>2. Forward only the service port</h2><p>Start with one trusted test source. Use destination NAT and preserve the client IP. Allow the VM to reach each origin only on its configured port.</p>'+
 (data.protection.services.map(s=>'<h3>'+esc(s.name)+' · '+(s.running?'Listening':'Stopped')+'</h3><p>Client DNS '+esc(s.host)+' → firewall public IP → '+bind+':'+s.port+' → '+esc(s.address)+':'+s.upstream+(s.kind==='dns'?' over UDP':' over TCP')+'</p>').join('')||
 '<p>Add a service to see its actual firewall mapping here.</p>')+
 '<p>Each listener needs a distinct port. Two sites sharing public TCP 443 need separate public addresses or a compatible upstream router.</p></section>'+
 '<section class="surface"><h2>3. Verify the client path</h2><p>Use the real hostname from an allowed test client. Check the certificate and response. Refresh Services and confirm the forwarded count increased. Confirm a denied test cannot reach the origin. Remove direct origin access, including IPv6 bypasses.</p>'+
 '<p>Keep a rollback plan. No firewall, DNS or NAT settings are changed by this app.</p>'+
 '<a href="https://github.com/agit8or1/pr0tect/blob/codex/live-service-wizard/docs/OPERATIONS.md" target="_blank" rel="noopener noreferrer">Open the installation and operations guide</a></section>';
}
function render(){
 for(const link of document.querySelectorAll('nav button'))link.setAttribute('aria-current',link.dataset.action===(page==='liveWizard'?'service':page)?'page':'false');
 $('gatewayView').innerHTML=page==='service'?totals()+liveServices():page==='liveWizard'?liveWizard():
  page==='security'?securityPage():page==='software'?softwarePage():firewall();
}
function visit(name){page=name;render();window.scrollTo(0,0);}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-action]');
 if(!el)return;
 const [cmd,key,name]=el.dataset.action.split(':');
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
 const pass=['tcp','dns'].includes(kind);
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
 const dns=event.target.value==='dns';
 if(dns||$('lr-upstream').value==='53')$('lr-upstream').value=dns?'53':'443';
 protocolFields();
}});
document.addEventListener('click',event=>{if(event.target.closest('[data-action^="protect:"]'))protocolFields();});
