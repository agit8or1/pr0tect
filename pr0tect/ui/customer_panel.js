function mountCustomers(root,token,menu=null){
 root.innerHTML=`<div class="clientPanel">
 <div class="titlebar"><h1>Customers</h1><button type="button" class="ghost" id="refresh">Refresh</button></div>
 <p class="clientHelp">A customer groups services, administrators and security policies for one organization. ${menu?'Only customers assigned to your account appear here.':'If you manage one organization, use the default customer.'}</p>
 <output role="status">Loading customers…</output><div class="clientBody"></div></div>`;
 const panel=root.querySelector('.clientPanel');
 const $=s=>panel.querySelector(s),e=v=>String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
let state,scope='',busy=false;
const titles={max_body:'HTTP body bytes',rate:'Per IP per minute',connections:'Connection limit',deny:'Block IPv4 networks',countries:'Block countries (US GB)',maintenance:'Maintenance',services:'Service quota',retain_hours:'Log view hours',alert_blocks:'Blocked count alert',window:'Maintenance notes UTC',ids:'Customer IDs, comma separated'};
function form(k,t,n,obj,title){
 return '<form data-kind="'+k+'" data-t="'+e(t)+'" data-n="'+e(n)+'">'+Object.entries(obj).map(([key,v])=>'<label>'+e(titles[key]||key)+(Array.isArray(v)?'<select name="'+key+'">'+v.map(x=>'<option>'+x+'</option>').join('')+'</select>':'<input name="'+key+'" '+(typeof v==='boolean'?'type=checkbox '+(v?'checked':''):(typeof v==='number'?'type=number ':'')+'value="'+e(v)+'"')+'>')+'</label>').join('')+'<button>'+title+'</button></form>';
}
const box=(label,body)=>'<details><summary>'+e(label)+'</summary>'+body+'</details>';
const dump=v=>'<pre>'+e(JSON.stringify(v,null,2))+'</pre>';
function render(){
 const d=state,a=d.role==='platform',ids=Object.keys(d.customers);
 if(!ids.includes(scope))scope='';
 if(menu){
  menu.innerHTML=[['','All customers'],...ids.map(t=>[t,d.customers[t].name])].map(([id,name])=>
   `<button type="button" data-tenant="${e(id)}" class="navItem ${id===scope?'active':''}" ${id===scope?'aria-current="page"':''}>${e(name)}</button>`).join('');
  menu.onclick=ev=>{
   const choice=ev.target.closest('[data-tenant]');
   if(choice){scope=choice.dataset.tenant;render();window.scrollTo(0,0);}
  };
 }
 let html='<label>Customer<select id="scope"><option value="">All authorized</option>'+ids.map(t=>'<option '+(scope===t?'selected':'')+' value="'+e(t)+'">'+e(d.customers[t].name)+' · '+e(t)+'</option>').join('')+'</select></label>';
 if(a){
 const u={name:'',role:['auditor','operator','security','customer','platform'],ids:''};
 html+=box('Add customer',form('create','','',{id:'',name:''},'Create'))+
 box('Accounts and permissions','<p>Platform has unrestricted access. Leave IDs blank only for platform. Changing roles ends existing sessions.</p>'+d.users.map(x=>e([x.name,x.role,x.customers].join(' · '))+'<br>').join('')+form('invite','','',u,'Invite')+form('assign','','',u,'Change access'))+
 box('Mandatory platform limits',form('global','','',d.global_policy,'Save restrictions')+form('capacity','','',{total:d.capacity},'Save connection limit')+form('listeners','','',{total:d.listeners},'Save service limit'));
 }
 for(const t of ids.filter(t=>!scope||scope===t)){
 const c=d.customers[t],ss=d.services.filter(s=>s.tenant===t);
 const sum=k=>ss.reduce((v,s)=>v+(s.counts[k]||0),0);
 html+='<section><h2>'+e(c.name===t?(t==='default'?'Default customer':t):c.name+' · '+t)+' · '+(c.enabled?'Enabled':'Disabled')+'</h2><strong>'+ss.length+' services · '+ss.reduce((v,s)=>v+s.active,0)+' active · '+sum('forwarded')+' forwarded · '+sum('blocked')+' blocked · '+sum('waf')+' WAF blocks since start</strong>';
 html+='<p>'+Object.entries(d.networks).filter(([n,v])=>v.tenant===t).map(([n,v])=>e(n+' · '+v.interface+' · '+v.address+' · '+v.network)).join('<br>')+'</p>';
 if(a||d.role==='customer'){
 const {policy,...props}=c;if(!a)for(const k of ['enabled','services','connections','name'])delete props[k];
 html+=box('Customer settings',form('customer',t,'',props,'Save customer')+form('policy',t,'',policy,'Save policy'));
 }

 for(const s of ss){
 html+='<hr><b>'+e(s.name+' · '+s.kind+' · '+s.host)+'</b> · '+(s.paused?'Policy disabled':s.running?'Listening':'Stopped')+' · '+s.active+' active · '+(s.counts.forwarded||0)+' forwarded · '+(s.counts.blocked||0)+' blocked<p>'+e((s.public_ip||'VIP unverified')+':'+(s.route.public_port||s.port)+' → '+s.bind+':'+s.port+' → '+s.pool.map(b=>b.address+':'+b.port+' '+(b.healthy==null?'Unchecked':b.healthy?'Healthy':'Failed')).join(', '))+'</p>'+e(s.alerts.join(' '));
 if(s.expires)html+='<p>Certificate expires '+e(s.expires)+' · SHA-256 '+e(s.fingerprint)+'</p>';
 if(['operator','platform','customer'].includes(d.role))html+=['probe',s.running?'stop':'start'].map(op=>'<button data-op="'+op+'" data-t="'+e(t)+'" data-n="'+e(s.name)+'">'+op+'</button>').join(' ');
 const layer={...s.layers.service};if(s.kind!=='https')delete layer.max_body;
 html+=box('Effective policy and origin','<p>The smallest limit wins. All deny lists apply. Unknown countries are blocked when filtering is enabled.</p>'+dump({effective:s.effective,allowed:s.allow,blocked:s.deny,inspection:s.inspection,...s.layers})+(['operator','auditor'].includes(d.role)?'':form('service',t,s.name,layer,'Save service policy')));
 }
 const names=new Set(ss.map(s=>s.name));
 const ev=d.events.filter(x=>names.has(x.service));
 html+=box('Recent events · '+ev.length,'<pre>'+e(ev.map(x=>new Date(x.time*1000).toLocaleString()+' '+x.service+' '+x.client+' '+x.result+' '+x.reason).join('\n'))+'</pre>')+'</section>';
 }
 if(!ids.length)html+='<p>No customers assigned. Ask a platform administrator for access.</p>';
 html+=box('Configuration history',d.versions.filter(x=>!scope||x.owner===scope).map(x=>'<p>'+e([x.id,new Date(x.at*1000).toLocaleString(),x.kind,x.owner,x.subject].join(' · '))+(a?'<button data-undo="'+e(x.id)+'">Restore version</button>':'')+'</p>').join(''));
 $('.clientBody').innerHTML=html;$('#scope').onchange=ev=>{scope=ev.target.value;render()};
}
async function send(action='read',body={}){
 if(busy)return;
 busy=true;
 panel.setAttribute('aria-busy','true');
 $('output').textContent=action==='read'?'Loading customers…':'Saving…';
 try{
 const res=await fetch('/api/customers/'+action,{method:'POST',signal:AbortSignal.timeout(30000),headers:{'Content-Type':'application/json','X-pr0tect-session':token},body:JSON.stringify(body)});
 if(!res.ok)throw Error('Access denied or session expired. Sign in again.');
 const d=await res.json();if(d.error)throw Error(d.error);
 if(!panel.isConnected)return;
 state=d;render();$('output').textContent=d.link?location.origin+d.link:action==='read'?'':'Saved';
 }catch(err){
  $('output').textContent=err.name==='TimeoutError'?'Request timed out. Refresh and verify the change before retrying.':err.message;
 }finally{busy=false;panel.removeAttribute('aria-busy')}
}
panel.addEventListener('submit',ev=>{
 const f=ev.target;if(!f.dataset.kind)return;ev.preventDefault();
 const {kind:k,t,n}=f.dataset;
 const v=Object.fromEntries([...f.elements].filter(x=>x.name).map(x=>[x.name,x.type==='checkbox'?x.checked:x.type==='number'?Number(x.value):x.value.trim()]));
 if(k==='create')return send('customer',{tenant:v.id,value:{...state.defaults,name:v.name}});
 if(k==='assign'||k==='invite')return send(k,{name:v.name,role:v.role,customers:v.ids.split(',').map(s=>s.trim()).filter(Boolean)});
 const value=['capacity','listeners'].includes(k)?v.total:k==='customer'?{...state.customers[t],...v}:k==='policy'?{...state.customers[t],policy:v}:k==='service'?{...state.defaults.policy,...v}:v;
 send(k==='policy'?'customer':k,{tenant:t,service:n,value});
});
panel.addEventListener('click',ev=>{
 const {op,t,n,undo}=ev.target.dataset;
 if(op)send('operate',{tenant:t,service:n,value:op});
 if(undo&&confirm('Restore this configuration version?'))send('rollback',{id:Number(undo)});
});
$('#refresh').onclick=()=>send();
send();
}
