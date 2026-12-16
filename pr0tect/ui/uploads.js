function malwareBadge(i){
 const status=i?.upload_signatures!=null?i.upload_signatures.toLocaleString():i?.upload_loading?'Loading':i?.upload_enabled?'Unavailable':'Off · Set up';
 return '<button data-action="intel:uploads">Malware signatures <b>'+esc(status)+'</b> · '+Object.values(data.ops.checks||{}).filter(s=>['block','monitor'].includes(s.upload)).length+' scanning</button>';
}
function uploadStatus(u){
 const w=u.worker;
 const name=w?'ClamAV '+esc(w.engine)+' · '+w.signatures.toLocaleString()+' malware signatures':u.enabled?'Scanner unavailable':'Scanner off';
 return `<h2>${name}</h2>
 ${u.phase||u.loading?'<p role="status" class="amber">'+esc(u.phase||'Loading verified signatures')+'…</p>':''}
 ${u.error?'<p class="coral">'+esc(u.error)+(w?' Previous worker still running.':'')+'</p>':''}
 ${u.stale?'<p class="amber">The daily database is over 72 hours old. Check synchronization.</p>':''}
 ${w?`<p>Loaded ${when(w.loaded)} · ${u.waiting} inspections in progress or waiting</p>
 <details><summary>Database revisions and SHA-256</summary>${w.files.map(f=>`<p>${esc(f.name)} · revision ${f.revision} · ${f.signatures.toLocaleString()} loaded · published ${when(f.published)}<br><code>${esc(f.sha256)}</code></p>`).join('')}</details>`:''}
 ${u.private?'<p>Last successful sync '+when(u.synced)+' · Next scheduled check '+(u.enabled?(u.next?when(u.next):'Pending'):'Paused')+'</p>':''}`;
}
function uploadAssignments(u){
 return Object.entries(u.services).map(([s,r])=>{
  const c=r.counts;
  const state=!r.attached?'Service changed or removed':!u.ready?'Scanner unavailable · '+esc(r.mode):r.mode==='block'?'Blocking':'Monitor only';
  return `<article><strong>${esc(s)} · ${state}</strong>
   <p>${c.requests||0} bodies · ${c.clean||0} clean · ${c.detected||0} malware matches · ${c.restricted||0} scanner restrictions · ${c.denied||0} denied · ${(c.unsupported||0)+(c.unavailable||0)} inspection gaps</p>
   ${button('ti:uploads:remove-'+s,'Remove assignment')}</article>`;
 }).join('')||'<p>No HTTPS services assigned. Loading a database alone does not inspect traffic.</p>';
}
function uploadPage(u,pick,hasServices){
 return `<div id="avStatus" aria-live="polite">${uploadStatus(u)}</div>
 <h2>1 · Load the database</h2>
 <p>Private setup downloads pinned Ubuntu 24.04 amd64 packages and the official ClamAV databases. Allow 2.5 GiB free RAM for updates and 512 MiB disk space. FreshClam checks every six hours. Files stay on this VM.</p>
 <div class="actions">${button('ti:uploads:'+(u.private?'sync':'setup'),u.private?(u.enabled?'Sync now':'Resume and sync'):'Set up private scanner','primary')}
 ${!u.private&&u.existing?button('ti:uploads:load','Use system databases'):''}
 ${u.enabled?button('ti:uploads:stop','Stop scanner'):''}</div>
 <h2>2 · Choose protection</h2>
 <p>Start in monitor mode. It records verdicts and leaves the decision to the existing WAF. Blocking rejects detections, scanner restrictions, unsupported multipart forms and unavailable inspections. The scanner checks nonempty HTTPS request bodies up to 1 MiB. It does not inspect TLS passthrough, responses or every embedded encoding.</p>
 <div class="customForm">${pick}</div>${hasServices?`<div class="actions">${button('ti:uploads:monitor','Monitor this service')}${button('ti:uploads:block','Block unsafe uploads')}</div>`:''}
 <h2>Assignments · counters since restart or assignment</h2><div id="avAssignments">${uploadAssignments(u)}</div>
 <p>Removing the last assignment allows you to stop the scanner. Suspending virtual patches does not stop upload inspection.</p>`;
}
function uploadControls(u){
 const busy=u.loading||!!u.phase;
 const toggle=(key,condition)=>{
  const el=document.querySelector('[data-action="ti:uploads:'+key+'"]');
  if(el)el.disabled=condition;
 };
 for(const key of ['setup','sync','load'])toggle(key,busy);
 toggle('stop',Object.keys(u.services).length>0);
 for(const key of ['monitor','block'])toggle(key,!u.ready||!u.enabled);
}
let pollingUploads=false;
setInterval(async()=>{
 const el=$('avStatus'),version=intelRequest;
 if(!el||pollingUploads||document.hidden)return;
 pollingUploads=true;
 try{
  const res=await fetch('/api/intelligence/uploads',{cache:'no-store',signal:AbortSignal.timeout(6000)});
  if(!res.ok)throw Error();
  const u=await res.json();
  if(!el.isConnected||version!==intelRequest)return;
  const open=el.querySelector('details')?.open;
  const html=uploadStatus(u);
  if(el.dataset.last!==html){
   el.dataset.last=html;el.innerHTML=html;
   if(open&&el.querySelector('details'))el.querySelector('details').open=true;
  }
  const assignments=uploadAssignments(u);
  if($('avAssignments').dataset.last!==assignments){
   $('avAssignments').dataset.last=assignments;$('avAssignments').innerHTML=assignments;
  }
  intelState.uploads=u;uploadControls(u);
 }catch{if(el.isConnected){delete el.dataset.last;el.textContent='Status unavailable. Check the gateway connection.';}}
 finally{pollingUploads=false;}
},2500);
