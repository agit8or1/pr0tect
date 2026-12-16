function downloadLocal(name,format,content){
 const html=format==='html',pem=format==='pem';
 const url=URL.createObjectURL(new Blob([html||pem?content:JSON.stringify(content,null,2)],{type:html?'text/html':pem?'application/x-pem-file':'application/json'}));
 const a=document.createElement('a');a.href=url;a.download='pr0tect-'+name+(html?'.html':pem?'.pem':'.json');a.click();
 setTimeout(()=>URL.revokeObjectURL(url),3000);
}
async function customerRequest(path,body,timeout=10000){
 const result=await fetch('/api/'+path,{method:'POST',credentials:'same-origin',redirect:'error',
  headers:{'X-Pr0tect-Session':data.token,'Content-Type':'application/json'},body,signal:AbortSignal.timeout(timeout)});
 if(!result.ok)throw Error('Request refused');
 return await result.json();
}
let securityState=null, securityBusy=false;
function securityPage(){
 const title='<div class="titlebar"><div><h1>Security</h1><p>Admin · HTTPS management on port 8787</p></div>'+button('security:status','Reload')+'</div>';
 if(!securityState)return title+'<div class="notice">Loading security settings…</div>';
 const s=securityState,c=s.config;
 const field=(id,label,tip)=>`<label>${label}<textarea id="sec-${id}" rows="3" spellcheck="false">${esc(c[id])}</textarea><small>${tip}</small></label>`;
 const choice=(id,label,options)=>`<label>${label}<select id="sec-${id}">${options.map(([v,l])=>`<option value="${v}" ${v===c[id]?'selected':''}>${l}</option>`).join('')}</select></label>`;
 return title+`<div class="split adminSecurity">
 <div class="stack"><section class="surface"><h2>Network access</h2>
 <p>Any source can sign in by default. Rules use the connecting IPv4 address. A denied network always takes priority.</p>
 ${field('allow','Allow only','Leave empty to permit all sources. Enter IPv4 addresses or CIDRs.')}
 ${field('deny','Block','Separate entries with commas or line breaks.')}
 <small>${s.denied} denied requests since startup</small></section>
 <section class="surface"><h2>Sign-in & sessions</h2><p>Signed in as ${esc(s.operator)} · MFA required</p>
 <p>Five failed attempts lock an account for one minute. Keyboard, pointer and wheel activity extends the idle timer. Sign in again after eight hours.</p>
 ${choice('idle','Idle timeout',[5,15,30,60,120,240].map(n=>[n,n+' minutes']))}
 <p>${s.sessions} active sessions</p>${button('security:revoke','Sign out other sessions')}</section></div>
 <section class="surface"><h2>GeoIP blocking</h2><p>${s.entries} local mappings · No external IP lookups</p>
 ${choice('mode','Country policy',[['off','Off'],['block','Block selected countries'],['allow','Allow selected countries only']])}
 ${field('countries','Country codes','Use two-letter codes separated by commas, such as US, CA.')}
 <label><input type="checkbox" id="sec-unknown" ${c.unknown?'checked':''}> Block unmapped addresses when GeoIP is on</label>
 ${field('mapping','Local country mappings','One network,country per line. For larger datasets use /etc/pr0tect/geoip.csv on the VM and restart.')}
 <p>Private and VPN clients can be unmapped. A more specific network wins. A change that blocks this browser is rejected.</p>
 <div class="actions">${button('security:save','Save security settings','primary')}</div>
 <p id="sec-result" role="status"></p></section></div>`;
}
async function securityAction(key){
 if(!live||!data.managed||securityBusy)return;
 const action=key||'status';
 if(action==='revoke'&&!window.confirm('End all other dashboard sessions?'))return;
 let payload={};
 if(action==='save'){
  const config={};
  for(const name of ['allow','deny','countries','mapping','mode'])config[name]=$('sec-'+name).value;
  config.idle=Number($('sec-idle').value);
  config.unknown=$('sec-unknown').checked;
  payload={revision:securityState.revision,config};
 }
 if(!key)visit('security');
 securityBusy=true;
 try{
  const result=await customerRequest('security/'+action,JSON.stringify(payload));
  if(result.error){if($('sec-result'))$('sec-result').textContent=result.error;return toast(result.error);}
  securityState=result;
  if(page==='security')render();
  if(action!=='status')toast(action==='save'?'Security settings saved.':'Other sessions ended.');
 }catch{toast('Security request failed. Check your session and settings size.');}
 finally{securityBusy=false;}
}
let softwareResult=null,softwareCheckedAt=null;
function updateActivity(message){
 return `<div class="updateActivity"><span aria-hidden="true"></span><strong id="updateStatus" role="status" aria-live="polite">${esc(message)}</strong></div>`;
}
async function followUpgrade(job){
 while(softwareResult===job){
  await new Promise(resolve=>setTimeout(resolve,1000));
  if(softwareResult!==job)return;
  try{
   const reply=await fetch('/api/software/progress',{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(3000)});
   if(!reply.ok)return;
   const {step}=await reply.json();
   if(softwareResult!==job)return;
   if(step&&step!==job.message){
    job.message=step;
    if(page==='software'&&$('updateStatus'))$('updateStatus').textContent=step;
   }
  }catch{/* The original POST determines the outcome. Never repeat an install. */}
 }
}
function softwarePage(){
 const s=data.software, r=softwareResult;
 const title='<div class="titlebar"><div><h1>Software updates</h1><p>Managed gateway · GitHub</p></div></div>';
 if(!s)return title+'<section class="surface"><h2>Installer required</h2><p>Run the installed gateway as a regular user to manage builds. Source checkouts are read-only here.</p></section>';
 let panel='';
 if(r?.state==='restart'&&r.automatic){
  panel=updateActivity('Restarting gateway · waiting for build '+r.revision.slice(0,12))+'<p>Reconnecting automatically. Sign in again when the gateway responds.</p>';
 }else if(r?.state==='busy'){
  panel=updateActivity(r.message);
 }else if((s.restart&&r?.state!=='error')||r?.state==='restart'){
  panel=data.managed?'<h2>Restart to switch builds</h2><p>Run <code>sudo systemctl restart pr0tect</code> and reload. Active connections will close. Saved listeners will restart.</p>':'<h2>Restart to switch builds</h2><p>Stop the preview with Ctrl+C, then run <code>~/.local/share/pr0tect-demo/start</code>. This discards the temporary session.</p>';
 }else if(r?.state==='review'){
  panel=`<h2>${r.operation==='install'?'Review GitHub build':'Review rollback'}</h2>
   <p>Revision <code>${esc(r.revision)}</code></p><p>Package SHA-256 <code>${esc(r.package_sha256)}</code></p>
   ${r.reviewed_at?'<p>Publisher and reviewer signatures verified · '+esc(r.reviewed_at)+'</p>':''}
   ${s.browser?`<p>Confirm within three minutes. ${s.automatic?'The gateway will restart and disconnect active clients.':'Restart the service manually after switching.'} Your signed-in administrator session authorizes this change.</p>`:
   `<p>Compare the revision with your terminal.</p><label>One-time terminal code <input type="password" autocomplete="off" id="buildCode" maxlength="12"></label>`}
   <div class="actions">${button('software:cancel','Cancel')}${button('software:'+r.operation,s.automatic?(r.operation==='install'?'Install & restart':'Roll back & restart'):r.operation==='install'?'Install update':'Confirm rollback','primary')}</div>`;
 }else{
  const status=r?.state==='current'?'Installed files match the published package on '+s.channel+'. This check excludes unpublished changes and other branches.':
   r?.message||'Check the published gateway package on '+s.channel+'. Checking does not install anything.';
  panel=`<p id="updateStatus" class="${esc(r?.state||'idle')}" role="status" aria-live="polite">${esc(status)}</p>
   ${s.restart?'':`<div class="actions">${button('software:check','Check GitHub','primary')}${s.rollback?button('software:previous','Review rollback · '+s.rollback.slice(0,10)):''}</div>`}`;
 }
 return title+`<section class="surface softwarePanel"><h2>Running build · ${data.version?esc("v"+data.version)+" · ":""}${esc(s.current.slice(0,12))}</h2>
 <p>agit8or1/pr0tect · ${esc(s.channel)}</p>
 <p>${s.channel==='development'?'Development preview for isolated VMs. Checks follow development. Verify a backup before installing.':'All releases, including betas, are published on main. Back up the entire VM before installing.'}</p>
 <p>${s.trust==='blocked'?'Updates blocked. Check the local release policy.':s.trust==='required'?'Updates and rollbacks require publisher and reviewer signatures. '+(s.running_review?'Running build review verified · '+esc(s.running_review)+'.':'Running build has no verified review under this policy.'):'Updates trust GitHub without independent release signatures.'} New system packages require a VM administrator.</p></section>
 <section class="surface softwarePanel">${panel}
 ${softwareCheckedAt?'<p>Last GitHub check · '+esc(softwareCheckedAt)+'</p>':''}</section>
 <section class="surface softwarePanel"><h2>Installation history</h2>
 ${s.history_error?'History unavailable. Check storage permissions.':(s.history||[]).map(i=>'<p>'+esc(i.at)+' · '+esc(i.action)+' · '+esc(i.version||'Unversioned')+' · <code>'+esc(i.revision.slice(0,12))+'</code></p>').join('')||'No events recorded.'}</section>`;
}
async function softwareAction(key){
 if(!live)return;
 if(!key)return visit('software');
 if(softwareResult?.state==='busy'||(softwareResult?.state==='restart'&&softwareResult.automatic))return;
 if(key==='cancel'){softwareResult=null;render();return;}
 const headers={'X-Pr0tect-Session':data.token};
 let body;
 if(key==='install'||key==='rollback'){
  if(data.software?.browser){
   headers['Content-Type']='application/json';
   body=JSON.stringify({ticket:softwareResult.ticket});
  }else{
   const code=$('buildCode')?.value.trim();
   if(!/^[0-9a-f]{12}$/.test(code||''))return toast('Enter the 12-character code from the terminal.');
   headers['X-Pr0tect-Code']=code;
  }
 }
 const checking=key==='check';
 softwareResult={state:'busy',message:checking?'Checking GitHub for updates…':key==='previous'?'Checking the rollback build…':'Verifying and staging the selected build…'};
 render();
 if(data.managed&&(key==='install'||key==='rollback'))followUpgrade(softwareResult);
 try{
  const res=await fetch('/api/software/'+key,{method:'POST',headers,body,credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(checking?90000:600000)});
  if(res.ok){
   const result=await res.json();
   softwareResult=['review','current','limited','error','restart'].includes(result?.state)?result:
    {state:'error',message:'Unexpected update response. Reload and retry.'};
  }
  else softwareResult={state:'error',message:({
   401:'Session expired. Reload and sign in again.',
   403:'Access denied. Reload the dashboard and check the admin security policy.',
   429:'Too many requests. Wait one minute and retry.'
  })[res.status]||'Update service returned HTTP '+res.status+'. Reload and check the running build.'};
 }catch(e){softwareResult={state:'error',message:checking&&e.name==='TimeoutError'?'GitHub check timed out. Retry or check outbound HTTPS.':'Lost contact with the dashboard. Reload to confirm the running build.'};}
 if(checking){
  softwareCheckedAt=new Date().toLocaleString();
  toast(softwareResult.state==='current'?'Up to date · '+softwareCheckedAt:softwareResult.state==='review'?'Update available · Review the build before installing.':softwareResult.message||'Restart pending.');
 }
 if(page==='software')render();
 if(softwareResult?.state==='restart'&&softwareResult.automatic){
  const target=softwareResult.revision;
  const until=Date.now()+90000;
  while(Date.now()<until){
   await new Promise(resolve=>setTimeout(resolve,2000));
   try{
    const reply=await fetch('/',{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(4000)});
    if(reply.ok&&reply.headers.get('X-Pr0tect-Gateway')===target){
     window.location.replace('/');
     return;
    }
   }catch{}
  }
  softwareResult={state:'error',message:'Could not verify the selected build. Reload and check the running revision before retrying.'};
  if(page==='software')render();
 }
}
