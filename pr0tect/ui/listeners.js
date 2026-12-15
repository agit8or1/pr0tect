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
 '<p id="lr-result" role="status"></p>'+button('protect:test','Test origin & review','primary')+'</section></div>';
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
   body.identity=body.identity||body.host;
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
