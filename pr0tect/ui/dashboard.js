'use strict';
(() => {
const $ = id => document.getElementById(id);
const data = JSON.parse($('initial').textContent);
const live = Boolean(data.token);
const appVersion=data.releases.versions[0].version;
$('versionNumber').textContent='v'+appVersion;
if(live&&data.managed){
 const request=window.fetch.bind(window);
 window.fetch=async(...args)=>{
  const response=await request(...args);
  if(response.status===401)window.location.replace('/');
  return response;
 };
 window.addEventListener('pageshow',e=>{if(e.persisted)window.location.reload();});
}
const captured = data.runs.flatMap(run => run.items);
let runs = data.runs.slice(), windowSize = 12, busy = false, toastTimer;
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
const esc = s => String(s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const scenarios = {
 missing:['Missing JSON field','POST /publish','An empty JSON object','code'],
 wrongtype:['Wrong JSON type','POST /publish','A Boolean state instead of a string','code'],
 preview:['Preview page','GET /preview','A standard read request','layers'],
 publish:['Publish JSON','POST /publish','A small JSON submission','code'],
 host:['Unknown hostname','GET /preview','Use an unconfigured HTTP host','globe'],
 method:['Unexpected method','POST /preview','Send POST to a read-only route','alert'],
 medium:['16 KiB upload','POST /publish','Send JSON over the 8 KiB default','upload'],
 large:['Large upload','POST /publish','Send JSON past the 64 KiB inspection budget','upload'],
 media:['Unexpected content type','POST /publish','Send plain text to the JSON endpoint','code']
};
const findings = [
 ['host','Unknown hostname refused','Routing boundary','ban','coral','Inspect'],
 ['large','Upload size or inspection limit','Body review','upload','amber','Review'],
 ['method','Unexpected method on /preview','WEB-001','alert','amber','Review'],
 ['media','Content type mismatch','WEB-003','code','blue','Inspect'],
 ['custom','Custom rule match','Service policy','shield','violet','Review']
];
const rules = [
 ['WEB-001','HTTP method','The method is outside the route’s allowed list.','method'],
 ['WEB-002','Body size','The request exceeds the configured route size limit.','large'],
 ['WEB-003','Content type','The media type is outside the route’s declared list.','media']
];
const nav = [
 ['Overview',['dashboard','Dashboard','grid'],['service','Services','layers'],['gateway','Gateways','server'],['sizing','Sizing wizard','cpu'],['certificates','Certificates','lock']],
 ['Protection',['intel','Threat intel','globe'],['alerts','Findings','alert'],['rules','Rule review','clip'],['custom','Custom rules','code'],['policy','Policies','shield']],
 ['Operations',['honeypot','Honeypot','safe'],['requests','Request log','logs'],['test','Test traffic','flow'],['export','Export report','download']]
];
if(live){
 nav[1].push(['templates','Policy templates','layers'],['response','Traffic controls','ban']);
 if(data.managed)nav.push(['Admin',['security','Security','shield'],['software','Software updates','download'],['logout','Sign out','lock']]);
 else nav[2].push(['software','Software updates','download']);
 nav[2].splice(1,0,['client','Client report','clip']);
}
if(data.web){
 nav[0][0]='Demo lab';
 nav[0][1][1]='Lab dashboard';
 nav[0][2][1]='Lab services';
 nav[1][0]='Lab protection';
 nav[2][0]='Lab operations';
 nav.unshift(['Live',['web:home','Web services','shield']]);
}
const controlLabel = () => data.controls?.stopped?'Inbound stopped':data.controls?.paused?'Traffic paused':data.controls?.armed?'Response armed':'Monitor only';
const respond = row => live&&row?.finding?button('response:'+row.finding,'Respond to alert','primary'):'';
const groups = ['all','passed','matched','refused','latency'];
const labels = ['Requests','No match','Rule matches','Refused','Median latency'];
const colors = ['blue','teal','amber','coral','violet'];
const symbols = ['flow','ok','shield','ban','clock'];
const hiddenSeries = new Set();
const selected = () => runs.slice(-windowSize);
const rows = () => selected().flatMap(batch=>batch.items.map((entry,n)=>({...entry,run:batch.id,at:batch.at,key:batch.id+'-'+(n+1)})));
const kind = row => row.paused||row.status===421?'refused':row.matches.length?'matched':row.gaps.length?'gap':'passed';
const median = items => {
 const numbers=items.map(x=>x.ms).sort((a,b)=>a-b), n=numbers.length;
 return n?Number(((numbers[Math.floor(n/2)]+numbers[Math.floor((n-1)/2)])/2).toFixed(1)):0;
};
const groupCount = (items,i) => i===0?items.length:i===4?median(items):items.filter(r=>kind(r)===groups[i]).length;
const findingMatch = (row,key) => key==='custom'?row.matches.some(customKey):key==='host'?row.status===421:
 key==='large'?row.matches.includes('WEB-002')||row.gaps.includes('inspection_budget'):
 key==='method'?row.matches.includes('WEB-001'):key==='media'&&row.matches.includes('WEB-003');
const match = (row,filter) => filter.startsWith('finding-')?findingMatch(row,filter.slice(8)):
 filter==='revision-'+row.revision|| !filter||filter==='all'||filter==='latency'||kind(row)===filter||row.case===filter||
 (filter==='alerts'&&kind(row)!=='passed')||filter==='batch-'+row.run;
const nameFilter = f => f.startsWith('revision-')?'Policy revision '+f.slice(9):
 f.startsWith('finding-')?findings.find(entry=>entry[0]===f.slice(8))[1]:f==='gap'?'Inspection gaps': scenarios[f]?.[0]||labels[groups.indexOf(f)]||(f==='alerts'?'Findings':'Run '+f.slice(6));
const outcomeText = row=>row.paused?'Paused · not forwarded':kind(row)==='gap'?'Inspection gap':kind(row)==='refused'?'Host refused':kind(row)==='matched'?'Matched · forwarded':'Forwarded';
const pill = row=>`<span class="badge ${colors[groups.indexOf(kind(row))]||'violet'}">${row.status}</span>`;
function toast(message){
 clearTimeout(toastTimer); $('toast').textContent=message; $('toast').hidden=false;
 toastTimer=setTimeout(()=>$('toast').hidden=true,3400);
}
function spark(points,i){
 const min=Math.min(...points), span=Math.max(1,Math.max(...points)-min);
 const d=points.map((v,j)=>`${j?'L':'M'}${j*100/(points.length-1)},${25-21*(v-min)/span}`).join(' ');
 return `<svg class="spark" viewBox="0 0 100 30" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="s${i}" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".32"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs><path d="${d}L100 30H0Z" fill="url(#s${i})"/><path d="${d}" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" fill="none" vector-effect="non-scaling-stroke"/></svg>`;
}
function findingRows(list){
 return findings.map(([key,title,sub,symbol,color,verb])=>{
   const count=list.filter(x=>findingMatch(x,key)).length;
   return count?`<button class="finding" data-action="log:finding-${key}"><span class="symbol ${color}">${icon(symbol)}</span><span class="details"><b>${title}</b><small>${sub} · ${count} request${count===1?'':'s'}</small></span><span class="open">${verb}${icon('right')}</span></button>`:'';
 }).join('')||'<div class="empty">No findings in these runs.</div>';
}
function render(){
 if(live){
   $('trafficControl').hidden=false;
   $('modeLabel').textContent=controlLabel();
   $('modeLabel').parentElement.classList.toggle('coral',Boolean(data.controls?.paused));
 }
 const all=rows(), batches=selected(), counts=groups.map((_,i)=>groupCount(all,i));
 const active=findings.filter(([key])=>all.some(row=>findingMatch(row,key))).length;
 $('navigation').innerHTML=nav.map(([heading,...links])=>`<h3>${heading}</h3>`+links.map(([action,title,sym])=>`<button title="${title}" aria-label="${title}" class="navItem ${action===currentPage()?'active':''}" data-action="${action}">${icon(sym)}<span>${title}</span>${action==='alerts'&&active?'<'+'small>'+active+'</small>':''}</button>`).join('')).join('');
 $('sessionKind').textContent=data.managed?'Service · Local lab':live?'Local HTTPS lab':'Offline replay';
 $('testBtn').querySelector('span').textContent=live?'Run test':'Replay test';
 document.querySelector('.notify').classList.toggle('lit',active>0);
 $('metrics').innerHTML=groups.map((key,i)=>`<button class="metric ${colors[i]}" data-action="log:${key}"><span class="metricLabel">${icon(symbols[i])}<span>${labels[i]}</span></span><span class="metricValue"><b>${counts[i]}${i===4?'<small>ms</small>':''}</b>${spark(batches.map(b=>groupCount(b.items,i)),i)}</span></button>`).join('');
 $('attention').innerHTML=findingRows(all);
 let offset=0;
 const outcomes=[1,2,3], types=[...groups,'gap'], palette=[...colors,'violet'];
 counts.push(all.filter(r=>kind(r)==='gap').length);
 if(counts[5])outcomes.push(5);
 const arcs=outcomes.map(i=>{
   const length=counts[i]*100/all.length, gap=length===100?0:Math.min(.65,length*.18);
   offset+=length;
   return `<circle cx="100" cy="100" r="86" class="${palette[i]}" fill="none" stroke="currentColor" stroke-width="23" pathLength="100" stroke-dasharray="${length-gap} ${100-length+gap}" stroke-dashoffset="${length-offset}"/>`;
 }).join('');
 $('outcomes').innerHTML=`<div class="ring"><svg viewBox="0 0 200 200" aria-hidden="true">${arcs}</svg><span class="ringCenter"><b>${all.length}</b>requests</span></div><div class="ringList">${outcomes.map(i=>`<button data-action="log:${types[i]}"><span class="swatch ${palette[i]}"></span>${['','No match','Matched','Refused','','Gap'][i]}<b>${counts[i]}</b></button>`).join('')}</div>`;
 $('health').innerHTML=[['Gateway',live?'Local lab':'Recorded','gateway'],['TLS identity','Verified','gateway'],['Active policy','Revision '+data.revision,'policy'],['Ruleset',data.ruleset,'rules']].map(([label,value,action])=>`<button class="healthRow" data-action="${action}">${icon('ok')}${label}<b>${esc(value)}</b></button>`).join('');
 $('period').textContent=batches.length+(live?' test runs':' recorded runs');
 $('dashboard').hidden=page!=='dashboard';
 $('workspacePage').hidden=page==='dashboard';
 if(data.web){
   const managedPage=['web','webAdd','security','software'].includes(page);
   document.querySelectorAll('.tenant,.search,.notify,.avatar,#trafficControl').forEach(el=>el.hidden=managedPage);
   $('sessionKind').textContent=managedPage?'Private gateway':'Demo lab · Test traffic';
 }
 if(page==='web')$('workspacePage').innerHTML=webHome();
 else if(page==='webAdd')$('workspacePage').innerHTML=webForm();
 else if(page==='dashboard')drawGraph();
 else if(page==='sizing')planner.open();
 else if(page==='addService')$('workspacePage').innerHTML=wizardPage();
 else if(page==='security')$('workspacePage').innerHTML=securityPage();
 else if(page==='software')$('workspacePage').innerHTML=softwarePage();
 else if(page==='updates')$('workspacePage').innerHTML=updatesPage();
 else if(page==='client')$('workspacePage').innerHTML=clientPage();
 else if(page==='templates')$('workspacePage').innerHTML=templatePage();
 else $('workspacePage').innerHTML=page==='custom'?customPage():page==='intel'?intelPage():page==='certificates'?certificatePage():page==='rules'?reviewPage():page==='honeypot'?decoyPage():servicePage();
}
function drawGraph(){
 const graph=$('graph'), w=graph.clientWidth, h=graph.clientHeight;
 if(!w||!h)return;
 const batches=selected(), n=batches.length, left=27, right=w-14, top=9, bottom=h-23;
 const peak=Math.max(...batches.map(b=>b.items.length)), step=Math.max(1,Math.ceil(peak/4));
 const x=i=>left+(right-left)*i/(n-1), y=value=>bottom-(bottom-top)*value/(step*4);
 const series=[0,2,3], values=series.map(i=>batches.map(b=>groupCount(b.items,i)));
 let svg=`<svg viewBox="0 0 ${w} ${h}" aria-hidden="true"><defs><linearGradient id="area" x2="0" y2="1"><stop stop-color="var(--blue)" stop-opacity=".37"/><stop offset="1" stop-color="var(--blue)" stop-opacity=".015"/></linearGradient></defs>`;
 for(let i=0;i<=4;i++){
   svg+=`<path class="gridline" d="M${left} ${y(i*step)}H${right}"/><text text-anchor="end" x="${left-9}" y="${y(i*step)+4}">${i*step}</text>`;
 }
 let prev=-Infinity;
 batches.forEach((batch,i)=>{
   if(i===n-1||(x(i)-prev>39 && right-x(i)>39)){
     svg+=`<path class="gridline" opacity=".46" d="M${x(i)} ${top}V${bottom}"/><text text-anchor="middle" x="${x(i)}" y="${h-4}">#${batch.id}</text>`;
     prev=x(i);
   }
 });
 series.forEach((idx,j)=>{
   if(hiddenSeries.has(idx))return;
   const d=values[j].map((v,k)=>`${k?'L':'M'}${x(k)} ${y(v)}`).join(' ');
   if(idx===0)svg+=`<path d="${d}L${right} ${bottom}H${left}Z" fill="url(#area)"/>`;
   svg+=`<path d="${d}" class="${colors[idx]}" stroke="currentColor" fill="none" stroke-linejoin="round" stroke-width="${j?2:2.65}"/><circle cx="${right}" cy="${y(values[j][n-1])}" r="3.5" class="${colors[idx]}" fill="currentColor" stroke="var(--card)" stroke-width="1.2"/>`;
 });
 const dx=(right-left)/(n-1);
 graph.innerHTML=svg+'</svg>'+batches.map((batch,i)=>`<button class="chartHit" aria-label="Run ${batch.id}, ${batch.items.length} requests" data-action="log:batch-${batch.id}" style="left:${Math.max(0,x(i)-dx/2)}px;width:${Math.min(w,x(i)+dx/2)-Math.max(0,x(i)-dx/2)}px"></button>`).join('')+'<div class="guide" hidden></div><div class="tip" hidden></div>';
 const tip=graph.querySelector('.tip'), guide=graph.querySelector('.guide');
 graph.querySelectorAll('.chartHit').forEach((el,i)=>{
   el.onmouseenter=el.onfocus=()=>{
     guide.style.left=x(i)+'px'; tip.style.left=Math.max(0,Math.min(w-146,x(i)-66))+'px';
     tip.innerHTML=`<b>Run #${batches[i].id}</b><br>${values[0][i]} requests<br>${values[1][i]} matched · ${values[2][i]} refused`;
     tip.hidden=guide.hidden=false;
   };
   el.onmouseleave=el.onblur=()=>{tip.hidden=guide.hidden=true;};
 });
 $('legend').innerHTML=series.map(i=>`<button data-action="series:${i}" aria-pressed="${!hiddenSeries.has(i)}"><span class="swatch ${colors[i]}"></span>${labels[i]}</button>`).join('');
}

const lineItem = (action,lead,title,detail,extra='')=>`<button class="sheetItem ${extra}" data-action="${action}">${lead}<span>${esc(title)}<small>${esc(detail)}</small></span>${icon('right')}</button>`;
const dl = values=>`<dl>${values.map(([key,value])=>`<div><dt>${esc(key)}</dt><dd>${esc(value)}</dd></div>`).join('')}</dl>`;
const button=(action,label,cls='ghost')=>`<button class="${cls}" data-action="${action}">${esc(label)}</button>`;
function show(title,content){
 $('sheetTitle').textContent=title;
 $('sheetBody').innerHTML=content;
 if(!$('sheet').open)$('sheet').showModal();
 $('sheetBody').scrollTop=0;
 $('sheet').querySelector('.sheetHeading button').focus({preventScroll:true});
}
function rowItem(row){
 return lineItem('row:'+row.key,pill(row),scenarios[row.case][1]+' · '+scenarios[row.case][0],
  `Run #${row.run} · ${row.ms} ms · ${row.matches.join(', ')||outcomeText(row)}`);
}
function log(filter='all'){
 const list=rows().reverse().filter(r=>match(r,filter));
 if(filter==='latency')list.sort((a,b)=>b.ms-a.ms);
 show(filter==='all'?'Request log':nameFilter(filter),`<p>${list.length} requests across the selected runs. ${filter==='latency'?'Slowest first. Latency includes the local TLS handshake and upstream round trip.':'Select a request to view its decision.'}</p>${filter!=='all'?button('requests','View all requests'):''}${respond(list.find(r=>r.finding))}${list.map(rowItem).join('')||'<div class="empty">No requests in this selection.</div>'}`);
}
function rowDetail(key){
 const row=rows().find(r=>r.key===key);
 if(!row)return log();
 const gap = row.gaps.includes('inspection_budget')?'Body over 64 KiB. Metadata checks only.':
             row.gaps.length?'Incomplete · '+row.gaps.join(', '):row.inspection==='json_contract'?'JSON contract and HTTP metadata':'HTTP metadata only';
 const verdict=row.paused?'An administrator pause stopped this request before forwarding.':row.status===421?'The requested host is outside this gateway’s configuration. The request never reached the origin.':
  kind(row)==='gap'?'Inspection was incomplete. The origin received the request.':
  row.matches.length?'The request matched a monitor rule. The origin still received it and returned HTTP 200.':
   'The configured checks did not match. The origin received this request.';
 show('Request details',`<button class="link" data-action="requests">${icon('back')}Request log</button><h3>${esc(scenarios[row.case][1])}</h3><div class="box">${pill(row)} <b>${outcomeText(row)}</b></div><p>${verdict}</p>`+
 dl([['Test',scenarios[row.case][0]],['Run','#'+row.run],['Captured UTC',row.at.replace('T',' ').replace('Z','')],['Service','Atlas · IIS portal'],['HTTP host',row.case==='host'?'unknown.example':data.host],['Round trip',row.ms+' ms'],['Inspection',gap],['Policy','Revision '+row.revision],['Ruleset',data.ruleset]])+
 row.matches.map(id=>lineItem('rule:'+id,icon('shield'),id,rules.find(r=>r[0]===id)?.[1]||'Monitor match')).join('')+
 respond(row)+button('run:'+row.case,live?'Run again':'Replay request','primary'));
}
function ruleView(id){
 if(customKey(id))return detailCustom(id);
 const [key,title,description,scenario]=rules.find(r=>r[0]===id);
 const affected=rows().filter(r=>r.matches.includes(key));
 show('Rule review',`<button class="link" data-action="rules">${icon('back')}All route rules</button><h3>${key} · ${title}</h3><p>${description}</p>`+
 dl([['Mode','Monitor only'],['Matched requests',affected.length],['Origin responses',affected.filter(r=>r.status===200).length+' × HTTP 200'],['Paused requests',affected.filter(r=>r.paused).length],['Service',data.host],['Ruleset',data.ruleset]])+
 button('run:'+scenario,live?'Test this rule':'Replay match','primary')+button('policy','View policy')+
 '<h3>Matching requests</h3>'+affected.reverse().map(rowItem).join(''));
}
function testPicker(){
 const explanation=live?'Send fixed synthetic requests through the local HTTPS gateway. Only the included test origin receives traffic.':
 'This standalone preview replays recorded HTTPS results. No new traffic is sent. Use the installed demo to run a live test.';
 show(live?'Run test traffic':'Replay test traffic',`<p>${explanation}</p>`+
 lineItem('run:mixed',icon('flow'),'Mixed traffic','8 requests · 1 refused host · current policy','case')+
 Object.entries(scenarios).filter(([name])=>live||captured.some(r=>r.case===name)).map(([name,[title,path,desc,sym]])=>lineItem('run:'+name,icon(sym),title,path+' · '+desc,'case')).join(''));
}
async function runTest(key){
 if(busy)return;
 busy=true;
 show(live?'Running HTTPS requests':'Replaying captured requests','<p role="status">Checking results…</p>');
 try{
   if(live){
     const result=await fetch('/api/run/'+key,{method:'POST',headers:{'X-Pr0tect-Session':data.token},signal:AbortSignal.timeout(30000)});
     if(!result.ok)throw new Error('Test failed.');
     hydrate(await result.json());
   }else{
     const cases=key==='mixed'?['preview','publish','method','preview','media','large','publish','host']:[key];
     const items=cases.map(id=>captured.find(r=>r.case===id));
     runs=[...runs,{id:runs[runs.length-1].id+1,at:data.runs[data.runs.length-1].at,items}].slice(-24);
   }
   const latest=runs[runs.length-1];
   render();
   if($('sheet').open){
     show((live?'Test complete':'Replay complete')+' · #'+latest.id,
       dl([['Requests',latest.items.length],['Forwarded',latest.items.filter(r=>r.status===200).length],
           ['Rule matches',groupCount(latest.items,2)],['Refused',groupCount(latest.items,3)]])+
       button('dashboard','View dashboard','primary')+button('test',live?'Run another':'Replay another')+
       '<h3>Results</h3>'+rows().filter(r=>r.run===latest.id).map(rowItem).join(''));
   }else toast('Run #'+latest.id+' added to the dashboard.');
 }catch{
   show('Unable to complete this test','<p>Check the local demo terminal. If the process stopped, restart it and reload this page.</p>'+button('close','Close'));
 }finally{busy=false;}
}
function search(){
 show('Search','<input id="query" type="search" autocomplete="off" placeholder="Find a request, service or rule…" aria-label="Search"><div id="results"></div>');
 const input=$('query');
 function update(){
   const text=input.value.toLowerCase().trim();
   const options=[...(live?[['client','Client report','Customer summary · HTML and JSON'],['templates','Policy templates','Inherited settings and overrides']]:[]),['custom','Custom rules','JSON contracts · method · size · media type'],['sizing','Sizing wizard','VM capacity · CPU, RAM, storage and bandwidth'],['intel','Threat intel',data.intel?.id||'Advisories'],['certificates','Certificates','Expiry and TLS identities'],
    ['honeypot','Honeypot','Evidence and reporting'],['service','Atlas · IIS portal',data.host],['gateway','Gateway health',data.origin],
    ['policy','Service policy','Monitor only'],['test','Test traffic',data.managed?'Service · Local lab':live?'Local HTTPS lab':'Offline replay'],
    ...rules.map(([id,title,desc])=>['rule:'+id,id+' · '+title,desc])];
   const links=options.filter(([,a,b])=>(a+' '+b).toLowerCase().includes(text));
   const logs=rows().reverse().filter(r=>(scenarios[r.case].join(' ')+' '+r.status+' '+r.matches.join(' ')+' #'+r.run).toLowerCase().includes(text));
   $('results').innerHTML=links.map(([a,b,c])=>lineItem(a,icon('search'),b,c)).join('')+
     (logs.length?'<h3>Recent requests</h3>'+logs.slice(0,12).map(rowItem).join(''):'')+
     (!logs.length&&!links.length?'<p>No results. Try a status code or route.</p>':'');
 }
 input.addEventListener('input',update);
 input.addEventListener('keydown',e=>{if(e.key==='Enter')$('results').querySelector('button')?.click();});
 update();input.focus();
}
function exportReport(){
 const report={source:live?'loopback HTTPS lab':'captured replay',service:data.host,mode:'monitor',ruleset:data.ruleset,
  policyRevision:data.revision,history:data.history,workflows:data.workflows,runs:selected(),medianRoundTripMs:median(rows())};
 const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
 const a=document.createElement('a');a.href=url;a.download='pr0tect-atlas-lab.json';a.click();
 setTimeout(()=>URL.revokeObjectURL(url),3000);
 toast('Report prepared for '+selected().length+' runs.');
}
function menu(on){
 $('sidebar').classList.toggle('open',on);$('shade').hidden=!on;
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
 <p>Five failed attempts lock an account for one minute. Sessions expire after eight hours.</p>
 ${choice('idle','Idle timeout',[5,15,30,60].map(n=>[n,n+' minutes']))}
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
let softwareResult=null;
function versionPanel(){
 const s=data.software;
 const history=s?.history||[];
 const names={started:'Build started',install:'Update staged',rollback:'Rollback staged',
  updated:'Update activated',reverted:'Rollback activated',different:'Started a different build than staged'};
 const build=(rev,digest)=>`<small>Git revision</small><code>${esc(rev)}</code>
  ${digest?'<small>Package SHA-256</small><code>'+esc(digest)+'</code>':''}`;
 const events=history.map(item=>`<details><summary><small>${esc(item.at)} · ${esc(item.version?'v'+item.version:'Unversioned')}</small>
  ${esc(names[item.action]||'Build event')} · <code>${esc(item.revision.slice(0,12))}</code></summary>
  ${build(item.revision,item.digest)}</details>`).join('');
 const releases=data.releases.versions.map((item,index)=>`<details ${index===0?'open':''}>
  <summary><small>${esc(item.date)}</small><b>v${esc(item.version)}</b> · ${esc(item.title)}</summary>
  <ul>${item.changes.map(change=>'<li>'+esc(change)+'</li>').join('')}</ul></details>`).join('');
 const commits=data.releases.revisions.map(item=>`<details><summary><small>${esc(item.at)} · <code>${esc(item.sha.slice(0,12))}</code></small>
  ${esc(item.title)}</summary>${build(item.sha)}</details>`).join('');
 return `<div class="versionLog">
  <div class="buildId"><small>${live?'Running version':'Exported version'}</small>
  <b>pr0tect v${esc(appVersion)}</b>
  ${s?build(s.current,s.digest):'<small>Installed revision unavailable in this view.</small>'}
  ${s?.rollback?'<small>Rollback target · '+esc(s.previous_version?'v'+s.previous_version:'Unversioned')+'</small><code>'+esc(s.rollback)+'</code>':''}
  </div>
  <h3>Installation history</h3>
  ${s?.history_error?'<p role="alert">History storage unavailable. The list may be incomplete.</p>':''}
  ${events||'<p>No installation events recorded in this view.</p>'}
  <h3>Version notes</h3>${releases}
  <h3>Earlier Git revisions</h3><p>Selected changes before version numbering began.</p>${commits}</div>`;
}
function hardwarePanel(host){
 const intro='<p>Estimates for planning an isolated test. They are not measured capacity or a guarantee that a workload will fit.</p>';
 const link=button('sizing','Open sizing wizard','primary');
 if(!host||!Number.isSafeInteger(host.cpu)||!Number.isSafeInteger(host.ram)||host.cpu<0||host.ram<0)
  return intro+'<p>Hardware information unavailable in this view. Enter the VM resources in the sizing wizard.</p>'+link;
 const resources=dl([['Effective CPU budget',host.cpu<1?'Below 1 vCPU':host.cpu+' vCPUs'],
  ['Effective RAM budget',host.ram<1?'Below 1 GiB':host.ram+' GiB']]);
 const scope='<h3>Live web listeners</h3><p>Each configured HTTP/HTTPS listener admits up to 16 active client connections. The installation supports up to 16 saved services. Throughput has not been established on this host. TCP and UDP service coverage requires separate tests.</p>';
 if(!host.cpu||!host.ram)return intro+resources+'<p role="alert">Insufficient whole CPU or RAM to calculate a test plan.</p>'+scope+link;
 const examples=[
  ['Portal',10,12,1,64],
  ['JSON API',8,60,2,16],
  ['Downloads',5,2,1,1024]
 ];
 const cards=examples.map(([name,users,rpm,sockets,transfer])=>{
  const result=sizeGateway({...sizingDefaults('small'),users,rpm,sockets,transfer,cpu:host.cpu,ram:host.ram});
  if(result.errors)return '';
  const {demand,estimate,reference}=result;
  const fits=estimate.count===1&&host.cpu>=estimate.cpu&&host.ram>=estimate.ram;
  const percent=Math.min(100,100*demand.connections/16);
  return `<section class="capacityExample"><h3>${name} <span class="badge ${fits?'teal':'amber'}">${fits?'Reference test shape fits':'More resources needed for reference shape'}</span></h3>
   <p>${users} active clients, ${rpm} requests/client/min, ${sockets} open sockets/client, ${transfer} KiB transferred/request.</p>
   <p>Peak with 25% headroom · ${demand.rps} requests/s, ${demand.connections} connections, ${demand.transferMbps} Mbps on one proxy leg.</p>
   <div class="sz-track" aria-hidden="true"><span style="width:${percent}%"></span></div>
   <p>${demand.connections} estimated connections / 16 live listener slots. ${demand.connections>16?"Exceeds one listener's configured limit.":'Within the connection count only.'}</p>
   <p>Reference gateway trial · ${reference.name}, ${estimate.cpu} vCPU, ${estimate.ram} GiB.</p></section>`;
 }).join('');
 return intro+resources+scope+'<h3>Example workloads</h3><p>Bars compare connection demand with the configured live listener limit. The sizing calculator uses separate reference gateway test shapes.</p>'+cards+link;
}
function launchPanel(s){
 const next=s.next_launch;
 if(!next||next.state==='unavailable')return '<div class="buildId"><small>Next start</small><b>Unknown or unavailable</b><p role="alert">Keep the current service running. Inspect the private launcher before restarting.</p></div>';
 return `<div class="buildId"><small>Next start · ${next.state==='staged'?'Change staged':'Same build'}</small>
  <b>${esc(next.version?'v'+next.version:'Unversioned')}</b><code>${esc(next.revision)}</code>
  <p>${next.launcher==='trial'?'Startup trial. The preceding launcher is selected until the candidate passes startup checks.':'Selected launcher metadata. Startup has not been verified by this status check.'}</p></div>`;
}
function softwareNotice(s){
 const last=s.history?.[0];
 if(last?.action==='different')
  return '<p role="alert">The last startup selected a different build from the one staged. A trial may have fallen back. Verify the running revision and service status before retrying.</p>';
 return '';
}
function softwarePage(){
 const s=data.software, r=softwareResult;
 const title=`<div class="titlebar"><div><h1>Software updates</h1><p>Standalone Linux preview · v${esc(appVersion)}</p></div></div>`;
 if(!s)return title+'<section class="surface"><h2>Installer required</h2><p>Run the installed preview as a regular user to manage builds. Source checkouts are read-only here.</p></section>';
 let panel='';
 if(r?.state==='busy'){
  panel='<p role="status">'+(r.operation==='status'?'Refreshing build status…':'Checking the selected build…')+'</p>';
 }else if(r?.state==='unknown'){
  panel='<h2>Update outcome unconfirmed</h2><p role="alert">'+esc(r.message)+'</p><p>Refresh the running and next-start status before another update or restart. This does not select a build or change services.</p>'+button('software:status','Refresh build status','primary');
 }else if(!s.next_launch||s.next_launch.state==='unavailable'){
  panel='<h2>Check the next-start build</h2><p>Do not restart until the launcher is available. The running version is unchanged.</p>'+button('software:status','Refresh build status','primary');
 }else if(r?.state==='restarting'||s.restart_pending){
  panel='<h2>Restart requested</h2><p role="status">The dashboard and protected services may briefly disconnect. Wait about 30 seconds, then reload and sign in. Check the running revision and service status before sending traffic.</p>'+button('software:status','Refresh build status');
 }else if(s.restart||r?.state==='restart'){
  if(s.ui_restart)panel='<h2>Restart to switch builds</h2><p>A verified change is staged. Restarting briefly interrupts protected services. If the new build fails its startup trial, the preceding build remains selected.</p>'+button('software:restart','Restart now','primary');
  else
  panel=data.managed?'<h2>Restart to switch builds</h2><p>Run <code>sudo systemctl restart pr0tect</code> and reload. For a new build, startup failure before acceptance leaves the previous build selected. Verify the running revision after restart.</p>':'<h2>Restart to switch builds</h2><p>Stop the preview with Ctrl+C, then run <code>~/.local/share/pr0tect-demo/start</code>. This discards the temporary session.</p>';
 }else if(r?.state==='review'){
  panel=`<h2>${r.operation==='install'?'Review GitHub build':'Review rollback'}</h2>
   <p>Revision <code>${esc(r.revision)}</code></p><p>Package SHA-256 <code>${esc(r.package_sha256)}</code></p>
   <p>${s.ui_restart?'Confirm to verify the GitHub package and restart the service. Expect a brief interruption; sign in again after restart.':'Confirm the revision against the one in your terminal. This runs the selected build’s gateway test and changes the next launch.'}</p>
   ${data.managed?'<p>Saved indicator rules and paused services require a compatible build. Once a change is staged, adding services, pausing, resuming and selected rule edits wait until the next build starts. Mode changes and removal remain available. Check protection after restart.</p>':''}
   ${!s.ui_restart?(data.managed?'<p>Read the code with <code>sudo journalctl -u pr0tect -n 10 --no-pager</code></p>':'')+'<label>One-time terminal code <input type="password" autocomplete="off" id="buildCode" maxlength="12"></label>':''}
   <div class="actions">${button('software:cancel','Cancel')}${button('software:'+r.operation,r.operation==='install'?'Install update':'Confirm rollback','primary')}</div>`;
 }else{
  panel=`<p role="status">${r?.state==='current'?'Installed files match the GitHub preview.':['error','limited','observed'].includes(r?.state)?esc(r.message):''}</p>
   <div class="actions">${button('software:check','Check GitHub','primary')}${s.rollback?button('software:previous','Review rollback · '+s.rollback.slice(0,10)):''}</div>`;
 }
 return title+button('versions','Version and revision history')+`<section class="surface softwarePanel"><h2>Installed software</h2>
 <div class="buildId"><small>${r?.state==='unknown'?'Last reported running build':'Running build'}</small><b>v${esc(appVersion)}</b><code>${esc(s.current)}</code></div>
 ${r?.state==='unknown'?'<p>Displayed launch metadata may be out of date.</p>':''}${launchPanel(s)}
 ${softwareNotice(s)}
 ${s.previous_unavailable?'<p role="alert">Previous package unavailable. Rollback cannot be selected.</p>':''}
 <p>agit8or1/pr0tect · ${esc(s.channel)}</p>
 <p>Manual updates trust this development branch. These builds have no independent release signature. New dependencies require a fresh installer.</p></section>
 <section class="surface softwarePanel">${r?.state==='observed'&&(s.restart_pending||s.restart||s.next_launch?.state==='unavailable')?'<p role="status">'+esc(r.message)+'</p>':''}${panel}</section>`;
}
async function softwareAction(key){
 if(!live||softwareResult?.state==='busy')return;
 if(!key)return visit('software');
 if(key==='cancel'){softwareResult=null;render();return;}
 const headers={'X-Pr0tect-Session':data.token};
 if(key==='install'||key==='rollback'){
  const code=data.software?.ui_restart?softwareResult?.ticket:$('buildCode')?.value.trim();
  if(!/^[0-9a-f]{12}$/.test(code||''))return toast(data.software?.ui_restart?'Review expired. Check GitHub again.':'Enter the 12-character code from the terminal.');
  headers['X-Pr0tect-Code']=code;
 }
 const statusOnly=key==='status';
 const mayChange=['install','rollback','restart'].includes(key);
 softwareResult={state:'busy',operation:key};render();
 try{
  const url=statusOnly?'/api/state':'/api/software/'+key;
  const res=await fetch(url,{method:statusOnly?'GET':'POST',headers,credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(statusOnly?10000:150000)});
  if(res.ok){
   const result=await res.json();
   if(statusOnly){
    if(!result.software||!['running','staged','unavailable'].includes(result.software.next_launch?.state)
      ||!/^[a-f0-9]{40}$/.test(result.software.current||''))throw Error('Build status unavailable');
    softwareResult={state:'observed',software:result.software,message:'Build status refreshed. This observation does not prove the outcome of the earlier request.'};
   }else{
    if(!result||typeof result.state!=='string')throw Error('Update response unavailable');
    softwareResult=result;
   }
   if(softwareResult.software)data.software=softwareResult.software;
   if(data.software&&softwareResult.history){
    data.software.history=softwareResult.history;
    data.software.history_error=softwareResult.history_error;
   }
  }
  else softwareResult={state:mayChange||statusOnly?'unknown':'error',message:({
   401:'Session expired. Reload and sign in again.',
   403:'Access denied. Reload the dashboard and check the admin security policy.',
   429:'Too many requests. Wait one minute and retry.'
  })[res.status]||'Update service returned HTTP '+res.status+'. The request outcome is not confirmed.'};
 }catch{softwareResult={state:mayChange||statusOnly?'unknown':'error',message:statusOnly?'Build status is unavailable. Check connectivity and retry.':'Lost contact with the dashboard. The request outcome is not confirmed.'};}
 if(page==='software')render();
}
function action(value){
 const [cmd,key]=value.split(':');
 if(cmd==='menu')return menu(!$('sidebar').classList.contains('open'));
 menu(false);
 switch(cmd){
 case 'security':securityAction(key);break;
 case 'logout':{
  const form=document.createElement('form');form.method='post';form.action='/logout';document.body.append(form);form.submit();break;
 }
 case 'software':softwareAction(key);break;
 case 'web':webAction(key,value.split(':')[2]);break;
 case 'wizard':wizardAction(key,...value.split(':').slice(2));break;
 case 'close':$('sheet').close();break;
 case 'client':loadClient();break;
 case 'clientSave':if(clientCopy)downloadLocal('client-report',key,clientCopy[key==='html'?'html':'report']);break;
 case 'templates':if(live)visit('templates');break;
 case 'planReview':previewTemplate();break;
 case 'planFileSave':if(templateReview&&reviewedPlan)downloadLocal('template-plan','json',reviewedPlan);break;
 case 'planSave':if(templateReview)downloadLocal('template-review','json',templateReview);break;
 case 'custom':case 'resetCustom':editor=null;visit('custom');break;
 case 'editCustom':editor=key;visit('custom');break;
 case 'previewCustom':customChange('preview');break;
 case 'removeCustom':customChange('preview',key);break;
 case 'commitCustom':customChange('confirm');break;
 case 'addField':
  if($('jsonFields').childElementCount>=16)return toast('A contract can have up to 16 fields.');
  $('jsonFields').insertAdjacentHTML('beforeend',fieldLine());$('jsonFields').lastElementChild.querySelector('input').focus();break;
 case 'intel':visit('intel');break;
 case 'feedProof':feedProof(Number(key));break;
 case 'feedPreview':feedAction(false);break;
 case 'feedConfirm':feedAction(true);break;
 case 'feedRecovery':feedAction(true,true);break;
 case 'buildEvidence':buildEvidence();break;
 case 'signalEvidence':signalEvidence();break;
 case 'source':sourceDetail(Number(key));break;
 case 'earliest':case 'latest':leadDetail(cmd);break;
 case 'reviewScope':reviewScope();break;
 case 'methodReplay':methodReplay();break;
 case 'decisions':decisionDetail();break;
 case 'identity':identityDetail(Number(key));break;
 case 'sizing':case 'certificates':case 'dashboard':case 'service':case 'rules':case 'honeypot':visit(cmd);break;
 case 'visit':visit(key);break;
 case 'toggle':if(!busy){draft^=1<<Number(key);render();document.querySelector('[data-action="toggle:'+key+'"]')?.focus({preventScroll:true});}break;
 case 'restore':if(!busy){draft=Number(key);visit('rules');}break;
 case 'discard':draft=data.mask;render();break;
 case 'save':changeSession(true);break;
 case 'recheck':changeSession(false);break;
 case 'sensor':sensorAction(key);break;
 case 'report':reportPreview(key);break;
 case 'evidence':evidenceDetail(key);break;
 case 'response':if(live)location.assign('/response'+(key?'#'+key:''));break;
 case 'alerts':show('Needs attention','<p>Grouped by test scenario for the selected runs. Rules are in monitor mode. Unconfigured hosts are refused at the routing boundary.</p>'+respond(rows().reverse().find(r=>r.finding))+findingRows(rows())+button('log:alerts','View individual requests'));break;
 case 'requests':log();break;
 case 'log':log(key);break;
 case 'row':rowDetail(key);break;
 case 'series':{
   const n=Number(key);
   if(hiddenSeries.has(n))hiddenSeries.delete(n);
   else if(hiddenSeries.size<2)hiddenSeries.add(n);
   else return toast('Leave one series visible.');
   drawGraph();break;
 }
 case 'theme':{
   const dark=document.documentElement.dataset.theme==='dark';
   document.documentElement.dataset.theme=dark?'light':'dark';$('theme').innerHTML=icon(dark?'moon':'sun');break;
 }
 case 'search':search();break;
 case 'test':testPicker();break;
 case 'run':runTest(key);break;
 case 'export':exportReport();break;
 case 'policy':
   show('Service policy',`<p>Atlas · IIS portal · Revision ${data.revision}. Rules are evaluated independently for each literal route.</p>`+
    data.routes.map(route=>`<h3>${esc(route.path)}</h3>`+dl([['Methods',route.methods.join(', ')],['Body limit',route.max_bytes+' bytes'],['Media type',route.content_types.join(', ')||'No body expected']])).join('')+
    button('rules','Review rules','primary'));break;
 case 'gateway':
   show('Gateway health',dl([['Environment',live?'Local lab':'Offline replay'],['TLS verification','Passed during test'],['Origin',data.origin],['Mode',controlLabel()],['Median round trip',median(rows())+' ms'],['Certificate expires',data.expires.slice(0,10)],['Ruleset',data.ruleset]])+
   '<h3>Test certificate · SHA-256</h3><div class="box"><code>'+esc(data.fingerprint)+'</code></div><p>These readings describe the recorded test runs. A median round trip includes both TLS connections.</p>'+button('sizing','Sizing wizard')+' '+button('test',live?'Run test':'Replay test','primary'));break;
 case 'rule':ruleView(key);break;
 case 'outcomes':
   show('Request outcomes','<p>Each request contributes to exactly one category. Monitor rules record matches. An administrator can pause forwarding separately.</p>'+
     ['No route rule matched. The origin received the request.','One or more rules matched. The request was forwarded.','The host was outside the service or an administrator paused the request.'].map((desc,i)=>lineItem('log:'+groups[i+1],icon(symbols[i+1]),labels[i+1]+' · '+groupCount(rows(),i+1),desc)).join('')+
     (rows().some(r=>kind(r)==='gap')?button('log:gap','Inspection gaps'):''));break;
 case 'versions':show('Version and revision history',versionPanel());break;
 case 'hardware':
   show('Hardware and capacity', hardwarePanel(data.machine));break;
 case 'about':
   if(data.managed){
    show('About pr0tect',`<div class="buildId"><small>Running version</small><b>v${esc(appVersion)}</b></div>
     <p>Private web service listeners and administration. The separate demo lab uses synthetic traffic.</p>
     <div class="actions">${button('hardware','Hardware and capacity','primary')}${button('versions','Version history')}${button('software','Software updates')}</div>`);break;
   }
   show('About this demo',`<p>${live?'This local demo sends fixed HTTPS requests through pr0tect to a private test origin. Stop it with Ctrl+C in your terminal.':'This self-contained preview uses recorded results from the pr0tect loopback lab. Replaying a scenario reuses its captured result and timing. Reload the file to reset.'}</p><p>Atlas is a fictional customer. The charts show requests per test run. Each card opens the underlying records, and the activity legend toggles individual series.</p><p>Optional JSON contracts check fields on selected endpoints. A successful request does not establish protection against a vulnerability.</p>`+button('test',live?'Run test':'Replay test','primary'));break;
 }
}
/*@@SIZING@@*/
const planner=sizingWizard($('workspacePage'),data.machine);
if(data.managed){
 const about=document.querySelector('.navItem[data-action="about"]');
 if(about){about.title='About pr0tect';about.querySelector('span').textContent='About pr0tect';}
}
/*@@REVIEW@@*/
/*@@WIZARD@@*/
/*@@CUSTOM@@*/
/*@@CUSTOMER@@*/
document.addEventListener('click',event=>{
 const element=event.target.closest('[data-action]');
 if(element?.dataset.action==='dropField'){element.closest('.customField').remove();return;}
 if(element)action(element.dataset.action);
});
$('sheet').addEventListener('click',event=>{
 if(event.target===$('sheet')&&event.clientX<$('sheet').getBoundingClientRect().left)$('sheet').close();
});
document.addEventListener('keydown',event=>{
 if((event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k'&&!['web','webAdd'].includes(page)){event.preventDefault();search();}
 if(event.key==='Escape')menu(false);
});
$('range').addEventListener('change',e=>{windowSize=Number(e.target.value);render();});
if(data.web){
 page='web';
 $('dashboard').querySelector('h1').textContent='Demo lab';
 $('navigation').setAttribute('aria-label','Navigation');
}
render();
if(window.ResizeObserver)new ResizeObserver(drawGraph).observe($('graph'));
else window.addEventListener('resize',drawGraph);
})();
