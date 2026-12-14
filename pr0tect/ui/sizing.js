// Shared by the dashboard and the disconnected planner. Only numerical planning data leaves this module on export.
const VM_PRESETS = {
 small:   ['Small office', 25, 12, 1, 2, 4, 16],
 office:  ['Business', 80, 30, 2, 4, 8, 32],
 large:   ['High traffic', 800, 120, 2, 40, 128, 64]
};
const VM_FIELDS = {
 users:['Active users at peak',1,1000000], rpm:['Requests per user / min',1,6000],
 sockets:['TLS connections per user',1,100], rate:['Peak requests / second',1,10000000],
 connections:['Open TLS connections',1,10000000], margin:['Growth allowance',0,200,'%'],
 transfer:['Request + response',1,1048576,'KiB'], cpu:['Available vCPUs',1,4096],
 ram:['Available RAM',1,65536,'GiB'], duty:['Average load vs. peak',1,100,'%'],
 days:['Log retention',1,3650,'days'], bytes:['Bytes per log event',64,1048576,'B'],
 testCpu:['vCPUs per process',1,4096], testRam:['RAM per process',1,65536,'GiB'],
 testRate:['Measured requests / sec',1,10000000], testConn:['Tested TLS connections',1,200]
};
function sizingDefaults(name) {
 const [,users,rpm,sockets,cpu,ram,transfer]=VM_PRESETS[name];
 return {source:'users', users,rpm,sockets,rate:Math.ceil(users*rpm/60),connections:users*sockets,
  margin:25,transfer,cpu,ram,duty:15,days:30,bytes:1024,custom:false,
  testCpu:4,testRam:8,testRate:250,testConn:200};
}
function sizingFields(input) {
 return [[...(input.source==='users'?['users','rpm','sockets']:['rate','connections']),'margin','transfer'],
         ['cpu','ram','duty','days','bytes',...(input.custom?['testCpu','testRam','testRate','testConn']:[])]];
}
function sizeGateway(input) {
 const errors={}, values={source:input.source,custom:input.custom};
 if(!['users','direct'].includes(input.source)||typeof input.custom!=='boolean')throw new Error('Invalid workload');
 for(const key of sizingFields(input).flat()){
   const [label,lo,hi]=VM_FIELDS[key], raw=input[key], value=Number(raw);
   if(!['string','number'].includes(typeof raw)||!/^[0-9]+$/.test(String(raw))||!Number.isSafeInteger(value)||value<lo||value>hi){
     errors[key]=label+' must be a whole number from '+lo+' to '+hi+'.';
   }else values[key]=value;
 }
 if(Object.keys(errors).length)return {errors};
 const byUser=values.source==='users', scale=100+values.margin;
 const peakPerMin=byUser?values.users*values.rpm:60*values.rate;
 const peakConnections=byUser?values.users*values.sockets:values.connections;
 const rps=Math.ceil(peakPerMin*scale/6000), connections=Math.ceil(peakConnections*scale/100);
 // Reference shapes are hypotheses for load testing. Increasing the allocation never raises a process ceiling.
 const compact=rps<=50&&connections<=40;
 const reference=values.custom?
   {name:'Your measurement',cpu:values.testCpu,ram:values.testRam,rate:values.testRate,connections:values.testConn}:
   compact?{name:'Small test',cpu:2,ram:4,rate:50,connections:40}:
           {name:'Standard test',cpu:4,ram:8,rate:250,connections:200};
 const byRate=Math.ceil(rps/reference.rate), byConnections=Math.ceil(connections/reference.connections);
 const count=Math.max(byRate,byConnections), cpu=count*reference.cpu, ram=count*reference.ram;
 // Mirror pool.worker_count separately from the workload estimate.
 const workers=Math.max(1,Math.min(128,Math.floor(values.cpu/4),Math.floor(values.ram/8)));
 const pool={workers,defaultLimit:32*workers,maxLimit:200*workers,
   perWorker:Math.ceil(connections/workers),workerShortfall:Math.max(0,count-workers)};
 const limits=[];
 if(values.cpu<cpu)limits.push('cpu');
 if(values.ram<ram)limits.push('ram');
 if(connections>200)limits.push('connection-limit');
 else if(connections>32)limits.push('above-default');
 if(count>1)limits.push('parallelism-unverified');
 const roundUp=n=>Math.ceil(n*100)/100;
 const transferMbps=roundUp(rps*values.transfer*8192/1e6);
 const dailyEvents=rps*864*values.duty;
 const logGiB=roundUp(dailyEvents*values.days*values.bytes/1073741824);
 return {schema:'pr0tect-vm-plan-v1',inputs:values,reference,
   demand:{peakRequestsPerMinute:peakPerMin,peakConnections,rps,connections,transferMbps,dailyEvents,logGiB},
   estimate:{byRate,byConnections,count,cpu,ram,limits},pool,approved:false,
   scope:'Planning estimate only. A single process allows up to 200 connections, 32 by default. Parallel capacity is unverified.',
   assumptions:'One event per request. External storage is uncompressed before indexing or replication. Payload bandwidth is for one proxy leg. Retest the workload and latency on the intended VM.'};
}

function sizingWizard(root, host) {
 const fmt=n=>n.toLocaleString('en-US',{maximumFractionDigits:2});
 const safe=s=>/^[0-9]+$/.test(String(s))?String(s):'';
 const symbols={
  cpu:'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3M19 9h3m-3 6h3',
  ram:'M2 7h20v10H2zM6 17v2m4-2v2m4-2v2m4-2v2M6 10v3m4-3v3m4-3v3m4-3v3',
  small:'M4 21V10l8-7 8 7v11H4Zm6 0v-7h4v7',
  office:'M5 21V3h10v18M15 9h5v12H3M8 7h.5m3 0h.5M8 11h.5m3 0h.5M8 15h.5m3 0h.5',
  large:'M3 4h18v6H3zM3 14h18v6H3zM6 7h.2M9 7h.2M6 17h.2M9 17h.2M15 7h3m-3 10h3',
  next:'M4 12h15m-6-6 6 6-6 6',back:'M20 12H5m6-6-6 6 6 6',done:'m5 12 4 4L19 6',
  save:'M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5',reset:'M3 4v6h6M3 10a9 9 0 1 1 2 8',
  warn:'M12 3 2 21h20L12 3Zm0 7v4m0 3v.2',info:'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 11v6m0-10v.1'
 };
 const ico=k=>`<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="${symbols[k]}"/></svg>`;
 const btn=(k,label,cls='',more='')=>`<button type="button" data-sz="${k}" class="${cls}" ${more}>${label}</button>`;
 const toggle=(k,label,on,cls='')=>btn(k,label,cls,`aria-pressed="${on}"`);
 let form=sizingDefaults('small'), page=0, example='small';
 const field=key=>{
  const [label,min,max,unit]=VM_FIELDS[key];
  return `<label class="sz-field"><span>${label}</span><span class="sz-entry"><input id="sz-${key}" data-sz-field="${key}" type="number" inputmode="numeric" min="${min}" max="${max}" step="1" required autocomplete="off" aria-describedby="sz-message" value="${safe(form[key])}">${unit?`<small>${unit}</small>`:''}</span></label>`;
 };
 const group=keys=>`<div class="sz-fields">${keys.map(field).join('')}</div>`;
 function demand(){
  return `<h2>What’s your busiest period?</h2><p class="sz-note">A preset sets example traffic and VM specs. You can edit both.</p>
  <div class="sz-presets">${Object.entries(VM_PRESETS).map(([key,[label,users]])=>
   toggle('preset-'+key,ico(key)+`<b>${label}</b><small>${users} active users</small>`,example===key)).join('')}</div>
  <div class="sz-mode">${toggle('users','By active users',form.source==='users')}${toggle('direct','By measured traffic',form.source==='direct')}</div>
  ${group(sizingFields(form)[0])}
  <div class="sz-hint">${ico('info')}<span>${form.source==='users'?'Count people using the service at the same time. Include background requests.':'Use peak requests and simultaneous open TLS connections from your logs.'} Transfer size is the average combined payload per request.</span></div>`;
 }
 function machine(){
  const detected=host && Number.isInteger(host.cpu) && Number.isInteger(host.ram);
  const usable=detected&&host.cpu>=1&&host.cpu<=4096&&host.ram>=1&&host.ram<=65536;
  return `<h2>Compare your VM</h2><p class="sz-note">Enter resources available to pr0tect after reserving capacity for other services.</p>
  ${usable?btn('detect',ico('cpu')+`Use detected limits · ${fmt(host.cpu)} vCPU / ${fmt(host.ram)} GiB`,'sz-link'):
    detected?'<p class="sz-note">Detected limits are outside the planner range. Verify your VM allocation.</p>':''}
  ${group(['cpu','ram'])}
  <h3>External audit storage</h3>
  ${group(['duty','days','bytes'])}
  <div class="sz-hint">${ico('info')}<span>One event per request. The gateway keeps the latest 1,000 requests per service. Plan longer retention separately.</span></div>
  ${toggle('custom',ico('cpu')+(form.custom?'Use reference targets':'Use my own benchmark'),form.custom,'sz-link')}
  ${form.custom?`<p class="sz-note">Enter one process’s measured allocation and sustained load at acceptable latency. Use the same TLS and traffic mix.</p>${group(['testCpu','testRam','testRate','testConn'])}`:''}`;
 }
 function review(plan){
  if(plan.errors)return '<h2>Review your inputs</h2>';
  const {inputs:v,reference:t,demand:d,estimate:e}=plan;
  const reason=e.byRate===e.byConnections?'rate and connections':e.byRate>e.byConnections?'request rate':'concurrent connections';
  const data=[
   ['Peak before growth',fmt(d.peakRequestsPerMinute/60)+' req/s · '+fmt(d.peakConnections)+' connections'],
   ['Growth allowance',v.margin+'%'],
   ['Per-process test profile',fmt(t.cpu)+' vCPU · '+fmt(t.ram)+' GiB'],
   ['Per-process comparison',fmt(t.rate)+' req/s · '+fmt(t.connections)+' connections'],
   ['Processes by rate / connections',fmt(e.byRate)+' / '+fmt(e.byConnections)],
   ['Workers with automatic sizing',fmt(plan.pool.workers)],
   ['Connections needed per worker',fmt(plan.pool.perWorker)+' with even distribution'],
   ['Daily audit events',fmt(d.dailyEvents)],
   ['External storage',fmt(d.logGiB)+' GiB over '+fmt(v.days)+' days']
  ];
  return `<h2>Test plan</h2><p class="sz-note">${fmt(e.count)} ${e.count===1?'process':'processes'} to test, based on ${reason}.</p>
   <dl class="sz-breakdown">${data.map(([k,v])=>`<div><dt>${k}</dt><dd>${v}</dd></div>`).join('')}</dl>
   <h3>Before rollout</h3>
   <ol class="sz-checks"><li>Replay the same TLS mix at ${fmt(d.rps)} req/s across ${fmt(d.connections)} open connections. Include fresh handshakes and uploads.</li>
   <li>Compare inspection on and off. Check added p95 ≤ 5 ms and p99 ≤ 15 ms for reads and JSON, plus CPU, memory and audit loss.</li>
   <li>Repeat on the intended VM with competing workloads and recovery tests. ${e.count>1?'Verify traffic distribution, policy consistency and audit isolation across processes.':''}</li></ol>`;
 }
 function forecast(plan){
  if(plan.errors)return `<div class="sz-problem">${ico('warn')} Enter valid values to see your estimates.</div>`;
  const {inputs:v,reference:t,demand:d,estimate:e}=plan;
  const missing=e.limits.includes('cpu')||e.limits.includes('ram');
  const network=d.transferMbps>=1000?fmt(d.transferMbps/1000)+' Gbps':fmt(d.transferMbps)+' Mbps';
  function meter(label,key,unit){
   const need=e[key],available=v[key],diff=available-need;
   return `<div class="sz-meter ${diff<0?'sz-red':''}">
    <div>${ico(key)}<b>${label}</b><span>${fmt(need)} / ${fmt(available)} ${unit}</span></div>
    <div class="sz-track"><span style="width:${Math.min(100,100*need/available)}%"></span></div>
    <small>${diff===0?'No spare allocation':fmt(Math.abs(diff))+' '+unit+(diff<0?' short':' spare')}</small></div>`;
  }
  const pool=plan.pool;
  const advice=e.count>128?'The estimate exceeds the 128-worker ceiling for one pool.':
   pool.perWorker>200?'The automatic pool cannot admit this many connections.':
   pool.workerShortfall?'The estimate calls for '+fmt(pool.workerShortfall)+' more workers than automatic sizing selects.':
   pool.perWorker>32?'Test at least '+fmt(pool.perWorker)+' connections per worker with even distribution.':
   'The default per-worker limit covers the planned connections.';
  const caveat=d.connections>200?`This exceeds the 200-connection limit per process. Additional cores alone cannot raise that limit.`:
   e.count>1?'The workload exceeds one test profile. Multiple processes need separate validation.':
   d.connections>32?'Above the default 32 connections. Test an explicit limit before using this workload.':'Within the default 32-connection limit. Verify response times on the intended VM.';
  return `<div class="sz-hero">
   <div class="sz-eyebrow">Test allocation <span>${t.name}</span></div>
   <div class="sz-big"><div>${fmt(e.cpu)} <small>vCPU</small></div><div>${fmt(e.ram)} <small>GiB RAM</small></div></div>
   <div class="sz-caption">${fmt(e.count)} × ${fmt(t.cpu)} vCPU / ${fmt(t.ram)} GiB ${e.count>1?'· Unverified scaling':'· One process'}</div></div>
   <div class="sz-pad">
   <div class="sz-stats">${[['Target req/s',fmt(d.rps)],['Open TLS connections',fmt(d.connections)],['Payload per leg',network],[v.days+'-day external logs',fmt(d.logGiB)+' GiB']].map(([k,x])=>`<div><span>${k}</span><b>${x}</b></div>`).join('')}</div>
   <div class="sz-together"><h3>VM comparison</h3><span class="sz-tag ${missing?'sz-red':''}">${missing?'Shortfall':'Resources fit'}</span></div>
   ${meter('Compute','cpu','vCPU')}${meter('Memory','ram','GiB')}
   <div class="sz-together"><h3>Automatic sizing</h3><span class="sz-tag ${pool.workerShortfall?'sz-red':''}">${fmt(pool.workers)} ${pool.workers===1?'worker':'workers'}</span></div>
   <p class="sz-note">${fmt(pool.defaultLimit)} connections by default · ${fmt(pool.maxLimit)} maximum. ${advice}</p>
   <div class="sz-alert ${e.limits.length?'':'sz-neutral'}">${ico(e.limits.length?'warn':'info')}<span>${caveat}</span></div></div>`;
 }

 function update(){
  const result=sizeGateway(form);
  const errors=result.errors||{}, current=sizingFields(form)[page]||[];
  for(const key of current){
   root.querySelector('#sz-'+key)?.setAttribute('aria-invalid', String(Boolean(errors[key])));
  }
  const first=current.find(key=>errors[key]);
  root.querySelector('#sz-message').textContent=first?errors[first]:'';
  root.querySelector('#sz-preview').innerHTML=forecast(result);
 }
 function open(focus=false){
  const result=sizeGateway(form);
  const steps=['Traffic','VM & logs','Review'];
  const next=page===2?btn('download',ico('save')+'Save plan','sz-next'):btn('next',(page?'Review plan':'VM & logs')+ico('next'),'sz-next');
  root.innerHTML=`<div class="sz-page">
   <div class="sz-together sz-title"><div><h1 tabindex="-1">Sizing wizard</h1><span>Plan a gateway load test. Nothing is applied to your VM.</span></div>${btn('reset',ico('reset')+'Reset','sz-link')}</div>
   <div class="sz-body"><div class="sz-box sz-form">
    <div class="sz-steps">${steps.map((name,i)=>btn('step-'+i,`<span>${i<page?ico('done'):i+1}</span>${name}`,i<=page?'sz-past':'',i===page?'aria-current="step"':i>page?'disabled':'')).join('')}</div>
    <div class="sz-pad">${[demand,machine,review][page](result)}<div id="sz-message" role="alert"></div></div>
    <div class="sz-controls">${page?btn('back',ico('back')+'Back','sz-link'):'<span>Step 1 of 3</span>'}
     ${page===2?btn('print','Print / PDF','sz-link'):''}${next}</div>
   </div><div class="sz-box" id="sz-preview" aria-live="polite" aria-atomic="true">${forecast(result)}</div></div>
   <details class="sz-details" ${page===2?'open':''}><summary>How the estimate works</summary>
   <p>Peak requests per second = active users × requests per minute ÷ 60. Open connections = active users × connections per user. Measured traffic replaces both inputs. Growth is added once and each total rounds up.</p>
   <p>The gateway defaults to one process. Optional automatic sizing selects one worker per four available vCPUs and eight GiB of RAM, rounded down to the tighter limit (1–128). The workload estimate is independent of that selection.</p>
   <p>Unless you provide a benchmark, we compare both totals with a small test (2 vCPU, 4 GiB, 50 req/s, 40 connections) or a standard test (4 vCPU, 8 GiB, 250 req/s, 200 connections). Divide by each test limit, round up and use the larger process count. The totals assume perfect distribution, exclude OS and failover reserves and do not promise throughput. The shared lab missed latency targets.</p>
   <p>Payload excludes protocol overhead. Storage is uncompressed, before indexes, backups or replication. Longer retention requires an external sink. Inputs stay in this tab unless you save or print the plan.</p></details>
   </div>`;
  if(result.errors)update();
  if(focus){
   root.querySelector('h1')?.focus({preventScroll:true});
   window.scrollTo({top:0});
  }
 }
 root.addEventListener('input',event=>{
  const key=event.target.dataset.szField;
  if(!sizingFields(form)[page]?.includes(key))return;
  form[key]=event.target.value;
  if(page===0){
   example=null;
   root.querySelectorAll('.sz-presets button').forEach(item=>item.setAttribute('aria-pressed','false'));
  }
  update();
 });
 root.addEventListener('click',event=>{
  const code=event.target.closest('[data-sz]')?.dataset.sz;
  if(!code)return;
  const [action,arg]=code.split('-');
  if(action==='next'){
   const errors=sizeGateway(form).errors||{};
   const invalid=sizingFields(form)[page].find(key=>errors[key]);
   if(invalid){update();root.querySelector('#sz-'+invalid).focus();return;}
   page++;
  }else if(action==='back')page--;
  else if(action==='step'&&Number(arg)<=page)page=Number(arg);
  else if(action==='reset'||action==='preset'){
   example=arg||'small';form=sizingDefaults(example);page=0;
  }else if(action==='users'||action==='direct'){
   form.source=action;example=null;
  }else if(action==='custom')form.custom=!form.custom;
  else if(action==='detect'&&host){form.cpu=host.cpu;form.ram=host.ram;}
  else if(action==='print'&&page===2){window.print();return;}
  else if(action==='download'&&page===2){
   const result=sizeGateway(form);
   if(result.errors)return;
   const url=URL.createObjectURL(new Blob([JSON.stringify(result,null,2)],{type:'application/json'}));
   const link=document.createElement('a');link.href=url;link.download='pr0tect-vm-plan.json';link.click();
   setTimeout(()=>URL.revokeObjectURL(url),5000);
   return;
  }else return;
  open(['back','next','step','reset'].includes(action));
  if(['custom','users','direct','detect','preset'].includes(action))root.querySelector(`[data-sz="${code}"]`)?.focus({preventScroll:true});
 });
 return {open};
}
