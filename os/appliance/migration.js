// Read only a narrow IPv4 subset. Never send the DOM or original export to the appliance.
function translateBackup(xml){
 const need=(ok,msg='unsupported value')=>{if(!ok)throw Error(msg)};
 need(xml.length<=8388608&&!/<!DOCTYPE|<!ENTITY|\x00|<\?(?!xml\s)/i.test(xml),'Use a plain UTF-8 XML export without DTDs or external references.');
 const doc=new DOMParser().parseFromString(xml,'application/xml'),root=doc.documentElement;
 need(['pfsense','opnsense'].includes(root.tagName)&&!doc.querySelector('parsererror'),'Expected an unencrypted pfSense or OPNsense XML backup.');
 const nodes=doc.getElementsByTagName('*');
 need(nodes.length<80000,'Export too complex. Exclude statistics.');
 for(const node of nodes)need(!node.namespaceURI,'XML namespaces are unsupported.');
 const all=(p,k)=>Array.from(p?.children||[]).filter(e=>e.tagName===k);
 function one(p,k){const v=all(p,k);need(v.length<=1,'Duplicate XML field');return v[0]}
 function val(p,k){const e=one(p,k);need(!e?.childElementCount,'Nested field');return e?.textContent.trim()||''}
 const flag=(p,k)=>!!one(p,k)&&!['0','no','false','off'].includes(val(p,k).toLowerCase());
 const disabled=e=>flag(e,'disabled')||['0','false'].includes(val(e,'enabled'));
 function ip(s){
  const b=s.split('.');need(b.length===4&&b.every(v=>/^(0|[1-9]\d{0,2})$/.test(v)&&+v<=255),'Expected IPv4');return s
 }
 function cidr(s,network=true){
  const [addr,bits='32',...extra]=s.split('/');
  need(!extra.length&&/^([0-9]|[12][0-9]|3[0-2])$/.test(bits),'Invalid prefix');
  const n=ip(addr).split('.').map((v,i)=>+v & (255<<Math.max(0,Math.min(8,8*i+8-bits)))).join('.');
  return (network?n:addr)+'/'+bits
 }
 function port(s){need(/^[1-9]\d{0,4}$/.test(s)&&+s<=65535,'Invalid port');return +s}
 const warnings=[],c={rules:[],forwards:[],aliases:Object.create(null),nat:false,advanced:{ports:Object.create(null),vlans:[],records:[]}};
 const a=c.advanced,ifs=one(root,'interfaces'),lan=one(ifs,'lan'),wan=one(ifs,'wan'),op=one(root,'OPNsense');
 need(lan&&wan&&!disabled(lan)&&!disabled(wan),'Full export with WAN and LAN required.');
 function device(e){return cidr(val(e,'ipaddr')+'/'+val(e,'subnet'),false)}
 c.lanIP=device(lan);
 const network=cidr(c.lanIP);
 const backups=[],routes=[];
 const gateways=[...all(one(root,'gateways'),'gateway_item'),...all(one(op,'Gateways'),'gateway_item')];
 need(ifs.childElementCount<=128&&gateways.length<=128&&(one(root,'vlans')?.childElementCount||0)<=256,'Excessive interface or gateway count.');
 const gw=val(wan,'gateway');
 a.dhcpWAN=val(wan,'ipaddr')==='dhcp';
 if(!a.dhcpWAN){
  c.wanIP=device(wan);
  const matches=gateways.filter(g=>!disabled(g)&&val(g,'interface')==='wan'&&(!gw||val(g,'name')===gw)&&val(g,'ipprotocol')!=='inet6');
  try{c.gateway=ip(matches.length===1?val(matches[0],'gateway'):gw)}catch{warnings.push('Enter the WAN gateway manually.')}
 }else warnings.push('Dynamic WAN needs an isolated DHCP test before use.');
 const mode=val(one(one(root,'nat'),'outbound'),'mode');
 c.nat=['automatic','automatic_outbound_nat','auto'].includes(mode);
 if(!c.nat)warnings.push('Outbound NAT left off. Review source NAT policy.');
 const zones=new Map([['lan',{name:'LAN',net:network}]]);
 for(const e of ifs.children){
  if(e===wan||e===lan||disabled(e))continue;
  try{
   const gwName=val(e,'gateway'),key=e.tagName;
   const next=gateways.filter(g=>val(g,'interface')===key&&!disabled(g)&&val(g,'ipprotocol')!=='inet6'&&(!gwName||gwName===val(g,'name')));
   if(/^opt\d+$/.test(key)&&next.length===1&&!all(one(root,'vlans'),'vlan').some(v=>val(v,'vlanif')===val(e,'if'))){
    need(backups.length<3);
    backups.push({key,address:device(e),gateway:ip(val(next[0],'gateway'))});
    continue
   }
   const tag=all(one(root,'vlans'),'vlan').find(v=>val(v,'vlanif')===val(e,'if')&&val(v,'if')===val(lan,'if'));
   need(tag&&val(e,'if')&&/^opt\d+$/.test(e.tagName));
   const zone={name:e.tagName.toUpperCase(),tag:port(val(tag,'tag')),address:device(e),relay:''};
   need(zone.tag<=4094);a.vlans.push(zone);zones.set(e.tagName,{name:zone.name,net:cidr(zone.address)})
  }catch{warnings.push('Additional interface omitted. Recreate extra WANs and unsupported trunks manually.')}
 }
 const routeNodes=[...all(one(root,'staticroutes'),'route'),...all(one(op,'routes'),'route')];
 need(routeNodes.length<=256,'Too many route entries');
 for(const [i,r] of routeNodes.entries()){
  if(disabled(r))continue;
  try{
   const target=val(r,'gateway'),dest=val(r,'network');
   const match=gateways.filter(g=>!disabled(g)&&target&&target===val(g,'name'));
   need(match.length===1&&cidr(dest)===cidr(dest,false)&&!dest.endsWith('/0'));
   const key=val(match[0],'interface');
   need(key==='wan'||backups.some(w=>w.key===key));
   routes.push({key,dest:cidr(dest),via:ip(val(match[0],'gateway'))})
  }catch{warnings.push('Static route '+(i+1)+' omitted. Confirm network and gateway.')}
 }
 const aliases=[...all(one(root,'aliases'),'alias'),...all(one(one(op,'Firewall'),'Alias')?.querySelector('aliases'),'alias')];
 need(aliases.length<=4096,'Too many aliases');
 const names=new Set();
 for(const [i,e] of aliases.entries()){
  if(disabled(e))continue;
  const name=val(e,'name');
  need(!names.has(name),'Duplicate alias names require manual review.');names.add(name);
  try{
   const type=val(e,'type'),items=(val(e,'address')||val(e,'content')).split(/[\s,]+/);
   need(/^[A-Za-z][A-Za-z0-9_]{0,23}$/.test(name)&&items.length<=32);
   if(type==='port'){
    const values=items.flatMap(item=>{
     const ends=item.split(/[:-]/).map(port);
     need(ends.length<=2&&ends.at(-1)>=ends[0]&&ends.at(-1)-ends[0]<32);
     return Array.from({length:ends.at(-1)-ends[0]+1},(_,j)=>ends[0]+j)
    });
    need(values.length<=32);a.ports[name]=values
   }
   else{need(['host','network'].includes(type));c.aliases[name]=items.map(s=>{const v=cidr(s);need(v===cidr(s,false));return v})}
  }catch{warnings.push('Alias '+(i+1)+' omitted. Check nested names, ranges and dynamic sources.')}
 }
 function endpoint(e,zone,source){
  need(e&&Array.from(e.children).every(x=>['network','address','any','port'].includes(x.tagName)));
  need(['network','address','any'].filter(k=>one(e,k)).length===1);
  if(source)need(!val(e,'port'));
  if(one(e,'any'))return source?zone.net:'0.0.0.0/0';
  if(one(e,'network')){need(zones.has(val(e,'network')));return zones.get(val(e,'network')).net}
  const v=val(e,'address');
  if(Object.hasOwn(c.aliases,v))return '@'+v;
  need(cidr(v)===cidr(v,false));return cidr(v)
 }
 let unsafe=!!op?.querySelector('Firewall Filter rules rule, Firewall Filter rules Rule, Firewall FilterRules rule');
 if(unsafe)warnings.push('New-format OPNsense firewall rules require manual review.');
 const fields='type interface ipprotocol protocol source destination descr tracker created updated log direction quick statetype disabled enabled uuid category identifier'.split(' ');
 const rules=all(one(root,'filter'),'rule');
 need(rules.length<2049&&aliases.length<4097,'Split the export into smaller sections.');
 for(const [i,r] of rules.entries()){
  if(disabled(r)||val(r,'ipprotocol')==='inet6'){warnings.push('Rule '+(i+1)+' disabled or IPv6 only.');continue}
  try{
   const z=zones.get(val(r,'interface')),action=val(r,'type'),dst=one(r,'destination');
   need(z&&['pass','block','reject'].includes(action));
   need(Array.from(r.children).every(e=>fields.includes(e.tagName)));
   need(['','in'].includes(val(r,'direction'))&&['','inet','inet46'].includes(val(r,'ipprotocol')));
   need(!one(r,'quick')||flag(r,'quick'));need(['','keep state','keep'].includes(val(r,'statetype')));
   const protocol=val(r,'protocol')||'any',p=val(dst,'port');
   need(['tcp','udp','tcp/udp','icmp','any'].includes(protocol));
   const base={zone:z.name,to:'WAN',source:endpoint(one(r,'source'),z,true),dest:endpoint(dst,z,false),
    action:action==='pass'?'accept':'drop',port:p?(Object.hasOwn(a.ports,p)?'@'+p:port(p)):null,log:flag(r,'log')};
   need(!p||protocol.includes('tcp')||protocol==='udp');
   if(action==='reject')warnings.push('Rule '+(i+1)+' reject becomes silent drop.');
   for(const proto of protocol.split('/'))c.rules.push({...base,proto})
  }catch{unsafe=true;warnings.push('Rule '+(i+1)+' requires manual review. Check interfaces, policy routing, negation and schedules.')}
 }
 if(unsafe||c.rules.length>64){
  warnings.push('Filter translation incomplete. All pass and block rules withheld to preserve default deny.');
  c.rules=[]
 }
 const forwards=all(one(root,'nat'),'rule');
 for(const [i,f] of forwards.entries()){
  if(disabled(f))continue;
  try{
   const dst=one(f,'destination'),src=one(f,'source'),proto=val(f,'protocol');
   need(val(f,'interface')==='wan'&&['tcp','udp'].includes(proto)&&val(dst,'network')==='wanip');
   need(!one(f,'nordr')&&!one(f,'nosync')&&!one(f,'schedule')&&!one(dst,'not')&&(!src||!one(src,'not')));
   const source=src?endpoint(src,{net:'0.0.0.0/0'},true):'0.0.0.0/0';
   need(!source.startsWith('@')&&!val(src,'port'));
   const external=port(val(dst,'port'));
   c.forwards.push({proto,source,external,host:ip(val(f,'target')),internal:port(val(f,'local-port')||String(external))})
  }catch{warnings.push('NAT mapping '+(i+1)+' omitted.')}
 }
 const dns=[];
 for(const d of all(one(root,'system'),'dnsserver'))try{dns.push(ip(d.textContent.trim()))}catch{warnings.push('Non-IPv4 DNS server omitted.')}
 if(dns.length)c.dns=[...new Set(dns)].slice(0,3);
 if(dns.length>3)warnings.push('DNS limited to three upstreams.');
 const d=one(one(root,'dhcpd'),'lan');
 if(flag(d,'enable')){
  try{
   need(c.dns&&(!val(d,'gateway')||val(d,'gateway')===val(lan,'ipaddr'))&&!all(d,'dnsserver').length);
   const range=one(d,'range');
   c.dhcp={start:ip(val(range,'from')),end:ip(val(range,'to')),minutes:Math.floor(Number(val(d,'defaultleasetime')||7200)/60),
    reservations:all(d,'staticmap').map(r=>({mac:val(r,'mac'),address:ip(val(r,'ipaddr'))}))}
  }catch{warnings.push('DHCP omitted. Check DNS, pool, static reservations and custom gateway.')}
 }
 for(const r of all(one(root,'unbound'),'hosts')){
  try{const name=(val(r,'host')+'.'+val(r,'domain')).toLowerCase();need(/^[a-z0-9.-]+$/.test(name));a.records.push({name,address:ip(val(r,'ip'))})}
  catch{warnings.push('Unsupported host override omitted.')}
 }
 if(op?.querySelector('Kea, Dnsmasq, unboundplus'))warnings.push('Check modern DHCP and DNS service settings separately. Only legacy LAN DHCP and Unbound host records are translated.');
 if(!c.dns&&a.records.length){a.records=[];warnings.push('Set DNS before adding host records.')}
 const label=e=>val(e,'if').replace(/[^a-z0-9_.:-]/gi,'').slice(0,32);
 return {vendor:root.tagName==='pfsense'?'pfSense':'OPNsense',wan:label(wan),lan:label(lan),config:c,warnings,backups,routes}
}

let migration=null;
function clearMigration(){
 migration=null;$('migrationSetup').hidden=true;$('migrationFile').value='';
 $('migrationReport').textContent='';$('migrationAck').checked=false;
 $('mapExtras').replaceChildren();
 for(const id of ['migrationRoutes','migrationRules','migrationNAT','migrationDHCP'])$(id).checked=false
}
$('migrationReset').onclick=clearMigration;
$('migrationFile').onchange=()=>task(async()=>{
 const file=$('migrationFile').files[0];clearMigration();
 if(!file)return;
 if(!state||state.role==='viewer'||until||dirty)throw Error('Use an administrator session with no pending edits or trial.');
 if(file.size>8388608)throw Error('Use an XML file under 8 MiB, excluding statistics.');
 const parsed=translateBackup(new TextDecoder('utf-8',{fatal:true}).decode(await file.arrayBuffer()));
 const c=parsed.config;
 migration={...parsed,revision:state.revision};
 for(const k of ['wan','lan']){
  const selector=$('map'+k);
  selector.replaceChildren(new Option('Choose target NIC',''));
  for(const n of state.nics)if(k==='lan'||n.name!==state.mgmt.split('.')[0])selector.add(new Option(n.name+' · '+n.mac,n.name))
 }
 for(const backup of parsed.backups){
  const select=el('select'),label=el('label');
  select.dataset.wan=backup.key;select.add(new Option('Omit this WAN',''));
  for(const n of state.nics)if(n.name!==state.mgmt.split('.')[0])select.add(new Option(n.name+' · '+n.mac,n.name));
  label.textContent=backup.key+' · '+backup.address+' via '+backup.gateway;
  label.append(select);$('mapExtras').append(label)
 }
 $('migrationRoutes').disabled=!parsed.routes.length;
 txt('migrationVendor',parsed.vendor+' · WAN '+parsed.wan+' → LAN '+parsed.lan);
 $('migrationGateway').value=c.gateway||'';$('migrationGateway').disabled=c.advanced.dhcpWAN;
 $('migrationRules').disabled=!c.rules.length;$('migrationNAT').disabled=!c.forwards.length;$('migrationDHCP').disabled=!c.dhcp;
 txt('migrationReport',[c.rules.length+' outbound rules · '+c.forwards.length+' inbound mappings · '+Object.keys(c.aliases).length+' aliases · '+c.advanced.vlans.length+' VLANs',
 ...parsed.warnings,JSON.stringify({network:c,optionalWANs:parsed.backups,optionalRoutes:parsed.routes},null,2)].join('\n'));
 $('migrationSetup').hidden=false
});
$('migrationLoad').onclick=()=>task(async()=>{
 if(!migration||until||dirty||state.revision!==migration.revision||!$('migrationAck').checked)throw Error('Review and acknowledge a current import first.');
 const c=structuredClone(migration.config);
 c.wan=$('mapwan').value;c.lan=$('maplan').value;
 if(!c.wan||!c.lan||c.wan===c.lan)throw Error('Choose two different physical interfaces.');
 const mapped=new Map([['wan',c.wan],['lan',c.lan]]);
 c.backups=[];
 for(const s of $('mapExtras').querySelectorAll('select')){
  if(!s.value)continue;
  if([...mapped.values()].includes(s.value))throw Error('Assign a separate NIC to each WAN.');
  const {key,address,gateway}=migration.backups.find(w=>w.key===s.dataset.wan);
  mapped.set(key,s.value);c.backups.push({address,gateway,nic:s.value})
 }
 if($('migrationRoutes').checked)c.static=migration.routes.map(({key,dest,via})=>{
  if(!mapped.has(key))throw Error('Select all referenced WANs or omit routes.');
  return {nic:mapped.get(key),dest,via}
 });
 c.macs=Object.fromEntries(state.nics.filter(n=>[...mapped.values()].includes(n.name)).map(n=>[n.name,n.mac]));
 c.gateway=$('migrationGateway').value.trim();
 if(!$('migrationRules').checked)c.rules=[];
 if(!$('migrationNAT').checked)c.forwards=[];
 if(!$('migrationDHCP').checked)delete c.dhcp;
 if(JSON.stringify(c).length>31000)throw Error('Policy too large/further manual migration required.');
 const current=state;
 await call('preview',c);
 if(!migration||current!==state||dirty||until)throw Error('Review the import again.');
 state={...state,config:c};
 try{load()}finally{state=current}
 changed();clearMigration();show('network');txt('notice','Migration draft loaded. Check every tab and preview before applying the 120-second trial.')
});
