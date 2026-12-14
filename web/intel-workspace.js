'use strict';
// V44 threat intelligence workspace: IOC management and correlation, ATT&CK explorer, vulnerability intelligence.
// Sources are the report library plus read-only intelligence feeds the analyst imports as files. Nothing is
// looked up online, and indicators are displayed defanged and never contacted.

const ivTypes=['SHA-256','SHA-1','MD5','IP address','Domain','URL','File path','Registry key'];
const ivLimits={feeds:20,indicators:20000,feedBytes:24*1024*1024,page:100};
let ivState={tab:'indicators',query:'',type:'',origin:'',page:0,a:'',b:'',tech:null,feeds:null,message:''};
// Column order for ATT&CK v20 Enterprise tactics; any other tactic name found in the bundled profiles gets its own column.
const ivTactics=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Stealth','Defense Impairment','Defense Evasion',
 'Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];

// ---------- validation helpers ----------
const ivText=(v,n=300)=>typeof v==='string'?v.trim().slice(0,n):'';
const ivDate=v=>{const t=ivText(v,40);return /^\d{4}-\d{2}-\d{2}/.test(t)?t.slice(0,10):null};
const ivUrl=v=>{const t=ivText(v,500);return /^https:\/\/[^\s"<>]+$/.test(t)?t:null};
function ivNormalize(type,value){
 let v=ivText(value,600);if(!v)return null;
 v=v.replace(/\[\.\]/g,'.').replace(/^hxxp/i,'http');
 if(type==='SHA-256')return /^[a-f0-9]{64}$/i.test(v)?v.toLowerCase():null;
 if(type==='SHA-1')return /^[a-f0-9]{40}$/i.test(v)?v.toLowerCase():null;
 if(type==='MD5')return /^[a-f0-9]{32}$/i.test(v)?v.toLowerCase():null;
 if(type==='IP address')return /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v)?v:null;
 if(type==='Domain')return /^(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}\.?$/i.test(v)?v.toLowerCase().replace(/\.$/,''):null;
 if(type==='URL')return /^https?:\/\/\S+$/i.test(v)?v:null;
 if(type==='File path')return /^(?:[a-z]:\\|\\\\|%[a-z]+%)/i.test(v)?v.toLowerCase():null;
 if(type==='Registry key')return /^(?:HKEY_|HKLM|HKCU|HKCR|HKU)/i.test(v)?v.toLowerCase():null;
 return null;
}
const ivDefang=(type,v)=>['IP address','Domain','URL'].includes(type)?v.replace(/^http/i,'hxxp').replace(/\./g,'[.]'):v;

// ---------- feeds (read-only files, stored in IndexedDB) ----------
function ivDb(){return new Promise((res,rej)=>{if(typeof indexedDB==='undefined')return rej(Error('IndexedDB is unavailable.'));
 const o=indexedDB.open('maltrace-intel',1);o.onupgradeneeded=()=>o.result.createObjectStore('feeds',{keyPath:'id'});o.onsuccess=()=>res(o.result);o.onerror=()=>rej(o.error)})}
async function ivLoadFeeds(){if(ivState.feeds)return ivState.feeds;
 try{const db=await ivDb();try{ivState.feeds=await new Promise((res,rej)=>{const q=db.transaction('feeds').objectStore('feeds').getAll();q.onsuccess=()=>res(q.result);q.onerror=()=>rej(q.error)})}finally{db.close()}}
 catch{ivState.feeds=[]}return ivState.feeds}
async function ivPutFeed(feed,remove=false){const db=await ivDb();try{await new Promise((res,rej)=>{const tx=db.transaction('feeds','readwrite');remove?tx.objectStore('feeds').delete(feed.id):tx.objectStore('feeds').put(feed);tx.oncomplete=res;tx.onerror=tx.onabort=()=>rej(tx.error)})}finally{db.close()}}
function ivParseStix(raw,fileName){
 const objs=Array.isArray(raw.objects)?raw.objects.slice(0,100000):[];
 const malware=new Map(objs.filter(o=>o?.type==='malware'&&typeof o.id==='string').map(o=>[o.id,ivText(o.name,120)]));
 const fam=new Map();for(const r of objs)if(r?.type==='relationship'&&r.relationship_type==='indicates'&&malware.has(r.target_ref))fam.set(r.source_ref,malware.get(r.target_ref));
 const map={"file:hashes.'SHA-256'":'SHA-256',"file:hashes.'SHA-1'":'SHA-1',"file:hashes.MD5":'MD5',"file:hashes.'MD5'":'MD5','ipv4-addr:value':'IP address','domain-name:value':'Domain','url:value':'URL','windows-registry-key:key':'Registry key'};
 const indicators=[];
 for(const o of objs){if(o?.type!=='indicator'||typeof o.pattern!=='string'||o.pattern.length>2000)continue;
   for(const m of o.pattern.matchAll(/([a-z0-9-]+:[A-Za-z0-9.'_-]+)\s*=\s*'((?:[^'\\]|\\.){1,600})'/g)){
     const type=map[m[1]];if(type)indicators.push({type,value:m[2].replace(/\\'/g,"'"),family:fam.get(o.id)||'',confidence:Number.isInteger(o.confidence)?o.confidence+'/100':'',
       firstSeen:o.valid_from,references:(o.external_references||[]).map(r=>r?.url)})}}
 return {name:ivText(raw.name,120)||fileName,publisher:'',published:ivDate(objs.find(o=>o?.created)?.created),indicators,families:[...new Set(malware.values())].map(name=>({name})),vulnerabilities:[]};
}
function ivParseFeed(raw,fileName){
 let src;
 if(raw?.type==='bundle'&&Array.isArray(raw.objects))src=ivParseStix(raw,fileName);
 else if(raw?.schema==='maltrace/intel-feed-v1')src=raw;
 else throw Error('Use a MalTrace intelligence feed (schema "maltrace/intel-feed-v1") or a STIX 2.1 bundle.');
 const name=ivText(src.name,120);if(!name)throw Error('The feed needs a name.');
 const indicators=[],seen=new Set();let rejected=0;
 for(const i of (Array.isArray(src.indicators)?src.indicators:[]).slice(0,ivLimits.indicators)){
   const type=ivTypes.includes(i?.type)?i.type:null,norm=type&&ivNormalize(type,i.value);
   if(!norm){rejected++;continue}const k=type+'\u0000'+norm;if(seen.has(k))continue;seen.add(k);
   indicators.push({type,value:norm,family:ivText(i.family,120),confidence:ivText(String(i.confidence??''),40),firstSeen:ivDate(i.firstSeen),
     references:(Array.isArray(i.references)?i.references:[]).map(ivUrl).filter(Boolean).slice(0,6),reputation:ivText(i.reputation,80)})}
 const families=(Array.isArray(src.families)?src.families:[]).slice(0,500).map(f=>({name:ivText(f?.name,120),aliases:(Array.isArray(f?.aliases)?f.aliases:[]).map(a=>ivText(a,80)).filter(Boolean).slice(0,20),
   attackId:/^S\d{4}$/.test(f?.attackId)?f.attackId:null,references:(Array.isArray(f?.references)?f.references:[]).map(ivUrl).filter(Boolean).slice(0,10)})).filter(f=>f.name);
 const vulnerabilities=[];
 for(const v of (Array.isArray(src.vulnerabilities)?src.vulnerabilities:[]).slice(0,500)){
   let base;try{base=readVulnerabilities([v])[0]}catch{rejected++;continue}
   vulnerabilities.push({...base,advisories:(Array.isArray(v.advisories)?v.advisories:[]).map(ivUrl).filter(Boolean).slice(0,10),
     mitigations:(Array.isArray(v.mitigations)?v.mitigations:[]).map(m=>ivText(m,600)).filter(Boolean).slice(0,10),published:ivDate(v.published)})}
 return {id:'feed:'+name.toLowerCase()+':'+(ivDate(src.published)||''),name,publisher:ivText(src.publisher,120)||'Not stated',published:ivDate(src.published),
   importedAt:new Date().toISOString(),fileName:ivText(fileName,160),indicators,families,vulnerabilities,rejected};
}

// ---------- indicator index ----------
function ivSightings(){
 const map=new Map();
 const add=(type,value,r,field,time)=>{const norm=ivNormalize(type,value);if(!norm)return;const k=type+'\u0000'+norm;
   const e=map.get(k)||{type,value:norm,reports:new Map(),feeds:[]};
   if(!e.reports.has(r.uid))e.reports.set(r.uid,{uid:r.uid,name:r.demo?r.name:reportLabel(r),field,time:time||r.analysis?.completedAt||r.analysis?.importedAt||'',synthetic:Boolean(r.demo||r.synthetic)});
   map.set(k,e)};
 for(const r of reports){
   for(const h of ['sha256','sha1','md5']){const v=h==='sha256'?r.sha256||r.sample?.sha256:r.sample?.[h];if(v)add(h==='sha256'?'SHA-256':h==='sha1'?'SHA-1':'MD5',v,r,'sample.'+h)}
   const t=r.telemetry||{};
   for(const rec of t.records||[]){add(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rec.target)?'IP address':'Domain',rec.target,r,rec.path||'telemetry.records',rec.time)}
   for(const p of t.processes||[])add('File path',p.path,r,'telemetry.processes');
   for(const e of t.timeline||[])if(e.path)add(/^reg/i.test(e.api)?'Registry key':'File path',e.path,r,'telemetry.timeline · '+e.api,e.time);
   const s=typeof sandboxSessions!=='undefined'?sandboxSessions.get(r.uid):null;
   if(s){for(const c of s.network.connections)add('IP address',c.dst,r,c.path,c.time);
     for(const d of s.network.dns){add('Domain',d.request,r,d.path);for(const a of d.answers.split(', ').filter(Boolean))add('IP address',a,r,d.path)}
     for(const h of s.network.http){add('Domain',h.host,r,h.path);if(h.host)add('URL','http://'+h.host+(h.uri||'/'),r,h.path)}
     for(const f of s.files)add('File path',f.value,r,f.path);for(const k of s.registry)add('Registry key',k.value,r,k.path);
     for(const p of s.processes)if(p.module)add('File path',p.module,r,p.path)}
 }
 for(const f of ivState.feeds||[])for(const i of f.indicators){const k=i.type+'\u0000'+i.value;const e=map.get(k)||{type:i.type,value:i.value,reports:new Map(),feeds:[]};
   e.feeds.push({feed:f.name,publisher:f.publisher,published:f.published,family:i.family,confidence:i.confidence,firstSeen:i.firstSeen,references:i.references,reputation:i.reputation});map.set(k,e)}
 return [...map.values()];
}

// ---------- rendering ----------
async function renderIntelWorkspace(){
 const root=$('intel-root');if(!root)return;
 await ivLoadFeeds();
 root.replaceChildren();
 const tabs=[['indicators','Indicators'],['correlations','Correlations'],['attack','ATT&CK explorer'],['vulns','Vulnerabilities'],['sources','Sources and lookup']];
 const list=el('div','toolbar sb-tablist');list.setAttribute('role','tablist');list.setAttribute('aria-label','Intelligence views');
 for(const [id,label] of tabs){const t=el('button','button subtle sb-tab',label);t.type='button';t.setAttribute('role','tab');t.id='iv-tab-'+id;
   t.setAttribute('aria-selected',String(ivState.tab===id));t.tabIndex=ivState.tab===id?0:-1;
   t.onclick=()=>{ivState.tab=id;ivState.page=0;ivState.message='';renderIntelWorkspace().then(()=>$('iv-tab-'+id)?.focus())};
   t.onkeydown=e=>{const i=tabs.findIndex(([x])=>x===id),n=e.key==='ArrowRight'?i+1:e.key==='ArrowLeft'?i-1:null;if(n===null)return;e.preventDefault();
     ivState.tab=tabs[(n+tabs.length)%tabs.length][0];renderIntelWorkspace().then(()=>$('iv-tab-'+ivState.tab)?.focus())};list.append(t)}
 const panel=el('section','panel pad');panel.setAttribute('role','tabpanel');panel.setAttribute('aria-labelledby','iv-tab-'+ivState.tab);
 root.append(list,panel);
 if(ivState.message)panel.append(el('p','muted',ivState.message));
 ({indicators:ivIndicators,correlations:ivCorrelations,attack:ivAttack,vulns:ivVulns,sources:ivSources})[ivState.tab](panel);
}
const ivBtn=(label,fn,cls='button subtle')=>{const b=el('button',cls,label);b.type='button';b.onclick=fn;return b};
function ivOpenReport(uid,where){const a=el('a','button subtle',where==='sandbox'?'Open in Analysis':'Open in Compare');a.href=where==='sandbox'?'#sandbox-title':'#compare-title';
 a.onclick=()=>{if(where==='sandbox')sandboxSource={kind:'library',uid};else{selected=null;options(uid);render()}};return a}
function ivIndicators(panel){
 const all=ivSightings();
 panel.append(el('p','muted','Indicators from reports in this browser and from imported feeds, deduplicated by type and normalized value. Values are shown defanged and are never contacted.'));
 const bar=el('div','toolbar');
 const q=el('input');q.type='search';q.placeholder='Search indicators';q.setAttribute('aria-label','Search indicators');q.value=ivState.query;
 q.onchange=()=>{ivState.query=q.value.trim().toLowerCase();ivState.page=0;renderIntelWorkspace()};
 const ty=el('select');ty.setAttribute('aria-label','Indicator type');ty.append(new Option('All types',''));ivTypes.forEach(t=>ty.append(new Option(t,t)));ty.value=ivState.type;
 ty.onchange=()=>{ivState.type=ty.value;ivState.page=0;renderIntelWorkspace()};
 const or=el('select');or.setAttribute('aria-label','Indicator origin');[['','Reports and feeds'],['reports','In reports'],['feeds','In feeds'],['both','In reports and feeds']].forEach(([v,l])=>or.append(new Option(l,v)));or.value=ivState.origin;
 or.onchange=()=>{ivState.origin=or.value;ivState.page=0;renderIntelWorkspace()};
 const rows=all.filter(e=>(!ivState.type||e.type===ivState.type)&&(!ivState.query||e.value.toLowerCase().includes(ivState.query)||e.feeds.some(f=>f.family.toLowerCase().includes(ivState.query)))&&
   (!ivState.origin||(ivState.origin==='reports'?e.reports.size:ivState.origin==='feeds'?e.feeds.length:e.reports.size&&e.feeds.length)))
   .sort((a,b)=>(b.reports.size+b.feeds.length)-(a.reports.size+a.feeds.length)||a.type.localeCompare(b.type)||a.value.localeCompare(b.value));
 bar.append(q,ty,or,ivBtn('Export CSV',()=>ivExport(rows,'csv')),ivBtn('Export JSON',()=>ivExport(rows,'json')));
 panel.append(bar);
 if(!rows.length){panel.append(el('p','sb-unavailable',all.length?'No indicator matches these filters.':'Evidence unavailable: no indicators are recorded in your reports or imported feeds.'));return}
 const pages=Math.ceil(rows.length/ivLimits.page);ivState.page=Math.min(ivState.page,pages-1);
 const t=el('table','work-table iv-table');const h=el('tr');['Indicator','Type','Recorded in reports','Published in feeds','Times'].forEach(x=>h.append(el('th','',x)));t.append(h);
 for(const e of rows.slice(ivState.page*ivLimits.page,(ivState.page+1)*ivLimits.page)){const tr=el('tr');
   const reps=el('td');for(const r of e.reports.values()){const d=el('div');d.append(document.createTextNode(r.name+(r.synthetic?' (synthetic)':'')+' · '),el('code','',r.field));reps.append(d)}if(!e.reports.size)reps.textContent='—';
   const feeds=el('td');for(const f of e.feeds){const d=el('div','',f.feed+(f.family?' · '+f.family:'')+(f.confidence?' · confidence '+f.confidence:'')+(f.reputation?' · '+f.reputation:''));
     for(const u of f.references){const a=el('a','',' [source]');a.href=u;a.target='_blank';a.rel='noopener noreferrer';d.append(a)}feeds.append(d)}if(!e.feeds.length)feeds.textContent='—';
   const times=[...[...e.reports.values()].map(r=>r.time),...e.feeds.map(f=>f.firstSeen||f.published)].filter(Boolean);
   tr.append(el('td','mono iv-value',ivDefang(e.type,e.value)),el('td','',e.type),reps,feeds,el('td','mono',times.length?[...new Set(times)].slice(0,3).join(' · '):'Not recorded'));t.append(tr)}
 const w=el('div','table-scroll');w.append(t);panel.append(w);
 if(pages>1){const nav=el('div','toolbar');const p=ivBtn('Previous page',()=>{ivState.page--;renderIntelWorkspace()}),n=ivBtn('Next page',()=>{ivState.page++;renderIntelWorkspace()});
   p.disabled=ivState.page===0;n.disabled=ivState.page>=pages-1;nav.append(p,n,el('span','muted','Page '+(ivState.page+1)+' of '+pages+' · '+rows.length+' indicators'));panel.append(nav)}
}
function ivExport(rows,kind){
 const data=rows.map(e=>({type:e.type,value:e.value,reports:[...e.reports.values()].map(r=>({name:r.name,field:r.field,time:r.time||null,synthetic:r.synthetic})),
   feeds:e.feeds.map(f=>({feed:f.feed,publisher:f.publisher,published:f.published,family:f.family||null,confidence:f.confidence||null,references:f.references}))}));
 if(kind==='json'){download({schema:'maltrace/indicators-v1',exportedAt:new Date().toISOString(),note:'Indicators are values recorded in reports or published in imported feeds. They were not validated against live infrastructure.',indicators:data},'maltrace-indicators.json');return}
 const q=v=>{const s=String(v??'');return /[",\r\n]/.test(s)||/^[=+\-@]/.test(s)?'"'+(/^[=+\-@]/.test(s)?"'":'')+s.replace(/"/g,'""')+'"':s};
 const lines=[['type','value','report_count','reports','feeds','families'].join(',')];
 for(const d of data)lines.push([d.type,d.value,d.reports.length,d.reports.map(r=>r.name+' ('+r.field+')').join('; '),d.feeds.map(f=>f.feed).join('; '),[...new Set(d.feeds.map(f=>f.family).filter(Boolean))].join('; ')].map(q).join(','));
 const url=URL.createObjectURL(new Blob([lines.join('\r\n')+'\r\n'],{type:'text/csv'}));const a=el('a');a.href=url;a.download='maltrace-indicators.csv';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function ivCorrelations(panel){
 const all=ivSightings();
 const confirmed=all.filter(e=>e.reports.size>=2),documented=all.filter(e=>e.reports.size>=1&&e.feeds.length);
 panel.append(el('p','muted','A confirmed match is the same normalized value recorded in two or more of your reports. A documented association is a value in your reports that an imported feed also lists. Neither proves the reports share an origin.'));
 const sec=(title,items,body)=>{const d=el('section','explain-more flat-section');d.append(el('h3','section-title',title+' ('+items.length+')'));
   if(!items.length)d.append(el('p','muted','None.'));items.slice(0,100).forEach(e=>d.append(body(e)));
   if(items.length>100)d.append(el('p','muted','Showing 100 of '+items.length+'. Use the Indicators view to search the rest.'));panel.append(d)};
 const reportList=e=>{const ul=el('ul');const all=[...e.reports.values()];for(const r of all.slice(0,8)){const li=el('li');li.append(document.createTextNode(r.name+' · '),el('code','',r.field),document.createTextNode(' '),ivOpenReport(r.uid,'compare'),ivOpenReport(r.uid,'sandbox'));ul.append(li)}
   if(all.length>8)ul.append(el('li','muted','and '+(all.length-8)+' more reports'));return ul};
 sec('Confirmed matches across reports',confirmed,e=>{const c=el('article','inspector-card');c.append(el('h4','mono',ivDefang(e.type,e.value)),el('p','muted',e.type+' · recorded in '+e.reports.size+' reports'));
   c.append(reportList(e));return c});
 sec('Documented associations with imported feeds',documented,e=>{const c=el('article','inspector-card');c.append(el('h4','mono',ivDefang(e.type,e.value)),
   el('p','',e.reports.size+' report'+(e.reports.size===1?'':'s')+' recorded this '+e.type+'.'));
   for(const f of e.feeds){const p=el('p','',f.feed+' lists it'+(f.family?' for '+f.family:'')+(f.published?' (published '+f.published+')':'')+'.');
     const prof=f.family&&ivProfileFor(f.family);if(prof){const a=el('a','',' Encyclopedia: '+prof.name);a.href='#encyclopedia/'+encyclopediaId(prof.uid);p.append(a)}c.append(p)}
   c.append(reportList(e));return c});
}
function ivProfileFor(name){const n=String(name).toLowerCase();
 const p=(typeof attackPublicProfiles!=='undefined'?attackPublicProfiles:[]).find(([uid,label])=>String(label).toLowerCase()===n||(attackProfileReports?.[uid]?.aliases||[]).some(a=>String(a).toLowerCase()===n));
 return p?{uid:p[0],name:p[1]}:null}
function ivReportOptions(sel,value,label){sel.setAttribute('aria-label',label);sel.append(new Option(label==='Report B'?'None':'Choose a report',''));
 for(const r of reports)sel.append(new Option(r.demo?r.name:reportLabel(r),r.uid));sel.value=value}
const ivTech=r=>new Map((r?.findings||[]).filter(f=>f.id.startsWith('attack-')).map(f=>[f.id.slice(7).toLowerCase(),f]));
function ivAttack(panel){
 const bar=el('div','toolbar');const a=el('select'),b=el('select');ivReportOptions(a,ivState.a,'Report A');ivReportOptions(b,ivState.b,'Report B');
 a.onchange=()=>{ivState.a=a.value;ivState.tech=null;renderIntelWorkspace()};b.onchange=()=>{ivState.b=b.value;ivState.tech=null;renderIntelWorkspace()};
 bar.append(el('span','','Report A'),a,el('span','','Report B (optional)'),b);panel.append(bar);
 const ra=reports.find(r=>r.uid===ivState.a),rb=reports.find(r=>r.uid===ivState.b);
 if(!ra){panel.append(el('p','muted','Choose a report to see its ATT&CK coverage. Choose a second report to compare coverage side by side.'));return}
 const ta=ivTech(ra),tb=ivTech(rb),ids=[...new Set([...ta.keys(),...tb.keys()])];
 if(!ids.length){panel.append(el('p','sb-unavailable','Evidence unavailable: the selected reports have no ATT&CK technique findings.'));return}
 const cols=new Map(ivTactics.map(t=>[t,[]]));cols.set('Tactic not in bundled profiles',[]);
 for(const id of ids){const tac=attackTactics(id);for(const t of tac.length?tac:['Tactic not in bundled profiles']){if(!cols.has(t))cols.set(t,[]);cols.get(t).push(id)}}
 const unk=cols.get('Tactic not in bundled profiles');cols.delete('Tactic not in bundled profiles');cols.set('Tactic not in bundled profiles',unk);
 panel.append(el('p','muted',(rb?'A = '+(ra.demo?ra.name:reportLabel(ra))+' only · B = '+(rb.demo?rb.name:reportLabel(rb))+' only · A+B = both. ':'')+'Tactic columns come from the bundled MITRE ATT&CK '+attackCatalogVersion+' software profiles. Select a technique for details.'));
 const grid=el('div','iv-matrix');
 for(const [tac,list] of cols){if(!list.length)continue;const col=el('div','iv-col');col.append(el('h4','',tac));
   for(const id of list.sort()){const side=ta.has(id)&&tb.has(id)?'A+B':ta.has(id)?'A':'B';
     const cell=ivBtn(id.toUpperCase()+' '+(attackTechniqueCatalog[id]||'Unknown technique')+(rb?' · '+side:''),()=>{ivState.tech=id;renderIntelWorkspace()},'iv-cell iv-'+side.replace('+','')+(ivState.tech===id?' iv-on':''));
     cell.setAttribute('aria-pressed',String(ivState.tech===id));col.append(cell)}grid.append(col)}
 panel.append(grid);
 if(rb){const both=ids.filter(i=>ta.has(i)&&tb.has(i)).length;panel.append(el('p','',both+' shared · '+ids.filter(i=>ta.has(i)&&!tb.has(i)).length+' only in A · '+ids.filter(i=>tb.has(i)&&!ta.has(i)).length+' only in B. Shared techniques are common across unrelated malware and do not show a shared origin.'))}
 if(ivState.tech&&ids.includes(ivState.tech))panel.append(ivTechniqueDetail(ivState.tech,[[ra,ta.get(ivState.tech)],[rb,tb.get(ivState.tech)]].filter(([r])=>r)));
}
function ivTechniqueDetail(id,sides){
 const box=el('article','inspector-card iv-detail');const name=attackTechniqueCatalog[id]||'Unknown technique';
 box.append(el('h3','',id.toUpperCase()+' · '+name));
 const tac=attackTactics(id);const profiles=Object.entries(typeof attackProfileReports==='object'?attackProfileReports:{}).filter(([,r])=>r.techniques.some(t=>t.id.toLowerCase()===id));
 box.append(el('p','',name+' is an ATT&CK technique'+(tac.length?' under the '+tac.join(' and ')+' tactic'+(tac.length>1?'s':''):'')+'. '+(profiles.length?profiles.length+' bundled software profile'+(profiles.length===1?' documents':'s document')+' it.':'No bundled software profile documents it.')));
 const g=typeof responseGuidance==='object'?responseGuidance[id]:null;
 box.append(el('h5','','Detection guidance'),el('p',g?'':'muted',g?g[1]:'No bundled detection guidance for this technique. See the MITRE page below.'),
   el('h5','','Mitigation'),el('p',g?'':'muted',g?g[2]:'No bundled mitigation guidance for this technique. See the MITRE page below.'));
 box.append(el('h5','','Supporting report evidence'));
 for(const [r,f] of sides){const p=el('div');p.append(el('strong','',(r.demo?r.name:reportLabel(r))+': '));
   if(f){p.append(el('span','xc xc-'+evidenceClass(r,f).id,evidenceClass(r,f).label),el('pre','evidence-excerpt',f.evidence))}else p.append(el('span','sb-unavailable','Evidence unavailable: not recorded in this report.'));box.append(p)}
 box.append(el('h5','','Published references'));const ul=el('ul');
 const mitre=el('a','','MITRE ATT&CK '+id.toUpperCase());mitre.href='https://attack.mitre.org/techniques/'+id.toUpperCase().replace('.','/')+'/';mitre.target='_blank';mitre.rel='noopener noreferrer';const li=el('li');li.append(mitre);ul.append(li);
 const urls=new Set();for(const [,r] of profiles)for(const t of r.techniques)if(t.id.toLowerCase()===id)(t.sources||[]).forEach(u=>urls.add(u));
 [...urls].slice(0,8).forEach(u=>{if(!/^https:\/\//.test(u))return;const l=el('li'),a=el('a','',u);a.href=u;a.target='_blank';a.rel='noopener noreferrer';l.append(a);ul.append(l)});
 box.append(ul);return box;
}
function ivVulns(panel){
 panel.append(el('p','muted','CVE records supplied with your reports or listed in imported feeds. CVSS rates a vulnerability; it is separate from malware severity and from similarity.'));
 const map=new Map();
 for(const r of reports)for(const v of r.vulnerabilities||[]){const e=map.get(v.id)||{id:v.id,ratings:{},reports:[],feeds:[]};Object.assign(e.ratings,v.ratings);e.reports.push(r);map.set(v.id,e)}
 for(const f of ivState.feeds||[])for(const v of f.vulnerabilities){const e=map.get(v.id)||{id:v.id,ratings:{},reports:[],feeds:[]};for(const [k,x] of Object.entries(v.ratings))e.ratings[k]??=x;e.feeds.push({feed:f.name,...v});map.set(v.id,e)}
 if(!map.size){panel.append(el('p','sb-unavailable','Evidence unavailable: no CVE records are supplied by your reports or imported feeds.'));return}
 for(const e of [...map.values()].sort((a,b)=>a.id.localeCompare(b.id))){const c=el('article','inspector-card');c.append(el('h4','',e.id));
   const dl=el('dl','detail-list');const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));dl.append(d)};
   for(const ver of ['3.1','4.0']){const x=e.ratings[ver];row('CVSS '+ver,x?x.score.toFixed(1)+(x.vector?' · '+x.vector:' · vector not supplied')+' · source: '+x.source:'Not supplied')}
   row('Reports',e.reports.map(r=>r.demo?r.name:reportLabel(r)).join(', ')||'None');row('Feeds',e.feeds.map(f=>f.feed+(f.published?' ('+f.published+')':'')).join(', ')||'None');c.append(dl);
   const adv=e.feeds.flatMap(f=>f.advisories),mit=e.feeds.flatMap(f=>f.mitigations);
   c.append(el('h5','','Vendor advisories'));if(adv.length){const ul=el('ul');adv.forEach(u=>{const li=el('li'),a=el('a','',u);a.href=u;a.target='_blank';a.rel='noopener noreferrer';li.append(a);ul.append(li)});c.append(ul)}else c.append(el('p','muted','None supplied.'));
   c.append(el('h5','','Published mitigations'));if(mit.length){const ul=el('ul');mit.forEach(m=>ul.append(el('li','',m)));c.append(ul)}else c.append(el('p','muted','None supplied.'));
   panel.append(c)}
}
function ivSources(panel){
 const look=el('section','compare-block');look.append(el('h3','','SHA-256 lookup'),el('p','muted','Searches your reports and imported feeds in this browser. No hash leaves this computer. Online services are listed as manual links you choose to open.'));
 const inp=el('input');inp.type='search';inp.placeholder='SHA-256';inp.setAttribute('aria-label','SHA-256 to look up');const out=el('div');
 const run=()=>{out.replaceChildren();const h=ivNormalize('SHA-256',inp.value);if(!h){out.append(el('p','sb-unavailable','Enter a 64-character hexadecimal SHA-256.'));return}
   const e=ivSightings().find(x=>x.type==='SHA-256'&&x.value===h);
   out.append(el('h4','','Related investigation reports'));
   if(e?.reports.size){const ul=el('ul');for(const r of e.reports.values()){const li=el('li');li.append(document.createTextNode(r.name+' '),ivOpenReport(r.uid,'compare'));ul.append(li)}out.append(ul)}else out.append(el('p','muted','No report in this browser has this hash.'));
   out.append(el('h4','','File reputation and family references'));
   if(e?.feeds.length)e.feeds.forEach(f=>out.append(el('p','',f.feed+': '+(f.reputation||'listed')+(f.family?' · family '+f.family:'')+(f.confidence?' · confidence '+f.confidence:'')+(f.published?' · published '+f.published:''))));
   else out.append(el('p','muted','No imported feed lists this hash. No reputation data is available offline.'));
   const links=el('p','');links.append(document.createTextNode('Manual lookups (opens a third-party site; the hash is sent to it): '));
   for(const [n,u] of intelLookups){const a=el('a','',n);a.href=u+h;a.target='_blank';a.rel='noopener noreferrer';links.append(a,document.createTextNode(' '))}out.append(links)};
 look.append(inp,ivBtn('Look up',run),out);inp.onkeydown=ev=>{if(ev.key==='Enter')run()};panel.append(look);
 const src=el('section','compare-block');src.append(el('h3','','Intelligence feeds'),
   el('p','muted','Import authorized, read-only intelligence as files: a MalTrace feed ("maltrace/intel-feed-v1") or a STIX 2.1 bundle. Feeds stay in this browser. MalTrace does not connect to feed providers.'));
 const file=el('input');file.type='file';file.accept='application/json,.json';file.setAttribute('aria-label','Import intelligence feed');
 file.onchange=async()=>{const f=file.files[0];file.value='';if(!f)return;
   try{if(f.size>ivLimits.feedBytes)throw Error('The feed exceeds 24 MiB.');if((ivState.feeds||[]).length>=ivLimits.feeds)throw Error('Remove a feed first; up to '+ivLimits.feeds+' feeds are kept.');
     const feed=ivParseFeed(JSON.parse(await f.text()),f.name);await ivPutFeed(feed);ivState.feeds=null;
     ivState.message='Imported '+feed.name+': '+feed.indicators.length+' indicators, '+feed.families.length+' families, '+feed.vulnerabilities.length+' CVE records'+(feed.rejected?'; '+feed.rejected+' invalid entries skipped':'')+'.'}
   catch(err){ivState.message='Feed not imported: '+(err instanceof SyntaxError?'invalid JSON.':err.message)}
   renderIntelWorkspace()};
 src.append(file);
 const feeds=ivState.feeds||[];
 if(!feeds.length)src.append(el('p','muted','No feeds imported.'));
 for(const f of feeds){const c=el('div','inspector-card');c.append(el('h4','',f.name),el('p','muted','Publisher: '+f.publisher+' · published '+(f.published||'not stated')+' · imported '+f.importedAt.slice(0,10)+' · '+f.indicators.length+' indicators · '+f.families.length+' families · '+f.vulnerabilities.length+' CVEs'));
   c.append(ivBtn('Remove feed',async()=>{await ivPutFeed(f,true);ivState.feeds=null;ivState.message='Removed '+f.name+'.';renderIntelWorkspace()}));src.append(c)}
 panel.append(src);
}

// ---------- Encyclopedia integration ----------
function encyclopediaIntelSection(item,report){
 const box=el('div','encyclopedia-intel');
 const ids=new Set((report?.techniques||[]).map(t=>String(t.id).toLowerCase()));
 const related=reports.map(r=>({r,n:[...ivTech(r).keys()].filter(i=>ids.has(i)).length})).filter(x=>x.n>=3).sort((a,b)=>b.n-a.n).slice(0,8);
 box.append(el('h4','','Related reports in your library'));
 if(!ids.size)box.append(el('p','muted','This entry has no bundled techniques to relate reports to.'));
 else if(!related.length)box.append(el('p','muted','No report in this browser shares three or more documented techniques with this entry.'));
 else{const ul=el('ul');related.forEach(({r,n})=>{const li=el('li');li.append(document.createTextNode((r.demo?r.name:reportLabel(r))+' · '+n+' shared techniques (technique overlap, not attribution) '),ivOpenReport(r.uid,'compare'));ul.append(li)});box.append(ul)}
 const names=new Set([item.name,...(item.aliases||[]),...(report?.aliases||[])].map(x=>String(x).toLowerCase()));
 const pubBox=el('div');box.append(pubBox);
 ivLoadFeeds().then(()=>{const box=pubBox;
 const pub=(ivState.feeds||[]).flatMap(f=>f.indicators.filter(i=>i.family&&names.has(i.family.toLowerCase())).map(i=>({...i,feed:f.name})));
 box.append(el('h4','','Published indicators from imported feeds'));
 if(!pub.length)box.append(el('p','muted',(ivState.feeds||[]).length?'No imported feed lists indicators for this entry.':'No intelligence feeds are imported. Import one in the threat intelligence workspace.'));
 else{box.append(el('p','',pub.length+' indicators in '+new Set(pub.map(p=>p.feed)).size+' feed(s).'));const a=el('a','button subtle','Show in intelligence workspace');a.href='#intel-workspace';
   a.onclick=()=>{ivState={...ivState,tab:'indicators',query:item.name.toLowerCase(),type:'',origin:'',page:0}};box.append(a)}
 });
 const ex=el('a','button subtle','Open ATT&CK explorer');ex.href='#intel-workspace';ex.onclick=()=>{ivState.tab='attack'};box.append(ex);
 return box;
}
if(typeof ivState!=='undefined'&&document.body.dataset.room==='intel')renderIntelWorkspace();
