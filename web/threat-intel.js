'use strict';
// V40 threat intelligence, reorganized in V54. MalTrace has no reputation service and never submits files or hashes.
// Instead of one separate panel, each block below is placed in the investigation section it belongs to:
//   File reputation -> File overview (Dynamic session overview, Static file hashes)
//   Related reports and malware family references -> Compare
//   ATT&CK techniques -> Findings
//   Observed indicators -> Network and indicators
//   CVE and CVSS -> Vulnerability details
//   Defensive recommendations and sources -> Investigation summary
// The cross-report workspace (indicators across reports, imported feeds) stays in intel-workspace.js.

const intelLookups=[
 ['VirusTotal','https://www.virustotal.com/gui/file/'],
 ['MalwareBazaar','https://bazaar.abuse.ch/browse.php?search=sha256%3A']
];

function observedIndicators(r){
 const out=new Map();
 const add=(type,value,source)=>{const v=String(value||'').trim();if(!v||v.length>300)return;const k=type+'\u0000'+v.toLowerCase();if(!out.has(k))out.set(k,{type,value:v,source})};
 if(r?.sha256)add('SHA-256',r.sha256,'sha256');
 for(const rec of r?.telemetry?.records||[]){
   const ip=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(rec.target);
   add(rec.kind==='dns'?'Domain':ip?'IP address':rec.kind==='http'||rec.protocol?.startsWith('HTTP')?'Host':'Network target',rec.target+(rec.port&&!ip&&rec.kind!=='dns'?':'+rec.port:''),rec.path);
   if(ip&&rec.port)add('IP:port',rec.target+':'+rec.port,rec.path);
 }
 const s=typeof sandboxSessions!=='undefined'?sandboxSessions.get(r?.uid):null;
 for(const d of s?.network.dns||[])for(const a of d.answers.split(', ').filter(Boolean))add('Resolved address',a,d.path);
 for(const h of s?.network.http||[])if(h.host)add('URL',(h.host+(h.uri||'')).slice(0,300),h.path);
 for(const f of s?.files||[])if(f.op==='Written'||f.op==='Created')add('Written file',f.value,f.path);
 return [...out.values()].slice(0,300);
}
const intelTechniques=r=>[...new Set((r?.findings||[]).filter(f=>f.id.startsWith('attack-')).map(f=>f.id.slice(7)))];
function intelBlock(title,cls=''){const d=el('section','compare-block intel-block flat-section '+cls);d.setAttribute('aria-label',title);d.append(el('h3','section-title',title));return d}

// File overview
function intelReputation(sha256){
 const rep=intelBlock('File reputation and hash lookup','intel-reputation');
 rep.append(el('p','muted','No reputation service is configured. MalTrace does not submit files or hashes to third parties and shows no verdict of its own.'));
 if(sha256){
   const bar=el('div','toolbar');
   for(const [name,url] of intelLookups){const a=el('a','button subtle','Look up on '+name);a.href=url+sha256;a.target='_blank';a.rel='noopener noreferrer';bar.append(a)}
   rep.append(bar,el('p','muted','These links open an external site in a new tab and share the SHA-256 with it. Results there are that site’s claims; record them with their date.'));
 }else rep.append(el('p','muted','A hash lookup needs a SHA-256. This report did not include one.'));
 return rep;
}
// Compare
function intelRelated(r){
 const box=intelBlock('Related reports and malware','intel-related');
 const sha256=r?.sha256||null;
 box.append(el('h4','','Reports with the same SHA-256'));
 const related=sha256?reports.filter(x=>x.sha256===sha256&&x!==r):[];
 if(!related.length)box.append(el('p','muted',sha256?'No other report in this library has the same SHA-256.':'No SHA-256 is recorded, so same-file reports cannot be matched.'));
 for(const x of related){const a=el('a','evidence-jump',x.demo?x.name:reportLabel(x));a.href='#compare-title';a.onclick=()=>{$('source-pool').value='mine';selected=null;options(x.uid);render()};const p=el('p');p.append(a);box.append(p)}
 const ids=intelTechniques(r);
 box.append(el('h4','','Malware family references'));
 if(!ids.length){box.append(el('p','muted','No family references: the report has no ATT&CK techniques to compare with public profiles.'));return box}
 const ranked=rankPublicProfiles(new Map(ids.map(id=>[id,true]))).filter(x=>x.matched.length).slice(0,5);
 box.append(el('p','muted','Public profiles that list the same techniques. This is technique overlap, not attribution or family identification.'));
 if(!ranked.length)box.append(el('p','muted','No public profile lists these techniques.'));
 const ul=el('ul','intel-family-list');
 for(const x of ranked){
   const meta=attackProfileReports[x.p.uid]||{};
   const li=el('li'),a=el('a','',x.p.name+' ('+x.p.uid+')');a.href='#encyclopedia/'+encyclopediaId(x.p.uid);
   li.append(a,document.createTextNode(' · '+x.matched.length+' shared of '+x.union+' techniques'+(meta.modified?' · ATT&CK entry modified '+meta.modified:'')+' '));
   if(r&&reports.includes(r)&&typeof openReportReference==='function'){
     const c=el('a','evidence-jump','Open in Compare');c.href='#compare-title';
     c.onclick=e=>{e.preventDefault();options(r.uid);openReportReference(x.p.uid,true)};li.append(c);
   }
   ul.append(li);
 }
 box.append(ul);
 return box;
}
// Findings
function intelAttack(r){
 const ids=intelTechniques(r);
 const att=intelBlock('MITRE ATT&CK techniques','intel-attack');
 if(!ids.length){att.append(el('p','muted','No ATT&CK technique is mapped in this report’s findings.'));return att}
 const ul=el('ul');
 for(const id of ids){const li=el('li');const a=el('a','',id.toUpperCase()+' · '+(attackTechniqueCatalog[id]||'Technique'));
   a.href='https://attack.mitre.org/techniques/'+id.toUpperCase().replace('.','/')+'/';a.target='_blank';a.rel='noopener noreferrer';li.append(a);ul.append(li)}
 att.append(ul,el('p','muted','Technique names from the bundled MITRE ATT&CK '+attackCatalogVersion+' catalog. Mappings come from the report’s findings.'));
 return att;
}
// Network and indicators
function intelIndicators(r){
 const ioc=intelBlock('Indicators observed in this report','intel-indicators');
 ioc.append(el('p','muted','Published indicators: none are bundled with MalTrace. The public ATT&CK profiles describe behavior, not indicators. Indicators are shown as text and never contacted.'));
 const found=observedIndicators(r||{});
 if(!found.length){ioc.append(el('p','muted','No indicators were observed in this report’s stored evidence.'));}
 else{
   ioc.append(el('p','muted','Observed in this report (as reported; not validated as malicious). Shared infrastructure can be benign.'));
   // V44 rule: network indicators are displayed defanged; the CSV keeps exact values for tooling.
   const show=(t,v)=>['SHA-256','Written file'].includes(t)?v:v.replace(/^http/i,'hxxp').replace(/\./g,'[.]');
   ioc.append(workTable(['Type','Value (defanged)','Source field'],found.map(i=>[i.type,show(i.type,i.value),i.source])));
   const csv=el('button','button subtle','Export observed indicators (CSV)');csv.type='button';
   csv.onclick=()=>{
     const q=v=>{const t=String(v);return '"'+(/^[=+\-@]/.test(t)?"'":'')+t.replace(/"/g,'""')+'"'};
     const text=['type,value,source,provenance',...found.map(i=>[i.type,i.value,i.source,'observed in report'].map(q).join(','))].join('\r\n');
     const url=URL.createObjectURL(new Blob([text],{type:'text/csv'}));const a=el('a');a.href=url;a.download='maltrace-observed-indicators.csv';
     document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
   };
   ioc.append(csv);
 }
 const ws=el('p','muted','Indicators across all reports and imported feeds: ');const wl=el('a','','threat intelligence workspace');wl.href='#intel-workspace';ws.append(wl,document.createTextNode('.'));ioc.append(ws);
 return ioc;
}
// Vulnerability details
function intelVulnerabilities(r){
 const vul=intelBlock('Documented vulnerabilities (CVE and CVSS)','intel-vulns');
 const vulns=r?.vulnerabilities||[];
 vul.append(el('p','muted','CVSS rates a documented vulnerability. It is kept separate from malware severity and does not confirm exploitation.'));
 if(!vulns.length)vul.append(el('p','muted','No CVE records were supplied with this report.'));
 else vul.append(workTable(['CVE','CVSS 3.1','CVSS 4.0','Rating source'],vulns.map(v=>[v.id,
   v.ratings['3.1']?v.ratings['3.1'].score.toFixed(1):'Not reported',v.ratings['4.0']?v.ratings['4.0'].score.toFixed(1):'Not reported',
   Object.values(v.ratings).map(x=>x.source).join('; ')])));
 return vul;
}
// Investigation summary
function intelDefense(r){
 const def=intelBlock('Defensive recommendations','intel-defense');
 const guided=intelTechniques(r).filter(id=>Object.hasOwn(responseGuidance,id));
 if(!guided.length)def.append(el('p','muted','No bundled guidance for the techniques in this report. Follow your incident response plan and the ATT&CK mitigation pages linked in Findings.'));
 for(const id of guided){const [label,investigate,respond]=responseGuidance[id];
   def.append(el('h4','',id.toUpperCase()+' · '+label),el('p','','Investigate: '+investigate),el('p','','Respond: '+respond))}
 return def;
}
function intelSources(r){
 const src=intelBlock('Sources and dates','intel-sources');
 src.append(el('p','muted','MITRE ATT&CK Enterprise '+attackReportSources.Enterprise.version+' and ICS '+attackReportSources.ICS.version+' (bundled; see docs/MITRE-ATTACK-LICENSE.txt). Profile dates are the ATT&CK entry dates.'));
 if(r?.analysis?.importedAt)src.append(el('p','muted','Report imported '+r.analysis.importedAt+'.'));
 return src;
}
