'use strict';
// V58 unified evidence inspector. Selecting a finding anywhere (Compare, Dynamic analysis findings, the Match summary)
// opens one side panel that gathers what the reports already record for it: provenance, code excerpt, API calls,
// processes, network, files, registry, screenshots, ATT&CK reference and bundled defensive guidance, plus navigation to
// the other workspaces. Associations come only from report data:
//  · documented: the finding's own source record (its `references` paths) names the record, or the record's documented
//    event link (screenshots) points at one of those records;
//  · text match: a process, API, indicator or path name appears in the finding's text. Labelled "text match", never
//    presented as cause.
// Nothing is inferred beyond that, nothing is fetched, indicators are defanged, and an empty section says
// "Evidence unavailable".

const eiLimit=20;
const eiDefang=v=>String(v??'').replace(/https:\/\//gi,'hxxps://').replace(/http:\/\//gi,'hxxp://').replace(/\./g,'[.]');
const eiNorm=v=>String(v??'').toLowerCase();
// A name counts as a text match only when it is specific enough (at least 4 characters) and bounded by non-word chars.
function eiMentions(text,name){
 const n=eiNorm(name).trim();if(n.length<4)return false;
 for(let i=text.indexOf(n);i>=0;i=text.indexOf(n,i+1)){
   const before=i?text[i-1]:' ',after=text[i+n.length]??' ';
   if(!/[a-z0-9_]/.test(before)&&!/[a-z0-9_]/.test(after))return true;
 }
 return false;
}

// Pure collection (no DOM): report, finding, optional dynamic session (sandbox-workspace model).
function eiCollect(report,finding,session){
 const refs=(finding.references||[]).filter(x=>typeof x==='string'&&!/^https?:\/\//i.test(x));
 const urls=(finding.references||[]).filter(x=>typeof x==='string'&&/^https:\/\//i.test(x));
 const text=eiNorm(finding.label+' '+finding.evidence+' '+refs.join(' '));
 const documented=path=>!!path&&(refs.includes(path)||text.includes(eiNorm(path)));
 const out={refs,urls,api:[],processes:[],network:[],files:[],registry:[],screenshots:[],sessionAvailable:!!session};
 const add=(list,item)=>{if(list.length<eiLimit&&!list.some(x=>x.key===item.key))list.push(item)};
 // API calls: session events (documented by path) and report timeline entries.
 const linkedPids=new Set();
 for(const e of session?.events||[]){
   if(documented(e.path)){add(out.api,{key:e.path,link:'documented',time:e.time||'',api:e.api,pid:e.pid,process:e.actor||'',category:e.category||'',result:e.status||'',path:e.path});if(e.pid!=null)linkedPids.add(e.pid)}
 }
 for(const e of session?.events||[]){if(out.api.length>=eiLimit)break;if(!documented(e.path)&&eiMentions(text,e.api))add(out.api,{key:e.path,link:'text match',time:e.time||'',api:e.api,pid:e.pid,process:e.actor||'',category:e.category||'',result:e.status||'',path:e.path})}
 (report.telemetry?.timeline||[]).forEach((e,i)=>{const path=e.path||'telemetry.timeline['+i+']';
   const link=documented(e.path)?'documented':eiMentions(text,e.api)?'text match':null;
   if(link)add(out.api,{key:'t:'+path+':'+e.api,link,time:e.time||'',api:e.api,pid:null,process:e.actor||'',category:'',result:e.outcome||'',path})});
 // Processes: those that made a documented call, or that the finding names.
 const procs=session?.processes?.length?session.processes.map(p=>({pid:p.pid,ppid:p.ppid,name:p.name,image:p.module||'',record:p.path})):(report.telemetry?.processes||[]).map((p,i)=>({pid:p.pid,ppid:p.ppid,name:p.name,image:p.path||'',record:'telemetry.processes['+i+']'}));
 for(const p of procs){
   const link=linkedPids.has(p.pid)||documented(p.record)?'documented':eiMentions(text,p.name)?'text match':null;
   if(link)add(out.processes,{key:'p:'+p.pid,link,pid:p.pid,ppid:p.ppid??null,name:p.name,image:p.image});
 }
 // Network: report records and session DNS/HTTP/connections.
 const net=[...(report.telemetry?.records||[]).map((r,i)=>({kind:r.kind,target:r.target,port:r.port,actor:r.actor,time:r.time,path:'telemetry.records['+i+']'})),
   ...(session?.network?.dns||[]).map(r=>({kind:'dns',target:r.request,port:'',actor:'',time:'',path:r.path})),
   ...(session?.network?.http||[]).map(r=>({kind:'http',target:r.host,port:'',actor:'',time:'',path:r.path})),
   ...(session?.network?.connections||[]).map(r=>({kind:(r.protocol||'connection').toLowerCase(),target:r.dst,port:r.dport||'',actor:'',time:r.time||'',path:r.path}))];
 for(const r of net){if(!r.target)continue;const link=documented(r.path)?'documented':eiMentions(text,r.target)?'text match':null;
   if(link)add(out.network,{key:'n:'+r.path+':'+r.target,link,...r})}
 // Files and registry from the session's behavior summary.
 for(const [list,src] of [[out.files,session?.files||[]],[out.registry,session?.registry||[]]])
   for(const r of src){const link=documented(r.path)?'documented':eiMentions(text,r.value)?'text match':null;if(link)add(list,{key:r.path,link,op:r.op,value:r.value,path:r.path})}
 // Screenshots: documented event link to a documented call, or the finding's own record.
 const apiPaths=new Set(out.api.filter(a=>a.link==='documented').map(a=>a.path));
 (session?.frames||[]).forEach((f,i)=>{if(f.event&&(apiPaths.has(f.event)||documented(f.event)))add(out.screenshots,{key:'f'+i,index:i,number:f.number,time:f.timestamp||'',pid:f.pid??null,event:f.event,provenance:f.provenance||'',link:'documented'})});
 return out;
}

let eiCurrent=null;
function eiSessionFor(report){try{return typeof sandboxSessions!=='undefined'?sandboxSessions.get(report.uid)||null:null}catch{return null}}
function eiTag(link){const t=el('span','ei-link ei-'+(link==='documented'?'doc':'text'),link==='documented'?'Documented':'Text match');
 t.title=link==='documented'?'The finding\'s own source record names this record.':'The finding\'s text names this value; the report does not link them. Not a causal relationship.';return t}
function eiTable(rows,cols){
 const wrap=el('div','ei-scroll');const t=el('table','ei-table');const hr=t.createTHead().insertRow();
 for(const [h] of cols){const th=el('th','',h);th.scope='col';hr.append(th)}
 const tb=t.createTBody();for(const r of rows){const tr=tb.insertRow();for(const [,get] of cols){const td=tr.insertCell();const v=get(r);v instanceof Node?td.append(v):td.append(document.createTextNode(v??'—'))}}
 wrap.append(t);return wrap;
}
function eiSection(box,title,content,empty){
 const s=el('section','ei-section');s.append(el('h3','',title));
 if(content&&(!Array.isArray(content)||content.length))s.append(...(Array.isArray(content)?content:[content]));
 else s.append(el('p','sb-unavailable','Evidence unavailable: '+empty));
 box.append(s);return s;
}
function eiDrawer(){
 let d=document.getElementById('evidence-drawer');if(d)return d;
 d=el('dialog','ei-drawer');d.id='evidence-drawer';d.setAttribute('aria-labelledby','evidence-drawer-title');
 d.addEventListener('cancel',e=>{e.preventDefault();eiClose()});
 // Non-modal (the workspace stays usable), so Escape is handled here rather than by the dialog's cancel event.
 d.addEventListener('keydown',e=>{if(e.key==='Escape'&&!e.defaultPrevented){e.preventDefault();eiClose()}});
 document.body.append(d);return d;
}
function eiClose(){const d=document.getElementById('evidence-drawer');if(!d?.open)return;d.close();const back=eiCurrent?.opener;eiCurrent=null;if(back?.isConnected)back.focus({preventScroll:true})}

// opts: {peer (other report), opener (element to refocus), origin ('compare'|'dynamic'|'summary'|'case')}
function evInspect(report,finding,opts={}){
 if(!report||!finding)return;
 const session=eiSessionFor(report);
 const ev=eiCollect(report,finding,session);
 eiCurrent={report,finding,opener:opts.opener||document.activeElement};
 const d=eiDrawer();d.replaceChildren();
 const head=el('header','ei-head');
 const title=el('h2','',finding.label);title.id='evidence-drawer-title';title.tabIndex=-1;
 const close=el('button','button subtle ei-close','Close');close.type='button';close.onclick=eiClose;close.setAttribute('aria-label','Close evidence inspector');
 head.append(el('p','eyebrow','Evidence inspector'),title,close);d.append(head);
 const body=el('div','ei-body');d.append(body);
 // Provenance.
 const cls=typeof evidenceClass==='function'?evidenceClass(report,finding):{id:'documented',label:'Documented',why:'Reported by the report.'};
 const dl=el('dl','ei-prov');const row=(k,v)=>{if(v==null||v==='')v='Unavailable';dl.append(el('dt','',k),el('dd',typeof v==='string'&&/^[0-9a-f]{64}$/.test(v)?'mono':'',v))};
 const a=report.analysis||{};
 row('Source report',report.demo?report.name:typeof reportLabel==='function'?reportLabel(report):report.name);
 row('Evidence identifier',finding.source+':'+finding.id);
 row('Source record',ev.refs.length?ev.refs.join(' · '):'Not recorded by the report');
 row('Timestamp',a.completedAt?'Analysis completed '+a.completedAt:a.importedAt?'Imported '+a.importedAt:'Not recorded');
 row('Analysis or documentation source',(typeof reportSourceLabel==='function'?reportSourceLabel(a.source):a.source||'Imported report')+' · '+(report.provenance||'imported'));
 row('Evidence type',finding.source==='static'?'Static':'Behavioral (imported)');
 if(a.integrity?.reportSha256)row('Report file SHA-256',a.integrity.reportSha256);
 const clsLine=el('p','ei-class');clsLine.append(typeof xClassTag==='function'?xClassTag(cls):el('strong','',cls.label),' '+cls.why);
 eiSection(body,'Provenance',[clsLine,dl,el('pre','evidence-excerpt',finding.evidence||'No excerpt recorded.')],'');
 // Code.
 if(finding.code&&typeof codeHlFindingViewer==='function'){
   const peer=opts.peer||{name:'No second report',findings:[]};
   eiSection(body,'Assembly and decompiled C',[el('p','muted',(finding.code.function||'Function not recorded')+(finding.code.address?' · '+finding.code.address:'')+' · '+(finding.code.origin||'origin not recorded')+'. Excerpt as supplied by the report; MalTrace never generates code.'),codeHlFindingViewer(report,finding,peer,null)],'');
 }else{
   const s=eiSection(body,'Assembly and decompiled C',null,'the report supplies no code excerpt for this finding.');
   const go=el('a','','Static analysis');go.href='#static';go.onclick=()=>eiClose();const p=el('p','muted');p.append(go,' can disassemble or decompile the same file; the file itself is needed.');s.append(p);
 }
 // API calls.
 eiSection(body,'API call records',ev.api.length?eiTable(ev.api,[['Link',r=>eiTag(r.link)],['Time',r=>r.time||'Not reported'],['Process',r=>(r.process||'')+(r.pid!=null?' · '+r.pid:'')],['API call',r=>r.api],['Result',r=>r.result||'Not reported'],['Source field',r=>{const c=el('code','evidence-path',r.path);return c}]]):null,
   ev.sessionAvailable||report.telemetry?.timeline?.length?'no recorded API call is linked to or named by this finding.':'no API call records are loaded for this report.');
 eiSection(body,'Process information',ev.processes.length?eiTable(ev.processes,[['Link',r=>eiTag(r.link)],['PID',r=>String(r.pid)],['Parent PID',r=>r.ppid!=null?String(r.ppid):'Not reported'],['Name',r=>r.name],['Image',r=>r.image||'Not reported']]):null,
   'no process record is linked to or named by this finding.');
 eiSection(body,'Network observations',ev.network.length?eiTable(ev.network,[['Link',r=>eiTag(r.link)],['Kind',r=>r.kind],['Target (defanged)',r=>eiDefang(r.target)+(r.port?':'+r.port:'')],['Time',r=>r.time||'Not reported'],['Source field',r=>el('code','evidence-path',r.path)]]):null,
   'no network record is linked to or named by this finding.');
 eiSection(body,'Filesystem observations',ev.files.length?eiTable(ev.files,[['Link',r=>eiTag(r.link)],['Operation',r=>r.op],['Path',r=>r.value],['Source field',r=>el('code','evidence-path',r.path)]]):null,
   session?'no file activity in the behavior summary is linked to or named by this finding.':'file activity is only available for reports opened in Dynamic analysis.');
 eiSection(body,'Registry observations',ev.registry.length?eiTable(ev.registry,[['Link',r=>eiTag(r.link)],['Operation',r=>r.op],['Key',r=>r.value],['Source field',r=>el('code','evidence-path',r.path)]]):null,
   session?'no registry activity in the behavior summary is linked to or named by this finding.':'registry activity is only available for reports opened in Dynamic analysis.');
 eiSection(body,'Sandbox screenshots',ev.screenshots.length?eiTable(ev.screenshots,[['Frame',r=>String(r.number)],['Captured',r=>r.time||'Not documented'],['PID',r=>r.pid!=null?String(r.pid):'Not documented'],['Documented event',r=>el('code','evidence-path',r.event)]]):null,
   session?.frames?.length?'no screenshot is documented at an event linked to this finding.':'no screenshots are loaded for this report.');
 // ATT&CK and defensive guidance.
 const tid=/^attack-(t\d{4}(?:\.\d{3})?)$/i.exec(finding.id)?.[1]?.toLowerCase();
 const attackBox=eiSection(body,'MITRE ATT&CK reference',tid?[]:null,'this finding is not mapped to an ATT&CK technique.');
 const guidance=eiSection(body,'Defensive recommendations',tid?[el('p','muted','Loading bundled guidance…')]:null,'no ATT&CK technique to base guidance on.');
 if(tid){
   const fill=()=>{
     const code=tid.toUpperCase(),lib=typeof techniqueLibrary==='function'?techniqueLibrary(code):null,name=lib?.name||(typeof attackTechniqueCatalog!=='undefined'&&attackTechniqueCatalog[tid])||'';
     const p=el('p');p.append(typeof attackTechniqueLink==='function'?attackTechniqueLink(tid):code,' '+name+(lib?.tactics?.length?' · tactic: '+lib.tactics.join(', '):''));
     attackBox.append(p);
     if(lib?.description)attackBox.append(el('p','muted',lib.description.split(/(?<=\.)\s/)[0]));
     const profiles=typeof attackPublicProfiles!=='undefined'?attackPublicProfiles.filter(x=>x[2].includes(tid)).slice(0,6):[];
     if(profiles.length){const q=el('p','muted','Documented for: ');profiles.forEach((x,i)=>{const l=el('a','',x[1]);l.href='#encyclopedia/'+(typeof encyclopediaId==='function'?encyclopediaId(x[0]):x[0].toLowerCase());l.onclick=()=>eiClose();q.append(i?', ':'',l)});
       q.append(' (public profiles; documented technique use, not evidence about this sample).');attackBox.append(q)}
     guidance.replaceChildren(guidance.firstChild);
     const local=typeof responseGuidance!=='undefined'&&Object.hasOwn(responseGuidance,tid)?responseGuidance[tid]:null;
     const ul=el('ul','ms-list');
     if(local){ul.append(el('li','','Investigate: '+local[1]),el('li','','Respond: '+local[2]))}
     if(lib?.detection?.length)ul.append(el('li','','Detect: '+lib.detection.slice(0,3).map(x=>x[1]).join('; ')));
     if(lib?.mitigations?.length)ul.append(el('li','','Mitigate: '+lib.mitigations.slice(0,4).map(x=>x[0]+' '+x[1]).join('; ')));
     guidance.append(ul.children.length?ul:el('p','sb-unavailable','Evidence unavailable: the bundled data has no guidance for '+code+'.'),
       el('p','muted','Guidance applies to the technique, not to a confirmed incident.'));
   };
   (typeof loadAttackLibrary==='function'?loadAttackLibrary():Promise.resolve()).then(fill);
 }
 // References.
 if(ev.urls.length){const ul=el('ul');ev.urls.forEach(u=>{const l=el('a','',u);l.href=u;l.target='_blank';l.rel='noopener noreferrer';const li=el('li');li.append(l);ul.append(li)});eiSection(body,'References',ul,'')}
 // Related investigation findings: other library reports that record the same finding key.
 const lib=typeof reports!=='undefined'?reports:[];
 const same=lib.filter(r=>r!==report&&r.uid!==report.uid&&r.findings?.some(f=>f.id===finding.id&&f.source===finding.source)).slice(0,8);
 eiSection(body,'Related reports in your library',same.length?(()=>{const ul=el('ul','ms-list');same.forEach(r=>{const li=el('li');const b=el('button','evidence-jump',r.demo?r.name:typeof reportLabel==='function'?reportLabel(r):r.name);b.type='button';
   b.onclick=()=>{eiClose();if(typeof options==='function'){$('source-pool').value='mine';selected=null;options(report.uid);selected=r.uid;render()}location.hash='#compare-title'};li.append(b,' · same finding ID and evidence type (textual match)');ul.append(li)});return ul})():null,
   'no other report in this browser records the same finding.');
 // Navigation and case.
 const nav=el('div','ei-nav');
 const go=(label,hash,fn)=>{const l=el('a','button subtle',label);l.href=hash;l.onclick=()=>{fn?.();eiClose()};nav.append(l)};
 if(opts.origin!=='compare'&&typeof options==='function'&&lib.includes(report))go('Compare this report','#compare-title',()=>{$('source-pool').value='mine';selected=null;options(report.uid);render()});
 if(opts.origin!=='dynamic'&&(session||lib.includes(report)))go('Open in Dynamic analysis','#sandbox-title',()=>{sandboxSource={kind:'library',uid:report.uid,state:{tab:'findings'}}});
 if(opts.origin!=='static')go('Open Static analysis','#static');
 if(typeof invBookmark==='function')nav.append(invBookmark({kind:tid?'ATT&CK':'Finding',title:finding.label,detail:finding.evidence,reference:ev.refs.join(' · ')||finding.source+':'+finding.id,
   classification:cls.label,source:report.name+' · '+(report.provenance||'reported'),route:opts.origin==='dynamic'?'#sandbox-title':'#compare-title',locator:finding.source+':'+finding.id,
   report:typeof invLocation==='function'?invLocation(report):undefined},report));
 d.append(nav);
 if(!d.open)d.show();
 title.focus({preventScroll:true});d.scrollTop=0;
}
if(typeof module!=='undefined')module.exports={eiCollect,eiMentions,eiDefang};
