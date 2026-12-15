'use strict';
// V41 explainable similarity: breakdown, reasons, methodology, side-by-side table, evidence inspector,
// sources and versions, and comparison export. Explains compare-engine.js; never changes a score.

const xName=r=>r.demo?r.name:reportLabel(r);
const xIcon=name=>{const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('class','ph-icon');s.setAttribute('aria-hidden','true');s.setAttribute('viewBox','0 0 256 256');
 const u=document.createElementNS('http://www.w3.org/2000/svg','use');u.setAttribute('href','#ph-'+name);s.append(u);return s};
const xKind=f=>f.source==='static'?'Static':'Behavioral';
const xRefVersion=()=>'MITRE ATT&CK '+(typeof attackCatalogVersion==='string'?attackCatalogVersion:'unavailable');
// Evidence classes, from strongest to weakest, as shown to the analyst.
function evidenceClass(r,f){
 if(r.demo||r.synthetic)return {id:'synthetic',label:'Synthetic',why:'Invented fixture or demo data.'};
 if(!f)return {id:'unavailable',label:'Unavailable',why:'This report has no such finding.'};
 if(f.evidenceState==='inferred')return {id:'inferred',label:'Inferred',why:'Mapped from other findings, not directly observed.'};
 if(f.evidenceState==='observed'&&['cape-verified','local-static'].includes(r.provenance))return {id:'observed',label:'Observed',why:r.provenance==='cape-verified'?'Recorded by a CAPE task MalTrace submitted and verified.':'Read from the file on this computer.'};
 if(f.evidenceState==='observed')return {id:'documented',label:'Documented',why:'Reported by the imported or retrieved report; MalTrace did not observe it.'};
 return {id:'documented',label:'Documented, state not stated',why:'The report includes this finding but does not say whether it was observed.'};
}
const xClassTag=c=>{const t=el('span','xc xc-'+c.id,c.label);t.title=c.why;return t};

function similarityExplainPanel(query,row,pool,mode,method){
 const box=el('section','compare-block explain-panel');box.id='similarity-explanation';
 box.append(cmpHeading('Why this similarity result'));
 const refs=pool.map(x=>x.r);
 const overall=row.score===null?'Not comparable':method==='count'?row.score+' shared':pct(row.score);
 const head=el('p','explain-score');head.append(el('strong','mono',overall),document.createTextNode(row.score===null?' · no evidence type has findings on both reports.':
   ' overall similarity · '+row.common.length+' shared'+(row.related?.length?' and '+row.related.length+' related':'')+' of '+row.comparable+' comparable '+(row.comparable===1?'finding':'findings')+' · reference pool of '+pool.length+(row.containment!=null?' · overlap of the smaller report '+pct(row.containment):'')));
 box.append(head,el('p','muted','Similarity describes overlapping findings. It is not a probability, does not identify a malware family, and is separate from severity.'));
 // Category breakdown: one bar per evidence category, single hue, value labels in text ink.
 const cats=similarityBreakdown(query,row.r,refs,mode);
 const chart=el('div','explain-chart');chart.setAttribute('role','list');chart.setAttribute('aria-label','Similarity by evidence category');
 for(const c of cats){
   const item=el('div','explain-bar');item.setAttribute('role','listitem');
   const name=el('div','explain-label');name.append(el('span','',c.label),el('small','',c.scored?'Scored':'Context only'));
   const track=el('div','explain-track');
   const value=c.value===null?(c.available==='neither'?'Evidence unavailable':c.available==='both'?'Excluded by filter':'Not comparable · '+c.available):pct(c.value);
   if(c.value!==null){const fill=el('div','explain-fill');fill.style.width=Math.max(c.value*100,c.value>0?1.5:0)+'%';track.append(fill)}
   else track.classList.add('na');
   const d=c.detail;
   item.append(name,track,el('div','explain-value'+(c.value===null?' muted':' mono'),value));
   if(c.available!=='neither')item.append(el('div','explain-detail muted',c.id==='metadata'?d.shared+' of '+d.query+' recorded fields match ('+d.fields.join(', ')+')':d.shared+' shared · '+d.query+' in sample · '+d.ref+' in reference'));
   item.title=c.label+': '+value;chart.append(item);
 }
 box.append(chart,el('p','muted','Scored categories use the same rarity weights as the overall score, computed per evidence type. Context categories use plain set overlap (Jaccard) and never change the score or ranking.'));
 // Reasons.
 const reasons=el('ul','explain-reasons');
 for(const r of similarityReasons(row)){const li=el('li','reason-'+r.effect);li.append(el('strong','',({raises:'Raises',related:'Half credit',lowers:'Lowers',excluded:'Not scored',none:'Result'})[r.effect]+': '),document.createTextNode(r.text));reasons.append(li)}
 box.append(cmpHeading('Reasons'),reasons);
 // Progressive disclosure: shared, unique, methodology.
 const listDetails=(title,items,fmt)=>{const d=el('section','explain-more flat-section');d.append(el('h4','section-title',title+' ('+items.length+')'));
   const ul=el('ul');items.slice(0,40).forEach(x=>ul.append(el('li','',fmt(x))));if(items.length>40)ul.append(el('li','muted',(items.length-40)+' more in the side-by-side table.'));
   if(!items.length)ul.append(el('li','muted','None.'));d.append(ul);return d};
 box.append(listDetails('Shared findings',row.common,c=>xKind(c.a)+' · '+c.a.label+' · weight '+c.weight.toFixed(2)),
   ...(row.related?.length?[listDetails('Related ATT&CK granularity (half credit)',row.related,x=>xKind(x.a)+' · '+x.a.label+' ('+xName(query)+') ↔ '+x.b.label+' ('+xName(row.r)+') · weight '+x.weight.toFixed(2))]:[]),
   listDetails('Only in '+xName(query),row.queryOnly,f=>xKind(f)+' · '+f.label),
   listDetails('Only in '+xName(row.r),row.refOnly,f=>xKind(f)+' · '+f.label));
 const m=el('details','explain-more');m.append(el('summary','','Scoring methodology · engine '+compareMethodology.version));
 const steps=el('ol');compareMethodology.steps.forEach(s=>steps.append(el('li','',s)));
 const caveats=el('ul');compareMethodology.caveats.forEach(s=>caveats.append(el('li','',s)));
 m.append(el('p','',compareMethodology.summary),steps,el('p','muted',compareMethodology.notScored),caveats,
   el('p','muted','Current ranking method: '+(method==='count'?'shared finding count':'weighted overlap')+'. Evidence filter: '+({all:'all evidence',static:'static only',dynamic:'behavioral only'})[mode]+(query.fullFindings?', ATT&CK techniques only':'')+'. Reference database: '+xRefVersion()+'.'));
 box.append(m);
 return box;
}

// V57 Match summary: result first. Shared findings, the differences that lower the score most, the ATT&CK techniques
// involved, bundled defensive guidance for them, and what the evidence supports or cannot establish. Metrics stay in the
// assessment tiles above; nothing here changes a score.
function matchSummaryPanel(query,row,pool,mode,method,measures){
 const box=el('section','compare-block match-summary');box.id='match-summary';box.setAttribute('aria-label','Match summary');
 box.append(cmpHeading('Match summary'));
 const grid=el('div','ms-grid');
 const col=(title,cls)=>{const c=el('section','ms-col'+(cls?' '+cls:''));c.append(el('h4','section-title',title));grid.append(c);return c};
 const list=(c,items,empty)=>{const ul=el('ul','ms-list');if(!items.length)ul.append(el('li','muted',empty));items.forEach(x=>ul.append(x));c.append(ul);return ul};
 const li=(...parts)=>{const x=el('li');x.append(...parts.map(p=>typeof p==='string'?document.createTextNode(p):p));return x};
 // Shared (exact) and related (granularity) findings.
 const shared=col('Shared findings');
 const inspect=(f,own,peer)=>{const b=el('button','evidence-jump ms-inspect',f.label);b.type='button';b.title='Open the evidence inspector for this finding';
   b.onclick=()=>typeof evInspect==='function'&&evInspect(own,f,{peer,origin:'compare',opener:b});return b};
 list(shared,[...row.common.slice(0,5).map(c=>li(el('span','ms-kind',xKind(c.a)),' ',inspect(c.a,query,row.r))),
   ...(row.related||[]).slice(0,3).map(x=>li(el('span','ms-kind ms-related','Related level'),' '+x.a.label+' ↔ '+x.b.label))],
   row.score===null?'Not comparable under this filter.':'No finding is recorded by both reports.');
 if(row.common.length>5)shared.append(el('p','muted',(row.common.length-5)+' more in Why this similarity result.'));
 // Significant differences: heaviest one-sided comparable findings.
 const diff=col('Significant differences');
 list(diff,(row.differences||[]).slice(0,5).map(d=>li(el('span','ms-kind','Only in '+(d.side==='query'?xName(query):xName(row.r))),' ',inspect(d.f,d.side==='query'?query:row.r,d.side==='query'?row.r:query),' ',el('span','ms-weight','· weight '+d.weight.toFixed(2)))),
   'No comparable finding is recorded on one side only.');
 // ATT&CK techniques involved: exact shared and granularity pairs.
 const ids=[...new Set([...row.common.map(c=>c.a.id),...(row.related||[]).flatMap(x=>[x.a.id,x.b.id])].filter(id=>/^attack-t\d{4}/i.test(id)).map(id=>id.slice(7).toLowerCase()))];
 const tech=col('Related MITRE ATT&CK techniques');
 const chips=el('p','ms-techniques');
 for(const id of ids.slice(0,12)){const name=typeof attackTechniqueCatalog!=='undefined'&&attackTechniqueCatalog[id];const a=attackTechniqueLink(id);if(name)a.title=name;chips.append(a,' ')}
 if(!ids.length)chips.append(el('span','muted','No ATT&CK technique is shared or related between these reports.'));
 tech.append(chips);
 if(ids.length)tech.append(el('p','muted','Technique IDs as written in the reports. A shared ID is a textual match, not verified identical behavior.'));
 // Defensive recommendations from bundled sources only: MalTrace response notes and ATT&CK detections and mitigations.
 const rec=col('Defensive recommendations','ms-wide');
 const recList=list(rec,[],ids.length?'':'No shared technique to base a recommendation on. Review each report\'s findings separately.');
 if(ids.length){
   const fill=()=>{
     const items=[];
     for(const id of ids){
       const code=id.toUpperCase(),lib=typeof techniqueLibrary==='function'?techniqueLibrary(code):null,local=typeof responseGuidance!=='undefined'&&Object.hasOwn(responseGuidance,id)?responseGuidance[id]:null;
       if(!lib&&!local)continue;
       const x=el('li');x.append(attackTechniqueLink(id),' '+(lib?.name||local?.[0]||''));
       if(local)x.append(el('p','ms-guidance','Respond: '+local[2]));
       if(lib?.detection?.length)x.append(el('p','ms-guidance','Detect: '+lib.detection.slice(0,2).map(d=>d[1]).join('; ')+(lib.detection.length>2?'; …':'')));
       if(lib?.mitigations?.length)x.append(el('p','ms-guidance','Mitigate: '+lib.mitigations.slice(0,3).map(m=>m[0]+' '+m[1]).join('; ')+(lib.mitigations.length>3?'; …':'')));
       items.push(x);if(items.length>=4)break;
     }
     const loaded=typeof attackTechniqueLibrary!=='undefined';
     recList.replaceChildren(...(items.length?items:[el('li','muted',loaded?'The bundled ATT&CK data has no detection or mitigation entry for these techniques.':'MalTrace has no response note for these techniques. ATT&CK detections and mitigations are in the on-demand library.')]));
     rec.querySelector('.ms-load')?.remove();
     if(!loaded&&typeof loadAttackLibrary==='function'){
       // The 0.8 MB ATT&CK library stays on demand (V47): load it only when asked.
       const more=el('button','button subtle ms-load','Show ATT&CK detections and mitigations');more.type='button';
       more.onclick=()=>{more.disabled=true;more.textContent='Loading bundled ATT&CK guidance…';loadAttackLibrary().then(fill)};rec.append(more);
     }
     rec.querySelector('.ms-source')?.remove();
     const hasLocal=ids.some(id=>typeof responseGuidance!=='undefined'&&Object.hasOwn(responseGuidance,id));
     // The source line names only what is shown: ATT&CK guidance once the library has loaded, response notes always.
     if(loaded||hasLocal)rec.append(el('p','muted ms-source','Source: '+(loaded?'bundled MITRE ATT&CK '+(typeof attackCatalogVersion==='string'?attackCatalogVersion:'')+' detections and mitigations'+(hasLocal?' and MalTrace response notes':''):'MalTrace response notes')+'. Guidance applies to the techniques, not to a confirmed incident.'));
   };
   fill();
 }
 // What the evidence supports and what it cannot establish.
 const breakdown=similarityBreakdown(query,row.r,pool.map(x=>x.r),mode);
 const c=comparisonConclusions(row,measures.coverage,measures.confidence.level,breakdown,{synthetic:!!(query.demo||query.synthetic||row.r.demo||row.r.synthetic)});
 list(col('What the evidence supports','ms-supports'),c.supported.map(t=>li(t)),'Nothing beyond the score.');
 list(col('What it cannot establish','ms-limits'),c.notEstablished.map(t=>li(t)),'');
 box.append(grid);
 const more=el('p','muted');const a=el('a','','Why this similarity result');a.href='#similarity-explanation';
 a.onclick=e=>{const t=document.getElementById('similarity-explanation');if(t){e.preventDefault();t.scrollIntoView({block:'start'});t.querySelector('h3,h2,h4')?.focus?.()}};
 more.append('Scoring details, reasons and every finding: ',a,'.');box.append(more);
 return box;
}

function compareExplainPanels(query,row,pool,mode,method,measures){
  return [sideBySidePanel(query,row,measures),evidenceInspectorPanel(query,row),sourcesPanel(query,row,pool),...(typeof egComparePanel==='function'?[egComparePanel(query,row.r)]:[]),
    invSummaryPanel(query,pool,mode,method,row.r),exportComparisonPanel(query,row,pool,mode,method,measures)];
}

function sideBySidePanel(query,row,measures){
 const box=el('section','compare-block');box.append(cmpHeading('Side-by-side comparison'));
 const avail=el('div','table-scroll');const at=el('table','work-table');
 at.append(el('caption','','Evidence availability'));
 const ah=el('tr');['Evidence type',xName(query),xName(row.r)].forEach(t=>ah.append(el('th','',t)));at.append(ah);
 const mark=v=>{const td=el('td',v?'avail-yes':'avail-no');td.append(xIcon(v?'check':'list-bullets'),document.createTextNode(v?' Available':' Unavailable'));return td};
 for(const c of measures.coverage.rows){const tr=el('tr');tr.append(el('th','',c.label),mark(c.query),mark(c.ref));at.append(tr)}
 avail.append(at);box.append(avail);
 const rows=[...row.common.map(c=>({f:c.a,b:c.b,status:'Shared'})),...row.queryOnly.map(f=>({f,status:'Sample only'})),...row.refOnly.map(f=>({f,b:f,status:'Reference only',refSide:true}))]
   .sort((a,b)=>a.f.source.localeCompare(b.f.source)||a.status.localeCompare(b.status)||a.f.label.localeCompare(b.f.label));
 const wrap=el('div','table-scroll');const t=el('table','work-table side-by-side');
 t.append(el('caption','','Findings ('+rows.length+'). Select a finding to inspect its evidence.'));
 const h=el('tr');['Finding','Type',xName(query),xName(row.r),'Status'].forEach(x=>h.append(el('th','',x)));t.append(h);
 const page=60;let shown=0;
 const more=el('button','button subtle','Show more findings');more.type='button';
 const addRows=()=>{for(const x of rows.slice(shown,shown+page)){
   const tr=el('tr');const b=el('button','link-button',x.f.label);b.type='button';b.onclick=()=>inspectFinding(x.f.source+':'+x.f.id);
   const td=el('td');td.append(b);
   const q=x.refSide?null:x.f, r=x.status==='Sample only'?null:x.b;
   tr.append(td,el('td','',xKind(x.f)),el('td','',q?'Present':'—'),el('td','',r?'Present':'—'),el('td','status-'+x.status.split(' ')[0].toLowerCase(),x.status));t.append(tr)}
   shown+=page;more.hidden=shown>=rows.length};
 addRows();more.onclick=addRows;
 if(!rows.length){const tr=el('tr');const td=el('td','muted','No findings under this filter.');td.colSpan=5;tr.append(td);t.append(tr)}
 wrap.append(t);box.append(wrap,more);
 return box;
}

let inspectFinding=()=>{};
function evidenceInspectorPanel(query,row){
 const box=el('section','compare-block');box.id='evidence-inspector';
 box.append(cmpHeading('Evidence inspector'),el('p','muted','Shows what each report records for a finding, where it came from and how strong it is. Nothing is filled in when a report lacks it.'));
 const all=new Map();
 for(const c of row.common)all.set(key(c.a),{a:c.a,b:c.b});
 for(const f of row.queryOnly)all.set(key(f),{a:f,b:null});
 for(const f of row.refOnly)all.set(key(f),{a:null,b:f});
 const pick=el('select');pick.setAttribute('aria-label','Finding to inspect');
 for(const [k,v] of [...all].sort((x,y)=>(x[1].a&&x[1].b?0:1)-(y[1].a&&y[1].b?0:1)||x[0].localeCompare(y[0])))
   pick.append(new Option(((v.a&&v.b)?'Shared · ':v.a?'Sample only · ':'Reference only · ')+(v.a||v.b).label,k));
 const out=el('div','inspector-grid'),codeBox=el('div','inspector-code');
 // V48: code excerpts of either report in one side-by-side viewer with evidence highlighting.
  const show=k=>{const v=all.get(k);if(!v)return;pick.value=k;out.replaceChildren(inspectSide(query,v.a,(v.a||v.b),query,row.r),inspectSide(row.r,v.b,(v.a||v.b),query,row.r));
   // V53: a shared finding's code is shown once, in its Where they match card; one-sided findings keep the viewer here.
   codeBox.replaceChildren();
   if(v.a&&v.b){const i=row.common.findIndex(c=>c.a===v.a),p=el('p','muted',v.a.code||v.b.code?'Code excerpts for this shared finding are shown once, in Where they match. ':'Code evidence unavailable: neither report supplies a code excerpt for this shared finding. ');
     if(i>=0&&typeof matchLink==='function')p.append(matchLink('evidence-'+i,'Open its evidence card'));codeBox.append(p)}
   else if((v.a?.code||v.b?.code)&&typeof codeHlFindingViewer==='function')codeBox.append(codeHlFindingViewer(query,v.a,row.r,v.b));
   else codeBox.append(el('p','sb-unavailable cv-missing','Code evidence unavailable: '+(v.a?xName(query):xName(row.r))+' supplies no code excerpt for this finding.'))};
 pick.onchange=()=>show(pick.value);
 // V58: one button opens the unified evidence inspector for the selected finding (sample side first).
 const openEi=el('button','button subtle ei-open','Open evidence inspector');openEi.type='button';
 openEi.onclick=()=>{const v=all.get(pick.value);if(!v||typeof evInspect!=='function')return;const own=v.a?query:row.r;evInspect(own,v.a||v.b,{peer:v.a?row.r:query,origin:'compare',opener:openEi})};
 inspectFinding=k=>{show(k);box.scrollIntoView({block:'start'});pick.focus({preventScroll:true})};
 if(!all.size)box.append(el('p','sb-unavailable','Evidence unavailable: no findings under this filter.'));
 else{const bar=el('div','toolbar');bar.append(pick,openEi);box.append(bar,out,codeBox);show(pick.options[0].value)}
 return box;
}
function inspectSide(r,f,ref,query,peer){
 const card=el('article','inspector-card');
 card.append(el('h4','',xName(r)));
 const cls=evidenceClass(r,f);const line=el('p');line.append(xClassTag(cls),document.createTextNode(' '+cls.why));card.append(line);
 const dl=el('dl','detail-list');const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));dl.append(d)};
 const a=r.analysis||{};
 row('Report source',reportSourceLabel(a.source)+' · '+(r.provenance||'imported'));
 row('Report timestamp',a.completedAt?'Completed '+a.completedAt:a.importedAt?'Imported '+a.importedAt:'Unavailable');
 if(a.integrity?.reportSha256)row('Report file SHA-256',a.integrity.reportSha256);
 card.append(dl);
 if(!f){card.append(el('p','sb-unavailable','Evidence unavailable: this report has no "'+ref.label+'" finding. That can mean the behavior was not observed, not that it is absent.'));return card}
 card.append(el('h5','','Report excerpt'),el('pre','evidence-excerpt',f.evidence));
 const text=(f.evidence+' '+f.label).toLowerCase();
 const t=r.telemetry;
 const procs=(t?.processes||[]).filter(p=>p.name&&text.includes(p.name.toLowerCase())).slice(0,5);
 const events=(t?.timeline||[]).filter(e=>e.api&&text.includes(e.api.toLowerCase())).slice(0,5);
 card.append(el('h5','','Process observations'));
 card.append(procs.length?el('p','',procs.map(p=>p.name+' (PID '+p.pid+')').join(' · ')):el('p','muted','Evidence unavailable: no process record in this report is named in the finding.'));
 card.append(el('h5','','Timeline events'));
 if(events.length){const ul=el('ul');events.forEach(e=>ul.append(el('li','mono',(e.time||'time not recorded')+' · '+e.api+(e.actor?' · '+e.actor:''))));card.append(ul)}
 else card.append(el('p','muted','Evidence unavailable: no timed event in this report matches the finding.'));
 const addr=[...new Set((f.evidence.match(/\b0x[0-9a-f]{4,16}\b/gi)||[]))].slice(0,4);
 card.append(el('h5','','Code location'));
 if(f.code)card.append(el('p','',(f.code.function||'Function')+(f.code.address?' · '+f.code.address:'')+' · '+f.code.origin+'.'));
 else if(addr.length){const p=el('p','',addr.join(' · ')+' · ');const go=el('a','','Open Expert to view assembly or pseudocode');go.href='#expert-title';p.append(go,document.createTextNode(' (requires the same file to be opened there).'));card.append(p)}
 else card.append(el('p','muted','Evidence unavailable: the report records no code address or code excerpt for this finding.'));
 const shots=sandboxScreens(r);
 card.append(el('h5','','Screenshots'));
 const linked=shots.filter(s=>s.event&&f.evidence.includes(s.event));
 card.append(el('p',shots.length?'':'muted',shots.length?shots.length+' screenshot'+(shots.length===1?'':'s')+' in this session'+(linked.length?', '+linked.length+' documented at this finding\'s event':'; none documented at this finding\'s event')+'. Open in Sandbox to view them.':'Evidence unavailable: no screenshots are loaded for this report.'));
 card.append(el('h5','','References'));
 const refs=el('ul');
 for(const x of f.references||[]){const li=el('li');if(/^https:\/\//.test(x)){const link=el('a','',x);link.href=x;link.target='_blank';link.rel='noopener noreferrer';li.append(link)}else li.append(el('code','',x));refs.append(li)}
 if(f.id.startsWith('attack-')){const id=f.id.slice(7).toUpperCase(),li=el('li'),link=el('a','',id+' on MITRE ATT&CK ('+xRefVersion()+' bundled)');link.href='https://attack.mitre.org/techniques/'+id.replace('.','/')+'/';link.target='_blank';link.rel='noopener noreferrer';li.append(link);refs.append(li)}
  card.append(refs.children.length?refs:el('p','muted','No references recorded.'));
  card.append(invBookmark({kind:f.id.startsWith('attack-')?'ATT&CK':'Finding',title:f.label,detail:f.evidence,
    reference:f.references?.join(' · ')||key(f),classification:cls.label,source:r.name+' · '+(r.provenance||'reported'),
    route:'#compare-title',locator:key(f),report:invLocation(query),peer:invLocation(peer)},r));
 return card;
}

function sourcesPanel(query,row,pool){
 const box=el('section','compare-block');box.append(cmpHeading('Sources and versions'));
 const t=el('table','work-table');const h=el('tr');['',xName(query),xName(row.r)].forEach(x=>h.append(el('th','',x)));t.append(h);
 const line=(k,g)=>{const tr=el('tr');tr.append(el('th','',k),el('td','',g(query)??'Unavailable'),el('td','',g(row.r)??'Unavailable'));t.append(tr)};
 line('Report source',r=>reportSourceLabel(r.analysis?.source)+' · '+(r.provenance||'imported'));
 line('Imported',r=>r.analysis?.importedAt||null);
 line('Report file SHA-256',r=>r.analysis?.integrity?.reportSha256||null);
 line('Original preserved in this browser',r=>r.analysis?.integrity?(r.analysis.integrity.originalPreserved?'Yes':'No'):null);
 line('Engine version at import',r=>r.analysis?.integrity?.engineVersion||null);
 line('Reference database at import',r=>r.analysis?.integrity?.referenceVersion||null);
 const wrap=el('div','table-scroll');wrap.append(t);
 box.append(wrap,el('p','muted','Current comparison: engine '+compareEngineVersion+' · '+xRefVersion()+' · reference pool of '+pool.length+' reports. Reports created before V41 or by CAPE and remote retrieval have no report file hash.'));
 return box;
}

function comparisonRecord(query,row,pool,mode,method,measures){
 const side=r=>({name:r.name,sampleSha256:r.sha256||null,source:r.analysis?.source||null,provenance:r.provenance||null,synthetic:Boolean(r.demo||r.synthetic),
   importedAt:r.analysis?.importedAt||null,integrity:r.analysis?.integrity||null});
 const find=(f,r)=>f?{key:key(f),label:f.label,source:f.source,evidence:f.evidence,evidenceClass:evidenceClass(r,f).id,references:f.references||[]}:null;
 return {schema:'maltrace/comparison-v1',generatedAt:new Date().toISOString(),
   engine:{version:compareEngineVersion,methodology:compareMethodology},referenceDatabase:xRefVersion(),
   settings:{evidenceFilter:mode,attackTechniquesOnly:Boolean(query.fullFindings),rankingMethod:method,referencePoolSize:pool.length},
   sample:side(query),reference:side(row.r),
   result:{score:row.score,scoreMeaning:method==='count'?'number of shared findings':'weighted overlap fraction (0 to 1), not a probability',
     sharedCount:row.common.length,comparableCount:row.comparable,rank:pool.findIndex(x=>x.r.uid===row.r.uid)+1,
     breakdown:similarityBreakdown(query,row.r,pool.map(x=>x.r),mode),reasons:similarityReasons(row),
     evidenceCoverage:{present:measures.coverage.both,ofTypes:measures.coverage.either,types:measures.coverage.rows},
     comparisonConfidence:measures.confidence},
   findings:{shared:row.common.map(c=>({weight:c.weight,referencePoolCount:c.count,sample:find(c.a,query),reference:find(c.b,row.r)})),
     sampleOnly:row.queryOnly.map(f=>find(f,query)),referenceOnly:row.refOnly.map(f=>find(f,row.r))},
   missingEvidence:measures.coverage.rows.filter(c=>c.query!==c.ref).map(c=>({type:c.label,presentIn:c.query?'sample':'reference'})),
   limitations:[...compareMethodology.caveats,compareMethodology.notScored,'Severity, CVSS and analyst ratings are not part of this comparison.']};
}
function exportComparisonPanel(query,row,pool,mode,method,measures){
  const box=el('section','compare-block');box.append(cmpHeading('Export this comparison'));
  box.append(invBookmark({kind:'Comparison',title:query.name+' × '+row.r.name,route:'#compare-title',
    locator:'comparison',peer:invLocation(row.r),reference:'Compare engine '+compareEngineVersion,
    classification:'Calculated similarity',detail:row.score===null?'Not comparable':row.common.length+' shared findings · '+(method==='count'?row.score+' shared':pct(row.score)+' weighted overlap')},query));
 const b=el('button','button');b.type='button';b.append(xIcon('download-simple'),document.createTextNode(' Export comparison (JSON)'));
 b.onclick=()=>download(comparisonRecord(query,row,pool,mode,method,measures),'maltrace-comparison.json');
 box.append(el('p','muted','Includes the methodology, engine and reference versions, report hashes, every finding with its evidence class and excerpt, missing evidence and limitations.'),b);
 return box;
}
async function downloadOriginal(integ,button){
  const note=t=>{button.textContent=t};
  try{
    const saved=await loadOriginal(integ.reportSha256);
    if(!saved){note('Original no longer stored');return}
    const url=URL.createObjectURL(new Blob([saved.blob],{type:'application/json'}));
    const a=el('a');a.href=url;a.download=integ.fileName||'original-report.json';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }catch(error){note(error.message==='Stored copy failed hash check'?error.message:'Original unavailable in this browser')}
}
