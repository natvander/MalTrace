'use strict';
// V40 Compare additions. These panels describe evidence; none of them changes the similarity score.
// Similarity, evidence coverage, comparison confidence and severity are reported separately.

const evidenceTypes=[
 ['static','Static findings',r=>r.findings.some(f=>f.source==='static')],
 ['dynamic','Imported behavioral findings',r=>r.findings.some(f=>f.source==='dynamic')],
 ['process','Process records',r=>Boolean(r.telemetry?.processes?.length)],
 ['network','Network observations',r=>Boolean(r.telemetry?.records?.length)],
 ['timeline','Timed API events',r=>Boolean(r.telemetry?.timeline?.length)],
 ['screens','Screenshots',r=>Boolean(sandboxScreens(r).length)],
 ['hash','Sample hash',r=>Boolean(r.sha256)]
];
function sandboxScreens(r){
  if(typeof sandboxSessions==='undefined')return [];
  const frames=sandboxSessions.get(r.uid)?.frames;
  return frames?.length?frames:sbArchives.get(r.uid)?.frames||[];
}

function evidenceCoverage(query,ref){
 const rows=evidenceTypes.map(([id,label,has])=>({id,label,query:has(query),ref:has(ref)}));
 const either=rows.filter(r=>r.query||r.ref), both=rows.filter(r=>r.query&&r.ref);
 return {rows,both:both.length,either:either.length,ratio:either.length?both.length/either.length:0};
}
// A transparent rule, not a statistical estimate: how much comparable evidence supports the score.
function comparisonConfidence(row,coverage){
 if(row.score===null)return {level:'Not comparable',why:'No evidence type has findings on both sides.'};
 const types=['static','dynamic'].filter(t=>coverage.rows.find(r=>r.id===t&&r.query&&r.ref)).length;
 if(types>=2&&row.comparable>=6&&coverage.ratio>=.6)return {level:'High',why:'Static and behavioral findings on both sides, '+row.comparable+' comparable findings, '+coverage.both+' of '+coverage.either+' evidence types shared.'};
 if(coverage.ratio<.34)return {level:'Low',why:'Only '+coverage.both+' of '+coverage.either+' evidence types are present on both sides, so unmatched findings may simply be unobserved.'};
 if(types>=1&&row.comparable>=3)return {level:'Medium',why:row.comparable+' comparable findings in '+types+' evidence '+(types===1?'type':'types')+'; '+coverage.both+' of '+coverage.either+' evidence types present on both sides.'};
 return {level:'Low',why:'Only '+row.comparable+' comparable '+(row.comparable===1?'finding':'findings')+'. Small overlaps change the score sharply.'};
}
function addMeasureTiles(metrics,row,query,ref){
 const coverage=evidenceCoverage(query,ref), confidence=comparisonConfidence(row,coverage);
 const conf=[...metrics.children].find(t=>t.firstChild?.textContent==='Confidence');
 if(conf)conf.firstChild.textContent='Severity confidence';
 for(const [name,value] of [['Evidence coverage',coverage.both+' of '+coverage.either+' types'],['Comparison confidence',confidence.level]]){
   const tile=el('div','metric');tile.append(el('span','',name),el('strong','',value));metrics.append(tile);
 }
 return {coverage,confidence};
}

function measuresPanel(row,query,ref,coverage,confidence){
 const box=el('section','compare-block');box.setAttribute('aria-label','How to read these measures');
 box.append(cmpHeading('How to read these measures'));
 const dl=el('dl','measure-list');
 const items=[
   ['Similarity','How many comparable findings match, weighted by rarity in the reference pool. It does not prove a shared malware family or common code.'],
   ['Evidence coverage',coverage.both+' of '+coverage.either+' evidence types are present on both sides. Low coverage means absent findings may only be unobserved.'],
   ['Comparison confidence',confidence.level+'. '+confidence.why],
   ['Severity','Assessed per report from documented impact rules or an analyst rating. It is independent of similarity.']];
 for(const [k,v] of items)dl.append(el('dt','',k),el('dd','',v));
 box.append(dl);return box;
}

function metadataPanel(query,ref){
 const box=el('section','compare-block');box.setAttribute('aria-label','File metadata comparison');
 box.append(cmpHeading('File metadata'));
 const fields=[['Name',r=>r.sample?.name||r.name],['SHA-256',r=>r.sha256],['SHA-1',r=>r.sample?.sha1],['MD5',r=>r.sample?.md5],
   ['Size',r=>Number.isSafeInteger(r.sample?.size)?r.sample.size.toLocaleString('en-US')+' bytes':null],['Type',r=>r.sample?.type],
   ['Architecture',r=>r.sample?.architecture],['Source',r=>r.demo?'Synthetic demo':r.synthetic?'Synthetic report':({'cape-verified':'CAPE lab run','remote-retrieved':'Remote retrieval','local-static':'Local static inspection',legacy:'Legacy import'})[r.provenance]||'Imported report']];
 const t=el('table','compare-table'),head=el('tr');
 head.append(el('th','','Field'),el('th','',query.demo?query.name:reportLabel(query)),el('th','',ref.demo?ref.name:reportLabel(ref)),el('th','','Match'));t.append(head);
 for(const [label,get] of fields){
   const a=get(query)||null,b=get(ref)||null,tr=el('tr');
   tr.append(el('th','',label),el('td','mono',a||'Not reported'),el('td','mono',b||'Not reported'),
     el('td','',!a||!b?'Unavailable':label==='Name'||label==='Source'?(a===b?'Same':'Different'):a===b?'Identical':'Different'));
   t.append(tr);
 }
 const wrap=el('div','workbench-scroll');wrap.append(t);box.append(wrap);
 if(query.sha256&&query.sha256===ref.sha256)box.append(el('p','muted','Identical SHA-256: both reports describe the same file.'));
 return box;
}

function findingsBySourcePanel(row,query,ref){
 const box=el('section','compare-block');box.setAttribute('aria-label','Static and behavioral findings');
 box.append(cmpHeading('Static and imported behavioral findings'));
 const t=el('table','compare-table'),head=el('tr');
 head.append(el('th','','Evidence type'),el('th','','Shared'),el('th','','Only in sample'),el('th','','Only in reference'));t.append(head);
 for(const [source,label] of [['static','Static'],['dynamic','Imported behavioral']]){
   const tr=el('tr');
   tr.append(el('th','',label),el('td','',String(row.common.filter(x=>x.a.source===source).length)),
     el('td','',String(row.queryOnly.filter(f=>f.source===source).length)),el('td','',String(row.refOnly.filter(f=>f.source===source).length)));
   t.append(tr);
 }
 box.append(t,el('p','muted','Expand a shared finding below to see each side’s original evidence and source fields.'));
 return box;
}

function missingEvidencePanel(coverage,query,ref){
 const box=el('section','compare-block');box.setAttribute('aria-label','Missing evidence');
 box.append(cmpHeading('Missing evidence'));
 const missing=coverage.rows.filter(r=>!r.query||!r.ref);
 if(!missing.length){box.append(el('p','muted','Every evidence type MalTrace tracks is present on both sides.'));return box}
 const ul=el('ul');
 for(const r of missing){
   const where=!r.query&&!r.ref?'Neither report':!r.query?(query.demo?query.name:reportLabel(query)):(ref.demo?ref.name:reportLabel(ref));
   ul.append(el('li','',r.label+': unavailable in '+where+'.'));
 }
 box.append(ul,el('p','muted','Unavailable evidence is not evidence that the behavior did not happen.'));
 return box;
}

function processComparePanel(query,ref){
 const box=el('section','compare-block');box.setAttribute('aria-label','Process graph comparison');
 box.append(cmpHeading('Process graph comparison'));
 const a=query.telemetry?.processes||[],b=ref.telemetry?.processes||[];
 if(!a.length&&!b.length){box.append(el('p','muted','Evidence unavailable: neither report includes process records.'));return box}
 const names=list=>new Set(list.map(p=>p.name.toLowerCase()).filter(Boolean));
 const an=names(a),bn=names(b);
 const grid=el('div','compare-pair');
 for(const [r,procs,other] of [[query,a,bn],[ref,b,an]]){
   const col=el('div');col.append(el('strong','',r.demo?r.name:reportLabel(r)));
   if(!procs.length){col.append(el('p','muted','Evidence unavailable: no process records.'));grid.append(col);continue}
   const byPid=new Map(procs.map(p=>[p.pid,p])),kids=new Map();
   for(const p of procs){const parent=byPid.get(p.ppid);if(parent&&parent!==p){if(!kids.has(parent.pid))kids.set(parent.pid,[]);kids.get(parent.pid).push(p)}}
   const ul=el('ul','process-compare');const seen=new Set();
   const add=(p,parent,depth)=>{
     if(seen.has(p)||depth>16)return;seen.add(p);
     const li=el('li','',p.name+' (PID '+p.pid+')');
     if(other.has(p.name.toLowerCase())){li.classList.add('shared');li.append(el('span','badge','name also in other report'))}
     const c=kids.get(p.pid);if(c?.length){const sub=el('ul');c.forEach(x=>add(x,sub,depth+1));li.append(sub)}
     parent.append(li);
   };
   procs.filter(p=>!byPid.get(p.ppid)).slice(0,40).forEach(p=>add(p,ul,0));
   col.append(ul);grid.append(col);
 }
 const shared=[...an].filter(n=>bn.has(n));
 box.append(grid,el('p','muted',(shared.length?shared.length+' process '+(shared.length===1?'name appears':'names appear')+' in both reports. ':'No process names appear in both reports. ')+
   'Matching names do not show that the processes ran the same code.'));
 return box;
}

function screenshotComparePanel(query,ref){
 const box=el('section','compare-block');box.setAttribute('aria-label','Screenshot evidence comparison');
 box.append(cmpHeading('Screenshot evidence'));
 const sides=[[query,sandboxScreens(query)],[ref,sandboxScreens(ref)]];
 if(!sides[0][1].length&&!sides[1][1].length){
    box.append(el('p','muted','Evidence unavailable: no screenshots are loaded for either report. Open a report in Sandbox to restore its saved screenshots.'));
   return box;
 }
 const grid=el('div','sb-side');
 for(const [r,frames] of sides){
   const fig=el('figure');
   if(!frames.length){fig.append(el('p','sb-unavailable','Evidence unavailable'),el('figcaption','muted',r.demo?r.name:reportLabel(r)));grid.append(fig);continue}
   const img=el('img'),cap=el('figcaption','muted'),pick=el('select');
   pick.setAttribute('aria-label','Screenshot for '+(r.demo?r.name:reportLabel(r)));
   frames.forEach((f,i)=>pick.append(new Option((f.illustrative?'Illustrative frame ':'Screenshot ')+f.number,String(i))));
   const show=()=>{const f=frames[Number(pick.value)];img.src=f.src;img.alt=(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number;
     cap.textContent=(r.demo?r.name:reportLabel(r))+' · '+(f.timestamp||'capture time not documented')+' · '+f.provenance};
   pick.onchange=show;show();fig.append(pick,img,cap);grid.append(fig);
 }
 box.append(grid);
 if(sides.some(([,f])=>f.some(x=>x.illustrative)))box.append(el('p','sb-label-synthetic','Includes illustrative demo images that are not observed sandbox evidence.'));
 return box;
}

function compareEvidencePanels(query,ref,row,measures){
 return [measuresPanel(row,query,ref,measures.coverage,measures.confidence),metadataPanel(query,ref),findingsBySourcePanel(row,query,ref),
   missingEvidencePanel(measures.coverage,query,ref),processComparePanel(query,ref),screenshotComparePanel(query,ref),
   // V53: code similarity moved into the Code evidence section of the comparison (codeEvidenceSection in compare-ui.js).
   ...(typeof yaraComparePanel==='function'?[yaraComparePanel(query,ref)]:[])];
}
