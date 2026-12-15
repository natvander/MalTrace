'use strict';

const rbSections=[
  ['summary','Executive summary'],['sample','Sample information'],['static','Static findings'],['dynamic','Imported behavioral findings'],
  ['process','Process graph'],['network','Network observations'],['compare','Comparison results'],['code','Assembly and C evidence'],
  ['screens','Sandbox screenshots'],['yara','YARA rule matches'],['attack','MITRE ATT&CK'],['intel','Threat intelligence'],['notes','Analyst notes'],
  ['board','Evidence board'],['recommend','Defensive recommendations'],['method','Methodology'],['limits','Known limitations'],['integrity','Evidence integrity']
];
let rbOrder=rbSections.map(([id])=>id), rbSelection=new Set(rbOrder.filter(id=>id!=='notes')),rbCase=null,rbModel=null;
const rbSafeImage=src=>typeof src==='string'&&/^\/(?:demo\/sandbox-frame-[12]\.png|fixtures\/(?:screens|recordings)\/[a-z0-9-]+\.png|api\/analysis\/[a-z0-9-]{36}\/screenshots\/\d{1,2})$/i.test(src);
const rbCell=value=>invText(value===null||value===undefined?'Unavailable':String(value),12000);
const rbDefang=value=>rbCell(value).replace(/https:\/\//gi,'hxxps://').replace(/http:\/\//gi,'hxxp://').replaceAll('.','[.]');
const rbReports=c=>c?c.reports.map(invReport).filter(Boolean):[reports.find(r=>r.uid===$('query').value)].filter(Boolean);

function rbBuild(){
  const linked=rbReports(rbCase);
  const available=linked.slice(0,20), cards=rbCase?.evidence.filter(e=>e.included)||[];
  const input=$('rb-meta').elements, meta=Object.fromEntries(['title','analyst','identifier','date','organization'].map(name=>[name,invText(input[name].value,160)]));
  meta.title=meta.title||'Investigation report';
  const result={schema:'maltrace/investigation-report-v1',meta,sections:[]};
  const sections=new Map(rbSections);
  const selected=new Set(rbOrder.filter(id=>rbSelection.has(id)));
  const needSummary=['summary','compare','recommend','limits'].some(id=>selected.has(id));
  const summaries=needSummary?available.map(r=>[r,invSummaryModel(r,selected.has('compare')?compare(r,mineFor(r),'all','weighted'):[])]):[];
  const take=(list,max=180)=>({items:list.slice(0,max),omitted:Math.max(0,list.length-max)});
  for(const id of rbOrder){
    if(!selected.has(id))continue;
    const section={id,title:sections.get(id),rows:[],notes:[]};
    const add=(headers,rows,max)=>{const {items,omitted}=take(rows,max);section.columns=headers;section.rows=items.map(row=>row.map(rbCell));
      if(omitted)section.notes.push(omitted+' additional rows were omitted from this bounded export.')};
    const reportFindings=source=>available.flatMap(r=>r.findings.filter(f=>f.source===source).map(f=>[
      r.name,f.id,f.label,evidenceClass(r,f).label,f.evidence,(f.references||[]).join(' · ')||'Unavailable'
    ]));
    switch(id){
      case 'summary':
        add(['Report','Severity','Severity rule strength','Assessment basis','Key observations'],summaries.map(([r,s])=>[
          r.name,s.severity,s.severityConfidence,s.severityBasis,s.observations.map(o=>o.title+' ['+o.classification+'] · '+o.reference).join('\n')]));
        break;
      case 'sample':
        add(['Report','Sample SHA-256','Type','Size','Source'],available.map(r=>[
          r.name,r.sha256,r.sample?.type,r.sample?.size,reportSourceLabel(r.analysis?.source)]));break;
      case 'static':case 'dynamic':
        add(['Report','Evidence ID','Finding','Provenance','Excerpt','Source references'],reportFindings(id));break;
      case 'process':
        add(['Report','Process','PID','Reported parent','Source field'],available.flatMap(r=>(r.telemetry?.processes||[]).map(p=>[r.name,p.name,p.pid,p.ppid,p.path])));
        section.graphs=available.slice(0,4).map(r=>({name:r.name,nodes:(r.telemetry?.processes||[]).slice(0,16).map(p=>({pid:p.pid,parent:p.ppid,name:p.name}))})).filter(graph=>graph.nodes.length);
        if(section.graphs.length)section.notes.push('Graph shows only reported parent links among the first 16 process records of each illustrated report.');
        break;
      case 'network':
        add(['Report','Protocol','Target (defanged)','Port','Observation','Source field'],available.flatMap(r=>(r.telemetry?.records||[]).map(n=>[
          r.name,n.protocol,rbDefang(n.target),n.port,netLabels[n.kind]||n.kind,n.path])));break;
      case 'compare':
        add(['Report','Reference','Similarity','Coverage','Comparison confidence','Confidence basis'],summaries.flatMap(([r,s])=>s.ranking.map(x=>[
          r.name,x.name,x.score,x.coverage,x.confidence,x.reason])));
        section.notes.push('Ranking uses the local reference pool under the weighted, all-evidence method. Severity and attribution are not derived from the rank.');break;
      case 'code':
        section.code=take([
          ...cards.filter(e=>e.kind==='Assembly'||e.kind==='Decompiled C').map(e=>({title:e.title,reference:e.reference,evidenceId:e.id,
            classification:e.classification,source:e.source,language:e.kind==='Assembly'?'asm':'c',text:e.detail})),
          ...available.flatMap(r=>r.findings.filter(f=>f.code).flatMap(f=>[['asm',f.code.assembly],['c',f.code.pseudocode]].filter(([,text])=>text).map(([language,text])=>({
            title:r.name+' · '+f.label,reference:[f.code.function,f.code.address,...(f.references||[])].filter(Boolean).join(' · '),evidenceId:f.id,
            classification:evidenceClass(r,f).label,source:f.code.origin,language,text
          }))))
        ],36).items.map(row=>({...row,text:invText(row.text,6000)+(row.text.length>6000?'\n[Excerpt truncated]':'')}));
        break;
      case 'screens':{
        const images=new Map();
        const rows=[];
        for(const r of available){
          const frames=sandboxScreens(r);
          for(const frame of frames){
            // Blob URLs here come only from the validated live or restored Sandbox frame objects.
            if((rbSafeImage(frame.src)||frame.src?.startsWith('blob:')&&frame.sha256)&&images.size<24)images.set(frame.src,{
              title:r.name+' · frame '+frame.number,classification:r.synthetic||r.demo||frame.illustrative?'Synthetic':'Reported screenshot',
              source:rbCell(frame.provenance),reference:rbCell(frame.event||frame.path),time:rbCell(frame.timestamp)
            });
            rows.push([r.name,frame.number,frame.sha256,frame.provenance,frame.timestamp,'Available']);
          }
          for(const frame of r.screenshots||[])if(!frames.some(live=>live.number===frame.number&&(!frame.sha256||live.sha256===frame.sha256)))
            rows.push([r.name,frame.number,frame.sha256,frame.provenance,frame.timestamp,'Image unavailable']);
        }
        add(['Report','Frame','Image SHA-256','Provenance','Capture time','Availability'],rows);
        for(const e of cards)if(e.kind==='Screenshot'&&rbSafeImage(e.image)&&!images.has(e.image)&&images.size<24)images.set(e.image,{
          title:e.title,classification:e.classification,source:e.source,reference:e.reference,time:'Unavailable'
        });
        section.images=[...images].map(([src,value])=>Object.defineProperty(value,'src',{value:src}));
        if(cards.some(e=>e.kind==='Screenshot'&&!e.image&&!available.some(r=>invLocation(r)===e.report&&sandboxScreens(r).some(f=>f.sha256&&f.sha256===e.imageHash))))
          section.notes.push('Some bookmarked screenshots are source references only. Their image copy is unavailable.');
        break;
      }
      case 'yara':
        add(['Report','Rule','Source','Scope','Description','Matched strings (defanged)'],available.flatMap(r=>(r.yara||[]).map(y=>[
          r.name,y.namespace==='default'?y.rule:y.namespace+':'+y.rule,yaraSources[y.source]+(y.rulesSha256?' · rules '+y.rulesSha256.slice(0,12):''),y.scope,
          yaraProse(y.description)||'Unavailable',yaraStrings([y])])));
        section.notes.push('YARA matches are separate evidence and are not part of similarity. A rule that did not match is not evidence of absence.');break;
      case 'attack':
        add(['Report','Technique','Evidence types'],available.flatMap(r=>reportMappings(r.findings).map(m=>[r.name,m.id,m.sources.join(', ')])));break;
      case 'intel':
        add(['Report','CVE','Scoring version','Published score','Source'],available.flatMap(r=>(r.vulnerabilities||[]).flatMap(entry=>
          Object.entries(entry.ratings||{}).map(([version,rating])=>[r.name,entry.id,version,rating.score,rating.source]))));
        section.notes.push('Only locally supplied published vulnerability context is included. This report does not query intelligence services.');break;
      case 'notes':
        add(['Source','Analyst note'],[...(rbCase?.notes?[['Case notes',rbCase.notes]]:[]),
          ...available.flatMap(r=>sessionReviews[reviewId(r)]?.note?[[r.name,sessionReviews[reviewId(r)].note]]:[])]);break;
      case 'board':
        add(['ID','Description','Category','Evidence quality','Original reference','Excerpt','Tags','Analyst annotation'],
          cards.map(e=>[e.id,e.title,e.kind,e.classification,[e.source,e.reference].filter(Boolean).join(' · '),e.detail,e.tags.join(', '),
            [selected.has('notes')?e.note:'',e.confirmedAt?'Analyst-confirmed '+e.confirmedAt:''].filter(Boolean).join(' · ')]));break;
      case 'recommend':
        add(['Report','Defensive recommendation'],summaries.flatMap(([r,s])=>s.recommendations.map(text=>[r.name,text])));break;
      case 'method':
        section.notes.push('Compare engine '+compareEngineVersion+' · '+xRefVersion(),compareMethodology.summary,...compareMethodology.steps,compareMethodology.notScored);
        break;
      case 'limits':
        section.notes.push(...new Set(summaries.flatMap(([,s])=>s.limitations)));
        if(linked.length>20)section.notes.push((linked.length-20)+' linked reports were omitted; this builder renders at most 20.');
        if(!available.length)section.notes.push('No linked report from this case is currently available.');
        break;
      case 'integrity':
        add(['Report','Provenance','Original report SHA-256','Original retained','Imported'],available.flatMap(r=>{
          const originals=originalRecords(r.analysis?.integrity,r.analysis?.originals);
          return (originals.length?originals:[null]).map(entry=>[r.name,r.synthetic||r.demo?'Synthetic':r.provenance,entry?.reportSha256,
            entry?.originalPreserved?'Recorded at import; verify from History':'Not recorded',r.analysis?.importedAt]);
        }));
        break;
    }
    result.sections.push(section);
  }
  return result;
}
function rbSvg(graph){
  const namespace='http://www.w3.org/2000/svg', svg=document.createElementNS(namespace,'svg');
  svg.setAttribute('viewBox','0 0 640 '+(graph.nodes.length*24+20));svg.setAttribute('role','img');svg.setAttribute('aria-label',graph.name+' reported process relationships');
  const indices=new Map(), duplicates=new Set();
  graph.nodes.forEach((p,i)=>{if(indices.has(p.pid))duplicates.add(p.pid);indices.set(p.pid,i)});
  function shape(tag,attrs,text){const node=document.createElementNS(namespace,tag);
    for(const [k,v] of Object.entries(attrs))node.setAttribute(k,v);if(text)node.textContent=text;svg.append(node)}
  const y=i=>i*24+18;
  graph.nodes.forEach((p,i)=>{
    const parent=indices.get(p.parent);
    if(p.parent>0&&parent!==undefined&&parent!==i&&!duplicates.has(p.parent)&&!duplicates.has(p.pid))
      shape('path',{d:`M 42 ${y(parent)} H 14 V ${y(i)} H 42`,fill:'none',stroke:'#2685ae'});
    shape('text',{x:49,y:y(i)+4,fill:'currentColor','font-size':13},p.name+' · PID '+(p.pid??'unavailable'));
  });
  return svg;
}
function rbRender(model,target,prefix){
  target.replaceChildren(el('h1','',model.meta.title));
  for(const [key,label] of [['analyst','Analyst'],['organization','Organization'],['identifier','Case identifier'],['date','Investigation date']])
    if(model.meta[key])target.append(el('p','',label+': '+model.meta[key]));
  const toc=el('ol','rb-toc');target.append(el('h2','','Contents'),toc);
  for(const [index,section] of model.sections.entries()){
    const item=el('li',''), id=prefix+section.id, link=el('a','',section.title);link.href='#'+id;
    link.onclick=event=>{event.preventDefault();$(id)?.scrollIntoView({block:'start'})};item.append(link);toc.append(item);
    const block=el('section','rb-section');block.id=id;
    block.append(el('h2','',(index+1)+'. '+section.title));
    if(section.rows.length){
      const table=el('table','work-table'), head=el('thead'), labels=el('tr');
      const columns=el('colgroup'), weights=section.columns.map(name=>/Excerpt|note|Basis|Recommendation|observations/i.test(name)?3:1);
      const total=weights.reduce((sum,weight)=>sum+weight,0);
      for(const weight of weights){const column=el('col');column.style.width=100*weight/total+'%';columns.append(column)}
      for(const title of section.columns){const th=el('th','',title);th.scope='col';labels.append(th)}head.append(labels);
      const body=el('tbody');
      for(const row of section.rows){const tr=el('tr');tr.append(...row.map(text=>el('td','',text)));body.append(tr)}
      table.append(columns,head,body);const wrap=el('div','table-scroll');wrap.append(table);block.append(wrap);
    }
    for(const graph of section.graphs||[])block.append(el('h3','',graph.name),rbSvg(graph));
    for(const code of section.code||[]){
      const entry=el('div','rb-code');entry.append(el('h3','',code.title),el('p','muted',[code.evidenceId,code.classification,code.source,code.reference].filter(Boolean).join(' · ')));
      const listing=el('pre','');listing.append(codeHlCode(code.text,code.language,null,false));entry.append(listing);block.append(entry);
    }
    for(const picture of section.images||[]){
      const figure=el('figure',''), image=el('img');image.src=picture.src;image.alt=picture.title;image.decoding='async';
      image.onerror=()=>image.replaceWith(el('p','muted','Screenshot unavailable.'));
      figure.append(image,el('figcaption','',[picture.title,picture.classification,picture.source,picture.reference,picture.time].join(' · ')));
      block.append(figure);
    }
    if(block.children.length===1)block.append(el('p','muted','Evidence unavailable for this section.'));
    for(const note of section.notes)block.append(el('p','muted',note));
    target.append(block);
  }
}
function rbList(){
  const list=$('rb-sections');list.replaceChildren(...rbOrder.map((id,index)=>{
    const row=el('li','toolbar'), meta=rbSections.find(entry=>entry[0]===id);
    const label=el('label',''), check=el('input');check.type='checkbox';check.checked=rbSelection.has(id);
    check.onchange=()=>{if(check.checked)rbSelection.add(id);else rbSelection.delete(id);rbRefresh()};
    label.append(check,document.createTextNode(' '+meta[1]));row.append(label);
    for(const d of [-1,1]){
      const move=invButton(d<0?'Up':'Down',()=>{[rbOrder[index],rbOrder[index+d]]=[rbOrder[index+d],rbOrder[index]];rbList();rbRefresh()});
      move.setAttribute('aria-label',(d<0?'Move up ':'Move down ')+meta[1]);move.disabled=!rbOrder[index+d];row.append(move);
    }
    return row;
  }));
}
function rbRefresh(){
  rbModel=rbBuild();rbRender(rbModel,$('rb-preview'),'rb-preview-');
}
async function rbOpen(c){
  for(const r of rbReports(c).slice(0,20)){
    // Only reports with a saved screenshot manifest need an IndexedDB lookup.
    if(r.screenshots?.length&&!sandboxScreens(r).length)await sbLoadArchive(r);
  }
  rbCase=c;
  $('rb-meta').elements.title.value=c?.name||'Investigation report';
  $('rb-meta').elements.identifier.value=c?.id||'';
  $('rb-meta').elements.date.value=new Date().toISOString().slice(0,10);
  rbList();rbRefresh();
  if(!$('report-builder').open)$('report-builder').showModal();
  $('report-builder-title').focus();
}
function rbCsv(value){
  const string=rbCell(value);
  const safe=/^[\s\u0000-\u001f]*[=+\-@]/.test(string)?"'"+string:string;
  return '"'+safe.replaceAll('"','""')+'"';
}
function rbExportCsv(){
  const model=rbBuild();
  const lines=[['Section number','Section','Row number','Field','Value']];
  model.sections.forEach((section,index)=>section.rows.forEach((row,ri)=>row.forEach((value,ci)=>lines.push([index+1,section.title,ri+1,section.columns[ci],value]))));
  const url=URL.createObjectURL(new Blob([lines.map(line=>line.map(rbCsv).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}));
  const anchor=el('a');anchor.href=url;anchor.download='maltrace-investigation.csv';document.body.append(anchor);anchor.click();anchor.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function rbPrint(){
  const button=$('rb-pdf');button.disabled=true;
  const target=$('report-print');
  try{
    const model=rbBuild();rbRender(model,target,'rb-print-');
    await Promise.all([...target.querySelectorAll('img')].map(image=>image.decode().catch(()=>{})));
    document.body.dataset.printReport='';
    document.body.dataset.investigationPrint='';
    window.print();
  }finally{
    delete document.body.dataset.printReport;delete document.body.dataset.investigationPrint;target.replaceChildren();button.disabled=false;
  }
}
export function initInvestigationReport(){
  $('rb-close').onclick=()=>$('report-builder').close();
  $('rb-meta').onsubmit=event=>{event.preventDefault();rbRefresh()};
  $('rb-preview-button').onclick=rbRefresh;
  $('rb-json').onclick=()=>download(rbBuild(),'maltrace-investigation.json');
  $('rb-csv').onclick=rbExportCsv;
  $('rb-pdf').onclick=rbPrint;
  return rbOpen;
}
