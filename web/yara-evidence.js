'use strict';
// V50 YARA rule matches. Two sources only: YARA results a CAPE report already contains, and a local scan with the
// analyst's own rule file and a YARA / YARA-X tool installed on this machine (server/yara.mjs). Rules are never
// downloaded and files are never sent anywhere. YARA matches are separate evidence: they are shown beside the
// similarity score and never change it. A rule that did not match is not evidence that a behavior is absent.

const yaraIdent=/^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const yaraScopes=['sample','dropped file','payload','process dump','process memory'];
const yaraSources={cape:'CAPE report','local-scan':'Local YARA scan',report:'Imported report'};
const yaraText=(v,n=200)=>typeof v==='string'||typeof v==='number'||typeof v==='boolean'?String(v).replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g,' ').trim().slice(0,n):'';
const yaraDefang=v=>yaraText(v,120).replace(/https:\/\//gi,'hxxps://').replace(/http:\/\//gi,'hxxp://').replaceAll('.','[.]');
// Rule descriptions are prose: only the URLs in them are defanged.
const yaraProse=v=>String(v||'').replace(/\bhttps?:\/\/[^\s"'<>]+/gi,u=>yaraDefang(u));

function yaraEntry(raw){
  if(!raw||typeof raw!=='object'||!yaraIdent.test(raw.rule||''))return null;
  const meta={};
  if(raw.meta&&typeof raw.meta==='object'&&!Array.isArray(raw.meta))
    for(const [k,v] of Object.entries(raw.meta).slice(0,12))if(yaraIdent.test(k)&&yaraText(v))meta[k]=yaraText(v);
  const strings=(Array.isArray(raw.strings)?raw.strings:[]).slice(0,10).filter(s=>s&&typeof s==='object').map(s=>({
    id:/^\$[A-Za-z0-9_]{0,63}$/.test(s.id||'')?s.id:'',offset:/^0x[0-9a-f]{1,16}$/i.test(s.offset||'')?s.offset.toLowerCase():'',data:yaraText(s.data,120)
  })).filter(s=>s.id||s.offset||s.data);
  return {rule:raw.rule,namespace:yaraIdent.test(raw.namespace||'')?raw.namespace:'default',
    source:Object.hasOwn(yaraSources,raw.source)?raw.source:'report',scope:yaraScopes.includes(raw.scope)?raw.scope:'sample',
    target:yaraText(raw.target,120),reference:yaraText(raw.reference,160),description:yaraText(raw.description||meta.description,240),meta,strings,
    tool:yaraText(raw.tool,80),rulesSha256:/^[a-f0-9]{64}$/i.test(raw.rulesSha256||'')?raw.rulesSha256.toLowerCase():'',
    scannedAt:typeof raw.scannedAt==='string'&&!Number.isNaN(Date.parse(raw.scannedAt))?new Date(raw.scannedAt).toISOString():''};
}
const yaraKey=y=>[y.namespace,y.rule,y.source,y.scope,y.target,y.rulesSha256].join('\u0000');
function readYara(raw){
  const out=[],seen=new Set();
  for(const item of Array.isArray(raw)?raw.slice(0,600):[]){
    const y=yaraEntry(item);if(!y||seen.has(yaraKey(y)))continue;seen.add(yaraKey(y));out.push(y);
    if(out.length>=300)break;
  }
  return out;
}
const mergeYara=(a=[],b=[])=>readYara([...(a||[]),...(b||[])]);

// CAPE stores YARA hits on the target file, dropped files, extracted payloads and process dumps, as
// {name, meta, strings:[matched data], addresses:{"$id":offset}}. Both its "yara" and "cape_yara" lists are read.
function capeYara(raw){
  const out=[];
  const take=(list,scope,path,target)=>{
    for(const [i,hit] of (Array.isArray(list)?list:[]).slice(0,100).entries()){
      const rule=typeof hit?.name==='string'?hit.name.trim():'';if(!yaraIdent.test(rule))continue;
      const addresses=hit.addresses&&typeof hit.addresses==='object'&&!Array.isArray(hit.addresses)?Object.entries(hit.addresses):[];
      const strings=addresses.length?addresses.filter(([,v])=>Number.isSafeInteger(v)&&v>=0).map(([id,v])=>({id,offset:'0x'+v.toString(16),data:''})):
        (Array.isArray(hit.strings)?hit.strings:[]).filter(s=>typeof s==='string').map(data=>({id:'',offset:'',data}));
      out.push({rule,namespace:'default',source:'cape',scope,target,reference:path+'['+i+']',meta:hit.meta,description:hit.meta?.description,strings});
    }
  };
  const file=raw?.target?.file;
  for(const k of ['yara','cape_yara'])take(file?.[k],'sample','target.file.'+k,yaraText(file?.name,120));
  for(const [field,scope] of [['dropped','dropped file'],['procdump','process dump'],['procmemory','process memory']])
    for(const [i,item] of (Array.isArray(raw?.[field])?raw[field]:[]).slice(0,200).entries())
      for(const k of ['yara','cape_yara'])take(item?.[k],scope,field+'['+i+'].'+k,yaraText(item?.name||item?.process_name||item?.path,120));
  for(const [i,item] of (Array.isArray(raw?.CAPE?.payloads)?raw.CAPE.payloads:[]).slice(0,200).entries())
    for(const k of ['yara','cape_yara'])take(item?.[k],'payload','CAPE.payloads['+i+'].'+k,yaraText(item?.name||item?.path,120));
  return readYara(out);
}

function yaraWhere(list){
  const parts=[...new Set(list.map(y=>yaraSources[y.source]+(y.scope==='sample'?'':' · '+y.scope)+(y.rulesSha256?' · rules '+y.rulesSha256.slice(0,12):'')))];
  return parts.join('; ');
}
function yaraStrings(list){
  const s=list.flatMap(y=>y.strings).slice(0,3).map(x=>[x.id,x.offset&&'@'+x.offset,x.data&&yaraDefang(x.data)].filter(Boolean).join(' '));
  return s.length?s.join(' · '):'No matched strings recorded';
}
// Compare panel: rules matched in both reports, or in only one of them. Not part of the similarity score.
function yaraComparePanel(query,ref){
  const box=el('section','compare-block yara-compare');box.setAttribute('aria-label','YARA rule matches');
  box.append(el('h3','','YARA rule matches (separate evidence)'));
  const name=r=>r.demo?r.name:typeof reportLabel==='function'?reportLabel(r):r.name;
  const sides=[query,ref].map(r=>Array.isArray(r?.yara)?r.yara:[]);
  if(!sides[0].length&&!sides[1].length){
    box.append(el('p','muted','YARA results unavailable for both reports. Import a CAPE report that includes YARA results, or scan the file with your own rules in Static Workbench.'),
      el('p','muted','No YARA result is not evidence that a rule would not match.'));
    return box;
  }
  const group=list=>{const m=new Map();for(const y of list){const k=y.rule.toLowerCase();if(!m.has(k))m.set(k,[]);m.get(k).push(y)}return m};
  const [a,b]=sides.map(group), names=[...new Set([...a.keys(),...b.keys()])].sort();
  const shared=names.filter(k=>a.has(k)&&b.has(k)), onlyA=names.filter(k=>a.has(k)&&!b.has(k)), onlyB=names.filter(k=>!a.has(k)&&b.has(k));
  box.append(el('p','yara-summary',shared.length+' shared · '+onlyA.length+' only in '+name(query)+' · '+onlyB.length+' only in '+name(ref)));
  for(const [r,list] of [[query,sides[0]],[ref,sides[1]]])
    if(!list.length)box.append(el('p','muted','YARA results unavailable for '+name(r)+'. Its rules are therefore shown as "Only in" the other report; that is not evidence the rule would not match '+name(r)+'.'));
  const table=el('table','overlap-table yara-table'),head=el('tr');
  for(const t of ['Rule','Description',name(query),name(ref),'Result']){const th=el('th','',t);th.scope='col';head.append(th)}
  const thead=el('thead');thead.append(head);const tbody=el('tbody');
  for(const k of [...shared,...onlyA,...onlyB]){
    const x=a.get(k)||[],y=b.get(k)||[],any=x[0]||y[0],tr=el('tr');tr.dataset.rule=any.rule;
    const cell=(list,label)=>{const td=el('td');td.dataset.label=label;if(!list.length){td.append(el('span','muted','Not matched or not scanned'));return td}
      td.append(el('div','',yaraWhere(list)),el('div','mono muted',yaraStrings(list)));return td};
    const kind=x.length&&y.length?'shared':x.length?'mine':'theirs';
    const res=el('td');res.dataset.label='Result';res.append(el('span','overlap-tag overlap-tag-'+kind,kind==='shared'?'Shared by both':'Only in '+name(kind==='mine'?query:ref)));
    const rule=el('td','mono',any.namespace==='default'?any.rule:any.namespace+':'+any.rule),about=el('td','',yaraProse(any.description)||'No description in the rule metadata');
    rule.dataset.label='Rule';about.dataset.label='Description';
    tr.append(rule,about,cell(x,name(query)),cell(y,name(ref)),res);
    tbody.append(tr);
  }
  table.append(thead,tbody);const wrap=el('div','overlap-wrap');wrap.append(table);box.append(wrap);
  box.append(el('p','muted','YARA matches are listed beside the similarity score and are not part of it. Rule sets can differ between sources and runs, so compare matches from the same rule file (shown by its SHA-256 prefix) where possible. Matched data is shown defanged.'));
  return box;
}

// Static Workbench: scan the opened file with a rule file the analyst chooses. Results stay in this browser and are
// added to the PE inspection report when it is saved.
let yaraWorkbench=null;
function yaraWorkbenchBlock(bytes){
  yaraWorkbench=null;
  const box=el('section','workbench-block yara-workbench');box.setAttribute('aria-label','YARA scan');
  box.append(el('h3','','YARA scan'),el('p','muted','Scan this file with your own YARA rule file using the YARA or YARA-X tool configured in Settings. The rule file and the file stay on this computer; rules are never downloaded.'));
  const pick=el('input');pick.type='file';pick.accept='.yar,.yara,.txt';pick.id='yara-rules';pick.className='sr-only';
  const choose=el('label','button subtle','Choose rule file');choose.htmlFor='yara-rules';
  const run=el('button','button','Scan with YARA');run.type='button';run.disabled=true;run.id='yara-scan';
  const status=el('p','muted','No rule file chosen.');status.setAttribute('role','status');status.id='yara-status';
  const results=el('div','yara-results');
  const bar=el('div','toolbar');bar.append(choose,pick,run);box.append(bar,status,results);
  let rules=null;
  pick.onchange=async()=>{
    const f=pick.files[0];rules=null;run.disabled=true;results.replaceChildren();
    if(!f)return;
    if(f.size>1048576){status.textContent='Choose a YARA rule file up to 1 MiB.';return}
    rules={name:yaraText(f.name,120),bytes:new Uint8Array(await f.arrayBuffer())};run.disabled=false;
    status.textContent='Rule file: '+rules.name+'. Ready to scan.';
  };
  run.onclick=async()=>{
    if(!rules)return;
    run.disabled=true;status.textContent='Scanning with local YARA…';results.replaceChildren();
    try{
      const body=new Blob([rules.bytes,bytes]);
      const data=await api('/api/yara',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-MalTrace-Rules-Length':String(rules.bytes.length)},body},
        typeof queueRequestTimeout==='number'?queueRequestTimeout:120000);
      if(bytes!==inspectBytes)return;
      const tool=(data.tool?.flavor==='yara-x'?'YARA-X ':'YARA ')+(data.tool?.version||'');
      yaraWorkbench={bytes,entries:readYara((data.matches||[]).map(m=>({...m,source:'local-scan',scope:'sample',
        target:typeof inspectName==='string'?inspectName:'',reference:'Rule file '+rules.name,tool,rulesSha256:data.rulesSha256,scannedAt:data.scannedAt})))};
      status.textContent=yaraWorkbench.entries.length+' rule'+(yaraWorkbench.entries.length===1?'':'s')+' matched · '+tool.trim()+' · rules SHA-256 '+data.rulesSha256.slice(0,12)+'…'+
        (data.truncated?' · list truncated at 500 rules':'')+'. Save PE inspection report to keep the matches with this file.';
      if(!yaraWorkbench.entries.length)results.append(el('p','muted','No rule matched. That is not evidence that the file is benign.'));
      else results.append(workTable(['Rule','Description','Matched strings (defanged)'],yaraWorkbench.entries.map(y=>[
        y.namespace==='default'?y.rule:y.namespace+':'+y.rule,yaraProse(y.description)||'—',yaraStrings([y])])));
    }catch(err){if(bytes===inspectBytes)status.textContent='YARA scan unavailable. '+err.message}
    finally{run.disabled=!rules}
  };
  return box;
}
// Results belong to the exact bytes that were scanned; opening another file discards them.
const yaraWorkbenchFor=bytes=>yaraWorkbench&&yaraWorkbench.bytes===bytes?yaraWorkbench.entries:[];
