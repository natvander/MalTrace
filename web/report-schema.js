'use strict';

const reportVersion=2;
const reportSources=['file-import','local-static','cape-lab','remote-server'];
const evidenceStates=['observed','inferred','unavailable'];
function reportSourceLabel(source){
  return ({'file-import':'File import','local-static':'Local static inspection','cape-lab':'Configured CAPE lab','remote-server':'Remote server'})[source]||'Unavailable';
}
function reportText(value,max=160){
  return typeof value==='string'?value.trim().slice(0,max):'';
}
function reportTimestamp(value){
  const text=reportText(value,60);
  // Preserve clock text without inventing a time zone for reports that omit it.
  return /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?$/.test(text)?text:null;
}
function sampleMetadata(raw={},fallbackName='',fallbackHash=null){
  const hashes=raw?.hashes||raw;
  const hash=(value,length)=>typeof value==='string'&&value.length===length&&/^[a-f0-9]+$/i.test(value)?value.toLowerCase():null;
  return {name:reportText(raw?.name,100)||fallbackName,sha256:hash(hashes?.sha256,64)||fallbackHash,
    sha1:hash(hashes?.sha1,40),md5:hash(hashes?.md5,32),
    size:Number.isSafeInteger(raw?.size)&&raw.size>=0?raw.size:null,
    type:reportText(raw?.type,160)||null,architecture:reportText(raw?.architecture,35)||null};
}
// V41 evidence integrity: hash of the imported file as received, the engine and reference versions in use,
// and whether the original bytes are preserved in this browser (IndexedDB, bounded).
function readIntegrity(raw){
  if(!raw||typeof raw!=='object')return null;
  const hex=typeof raw.reportSha256==='string'&&/^[a-f0-9]{64}$/.test(raw.reportSha256)?raw.reportSha256:null;
  return {reportSha256:hex,fileName:reportText(raw.fileName,160)||null,engineVersion:reportText(raw.engineVersion,20)||null,
    referenceVersion:reportText(raw.referenceVersion,60)||null,originalPreserved:raw.originalPreserved===true&&Boolean(hex)};
}
const originalBudget=128*1024*1024;
function evidenceDb(store){
  return new Promise((resolve,reject)=>{
    if(typeof indexedDB==='undefined')return reject(Error('IndexedDB is unavailable.'));
    const reports=store==='reports';
    const open=indexedDB.open(reports?'maltrace-originals':'maltrace-screenshots',1);
    open.onupgradeneeded=()=>open.result.createObjectStore(store,{keyPath:reports?'sha256':'report'});
    open.onsuccess=()=>{
      const db=open.result;
      db.onversionchange=()=>db.close();
      resolve(db);
    };
    open.onerror=()=>reject(open.error);
  });
}
const idbDone=(tx)=>new Promise((resolve,reject)=>{tx.oncomplete=()=>resolve();tx.onerror=tx.onabort=()=>reject(tx.error)});
const idbValue=(req)=>new Promise((resolve,reject)=>{req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error)});
async function hashBytes(bytes){return [...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('')}
// Read metadata and evict inside the same write transaction, including across tabs.
async function storeBoundedEvidence(name,record,budget,count){
  const db=await evidenceDb(name);
  try{
    const tx=db.transaction(name,'readwrite'),store=tx.objectStore(name),done=idbDone(tx);
    const records=[];
    const key=record[store.keyPath];
    store.openCursor().onsuccess=event=>{
      const cursor=event.target.result;
      if(cursor){
        if(cursor.primaryKey!==key){
          const {size,storedAt}=cursor.value;
          records.push({key:cursor.primaryKey,size:Number.isSafeInteger(size)&&size>=0?size:budget,storedAt:String(storedAt||'')});
        }
        cursor.continue();return;
      }
      let bytes=record.size+records.reduce((sum,item)=>sum+item.size,0);
      let items=records.length+1;
      for(const old of records.sort((a,b)=>a.storedAt.localeCompare(b.storedAt))){
        if(bytes<=budget&&items<=count)break;
        store.delete(old.key);bytes-=old.size;items--;
      }
      store.put({...record,storedAt:new Date().toISOString()});
    };
    await done;
  }finally{db.close()}
}
async function readStoredEvidence(name,key){
  const db=await evidenceDb(name);
  try{return await idbValue(db.transaction(name).objectStore(name).get(key))??null}finally{db.close()}
}
async function loadOriginal(sha256){
  const saved=await readStoredEvidence('reports',sha256);
  if(!saved)return null;
  const blob=saved.blob instanceof Blob?saved.blob:typeof saved.text==='string'?new Blob([saved.text]):null;
  if(!blob||blob.size>originalBudget/2||await hashBytes(await blob.arrayBuffer())!==sha256)
    throw Error('Stored copy failed hash check');
  return {blob};
}
async function reportIntegrity(bytes,fileName){
  const reportSha256=await hashBytes(bytes);
  return {reportSha256,fileName:reportText(fileName,160)||null,engineVersion:compareEngineVersion,
    referenceVersion:'MITRE ATT&CK '+(typeof attackCatalogVersion==='string'?attackCatalogVersion:'unavailable'),originalPreserved:false};
}
async function preserveOriginal(bytes,{reportSha256,fileName}){
  if(bytes.byteLength>originalBudget/2)return false;
  try{
    let original={blob:new Blob([bytes])};
    // Keep the V50 record shape where UTF-8 text represents the exact input.
    try{
      const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
      original={text,fileName:reportText(fileName,160)};
    }catch{}
    await storeBoundedEvidence('reports',{sha256:reportSha256,...original,size:bytes.byteLength},originalBudget,400);
    return true;
  }catch{return false}
}
function originalRecords(...groups){
  const records=new Map();
  for(const group of groups)for(const raw of Array.isArray(group)?group:[group]){
    const entry=readIntegrity(raw);
    if(entry?.reportSha256&&(!records.has(entry.reportSha256)||entry.originalPreserved))records.set(entry.reportSha256,entry);
  }
  return [...records.values()].slice(0,200);
}
// Optional code excerpt supplied by the report for a finding (assembly and/or C pseudocode). Bounded and
// displayed as text only; MalTrace never generates code for a finding.
function readCodeExcerpt(c){
  if(!c||typeof c!=='object'||Array.isArray(c))return null;
  const block=v=>typeof v==='string'&&v.trim()&&v.length<=6000?v.replace(/\r\n/g,'\n'):null;
  const assembly=block(c.assembly),pseudocode=block(c.pseudocode);
  if(!assembly&&!pseudocode)return null;
  return {function:reportText(c.function,120)||null,address:typeof c.address==='string'&&/^0x[0-9a-f]{1,16}$/i.test(c.address)?c.address.toLowerCase():null,
    assembly,pseudocode,origin:reportText(c.origin,200)||'Code excerpt supplied by the report'};
}
function findingContext(f){
  const code=readCodeExcerpt(f?.code);
  return {evidenceState:evidenceStates.includes(f?.evidenceState)?f.evidenceState:'unavailable',
    references:Array.isArray(f?.references)?f.references.slice(0,8).map(path=>reportText(path,300)).filter(Boolean):[],...(code?{code}:{})};
}
function reportAnalysis(raw,fallback='file-import'){
  const remote=raw?.remote;
  const url=reportText(remote?.url,300);
  const validRemote=Number.isSafeInteger(remote?.task)&&remote.task>0&&
    /^https?:\/\/\d+(?:\.\d+){3}(?::\d+)?\/apiv2\/$/.test(url);
  return {source:reportSources.includes(raw?.source)?raw.source:fallback,
    tools:Array.isArray(raw?.tools)?raw.tools.slice(0,12).map(tool=>({name:reportText(tool?.name,75),version:reportText(tool?.version,80)||null})).filter(tool=>tool.name):[],
    startedAt:reportTimestamp(raw?.startedAt),completedAt:reportTimestamp(raw?.completedAt),
     importedAt:reportTimestamp(raw?.importedAt),integrity:readIntegrity(raw?.integrity),
     ...(Array.isArray(raw?.originals)?{originals:originalRecords(raw.originals)}:{}),
    remote:validRemote?{name:reportText(remote.name,100),url,task:remote.task,retrievedAt:reportTimestamp(remote.retrievedAt)}:null};
}
function declaredAssessment(raw){
  const level=reportText(raw?.level,40), confidence=reportText(raw?.confidence,60);
  if(!['Low','Medium','High','Critical','Insufficient evidence'].includes(level)||!confidence)return null;
  return {level,confidence,source:reportText(raw?.source,140)||'Supplied report'};
}
function analysisFromAdapter(raw,capa){
  const info=capa?raw.meta:raw.info;
  return reportAnalysis({
    source:'file-import',tools:[{name:capa?'CAPA':'CAPE',version:info?.version}],
    startedAt:info?.started,completedAt:info?.ended,importedAt:new Date().toISOString()
  });
}
function reportMappings(findings){
  const mapped=new Map();
  for(const f of findings){
    if(!/^attack-t\d{4}(?:\.\d{3})?$/.test(f.id))continue;
    const id=f.id.slice(7).toUpperCase();
    if(!mapped.has(id))mapped.set(id,{id,sources:[]});
    const entry=mapped.get(id);
    if(!entry.sources.includes(f.source))entry.sources.push(f.source);
  }
  return [...mapped.values()];
}
function reportEvidence(findings,telemetry){
  const classified=source=>[...new Set(findings.filter(f=>f.source===source).map(f=>findingContext(f).evidenceState))];
  const states=source=>{const kinds=classified(source);return kinds.length?kinds:['unavailable']};
  return {static:states('static'),behavior:states('dynamic'),
    processRelationships:telemetry?.processes?.some(row=>row.ppid>0&&row.ppid!==row.pid)?'observed':'unavailable',
    network:telemetry?.records?.length?'observed':'unavailable'};
}
function printSelectedReport(report){
  const data=libraryRecord(report), container=document.getElementById('report-print');
  const {sample,analysis,assessment,evidence}=data;
  const line=(label,value)=>container.append(el('p','',label+': '+(value??'Unavailable')));
  container.replaceChildren(el('h1','','MalTrace report · '+data.name));
  line('SHA-256',sample.sha256);line('Sample type',sample.type);line('Analysis source',reportSourceLabel(analysis.source));
  if(sample.size!==null)line('Sample size',sample.size+' bytes');
  if(sample.architecture)line('Architecture',sample.architecture);
  line('Evidence provenance',report.synthetic?'Synthetic':report.provenance==='remote-retrieved'?'Retrieved from a configured connection':report.provenance);
  if(analysis.remote){
    line('Remote report',analysis.remote.name+' · '+analysis.remote.url+' · task '+analysis.remote.task);
    line('Retrieved',analysis.remote.retrievedAt);
  }
  line('Tool versions',analysis.tools.map(t=>t.name+' '+(t.version??'(version unavailable)')).join(', ')||null);
  line('Analysis started',analysis.startedAt);line('Analysis completed',analysis.completedAt);line('Imported',analysis.importedAt);
  line('Severity',assessment.level);line('Severity rule strength',assessment.confidence);
  if(data.reportedAssessment)line('Source-reported assessment',data.reportedAssessment.level+' · '+data.reportedAssessment.confidence+' · '+data.reportedAssessment.source);
  line('ATT&CK mappings',data.attackMappings.map(m=>m.id).join(', ')||null);
  line('Process relationships',evidence.processRelationships);line('Network evidence',evidence.network);
  for(const [category,items] of [
    ['Static findings',data.findings.filter(f=>f.source==='static')],
    ['Behavioral findings',data.findings.filter(f=>f.source==='dynamic')],
    ['Process relationships',data.telemetry?.processes||[]],
    ['Network observations',data.telemetry?.records||[]]
  ]){
    container.append(el('h2','',category));
    if(!items.length){container.append(el('p','','Unavailable'));continue}
    const list=el('ul');
    for(const row of items){
      const text=row.id?`${row.label} [${row.evidenceState}] — ${row.evidence} ${row.references.join(' · ')}`:
        row.pid?`${row.name} · PID ${row.pid} · Reported parent ${row.ppid??'unavailable'} · ${row.path}`:
        `${row.kind} · ${[row.protocol,row.target,row.port].filter(Boolean).join(' · ')} · ${row.path}`;
      list.append(el('li','',text));
    }
    container.append(list);
  }
  document.body.dataset.printReport='';
  const reset=()=>{delete document.body.dataset.printReport;container.replaceChildren()};
  try{window.print()}finally{reset()}
}
