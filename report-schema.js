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
function findingContext(f){
  return {evidenceState:evidenceStates.includes(f?.evidenceState)?f.evidenceState:'unavailable',
    references:Array.isArray(f?.references)?f.references.slice(0,8).map(path=>reportText(path,300)).filter(Boolean):[]};
}
function reportAnalysis(raw,fallback='file-import'){
  const remote=raw?.remote;
  const url=reportText(remote?.url,300);
  const validRemote=Number.isSafeInteger(remote?.task)&&remote.task>0&&
    /^https?:\/\/\d+(?:\.\d+){3}(?::\d+)?\/apiv2\/$/.test(url);
  return {source:reportSources.includes(raw?.source)?raw.source:fallback,
    tools:Array.isArray(raw?.tools)?raw.tools.slice(0,12).map(tool=>({name:reportText(tool?.name,75),version:reportText(tool?.version,80)||null})).filter(tool=>tool.name):[],
    startedAt:reportTimestamp(raw?.startedAt),completedAt:reportTimestamp(raw?.completedAt),
    importedAt:reportTimestamp(raw?.importedAt),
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
  line('Severity',assessment.level);line('Confidence',assessment.confidence);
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
