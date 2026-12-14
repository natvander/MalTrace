'use strict';
// MalTrace comparison engine. Shared by the browser (classic script) and Node (benchmark, tests).
// compare() is the V35–V40 engine moved here unchanged; the rest explains or measures it and
// never feeds back into the score.

const compareEngineVersion='1.0.0';            // bump whenever compare() scoring changes
const compareMethodology={
 version:compareEngineVersion,
 summary:'Weighted overlap of finding IDs within evidence types present on both reports.',
 steps:[
  'Findings are keyed by evidence type and ID (for example dynamic:attack-t1543.003). Duplicate keys in one report count once.',
  'Only evidence types (static, imported behavioral) that both reports contain are comparable; a type present on one side only is excluded from the score.',
  'Each key gets a rarity weight w = 1 + ln((N + 1) / (n + 1)), where N is the number of reference reports in the pool and n is how many of them contain the key.',
  'Similarity = sum of weights of shared keys / sum of weights of all comparable keys on either side. All comparable keys matching gives 100%.',
  'If either report has no findings, or no evidence type is present on both sides, the result is "Not comparable" rather than 0%.',
  'The "Shared finding count" method ranks by the number of shared keys instead.'],
 notScored:'Network observations, process names, file metadata and screenshots are shown for context and do not change the score.',
 caveats:['Similarity is a descriptive overlap measure, not a probability of family membership.',
  'Weights depend on the reference pool, so the same pair can score differently against a different library.',
  'Missing findings can mean unobserved behavior, not absent behavior.',
  'Similarity is independent of severity, which is assessed per report.']
};

const key=f=>f.source+':'+f.id;
function compare(query,refs,mode,method='weighted'){
 const map=r=>new Map(r.findings.filter(f=>mode==='all'||mode===f.source).map(f=>[key(f),f]));
 const q=map(query), rr=refs.map(r=>({...r,map:map(r)})), freq=new Map();
 rr.forEach(r=>r.map.forEach((_,k)=>freq.set(k,(freq.get(k)||0)+1)));
 // V56: weights and the query's evidence types are computed once per call instead of once per reference and
 // comparison (same values, same order of summation, so scores are unchanged).
 const wCache=new Map(),weight=k=>{let w=wCache.get(k);if(w===undefined){w=1+Math.log((rr.length+1)/((freq.get(k)||0)+1));wCache.set(k,w)}return w};
 const qSources=new Set([...q.values()].map(f=>f.source));
 return rr.map(r=>{
   const rSources=new Set([...r.map.values()].map(f=>f.source));
   const sameSource=f=>qSources.has(f.source)&&rSources.has(f.source);
   const unique=new Set([...q.values(),...r.map.values()].filter(sameSource).map(key));
   const common=[...q.keys()].filter(k=>r.map.has(k)).sort((a,b)=>weight(b)-weight(a)||a.localeCompare(b));
   const sum=ks=>[...ks].reduce((s,k)=>s+weight(k),0);
   const score=unique.size&&q.size&&r.map.size?(method==='count'?common.length:common.length===unique.size?1:sum(common)/sum(unique)):null;
   return {r,score,common:common.map(k=>({a:q.get(k),b:r.map.get(k),count:freq.get(k),weight:weight(k)})),
     comparable:[...unique].length,totalWeight:sum(unique),queryCount:q.size,refCount:r.map.size,
     refOnly:[...r.map].filter(([k])=>!q.has(k)).map(([,f])=>f),
     queryOnly:[...q].filter(([k])=>!r.map.has(k)).map(([,f])=>f)};
 }).sort((a,b)=>(b.score??-1)-(a.score??-1)||a.r.name.localeCompare(b.r.name));
}

// ---------- Explanation: category breakdown and reasons ----------
const sameReport=(a,b)=>a.uid!=null?a.uid===b.uid:a.id!=null?a.id===b.id:a.name===b.name;
const jaccard=(a,b)=>{if(!a.size||!b.size)return null;let n=0;for(const x of a)if(b.has(x))n++;return n/(a.size+b.size-n)};
function similarityBreakdown(query,ref,pool,mode='all'){
 // Per-type scores use the same pool (same rarity weights) as the overall score.
 const one=m=>mode!=='all'&&mode!==m?null:compare(query,pool,m).find(x=>sameReport(x.r,ref));
 const cat=(id,label,scored,value,detail,available)=>({id,label,scored,value,detail,available});
 const st=one('static'),dy=one('dynamic');
 const techniques=r=>new Set(r.findings.filter(f=>f.id.startsWith('attack-')&&(mode==='all'||f.source===mode)).map(f=>f.id.slice(7)));
 const net=r=>new Set((r.telemetry?.records||[]).map(x=>(x.kind==='dns'?'dns:':'net:')+String(x.target).toLowerCase()+(x.port?':'+x.port:'')));
 const procs=r=>new Set((r.telemetry?.processes||[]).map(p=>String(p.name).toLowerCase()).filter(Boolean));
 const qt=techniques(query),rt=techniques(ref),qn=net(query),rn=net(ref),qp=procs(query),rp=procs(ref);
 const metaFields=[['SHA-256',r=>r.sha256],['File type',r=>r.sample?.type],['Size',r=>r.sample?.size],['Architecture',r=>r.sample?.architecture]];
 const metaPairs=metaFields.filter(([,g])=>g(query)!=null&&g(ref)!=null);
 const metaSame=metaPairs.filter(([,g])=>g(query)===g(ref)).length;
 const side=(a,b)=>a&&b?'both':a?'sample only':b?'reference only':'neither';
 const count=(x,src)=>x?{shared:x.common.length,query:x.queryCount,ref:x.refCount}:{shared:0,query:query.findings.filter(f=>f.source===src).length,ref:ref.findings.filter(f=>f.source===src).length};
 return [
  cat('static','Static findings',true,st?.score??null,count(st,'static'),side(query.findings.some(f=>f.source==='static'),ref.findings.some(f=>f.source==='static'))),
  cat('dynamic','Imported behavioral findings',true,dy?.score??null,count(dy,'dynamic'),side(query.findings.some(f=>f.source==='dynamic'),ref.findings.some(f=>f.source==='dynamic'))),
  cat('attack','MITRE ATT&CK techniques',false,jaccard(qt,rt),{shared:[...qt].filter(x=>rt.has(x)).length,query:qt.size,ref:rt.size},side(qt.size,rt.size)),
  cat('network','Network observations',false,jaccard(qn,rn),{shared:[...qn].filter(x=>rn.has(x)).length,query:qn.size,ref:rn.size},side(qn.size,rn.size)),
  cat('process','Process names',false,jaccard(qp,rp),{shared:[...qp].filter(x=>rp.has(x)).length,query:qp.size,ref:rp.size},side(qp.size,rp.size)),
  cat('metadata','File metadata',false,metaPairs.length?metaSame/metaPairs.length:null,{shared:metaSame,query:metaPairs.length,ref:metaPairs.length,fields:metaPairs.map(([n])=>n)},metaPairs.length?'both':'neither')
 ];
}
function similarityReasons(row){
 const reasons=[];
 if(row.score===null){reasons.push({effect:'none',text:'Not comparable: no evidence type has findings on both reports.'});return reasons}
 for(const c of row.common.slice(0,3))reasons.push({effect:'raises',text:'Shared '+(c.a.source==='static'?'static':'behavioral')+' finding "'+c.a.label+'" (weight '+c.weight.toFixed(2)+'; in '+c.count+' reference reports).',key:key(c.a)});
 const qTypes=new Set([...row.queryOnly,...row.common.map(c=>c.a)].map(f=>f.source));
 const rTypes=new Set([...row.refOnly,...row.common.map(c=>c.b)].map(f=>f.source));
 const comparableTypes=new Set([...qTypes].filter(t=>rTypes.has(t)));
 const unmatched=[...row.queryOnly,...row.refOnly];
 const lowering=unmatched.filter(f=>comparableTypes.has(f.source)).sort((a,b)=>a.id.localeCompare(b.id)).slice(0,3);
 for(const f of lowering)reasons.push({effect:'lowers',text:'Unmatched '+(f.source==='static'?'static':'behavioral')+' finding "'+f.label+'" is comparable but appears on one side only.',key:key(f)});
 const excluded=[...row.queryOnly,...row.refOnly].filter(f=>!comparableTypes.has(f.source));
 if(excluded.length)reasons.push({effect:'excluded',text:excluded.length+' finding'+(excluded.length===1?' is':'s are')+' in an evidence type only one report has, so '+(excluded.length===1?'it is':'they are')+' not scored.'});
 return reasons;
}

// ---------- Benchmark metrics (pure functions, unit tested) ----------
function confusion(pairs,threshold){
 // pairs: [{same:boolean, score:number|null}] ; null scores are predicted "different".
 const m={tp:0,fp:0,fn:0,tn:0};
 for(const p of pairs){const pred=p.score!==null&&p.score>=threshold;if(pred&&p.same)m.tp++;else if(pred)m.fp++;else if(p.same)m.fn++;else m.tn++}
 return m;
}
function rates(m){
 const div=(a,b)=>b?a/b:null;
 const precision=div(m.tp,m.tp+m.fp),recall=div(m.tp,m.tp+m.fn);
 return {precision,recall,f1:precision!==null&&recall!==null&&precision+recall?2*precision*recall/(precision+recall):null,
   falsePositiveRate:div(m.fp,m.fp+m.tn),accuracy:div(m.tp+m.tn,m.tp+m.tn+m.fp+m.fn)};
}
function topK(rankings,k){
 // rankings: [{label, ranked:[{label,score}]}]; queries whose label has no other member are skipped.
 const eligible=rankings.filter(r=>r.hasRelevant);
 const hit=eligible.filter(r=>r.ranked.slice(0,k).some(x=>x.score!==null&&x.label===r.label)).length;
 return {hits:hit,queries:eligible.length,accuracy:eligible.length?hit/eligible.length:null};
}
function runBenchmark(dataset,{threshold=0.5,mode='all',method='weighted',now=()=>Date.now()}={}){
 const reports=dataset.reports;
 const started=now();
 const rankings=[],pairs=[];
 for(const q of reports){
   const refs=reports.filter(r=>r!==q);
   const rows=compare(q,refs,mode,method);
   const ranked=rows.map(x=>({id:x.r.id,label:x.r.label,score:x.score}));
   rankings.push({id:q.id,label:q.label,ranked,hasRelevant:q.label!=='benign-unique'&&refs.some(r=>r.label===q.label)});
   for(const x of rows)if(q.id<x.r.id)pairs.push({a:q.id,b:x.r.id,same:q.label===x.r.label&&q.label!=='benign-unique',score:x.score});
 }
 const elapsed=now()-started;
 const matrix=confusion(pairs,threshold);
 const buckets=Array.from({length:10},(_,i)=>({from:i/10,to:(i+1)/10,same:0,different:0}));let notComparable={same:0,different:0};
 for(const p of pairs){if(p.score===null){notComparable[p.same?'same':'different']++;continue}const b=buckets[Math.min(9,Math.floor(p.score*10))];b[p.same?'same':'different']++}
 const sweep=[0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9].map(t=>({threshold:t,...rates(confusion(pairs,t))}));
 const top1=rankings.filter(r=>r.hasRelevant).map(r=>({label:r.label,predicted:r.ranked[0]?.score!==null?r.ranked[0]?.label:null}));
 const labels=[...new Set(reports.map(r=>r.label))].sort();
 return {engineVersion:compareEngineVersion,datasetVersion:dataset.version,mode,method,threshold,
   reports:reports.length,pairs:pairs.length,samePairs:pairs.filter(p=>p.same).length,
   matrix,metrics:rates(matrix),top1:topK(rankings,1),top5:topK(rankings,5),sweep,distribution:{buckets,notComparable},
   top1Confusion:{labels,rows:labels.map(l=>({label:l,predicted:Object.fromEntries(labels.concat(['none']).map(p=>[p,top1.filter(t=>t.label===l&&(t.predicted??'none')===p).length]))}))},
   elapsedMs:elapsed,fingerprint:fingerprint(rankings)};
}
function fingerprint(rankings){
 // Deterministic FNV-1a over every ranking, used to check reproducibility across runs.
 let h=0x811c9dc5;const text=JSON.stringify(rankings.map(r=>[r.id,r.ranked.map(x=>[x.id,x.score===null?null:Math.round(x.score*1e9)])]));
 for(let i=0;i<text.length;i++){h^=text.charCodeAt(i);h=Math.imul(h,0x01000193)>>>0}
 return h.toString(16).padStart(8,'0');
}

if(typeof module!=='undefined')module.exports={sameReport,compareEngineVersion,compareMethodology,key,compare,similarityBreakdown,similarityReasons,confusion,rates,topK,runBenchmark,fingerprint};
