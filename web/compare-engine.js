'use strict';
// MalTrace comparison engine. Shared by the browser (classic script) and Node (benchmark, tests).
// compare() is engine 1.1.0 (V57). compareBaseline() is the V35–V56 engine 1.0.0, kept unchanged as the reproducible
// baseline for the benchmark. The rest explains or measures the score and never feeds back into it.

const compareEngineVersion='1.1.0';            // bump whenever compare() scoring changes
const compareBaselineVersion='1.0.0';
const granularityCredit=0.5;                   // V57: credit for the same ATT&CK technique at parent vs sub-technique level
const compareMethodology={
 version:compareEngineVersion,
 summary:'Weighted overlap of finding IDs within evidence types present on both reports; the same ATT&CK technique reported at parent and sub-technique level counts as a half match.',
 steps:[
  'Findings are keyed by evidence type and ID (for example dynamic:attack-t1543.003). Duplicate keys in one report count once.',
  'Only evidence types (static, imported behavioral) that both reports contain are comparable; a type present on one side only is excluded from the score.',
  'Each key gets a rarity weight w = 1 + ln((N + 1) / (n + 1)), where N is the number of reference reports in the pool and n is how many of them contain the key.',
  'Exact matches: the same key in both reports.',
  'Granularity matches (engine 1.1.0): a parent technique in one report and one of its sub-techniques in the other (for example T1059 and T1059.001), in the same evidence type, when neither has an exact match. They are paired one to one, count as one item with the mean of their two weights, and earn half credit. Two different sub-techniques of the same parent are not paired.',
  'Similarity = (weights of exact matches + half of the weights of granularity matches) / weights of every comparable item on either side. All comparable keys matching exactly gives 100%.',
  'If either report has no findings, or no evidence type is present on both sides, the result is "Not comparable" rather than 0%.',
  'The "Shared finding count" method ranks by the number of exact shared keys instead.',
  'Overlap of the smaller report is shown beside similarity and never ranks: the matched weight divided by the smaller side\'s comparable weight. It shows how much of the less complete report appears in the other.'],
 notScored:'Network observations, process names, file metadata, YARA matches, code similarity and screenshots are shown for context and do not change the score.',
 caveats:['Similarity is a descriptive overlap measure, not a probability of family membership.',
  'Weights depend on the reference pool, so the same pair can score differently against a different library.',
  'Missing findings can mean unobserved behavior, not absent behavior.',
  'A granularity match means two reports name related ATT&CK entries; it does not show the behavior is the same.',
  'Similarity is independent of severity, which is assessed per report.']
};

const key=f=>f.source+':'+f.id;
// Engine 1.0.0, unchanged apart from the V56 weight cache (identical results). Kept as the benchmark baseline.
function compareBaseline(query,refs,mode,method='weighted'){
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

// Engine 1.1.0 (V57). Identical to 1.0.0 whenever no parent/sub-technique pair is found.
const attackParent=id=>{const m=/^attack-(t\d{4})(\.\d{3})?$/i.exec(id);return m?{parent:m[1].toLowerCase(),sub:!!m[2]}:null};
function granularityPairs(qOnly,rOnly){
 // qOnly/rOnly: comparable findings without an exact match. Deterministic: query findings in key order, each paired
 // with the first unused reference finding (key order) of the same evidence type and parent at the other level.
 const pairs=[],prep=list=>{const out=[];for(const f of list){const p=attackParent(f.id);if(p)out.push({f,k:key(f),g:f.source+':'+p.parent,sub:p.sub})}
   return out.sort((a,b)=>a.k<b.k?-1:a.k>b.k?1:0)};
 const qs=prep(qOnly);if(!qs.length)return pairs;
 const byGroup=new Map();for(const x of prep(rOnly)){if(!byGroup.has(x.g))byGroup.set(x.g,[]);byGroup.get(x.g).push(x)}
 if(!byGroup.size)return pairs;
 for(const a of qs){
   const list=byGroup.get(a.g);if(!list)continue;
   const i=list.findIndex(b=>b.sub!==a.sub);
   if(i>=0){pairs.push([a.f,list[i].f]);list.splice(i,1)}
 }
 return pairs;
}
function compare(query,refs,mode,method='weighted'){
 const map=r=>new Map(r.findings.filter(f=>mode==='all'||mode===f.source).map(f=>[key(f),f]));
 const q=map(query), rr=refs.map(r=>({...r,map:map(r)})), freq=new Map();
 rr.forEach(r=>r.map.forEach((_,k)=>freq.set(k,(freq.get(k)||0)+1)));
 const wCache=new Map(),weight=k=>{let w=wCache.get(k);if(w===undefined){w=1+Math.log((rr.length+1)/((freq.get(k)||0)+1));wCache.set(k,w)}return w};
 const qSources=new Set([...q.values()].map(f=>f.source));
 // Granularity pairs need an ATT&CK finding on both sides; skip the search otherwise.
 const qAttack=[...q.values()].filter(f=>f.id.startsWith('attack-'));
 const rAttackAny=r=>{for(const k of r.map.keys())if(k.includes(':attack-')&&!q.has(k))return true;return false};
 return rr.map(r=>{
   const rSources=new Set([...r.map.values()].map(f=>f.source));
   const sameSource=f=>qSources.has(f.source)&&rSources.has(f.source);
   const unique=new Set([...q.values(),...r.map.values()].filter(sameSource).map(key));
   const common=[...q.keys()].filter(k=>r.map.has(k)).sort((a,b)=>weight(b)-weight(a)||a.localeCompare(b));
   const sum=ks=>[...ks].reduce((s,k)=>s+weight(k),0);
   const queryOnly=[...q].filter(([k])=>!r.map.has(k)).map(([,f])=>f),refOnly=[...r.map].filter(([k])=>!q.has(k)).map(([,f])=>f);
   const related=(qAttack.length&&rAttackAny(r)?granularityPairs(qAttack.filter(f=>!r.map.has(key(f))&&rSources.has(f.source)),refOnly.filter(sameSource)):[]).map(([a,b])=>{const m=(weight(key(a))+weight(key(b)))/2;
     return {a,b,weight:m,credit:granularityCredit,countA:freq.get(key(a))||0,countB:freq.get(key(b))||0}});
   const commonW=sum(common),relatedW=related.reduce((s,x)=>s+x.weight,0),pairedW=related.reduce((s,x)=>s+weight(key(x.a))+weight(key(x.b)),0);
   const totalWeight=sum(unique)-pairedW+relatedW,matched=commonW+granularityCredit*relatedW;
   const comparable=unique.size-related.length;
   const ok=unique.size&&q.size&&r.map.size;
   const score=ok?(method==='count'?common.length:common.length===unique.size?1:matched/totalWeight):null;
   // Overlap of the smaller report: matched weight over the smaller side's comparable weight (never ranks).
   const paired=related.length?new Set(related.flatMap(x=>[x.a,x.b])):new Set();
   const sideW=only=>{let w=commonW+relatedW;for(const f of only)if(sameSource(f)&&!paired.has(f))w+=weight(key(f));return w};
   const qW=sideW(queryOnly),rW=sideW(refOnly);
   const containment=ok&&Math.min(qW,rW)>0?Math.min(1,matched/Math.min(qW,rW)):null;
   return {r,score,common:common.map(k=>({a:q.get(k),b:r.map.get(k),count:freq.get(k),weight:weight(k)})),related,
     comparable,totalWeight,queryCount:q.size,refCount:r.map.size,refOnly,queryOnly,containment,
     sides:{query:qW,ref:rW},engineVersion:compareEngineVersion,
     // Comparable one-sided findings, heaviest first: the differences that lower the score most. Computed on first
     // use, because rankings over a large pool only display them for the selected reference.
     get differences(){const v=[...queryOnly.map(f=>({f,side:'query'})),...refOnly.map(f=>({f,side:'ref'}))].filter(x=>sameSource(x.f)&&!paired.has(x.f))
       .map(x=>({...x,weight:weight(key(x.f))})).sort((a,b)=>b.weight-a.weight||(key(a.f)<key(b.f)?-1:key(a.f)>key(b.f)?1:0));
       Object.defineProperty(this,'differences',{value:v,enumerable:true});return v}};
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
 for(const x of (row.related||[]).slice(0,3))reasons.push({effect:'related',text:'Related ATT&CK granularity: "'+x.a.label+'" in the sample and "'+x.b.label+'" in the reference name the same technique at '+(attackParent(x.a.id).sub?'sub-technique and parent':'parent and sub-technique')+' level (half credit, weight '+x.weight.toFixed(2)+'). This is a related identifier, not verified identical behavior.',key:key(x.a)});
 const qTypes=new Set([...row.queryOnly,...row.common.map(c=>c.a)].map(f=>f.source));
 const rTypes=new Set([...row.refOnly,...row.common.map(c=>c.b)].map(f=>f.source));
 const comparableTypes=new Set([...qTypes].filter(t=>rTypes.has(t)));
 const paired=new Set((row.related||[]).flatMap(x=>[x.a,x.b]));
 const unmatched=[...row.queryOnly,...row.refOnly].filter(f=>!paired.has(f));
 const lowering=unmatched.filter(f=>comparableTypes.has(f.source)).sort((a,b)=>a.id.localeCompare(b.id)).slice(0,3);
 for(const f of lowering)reasons.push({effect:'lowers',text:'Unmatched '+(f.source==='static'?'static':'behavioral')+' finding "'+f.label+'" is comparable but appears on one side only.',key:key(f)});
 const excluded=[...row.queryOnly,...row.refOnly].filter(f=>!comparableTypes.has(f.source));
 if(excluded.length)reasons.push({effect:'excluded',text:excluded.length+' finding'+(excluded.length===1?' is':'s are')+' in an evidence type only one report has, so '+(excluded.length===1?'it is':'they are')+' not scored.'});
 return reasons;
}

// ---------- V57 conclusions: what the evidence supports and what it cannot establish ----------
// Deterministic statements from the comparison row, evidence coverage ({rows:[{id,label,query,ref}],both,either}),
// the comparison confidence level and the category breakdown. Never a verdict about family or intent.
function comparisonConclusions(row,coverage,confidenceLevel,breakdown=[],{synthetic=false}={}){
 const supported=[],notEstablished=[],pctx=v=>Math.round(v*100)+'%',lc=t=>/^[A-Z]{2}/.test(t)?t:t.charAt(0).toLowerCase()+t.slice(1);
 const cat=id=>breakdown.find(c=>c.id===id);
 if(row.score===null){
   supported.push('No similarity conclusion: no evidence type has findings on both reports under this filter.');
 }else{
   if(row.common.length)supported.push('Both reports record '+row.common.length+' of the same '+(row.common.length===1?'finding':'findings')+' in the same evidence type ('+row.common.slice(0,3).map(c=>c.a.label).join('; ')+(row.common.length>3?'; …':'')+').');
   else supported.push('None of the '+row.comparable+' comparable findings is recorded by both reports under this filter.');
   if(row.related?.length)supported.push(row.related.length+' further '+(row.related.length===1?'finding names':'findings name')+' the same ATT&CK technique at a different level of detail (parent vs sub-technique); counted at half weight.');
   if(row.containment!=null&&row.score<0.5&&row.containment>=0.8)supported.push(pctx(row.containment)+' of the smaller report\'s comparable findings appear in the other report; the lower similarity comes from findings recorded on one side only.');
   for(const [id,noun] of [['attack','ATT&CK techniques'],['network','network observations'],['process','process names']]){
     const c=cat(id);if(c&&c.value>0&&c.detail?.shared)supported.push('They also share '+c.detail.shared+' '+noun+' (context only, not scored).');
   }
 }
 notEstablished.push('That the samples belong to the same malware family or come from the same author: similarity compares recorded findings, not code lineage or attribution.');
 notEstablished.push('That the shared behavior is identical: findings match by identifier and evidence type as written in the reports, not by verified behavior.');
 const oneSided=(coverage?.rows||[]).filter(r=>r.query!==r.ref);
 if(oneSided.length)notEstablished.push('Whether findings recorded on one side only are absent from the other: '+oneSided.map(r=>lc(r.label)+' ('+(r.query?'sample':'reference')+' only)').join(', ')+'. Missing evidence is not evidence of absence.');
 const unavailable=['network','process'].map(cat).filter(c=>c&&c.available==='neither').map(c=>lc(c.label));
 if(unavailable.length)notEstablished.push('Any overlap in '+unavailable.join(' or ')+': neither report records them.');
 if(confidenceLevel==='Low')notEstablished.push('A stable score: few comparable findings, so one added or missing finding moves it sharply.');
 if(synthetic)notEstablished.push('Anything about real-world behavior: one or both reports contain synthetic or demonstration data.');
 return {supported,notEstablished};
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
function runBenchmark(dataset,{threshold=0.5,mode='all',method='weighted',engine='current',now=()=>Date.now()}={}){
 const run=engine==='baseline'?compareBaseline:compare;
 const reports=dataset.reports;
 const started=now();
 const rankings=[],pairs=[];
 for(const q of reports){
   const refs=reports.filter(r=>r!==q);
   const rows=run(q,refs,mode,method);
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
 return {engineVersion:engine==='baseline'?compareBaselineVersion:compareEngineVersion,datasetVersion:dataset.version,mode,method,threshold,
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

if(typeof module!=='undefined')module.exports={sameReport,compareEngineVersion,compareBaselineVersion,granularityCredit,compareMethodology,key,compare,compareBaseline,granularityPairs,similarityBreakdown,similarityReasons,comparisonConclusions,confusion,rates,topK,runBenchmark,fingerprint};
