// V57 comparison engine 1.1.0: granularity matching, the 1.0.0 baseline, overlap of the smaller report, differences,
// conclusions and determinism. Synthetic findings only.
const test=require('node:test');
const assert=require('node:assert/strict');
const e=require('../web/compare-engine.js');
const v41=require('../web/benchmark-dataset.js');
const drift=require('../web/benchmark-dataset-drift.js');

const f=(id,source='dynamic',label=id)=>({id,source,label});
const rep=(name,...findings)=>({name,findings});

test('engine versions and the baseline are both available',()=>{
 assert.equal(e.compareEngineVersion,'1.1.0');
 assert.equal(e.compareBaselineVersion,'1.0.0');
 assert.equal(e.granularityCredit,0.5);
 assert.match(e.compareMethodology.steps.join(' '),/parent technique.*sub-techniques.*half credit/s);
});

test('a parent and its sub-technique count as a half match; siblings and other types do not',()=>{
 const q=rep('Q',f('attack-t1059.001'),f('attack-t1486'));
 const r=rep('R',f('attack-t1059'),f('attack-t1486'));
 const other=rep('Other',f('attack-t1112'));
 const row=e.compare(q,[r,other],'all').find(x=>x.r.name==='R');
 const w=k=>1+Math.log(3/((k==='attack-t1486'||k==='attack-t1059'?1:0)+1));
 const m=(w('attack-t1059.001')+w('attack-t1059'))/2;
 assert.equal(row.related.length,1);
 assert.equal(row.related[0].a.id,'attack-t1059.001');assert.equal(row.related[0].b.id,'attack-t1059');
 assert.ok(Math.abs(row.score-(w('attack-t1486')+0.5*m)/(w('attack-t1486')+m))<1e-12,'score '+row.score);
 assert.equal(row.comparable,2,'the pair counts as one comparable item');
 const base=e.compareBaseline(q,[r,other],'all').find(x=>x.r.name==='R');
 assert.ok(base.score<row.score,'baseline gives the pair no credit');
 // Siblings: T1059.001 vs T1059.003 are different techniques.
 const sib=e.compare(q,[rep('S',f('attack-t1059.003'),f('attack-t1486'))],'all')[0];
 assert.equal(sib.related.length,0);
 // Different evidence types never pair.
 const st=e.compare(rep('Q2',f('attack-t1059.001','static'),f('x','dynamic')),[rep('R2',f('attack-t1059','dynamic'),f('y','static'))],'all')[0];
 assert.equal(st.related.length,0);
 // Exact matches take precedence over a granularity pair.
 const ex=e.compare(rep('Q3',f('attack-t1059'),f('attack-t1059.001')),[rep('R3',f('attack-t1059'))],'all')[0];
 assert.equal(ex.common.length,1);assert.equal(ex.related.length,0);
});

test('identical to 1.0.0 when no parent/sub-technique pair exists (synthetic-v41-1)',()=>{
 const reports=v41.reports.map(x=>({...x.report,id:x.id,label:x.label}));
 const cur=e.runBenchmark({version:v41.version,reports},{now:()=>0});
 const base=e.runBenchmark({version:v41.version,reports},{engine:'baseline',now:()=>0});
 assert.equal(cur.fingerprint,'d0228744');assert.equal(base.fingerprint,'d0228744');
 assert.equal(cur.engineVersion,'1.1.0');assert.equal(base.engineVersion,'1.0.0');
 for(const q of reports.slice(0,12)){
   const a=e.compare(q,reports.filter(r=>r!==q),'all'),b=e.compareBaseline(q,reports.filter(r=>r!==q),'all');
   assert.deepEqual(a.map(x=>[x.r.id,x.score]),b.map(x=>[x.r.id,x.score]));
 }
});

test('granularity drift: 1.1.0 recovers recall that 1.0.0 loses, reproducibly',()=>{
 assert.equal(drift.version,'synthetic-v57-drift-1');assert.equal(drift.derivedFrom,'synthetic-v41-1');
 const renamed=drift.reports.flatMap(r=>r.report.findings).filter(x=>/reported as parent/.test(x.label));
 assert.ok(renamed.length>0);
 assert.ok(renamed.every(x=>/^attack-t\d{4}$/.test(x.id)));
 const reports=drift.reports.map(x=>({...x.report,id:x.id,label:x.label}));
 const runs=[1,2,3].map(()=>e.runBenchmark({version:drift.version,reports},{now:()=>0}));
 const base=e.runBenchmark({version:drift.version,reports},{engine:'baseline',now:()=>0});
 assert.equal(new Set(runs.map(r=>r.fingerprint)).size,1);
 assert.equal(runs[0].fingerprint,'a77621d3');assert.equal(base.fingerprint,'5233ab05');
 assert.ok(runs[0].metrics.recall>base.metrics.recall);
 assert.ok(runs[0].metrics.falsePositiveRate<=base.metrics.falsePositiveRate);
 assert.equal(runs[0].top1.accuracy,1);
});

test('overlap of the smaller report and differences',()=>{
 const small=rep('Small',f('a'),f('b'));
 const big=rep('Big',f('a'),f('b'),f('c'),f('d'),f('e'),f('g'));
 const row=e.compare(small,[big,rep('X',f('z'))],'all').find(x=>x.r.name==='Big');
 assert.ok(row.score<0.5);assert.equal(row.containment,1,'every finding of the smaller report is in the other');
 assert.deepEqual(row.differences.map(d=>d.side),['ref','ref','ref','ref']);
 assert.ok(row.differences.every((d,i,a)=>i===0||a[i-1].weight>=d.weight));
 const none=e.compare(rep('E'),[big],'all')[0];
 assert.equal(none.score,null);assert.equal(none.containment,null);
});

test('conclusions state what is supported and what cannot be established',()=>{
 const small=rep('Small',f('attack-t1486',undefined,'Encrypt'),f('attack-t1059.001',undefined,'PowerShell'));
 const big=rep('Big',f('attack-t1486',undefined,'Encrypt'),f('attack-t1059',undefined,'Interpreter'),f('c'),f('d'),f('e'));
 const row=e.compare(small,[big],'all')[0];
 const cov={rows:[{id:'static',label:'Static findings',query:false,ref:true},{id:'dynamic',label:'Imported behavioral findings',query:true,ref:true}],both:1,either:2};
 const bd=[{id:'network',label:'Network observations',available:'neither',value:null},{id:'process',label:'Process names',available:'both',value:.5,detail:{shared:1}}];
 const c=e.comparisonConclusions(row,cov,'Low',bd,{synthetic:true});
 const s=c.supported.join('\n'),n=c.notEstablished.join('\n');
 assert.match(s,/record 1 of the same finding.*Encrypt/);
 assert.match(s,/same ATT&CK technique at a different level of detail/);
 assert.match(s,/share 1 process names \(context only, not scored\)/);
 assert.match(n,/same malware family or come from the same author/);
 assert.match(n,/static findings \(reference only\).*Missing evidence is not evidence of absence/);
 assert.match(n,/network observations: neither report records them/);
 assert.match(n,/A stable score/);assert.match(n,/synthetic or demonstration data/);
 const nc=e.comparisonConclusions({score:null,common:[],related:[]},{rows:[],both:0,either:0},'Not comparable',[]);
 assert.match(nc.supported[0],/No similarity conclusion/);
});

test('rankings are deterministic for identical inputs and independent of input order of equal scores',()=>{
 const pool=['B','A','C'].map(n=>rep(n,f('x'),f('y')));
 const q=rep('Q',f('x'),f('y'));
 const a=e.compare(q,pool,'all').map(x=>x.r.name),b=e.compare(q,[...pool].reverse(),'all').map(x=>x.r.name);
 assert.deepEqual(a,['A','B','C']);assert.deepEqual(a,b);
 const reasons=e.similarityReasons(e.compare(rep('Q',f('attack-t1059.001'),f('k')),[rep('R',f('attack-t1059'),f('k'))],'all')[0]);
 assert.ok(reasons.some(r=>r.effect==='related'&&/half credit/.test(r.text)&&/not verified identical behavior/.test(r.text)));
 assert.ok(!reasons.some(r=>r.effect==='lowers'&&/t1059/.test(r.key||'')),'a paired finding is not listed as lowering the score');
});
