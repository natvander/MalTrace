// V41 comparison engine: scoring cases, explanation helpers, benchmark metrics and reproducibility.
const test=require('node:test');
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {resolve}=require('node:path');
const e=require('../web/compare-engine.js');
const dataset=require('../web/benchmark-dataset.js');

const f=(source,id)=>({source,id,label:id,evidence:'Synthetic test evidence '+id});
const rep=(name,list,extra={})=>({name,findings:list.map(([s,id])=>f(s,id)),...extra});
const A=rep('A',[['static','s1'],['static','s2'],['dynamic','attack-t1055'],['dynamic','attack-t1112']]);

test('identical reports score 100% with every finding shared',()=>{
 const row=e.compare(A,[{...A,name:'A copy'}],'all')[0];
 assert.equal(row.score,1);assert.equal(row.common.length,4);assert.equal(row.queryOnly.length+row.refOnly.length,0);
 assert.ok(e.similarityBreakdown(A,{...A,name:'A copy'},[{...A,name:'A copy'}]).filter(c=>c.scored).every(c=>c.value===1));
});
test('unrelated reports with comparable evidence score 0%, not "not comparable"',()=>{
 const B=rep('B',[['static','x1'],['dynamic','attack-t1486']]);
 const row=e.compare(A,[B],'all')[0];
 assert.equal(row.score,0);assert.equal(row.common.length,0);
 assert.ok(e.similarityReasons(row).some(r=>r.effect==='lowers'));
});
test('missing evidence types are excluded from the score and reported as not comparable',()=>{
 const staticOnly=rep('S',[['static','s1'],['static','s2']]);
 const row=e.compare(A,[staticOnly],'all')[0];
 assert.equal(row.score,1,'behavioral findings only on one side must not lower the score');
 assert.equal(row.comparable,2);
 const dyn=e.similarityBreakdown(A,staticOnly,[staticOnly]).find(c=>c.id==='dynamic');
 assert.equal(dyn.value,null);assert.equal(dyn.available,'sample only');
 assert.ok(e.similarityReasons(row).some(r=>r.effect==='excluded'&&/2 findings/.test(r.text)));
 const behaviorOnly=rep('D',[['dynamic','attack-t1055']]);
 assert.equal(e.compare(staticOnly,[behaviorOnly],'all')[0].score,null,'no shared evidence type means not comparable');
});
test('empty reports are not comparable rather than 0%',()=>{
 const empty=rep('E',[]);
 assert.equal(e.compare(empty,[A],'all')[0].score,null);
 assert.equal(e.compare(A,[empty],'all')[0].score,null);
 assert.equal(e.similarityReasons(e.compare(A,[empty],'all')[0])[0].effect,'none');
});
test('duplicate finding keys inside one report count once',()=>{
 const dup={name:'Dup',findings:[f('static','s1'),f('static','s1'),f('static','s2')]};
 const row=e.compare(dup,[rep('R',[['static','s1'],['static','s2']])],'all')[0];
 assert.equal(row.queryCount,2);assert.equal(row.score,1);
});
test('weights follow the documented rarity formula',()=>{
 const refs=[rep('R1',[['static','s1'],['static','rare']]),rep('R2',[['static','s1']]),rep('R3',[['static','s1']])];
 const q=rep('Q',[['static','s1'],['static','rare']]);
 const row=e.compare(q,refs,'all').find(x=>x.r.name==='R1');
 const w=n=>1+Math.log((3+1)/(n+1));
 assert.equal(row.score,1);
 const r2=e.compare(q,refs,'all').find(x=>x.r.name==='R2');
 assert.ok(Math.abs(r2.score-w(3)/(w(3)+w(1)))<1e-12);
 assert.equal(r2.common[0].weight,w(3));
});
test('results and ordering are deterministic',()=>{
 const refs=dataset.reports.slice(0,20).map(x=>x.report);
 const a=JSON.stringify(e.compare(refs[0],refs.slice(1),'all').map(x=>[x.r.name,x.score]));
 for(let i=0;i<3;i++)assert.equal(JSON.stringify(e.compare(refs[0],refs.slice(1),'all').map(x=>[x.r.name,x.score])),a);
});
test('confusion matrix and rates match hand-computed values',()=>{
 const pairs=[{same:true,score:.9},{same:true,score:.4},{same:true,score:null},{same:false,score:.7},{same:false,score:.1},{same:false,score:null},{same:false,score:.2}];
 const m=e.confusion(pairs,.5);
 assert.deepEqual(m,{tp:1,fp:1,fn:2,tn:3});
 const r=e.rates(m);
 assert.equal(r.precision,.5);assert.equal(r.recall,1/3);assert.ok(Math.abs(r.f1-0.4)<1e-12);assert.equal(r.falsePositiveRate,.25);
 assert.deepEqual(e.rates({tp:0,fp:0,fn:0,tn:4}),{precision:null,recall:null,f1:null,falsePositiveRate:0,accuracy:1});
});
test('top-k counts only queries with a relevant partner',()=>{
 const rankings=[{label:'a',hasRelevant:true,ranked:[{label:'b',score:.9},{label:'a',score:.8}]},{label:'b',hasRelevant:true,ranked:[{label:'b',score:.5}]},
   {label:'c',hasRelevant:false,ranked:[{label:'a',score:.9}]},{label:'d',hasRelevant:true,ranked:[{label:'d',score:null}]}];
 assert.deepEqual(e.topK(rankings,1),{hits:1,queries:3,accuracy:1/3});
 assert.deepEqual(e.topK(rankings,5),{hits:2,queries:3,accuracy:2/3});
});
test('benchmark is reproducible and internally consistent on the synthetic dataset',()=>{
 const reports=dataset.reports.map(x=>({...x.report,id:x.id,label:x.label}));
 const runs=[1,2,3].map(()=>e.runBenchmark({version:dataset.version,reports}));
 assert.equal(new Set(runs.map(r=>r.fingerprint)).size,1);
 const r=runs[0],n=reports.length;
 assert.equal(r.pairs,n*(n-1)/2);
 const m=r.matrix;assert.equal(m.tp+m.fp+m.fn+m.tn,r.pairs);assert.equal(m.tp+m.fn,r.samePairs);
 const bucketTotal=r.distribution.buckets.reduce((s,b)=>s+b.same+b.different,0)+r.distribution.notComparable.same+r.distribution.notComparable.different;
 assert.equal(bucketTotal,r.pairs);
 const families=new Set(dataset.reports.filter(x=>x.label!=='benign-unique').map(x=>x.label));
 assert.equal(r.samePairs,[...families].reduce((s,l)=>{const k=dataset.reports.filter(x=>x.label===l).length;return s+k*(k-1)/2},0));
 assert.equal(r.top1.queries,dataset.reports.filter(x=>x.label!=='benign-unique').length);
 assert.ok(r.top5.hits>=r.top1.hits);
});
test('dataset generator is deterministic',()=>{
 const root=resolve(__dirname,'..'),read=()=>require('node:fs').readFileSync(resolve(root,'web','benchmark-dataset.js'),'utf8').replace(/\r\n/g,'\n'),before=read();
 execFileSync(process.execPath,[resolve(root,'tools/build-benchmark-dataset.mjs')]);
 assert.equal(read(),before,'line endings aside, regeneration must be byte-identical');
 assert.ok(dataset.reports.every(x=>x.report.synthetic===true));
});
test('a small labeled investigation corpus exposes duplicate, missing, contradictory and unrelated evidence without changing scores',()=>{
  const report=(id,label,findings,kind)=>({...rep(id,findings),id,label,synthetic:true,
    telemetry:kind?{records:[{kind,protocol:'Socket',target:'fixture.invalid',port:'443',path:'fixture.'+kind}]}:null});
  const a=report('a','fixture',[['dynamic','same'],['dynamic','same']],'confirmed');
  const b=report('b','fixture',[['dynamic','same']],'failed');
  const c=report('c','benign-unique',[['dynamic','unrelated']]);
  const d=report('d','benign-unique',[['static','incomplete']]);
  const rows=e.compare(a,[b,c,d],'all');
  assert.deepEqual(rows.map(row=>[row.r.id,row.score]),[['b',1],['c',0],['d',null]]);
  const context=e.similarityBreakdown(a,b,[b,c,d]).find(row=>row.id==='network');
  assert.equal(context.scored,false);
  const run=()=>e.runBenchmark({version:'investigation-controls',reports:[a,b,c,d]},{now:()=>0});
  const result=run();
  assert.deepEqual(result.matrix,{tp:1,fp:0,fn:0,tn:5});
  assert.equal(result.distribution.notComparable.different,3);
  assert.deepEqual(result,run());assert.deepEqual(result,run());
});
