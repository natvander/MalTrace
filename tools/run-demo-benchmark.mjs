// Evaluates the comparison engine on the synthetic demo benchmark corpus (fixtures/demo/benchmark/).
// Labels were assigned by demo-fixtures.js before scoring. Ambiguous reports are excluded from precision and
// recall and reported separately; incomplete (static-only) reports are included and also broken out.
// Usage: node tools/run-demo-benchmark.mjs [--runs 3] [--threshold 0.5] [--json]
import { createRequire } from 'node:module';
const require=createRequire(import.meta.url);
const engine=require('../web/compare-engine.js'),{demoBenchmark}=require('../web/demo-fixtures.js');
export function evaluateDemoBenchmark({threshold=0.5,runs=3}={}){
 const corpus=demoBenchmark(),main={version:corpus.version,reports:corpus.reports.filter(r=>r.role!=='ambiguous')};
 const results=[];for(let i=0;i<runs;i++)results.push(engine.runBenchmark(main,{threshold,now:()=>performance.now()}));
 const r=results[0],incomplete=new Set(main.reports.filter(x=>x.role==='incomplete').map(x=>x.id));
 // Incomplete breakdown: same-family pairs that involve a static-only report.
 const inc={pairs:0,notComparable:0,detected:0};
 for(const q of main.reports)for(const x of engine.compare(q,main.reports.filter(o=>o!==q),'all'))
  if(q.id<x.r.id&&q.label===x.r.label&&q.label!=='benign-unique'&&(incomplete.has(q.id)||incomplete.has(x.r.id))){inc.pairs++;if(x.score===null)inc.notComparable++;else if(x.score>=threshold)inc.detected++}
 const ambiguous=corpus.reports.filter(x=>x.role==='ambiguous').map(q=>{const top=engine.compare(q,main.reports,'all')[0];return {id:q.id,topMatch:top?.r.id??null,topLabel:top?.r.label??null,score:top?.score??null}});
 return {corpus:corpus.version,engineVersion:engine.compareEngineVersion,threshold,note:corpus.note,reports:main.reports.length,excludedAmbiguous:ambiguous.length,
  pairs:r.pairs,samePairs:r.samePairs,matrix:r.matrix,metrics:r.metrics,top1:r.top1,top5:r.top5,incomplete:inc,ambiguous,
  elapsedMs:results.map(x=>Math.round(x.elapsedMs*100)/100),fingerprints:[...new Set(results.map(x=>x.fingerprint))]};
}
if(process.argv[1]&&import.meta.url.endsWith(process.argv[1].replace(/\\/g,'/').split('/').pop())){
 const arg=(n,d)=>{const i=process.argv.indexOf(n);return i>0?Number(process.argv[i+1]):d};
 const out=evaluateDemoBenchmark({threshold:arg('--threshold',0.5),runs:arg('--runs',3)});
 if(process.argv.includes('--json'))console.log(JSON.stringify(out,null,1));
 else{const p=v=>v===null?'n/a':(v*100).toFixed(1)+'%',m=out.metrics;
  console.log(`Synthetic demo benchmark ${out.corpus} · engine ${out.engineVersion} · threshold ${out.threshold}`);
  console.log(`${out.reports} reports, ${out.pairs} pairs (${out.samePairs} same-family); ${out.excludedAmbiguous} ambiguous reports excluded`);
  console.log(`Precision ${p(m.precision)} · Recall ${p(m.recall)} · F1 ${p(m.f1)} · FPR ${p(m.falsePositiveRate)} · Top-1 ${p(out.top1.accuracy)} (${out.top1.hits}/${out.top1.queries}) · Top-5 ${p(out.top5.accuracy)}`);
  console.log(`Confusion TP ${out.matrix.tp} FP ${out.matrix.fp} FN ${out.matrix.fn} TN ${out.matrix.tn}`);
  console.log(`Incomplete pairs ${out.incomplete.pairs}: ${out.incomplete.notComparable} not comparable, ${out.incomplete.detected} above threshold`);
  for(const a of out.ambiguous)console.log(`Ambiguous ${a.id}: top match ${a.topMatch} (${a.topLabel}) ${a.score===null?'n/a':a.score.toFixed(2)}`);
  console.log(`Time per run ${out.elapsedMs.join(' / ')} ms · fingerprints ${out.fingerprints.join(', ')} (${out.fingerprints.length===1?'reproducible':'NOT reproducible'})`);
  console.log(out.note);}
}
