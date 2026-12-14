// Runs the comparison-engine benchmark on the synthetic datasets from the command line.
//   node tools/run-benchmark.mjs [--runs 3] [--threshold 0.5] [--json]
// V57: every run evaluates the current engine and the 1.0.0 baseline on both datasets (synthetic-v41-1 and its
// granularity-drift variant), so a scoring change is always measured against the reproducible baseline.
import {createRequire} from 'node:module';
import {performance} from 'node:perf_hooks';
const require=createRequire(import.meta.url);
const engine=require('../web/compare-engine.js');
const datasets=[require('../web/benchmark-dataset.js'),require('../web/benchmark-dataset-drift.js')];
const arg=(name,fallback)=>{const i=process.argv.indexOf(name);return i>0?Number(process.argv[i+1]):fallback};
const runs=arg('--runs',3),threshold=arg('--threshold',0.5);
const f=v=>v===null?'n/a':(v*100).toFixed(1)+'%';
const all=[];
for(const dataset of datasets){
 const reports=dataset.reports.map(x=>({...x.report,id:x.id,label:x.label}));
 for(const which of ['current','baseline']){
   const results=[];
   for(let i=0;i<runs;i++)results.push(engine.runBenchmark({version:dataset.version,reports},{threshold,engine:which,now:()=>performance.now()}));
   const fingerprints=[...new Set(results.map(r=>r.fingerprint))];
   const times=results.map(r=>r.elapsedMs).sort((a,b)=>a-b);
   // Best F1 over the threshold sweep, to compare engines without fixing one threshold.
   const best=results[0].sweep.reduce((b,x)=>x.f1!==null&&x.f1>(b?.f1??-1)?x:b,null);
   all.push({...results[0],runs,reproducible:fingerprints.length===1,bestSweep:best,
     elapsedMs:{median:times[Math.floor(times.length/2)],min:times[0],max:times.at(-1)},executedAt:new Date().toISOString(),runtime:'Node.js '+process.version});
 }
}
if(process.argv.includes('--json'))console.log(JSON.stringify(all,null,2));
else for(const out of all){
 console.log(`Dataset ${out.datasetVersion}: ${out.reports} reports, ${out.pairs} pairs (${out.samePairs} same-family). Engine ${out.engineVersion}. Threshold ${threshold}.`);
 console.log(`  Precision ${f(out.metrics.precision)} · Recall ${f(out.metrics.recall)} · F1 ${f(out.metrics.f1)} · FPR ${f(out.metrics.falsePositiveRate)} · best F1 in sweep ${f(out.bestSweep?.f1??null)} at ${out.bestSweep?.threshold}`);
 console.log(`  Top-1 ${out.top1.hits}/${out.top1.queries} (${f(out.top1.accuracy)}) · Top-5 ${out.top5.hits}/${out.top5.queries} (${f(out.top5.accuracy)}) · Confusion TP ${out.matrix.tp} FP ${out.matrix.fp} FN ${out.matrix.fn} TN ${out.matrix.tn}`);
 console.log(`  Time per full run: median ${out.elapsedMs.median.toFixed(1)} ms (min ${out.elapsedMs.min.toFixed(1)}, max ${out.elapsedMs.max.toFixed(1)}) · ${runs} runs · reproducible: ${out.reproducible} (fingerprint ${out.fingerprint})`);
}
