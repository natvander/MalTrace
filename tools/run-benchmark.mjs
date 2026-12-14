// Runs the comparison-engine benchmark on the synthetic dataset from the command line.
//   node tools/run-benchmark.mjs [--runs 3] [--threshold 0.5] [--json]
import {createRequire} from 'node:module';
import {performance} from 'node:perf_hooks';
const require=createRequire(import.meta.url);
const engine=require('../web/compare-engine.js');
const dataset=require('../web/benchmark-dataset.js');
const arg=(name,fallback)=>{const i=process.argv.indexOf(name);return i>0?Number(process.argv[i+1]):fallback};
const runs=arg('--runs',3),threshold=arg('--threshold',0.5);
const reports=dataset.reports.map(x=>({...x.report,id:x.id,label:x.label}));
const results=[];
for(let i=0;i<runs;i++)results.push(engine.runBenchmark({version:dataset.version,reports},{threshold,now:()=>performance.now()}));
const fingerprints=[...new Set(results.map(r=>r.fingerprint))];
const times=results.map(r=>r.elapsedMs).sort((a,b)=>a-b);
const out={...results[0],runs,reproducible:fingerprints.length===1,elapsedMs:{median:times[Math.floor(times.length/2)],min:times[0],max:times.at(-1)},
 executedAt:new Date().toISOString(),runtime:'Node.js '+process.version};
if(process.argv.includes('--json'))console.log(JSON.stringify(out,null,2));
else{
 const f=v=>v===null?'n/a':(v*100).toFixed(1)+'%';
 console.log(`Dataset ${dataset.version}: ${out.reports} reports, ${out.pairs} pairs (${out.samePairs} same-family). Engine ${out.engineVersion}. Threshold ${threshold}.`);
 console.log(`Precision ${f(out.metrics.precision)} · Recall ${f(out.metrics.recall)} · F1 ${f(out.metrics.f1)} · FPR ${f(out.metrics.falsePositiveRate)}`);
 console.log(`Top-1 ${out.top1.hits}/${out.top1.queries} (${f(out.top1.accuracy)}) · Top-5 ${out.top5.hits}/${out.top5.queries} (${f(out.top5.accuracy)})`);
 console.log(`Confusion TP ${out.matrix.tp} FP ${out.matrix.fp} FN ${out.matrix.fn} TN ${out.matrix.tn}`);
 console.log(`Time per full run: median ${out.elapsedMs.median.toFixed(1)} ms (min ${out.elapsedMs.min.toFixed(1)}, max ${out.elapsedMs.max.toFixed(1)}) · ${runs} runs · reproducible: ${out.reproducible} (fingerprint ${fingerprints.join(', ')})`);
}
