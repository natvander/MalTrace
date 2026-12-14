'use strict';
// V41 Benchmark Results page. Loads the synthetic dataset on demand, runs compare-engine.js three times in
// this browser, and shows only what was measured in that session.

let benchmarkState=null,benchmarkThreshold=0.5,benchmarkLoading=null;
function loadBenchmarkDataset(){
 if(typeof benchmarkDataset!=='undefined')return Promise.resolve(benchmarkDataset);
 return benchmarkLoading??=new Promise((resolve,reject)=>{
   const s=document.createElement('script');s.src='/benchmark-dataset.js';
   s.onload=()=>typeof benchmarkDataset!=='undefined'?resolve(benchmarkDataset):reject(Error('The dataset file did not define a dataset.'));
   s.onerror=()=>{benchmarkLoading=null;reject(Error('The dataset file could not be loaded.'))};document.head.append(s);
 });
}
// V57: the granularity-drift variant, loaded on demand like the main dataset.
let benchmarkDriftLoading=null;
function loadBenchmarkDrift(){
 if(typeof benchmarkDatasetDrift!=='undefined')return Promise.resolve(benchmarkDatasetDrift);
 return benchmarkDriftLoading??=new Promise((resolve,reject)=>{
   const s=document.createElement('script');s.src='/benchmark-dataset-drift.js';
   s.onload=()=>typeof benchmarkDatasetDrift!=='undefined'?resolve(benchmarkDatasetDrift):reject(Error('The drift dataset file did not define a dataset.'));
   s.onerror=()=>{benchmarkDriftLoading=null;reject(Error('The drift dataset file could not be loaded.'))};document.head.append(s);
 });
}
function benchmarkReports(dataset){
 // Each fixture goes through the normal import validator, so the benchmark exercises the real import path.
 return dataset.reports.map(x=>({...parseReports(x.report)[0],id:x.id,label:x.label}));
}
async function runBenchmarkLab(){
 const root=$('benchmark-root');root.replaceChildren(el('p','muted','Running the benchmark three times…'));
 try{
   const dataset=await loadBenchmarkDataset();
   const reports=benchmarkReports(dataset);
   const runs=[];for(let i=0;i<3;i++)runs.push(runBenchmark({version:dataset.version,reports},{threshold:benchmarkThreshold,now:()=>performance.now()}));
   const times=runs.map(r=>r.elapsedMs).sort((a,b)=>a-b);
   // V57: current engine and the 1.0.0 baseline on both datasets, one run each, same threshold.
   const engines=[];
   for(const d of [dataset,await loadBenchmarkDrift().catch(()=>null)]){
     if(!d)continue;const rs=d===dataset?reports:benchmarkReports(d);
     for(const engine of ['current','baseline'])engines.push({dataset:d.version,derivedFrom:d.derivedFrom||null,...runBenchmark({version:d.version,reports:rs},{threshold:benchmarkThreshold,engine,now:()=>performance.now()})});
   }
   benchmarkState={dataset,reports,runs,engines,executedAt:new Date().toISOString(),result:runs[0],
     reproducible:new Set(runs.map(r=>r.fingerprint)).size===1,elapsed:{median:times[1],min:times[0],max:times[2]},
     userAgent:navigator.userAgent.slice(0,160)};
   drawBenchmark();
 }catch(err){root.replaceChildren(el('p','sb-unavailable','Benchmark unavailable: '+err.message))}
}
function renderBenchmark(){if(!benchmarkState)runBenchmarkLab();else drawBenchmark()}
const bmPct=v=>v===null?'n/a':(v*100).toFixed(1)+'%';
function drawBenchmark(){
 const {dataset,result:r,executedAt,reproducible,elapsed}=benchmarkState;
 const root=$('benchmark-root');root.replaceChildren();
 const sec=(title,...kids)=>{const s=el('section','compare-block');s.append(el('h2','',title),...kids);root.append(s);return s};
 // Run controls and exports.
 const bar=el('div','toolbar');
 const th=el('label','','Evaluation threshold ');const sel=el('select');sel.id='benchmark-threshold';
 for(let t=1;t<=9;t++)sel.append(new Option((t/10).toFixed(1),String(t/10)));sel.value=String(benchmarkThreshold);
 sel.onchange=()=>{benchmarkThreshold=Number(sel.value);runBenchmarkLab()};th.append(sel);
 const again=el('button','button subtle','Run again');again.type='button';again.onclick=runBenchmarkLab;
 const json=el('button','button subtle','Export JSON');json.type='button';json.onclick=()=>download(benchmarkExport(),'maltrace-benchmark.json');
 const csv=el('button','button subtle','Export CSV');csv.type='button';csv.onclick=()=>{
   const url=URL.createObjectURL(new Blob([benchmarkCsv()],{type:'text/csv'}));const a=el('a');a.href=url;a.download='maltrace-benchmark.csv';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)};
 bar.append(th,again,json,csv);root.append(bar);
 root.append(el('p','muted','Measured in this browser on '+executedAt.replace('T',' ').slice(0,19)+' UTC · engine '+r.engineVersion+' · dataset '+dataset.version+' · ranking method weighted · evidence filter all. The threshold only turns scores into same/different decisions for these metrics; Compare itself ranks and does not use a threshold.'));
 // Headline metrics.
 const tiles=el('div','bm-tiles');
 const tile=(label,value,sub)=>{const t=el('div','bm-tile');t.append(el('span','muted',label),el('strong',/^[\d.]+(%| ms)$/.test(value)?'mono':'',value),el('small','muted',sub));tiles.append(t)};
 tile('Precision',bmPct(r.metrics.precision),r.matrix.tp+' of '+(r.matrix.tp+r.matrix.fp)+' predicted pairs');
 tile('Recall',bmPct(r.metrics.recall),r.matrix.tp+' of '+(r.matrix.tp+r.matrix.fn)+' same-family pairs');
 tile('F1-score',bmPct(r.metrics.f1),'harmonic mean');
 tile('False positive rate',bmPct(r.metrics.falsePositiveRate),r.matrix.fp+' of '+(r.matrix.fp+r.matrix.tn)+' different pairs');
 tile('Top-1 retrieval',bmPct(r.top1.accuracy),r.top1.hits+' of '+r.top1.queries+' queries');
 tile('Top-5 retrieval',bmPct(r.top5.accuracy),r.top5.hits+' of '+r.top5.queries+' queries');
 tile('Processing time',elapsed.median.toFixed(1)+' ms','median of 3 full runs ('+elapsed.min.toFixed(1)+'–'+elapsed.max.toFixed(1)+' ms) · '+r.pairs+' pairs');
 tile('Reproducibility',reproducible?'3 of 3 identical':'Runs differ','ranking fingerprint '+r.fingerprint);
 sec('Evaluation metrics',tiles);
 // V57 engine comparison against the reproducible 1.0.0 baseline.
 if(benchmarkState.engines?.length){
   const t=el('table','report-table bm-engines');t.createCaption().textContent='Engine '+compareEngineVersion+' and baseline '+compareBaselineVersion+' at threshold '+benchmarkThreshold+'; best F1 is the highest F1-score in the 0.1–0.9 sweep';
   const hr=t.createTHead().insertRow();for(const h of ['Dataset','Engine','Precision','Recall','F1-score','Best F1 (threshold)','False positive rate','Top-1','Fingerprint']){const c=el('th','',h);c.scope='col';hr.append(c)}
   const tb=t.createTBody();
   for(const x of benchmarkState.engines){
     const best=x.sweep.reduce((b,y)=>y.f1!==null&&y.f1>(b?.f1??-1)?y:b,null);
     const tr=tb.insertRow();
     for(const v of [x.dataset,x.engineVersion+(x.engineVersion===compareBaselineVersion?' (baseline)':''),bmPct(x.metrics.precision),bmPct(x.metrics.recall),bmPct(x.metrics.f1),
       best?bmPct(best.f1)+' ('+best.threshold+')':'n/a',bmPct(x.metrics.falsePositiveRate),bmPct(x.top1.accuracy),x.fingerprint])tr.append(el('td',/%|^[0-9a-f]{8}$/.test(v)?'mono':'',v));
   }
   const wrap=el('div','bm-scroll');wrap.append(t);
   sec('Engine comparison',wrap,el('p','muted','synthetic-v57-drift-1 is synthetic-v41-1 with 40% of behavioral ATT&CK sub-technique findings reported as their parent technique, as different sandboxes report them. Engine 1.1.0 gives half credit to such parent and sub-technique pairs; on synthetic-v41-1, which has no such pairs, it ranks identically to the baseline. Both datasets are synthetic: they show the effect of the change, not accuracy on real malware.'));
 }
 // Dataset.
 const c=dataset.composition,dl=el('dl','detail-list');
 const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));dl.append(d)};
 row('Dataset',dataset.version+' · seed '+dataset.seed+' · '+dataset.generatedBy);
 row('Composition',c.total+' reports: '+c.families+' synthetic families × '+c.variantsPerFamily+' variants ('+c.variantProfiles+'), '+c.benign+' benign tools, '+c.empty+' empty report');
 row('Ground truth',dataset.groundTruth);
 row('Pairs evaluated',r.pairs+' unordered pairs, '+r.samePairs+' same-family');
 row('Retrieval queries','Each report is ranked against the other '+(r.reports-1)+'; '+r.top1.queries+' queries have a same-family partner. Benign and empty reports are not retrieval queries.');
 sec('Dataset',el('p','',dataset.description),dl);
 // Confusion matrix.
 const m=r.matrix,cm=el('table','work-table bm-matrix');cm.append(el('caption','','Pair decisions at threshold '+r.threshold.toFixed(1)));
 const h=el('tr');['','Predicted same (score ≥ '+r.threshold.toFixed(1)+')','Predicted different'].forEach(x=>h.append(el('th','',x)));cm.append(h);
 [['Actually same family',m.tp+' true positive',m.fn+' false negative'],['Actually different',m.fp+' false positive',m.tn+' true negative']].forEach(([a,b,d])=>{const tr=el('tr');tr.append(el('th','',a),el('td','mono',b),el('td','mono',d));cm.append(tr)});
 const ft=el('table','work-table bm-matrix');ft.append(el('caption','','Top-1 retrieval by family (rows: query family; columns: family of the best-ranked report)'));
 const labels=r.top1Confusion.labels.filter(l=>l!=='benign-unique'),cols=[...r.top1Confusion.labels,'none'];
 const fh=el('tr');fh.append(el('th','','Query'));cols.forEach(l=>fh.append(el('th','',l==='none'?'Not comparable':l)));ft.append(fh);
 for(const lr of r.top1Confusion.rows.filter(x=>labels.includes(x.label))){const tr=el('tr');tr.append(el('th','',lr.label));cols.forEach(l=>tr.append(el('td','mono',String(lr.predicted[l]||0))));ft.append(tr)}
 const w1=el('div','table-scroll'),w2=el('div','table-scroll');w1.append(cm);w2.append(ft);
 sec('Confusion matrix',w1,w2);
 // Distribution: two small multiples so the large different-pair count does not hide same-family pairs.
 const dist=r.distribution,cols11=[...dist.buckets.map(b=>({label:b.from.toFixed(1),same:b.same,different:b.different})),{label:'N/C',...dist.notComparable}];
 const hist=(kind,cls,title)=>{
   const max=Math.max(1,...cols11.map(x=>x[kind]));const wrap=el('figure','bm-figure');wrap.append(el('figcaption','',title));
   const g=el('div','bm-hist');g.setAttribute('role','img');g.setAttribute('aria-label',title+': '+cols11.map(x=>x.label+' '+x[kind]).join(', '));
   for(const x of cols11){const col=el('div','bm-col');col.title=x.label+(x.label==='N/C'?' (not comparable)':'–'+(Number(x.label)+.1).toFixed(1))+': '+x[kind]+' pairs';
     col.append(el('small','mono',x[kind]?String(x[kind]):''));const seg=el('div','bm-seg '+cls);seg.style.height=(x[kind]/max*85)+'%';col.append(seg);g.append(col)}
   const axis=el('div','bm-axis');cols11.forEach(x=>axis.append(el('span','',x.label)));wrap.append(g,axis);return wrap};
 const tableView=el('details','explain-more');tableView.append(el('summary','','Show distribution as a table'));
 const dt=el('table','work-table');const dh=el('tr');['Score range','Same-family pairs','Different-family pairs'].forEach(x=>dh.append(el('th','',x)));dt.append(dh);
 cols11.forEach(x=>{const tr=el('tr');tr.append(el('th','',x.label==='N/C'?'Not comparable':x.label+'–'+(Number(x.label)+.1).toFixed(1)),el('td','mono',String(x.same)),el('td','mono',String(x.different)));dt.append(tr)});tableView.append(dt);
 sec('Comparison result distribution',el('p','muted','Similarity scores of every pair, in 0.1 bins. Each chart has its own scale; counts are printed above the bars. N/C = not comparable (no shared evidence type).'),
   hist('same','bm-same','Same-family pairs ('+r.samePairs+')'),hist('different','bm-diff','Different-family pairs ('+(r.pairs-r.samePairs)+')'),tableView);
 // Threshold sweep.
 const st=el('table','work-table');const sh=el('tr');['Threshold','Precision','Recall','F1-score','False positive rate'].forEach(x=>sh.append(el('th','',x)));st.append(sh);
 r.sweep.forEach(s=>{const tr=el('tr');tr.append(el('td','mono',s.threshold.toFixed(1)),el('td','mono',bmPct(s.precision)),el('td','mono',bmPct(s.recall)),el('td','mono',bmPct(s.f1)),el('td','mono',bmPct(s.falsePositiveRate)));st.append(tr)});
 const sw=el('div','table-scroll');sw.append(st);
 sec('Threshold sweep',el('p','muted','Shown so no single threshold is presented as the right one. Choosing a threshold from this table would fit it to synthetic data.'),sw);
 const lim=el('ul');benchmarkLimitations.forEach(t=>lim.append(el('li','',t)));
 sec('Known limitations',lim);
}
const benchmarkLimitations=[
 'The dataset is synthetic and was designed alongside the engine. Families are separable by construction, so these results do not estimate accuracy on real malware or any real family.',
 'Scores depend on the reference pool (rarity weights), so results change if reports are added or removed.',
 'Static-only and behavioral-only variants test missing evidence; they are "Not comparable" with reports that lack the same evidence type, and are counted as predicted different.',
 'Family F deliberately overlaps family E; errors between them are expected and intended to stay visible.',
 'Processing time is measured in this browser for one full all-pairs run and varies with hardware and load.',
 'Network, process and metadata context is not scored by the engine and is not evaluated here.'];
function benchmarkExport(){
 const {dataset,result,runs,executedAt,reproducible,elapsed,userAgent}=benchmarkState;
 return {schema:'maltrace/benchmark-result-v1',executedAt,environment:userAgent,engineVersion:result.engineVersion,
   dataset:{version:dataset.version,seed:dataset.seed,composition:dataset.composition,groundTruth:dataset.groundTruth,synthetic:true},
   methodology:compareMethodology,settings:{threshold:result.threshold,mode:result.mode,method:result.method,runs:runs.length},
   metrics:result.metrics,matrix:result.matrix,top1:result.top1,top5:result.top5,sweep:result.sweep,distribution:result.distribution,
   top1Confusion:result.top1Confusion,processingTimeMs:elapsed,reproducible,fingerprints:runs.map(r=>r.fingerprint),limitations:benchmarkLimitations};
}
function benchmarkCsv(){
 const x=benchmarkExport(),q=v=>{const s=v===null||v===undefined?'':String(v);return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s},rows=[['section','name','value']];
 const add=(s,n,v)=>rows.push([s,n,v]);
 add('run','executedAt',x.executedAt);add('run','engineVersion',x.engineVersion);add('run','datasetVersion',x.dataset.version);add('run','threshold',x.settings.threshold);
 for(const [k,v] of Object.entries(x.metrics))add('metric',k,v);
 add('metric','top1Accuracy',x.top1.accuracy);add('metric','top5Accuracy',x.top5.accuracy);
 for(const [k,v] of Object.entries(x.matrix))add('confusion',k,v);
 for(const [k,v] of Object.entries(x.processingTimeMs))add('timeMs',k,v);add('run','reproducible',x.reproducible);
 x.distribution.buckets.forEach(b=>{add('distribution-same',b.from.toFixed(1)+'-'+b.to.toFixed(1),b.same);add('distribution-different',b.from.toFixed(1)+'-'+b.to.toFixed(1),b.different)});
 add('distribution-same','not-comparable',x.distribution.notComparable.same);add('distribution-different','not-comparable',x.distribution.notComparable.different);
 x.sweep.forEach(s=>{for(const k of ['precision','recall','f1','falsePositiveRate'])add('sweep-'+s.threshold.toFixed(1),k,s[k])});
 return rows.map(r=>r.map(q).join(',')).join('\r\n')+'\r\n';
}
if(document.body.dataset.room==='benchmark')renderBenchmark();
