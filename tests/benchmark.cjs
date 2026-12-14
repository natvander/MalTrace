// V41 Benchmark Results page: browser-measured metrics equal the Node computation on the same dataset,
// reproducibility, threshold changes, JSON/CSV export, lazy dataset loading, no external requests.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync}=require('node:fs');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
const engine=require('../web/compare-engine.js');
const dataset=require('../web/benchmark-dataset.js');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21120',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await (await browser.newContext({viewport:{width,height:900},acceptDownloads:true})).newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[],loaded=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}loaded.push(new URL(url).pathname);return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#compare-title');
  assert.equal(loaded.includes('/benchmark-dataset.js'),false,'the dataset loads only when the page opens');
  await p.getByRole('link',{name:'Benchmark results'}).click();
  await p.getByRole('heading',{name:'Benchmark results',level:1}).waitFor();
  assert.equal(await p.locator('body').getAttribute('data-room'),'benchmark');
  await p.getByText('3 of 3 identical').waitFor();
  const expected=engine.runBenchmark({version:dataset.version,reports:dataset.reports.map(x=>({...x.report,id:x.id,label:x.label}))});
  const pctText=v=>(v*100).toFixed(1)+'%';
  const tile=name=>p.locator('.bm-tile').filter({hasText:name}).locator('strong');
  assert.equal(await tile('Precision').textContent(),pctText(expected.metrics.precision));
  assert.equal(await tile('Recall').textContent(),pctText(expected.metrics.recall));
  assert.equal(await tile('F1-score').textContent(),pctText(expected.metrics.f1));
  assert.equal(await tile('False positive rate').textContent(),pctText(expected.metrics.falsePositiveRate));
  assert.equal(await tile('Top-1 retrieval').textContent(),pctText(expected.top1.accuracy));
  assert.equal(await tile('Top-5 retrieval').textContent(),pctText(expected.top5.accuracy));
  assert.match(await p.locator('.bm-tile').filter({hasText:'Reproducibility'}).textContent(),new RegExp('fingerprint '+expected.fingerprint));
  const m=expected.matrix;
  assert.match(await p.locator('table.bm-matrix').first().textContent(),new RegExp(m.tp+' true positive\\s*'+m.fn+' false negative.*'+m.fp+' false positive\\s*'+m.tn+' true negative','s'));
  assert.match(await p.locator('#benchmark-root').textContent(),/Measured in this browser on \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC · engine 1\.1\.0 · dataset synthetic-v41-1/);
  assert.match(await p.locator('#benchmark-root').textContent(),/not estimate accuracy on real malware/);
  // Distribution table view totals equal the pair count.
  await p.getByText('Show distribution as a table').click();
  const cells=await p.locator('details.explain-more table td').allTextContents();
  assert.equal(cells.reduce((s,c)=>s+Number(c),0),expected.pairs);
  // Threshold change re-measures.
  await p.getByLabel('Evaluation threshold').selectOption('0.3');
  const sweep3=expected.sweep.find(s=>s.threshold===0.3);
  await p.waitForFunction(v=>document.querySelector('.bm-tile strong')?.textContent===v,pctText(sweep3.precision));
  // Exports.
  const [j]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export JSON'}).click()]);
  const json=JSON.parse(readFileSync(await j.path(),'utf8'));
  assert.equal(json.schema,'maltrace/benchmark-result-v1');assert.equal(json.settings.threshold,0.3);assert.equal(json.dataset.synthetic,true);
  assert.equal(json.reproducible,true);assert.equal(json.fingerprints.length,3);assert.equal(json.metrics.precision,sweep3.precision);
  assert.ok(json.limitations.length>=5&&json.methodology.steps.length>=5);
  const [c]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export CSV'}).click()]);
  const csv=readFileSync(await c.path(),'utf8').trim().split(/\r\n/);
  assert.equal(csv[0],'section,name,value');
  assert.ok(csv.includes('metric,precision,'+sweep3.precision));
  const exp3=engine.runBenchmark({version:dataset.version,reports:dataset.reports.map(x=>({...x.report,id:x.id,label:x.label}))},{threshold:.3});
  for(const k of ['tp','fp','fn','tn'])assert.ok(csv.includes('confusion,'+k+','+exp3.matrix[k]),k);
  // Back to Compare keeps Compare as landing.
  await p.getByRole('link',{name:'Back to Compare'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='compare');
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: Benchmark page metrics match the Node computation, reproducible 3 of 3, threshold re-measure, JSON/CSV export, lazy dataset load ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
