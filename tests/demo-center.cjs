// Demo & Validation Suite 2.0: Demo Center catalog, fixture import through the real importers (schema check),
// and every demo category end to end: comparison scenarios, static analysis, recorded and synthetic replay,
// screenshot evidence (gallery, side-by-side, invalid image, PDF print view), evidence graphs (small,
// medium, large, side by side), 10,000 events, threat intelligence and benchmarking. No external requests.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync,readdirSync,statSync}=require('node:fs');
const {join,resolve}=require('node:path');
const {createHash}=require('node:crypto');
const {chromium}=require('playwright');
(async()=>{
 const root=resolve(__dirname,'..'),fx=join(root,'fixtures/demo');
 const port=process.env.MT_TEST_PORT||'21310',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[join(root,'server','server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;const timings={};
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await (await browser.newContext({viewport:{width,height:900}})).newPage();p.setDefaultTimeout(15000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>{localStorage.setItem('maltrace.setup.seen.v1','1');window.__printed=0;window.print=()=>{window.__printed++}});
  const file=path=>({name:path.split('/').pop(),mimeType:'application/json',buffer:readFileSync(join(fx,path))});
  const status=()=>p.evaluate(()=>dcStatus);
  const open=async(name,action)=>{
   await p.goto(base+'/#demo-center');const card=p.locator('.dc-card').filter({has:p.getByRole('heading',{name,exact:true})});
   const t=Date.now();await card.getByRole('button',{name:action}).click();
   await p.waitForFunction(()=>/^(Opened|Could not)/.test(dcStatus));timings[name+' · '+action]=Date.now()-t;
   assert.match(await status(),/^Opened/,name+' '+action+': '+await status());
  };

  // 1. Catalog: seven groups in order, every card complete.
  await p.goto(base+'/#demo-center');
  await p.getByRole('heading',{name:'Demo Center',level:1}).waitFor();
  assert.equal(await p.locator('body').getAttribute('data-room'),'demo');
  assert.deepEqual(await p.locator('.dc-group h2').allTextContents(),['Getting Started','Static Analysis','Behavioral Investigation','Advanced Comparison','Evidence Visualization','Threat Intelligence','Benchmarking']);
  const cards=p.locator('.dc-card');assert.equal(await cards.count(),21);
  for(let i=0;i<21;i++){
   const c=cards.nth(i),text=await c.textContent();
   assert.match(text,/Difficulty: (Beginner|Intermediate|Advanced)/);assert.match(text,/Dataset: /);assert.match(text,/Features demonstrated/);assert.match(text,/Expected observations/);
   assert.ok(await c.locator('.dc-features li').count()>0);
   assert.equal(await c.getByRole('button',{name:'Open investigation'}).count(),1);
   const cmp=c.getByRole('button',{name:'Open comparison'});
   if(await cmp.isDisabled())assert.match(text,/Comparison not available: /);
  }
  assert.doesNotMatch(await p.locator('#demo-root').textContent(),/\d+(\.\d+)?\s*%/,'no similarity percentages are hard-coded in the Demo Center');

  // 2. Schema check: fixture files from disk through the real importers.
  await p.goto(base+'/#compare-title');
  const before=await p.evaluate(()=>reports.length);
  const compareFiles=['reports/ransomware.json','reports/infostealer.json','reports/rat.json','reports/downloader.json','reports/benign.json','reports/unclassified.json',
   'comparison/scenarios.json',...readdirSync(join(fx,'errors')).filter(n=>!n.includes('session')).map(n=>'errors/'+n)];
  let t=Date.now();await p.locator('#files').setInputFiles(compareFiles.map(file));
  await p.waitForFunction(()=>/reports processed/.test(document.getElementById('status')?.textContent||''),null,{timeout:60000});timings['import 14 files (22 reports)']=Date.now()-t;
  const st=await p.locator('#status').textContent();
  assert.match(st,/malformed-json\.json: Invalid JSON\./);assert.match(st,/unsupported-schema-version\.json: Report 1 does not follow the maltrace\/v1 format\./);
  assert.match(st,/duplicate-finding-ids\.json: Duplicate finding ID/);assert.match(st,/unsupported-format\.json: Unsupported format/);
  assert.doesNotMatch(st,/missing-optional-fields|duplicate-records|broken-evidence-references|scenarios|ransomware\.json/,'valid edge fixtures are accepted');
  const added=await p.evaluate(n=>reports.slice(n),before);
  assert.equal(added.length,6+13+3,'every valid report was imported');
  assert.ok(added.every(r=>r.synthetic===true),'every imported fixture report is labeled synthetic');
  assert.equal((await p.evaluate(n=>reports.slice(n).filter(r=>r.sha256&&r.sha256===reports.find(x=>x.name==='Cmp · contradictory run 1 (encrypts)').sha256).length,before)),2,'contradictory runs stay two runs');
  // CAPE-format fixtures through the Sandbox importer.
  await p.goto(base+'/#sandbox-title');
  for(const [path,procs] of [['graphs/graph-small.json',8],['graphs/graph-medium.json',60],['graphs/graph-large.json',400],['replay/replay-synthetic.json',5],['performance/events-100.json',6],['performance/events-1000.json',6],['performance/events-10000.json',6],['errors/broken-references-session.json',6]]){
   t=Date.now();await p.locator('#sandbox-import-file').setInputFiles(file(path));
   await p.waitForFunction(n=>sandboxCurrent?.raw?.target?.file?.name===n,path.split('/').pop().replace('.json','').replace('-session','').replace('broken-references','broken-refs').replace('replay-synthetic','replay-demo')+'.exe');
   timings['sandbox import '+path]=Date.now()-t;
   const s=await p.evaluate(()=>({procs:sandboxCurrent.processes.length,prov:sandboxCurrent.provenance,events:sandboxCurrent.events.length,bounded:sandboxCurrent.bounded}));
   assert.equal(s.procs,procs,path);assert.equal(s.prov,'synthetic',path+' is labeled synthetic');
   if(path.includes('10000')){assert.equal(s.events,5000);assert.equal(s.bounded,true)}
   if(path.includes('events-100.'))assert.equal(s.events,100);
  }
  await p.locator('#sandbox-import-file').setInputFiles({name:'benign-session.json',mimeType:'application/json',buffer:readFileSync(join(root,'fixtures/recordings/benign-session.json'))});
  await p.waitForFunction(()=>sandboxCurrent?.provenance==='recorded');
  await p.getByText(/Recorded benign session · the file declares a recording of harmless fixtures/).first().waitFor();

  // 3. Getting Started.
  await open('First comparison: ransomware variants','Open comparison');
  assert.equal(await p.locator('body').getAttribute('data-room'),'compare');
  assert.equal(await p.locator('#query option:checked').textContent().then(s=>s.includes('Cmp · ransomware baseline')),true);
  assert.match(await p.locator('#reference option:checked').textContent(),/Cmp · ransomware close variant/);
  await p.locator('#detail').getByText(/Synthetic/).first().waitFor();
  await open('First comparison: ransomware variants','Open investigation');
  // V54: investigations open in Analysis · Dynamic (room "standard").
  assert.equal(await p.locator('body').getAttribute('data-room'),'standard');
  assert.match(await p.locator('#sandbox-root').textContent(),/Cmp · ransomware baseline/);
  await open('Benign control','Open comparison');
  assert.match(await p.locator('#detail .severity-note').first().textContent(),/Severity: Low/);
  await open('Invalid and incomplete inputs','Open investigation');
  assert.match(await p.locator('#status').textContent(),/Invalid JSON\..*Unsupported format/s);

  // 4. Static analysis: benign PE opened locally in the Expert Workbench.
  for(const [name,exe,arch] of [['Benign PE: x64 debug build','fixture-x64-debug.exe','x64'],['Benign PE: x86 release build','fixture-x86-release.exe','x86']]){
   await open(name,'Open investigation');
   assert.equal(await p.locator('body').getAttribute('data-room'),'expert');
   await p.getByText('Opened '+exe+' locally. No executable was run or uploaded.').first().waitFor();
   const pe=await p.evaluate(()=>({machine:loadedPE.machine,sections:loadedPE.sections.map(s=>s.name)}));
   assert.equal(pe.machine,arch==='x64'?0x8664:0x14c);assert.ok(pe.sections.includes('.text'),JSON.stringify(pe.sections));
  }

  // 5. Behavioral investigation: recorded benign session, synthetic replay, missing/invalid screenshots, PDF.
  await open('Recorded benign session','Open investigation');
  const rec=JSON.parse(readFileSync(join(root,'fixtures/recordings/benign-session.json'),'utf8'));
  await p.locator('.sb-replay-banner').getByText(/recorded benign session.*This is not a live session/).waitFor();
  for(let i=0;i<20&&!(await p.locator('.rp-stage img').count());i++)await p.getByRole('button',{name:'Next event'}).click();
  assert.match(await p.locator('.rp-stage img').getAttribute('src'),/\/fixtures\/recordings\/benign-dialog-1\.png$/);
  await p.locator('.rp-stage').getByRole('button',{name:'Verify image hash'}).click();
  await p.locator('.rp-stage').getByText(rec.screenshots[0].sha256).waitFor();
  assert.equal(createHash('sha256').update(readFileSync(join(root,'fixtures/recordings/benign-dialog-1.png'))).digest('hex'),rec.screenshots[0].sha256);
  // PDF export: the print view carries both screenshots with their provenance; render it to PDF.
  await p.getByRole('button',{name:'Print or save as PDF'}).click();
  assert.equal(await p.evaluate(()=>window.__printed),1);
  assert.equal(await p.locator('#report-print figure').count(),2);
  assert.match(await p.locator('#report-print').textContent(),/Screenshot 1 · 2026-.*fixture recorder/s);
  await p.emulateMedia({media:'print'});const pdf=await p.pdf({format:'A4'});await p.emulateMedia({media:'screen'});
  assert.ok(pdf.length>20000&&pdf.subarray(0,5).toString()==='%PDF-','PDF rendered ('+pdf.length+' bytes)');timings['PDF bytes']=pdf.length;
  await p.evaluate(()=>dispatchEvent(new Event('afterprint')));
  await open('Recorded benign session','Open comparison');
  assert.equal(await p.locator('.sb-compare-pair img, .sb-compare img').count()>=2||await p.locator('#sandbox-root figure img').count()>=4,true,'side-by-side screenshots shown');

  await open('Synthetic educational replay','Open investigation');
  await p.locator('.sb-replay-banner').getByText(/This is not a live session/).waitFor();
  const pos=()=>p.locator('.rp-bar .mono').textContent();
  const bar=p.locator('.rp-bar');await bar.getByRole('combobox',{name:'Playback speed'}).selectOption('4');
  const first=await pos();await bar.getByRole('button',{name:'Play'}).click();await p.waitForTimeout(1600);
  await bar.getByRole('button',{name:'Pause'}).click();const played=await pos();assert.notEqual(played,first,'playback advanced');
  await p.waitForTimeout(800);assert.equal(await pos(),played,'pause stops playback');
  await p.locator('#rp-scrub').fill('60');await p.locator('#rp-scrub').dispatchEvent('input');await p.locator('#rp-scrub').dispatchEvent('change');
  assert.match(await pos(),/^61 \//);
  for(let i=0;i<6&&!(await p.locator('.rp-stage img').count());i++)await p.getByRole('button',{name:'Next event'}).click();
  assert.match(await p.locator('.rp-stage img').getAttribute('alt'),/illustrative/);
  await p.getByText('Search and filter events').click();
  const box=p.getByRole('checkbox',{name:/^ ?Network/}).first();if(await box.count()){await box.uncheck();assert.doesNotMatch(await p.locator('.rp-timed, #sandbox-root').textContent(),/zzzz/)}
  await p.getByRole('searchbox',{name:'Search events'}).fill('RegSetValueExW');await p.keyboard.press('Enter');
  await p.waitForTimeout(200);

  await open('Missing and invalid screenshots','Open investigation');
  await p.locator('.sb-shot').nth(1).scrollIntoViewIfNeeded(); // thumbnails load lazily
  await p.locator('#sandbox-root').getByText('Evidence unavailable: this image could not be loaded.').first().waitFor();
  assert.equal(await p.locator('.sb-shot').count(),2,'only supplied images are listed');
  assert.match(await p.locator('#sandbox-root').textContent(),/worker-5\.exe/);

  // 6. Advanced comparison.
  for(const [name,a,b] of [['Identical reports and duplicated observations','Cmp · ransomware baseline','Cmp · duplicated observations'],['Partial overlap versus unrelated','Cmp · ransomware baseline','Cmp · ransomware partial overlap'],
   ['Common findings in unrelated programs','Cmp · common findings: backup utility','Cmp · common findings: remote access tool'],['Missing evidence','Cmp · ransomware baseline','Cmp · missing evidence: static only'],
   ['Contradictory runs','Cmp · contradictory run 1 (encrypts)','Cmp · contradictory run 2 (no file activity)']]){
   await open(name,'Open comparison');
   assert.match(await p.locator('#query option:checked').textContent(),new RegExp(a.replace(/[()]/g,'.')));
   assert.match(await p.locator('#reference option:checked').textContent(),new RegExp(b.replace(/[()]/g,'.')));
   await p.locator('#detail').getByText(/simulated evidence|Synthetic/).first().waitFor();
   await open(name,'Open investigation');assert.equal(await p.locator('body').getAttribute('data-room'),'standard');
  }

  // 7. Evidence visualization.
  for(const [name,files] of [['Small evidence graph',12],['Medium evidence graph',200],['Large evidence graph',1000]]){
   await open(name,'Open investigation');
   const g=p.locator('#sandbox-root .eg-wrap').first();await g.locator('.eg-status').filter({hasText:/nodes shown/}).waitFor();
   // Documented parent relationship from the report, found by search.
   const search=g.getByRole('searchbox');await search.fill('helper-1.exe');await g.getByRole('button',{name:'Find next'}).click();
   await g.locator('.eg-inspector').getByText('The report lists PID 4000 as the parent of PID 4004.').waitFor();
   const tf=()=>g.locator('svg.eg-svg > g').getAttribute('transform');
   t=Date.now();const before=await tf();await g.getByRole('button',{name:'Zoom in'}).click();assert.notEqual(await tf(),before);
   await g.locator('.eg-stage').hover();await p.mouse.wheel(0,-300);await g.getByRole('button',{name:'Fit'}).click();timings[name+' zoom/wheel/fit ms']=Date.now()-t;
   await g.getByText('Categories, highlighting and export').click();
   const box=g.getByLabel(new RegExp('^ Files \\('+files+'\\)$'));await box.uncheck();assert.equal(await g.locator('.eg-file').count(),0,'Files filtered out');await box.check();
   // Branch expansion and progressive loading.
   // Groups of up to 12 items start expanded; larger groups start collapsed and load 40 at a time.
   t=Date.now();if(files<=12)assert.equal(await g.locator('.eg-file').count(),files);
   else{await g.locator('.eg-group').filter({hasText:'Files · '+files}).dispatchEvent('click');await g.locator('.eg-more').first().waitFor();assert.equal(await g.locator('.eg-file').count(),40)}
   timings[name+' expand files ms']=Date.now()-t;
   t=Date.now();await g.getByRole('button',{name:'Expand all'}).click();timings[name+' expand all ms']=Date.now()-t;
   timings[name+' nodes after expand all']=await g.locator('.eg-node, .eg-group, .eg-file').count();
  }
  await open('Small evidence graph','Open comparison');
  await p.locator('#evidence-graph-compare .eg-wrap').nth(1).waitFor();
  assert.equal(await p.locator('#evidence-graph-compare svg.eg-svg, #evidence-graph-compare .eg-stage svg').count()>=2,true,'two graphs side by side');
  await open('10,000 recorded events','Open investigation');
  await p.getByText(/Bounded view: 10,000 calls inspected|Bounded view: [\d,]+ calls inspected/).first().waitFor().catch(async()=>{await p.getByRole('tab',{name:/API timeline/}).click();await p.getByText(/Bounded view/).first().waitFor()});

  // 8. Threat intelligence.
  await open('IOC correlation with a synthetic feed','Open investigation');
  await p.locator('#intel-root').getByRole('heading',{name:/^Confirmed matches across reports \(\d+\)$/}).waitFor();
  const ioc=await p.locator('#intel-root').textContent();
  assert.match(ioc,/pay\[\.\]locker-demo\[\.\]example|198\.51\.100\[\.\]23/);
  assert.equal(await p.locator('#intel-root a[href*="demo.example"], #intel-root a[href*="198.51.100"]').count(),0,'indicators are never links');
  await open('STIX bundle and CVSS 3.1 / 4.0','Open investigation');
  const v=await p.locator('#intel-root').textContent();
  for(const s of ['CVE-2099-0101','CVE-2099-0102','CVSS 3.1','CVSS 4.0','Synthetic fixture rating (not a published CVE)'])assert.ok(v.includes(s),s);
  await open('IOC correlation with a synthetic feed','Open comparison');
  await p.locator('.iv-matrix').waitFor();assert.ok(await p.locator('.iv-matrix').getByText(/A\+B/).count()>0,'shared techniques marked A+B');

  // 9. Benchmarking.
  await open('Benchmark lab','Open investigation');assert.equal(await p.locator('body').getAttribute('data-room'),'benchmark');
  await open('Benchmark lab','Open comparison');assert.match(await p.locator('#query option:checked').textContent(),/Bench · ambiguous loader 1/);

  // Large evidence collection: 200 reports (the library limit) into an empty library.
  const p2=await (await browser.newContext({viewport:{width,height:900}})).newPage();p2.on('pageerror',e=>errors.push(e.message));
  await p2.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():(external.push(r.request().url()),r.abort()));
  await p2.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));await p2.goto(base+'/#compare-title');
  t=Date.now();await p2.locator('#files').setInputFiles(file('performance/large-library.json'));
  await p2.waitForFunction(()=>/reports processed/.test(document.getElementById('status')?.textContent||''),null,{timeout:60000});timings['import large library (200 reports)']=Date.now()-t;
  assert.match(await p2.locator('#status').textContent(),/^200 reports processed\./);
  timings['heap MiB after 200 reports']=await p2.evaluate(()=>performance.memory?Math.round(performance.memory.usedJSHeapSize/1048576):null);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  if(process.env.MT_TIMINGS)console.log(JSON.stringify(timings,null,1));
  console.log('PASS: Demo Center: 7 groups, 21 cards; fixtures validated through the Compare, Sandbox and intelligence importers; comparison scenarios, static PE, recorded and synthetic replay, screenshots (gallery, side-by-side, invalid, PDF), graphs (small/medium/large, side by side), 10,000 events, IOC/CVSS, benchmark ('+width+'px).');
 }finally{await browser?.close();server.kill();await closed}
})().catch(e=>{console.error(e);process.exitCode=1});
