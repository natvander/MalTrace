// V57 Compare: result-first Match summary (shared findings, significant differences, related ATT&CK techniques, bundled
// defensive guidance, what the evidence supports and cannot establish), overlap of the smaller report, granularity
// matches in the explanation, coverage in the ranking, and the engine comparison on the Benchmark page.
// Synthetic reports only; no external request.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21650',base='http://127.0.0.1:'+port;
 const data=mkdtempSync(join(tmpdir(),'mt-v57-'));
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const F=(source,id,label)=>({id,source,label,evidence:'Synthetic V57 fixture: '+label,evidenceState:'observed'});
  const sample={schema:'maltrace/v1',name:'Granularity sample',synthetic:true,findings:[F('dynamic','attack-t1059.001','PowerShell'),F('dynamic','attack-t1486','Data Encrypted for Impact'),
    F('dynamic','attack-t1490','Inhibit System Recovery'),F('static','cap-aes','AES constants')]};
  const ref={schema:'maltrace/v1',name:'Granularity reference',synthetic:true,findings:[F('dynamic','attack-t1059','Command and Scripting Interpreter'),F('dynamic','attack-t1486','Data Encrypted for Impact'),
    F('dynamic','attack-t1082','System Information Discovery'),F('dynamic','attack-t1083','File and Directory Discovery')]};
  const other={schema:'maltrace/v1',name:'Unrelated reference',synthetic:true,findings:[F('dynamic','attack-t1113','Screen Capture')]};
  const files=[['g-sample.json',sample],['g-ref.json',ref],['g-other.json',other]].map(([name,obj])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))}));
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles(files);
  await p.locator('#query').getByRole('option',{name:/Granularity reference/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Granularity sample'}).textContent()).trim()});
  const ms=p.locator('#match-summary');await ms.waitFor();
  // Result first: the summary precedes the detailed explanation.
  assert.equal(await p.evaluate(()=>{const a=document.getElementById('match-summary'),b=document.getElementById('similarity-explanation');return !!(a&&b&&a.compareDocumentPosition(b)&Node.DOCUMENT_POSITION_FOLLOWING)}),true);
  const text=await ms.textContent();
  for(const h of ['Shared findings','Significant differences','Related MITRE ATT&CK techniques','Defensive recommendations','What the evidence supports','What it cannot establish'])
    assert.ok(text.includes(h),'Match summary has '+h);
  assert.match(text,/Data Encrypted for Impact/);
  assert.match(text,/Related level\s*PowerShell ↔ Command and Scripting Interpreter/);
  assert.match(text,/Only in .*(System Information Discovery|File and Directory Discovery)/);
  assert.match(text,/same malware family or come from the same author/);
  assert.match(text,/static findings \(sample only\).*Missing evidence is not evidence of absence/i);
  assert.match(text,/synthetic or demonstration data/);
  // ATT&CK links for shared and related techniques, never fetched.
  const links=await ms.locator('.ms-techniques a').evaluateAll(a=>a.map(x=>x.textContent));
  assert.deepEqual(links.sort(),['T1059','T1059.001','T1486']);
  // Bundled guidance stays on demand: the 0.8 MB ATT&CK library is not loaded with Compare, only when asked.
  assert.equal(await p.evaluate(()=>typeof attackTechniqueLibrary),'undefined','attack-library.js is not loaded with Compare');
  assert.match(await ms.locator('.ms-source').textContent(),/^Source: MalTrace response notes\./,'before loading, the source names only the response notes');
  await ms.getByRole('button',{name:'Show ATT&CK detections and mitigations'}).click();
  await ms.locator('.ms-source',{hasText:'detections and mitigations'}).waitFor();
  assert.equal(await ms.locator('.ms-load').count(),0);
  assert.match(await ms.locator('.ms-col.ms-wide').textContent(),/Detect: .*Mitigate: M\d{4}/s);
  assert.match(await ms.locator('.ms-source').textContent(),/bundled MITRE ATT&CK .* Guidance applies to the techniques, not to a confirmed incident/);
  // Metrics: overlap of the smaller report sits beside similarity and coverage, not duplicated in the summary.
  const tiles=await p.locator('.compare-summary .metric span').allTextContents();
  assert.ok(tiles.includes('Overlap of smaller report'));assert.ok(tiles.includes('Evidence coverage'));
  assert.equal(await ms.getByText('Evidence coverage').count(),0,'metrics are not repeated in the summary');
  // Explanation: granularity counted at half credit and listed separately.
  const x=p.locator('#similarity-explanation');
  assert.match(await x.textContent(),/1 shared and 1 related of \d+ comparable findings/);
  assert.match(await x.textContent(),/Half credit: Related ATT&CK granularity/);
  assert.match(await x.textContent(),/Related ATT&CK granularity \(half credit\) \(1\)/);
  await x.getByText('Scoring methodology · engine 1.1.0').click();
  assert.match(await x.textContent(),/Granularity matches \(engine 1\.1\.0\)/);
  // Ranking: coverage indicator and related count per reference; deterministic order.
  const rank=p.locator('#rank');
  assert.match(await rank.textContent(),/1 shared finding \+ 1 related · coverage 1\/2/);
  const order1=await rank.locator('.result-main > div:first-child').allTextContents();
  await p.reload();await p.locator('#query').getByRole('option',{name:/Granularity sample/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Granularity sample'}).textContent()).trim()});
  await p.locator('#match-summary').waitFor();
  assert.deepEqual(await rank.locator('.result-main > div:first-child').allTextContents(),order1,'identical inputs rank identically');
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'no horizontal overflow');

  // Benchmark page: current engine vs the 1.0.0 baseline on both synthetic datasets.
  await p.goto(base+'/#benchmark');
  const eng=p.locator('table.bm-engines');await eng.waitFor({timeout:20000});
  const rows=await eng.locator('tbody tr').evaluateAll(r=>r.map(x=>[...x.cells].map(c=>c.textContent)));
  assert.equal(rows.length,4);
  assert.deepEqual(rows.map(r=>[r[0],r[1]]),[['synthetic-v41-1','1.1.0'],['synthetic-v41-1','1.0.0 (baseline)'],['synthetic-v57-drift-1','1.1.0'],['synthetic-v57-drift-1','1.0.0 (baseline)']]);
  assert.equal(rows[0][8],'d0228744');assert.equal(rows[1][8],'d0228744');assert.equal(rows[2][8],'a77621d3');assert.equal(rows[3][8],'5233ab05');
  assert.ok(parseFloat(rows[2][3])>parseFloat(rows[3][3]),'1.1.0 recall on the drift dataset exceeds the baseline');
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'benchmark page has no horizontal overflow');
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V57 Match summary, conclusions, bundled guidance, overlap of smaller report, granularity explanation, ranking coverage and determinism, engine comparison ('+width+'px)');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
