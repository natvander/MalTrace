// V41 Compare: explainable similarity, side-by-side table, evidence inspector, comparison export,
// import integrity (report hash, preserved original), malformed/duplicate/empty reports.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createHash}=require('node:crypto');
const {mkdtempSync,rmSync,readFileSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21110',base='http://127.0.0.1:'+port;
 const data=mkdtempSync(join(tmpdir(),'mt-v41-'));
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const ctx=await browser.newContext({viewport:{width,height:900},acceptDownloads:true});
  const p=await ctx.newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const F=(source,id,label,evidence,extra={})=>({id,source,label,evidence,evidenceState:'observed',...extra});
  const sample={schema:'maltrace/v1',name:'Fixture sample',findings:[
    F('static','cap-xor','XOR decoding','Synthetic: decode loop at 0x401230'),F('static','cap-http','HTTP client','Synthetic: WinHttpOpen import'),
    F('dynamic','attack-t1112','Modify Registry','behavior.processes[0].calls[3] RegSetValueExW by fixture.exe',{references:['https://example.org/fixture-note']}),
    F('dynamic','attack-t1055','Process Injection','behavior.processes[0].calls[7] WriteProcessMemory')],
   telemetry:{networkAvailable:true,records:[{kind:'dns',protocol:'DNS',target:'shared.example',port:'53',path:'',actor:'fixture.exe',time:'',value:''}],
    processes:[{pid:4100,ppid:1,name:'fixture.exe',path:'C:\\fixture.exe'}],timeline:[{time:'2026-12-01 10:00:01',api:'RegSetValueExW',actor:'fixture.exe',path:''}]}};
  const ref={schema:'maltrace/v1',name:'Fixture reference',findings:[F('static','cap-xor','XOR decoding','Synthetic: decode loop'),F('dynamic','attack-t1112','Modify Registry','Synthetic reference registry write'),
    F('dynamic','attack-t1486','Data Encrypted for Impact','Synthetic reference encryption')],
   telemetry:{networkAvailable:true,records:[{kind:'dns',protocol:'DNS',target:'shared.example',port:'53',path:'',actor:'x.exe',time:'',value:''}],processes:[],timeline:[]}};
  const files=[['sample.json',sample],['reference.json',ref]].map(([name,obj])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj,null,1))}));
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles(files);
  await p.locator('#query').getByRole('option',{name:/Fixture reference/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Fixture sample'}).textContent()).trim()});
  // Explainable similarity.
  const x=p.locator('#similarity-explanation');await x.waitFor();
  const text=await x.textContent();
  assert.match(text,/overall similarity · 2 shared of 5 comparable findings/);
  assert.match(text,/not a probability, does not identify a malware family, and is separate from severity/);
  const bars=x.getByRole('list',{name:'Similarity by evidence category'}).getByRole('listitem');
  assert.equal(await bars.count(),6);
  assert.match(await bars.nth(0).textContent(),/Static findings\s*Scored\s*37%\s*1 shared · 2 in sample · 1 in reference/);
  assert.match(await bars.nth(3).textContent(),/Network observations\s*Context only\s*100%/);
  assert.match(await bars.nth(4).textContent(),/Process names.*Not comparable · sample only/);
  assert.match(text,/Raises: Shared/);assert.match(text,/Lowers: Unmatched/);
  await x.getByText('Scoring methodology · engine 1.1.0').click();
  await x.getByText(/w = 1 \+ ln\(\(N \+ 1\) \/ \(n \+ 1\)\)/).waitFor();
  // Supporting evidence (progressive disclosure).
  await p.getByText('Supporting evidence',{exact:true}).click();
  const table=p.locator('table.side-by-side');await table.waitFor();
  assert.equal(await table.locator('tr').count(),1+5);
  assert.match(await p.locator('table.work-table').filter({hasText:'Evidence availability'}).textContent(),/Timed API events\s*Available\s*Unavailable/);
  await table.getByRole('button',{name:'Modify Registry'}).click();
  const insp=p.locator('#evidence-inspector');
  await assert.doesNotReject(()=>p.waitForFunction(()=>document.activeElement?.getAttribute('aria-label')==='Finding to inspect'));
  const cards=insp.locator('.inspector-card');
  assert.match(await cards.nth(0).textContent(),/Documented.*RegSetValueExW by fixture\.exe.*fixture\.exe \(PID 4100\).*2026-12-01 10:00:01 · RegSetValueExW.*no screenshots are loaded.*https:\/\/example\.org\/fixture-note.*T1112 on MITRE ATT&CK/s);
  await insp.getByRole('combobox',{name:'Finding to inspect'}).selectOption({label:'Sample only · XOR decoding'}).catch(()=>{});
  await insp.getByRole('combobox',{name:'Finding to inspect'}).selectOption({label:'Sample only · HTTP client'});
  assert.match(await cards.nth(1).textContent(),/Unavailable.*Evidence unavailable: this report has no "HTTP client" finding/s);
  await insp.getByRole('combobox',{name:'Finding to inspect'}).selectOption({label:'Shared · XOR decoding'});
  assert.match(await cards.nth(0).textContent(),/0x401230 · Open Expert/);
  assert.match(await cards.nth(1).textContent(),/no code address or code excerpt/);
  // Integrity shown in Sources and versions.
  const sha=createHash('sha256').update(files[0].buffer).digest('hex');
  assert.match(await p.locator('section.compare-block').filter({hasText:'Sources and versions'}).textContent(),new RegExp(sha));
  // Export comparison.
  const [dl]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export comparison (JSON)'}).click()]);
  const out=JSON.parse(readFileSync(await dl.path(),'utf8'));
  assert.equal(out.schema,'maltrace/comparison-v1');assert.equal(out.engine.version,'1.1.0');
  assert.equal(out.sample.integrity.reportSha256,sha);assert.equal(out.result.sharedCount,2);assert.equal(out.result.comparableCount,5);
  assert.match(out.result.scoreMeaning,/not a probability/);assert.ok(out.limitations.length>=4);
  assert.equal(out.findings.shared.length,2);assert.equal(out.findings.shared[0].sample.evidenceClass,'documented');
  assert.deepEqual(out.missingEvidence.map(m=>m.type),['Process records','Timed API events']);
  // History: integrity line and verified original download, after a reload.
  await p.goto(base+'/#history');await p.reload();
  const row=p.locator('#history-list li').filter({hasText:'Fixture sample'});
  assert.match(await row.textContent(),new RegExp('Report file SHA-256 '+sha.slice(0,16)+'… · engine 1.1.0 · MITRE ATT&CK'));
  const [orig]=await Promise.all([p.waitForEvent('download'),row.getByRole('button',{name:'Download original'}).click()]);
  assert.equal(orig.suggestedFilename(),'sample.json');
  assert.equal(createHash('sha256').update(readFileSync(await orig.path())).digest('hex'),sha);
  // Malformed, duplicate and empty reports.
  await p.goto(base+'/#compare-title');
  const bad=(name,body)=>({name,mimeType:'application/json',buffer:Buffer.from(body)});
  await p.locator('#files').setInputFiles([bad('broken.json','{"schema":'),bad('dup.json',JSON.stringify({schema:'maltrace/v1',name:'Dup',findings:[F('static','a','A','x'),F('static','a','A','y')]}))]);
  await p.getByText(/broken\.json: Invalid JSON\..*dup\.json: Duplicate finding ID and evidence type in report 1\./).waitFor();
  await p.locator('#files').setInputFiles([bad('empty.json',JSON.stringify({schema:'maltrace/v1',name:'Empty fixture',findings:[]}))]);
  await p.locator('#query').getByRole('option',{name:/Empty fixture/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Empty fixture'}).textContent()).trim()});
  await p.locator('#similarity-explanation').getByText('Result: Not comparable: no evidence type has findings on both reports.').waitFor();
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V41 explainable similarity, breakdown, reasons, methodology, side-by-side table, evidence inspector, comparison export, report integrity and verified original, malformed/duplicate/empty reports ('+width+'px).');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
