// V40 Compare: separate measures, file metadata, static/behavioral split, missing evidence,
// process comparison and side-by-side screenshot evidence with honest unavailable states.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21050',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(6000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>{localStorage.setItem('maltrace.setup.seen.v1','1');localStorage.setItem('maltrace.compare.view.v1','detailed')});
  await p.goto(base+'/#analysis');
  await p.getByRole('button',{name:'Open complex demo'}).click();
  await p.getByRole('button',{name:'Compare with demo reports'}).click();
  const detail=p.locator('#detail');
  const metrics=await detail.locator('.compare-metrics').first().textContent();
  for(const label of ['Evidence coverage','Comparison confidence'])assert.ok(metrics.includes(label),label);
  // V61: severity is not a comparison tile, only one tile says "confidence", and every tile explains itself in place.
  assert.doesNotMatch(metrics,/Severity/);
  const tiles=detail.locator('.compare-metrics').first().locator('.metric');
  assert.equal((await tiles.locator('span').allTextContents()).filter(t=>/confidence/i.test(t)).length,1);
  assert.equal(await tiles.locator('small').count(),await tiles.count());
  const severity=await detail.locator('.compare-summary .severity-note').first().textContent();
  assert.match(severity,/Severity: .+ · rule strength: /);assert.match(severity,/independent of similarity/);
  // The built-in Sample A carries simulated telemetry, so four evidence types are available.
  assert.match(metrics,/Evidence coverage\s*4 of 6 types/);
  assert.match(metrics,/Comparison confidence\s*Medium/);
  const measures=await detail.getByRole('region',{name:'How to read these measures'}).textContent();
  assert.match(measures,/does not prove a shared malware family/);assert.match(measures,/independent of similarity/);
  const meta=await detail.getByRole('region',{name:'File metadata comparison'}).textContent();
  assert.match(meta,/Size\s*245,760 bytes\s*3,514,368 bytes\s*Different/);
  assert.match(await detail.getByRole('region',{name:'Static and behavioral findings'}).textContent(),/Imported behavioral/);
  const missing=await detail.getByRole('region',{name:'Missing evidence'}).textContent();
  assert.match(missing,/Static findings: unavailable in Aurora Case/);assert.match(missing,/not evidence that the behavior did not happen/);
  assert.match(await detail.getByRole('region',{name:'Process graph comparison'}).textContent(),/sample-a\.exe \(PID 4100\)/);
  const shots=detail.getByRole('region',{name:'Screenshot evidence comparison'});
  assert.match(await shots.textContent(),/Evidence unavailable/);
  assert.match(await shots.textContent(),/illustrative demo images that are not observed sandbox evidence/);
  await shots.getByRole('combobox').selectOption({label:'Illustrative frame 2'});
  assert.match(await shots.locator('figcaption').first().textContent(),/2026-12-07 10:00:04,675/);
  // Two imported reports with telemetry: shared process names are flagged, coverage counts both sides.
  const cape=(name,hash)=>({target:{file:{name,sha256:hash}},behavior:{processes:[{process_name:'loader.exe',process_id:5,parent_id:1,calls:[{timestamp:'2026-01-01 10:00:00.100',api:'CreateFileW',status:true}]}],
    summary:{created_services:['Svc'],write_files:['C:\\x.txt']}},network:{dns:[{request:'example.invalid'}]}});
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([{name:'one.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape('one.exe','1'.repeat(64))))},
    {name:'two.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape('two.exe','2'.repeat(64))))}]);
  await p.getByText('2 reports processed.',{exact:true}).waitFor();
  await p.locator('#query').selectOption({label:'one.exe'});
  assert.match(await detail.getByRole('region',{name:'Process graph comparison'}).textContent(),/1 process name appears in both reports/);
  assert.match(await detail.getByRole('region',{name:'File metadata comparison'}).textContent(),/SHA-256\s*1{64}\s*2{64}\s*Different/);
  assert.match(await detail.locator('.compare-metrics').first().textContent(),/Evidence coverage\s*5 of 5 types/);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: Compare measures kept separate, metadata, static/behavioral split, missing evidence, process and screenshot comparison ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
