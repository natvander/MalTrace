const {before,after,beforeEach,afterEach,test}=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
const port=process.env.MT_TEST_PORT||'18790',base='http://127.0.0.1:'+port;
let srv,browser,ctx,p,issues;
before(async()=>{
 srv=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:''},stdio:['ignore','pipe','inherit']});
 await Promise.race([once(srv.stdout,'data'),once(srv,'exit').then(()=>{throw Error('Could not start test server')})]);
 browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
});
after(async()=>{await browser?.close();srv?.kill()});
beforeEach(async()=>{
 ctx=await browser.newContext({viewport:{width:Number(process.env.MT_TEST_WIDTH||1280),height:850}});
 await ctx.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
 p=await ctx.newPage();issues=[];p.on('pageerror',e=>issues.push(e.message));
 await p.route('**/*',r=>r.request().url().startsWith(base+'/')?r.continue():r.abort());
 await p.goto(base+'/#compare-title');p.setDefaultTimeout(4000);
});
afterEach(async()=>{await ctx?.close();assert.deepEqual(issues,[])});
const report=(name,findings=[])=>({schema:'maltrace/v1',name,findings});
const f=(id,evidence=id)=>({id,label:id,source:'static',evidence});
async function load(data){
 await p.evaluate(()=>document.getElementById('status').textContent='');
 await p.locator('#files').setInputFiles({name:'case.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
 await p.waitForFunction(()=>document.getElementById('status').textContent.trim().length>0);
 return (await p.locator('#status').textContent()).trim();
}
async function stored(){return p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.personal.v4')||'[]'))}
test('import keeps the selected public pair and its detail visible',async()=>{
 await p.locator('#source-pool').selectOption('public-pair');await p.locator('#reference').selectOption('S1039');
 const title=await p.locator('#detail h2').innerText();
 await load(report('Unrelated import'));assert.equal(await p.locator('#reference').inputValue(),'S1039');
 assert.equal(await p.locator('#detail h2').innerText(),title);
});
test('adding evidence keeps the open MITRE comparison',async()=>{
 const a={...report('Case',[f('attack-t1486')]),sha256:'a'.repeat(64)};
 await load(a);await p.locator('#source-pool').selectOption('built');await p.locator('#reference').selectOption('S0366');
 await load({...a,findings:[{...f('attack-t1486'),source:'dynamic'}]});
 assert.equal(await p.locator('#reference').inputValue(),'S0366');assert.match(await p.locator('#detail').textContent(),/1 in both/);
});
test('six identical findings are exactly 100 percent even with unequal weights',async()=>{
 const fs=Array.from({length:6},(_,i)=>f('item-'+i));
 await load([report('Query',fs),report('Exact',fs),report('Partial',fs.filter((_,i)=>i%2===0))]);
 await p.locator('#reference').selectOption({label:'Exact'});
 assert.equal(await p.locator('.compare-summary .metric strong').nth(1).innerText(),'100%');
 await p.locator('#reference').selectOption({label:'Partial'});assert.notEqual(await p.locator('.compare-summary .metric strong').nth(1).innerText(),'100%');
});
test('weighted 100 percent names comparable findings and identifies excluded evidence types',async()=>{
  const sample=report('Sample',[f('shared'),{...f('runtime-only'),source:'dynamic'}]);
  await load([sample,report('Reference',[f('shared')]),report('Runtime reference',[{...f('runtime-only'),source:'dynamic'}])]);
  const metric=p.locator('.compare-summary .metric').nth(1),ranking=p.locator('#rank');
  await p.locator('#reference').selectOption({label:'Reference'});
  assert.equal(await metric.locator('strong').innerText(),'100%');
  assert.equal(await metric.locator('span').innerText(),'Comparable findings overlap');
  assert.match(await ranking.textContent(),/all comparable findings matched · Dynamic only in Sample/);
  assert.match(await p.locator('.compare-summary').innerText(),/Dynamic only in Sample\. These evidence types are not included in the score/);
  await p.locator('#compare-options > summary').click();
  await p.locator('#mode').selectOption('static');
  assert.doesNotMatch(await p.locator('.compare-summary').innerText(),/Dynamic only in Sample/);
  assert.equal(await metric.locator('strong').innerText(),'100%');
  await p.locator('#mode').selectOption('all');
  await p.locator('#query').selectOption({label:'Reference'});
  await p.locator('#reference').selectOption({label:'Sample'});
  assert.match(await p.locator('.compare-summary').innerText(),/Dynamic only in Sample/);
  assert.equal(await metric.locator('strong').innerText(),'100%');
});
test('CAPE process-only and timed-call-only reports survive import and reload without adding scored findings',async()=>{
 for(const [name,proc] of [['process-only',{process_id:100,process_name:'test.exe'}],['call-only',{calls:[{api:'ReadFile',timestamp:'2026-02-02 10:00:00'}]}]]){
  assert.match(await load({target:{file:{name}},behavior:{processes:[proc]}}),/1 reports processed/);
 }
 await p.reload();const [a,b]=await stored();assert.equal(a.telemetry.processes[0].pid,100);assert.equal(b.telemetry.timeline[0].api,'ReadFile');
 await p.locator('#query').selectOption({label:'process-only'});await p.locator('#reference').selectOption({label:'call-only'});
 assert.equal(await p.locator('.compare-summary .metric strong').nth(1).innerText(),'Not comparable');
 assert.match(await load({target:{file:{name:'Empty'}},behavior:{}}),/no supported findings/i);
});
test('API calls with identical timestamps keep numeric source order',async()=>{
 const calls=Array.from({length:12},(_,i)=>({api:'Event'+i,timestamp:'2026-02-02 10:00:00'}));
 await load({target:{file:{name:'Timeline'}},behavior:{processes:[{process_id:1,calls}],summary:{created_services:['Test service']}}});
 assert.deepEqual((await stored())[0].telemetry.timeline.map(e=>e.api),calls.map(e=>e.api));
});
test('reimporting overlapping multiline evidence leaves each source once and keeps its CVSS',async()=>{
 const a={...report('Evidence',[f('note','first\nsecond')]),sha256:'b'.repeat(64),vulnerabilities:[{id:'CVE-2099-35001',ratings:{'3.1':{score:0,source:'Synthetic test'}}}]};
 const b={...a,findings:[f('note','second\nthird')]};delete b.vulnerabilities;
 await load(a);await load(b);await load(b);await p.reload();
 const [s]=await stored();assert.equal(s.findings[0].evidence,'first\nsecond\nthird');assert.equal(s.vulnerabilities[0].ratings['3.1'].score,0);
});
test('CAPE reports for the same file keep distinct findings, telemetry, and synthetic provenance',async()=>{
  const sha256='e'.repeat(64), file={name:'one-file.exe',sha256};
  const run=(pid,name)=>({target:{file},behavior:{processes:[{process_id:pid,process_name:name}],summary:pid===1?{created_services:['Fixture service']}:{}},
    ...(pid===2?{demo:{synthetic:true}}:{})});
  await load(run(1,'first.exe'));await load(run(2,'second.exe'));await p.reload();
  const [first,second]=await stored();
  assert.notEqual(first.runId,second.runId);assert.equal(first.sha256,second.sha256);
  assert.equal(first.findings[0].id,'attack-t1543.003');assert.deepEqual(second.findings,[]);
  assert.equal(first.telemetry.processes[0].name,'first.exe');assert.equal(second.telemetry.processes[0].name,'second.exe');
  assert.equal(second.synthetic,true);assert.equal(first.provenance,'imported');
  await p.locator('#query').selectOption({label:'one-file.exe · Run 2 · Synthetic'});
  assert.match(await p.locator('#detail').textContent(),/Synthetic report/);
  assert.match(await p.locator('#rank').textContent(),/one-file\.exe · Run 1/);
});
test('a failed library save can be retried without importing again',async()=>{
  await p.evaluate(()=>{
    window.originalSetItem=Storage.prototype.setItem;
    Storage.prototype.setItem=function(key,value){if(key==='maltrace.personal.v4')throw new DOMException('Synthetic quota failure','QuotaExceededError');return window.originalSetItem.call(this,key,value)};
  });
  assert.match(await load(report('Retry fixture')),/Not saved in this browser/);
  assert.deepEqual(await stored(),[]);await p.evaluate(()=>{location.hash='#history'});await p.locator('#library-actions > summary').click();
  const retry=p.getByRole('button',{name:'Retry saving reports'});assert.equal(await retry.isVisible(),true);
  const download=p.waitForEvent('download');await p.getByRole('button',{name:'Export selected report'}).click();
  assert.equal((await download).suggestedFilename(),'maltrace-report.json');
  await p.evaluate(()=>{Storage.prototype.setItem=window.originalSetItem});await retry.click();
  assert.equal((await stored())[0].name,'Retry fixture');assert.equal(await retry.isVisible(),false);
});
test('200 personal reports fit regardless of the bundled demos, and the 201st is rejected',async()=>{
 const records=Array.from({length:200},(_,i)=>report('Case '+i));
 assert.match(await load(records),/200 reports processed/);assert.match(await load(report('Overflow')),/200 reports/);
 await p.reload();assert.equal((await stored()).length,200);assert.equal(await p.locator('#query option').filter({hasText:'Overflow'}).count(),0);
});
test('Ghidra UI clears stale pseudocode when the RVA changes, including during an outstanding request',async()=>{
 // Exercise the real UI against controlled replies. The fixture contains a PE header and zero data, not a running specimen.
 let pending,signal;const requested=new Promise(ok=>signal=ok);
 const response={json:{name:'first_function',address:'0x140001000',assembly:'140001000 RET',pseudocode:'return 0;'}};
 await p.route('**/api/decompile/config',r=>r.fulfill({json:{configured:true}}));
 let n=0;await p.route('**/api/decompile',r=>{if(!n++)return r.fulfill(response);pending=r;signal()});
 await p.goto(base+'/#expert-title');await p.reload();
 const b=Buffer.alloc(1024),opt=0x98,s=opt+240;b.write('MZ');b.writeUInt32LE(128,60);b.write('PE',128);b.writeUInt16LE(34404,132);b.writeUInt16LE(1,134);b.writeUInt16LE(240,148);b.writeUInt16LE(0x20b,opt);b.writeUInt32LE(4096,opt+16);b.writeBigUInt64LE(0x140000000n,opt+24);b.write('.text',s);b.writeUInt32LE(256,s+8);b.writeUInt32LE(4096,s+12);b.writeUInt32LE(256,s+16);b.writeUInt32LE(512,s+20);b.writeUInt32LE(0x60000020,s+36);
 await p.locator('#inspect-file').setInputFiles({name:'fixture.exe',mimeType:'application/octet-stream',buffer:b});
 await p.locator('#work-decompile').click();await p.locator('#decomp-run').click();
 await p.locator('#decomp-result').waitFor();await p.locator('#decomp-rva').fill('1002');
 assert.equal(await p.locator('#decomp-result').isVisible(),false,'Earlier RVA still displayed');
 await p.locator('#decomp-run').click();await requested;await p.locator('#decomp-rva').fill('1004');await pending.fulfill(response);
 await p.waitForFunction(()=>!document.getElementById('decomp-run').disabled);
 assert.equal(await p.locator('#decomp-result').isVisible(),false,'Late reply replaced the current selection');
});
