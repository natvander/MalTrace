const { chromium } = require('playwright');
const { spawn } = require('node:child_process');
const { resolve } = require('node:path');
const assert = require('node:assert/strict');
const port=process.env.MT_TEST_PORT||'18766';
const base='http://127.0.0.1:'+port;
const dns={request:'qa.invalid'};
const packet={dst:'192.0.2.42',dport:443};
const call=(ok)=>({api:'connect',status:ok,last_error:ok?0:10061,return_value:ok?'0x00000000':'0xffffffff',timestamp:'2026-01-01 10:00:00.015',arguments:{ip_address:'192.0.2.42',port:443}});
const make=(name,network,calls=[],impact=false)=>({target:{file:{name}},behavior:{summary:{created_services:['QA Service']},processes:[{process_name:name,process_id:101,calls}]},network,...(impact?{signatures:[{name:'simulated_impact',description:'Claims critical encryption without verified evidence'}]}:{})});
(async()=>{
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 let browser;
 try{
  await new Promise((ok,no)=>{server.stdout.once('data',ok);server.once('exit',code=>no(Error('Server exited: '+code)))});
  const chromiumPath=process.env.CHROME_PATH;
  browser=await chromium.launch(chromiumPath?{executablePath:chromiumPath}:{});
  const p=await browser.newPage({viewport:{width:1200,height:850}});
  p.setDefaultTimeout(2500);
  const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#compare-title',{timeout:15000});
  const json=(report)=>({name:report.target.file.name+'.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
  await p.locator('#files').setInputFiles([
    json(make('lookup.exe',{dns:[dns]})),
    json(make('failed.exe',{dns:[dns],tcp:[packet]},[call(false)],true)),
    json(make('connected.exe',{dns:[dns],tcp:[packet]},[call(true)])),
    json(make('missing.exe',undefined)),
    json(make('untimed.exe',{dns:[dns]},[{...call(false),timestamp:undefined}])),
    json({target:{file:{name:'untimed-good.exe'}},behavior:{summary:{created_services:['QA Service']},processes:[{calls:[{...call(true),timestamp:undefined}]}]}}),
    json({target:{file:{name:'network-only.exe'}},behavior:{},network:{dns:[dns]}})
  ]);
  await p.getByText('7 reports processed.',{exact:true}).waitFor().catch(e=>{console.error('Import:',errors, p.url());return p.locator('#status').textContent().then(t=>{console.error(t);throw e})});
  const detail=p.locator('#detail');
  async function pair(a,b){
    await p.locator('#query').selectOption({label:a});
    await p.locator('#rank button').filter({hasText:b}).click();
  }
  await pair('lookup.exe','failed.exe');
  assert.equal(await p.getByRole('button',{name:'Overview',exact:true}).getAttribute('aria-pressed'),'true');
  assert.match(await detail.locator('.severity-note').first().textContent(),/Severity: Medium · rule strength: Medium/);
  // V53: Where they match (one card per shared finding) is part of both views; the overview shows at most three cards.
  const where=detail.getByRole('region',{name:'Where they match'});
  assert.equal(await where.isVisible(),true);
  assert.ok(await where.locator('details.match-card').count()<=3);
  await p.getByRole('button',{name:'Detailed',exact:true}).click();
  assert.equal(await where.isVisible(),true);
  const net=detail.getByRole('region',{name:'Network behavior'});
  assert.match(await net.textContent(),/DNS lookup/);
  assert.match(await net.textContent(),/Reported failed/);
  assert.match(await net.textContent(),/Packet activity.*connection outcome unconfirmed/s);
  assert.doesNotMatch(await net.textContent(),/Confirmed connection/);
  await net.getByRole('button',{name:/behavior.processes\[0\]\.calls\[0\]/}).click();
  assert.match(await net.getByRole('dialog').textContent(),/"status": false/);
  await p.keyboard.press('Escape');
  await pair('connected.exe','missing.exe');
  assert.match(await net.textContent(),/Confirmed connection/);
  assert.match(await net.textContent(),/Telemetry unavailable/);
  await pair('connected.exe','failed.exe');
  assert.match(await net.textContent(),/Same reported destination/);
  assert.match(await detail.textContent(),/Evidence contribution/);
  assert.equal(await detail.getByRole('heading',{name:'Analyst review'}).isVisible(),true);
  await detail.getByRole('combobox',{name:'Analyst severity'}).selectOption('Critical');
  await detail.getByRole('textbox',{name:'Evidence or review note'}).fill('Lab fixture: files inaccessible after confirmed encryption.');
  await detail.getByRole('combobox',{name:'Review status'}).selectOption('Reviewed');
  await detail.getByRole('button',{name:'Save review'}).click();
  assert.match(await detail.textContent(),/Severity.*Critical.*Analyst assessment/s);
  await p.reload();
  await pair('connected.exe','failed.exe');
  assert.match(await detail.textContent(),/Severity.*Critical.*Analyst assessment/s);
  await p.evaluate(()=>{location.hash='#history'});await p.locator('#library-title').waitFor();
  assert.equal(await p.getByRole('heading',{name:'Triage queue'}).isVisible(),true);
  await p.getByRole('combobox',{name:'Review status filter'}).selectOption('Reviewed');
  assert.equal(await p.locator('#review-queue button').count(),1);
  assert.match(await p.locator('#review-queue').textContent(),/connected.exe · Critical · Reviewed/);
  await p.evaluate(()=>{location.hash='#compare-title'});
  await pair('untimed-good.exe','untimed.exe');
  assert.match(await detail.getByRole('region',{name:'Key differences'}).textContent(),/192\.0\.2\.42:443.*Different observed outcomes/);
  assert.match(await detail.getByRole('region',{name:'Behavior alignment'}).textContent(),/Sequence data unavailable/);
  await p.locator('#source-pool').selectOption('built');
  await p.locator('#reference').selectOption('S0366');
  assert.match(await detail.textContent(),/WannaCry/);
  assert.match(await detail.textContent(),/Profile has no run telemetry/i);
  const response=detail.getByRole('region',{name:'Technique IDs and response'});
  await response.waitFor();
  assert.equal(await response.getByRole('link',{name:'T1543.003 · Windows Service',exact:true}).getAttribute('href'),'https://attack.mitre.org/techniques/T1543/003/');
  assert.match(await response.textContent(),/Public profile:.*Windows service/s);
  assert.match(await response.textContent(),/creating process/);
  assert.match(await response.textContent(),/No web application weakness documented/);
  assert.equal(await response.getByRole('link',{name:/A0[125]:2025/}).count(),0);
  await response.getByText('Document a web application weakness',{exact:true}).click();
  await response.getByRole('combobox',{name:'OWASP category'}).selectOption('A01');
  await response.getByRole('button',{name:'Save OWASP note'}).click();
  assert.match(await response.getByRole('status').textContent(),/Add evidence/);
  await response.getByRole('textbox',{name:'Web application evidence'}).fill('Synthetic QA authorization evidence.');
  await response.getByRole('button',{name:'Save OWASP note'}).click();
  assert.match(await response.getByRole('link',{name:/A01:2025/}).getAttribute('href'),/^https:\/\/top10\.owasp\.org\/2025\/A01/);
  assert.match(await response.textContent(),/Enforce authorization/);
  await p.reload();
  await p.locator('#source-pool').selectOption('built');
  await p.locator('#reference').selectOption('S0366');
  assert.match(await response.textContent(),/No web application weakness documented/);
  await p.locator('#query').selectOption({label:'untimed-good.exe'});
  assert.match(await response.textContent(),/Synthetic QA authorization evidence/);
  if(!await p.locator('#mode').isVisible())await p.locator('#compare-options > summary').click();
  await p.locator('#mode').selectOption('static');
  assert.equal(await response.getByRole('link',{name:'T1543.003 · Windows Service',exact:true}).count(),0);
  await p.locator('#mode').selectOption('all');
  await response.getByText('Document a web application weakness',{exact:true}).click();
  await response.getByRole('combobox',{name:'OWASP category'}).selectOption('');
  await response.getByRole('button',{name:'Save OWASP note'}).click();
  assert.match(await response.textContent(),/No web application weakness documented/);
  await p.getByRole('button',{name:'Open network comparison demo'}).click();
  await p.locator('#rank button').filter({hasText:'Connection blocked'}).click();
  assert.match(await detail.textContent(),/Critical.*Simulated evidence/s);
  assert.match(await net.textContent(),/Confirmed connection/);
  assert.match(await net.textContent(),/Reported failed/);
  assert.match(await response.textContent(),/T1543.003/);
  assert.doesNotMatch(await response.textContent(),/T1071/); // Socket traffic alone cannot establish C2.
  assert.match(await response.textContent(),/No web application weakness documented/);
  assert.equal(await detail.getByRole('heading',{name:'Process branches and timeline'}).isVisible(),true);
  assert.equal(await detail.getByText(/demo-child.exe · PID 102/).count(),2);
  const alignment=detail.getByRole('region',{name:'Behavior alignment'});
  const differences=detail.getByRole('region',{name:'Key differences'});
  const coverage=detail.getByRole('region',{name:'Evidence coverage'});
  assert.match(await differences.textContent(),/Different observed outcomes/);
  await differences.getByRole('button',{name:/calls\[2\]/}).first().click();
  assert.match(await differences.getByRole('dialog').textContent(),/"api": "connect"/);
  await p.keyboard.press('Escape');
  assert.equal(await alignment.getByRole('row').count(),4);
  assert.match(await alignment.getByRole('row').nth(1).textContent(),/CreateProcessW/);
  assert.match(await alignment.getByRole('row').nth(2).textContent(),/WriteFile/);
  assert.match(await alignment.getByRole('row').nth(3).textContent(),/Different outcome/);
  assert.match(await coverage.textContent(),/1 shared \/ 1 comparable unique findings/);
  assert.match(await coverage.textContent(),/3 paired steps/);
  await p.locator('#rank button').filter({hasText:'No network data'}).click();
  assert.match(await differences.textContent(),/Network data unavailable/);
  assert.doesNotMatch(await differences.textContent(),/Different observed outcomes/);
  assert.match(await alignment.textContent(),/Network data unavailable on other side/);
  await p.locator('#rank button').filter({hasText:'Lookup only'}).click();
  assert.match(await alignment.textContent(),/Not observed in other slice/);
  assert.doesNotMatch(await differences.textContent(),/Network data unavailable/);
  if(!await p.locator('#mode').isVisible())await p.locator('#compare-options > summary').click();
  await p.locator('#mode').selectOption('static');
  assert.equal(await alignment.count(),0);
  assert.match(await coverage.textContent(),/excluded by the Static only filter/);
  await p.locator('#mode').selectOption('all');
  // V53: function inspection opens from the Code evidence section of the comparison.
  await detail.getByRole('region',{name:'Code evidence'}).getByRole('button',{name:'Inspect functions'}).click();
  const code=p.locator('#code-evidence'), result=code.locator('#code-compare-result');
  assert.equal(await code.isVisible(),true);
  assert.equal(await p.locator('#inspect-functions').getAttribute('aria-expanded'),'true');
  await code.getByRole('button',{name:'Open code comparison demo'}).click();
  assert.match(await result.textContent(),/4 \/ 5 aligned instruction slots/);
  // V48: the aligned diff is shown in the side-by-side code viewer (tests/code-highlight.cjs covers it in depth).
  const viewer=result.locator('.code-viewer'),lineOf=(side,text)=>viewer.locator('.cv-pane[data-side="'+side+'"] .cv-line').filter({hasText:text});
  assert.match(await lineOf('b','CMP EDX,0x5').getAttribute('title'),/operands differ/);
  assert.equal(await lineOf('a','CMP EDX,0x4').getAttribute('data-row'),await lineOf('b','CMP EDX,0x5').getAttribute('data-row'));
  assert.match(await lineOf('a','ADD EAX,ECX').getAttribute('title'),/^Partial match: Same instruction after normalizing register names/);
  await viewer.getByRole('tab',{name:'Decompiled C'}).click();
  const changed=lineOf('a','i < 4');
  assert.equal(await changed.getAttribute('data-hl'),'partial');
  assert.equal(await changed.getAttribute('data-row'),await lineOf('b','i < 5').getAttribute('data-row'));
  assert.deepEqual(await viewer.locator('mark.code-change').allTextContents(),['4','5']);
  await lineOf('a','total += value').click();
  await code.getByRole('button',{name:'Show mapped assembly for A line 2'}).click();
  assert.match(await code.locator('.code-mapped').textContent(),/0x140001002.*ADD/);
  if(process.env.MT_GHIDRA_TEST_EXE){
   await code.locator('#code-a-file').setInputFiles(process.env.MT_GHIDRA_TEST_EXE);
   await code.locator('#code-b-file').setInputFiles(process.env.MT_GHIDRA_TEST_EXE);
   await p.waitForFunction(()=>!document.getElementById('code-run').disabled);
   assert.match(await code.locator('#code-a-rva').inputValue(),/0x0*1000/i);
   await code.locator('#code-a-rva').fill('2000');
   await code.getByRole('button',{name:'Compare functions'}).click();
   assert.match(await code.locator('#code-compare-status').textContent(),/Sample A: enter a valid RVA/);
   await code.locator('#code-a-rva').fill('1020');
   await code.locator('#code-b-rva').fill('1040');
   await code.getByRole('button',{name:'Compare functions'}).click();
   await p.waitForFunction(()=>!document.getElementById('code-run').disabled, null,{timeout:120000});
   assert.match(await code.locator('#code-compare-status').textContent(),/Comparison complete/);
   assert.match(await result.textContent(),/fixture_mix.*0x140001020.*fixture_category.*0x140001040/s);
   await result.locator('.code-viewer').getByRole('tab',{name:'Decompiled C'}).click();
   await result.locator('.cv-pane[data-side="a"] .cv-line:has(.cv-addr:not(:empty))').first().click();
   const mapped=code.getByRole('button',{name:/Show mapped assembly/});
   assert.ok(await mapped.count()>0);
   await mapped.first().click();
   assert.ok(await code.locator('.code-mapped').count()>0);
  }
  await p.setViewportSize({width:Number(process.env.MT_TEST_WIDTH||390),height:844});
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);
  console.log('PASS: Key differences, sequence alignment, coverage, code diff and address mapping; existing Compare and Triage flows');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
