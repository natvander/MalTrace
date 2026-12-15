// V61 Compare: a Hybrid Analysis overview (.md) and an ANY.RUN report (.html, with an optional ATT&CK matrix list .txt)
// can be chosen or dropped like JSON reports. Fixtures: fixtures/sandbox/ (real reports of the benign TESTCASE program).
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve,join}=require('node:path');
const fs=require('node:fs'),os=require('node:os');
const {chromium}=require('playwright');
const fx=name=>resolve(__dirname,'../fixtures/sandbox',name);
const groundTruth=resolve(__dirname,'../TESTCASE(TEMPORARY)/groundtruth/tc-behavior.groundtruth.json');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21480',base='http://127.0.0.1:'+port;
 const data=fs.mkdtempSync(join(os.tmpdir(),'mt-sbx-'));
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>{localStorage.setItem('maltrace.setup.seen.v1','1');localStorage.setItem('maltrace.compare.view.v1','detailed')});
  await p.goto(base+'/#compare-title');
  const status=p.locator('#status'),detail=p.locator('#detail');
  assert.match(await p.locator('#files').getAttribute('accept'),/\.md.*\.html.*\.txt/,'the picker and drop zone accept the sandbox formats');

  // 1. Hybrid Analysis overview, ANY.RUN report with its matrix list, and the ground truth in one import.
  await p.locator('#files').setInputFiles([fx('hybrid-analysis-tc-behavior.excerpt.md'),fx('anyrun-tc-behavior.report.trimmed.html'),
    fx('anyrun-tc-behavior.attack-matrix.txt'),groundTruth]);
  await p.getByText(/^3 reports processed\./).waitFor();
  assert.doesNotMatch(await status.textContent(),/Original bytes could not be saved|Invalid JSON|Unsupported/);
  const labels=await p.locator('#query option').allTextContents();
  const pick=re=>{const l=labels.find(x=>re.test(x));assert.ok(l,'option '+re+' in '+labels.join(' | '));return l};
  const ha=pick(/Hybrid Analysis \(verdict: Malicious 71\/100\)/),ar=pick(/ANY\.RUN \(verdict: Suspicious activity\)/),gt=pick(/ground truth/);
  await p.locator('#query').selectOption({label:gt});await p.locator('#reference').selectOption({label:ar});
  const text=await detail.textContent();
  assert.match(text,/Registry Run Keys \/ Startup Folder/);
  assert.match(text,/transcribed from the report UI \(anyrun-tc-behavior\.attack-matrix\.txt\)/);
  await p.locator('#reference').selectOption({label:ha});
  assert.match(await detail.textContent(),/Hybrid Analysis Suspicious: Modifies auto-execute functionality/);

  // V61 "ATT&CK techniques only": sandbox-specific signatures stop diluting a cross-sandbox comparison; severity stays.
  await p.locator('#query').selectOption({label:gt});await p.locator('#reference').selectOption({label:ar});
  const sim=()=>p.locator('#detail [data-metric=similarity] strong').first().textContent();
  const sev=()=>p.locator('#detail .severity-note').first().textContent();
  const findingsPanel=()=>detail.getByRole('region',{name:'Static and behavioral findings'}).textContent();
  const before=await sim(),sevBefore=await sev();
  // Shared / only in sample / only in reference: the nine anyrun-… signatures are one-sided.
  assert.match(await findingsPanel(),/Imported behavioral\s*4\s*5\s*10(?!\d)/);
  await p.locator('#compare-options > summary').click();
  await p.locator('#attack-only').check();
  const after=await sim();
  assert.ok(parseFloat(after)>parseFloat(before),'ATT&CK only should raise similarity: '+before+' → '+after);
  assert.match(await findingsPanel(),/Imported behavioral\s*4\s*5\s*1(?!\d)/);
  assert.equal(await sev(),sevBefore,'the filter never changes severity');
  await p.locator('#attack-only').uncheck();
  assert.equal(await sim(),before);
  // Processes and DNS from the sandbox reports are compared and counted as evidence types.
  await p.locator('#query').selectOption({label:ha});await p.locator('#reference').selectOption({label:ar});
  assert.match(await detail.locator('.compare-metrics').first().textContent(),/Evidence coverage\s*4 of 5 types/);
  assert.match(await detail.getByRole('region',{name:'Process graph comparison'}).textContent(),/2 process names appear in both reports/);

  // 2. Dropped on Compare: an ANY.RUN report alone imports without techniques and says why; other files are refused clearly.
  const drop=async files=>{
    const dt=await p.evaluateHandle(list=>{const d=new DataTransfer();for(const [name,text,type] of list)d.items.add(new File([text],name,{type}));return d},files);
    await p.locator('#compare-workspace .compare-controls').dispatchEvent('drop',{dataTransfer:dt});
  };
  const html=fs.readFileSync(fx('anyrun-tc-behavior.report.trimmed.html'),'utf8');
  await drop([['second-run.html',html.split('tc-behavior-x64.exe').join('tc-behavior-copy.exe'),'text/html'],
    ['notes.md','# My notes\nNothing to import here.','text/markdown']]);
  await p.getByText(/^1 reports processed\./).waitFor();
  const msg=await status.textContent();
  assert.match(msg,/second-run\.html: ANY\.RUN reports contain no ATT&CK IDs/);
  assert.match(msg,/notes\.md: Not a supported report/);
  await drop([['matrix-only.txt','T1012 Query Registry','text/plain']]);
  await p.getByText(/matrix-only\.txt: An ATT&CK matrix list is used only together with one ANY\.RUN report/).waitFor();
  assert.doesNotMatch(await status.textContent(),/reports processed/);
  // A JSON report saved with another extension still imports; a Markdown file that starts with "[" is not taken for JSON.
  const v1=JSON.stringify([{schema:'maltrace/v1',name:'Renamed JSON',findings:[{id:'attack-t1012',label:'Query Registry',source:'dynamic',evidence:'e'}]}]);
  await drop([['renamed-report.txt',v1,'text/plain'],['links.md','[MalTrace](https://example.invalid)\nNot a report.','text/markdown']]);
  await p.getByText(/^1 reports processed\./).waitFor();
  assert.match(await status.textContent(),/links\.md: Not a supported report/);
  assert.ok((await p.locator('#query option').allTextContents()).some(x=>/Renamed JSON/.test(x)));
  const copy=(await p.locator('#query option').allTextContents()).find(x=>/tc-behavior-copy\.exe · ANY\.RUN/.test(x));
  assert.ok(copy,'the dropped ANY.RUN report is in the library');
  await p.locator('#query').selectOption({label:copy});
  assert.doesNotMatch(await detail.textContent(),/ANY\.RUN ATT&CK matrix/,'no technique without the matrix list');

  // 3. The library survives a reload (originals are kept like any imported file).
  await p.reload();await p.locator('#query option').first().waitFor({state:'attached'});
  assert.ok((await p.locator('#query option').allTextContents()).some(x=>/Hybrid Analysis \(verdict/.test(x)));
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: Hybrid Analysis and ANY.RUN reports import and drop into Compare ('+width+'px).');
 }finally{await browser?.close();server.kill();fs.rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
