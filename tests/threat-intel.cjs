// V40 threat intelligence: only bundled or supplied data, manual lookup links, no automatic requests,
// family references labelled as technique overlap, CVSS kept separate, observed indicators exported.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFile}=require('node:fs/promises');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21070',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900},acceptDownloads:true});p.setDefaultTimeout(6000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  // V54: there is no separate threat intelligence panel; each block sits in the investigation section it belongs to.
  await p.goto(base+'/#analysis');
  const root=p.locator('#sandbox-root');
  await root.getByText('No session open').waitFor();
  assert.equal(await p.locator('#threat-intel').count(),0,'no duplicate intelligence panel');
  await p.getByRole('button',{name:'Open complex demo'}).click();
  // File overview: reputation lookups only, no verdict.
  const overview=root.getByRole('region',{name:'Session overview'});
  await overview.getByText(/No reputation service is configured/).waitFor();
  assert.match(await overview.textContent(),/A hash lookup needs a SHA-256/);
  const tab=name=>root.getByRole('tab',{name}).click();
  const panel=root.getByRole('tabpanel');
  // Findings: ATT&CK techniques.
  await tab(/^Findings/);
  await panel.getByRole('link',{name:/T1543\.003 · Windows Service/}).waitFor();
  // Compare: related reports and malware family references (technique overlap only).
  await tab(/^Compare$/);
  assert.match(await panel.textContent(),/Malware family references.*technique overlap, not attribution/s);
  assert.match(await panel.locator('a[href^="#encyclopedia/"]').first().getAttribute('href'),/^#encyclopedia\/[a-z0-9-]+$/);
  // Network and indicators: observed indicators, defanged on screen, exact in the CSV export.
  await tab(/^Network and indicators/);
  assert.match(await panel.textContent(),/Published indicators: none are bundled/);
  assert.match(await panel.textContent(),/Domain\s*node-01\[\.\]aurora\[\.\]invalid/);
  const dl=p.waitForEvent('download');await panel.getByRole('button',{name:'Export observed indicators (CSV)'}).click();
  const csv=await readFile(await (await dl).path(),'utf8');
  assert.match(csv,/^type,value,source,provenance\r\n/);assert.match(csv,/observed in report/);assert.match(csv,/node-01\.aurora\.invalid/);
  // Investigation summary: defensive recommendations and sources.
  await tab(/^Investigation summary/);
  assert.match(await panel.textContent(),/Defensive recommendations.*T1543\.003 · Windows Service.*Investigate:/s);
  assert.match(await panel.textContent(),/Sources and dates/);

  // Report with a SHA-256 and CVSS records, opened from Investigations.
  const hash='c'.repeat(64);
  const report={schema:'maltrace/v1',schemaVersion:2,name:'cvss-fixture.exe',sha256:hash,
    findings:[{id:'attack-t1486',label:'Data Encrypted for Impact',source:'dynamic',evidence:'Synthetic evidence'}],
    vulnerabilities:[{id:'CVE-2099-0001',ratings:{'3.1':{score:9.8,source:'Fictional source'},'4.0':{score:9.3,source:'Fictional source'}}}]};
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles({name:'cvss.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
  await p.getByText('1 reports processed.',{exact:true}).waitFor();
  await p.getByRole('link',{name:'Investigations',exact:true}).click();
  await p.locator('#history-list li').filter({hasText:'cvss-fixture.exe'}).getByRole('link',{name:'Findings and intelligence'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='standard');
  assert.equal(await root.getByRole('tab',{name:/^Findings/}).getAttribute('aria-selected'),'true');
  const lookup=overview.getByRole('link',{name:'Look up on VirusTotal'});
  assert.equal(await lookup.getAttribute('href'),'https://www.virustotal.com/gui/file/'+hash);
  assert.equal(await lookup.getAttribute('target'),'_blank');assert.match(await lookup.getAttribute('rel'),/noreferrer/);
  await tab(/^Vulnerabilities · 1/);
  assert.match(await panel.textContent(),/CVE-2099-0001\s*9\.8\s*9\.3\s*Fictional source/);
  assert.match(await panel.textContent(),/kept separate from malware severity/);
  assert.deepEqual(external,[],'intelligence must not contact external services');
  assert.deepEqual(errors,[]);
  console.log('PASS: threat intelligence placed in File overview, Findings, Compare, Network and indicators, Vulnerabilities and Investigation summary; bundled and supplied data only, manual lookups, defanged indicators ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
