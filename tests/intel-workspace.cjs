// V44 threat intelligence workspace: IOC extraction, dedup, defanging, search/filter/export, feed import
// (MalTrace feed and STIX 2.1), confirmed vs documented correlation, ATT&CK explorer side-by-side,
// vulnerability intelligence, offline SHA-256 lookup, Encyclopedia integration, no network contact.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync}=require('node:fs');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21230',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await (await browser.newContext({viewport:{width,height:900},acceptDownloads:true})).newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const sha='a'.repeat(64);
  const F=(source,id,label,evidence)=>({id,source,label,evidence,evidenceState:'observed'});
  const rec=(kind,target,port)=>({kind,protocol:kind==='dns'?'DNS':'TCP',target,port,path:'network.'+kind+'[0]',actor:'',time:'2026-12-01 10:00:00',value:''});
  const r1={schema:'maltrace/v1',name:'Intel A',sha256:sha,findings:[F('dynamic','attack-t1486','Data Encrypted for Impact','Synthetic A encryption'),F('dynamic','attack-t1083','File and Directory Discovery','Synthetic A enumeration')],
   telemetry:{networkAvailable:true,records:[rec('dns','Shared.Example','53'),rec('packet','192.0.2.10','443')],processes:[],timeline:[{time:'2026-12-01 10:00:01',api:'RegSetValueExW',actor:'a.exe',path:'HKCU\\Software\\Synthetic\\Run'}]},
   vulnerabilities:[{id:'CVE-2017-0144',ratings:{'3.1':{score:8.1,source:'Synthetic test rating',vector:'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'}}}]};
  const r2={schema:'maltrace/v1',name:'Intel B',findings:[F('dynamic','attack-t1486','Data Encrypted for Impact','Synthetic B encryption'),F('dynamic','attack-t1112','Modify Registry','Synthetic B registry')],
   telemetry:{networkAvailable:true,records:[rec('dns','shared.example','53')],processes:[],timeline:[]}};
  const feed={schema:'maltrace/intel-feed-v1',name:'Synthetic test feed',publisher:'MalTrace tests',published:'2026-12-01',
   indicators:[{type:'Domain',value:'shared.example',family:'Agent Tesla',confidence:'medium',references:['https://example.org/advisory']},
     {type:'SHA-256',value:sha,reputation:'Listed as malicious in this synthetic feed',family:'Agent Tesla'},{type:'IP address',value:'999.1.1.1'}],
   families:[{name:'Agent Tesla',attackId:'S0331'}],
   vulnerabilities:[{id:'CVE-2017-0144',ratings:{'4.0':{score:9.3,source:'Synthetic feed rating',vector:'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'}},advisories:['https://example.org/vendor-advisory'],mitigations:['Apply the vendor update.']}]};
  const stix={type:'bundle',id:'bundle--1',objects:[{type:'indicator',id:'indicator--1',created:'2026-11-30T00:00:00Z',pattern:"[url:value = 'http://bad.example/x']",confidence:80},
   {type:'malware',id:'malware--1',name:'Synthetic Family'},{type:'relationship',relationship_type:'indicates',source_ref:'indicator--1',target_ref:'malware--1'}]};
  const file=(name,o)=>({name,mimeType:'application/json',buffer:Buffer.from(typeof o==='string'?o:JSON.stringify(o))});
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([file('a.json',r1),file('b.json',r2)]);
  await p.locator('#query').getByRole('option',{name:/Intel B/}).waitFor({state:'attached'});
  await p.goto(base+'/#intel-workspace');
  await p.getByRole('heading',{name:'Threat intelligence workspace',level:1}).waitFor();
  assert.equal(await p.locator('body').getAttribute('data-room'),'intel');
  // Feeds: valid MalTrace feed, STIX bundle, malformed feed.
  await p.getByRole('tab',{name:'Sources and lookup'}).click();
  const feedInput=p.getByLabel('Import intelligence feed');
  await feedInput.setInputFiles(file('feed.json',feed));
  await p.getByText('Imported Synthetic test feed: 2 indicators, 1 families, 1 CVE records; 1 invalid entries skipped.').waitFor();
  await p.getByLabel('Import intelligence feed').setInputFiles(file('stix.json',stix));
  await p.getByText(/Imported stix\.json: 1 indicators/).waitFor();
  await p.getByLabel('Import intelligence feed').setInputFiles(file('bad.json','{"schema":"other"}'));
  await p.getByText(/Feed not imported: Use a MalTrace intelligence feed/).waitFor();
  // Offline SHA-256 lookup.
  await p.getByRole('searchbox',{name:'SHA-256 to look up'}).fill(sha);await p.getByRole('button',{name:'Look up'}).click();
  await p.getByText('Synthetic test feed: Listed as malicious in this synthetic feed · family Agent Tesla').waitFor();
  assert.match(await p.locator('#intel-root').textContent(),/Related investigation reports.*Intel A/s);
  await p.getByRole('searchbox',{name:'SHA-256 to look up'}).fill('xyz');await p.getByRole('button',{name:'Look up'}).click();
  await p.getByText('Enter a 64-character hexadecimal SHA-256.').waitFor();
  // Indicators: dedup (case), defanged, filters, export.
  await p.getByRole('tab',{name:'Indicators'}).click();
  const table=p.locator('table.iv-table');
  const sharedRow=table.locator('tr').filter({hasText:'shared[.]example'});
  assert.equal(await sharedRow.count(),1,'case variants deduplicated');
  assert.match(await sharedRow.textContent(),/Intel A.*Intel B.*Synthetic test feed · Agent Tesla · confidence medium/s);
  assert.equal(await table.getByText('hxxp://bad[.]example/x').count(),1);
  assert.equal(await table.getByText('hkcu\\software\\synthetic\\run').count(),1);
  assert.equal(await table.locator('a[href^="http://bad"],a[href^="http://shared"]').count(),0,'indicators are never links');
  await p.getByRole('combobox',{name:'Indicator origin'}).selectOption('both');
  // Built-in simulated samples (Sample A-C, Benign control) also carry inert indicators; count only this test's rows.
  const rowsAre=n=>p.waitForFunction(n=>[...document.querySelectorAll('table.iv-table tr')].filter(tr=>!/Sample [ABC]|Benign control/.test(tr.textContent)).length===n,n);
  await rowsAre(1+2);
  await p.getByRole('combobox',{name:'Indicator origin'}).selectOption('');
  await p.getByRole('combobox',{name:'Indicator type'}).selectOption('IP address');
  await rowsAre(1+1);
  await p.getByRole('combobox',{name:'Indicator type'}).selectOption('');
  const [csv]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export CSV'}).click()]);
  const lines=readFileSync(await csv.path(),'utf8').trim().split(/\r\n/);
  assert.equal(lines[0],'type,value,report_count,reports,feeds,families');assert.ok(lines.some(l=>l.startsWith('Domain,shared.example,2,')));
  const [js]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export JSON'}).click()]);
  assert.equal(JSON.parse(readFileSync(await js.path(),'utf8')).schema,'maltrace/indicators-v1');
  // Correlations.
  await p.getByRole('tab',{name:'Correlations'}).click();
  const conf=p.locator('section.flat-section').filter({hasText:'Confirmed matches across reports'});
  assert.match(await conf.locator('.section-title').textContent(),/\(1\)/);
  assert.match(await conf.textContent(),/shared\[\.\]example.*recorded in 2 reports.*Intel A.*network\.dns\[0\].*Intel B/s);
  const docu=p.locator('section.flat-section').filter({hasText:'Documented associations with imported feeds'});
  assert.match(await docu.textContent(),/Synthetic test feed lists it for Agent Tesla \(published 2026-12-01\)\..*Encyclopedia: Agent Tesla/s);
  // ATT&CK explorer side by side.
  await p.getByRole('tab',{name:'ATT&CK explorer'}).click();
  const opt=async(name,label)=>p.getByRole('combobox',{name}).selectOption({label:(await p.getByRole('combobox',{name}).locator('option').filter({hasText:label}).textContent()).trim()});
  await opt('Report A','Intel A');await opt('Report B','Intel B');
  await p.getByText(/1 shared · 1 only in A · 1 only in B/).waitFor();
  const cell=p.getByRole('button',{name:/T1486 Data Encrypted for Impact · A\+B/});
  assert.equal(await p.locator('.iv-col').filter({has:cell}).locator('h4').textContent(),'Impact');
  assert.equal(await p.getByRole('button',{name:/T1112 Modify Registry · B/}).count(),await p.locator('.iv-col').filter({hasText:'T1112'}).count(),'one cell per tactic column');
  assert.equal(await p.locator('.iv-col h4',{hasText:'Tactic not in bundled profiles'}).count(),0);
  assert.equal(await p.getByText(/Feed not imported/).count(),0,'stale message cleared');
  await cell.click();
  const det=p.locator('.iv-detail');
  assert.match(await det.textContent(),/Detection guidance\s*Correlate sudden file changes/);
  assert.match(await det.textContent(),/Intel A: .*Synthetic A encryption.*Intel B: .*Synthetic B encryption/s);
  assert.equal(await det.getByRole('link',{name:'MITRE ATT&CK T1486'}).getAttribute('href'),'https://attack.mitre.org/techniques/T1486/');
  await p.getByRole('button',{name:/T1083 File and Directory Discovery · A/}).click();
  assert.match(await det.textContent(),/Intel B: Evidence unavailable: not recorded in this report\./);
  // Vulnerabilities.
  await p.getByRole('tab',{name:'Vulnerabilities'}).click();
  const v=p.locator('.inspector-card').filter({hasText:'CVE-2017-0144'});
  assert.match(await v.textContent(),/CVSS 3\.18\.1 · CVSS:3\.1\/AV:N.*Synthetic test rating.*CVSS 4\.09\.3 · CVSS:4\.0\/AV:N.*Synthetic feed rating/s);
  assert.match(await v.textContent(),/https:\/\/example\.org\/vendor-advisory.*Apply the vendor update\./s);
  assert.match(await p.locator('#intel-root').textContent(),/separate from malware severity and from similarity/);
  // Encyclopedia integration.
  await p.goto(base+'/#encyclopedia');await p.locator('#encyclopedia-search').fill('Agent Tesla');
  await p.locator('#encyclopedia-cards').getByRole('link').first().click();
  const art=p.locator('#encyclopedia-article');
  await art.getByText(/2 indicators in 1 feed\(s\)\./).waitFor();
  await art.getByRole('link',{name:'Open ATT&CK explorer'}).waitFor();
  await art.getByRole('link',{name:'Show in intelligence workspace'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='intel');
  await p.locator('table.iv-table').getByText('shared[.]example').waitFor();
  // Feed removal.
  await p.getByRole('tab',{name:'Sources and lookup'}).click();
  await p.locator('.inspector-card').filter({hasText:'stix.json'}).getByRole('button',{name:'Remove feed'}).click();
  await p.getByText('Removed stix.json.').waitFor();
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V44 threat intelligence: feeds (MalTrace, STIX, malformed), offline lookup, IOC dedup/defang/filter/export, confirmed vs documented correlation, ATT&CK explorer comparison, vulnerability intelligence, Encyclopedia integration ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
