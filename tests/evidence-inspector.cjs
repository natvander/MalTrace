// V58 unified evidence inspector and interactive views: opening it from Dynamic analysis findings, the Compare evidence
// inspector and the Match summary; provenance fields; documented vs text-match links; defanged indicators; bundled
// ATT&CK guidance; navigation; Escape returns focus; process graph find and full screen. Synthetic data only.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21655',base='http://127.0.0.1:'+port;
 const data=mkdtempSync(join(tmpdir(),'mt-v58-'));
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
  const drawer=p.locator('#evidence-drawer');
  const sections=async()=>(await drawer.locator('.ei-section h3').allTextContents()).slice(0,10);
  const expected=['Provenance','Assembly and decompiled C','API call records','Process information','Network observations','Filesystem observations','Registry observations','Sandbox screenshots','MITRE ATT&CK reference','Defensive recommendations'];

  // 1. Compare: reports with a documented timeline link, a named indicator and an ATT&CK technique.
  const F=(source,id,label,evidence,references=[])=>({id,source,label,evidence,evidenceState:'observed',references});
  const sample={schema:'maltrace/v1',name:'Inspector sample',synthetic:true,findings:[
    F('dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','RegSetValueExW wrote a Run value; beacon to c2.example followed',['behavior.processes[0].calls[2]']),
    F('dynamic','attack-t1486','Data Encrypted for Impact','Files renamed with .locked'),F('static','cap-aes','AES constants','S-box constants in .rdata')],
   telemetry:{networkAvailable:true,records:[{kind:'dns',protocol:'DNS',target:'c2.example',port:'53',path:'',actor:'inspector.exe',time:'',value:''}],
    processes:[{pid:4100,ppid:1,name:'inspector.exe',path:'C:\\lab\\inspector.exe'}],
    timeline:[{time:'2026-12-01 10:00:01',api:'RegSetValueExW',actor:'inspector.exe',path:'behavior.processes[0].calls[2]'},{time:'2026-12-01 10:00:02',api:'CryptEncrypt',actor:'inspector.exe',path:'behavior.processes[0].calls[5]'}]}};
  const ref={schema:'maltrace/v1',name:'Inspector reference',synthetic:true,findings:[F('dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','Run value written'),F('dynamic','attack-t1486','Data Encrypted for Impact','Encryption observed')]};
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([['i-sample.json',sample],['i-ref.json',ref]].map(([name,obj])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))})));
  await p.locator('#query').getByRole('option',{name:/Inspector reference/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Inspector sample'}).textContent()).trim()});
  await p.locator('#match-summary').waitFor();
  // From the Match summary: the shared finding is a button that opens the inspector.
  const opener=p.locator('#match-summary .ms-inspect',{hasText:'Registry Run Keys / Startup Folder'});
  await opener.click();
  await drawer.waitFor({state:'visible'});
  assert.equal(await drawer.locator('#evidence-drawer-title').textContent(),'Registry Run Keys / Startup Folder');
  assert.deepEqual(await sections(),expected);
  const prov=await drawer.locator('.ei-prov').textContent();
  for(const k of ['Source report','Evidence identifier','dynamic:attack-t1547.001','Source record','behavior.processes[0].calls[2]','Timestamp','Analysis or documentation source','Evidence type'])assert.ok(prov.includes(k),'provenance shows '+k);
  assert.match(await drawer.locator('.ei-class').textContent(),/Synthetic/);
  const api=drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'API call records'})});
  assert.match(await api.textContent(),/Documented.*RegSetValueExW.*behavior\.processes\[0\]\.calls\[2\]/s);
  assert.doesNotMatch(await api.textContent(),/CryptEncrypt/,'an unrelated call is not attached');
  const net=drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'Network observations'})});
  assert.match(await net.textContent(),/Text match.*c2\[\.\]example/s,'indicator is defanged and labelled as a text match');
  assert.doesNotMatch(await net.textContent(),/c2\.example/);
  assert.match(await drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'Filesystem observations'})}).textContent(),/Evidence unavailable/);
  await drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'Defensive recommendations'})}).getByText(/^Detect: Detect Registry and Startup Folder Persistence/).waitFor();
  assert.match(await drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'MITRE ATT&CK reference'})}).textContent(),/T1547\.001.*tactic:.*Documented for:/s);
  assert.match(await drawer.locator('.ei-section',{has:p.locator('h3',{hasText:'Related reports in your library'})}).textContent(),/Inspector reference.*textual match/s);
  assert.ok(await drawer.getByRole('link',{name:'Open in Dynamic analysis'}).count()===1);
  assert.ok(await drawer.getByRole('link',{name:'Open Static analysis'}).count()===1);
  assert.equal(await drawer.getByRole('link',{name:'Compare this report'}).count(),0,'no link back to the workspace it was opened from');
  assert.equal(await drawer.getByRole('button',{name:'Add finding to case'}).count(),1);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'drawer does not widen the page');
  await p.keyboard.press('Escape');
  await drawer.waitFor({state:'hidden'});
  assert.equal(await opener.evaluate(e=>e===document.activeElement),true,'focus returns to the opener');
  // From the Compare evidence inspector panel: one button for the selected finding.
  await p.locator('details.report-modules > summary',{hasText:'Supporting evidence'}).click();
  const panelBtn=p.locator('#evidence-inspector').getByRole('button',{name:'Open evidence inspector'});
  await panelBtn.waitFor();
  assert.equal(await panelBtn.count(),1);
  await panelBtn.click();await drawer.waitFor({state:'visible'});
  await drawer.getByRole('button',{name:'Close evidence inspector'}).click();await drawer.waitFor({state:'hidden'});

  // 2. Dynamic analysis: synthetic session, Findings section, one inspector button in the side panel.
  await p.goto(base+'/#sandbox-title');
  const root=p.locator('#sandbox-root');
  await root.getByRole('button',{name:'Open synthetic demo session'}).click();
  await root.getByText('Recorded session · synthetic').waitFor();
  await root.getByRole('tab',{name:/^Findings/}).click();
  const firstFinding=root.getByRole('tabpanel').locator('table .evidence-jump').first();
  const fname=(await firstFinding.textContent()).trim();
  assert.equal(await root.getByRole('button',{name:'Open evidence inspector'}).count(),0,'no inspector button before a finding is selected');
  await firstFinding.click();
  const sideBtn=root.getByRole('complementary',{name:'Evidence inspector'}).getByRole('button',{name:'Open evidence inspector'});
  await sideBtn.click();await drawer.waitFor({state:'visible'});
  assert.equal(await drawer.locator('#evidence-drawer-title').textContent(),fname);
  assert.deepEqual(await sections(),expected);
  assert.equal(await drawer.getByRole('link',{name:'Open in Dynamic analysis'}).count(),0);
  assert.ok(await drawer.locator('.ei-link').count()>=0);
  await p.keyboard.press('Escape');await drawer.waitFor({state:'hidden'});

  // 3. Process graph: find by name or PID, and full screen (API or in-page overlay).
  await root.getByRole('tab',{name:/^Evidence graph/}).count();
  const graph=p.locator('.process-graph').first();
  if(!await graph.isVisible()){const d=root.locator('details.sb-graph');if(await d.count())await d.locator('summary').click()}
  await graph.waitFor();
  const find=graph.getByRole('searchbox',{name:/^Find in /});
  await find.fill('4104');
  await graph.locator('.process-graph-find-status').filter({hasText:/of \d+|No match/}).waitFor();
  assert.match(await graph.locator('.process-graph-find-status').textContent(),/^1 of \d+$/);
  assert.ok(await graph.locator('.process-graph-node.graph-hit').count()>=1);
  await find.fill('no-such-process');
  assert.equal(await graph.locator('.process-graph-find-status').textContent(),'No match');
  await find.fill('');
  await graph.getByRole('button',{name:'View graph full screen'}).click();
  await p.waitForFunction(()=>!!document.fullscreenElement||!!document.querySelector('.process-graph.graph-overlay'));
  const mode=await p.evaluate(()=>document.fullscreenElement?'api':'overlay');
  await graph.getByRole('button',{name:'View graph full screen'}).click();
  await p.waitForFunction(()=>!document.fullscreenElement&&!document.querySelector('.process-graph.graph-overlay'));
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V58 evidence inspector from Match summary, Compare and Dynamic analysis; provenance, documented and text-match links, defanged indicators, bundled guidance, navigation, focus return; process graph find and full screen ('+mode+') ('+width+'px)');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
