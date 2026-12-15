// V54 Analysis workflow: five-item navigation, one Analysis page with Dynamic and Static tabs, the Dynamic investigation
// workspace (session overview, recorded vs live label, resizable panels, sections), the API call timeline table (search,
// sort, filters, sticky header, category colors, bookmarks with provenance), threat intelligence placed in its sections,
// Static analysis of a benign PE fixture, and the Investigations page. Benign fixtures, the benign recording and
// synthetic reports only; nothing is executed and no external request is allowed.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm,readFile}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const data=await mkdtemp(join(tmpdir(),'mt54-test-'));
 const port=process.env.MT_TEST_PORT||'21430',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_DATA_DIR:data},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Server startup failed')})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280),wide=width>1100;
  const p=await (await browser.newContext({viewport:{width,height:900},acceptDownloads:true,reducedMotion:'reduce'})).newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(url.startsWith(base+'/'))return r.continue();external.push(url);return r.abort()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const room=()=>p.evaluate(()=>document.body.dataset.room);
  const nav=name=>p.locator('.main-nav').getByRole('link',{name,exact:true});
  const noOverflow=async label=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,label+' must not widen the page');

  // 1. Navigation: five primary sections, Compare is the default page, old routes still arrive in the right place.
  await p.goto(base+'/');
  await p.getByRole('heading',{name:'Compare Findings',exact:true}).waitFor();
  assert.equal(await room(),'compare');
  assert.deepEqual((await p.locator('.main-nav a').allTextContents()).map(t=>t.trim()),['Compare','Analysis','Encyclopedia','Investigations']);
  assert.equal(await p.locator('.header-tools').getByRole('button',{name:'Settings',exact:true}).count(),1,'Settings is the gear icon');
  assert.equal(await nav('Compare').getAttribute('aria-current'),'page');
  for(const [hash,expected,current] of [['#sandbox-title','standard','Analysis'],['#run-title','standard','Analysis'],['#expert-title','expert','Analysis'],
    ['#history-title','history','Investigations'],['#intel-workspace','intel','Investigations'],['#dynamic','standard','Analysis'],['#static','expert','Analysis']]){
    await p.goto(base+'/'+hash);await p.waitForFunction(r=>document.body.dataset.room===r,expected);
    assert.equal(await nav(current).getAttribute('aria-current'),'page',hash);
  }
  // One Analysis page with Dynamic and Static tabs.
  await nav('Analysis').click();
  const tabs=p.getByRole('group',{name:'Analysis type'});
  await tabs.getByRole('link',{name:'Static',exact:true}).click();
  await p.getByRole('heading',{name:'Static Analysis',level:1}).waitFor();
  assert.equal(await tabs.getByRole('link',{name:'Static',exact:true}).getAttribute('aria-current'),'true');
  await tabs.getByRole('link',{name:'Dynamic',exact:true}).click();
  await p.getByRole('heading',{name:'Dynamic Analysis',level:1}).waitFor();
  assert.equal(await room(),'standard');
  assert.equal(await p.locator('#threat-intel').count(),0,'no separate threat intelligence panel');
  const root=p.locator('#sandbox-root');
  await root.getByText('No session open').waitFor();

  // 2. Recorded session: the benign recording imported as CAPE-compatible JSON.
  const recording=await readFile(resolve(__dirname,'../fixtures/recordings/benign-session.json'));
  await p.locator('#sandbox-import-file').setInputFiles({name:'benign-session.json',mimeType:'application/json',buffer:recording});
  const overview=root.getByRole('region',{name:'Session overview'});
  await overview.locator('.da-kind',{hasText:'Recorded session'}).waitFor();
  assert.match(await overview.textContent(),/benign fixture run.*not a CAPE run and not malware/s);
  assert.equal(await root.locator('.sb-stage .da-kind').textContent(),'Recorded');
  assert.equal(await root.locator('.da-kind[data-kind=live]').count(),0);
  // File overview with reputation links, never a verdict.
  assert.match(await overview.getByLabel('File overview').textContent(),/File overview.*fixture-gui-x64\.exe.*0f41fa93/s);
  const vt=overview.getByRole('link',{name:'Look up on VirusTotal'});
  assert.equal(await vt.getAttribute('href'),'https://www.virustotal.com/gui/file/0f41fa9380098dd267455bf759a3302098fbb9fcdec0dfc858ec38d2aebd20bb');
  assert.equal(await vt.getAttribute('target'),'_blank');
  // Workspace sections.
  const sections=(await root.locator('.sb-tab').allTextContents()).map(t=>t.replace(/ · \d+$/,''));
  assert.deepEqual(sections,['API timeline','Replay','Evidence graph','Network and indicators','Files and registry','Findings','Vulnerabilities','Compare','Investigation summary','Screenshots']);
  for(const name of ['Process tree','Evidence inspector'])await root.getByRole('complementary',{name}).waitFor();
  await root.getByRole('region',{name:'Session display'}).waitFor();

  // 3. API call timeline table.
  const tl=root.getByRole('region',{name:'API call timeline',exact:true});
  const table=tl.locator('table.da-table');
  assert.deepEqual((await table.locator('thead th .da-sort').evaluateAll(b=>b.map(x=>x.firstChild.textContent))),['Timestamp','Process','PID','API call','Category','Result']);
  assert.equal(await table.locator('thead th').first().evaluate(e=>getComputedStyle(e).position),'sticky');
  const count=async()=>(await tl.locator('.da-count').textContent());
  assert.match(await count(),/^Showing 11 of 11 events · sorted by timestamp ascending\.$/);
  const rows=table.locator('tbody tr');
  const apis=async()=>rows.locator('.da-api-name').allTextContents();
  const firstTimes=await rows.locator('.da-time').allTextContents();
  assert.deepEqual(firstTimes,[...firstTimes].sort(),'rows start in timestamp order');
  // Sorting by API call, then descending.
  await table.getByRole('button',{name:'API call',exact:true}).click();
  assert.equal(await table.locator('th.da-col-api').getAttribute('aria-sort'),'ascending');
  const asc=await apis();assert.deepEqual(asc,[...asc].sort((a,b)=>a.toLowerCase()<b.toLowerCase()?-1:a.toLowerCase()>b.toLowerCase()?1:0));
  await table.getByRole('button',{name:'API call',exact:true}).click();
  assert.equal(await table.locator('th.da-col-api').getAttribute('aria-sort'),'descending');
  assert.deepEqual(await apis(),[...asc].reverse());
  await table.getByRole('button',{name:'Timestamp',exact:true}).click();
  // Search, category and result filters.
  await tl.getByRole('searchbox',{name:'Search timeline'}).fill('CopyFile');
  await p.waitForFunction(()=>/^Showing 1 of 11 events/.test(document.querySelector('.da-count').textContent));
  await tl.getByRole('searchbox',{name:'Search timeline'}).fill('');
  await p.waitForFunction(()=>/^Showing 11 of 11/.test(document.querySelector('.da-count').textContent));
  const cats=await tl.getByRole('combobox',{name:'Category'}).locator('option').allTextContents();
  assert.ok(cats.some(c=>/^File system · \d+$/.test(c)),'semantic groups with counts: '+cats);
  await tl.getByRole('combobox',{name:'Category'}).selectOption({label:cats.find(c=>c.startsWith('File system'))});
  assert.ok((await rows.evaluateAll(r=>r.map(x=>x.dataset.cat))).every(c=>c==='file'));
  assert.match(await count(),/^Showing \d+ of 11 events/);
  await tl.getByRole('combobox',{name:'Category'}).selectOption('');
  await tl.getByRole('combobox',{name:'Result'}).selectOption('success');
  assert.ok((await rows.locator('.da-res').allTextContents()).every(t=>t==='Succeeded'));
  await tl.getByRole('combobox',{name:'Result'}).selectOption('');
  // Semantic category highlighting keeps the reported category text.
  const tag=rows.first().locator('.da-cat');
  assert.equal(await tag.getAttribute('data-cat'),'file');assert.equal(await tag.textContent(),'filesystem');
  assert.notEqual(await tag.evaluate(e=>getComputedStyle(e).borderLeftColor),await rows.filter({has:p.locator('.da-cat[data-cat=process]')}).first().locator('.da-cat').evaluate(e=>getComputedStyle(e).borderLeftColor).catch(()=>'none'));
  // Selecting a row shows its source in the inspector.
  await rows.first().locator('.da-api-name').click();
  assert.match(await root.getByRole('complementary',{name:'Evidence inspector'}).textContent(),/Source field\s*behavior\.processes\[\d\]\.calls\[\d+\]/);
  // Compact bookmark icons, no repeated text buttons.
  assert.equal(await tl.getByRole('button',{name:'Add timeline to case'}).count(),0,'no repeated text buttons in the table');
  assert.equal(await rows.locator('.da-bookmark').count(),11);
  assert.equal((await rows.first().locator('.da-bookmark').textContent()).trim(),'');
  // Bookmarks need a case: create one, then bookmark one event and two selected events.
  await p.getByRole('button',{name:'Cases'}).click();
  const dialog=p.getByRole('dialog',{name:'Investigations'});
  await dialog.getByLabel('New case name').fill('Benign recording review');
  await dialog.getByRole('button',{name:'Create case'}).click();
  await dialog.getByRole('button',{name:'Close investigations'}).click();
  const tlRows=root.getByRole('region',{name:'API call timeline',exact:true}).locator('table.da-table tbody tr');
  await tlRows.nth(0).getByRole('button',{name:/^Bookmark .* to case$/}).click();
  const evidence=()=>p.evaluate(()=>invState().cases.find(c=>c.name==='Benign recording review').evidence.map(e=>({kind:e.kind,title:e.title,reference:e.reference,locator:e.locator,source:e.source,classification:e.classification,route:e.route,report:e.report,detail:e.detail})));
  let ev=await evidence();
  assert.equal(ev.length,1);assert.equal(ev[0].kind,'Timeline');assert.equal(ev[0].route,'#sandbox-title');
  assert.match(ev[0].reference,/^behavior\.processes\[\d\]\.calls\[\d+\]$/);assert.equal(ev[0].locator,ev[0].reference);
  assert.match(ev[0].source,/fixture-gui-x64\.exe|benign-session/);assert.ok(ev[0].report,'linked to its report');
  assert.match(ev[0].detail,/2026-12-13 19:25:3\d.*PID \d+.*filesystem.*Succeeded/);
  const sel=root.getByRole('region',{name:'API call timeline',exact:true});
  assert.equal(await sel.getByRole('button',{name:/^Bookmark selected/}).isDisabled(),true);
  await tlRows.nth(1).getByRole('checkbox').check();await tlRows.nth(2).getByRole('checkbox').check();
  assert.equal((await sel.getByRole('button',{name:/^Bookmark selected/}).textContent()).trim(),'Bookmark selected (2)');
  await sel.getByRole('button',{name:/^Bookmark selected/}).click();
  ev=await evidence();assert.equal(ev.length,3);
  assert.equal(new Set(ev.map(e=>e.reference)).size,3,'each recorded event is its own evidence card');
  assert.equal(await sel.getByRole('button',{name:/^Bookmark selected/}).isDisabled(),true);

  // 4. Resizable panels with independent scrolling (wide layouts; narrow layouts stack the panels).
  if(wide){
    const splitter=root.getByRole('separator',{name:'Resize process panel'});
    const before=Number(await splitter.getAttribute('aria-valuenow'));
    const w0=(await root.getByRole('complementary',{name:'Process tree'}).boundingBox()).width;
    await splitter.focus();await p.keyboard.press('ArrowRight');await p.keyboard.press('ArrowRight');
    assert.equal(Number(await splitter.getAttribute('aria-valuenow')),before+32);
    assert.ok((await root.getByRole('complementary',{name:'Process tree'}).boundingBox()).width>w0+20);
    assert.equal(await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.dynamic.layout.v1'))['process-panel']),before+32);
    const box=await root.getByRole('separator',{name:'Resize inspector panel'}).boundingBox();
    const iw=(await root.getByRole('complementary',{name:'Evidence inspector'}).boundingBox()).width;
    await p.mouse.move(box.x+box.width/2,box.y+40);await p.mouse.down();await p.mouse.move(box.x-60,box.y+40,{steps:4});await p.mouse.up();
    assert.ok((await root.getByRole('complementary',{name:'Evidence inspector'}).boundingBox()).width>iw+40,'dragging left widens the inspector');
    for(const name of ['Process tree','Evidence inspector'])assert.equal(await root.getByRole('complementary',{name}).evaluate(e=>getComputedStyle(e).overflowY),'auto');
    await splitter.focus();await p.keyboard.press('Home');
  }else assert.equal(await root.locator('.da-splitter').first().isVisible(),false);
  assert.equal(await tl.locator('.da-timeline-scroll').evaluate(e=>getComputedStyle(e).overflowY),'auto');
  await noOverflow('Dynamic workspace');

  // 5. Live vs recorded labels come only from the session.
  assert.deepEqual(await p.evaluate(()=>{
    const saved=liveConsole;liveConsole='https://192.0.2.1/console';
    const out=[daSessionKind({provenance:'observed',taskKey:'k'}).kind,daSessionKind({provenance:'observed',taskKey:null}).kind,daSessionKind({provenance:'synthetic'}).label,daSessionKind({provenance:'imported',video:{}}).label];
    liveConsole=saved;return out}),['live','recorded','Recorded session · synthetic','Recorded session · local video']);

  // 6. Synthetic report: threat intelligence sits in the investigation sections.
  await p.getByRole('button',{name:'Open complex demo'}).click();
  await overview.locator('.da-kind',{hasText:'Recorded session · synthetic'}).waitFor();
  const tab=name=>root.getByRole('tab',{name}).click(),panel=root.getByRole('tabpanel');
  await tab(/^Findings/);await panel.getByRole('link',{name:/T1543\.003 · Windows Service/}).waitFor();
  assert.match(await panel.textContent(),/Synthetic finding: service creation recorded.*Synthetic/s);
  await tab(/^Network and indicators/);assert.match(await panel.textContent(),/Connections.*DNS.*HTTP.*Indicators observed in this report/s);
  await tab(/^Files and registry/);assert.match(await panel.textContent(),/Files.*Registry/s);
  await tab(/^Compare$/);assert.match(await panel.textContent(),/Related reports and malware.*Malware family references/s);
  await tab(/^Vulnerabilities/);assert.match(await panel.textContent(),/No CVE records were supplied/);
  await tab(/^Investigation summary/);assert.match(await panel.textContent(),/Investigation summary.*Recorded session · synthetic.*Defensive recommendations.*Sources and dates/s);
  assert.match(await panel.textContent(),/Severity: [^·]+ · rule strength: /);assert.doesNotMatch(await panel.textContent(),/Severity confidence/);
  await tab(/^Evidence graph/);await panel.locator('.eg-wrap').first().waitFor();
  await tab(/^Replay/);await panel.getByText(/This is not a live session\./).waitFor();
  await tab(/^API timeline/);
  assert.match(await root.getByRole('region',{name:'API call timeline',exact:true}).locator('.da-count').textContent(),/^Showing 470 of 470 events \(rows render as you scroll\)/);
  // The run report keeps its own timeline in the same table form.
  const runTl=p.locator('#run-report').getByRole('region',{name:'Run report API call timeline'});
  await runTl.locator('table.da-table').waitFor();
  assert.equal(await p.locator('#run-report').getByRole('button',{name:'Add timeline to case'}).count(),0);
  await noOverflow('Synthetic session');

  // 7. Static analysis of a benign PE fixture: file reputation joins the file overview.
  await p.getByRole('group',{name:'Analysis type'}).getByRole('link',{name:'Static',exact:true}).click();
  await p.locator('#inspect-file').setInputFiles(resolve(__dirname,'../fixtures/pe/bin/fixture-x64-release.exe'));
  const hashes=p.getByRole('region',{name:'File hashes'});
  await hashes.getByRole('link',{name:'Look up on MalwareBazaar'}).waitFor();
  const sha=(await hashes.locator('dd').first().textContent()).trim();
  assert.match(sha,/^[a-f0-9]{64}$/);
  assert.equal(await hashes.getByRole('link',{name:'Look up on VirusTotal'}).getAttribute('href'),'https://www.virustotal.com/gui/file/'+sha);
  await noOverflow('Static analysis');

  // 8. Investigations: cases, saved reports and the cross-report intelligence workspace.
  const report={schema:'maltrace/v1',schemaVersion:2,name:'synthetic-intel.exe',sha256:'d'.repeat(64),synthetic:true,
    findings:[{id:'attack-t1486',label:'Data Encrypted for Impact',source:'dynamic',evidence:'Synthetic evidence'}],
    vulnerabilities:[{id:'CVE-2099-0002',ratings:{'4.0':{score:7.5,source:'Synthetic fixture rating'}}}]};
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles({name:'synthetic.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
  await p.getByText('1 reports processed.',{exact:true}).waitFor();
  await nav('Investigations').click();
  await p.getByRole('heading',{name:'Investigations',level:1}).waitFor();
  assert.match(await p.locator('#cases-summary').textContent(),/1 case · 3 evidence cards\. Active: Benign recording review\./);
  await p.getByRole('button',{name:'Open cases'}).click();await dialog.waitFor();
  await dialog.getByRole('button',{name:'Close investigations'}).click();
  const item=p.locator('#history-list li').filter({hasText:'synthetic-intel.exe'});
  await item.getByRole('link',{name:'Open in Analysis'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='standard');
  await overview.getByText('synthetic-intel.exe').first().waitFor();
  await tab(/^Vulnerabilities · 1/);assert.match(await panel.textContent(),/CVE-2099-0002.*7\.5.*Synthetic fixture rating/s);
  await nav('Investigations').click();
  await p.getByRole('link',{name:'Threat intelligence workspace'}).click();
  await p.getByRole('heading',{name:'Threat intelligence workspace',level:1}).waitFor();
  assert.equal(await nav('Investigations').getAttribute('aria-current'),'page');
  await p.getByRole('link',{name:'Back to Investigations'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='history');
  await noOverflow('Investigations');

  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V54 navigation, Analysis tabs, Dynamic workspace, recorded/live labels, API timeline table and bookmarks, resizable panels, intelligence sections, Static file overview, Investigations ('+width+'px)');
 }catch(e){console.error(e);process.exitCode=1}
 finally{await browser?.close();server.kill();await closed;await rm(data,{recursive:true,force:true})}
})();
