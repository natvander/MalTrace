// V40 Sandbox workspace: synthetic session, timeline/screenshot sync, screenshot comparison,
// imported report without screenshots, analyst-supplied images, export, and a large report.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFile}=require('node:fs/promises');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
const {crc32,deflateSync}=require('node:zlib');
function makePng(w,h){
 const chunk=(type,data)=>{const len=Buffer.alloc(4);len.writeUInt32BE(data.length);const body=Buffer.concat([Buffer.from(type),data]);
   const crc=Buffer.alloc(4);crc.writeUInt32BE(crc32(body));return Buffer.concat([len,body,crc])};
 const ihdr=Buffer.alloc(13);ihdr.writeUInt32BE(w,0);ihdr.writeUInt32BE(h,4);ihdr[8]=8;ihdr[9]=2;
 const raw=Buffer.alloc((w*3+1)*h,0x40);for(let y=0;y<h;y++)raw[y*(w*3+1)]=0;
 return Buffer.concat([Buffer.from([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),chunk('IHDR',ihdr),chunk('IDAT',deflateSync(raw)),chunk('IEND',Buffer.alloc(0))]);
}
const png=makePng(16,10);

(async()=>{
 const port=process.env.MT_TEST_PORT||'21040',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900},acceptDownloads:true});
  p.setDefaultTimeout(6000);
  const errors=[],external=[];
  p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#sandbox-title');
  const root=p.locator('#sandbox-root');
  await root.getByText('No session open').waitFor();

  // Synthetic session: provenance is explicit and illustrative frames are labelled.
  await root.getByRole('button',{name:'Open synthetic demo session'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='standard');
  await root.getByText('Recorded session · synthetic').waitFor();
  await root.getByText(/Synthetic demonstration · no file was executed/).waitFor();
  await root.getByText('Synthetic demonstration · illustrative image, not observed sandbox evidence').waitFor();
  assert.match(await root.locator('figcaption').first().textContent(),/Illustrative frame 1 of 2.*Captured 2026-12-07 10:00:01,870/);

  // Process filter and evidence inspector
  await root.getByRole('button',{name:'demo-collector.exe · 4104'}).click();
  await root.getByText('Filtered to PID 4104. Choose All processes to clear.').waitFor();
  assert.match(await root.getByRole('complementary',{name:'Evidence inspector'}).textContent(),/Parent PID\s*4100.*behavior\.processes\[1\]/s);
  await root.getByRole('button',{name:'All processes'}).click();

  // Timeline marker selects the documented frame; event with documented link reports it.
  // V56: the 470-row timeline renders as you scroll; the selected row stays in view after the workspace re-renders.
  await root.getByRole('searchbox',{name:'Search timeline'}).fill('Screenshot 2');
  await root.getByRole('button',{name:'Screenshot 2 captured',exact:true}).click();
  await root.getByRole('searchbox',{name:'Search timeline'}).fill('');
  await root.locator('.da-table tr.da-hit .da-api-name',{hasText:'Screenshot 2 captured'}).waitFor();
  assert.ok(await root.locator('.da-table tr.da-hit').evaluate(tr=>{const s=tr.closest('.da-timeline-scroll').getBoundingClientRect(),r=tr.getBoundingClientRect();return r.top>=s.top-1&&r.bottom<=s.bottom+1}),'selected row is scrolled into view');
  assert.match(await root.locator('figcaption').first().textContent(),/Illustrative frame 2 of 2/);
  assert.match(await root.getByRole('complementary',{name:'Evidence inspector'}).textContent(),/Timeline event\s*behavior\.processes\[0\]\.calls\[5\]/);
  await root.getByRole('button',{name:'AuroraReport.exe · 4100'}).click();
  await root.getByRole('searchbox',{name:'Search timeline'}).fill('WriteFile');
  await root.getByRole('button',{name:'WriteFile',exact:true}).first().click();
  await root.getByRole('searchbox',{name:'Search timeline'}).fill('');
  assert.match(await root.getByRole('complementary',{name:'Evidence inspector'}).textContent(),/Linked screenshot\s*Frame 1/);
  assert.match(await root.locator('figcaption').first().textContent(),/Illustrative frame 1 of 2/);

  // Screenshots tab: metadata, side-by-side comparison and fullscreen control
  await root.getByRole('tab',{name:/Screenshots · 2/}).click();
  const tab=root.getByRole('tabpanel');
  assert.match(await tab.textContent(),/Process PID 4100.*Event behavior\.processes\[0\]\.calls\[2\]/s);
  await tab.getByRole('checkbox',{name:'Compare'}).nth(0).check();
  await tab.getByRole('checkbox',{name:'Compare'}).nth(1).check();
  await root.getByLabel('Screenshot comparison').waitFor();
  assert.equal(await root.getByLabel('Screenshot comparison').locator('img').count(),2);
  await tab.getByRole('button',{name:'View comparison fullscreen'}).waitFor();
  await root.getByRole('tab',{name:/Files and registry/}).press('ArrowRight');
  assert.equal(await root.getByRole('tab',{name:/^Findings/}).getAttribute('aria-selected'),'true');

  // Export includes screenshot metadata and image hashes.
  const dl=p.waitForEvent('download');await root.getByRole('button',{name:'Export session evidence'}).click();
  const session=JSON.parse(await readFile(await (await dl).path(),'utf8'));
  assert.equal(session.schema,'maltrace/session-v1');assert.equal(session.screenshots.length,2);
  assert.match(session.screenshots[0].sha256,/^[a-f0-9]{64}$/);assert.equal(session.screenshots[0].illustrative,true);

  // Imported CAPE JSON without screenshots: evidence unavailable, then analyst-supplied images.
  const cape={target:{file:{name:'imported.exe',sha256:'a'.repeat(64)}},info:{id:77,machine:{name:'fixture-vm'}},
    behavior:{processes:[{process_name:'imported.exe',process_id:10,parent_id:1,calls:[{timestamp:'2026-01-01 10:00:00.100',api:'RegSetValueExW',category:'registry',status:true}]}],
      summary:{write_keys:['HKCU\\Software\\Fixture'],write_files:['C:\\Users\\lab\\fixture.txt']}},
    network:{dns:[{request:'fixture.invalid',type:'A',answers:[{data:'192.0.2.10',type:'A'}]}],http:[{host:'fixture.invalid',uri:'/x',method:'GET'}]}};
  await p.locator('#sandbox-import-file').setInputFiles({name:'imported.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape))});
  await root.getByText(/Reported · imported CAPE JSON/).waitFor();
  await root.getByText('Evidence unavailable: no screenshots or recorded session for this report.').waitFor();
  await root.getByRole('tab',{name:/Files and registry · 2/}).click();
  await root.getByRole('tabpanel').getByText('HKCU\\Software\\Fixture').waitFor();
  await root.getByRole('tab',{name:/Network and indicators · 2/}).click();
  await root.getByRole('tabpanel').getByText('192.0.2.10').waitFor();
  await root.getByRole('tab',{name:/Screenshots · 0/}).click();
  await root.locator('input[type=file][accept="image/png,image/jpeg"]').setInputFiles([
    {name:'0001.png',mimeType:'image/png',buffer:png},{name:'notes.png',mimeType:'image/png',buffer:Buffer.from('not an image')}]);
  await root.getByText(/1 files were skipped/).waitFor();
  assert.match(await root.locator('.sb-stage figcaption').textContent(),/Screenshot 1 of 1.*Analyst-supplied file 0001\.png · image hash verifies the local copy only/);
  await root.getByRole('link',{name:'Compare this report'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='compare');
  assert.equal(await p.locator('#query option:checked').textContent(),'imported.exe');

  // Large report stays bounded and responsive.
  const calls=Array.from({length:30000},(_,i)=>({timestamp:'2026-01-01 10:'+String(Math.floor(i/1000)%60).padStart(2,'0')+':'+String(Math.floor(i/17)%60).padStart(2,'0')+'.'+String(i%1000).padStart(3,'0'),api:'Api'+(i%40),category:'system',status:i%7!==0}));
  const big={target:{file:{name:'large.exe'}},behavior:{processes:[{process_name:'large.exe',process_id:20,parent_id:1,calls}],summary:{write_files:Array.from({length:900},(_,i)=>'C:\\lab\\f'+i)}}};
  await p.goto(base+'/#sandbox-title');
  const start=Date.now();
  await p.locator('#sandbox-import-file').setInputFiles({name:'large.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(big))});
  await root.getByText(/Bounded view: 20,000 calls inspected/).waitFor({timeout:20000}).catch(async e=>{console.error('status:',await root.locator('#sandbox-import-status').textContent());throw e});
  const elapsed=Date.now()-start;
  // V56: every event is reachable by scrolling, but only the rows near the visible part are in the DOM.
  await root.getByText(/Showing 5000 of 5000 events \(rows render as you scroll\)/).waitFor();
  const tlTable=root.locator('.da-table').first(),tlScroll=root.locator('.da-timeline-scroll').first();
  assert.ok(await tlTable.locator('tbody tr').count()<=200,'timeline must render a bounded window');
  assert.equal(await tlTable.getAttribute('aria-rowcount'),'5001');
  assert.equal(await root.getByRole('button',{name:/more events/}).count(),0,'no paging button');
  const lastBefore=await tlTable.locator('tbody tr').last().getAttribute('aria-rowindex');
  await tlScroll.evaluate(e=>{e.scrollTop=e.scrollHeight});
  await p.waitForFunction(()=>document.querySelector('.da-table').dataset.rendered?.endsWith('-5000'));
  assert.equal(await tlTable.locator('tbody tr').last().getAttribute('aria-rowindex'),'5001','the last event renders at the end of the scroll range');
  assert.notEqual(lastBefore,'5001');
  assert.ok(await tlTable.locator('tbody tr').count()<=200,'window stays bounded after scrolling');
  await tlScroll.evaluate(e=>{e.scrollTop=0});
  await p.waitForFunction(()=>document.querySelector('.da-table').dataset.rendered?.startsWith('1-'));
  const heap=await p.evaluate(()=>performance.memory?Math.round(performance.memory.usedJSHeapSize/1048576):null);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: Sandbox workspace session, provenance labels, process filter, timeline/screenshot sync, side-by-side screenshots, export hashes, imported report without screenshots, analyst images, Compare link, bounded large report ('+width+'px; large import '+elapsed+' ms; JS heap '+heap+' MiB).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
