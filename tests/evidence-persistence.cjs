'use strict';

const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {createHash}=require('node:crypto');
const {once}=require('node:events');
const {mkdtemp,readFile,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
  const dir=await mkdtemp(join(tmpdir(),'maltrace-persistence-'));
  const port=process.env.MT_TEST_PORT||'21352',base='http://127.0.0.1:'+port;
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const errors=[],outside=[];
  let server,closed,context,p;
  async function start(){
    server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,
      MALTRACE_PORT:port,MALTRACE_DATA_DIR:join(dir,'data'),MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},
      stdio:['ignore','pipe','inherit']});
    closed=once(server,'close');
    await Promise.race([once(server.stdout,'data'),closed.then(()=>{throw Error('Server exited early')})]);
    context=await chromium.launchPersistentContext(join(dir,'profile'),{viewport:{width,height:900},
      reducedMotion:'reduce',executablePath:process.env.CHROME_PATH});
    await context.route(/^https?:/,route=>{
      const url=route.request().url();
      if(url.startsWith(base+'/'))return route.continue();
      outside.push(url);return route.abort();
    });
    p=context.pages()[0];
    p.setDefaultTimeout(10000);
    p.on('pageerror',error=>errors.push(error.message));
  }
  async function stop(){
    await context?.close();context=null;
    if(server){server.kill();await closed;server=null}
  }
  const button=name=>p.getByRole('button',{name,exact:true});
  const dl=async name=>{
    const [saved]=await Promise.all([p.waitForEvent('download'),button(name).click()]);
    return readFile(await saved.path());
  };
  const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
  const importPayload=(name,buffer)=>({name,mimeType:'application/json',buffer});
  try{
    await start();
    await p.goto(base+'/#sandbox-title');
    const raw={
      target:{file:{name:'restart-fixture.exe',sha256:'d'.repeat(64)}},
      behavior:{processes:[{process_id:11,process_name:'fixture.exe',parent_id:1,calls:[
        {timestamp:'2026-01-01 10:00:00.100',api:'CreateFileW',category:'file',status:true},
        {timestamp:'2026-01-01 10:00:01.100',api:'WriteFile',category:'file',status:true}]}],
        summary:{write_files:['C:\\fixture\\report.txt']}},
      screenshots:[{number:1,timestamp:'2026-01-01 10:00:00.100',process_id:11,event:'behavior.processes[0].calls[0]'},
        {number:2,timestamp:'2026-01-01 10:00:01.100',process_id:11,event:'behavior.processes[0].calls[1]'}]
    };
    const original=Buffer.from('\uFEFF'+JSON.stringify(raw,null,2)+'\r\n');
    await p.locator('#sandbox-import-file').setInputFiles(importPayload('restart-original.json',original));
    await p.locator('#sandbox-import-status').getByText(/Opened restart-original/).waitFor();
    await button('Investigations').click();
    const dialog=()=>p.getByRole('dialog',{name:'Investigations'});
    await dialog().getByLabel('New case name').fill('Restart case');
    await button('Create case').click();
    await dialog().getByLabel('Analyst notes').fill('Private case note');
    await dialog().getByLabel('Report to link').selectOption({label:'restart-fixture.exe'});
    await button('Link report').click();
    await button('Close investigations').click();
    await p.locator('#sb-tab-screens').click();
    const files=await Promise.all([1,2].map(number=>readFile(join(__dirname,`../web/demo/sandbox-frame-${number}.png`))));
    const shots=p.locator('input[type=file][accept="image/png,image/jpeg"]');
    await shots.setInputFiles(files.map((buffer,index)=>({name:`000${index+1}.png`,mimeType:'image/png',buffer})));
    await button('Show screenshot 2 in the session display').click();
    await button('Add screenshot to case').click();
    await shots.setInputFiles({name:'bad.png',mimeType:'image/png',buffer:Buffer.from('not raster evidence')});
    await p.getByText(/1 files were skipped/).first().waitFor();
    await p.locator('#sb-tab-replay').click();
    await p.getByText('Search and filter events',{exact:true}).click();
    await p.getByRole('searchbox',{name:'Search events'}).fill('writefile');
    await p.getByRole('searchbox',{name:'Search events'}).press('Tab');
    await button('Bookmark event').click();
    await p.getByLabel('Analyst note for this event').fill('Persistent replay note');
    await button('Investigations').click();
    await button('Keep workspace as a tab').click();
    await button('Close investigations').click();

    await stop();await start();
    await p.goto(base+'/#sandbox-title');
    await button('Remove bookmark').waitFor();
    assert.equal(await p.getByRole('searchbox',{name:'Search events'}).inputValue(),'writefile');
    assert.equal(await p.getByLabel('Analyst note for this event').inputValue(),'Persistent replay note');
    assert.match(await p.getByLabel('Evidence inspector').innerText(),/Screenshot 2/);
    await button('Verify image hash').click();
    await p.locator('.rp-shot').getByText(digest(files[1]),{exact:true}).waitFor();
    const exported=JSON.parse(await dl('Export session evidence'));
    assert.deepEqual(exported.screenshots.map(f=>f.sha256),files.map(digest));
    assert.ok(exported.screenshots.every(f=>f.integrity==='verified-against-local-copy'&&!f.illustrative));
    assert.equal(exported.replay.notes['behavior.processes[0].calls[1]'],'Persistent replay note');
    assert.equal(exported.counts.files,1,'restore includes the original report’s file observations');

    await button('Investigations').click();
    assert.equal(await dialog().getByLabel('Analyst notes').inputValue(),'Private case note');
    await button('Build case report').click();
    const builder=p.getByRole('dialog',{name:'Investigation report builder'});
    await builder.waitFor();
    assert.equal(await builder.locator('#rb-preview-screens img').count(),2);
    const reportJson=await dl('Export report JSON');
    assert.ok(reportJson.includes(digest(files[1]))&&!reportJson.includes('blob:')&&!reportJson.includes('Private case note'));
    assert.ok((await dl('Export tables CSV')).includes(digest(files[1])));
    await p.evaluate(()=>{window.print=()=>{window.savedPrint=document.querySelector('#report-print').cloneNode(true)}});
    await builder.getByRole('button',{name:/PDF/}).click();
    await p.waitForFunction(()=>Boolean(window.savedPrint));
    await p.evaluate(()=>{document.querySelector('#report-print').replaceWith(window.savedPrint);document.body.dataset.printReport='';document.body.dataset.investigationPrint=''});
    assert.match((await p.pdf({printBackground:true})).toString('latin1'),/\/Subtype\s*\/Image\b/);
    await p.evaluate(()=>{delete document.body.dataset.printReport;delete document.body.dataset.investigationPrint});
    await button('Close report builder').click();
    await button('Close investigations').click();
    await p.goto(base+'/#history');
    assert.deepEqual(await dl('Download original'),original,'download preserves BOM, whitespace and line endings');

    // Damage one image and remove the original report, keeping their metadata and the other image.
    await p.evaluate(async reportHash=>{
      const shots=await evidenceDb('screenshots'), originals=await evidenceDb('reports');
      try{
        const tx=shots.transaction('screenshots','readwrite'),store=tx.objectStore('screenshots');
        const [row]=await idbValue(store.getAll());
        row.frames[1].blob=new Blob(['corrupt'],{type:'image/png'});
        store.put(row);await idbDone(tx);
        const remove=originals.transaction('reports','readwrite');remove.objectStore('reports').delete(reportHash);await idbDone(remove);
      }finally{shots.close();originals.close()}
    },digest(original));
    await p.reload();
    await button('Download original').click();
    await button('Original no longer stored').waitFor();
    await p.goto(base+'/#sandbox-title');
    await p.getByText('The original CAPE report is unavailable here. Showing the bounded telemetry saved with this report.').waitFor();
    await p.getByText('Selected screenshot unavailable',{exact:true}).waitFor();
    assert.match(await p.locator('#sandbox-stage-figure figcaption').innerText(),/Screenshot 1 of 1/);

    // Same-sample static imports merge findings without losing their separate originals.
    const mergeFixture=id=>Buffer.from(JSON.stringify({schema:'maltrace/v1',name:'Merge fixture',sha256:'e'.repeat(64),
      findings:[{id,label:'Benign '+id,source:'static',evidence:'Fixture '+id}]}));
    const a=mergeFixture('first'),b=mergeFixture('second');
    await p.goto(base+'/#compare-title');
    await p.locator('#files').setInputFiles([importPayload('first.json',a),importPayload('second.json',b)]);
    await p.locator('#status').getByText(/2 reports processed/).waitFor();
    await p.goto(base+'/#history');
    await p.reload();
    const merged=p.locator('#history-list li').filter({hasText:'Merge fixture'});
    assert.equal(await merged.count(),1);
    for(const [label,bytes] of [['Download original',a],['Download original · second.json',b]]){
      const [saved]=await Promise.all([p.waitForEvent('download'),merged.getByRole('button',{name:label,exact:true}).click()]);
      assert.deepEqual(await readFile(await saved.path()),bytes);
    }

    // Concurrent transactions see prior writes and enforce both count and byte budgets atomically.
    await p.evaluate(async()=>{
      const put=(id,size)=>storeBoundedEvidence('reports',{sha256:id,size,text:id},10,2);
      await put('first',4);
      await Promise.all([put('second',4),put('third',4)]);
    });
    const keys=await p.evaluate(async()=>{
      const db=await evidenceDb('reports');
      try{return await idbValue(db.transaction('reports').objectStore('reports').getAllKeys())}finally{db.close()}
    });
    assert.deepEqual(keys,['second','third']);
    assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
    console.log(`PASS ${width}px: browser and server restart, exact original bytes, verified screenshots, replay state, case PDF/JSON/CSV, missing and corrupt evidence, serialized storage budgets.`);
  }finally{
    await stop();
    await rm(dir,{recursive:true,force:true});
  }
})().catch(error=>{console.error(error);process.exitCode=1});
