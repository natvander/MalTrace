// V50 YARA evidence in the browser: CAPE YARA results on import, the separate Compare panel (not scored),
// export, the report builder section, and the Static Workbench scan (API mocked; no real YARA needed).
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

const cape=(name,{sample=[],dropped=[],payload=[]})=>({
  target:{file:{name,yara:sample}},
  behavior:{summary:{created_services:['QA Service']},processes:[{process_name:name,process_id:101,calls:[]}]},
  dropped:dropped.length?[{name:'drop.bin',yara:dropped}]:[],
  CAPE:{payloads:payload.length?[{path:'C:/payload.bin',cape_yara:payload}]:[]}
});
const hit=(name,extra={})=>({name,meta:{description:name+' description',author:'QA'},addresses:{'$s1':4096},strings:['ignored when addresses exist'],...extra});

(async()=>{
  const port=process.env.MT_TEST_PORT||'21310',base='http://127.0.0.1:'+port,data=mkdtempSync(join(tmpdir(),'maltrace-yara-ui-'));
  const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,
    MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_YARA:join(data,process.platform==='win32'?'missing-yara.exe':'missing-yara')},stdio:['ignore','pipe','inherit']});
  const closed=once(server,'close');let browser;
  try{
    await Promise.race([once(server.stdout,'data'),closed.then(()=>{throw Error('Server exited')})]);
    browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
    const width=Number(process.env.MT_TEST_WIDTH||1280),p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(8000);
    const errors=[],external=[];let mock=false,scans=0;
    p.on('pageerror',e=>errors.push(e.message));
    await p.route('**/*',r=>{
      const url=r.request().url();
      if(!url.startsWith(base+'/')){external.push(url);return r.abort()}
      if(url===base+'/api/yara'&&mock){
        scans++;
        const body=r.request().postDataBuffer(),len=Number(r.request().headers()['x-maltrace-rules-length']);
        assert.match(body.subarray(0,len).toString(),/rule Local_Rule/,'the chosen rule file is sent first');
        assert.equal(body.subarray(len,len+2).toString(),'MZ','followed by the opened file');
        return r.fulfill({json:{tool:{name:'YARA / YARA-X',flavor:'yara-x',version:'1.0.0'},scannedAt:'2026-12-14T10:00:00.000Z',
          rulesSha256:'a'.repeat(64),sampleSha256:'b'.repeat(64),truncated:false,
          matches:[{rule:'Local_Rule',namespace:'default',meta:{description:'Local fixture rule'},strings:[{id:'$url',offset:'0x10',data:'http://bad.example/x'}]}]}});
      }
      return r.continue();
    });
    await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
    await p.goto(base+'/#compare-title');
    await p.getByRole('heading',{name:'Compare Findings',exact:true}).waitFor();

    // 1. CAPE import keeps YARA results from the target, dropped files and payloads, with their source fields.
    const json=(file,o)=>({name:file,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(o))});
    await p.locator('#files').setInputFiles([
      json('alpha.json',cape('alpha.exe',{sample:[hit('Shared_Rule'),hit('Alpha_Only',{meta:{description:'Beacon to http://evil.example/gate'}})],dropped:[hit('Dropper_Rule')]})),
      json('beta.json',cape('beta.exe',{sample:[hit('Shared_Rule')],payload:[hit('Payload_Rule',{addresses:undefined,strings:['MZ payload']})]}))]);
    await p.locator('#query option').filter({hasText:'beta.exe'}).waitFor({state:'attached'});
    const imported=await p.evaluate(()=>Object.fromEntries(reports.filter(r=>!r.demo).map(r=>[r.name,r.yara.map(y=>[y.rule,y.scope,y.reference,y.strings[0]?.offset||y.strings[0]?.data])])));
    assert.deepEqual(imported['alpha.exe'],[['Shared_Rule','sample','target.file.yara[0]','0x1000'],['Alpha_Only','sample','target.file.yara[1]','0x1000'],['Dropper_Rule','dropped file','dropped[0].yara[0]','0x1000']]);
    assert.deepEqual(imported['beta.exe'],[['Shared_Rule','sample','target.file.yara[0]','0x1000'],['Payload_Rule','payload','CAPE.payloads[0].cape_yara[0]','MZ payload']]);

    // 2. Compare panel: shared / only-in rules, separate from the score; the score does not change with YARA.
    const label=async name=>p.locator('#query option').filter({hasText:name}).first().getAttribute('value');
    await p.locator('#query').selectOption(await label('alpha.exe'));
    const ref=await p.locator('#reference option').filter({hasText:'beta.exe'}).first().getAttribute('value');
    await p.locator('#reference').selectOption(ref);
    // Supporting evidence is built on demand; the Detailed view shows it directly.
    await p.getByRole('button',{name:'Detailed',exact:true}).click();
    const panel=p.locator('section[aria-label="YARA rule matches"]');
    await panel.waitFor({state:'attached'});
    const text=await panel.textContent();
    assert.match(text,/1 shared · 2 only in alpha\.exe · 1 only in beta\.exe/);
    assert.match(text,/not part of it/);
    assert.match(text,/Beacon to hxxp:\/\/evil\[\.\]example\/gate/);assert.doesNotMatch(text,/http:\/\/evil/,'URLs in rule descriptions are defanged');
    const rows=await panel.locator('tbody tr').evaluateAll(t=>t.map(r=>[r.dataset.rule,r.lastElementChild.textContent]));
    assert.deepEqual(rows,[['Shared_Rule','Shared by both'],['Alpha_Only','Only in alpha.exe'],['Dropper_Rule','Only in alpha.exe'],['Payload_Rule','Only in beta.exe']]);
    assert.match(await panel.locator('tr[data-rule="Dropper_Rule"]').textContent(),/CAPE report · dropped file/);
    const scored=await p.evaluate(()=>{const q=reports.find(r=>r.name==='alpha.exe'),r=reports.find(x=>x.name==='beta.exe');
      const a=compare(q,[r],'all','weighted')[0].score,b=compare({...q,yara:[]},[{...r,yara:[]}],'all','weighted')[0].score;return [a,b]});
    assert.equal(scored[0],scored[1],'YARA matches never change similarity');

    // 3. Export keeps YARA; the report builder has a YARA section.
    const exported=await p.evaluate(()=>libraryRecord(reports.find(r=>r.name==='alpha.exe')).yara.map(y=>y.rule));
    assert.deepEqual(exported,['Shared_Rule','Alpha_Only','Dropper_Rule']);
    const section=await p.evaluate(async()=>{const m=await import('/investigation-report.js');m.initInvestigationReport()(null);
      return [...document.querySelectorAll('#rb-preview .rb-section')].find(s=>/YARA rule matches/.test(s.textContent))?.textContent||''});
    assert.match(section,/YARA rule matches/);
    await p.keyboard.press('Escape');

    // 4. Static Workbench: tool missing → clear message; then a (mocked) scan whose matches are saved with the inspection report.
    await p.evaluate(()=>{location.hash='#expert-title'});
    const pe=Buffer.alloc(1024),opt=0x98,s=opt+240;
    pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);pe.writeUInt16LE(34404,132);pe.writeUInt16LE(1,134);pe.writeUInt16LE(240,148);
    pe.writeUInt16LE(0x20b,opt);pe.writeUInt32LE(4096,opt+16);pe.writeBigUInt64LE(0x140000000n,opt+24);pe.write('.text',s);
    pe.writeUInt32LE(256,s+8);pe.writeUInt32LE(4096,s+12);pe.writeUInt32LE(256,s+16);pe.writeUInt32LE(512,s+20);pe.writeUInt32LE(0x60000020,s+36);
    await p.locator('#inspect-file').setInputFiles({name:'yara-fixture.exe',mimeType:'application/octet-stream',buffer:pe});
    const block=p.getByRole('region',{name:'YARA scan'});
    await block.waitFor();
    assert.equal(await block.getByRole('button',{name:'Scan with YARA'}).isDisabled(),true);
    await block.locator('#yara-rules').setInputFiles({name:'local.yar',mimeType:'text/plain',buffer:Buffer.from('rule Local_Rule { strings: $url = "http" condition: $url }')});
    await block.getByText('Rule file: local.yar. Ready to scan.').waitFor();
    await block.getByRole('button',{name:'Scan with YARA'}).click();
    await block.getByText(/YARA scan unavailable\. .*not configured/).waitFor();
    mock=true;
    await block.getByRole('button',{name:'Scan with YARA'}).click();
    await block.getByText(/1 rule matched · YARA-X 1\.0\.0 · rules SHA-256 aaaaaaaaaaaa/).waitFor();
    assert.equal(scans,1);
    assert.match(await block.locator('table').textContent(),/Local_Rule.*Local fixture rule.*\$url @0x10 hxxp:\/\/bad\[\.\]example\/x/s,'matched data is defanged');
    await p.getByRole('button',{name:'Save PE inspection report'}).click();
    await p.getByText('Inspection report saved in Compare.').waitFor();
    const saved=await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.personal.v4')).find(r=>r.name==='yara-fixture.exe'));
    assert.deepEqual(saved.yara.map(y=>[y.rule,y.source,y.tool,y.rulesSha256.slice(0,4)]),[['Local_Rule','local-scan','YARA-X 1.0.0','aaaa']]);

    assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
    console.log('PASS: CAPE YARA import, separate Compare panel, export, report builder and Static Workbench scan ('+width+'px).');
  }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
