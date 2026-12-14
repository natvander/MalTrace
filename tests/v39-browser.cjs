const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createServer}=require('node:http');
const {mkdtemp,readFile,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {createHash}=require('node:crypto');
const {setTimeout:delay}=require('node:timers/promises');
const {chromium}=require('playwright');

(async()=>{
  const directory=await mkdtemp(join(tmpdir(),'maltrace-final-'));
  const {remoteUrl}=await import('../server/remote-reports.mjs');
  for(const bad of ['http://127.0.0.1/apiv2/','http://192.168.1.1/apiv2/','https://192.0.2.1/apiv2/','https://010.0.0.1/apiv2/','https://192.168.1.1/apiv2/?token=x'])
    assert.throws(()=>remoteUrl(bad),{status:400});
  assert.equal(remoteUrl('https://192.168.1.1/apiv2'),'https://192.168.1.1/apiv2/');
  const token='synthetic_remote_fixture_token_01';
  const hash='ab'.repeat(32), requests=[];
  const mock=createServer((req,res)=>{
    requests.push(req.method+' '+req.url);
    const send=(data,status=200)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(data));
    if(req.method!=='GET')return send({error:true},405);
    if(req.headers.authorization!=='Token '+token)return send({error:true},401);
    if(req.url==='/apiv2/tasks/list/?limit=1')return send({data:[]});
    if(/^\/apiv2\/tasks\/view\/[1-5]\/$/.test(req.url))
      return send({data:{task:{status:req.url.endsWith('/2/')?'running':'reported'}}});
    if(req.url==='/apiv2/tasks/get/report/4/')return res.writeHead(302,{Location:'/unexpected'}).end();
    if(req.url==='/apiv2/tasks/get/report/5/')return send({echo:token});
    if(/^\/apiv2\/tasks\/get\/report\/[13]\/$/.test(req.url))return send({
      info:{id:1,version:'2.5-mock',started:'2026-01-01 10:00:00',ended:'2026-01-01 10:01:00'},
      target:{file:{name:'Remote benign fixture',sha256:hash,md5:'f'.repeat(32),type:'Windows PE',size:512}},
      network:{dns:[{request:'fixture.invalid'}]},
      behavior:{summary:{created_services:['Fixture service'],write_files:['C:/fixture.txt']},
        processes:[{process_id:1,process_name:'fixture.exe'},{process_id:2,parent_id:1,process_name:'child.exe'}]},
      signatures:[{name:'synthetic_rule',description:'Synthetic signature'}]
    });
    return send({error:true},404);
  }).listen(0,'127.0.0.1');
  await once(mock,'listening');
  const url='http://127.0.0.1:'+mock.address().port+'/apiv2/';
  const port=process.env.MT_TEST_PORT||'20824',base='http://127.0.0.1:'+port;
  const launchAt=performance.now();
  const app=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
    MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_DATA_DIR:directory,MALTRACE_REMOTE_LOOPBACK:'1',
    MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:join(directory,process.platform==='win32'?'missing.exe':'missing')},
    stdio:['ignore','pipe','inherit']});
  const closed=once(app,'close');
  let browser;
  try{
    const code=await Promise.race([new Promise(resolve=>{
      let stdout='';app.stdout.on('data',data=>{
        stdout+=data;const match=stdout.match(/Tool configuration code \(Settings\): ([a-f0-9-]{36})/);
        if(match)resolve(match[1]);
      });
    }),closed.then(()=>{throw Error('Server exited during startup')})]);
    const startup=Math.round(performance.now()-launchAt);
    const originDenied=await fetch(base+'/api/remote/profile',{method:'POST',
      headers:{origin:'http://127.0.0.1:1','content-type':'application/json'},body:JSON.stringify({approval:code})});
    assert.equal(originDenied.status,403);
    browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
    const width=Number(process.env.MT_TEST_WIDTH||1280);
    const p=await browser.newPage({viewport:{width,height:840},reducedMotion:'reduce'});
    p.setDefaultTimeout(8000);
    const errors=[],outside=[];
    p.on('pageerror',error=>errors.push(error.message));
    await p.route('**/*',route=>{
      if(route.request().url().startsWith(base+'/'))return route.continue();
      outside.push(route.request().url());return route.abort();
    });
    const navigateAt=performance.now();
    await p.goto(base,{waitUntil:'domcontentloaded'});
    await p.getByRole('heading',{name:'Compare Findings'}).waitFor();
    const ready=Math.round(performance.now()-navigateAt);
    const mode=p.locator('#settings-analysis-mode');
    await p.getByRole('link',{name:'Settings',exact:true}).click();
    await p.getByRole('dialog',{name:'Settings'}).getByText('Processing Location',{exact:true}).click();
    await mode.evaluate(node=>node.addEventListener('change',()=>{
      const start=performance.now();
      requestAnimationFrame(()=>requestAnimationFrame(()=>{window.modePaint=performance.now()-start}));
    },{once:true,capture:true}));
    await mode.selectOption('remote');
    await p.waitForFunction(()=>Number.isFinite(window.modePaint));
    const paint=Math.round(await p.evaluate(()=>window.modePaint));
    await p.getByRole('button',{name:'Close settings'}).click();
    await p.getByRole('button',{name:'Import from a remote connection'}).click();
    const dialog=p.getByRole('dialog',{name:'Settings'});
    const search=dialog.getByRole('searchbox',{name:'Search settings'});
    await search.fill('zz-no-settings');
    await dialog.getByText('No matching settings.').waitFor();
    await search.fill('token');
    await dialog.getByText('1 matching settings sections.').waitFor();
    assert.equal(await dialog.getByText('Dependencies',{exact:true}).isVisible(),false);
    await search.clear();
    await dialog.getByText('Manage connection profiles').click();
    const credentials=async value=>{
      await dialog.getByLabel('Server name').fill('Fixture server');
      await dialog.getByLabel('CAPE API URL').fill(url);
      await dialog.getByLabel('API token',{exact:true}).fill(value);
      await dialog.getByLabel(/Connection configuration code/).fill(code);
      await dialog.getByRole('button',{name:'Save connection',exact:true}).click();
      await dialog.getByText(/Connection saved/).waitFor();
    };
    await credentials('incorrect_synthetic_fixture_token');
    assert.deepEqual(requests,[],'Saving profiles does not contact the remote server.');
    await dialog.getByRole('button',{name:'Test connection'}).click();
    await dialog.getByText(/refused the credential/,{exact:false}).first().waitFor();
    await credentials(token);
    await dialog.getByRole('button',{name:'Test connection'}).click();
    await dialog.getByText('Connection successful.',{exact:true}).waitFor();
    const retrieve=async(task,result)=>{
      await dialog.getByLabel('Completed task ID').fill(String(task));
      await dialog.getByRole('button',{name:'Retrieve report'}).click();
      await p.locator('#remote-status').getByText(result).waitFor();
    };
    await retrieve(2,/does not have a completed report/);
    await retrieve(3,/invalid or belongs to a different task/);
    await retrieve(4,/could not be reached/);
    await retrieve(5,/contained a credential/);
    await retrieve(1,/Completed report imported/);
    await retrieve(1,/already in Compare/);
    assert.equal(requests.includes('GET /unexpected'),false);
    assert.equal(requests.every(request=>request.startsWith('GET ')),true);
    assert.doesNotMatch(await readFile(join(directory,'remote-connections.json'),'utf8'),new RegExp(token));
    await dialog.getByLabel('API token',{exact:true}).fill(token);
    await dialog.getByLabel('Forget the token for this connection').check();
    await dialog.getByLabel(/Connection configuration code/).fill(code);
    await dialog.getByRole('button',{name:'Save connection',exact:true}).click();
    await p.locator('#remote-connection-state').getByText(/Credential required/).waitFor();
    assert.equal(await dialog.getByRole('button',{name:'Test connection'}).isEnabled(),false);
    await dialog.getByLabel(/Connection configuration code/).fill(code);
    const removal=p.waitForEvent('dialog');
    const remove=dialog.getByRole('button',{name:'Remove connection'}).click();
    await (await removal).accept();await remove;
    await dialog.getByText('Connection removed.').waitFor();
    await dialog.getByRole('button',{name:'Close settings'}).click();
    await p.getByRole('button',{name:'Detailed',exact:true}).click();
    await p.getByText(/Retrieved from Fixture server · task 1/).waitFor();
    await p.evaluate(()=>{location.hash='#history'});await p.locator('#library-actions > summary').click();
    const exportEvent=p.waitForEvent('download');
    await p.getByRole('button',{name:'Export selected report'}).click();
    const downloaded=await readFile(await (await exportEvent).path(),'utf8');
    const report=JSON.parse(downloaded);
    assert.equal(report.schema,'maltrace/v1');assert.equal(report.schemaVersion,2);
    assert.equal(report.sha256,hash);assert.equal(report.sample.size,512);
    assert.equal(report.analysis.source,'remote-server');assert.equal(report.analysis.remote.task,1);
    assert.equal(report.analysis.tools[0].version,'2.5-mock');
    assert.equal(report.assessment.level,'Medium');
    assert.equal(report.evidence.processRelationships,'observed');
    assert.equal(report.evidence.network,'observed');
    assert.ok(report.evidence.behavior.includes('observed')&&report.evidence.behavior.includes('inferred'));
    assert.deepEqual(report.attackMappings,[{id:'T1543.003',sources:['dynamic']}]);
    assert.equal(report.telemetry.processes[1].ppid,1);
    assert.doesNotMatch(downloaded,new RegExp(token));
    await p.evaluate(()=>{window.print=()=>{window.printFixture=document.getElementById('report-print').cloneNode(true)}});
    await p.getByRole('button',{name:'Print or save selected report as PDF'}).click();
    await p.evaluate(()=>{
      const report=window.printFixture;
      if(!report.textContent.includes('Fixture server')||!report.textContent.includes('T1543.003'))throw Error('Print view lost report details.');
      document.getElementById('report-print').replaceWith(report);
      document.body.dataset.printReport='';
    });
    assert.equal((await p.pdf()).subarray(0,4).toString(),'%PDF');
    await p.evaluate(()=>{delete document.body.dataset.printReport;document.getElementById('report-print').replaceChildren()});

    await p.evaluate(()=>{location.hash='#compare-title'});
    // Legacy schema import without local tools involved.
    const legacy={schema:'maltrace/v1',name:'Legacy fixture',findings:[{id:'attack-t1543.003',label:'Windows Service',source:'static',evidence:'Synthetic evidence'}]};
    const file=(name,obj)=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))});
    await p.locator('#files').setInputFiles(file('legacy.json',legacy));
    await p.locator('#query option').filter({hasText:'Legacy fixture'}).waitFor({state:'attached'});
    await p.locator('#files').setInputFiles(file('invalid.json',{...legacy,schemaVersion:999}));
    await p.locator('#status').getByText(/does not follow/).waitFor();
    await p.getByRole('link',{name:'Encyclopedia',exact:true}).click();
    await p.getByRole('heading',{name:'Malware Encyclopedia'}).waitFor();
    await p.evaluate(()=>{location.hash='#expert-title'});
    const pe=Buffer.alloc(1024),opt=0x98,section=opt+240;
    pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);pe.writeUInt16LE(34404,132);
    pe.writeUInt16LE(1,134);pe.writeUInt16LE(240,148);pe.writeUInt16LE(0x20b,opt);pe.writeUInt32LE(4096,opt+16);
    pe.writeBigUInt64LE(0x140000000n,opt+24);pe.write('.text',section);pe.writeUInt32LE(256,section+8);
    pe.writeUInt32LE(4096,section+12);pe.writeUInt32LE(256,section+16);pe.writeUInt32LE(512,section+20);pe.writeUInt32LE(0x60000020,section+36);
    await p.locator('#inspect-file').setInputFiles({name:'local-fixture.exe',mimeType:'application/octet-stream',buffer:pe});
    await p.getByRole('button',{name:'Save PE inspection report'}).click();
    await p.getByText('Inspection report saved in Compare.').waitFor();
    const local=await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.personal.v4')).find(r=>r.name==='local-fixture.exe'));
    assert.equal(local.sha256,createHash('sha256').update(pe).digest('hex'));
    assert.equal(local.analysis.source,'local-static');assert.deepEqual(local.evidence.behavior,['unavailable']);
    await p.goto(base);assert.equal(await p.locator('body').getAttribute('data-room'),'compare');
    await fetch(base+'/api/hardware');await delay(250);
    const measured=await fetch(base+'/api/hardware').then(response=>response.json());
    assert.ok(Number.isFinite(measured.cpu));assert.ok(measured.availableRam>0);
    assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
    console.log(`PASS ${width}px: secure remote import and failures, unified exports, legacy import, local static report, Settings search, and Compare landing.`);
    console.log(JSON.stringify({width,startupMs:startup,compareReadyMs:ready,modeChangeTwoFramesMs:paint,availableRamMiB:Math.round(measured.availableRam/1048576),systemCpuPercent:Math.round(measured.cpu*10)/10}));
  }finally{
    await browser?.close();app.kill();await closed;
    mock.closeAllConnections();await new Promise(resolve=>mock.close(resolve));await rm(directory,{recursive:true,force:true});
  }
})().catch(error=>{console.error(error);process.exitCode=1});
