const {createServer}=require('node:http');
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {createHash}=require('node:crypto');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
const {zip}=require('./sandbox-artifacts.cjs');
const token='fixed_test_token_not_a_credential';
const fakeExe=Buffer.alloc(512);
fakeExe.write('MZ');fakeExe.writeUInt32LE(128,60);fakeExe.write('PE\0\0',128);
const sha256=createHash('sha256').update(fakeExe).digest('hex');
const pf=readFileSync(resolve(__dirname,'../web/demo/sandbox-frame-1.png'));
const archive=zip([['0002.png',pf,8],['0001.png',pf],...Array.from({length:3},(_,i)=>['000'+(i+3)+'.png',pf])]);
const json=(res,obj,status=200)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(obj));
let submission='',lookups=0,screenshotRequests=0,nextId=41,badReport=false;
const cape=createServer(async(req,res)=>{
 if(req.url==='/submit/remote_session/41/'){
   assert.equal(req.headers.authorization,undefined);
   res.writeHead(200,{'Content-Type':'text/html'}).end('<!doctype html><title>Test CAPE console</title><label>VM keyboard demo <input></label>');
   return;
 }
 if(req.headers.authorization!=='Token '+token)return json(res,{error:true},401);
 if(req.url==='/apiv2/tasks/create/file/'){
   const chunks=[];for await(const b of req)chunks.push(b);
   submission=Buffer.concat(chunks).toString('latin1');
   return json(res,{data:{task_ids:[nextId++]}});
 }
 if(req.url==='/apiv2/tasks/view/41/'){
   if(++lookups===1)return json(res,{error:'Synthetic temporary failure'},503);
   return json(res,{data:{task:{status:lookups===2?'running':'reported'}}});
 }
 if(/^\/apiv2\/tasks\/view\/4[23]\/$/.test(req.url))return json(res,{data:{task:{status:'reported'}}});
 if(/^\/apiv2\/tasks\/get\/report\/4[123]\/$/.test(req.url)){
   return json(res,{target:{file:{name:'fixture.exe',sha256:badReport?'0'.repeat(64):sha256}},behavior:{processes:[{process_id:100,process_name:'fixture.exe'}]}});
 }
 if(req.url==='/apiv2/tasks/get/screenshot/41/'){
   screenshotRequests++;
   return res.writeHead(200,{'Content-Type':'application/zip','Content-Length':archive.length}).end(archive);
 }
 if(req.url==='/apiv2/tasks/get/screenshot/43/')return json(res,{error:true,error_value:'No screenshots created for task 43'});
 return json(res,{error:true},404);
});
(async()=>{
 cape.listen(0,'127.0.0.1');await once(cape,'listening');
 const capeOrigin='http://127.0.0.1:'+cape.address().port;
 const port=process.env.MT_TEST_PORT||'20079',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:capeOrigin+'/apiv2/',MALTRACE_CAPE_TOKEN:token,MALTRACE_CAPE_LIVE:'1',MALTRACE_CAPE_EMBED:'1'},stdio:['ignore','pipe','inherit']});
 let browser;
 try{
   await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Server did not start')})]);
   browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
   const p=await browser.newPage({viewport:{width:Number(process.env.MT_TEST_WIDTH||1280),height:850}});
   p.setDefaultTimeout(22000);
   const errors=[],external=[];
   p.on('pageerror',e=>errors.push(e.message));
   await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.route('**/*',r=>{
     if(r.request().url().startsWith(base+'/')||r.request().url().startsWith(capeOrigin+'/'))return r.continue();
     external.push(r.request().url());return r.abort();
   });
   await p.goto(base+'/#run-title');
   await p.getByRole('button',{name:'Open demo report',exact:true}).click();
   const gallery=p.getByRole('region',{name:'VM Screenshots'});
   assert.match(await gallery.textContent(),/Illustrative frames/);
   await gallery.getByRole('button',{name:'Open Demo frame 2'}).click();
   await p.getByRole('dialog',{name:'Demo frame 2'}).waitFor();
   await p.getByRole('button',{name:'Close screenshot'}).click();
   await p.getByLabel('Enable interactive CAPE console for this run').check();
   const waiting=p.waitForResponse(r=>r.url()===base+'/api/analyze');
   await p.locator('#binary').setInputFiles({name:'fixture.exe',mimeType:'application/octet-stream',buffer:fakeExe});
   const task=await (await waiting).json();
   assert.match(submission,/interactive=1,nohuman=yes/);
    assert.equal(task.key.length,36);
    const path='/api/analysis/'+task.key+'/screenshots';
    assert.equal((await fetch(base+path)).status,409);
    await p.getByText(/Retrying the same job/).waitFor();
    await p.reload();await p.getByRole('button',{name:'Resume checking CAPE'}).click();
   const live=p.getByRole('region',{name:'Live VM'});
   const link=live.getByRole('link',{name:'Open CAPE console'});
   await link.waitFor();assert.equal(await link.getAttribute('href'),capeOrigin+'/submit/remote_session/41/');
   await live.getByRole('button',{name:'Show in MalTrace'}).click();
   const input=p.frameLocator('iframe[title="CAPE live console"]').getByLabel('VM keyboard demo');
   await input.fill('Test keystrokes');assert.equal(await input.inputValue(),'Test keystrokes');
   await live.getByRole('button',{name:'Hide embedded console'}).click();
   await live.getByRole('button',{name:'Show in MalTrace'}).click();
   await gallery.getByRole('button',{name:'Open Screenshot 1'}).waitFor();
   assert.equal(await live.isVisible(),false);
   assert.equal(await p.locator('iframe[title="CAPE live console"]').count(),0);
    assert.match(await p.locator('#run-status').textContent(),/Analysis complete/);
    assert.equal(nextId,42,'Retry and resume should never submit a second file');
    const save=p.getByRole('button',{name:'Save to My library'});
    await p.evaluate(()=>{
      window.originalSetItem=Storage.prototype.setItem;
      Storage.prototype.setItem=function(key,value){if(key==='maltrace.personal.v4')throw new DOMException('Synthetic quota failure','QuotaExceededError');return window.originalSetItem.call(this,key,value)};
    });
    await save.click();assert.match(await p.locator('#save-status').textContent(),/Not saved in this browser/);
    const retry=p.getByRole('button',{name:'Retry saving report',exact:true});assert.equal(await retry.isEnabled(),true);
    await p.evaluate(()=>{Storage.prototype.setItem=window.originalSetItem});await retry.click();
    assert.equal(await p.getByRole('button',{name:'Saved to My library'}).isEnabled(),false);
    assert.equal(await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.personal.v4'))[0].provenance),'cape-verified');
   await gallery.getByRole('button',{name:'Open Screenshot 1'}).click();
   await p.waitForFunction(()=>document.getElementById('sandbox-image-full').naturalWidth===960);
   assert.equal(screenshotRequests,1);
   assert.equal((await fetch(base+'/api/analysis/00000000-0000-0000-0000-000000000000/screenshots')).status,404);
   assert.equal((await fetch(base+path,{headers:{'sec-fetch-site':'cross-site'}})).status,403);
   assert.equal((await fetch(base+path+'/23')).status,404);
   await p.getByRole('button',{name:'Close screenshot'}).click();
   assert.equal(await gallery.getByRole('button',{name:'Open Screenshot 5'}).count(),0);
   await gallery.getByRole('button',{name:'Next screenshots'}).click();
   await gallery.getByRole('button',{name:'Open Screenshot 5'}).waitFor();
   assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   // V40: the same task's frames appear in the Sandbox workspace with CAPE provenance.
   await p.getByRole('link',{name:'Go to investigation workspace'}).click();
   const workspace=p.locator('#sandbox-root');
   await workspace.getByText(/Observed · CAPE lab task run from MalTrace/).waitFor();
   await workspace.locator('.sb-stage figcaption').getByText(/Captured by CAPE/).waitFor();
   assert.match(await workspace.locator('.sb-stage figcaption').textContent(),/Screenshot 1 of \d+.*Capture time not documented/);
   assert.equal(await workspace.getByText('Synthetic demonstration · illustrative image, not observed sandbox evidence').count(),0);
   await p.evaluate(()=>{location.hash='#run-title'});

   badReport=true;
   const upload=await fetch(base+'/api/analyze',{method:'POST',headers:{origin:base,'content-type':'application/octet-stream'},body:fakeExe});
   const second=await upload.json();assert.equal(upload.status,202);
   assert.doesNotMatch(submission,/interactive=1/);
   assert.equal((await fetch(base+'/api/analysis/'+second.key)).status,502);
   assert.equal((await fetch(base+'/api/analysis/'+second.key+'/screenshots')).status,409);
   assert.equal(screenshotRequests,1);
   badReport=false;
   const third=await (await fetch(base+'/api/analyze',{method:'POST',headers:{origin:base,'content-type':'application/octet-stream'},body:fakeExe})).json();
   assert.equal((await fetch(base+'/api/analysis/'+third.key)).status,200);
    const empty=await fetch(base+'/api/analysis/'+third.key+'/screenshots');
    assert.deepEqual(await empty.json(),{frames:[],limited:false});
    // A saved verified task can reopen its archived frames without calling the old task URL.
    await p.waitForFunction(()=>[...sandboxSessions.values()].some(session=>session.frameSave&&session.frames[0]?.sha256));
    await p.evaluate(()=>Promise.all([...sandboxSessions.values()].map(session=>session.frameSave)));
    await p.route('**/api/analysis/**/screenshots**',route=>route.abort());
    await p.goto(base+'/#sandbox-title');await p.reload();
    await workspace.locator('.sb-stage figcaption').getByText(/Retrieved from the verified CAPE task/).waitFor();
    assert.match(await workspace.locator('.sb-stage img').getAttribute('src'),/^blob:/);
    assert.deepEqual(external,[]);assert.deepEqual(errors,[]);
   console.log('PASS: synthetic gallery; per-job interactive console and browser input against mock CAPE; report validation, bounded screenshot retrieval, and access checks.');
 }finally{await browser?.close();server.kill();cape.close()}
})().catch(e=>{console.error(e);cape.close();process.exitCode=1});
