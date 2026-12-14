const assert=require('node:assert/strict');
const {createServer}=require('node:http');
const {createHash}=require('node:crypto');
const {spawn,spawnSync}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,writeFile,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {delimiter,dirname,join,resolve}=require('node:path');
const test=require('node:test');
const {setTimeout:delay}=require('node:timers/promises');

const entry=resolve(__dirname,'../server/server.mjs');
const token='synthetic_cape_test_token_only';
const local='127.0.0.1';
const win=process.platform==='win32';
const pe=Buffer.alloc(512);
pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);
const sha256=createHash('sha256').update(pe).digest('hex');
const writeJson=(res,data,status=200)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(data));

function childEnv(extra){
 const env={};
 for(const key of ['SystemRoot','WINDIR','COMSPEC','PATHEXT','TEMP','TMP','TMPDIR']){
   if(process.env[key]!==undefined)env[key]=process.env[key];
 }
 env.PATH=[dirname(process.execPath),process.env.PATH].filter(Boolean).join(delimiter);
 return {...env,MALTRACE_CAPE_TOKEN:token,...extra};
}
async function listen(server){
 const listening=once(server,'listening');
 server.listen(0,local);
 await listening;
 return server.address().port;
}
async function close(server){
 if(!server.listening)return;
 const closed=once(server,'close');
 server.close();server.closeAllConnections();
 await closed;
}

test('CAPE configuration rejects off-host HTTP without contacting it',()=>{
 const out=spawnSync(process.execPath,[entry],{encoding:'utf8',timeout:5000,
   env:childEnv({MALTRACE_CAPE_URL:'http://192.168.23.24/apiv2/'})});
 assert.ifError(out.error);
 assert.equal(out.status,1);
 assert.match(out.stderr,/HTTPS.*\/apiv2\/.*HTTP is allowed only on .*loopback/);
 assert.doesNotMatch(out.stderr,new RegExp(token));
});

test('loopback CAPE is replayable and the fake analyzer gets only allowlisted environment', {timeout:25000}, async t=>{
 const workspace=await mkdtemp(join(tmpdir(),'maltrace-server-test-'));
 const fakeNode=join(workspace,'fake-headless.cjs');
 const fakeGhidra=win?join(workspace,'fake-headless.bat'):fakeNode;
 let child,childClosed,submissionCount=0,viewCount=0,reportCount=0,screenshotCount=0;
 let startReport;
 const reportStarted=new Promise(resolve=>{startReport=resolve});
 const cape=createServer(async(req,res)=>{
   if(req.headers.authorization!=='Token '+token)return writeJson(res,{error:true},401);
   if(req.method==='POST'&&req.url==='/apiv2/tasks/create/file/'){
     for await(const _ of req){} // Consume only the invented PE sent to this mock.
     return writeJson(res,{data:{task_ids:[++submissionCount]}});
   }
   const match=req.url.match(/^\/apiv2\/tasks\/(view|get\/report|get\/screenshot)\/([1-3])\/$/);
   if(req.method!=='GET'||!match)return writeJson(res,{error:true},404);
   const [,route,id]=match;
   if(route==='view'){
     viewCount++;
     return writeJson(res,{data:{task:{status:id==='2'?'failed_reporting':'reported'}}});
   }
   if(route==='get/screenshot'){
     screenshotCount++;
     return writeJson(res,{error:true,error_value:'No screenshots created for task '+id});
   }
   reportCount++;
   if(id==='1'&&reportCount===1){
     res.writeHead(200,{'Content-Type':'application/json'}).write('{"target":');
     startReport(res);
     return;
   }
   return writeJson(res,{target:{file:{sha256:id==='3'?'0'.repeat(64):sha256}},revision:reportCount});
 });
 t.after(async()=>{
   if(child){child.kill();await childClosed;}
   await close(cape);
   await rm(workspace,{force:true,recursive:true});
 });
 await writeFile(fakeNode,`#!/usr/bin/env node
const assert=require('node:assert/strict');
const {writeFileSync}=require('node:fs');
for(const key of ['MALTRACE_CAPE_URL','MALTRACE_CAPE_TOKEN','CAPE_TOKEN','NODE_OPTIONS','JAVA_TOOL_OPTIONS']){
 assert.equal(process.env[key],undefined,key);
}
assert.ok(process.env.PATH);
assert.equal(process.env.JAVA_HOME,${JSON.stringify(workspace)});
const args=process.argv.slice(2),i=args.indexOf('-postScript');
assert.equal(args[i+1],'MalTraceDecompile.java');
writeFileSync(args[i+3],'OK\\ndGVzdA==\\n1000\\ncmV0\\ncmV0dXJuOw==\\n');
`,{mode:0o700});
 if(win)await writeFile(fakeGhidra,'@echo off\r\nnode "%~dp0fake-headless.cjs" %*\r\nexit /b %errorlevel%\r\n');

 const capePort=await listen(cape);
 const reservation=createServer();
 const port=await listen(reservation);
 await close(reservation);
 const base='http://'+local+':'+port;
 child=spawn(process.execPath,[entry],{stdio:['ignore','pipe','inherit'],env:childEnv({
   MALTRACE_PORT:String(port),MALTRACE_CAPE_URL:'http://'+local+':'+capePort+'/apiv2/',
   MALTRACE_GHIDRA_HEADLESS:fakeGhidra,JAVA_HOME:workspace,CAPE_TOKEN:'synthetic_secret',
   NODE_OPTIONS:'--no-warnings',JAVA_TOOL_OPTIONS:'synthetic_option'
 })});
 childClosed=once(child,'close');
 await Promise.race([once(child.stdout,'data'),childClosed.then(([code])=>{throw Error('Server exited: '+code)})]);
 const get=(path,options)=>fetch(base+path,{signal:AbortSignal.timeout(4000),...options});
 const post=(path,headers={})=>get(path,{method:'POST',headers:{origin:base,'content-type':'application/octet-stream',...headers},body:pe});
 async function submit(){
   const res=await post('/api/analyze');
   assert.equal(res.status,202);
   const job=await res.json();
   assert.equal(job.sha256,sha256);
   return '/api/analysis/'+job.key;
 }

 const decompile=await post('/api/decompile',{'x-maltrace-rva':'1000'});
 const decompiled=await decompile.json();
 assert.equal(decompile.status,200,JSON.stringify(decompiled));
 assert.equal(decompiled.pseudocode,'return;');
 const path=await submit();
 const first=get(path);
 const upstream=await Promise.race([reportStarted,first.then(()=>{throw Error('Poll finished before report started')})]);
 assert.equal((await get(path)).status,429);
 assert.equal((await post('/api/analyze')).status,409);
 assert.equal((await get(path+'/screenshots')).status,409);
 upstream.destroy();
 assert.equal((await first).status,503);

 // CAPE is terminal now, even though MalTrace has not verified a report.
 const failed=await submit();
 assert.deepEqual(await (await get(failed)).json(),{state:'failed'});
 assert.deepEqual(await (await get(failed)).json(),{state:'failed'});
 assert.equal(viewCount,2);
 const throttled=await get(path);
 assert.equal(throttled.status,429);
 await delay(Number(throttled.headers.get('Retry-After'))*1000+50);
 const recovered=await get(path);
 assert.equal(recovered.status,200);
 assert.deepEqual(await recovered.json(),{state:'done',report:{target:{file:{sha256}},revision:2}});
 assert.deepEqual(await (await get(path+'/screenshots')).json(),{frames:[],limited:false});
 assert.equal(screenshotCount,1);

 const cooldown=await get(path);
 assert.equal(cooldown.status,429);
 await delay(Number(cooldown.headers.get('Retry-After'))*1000+50);
 const replay=await get(path);
 assert.equal(replay.status,200);
 assert.deepEqual(await replay.json(),{state:'done',report:{target:{file:{sha256}},revision:3}});
 assert.equal(viewCount,2);
 assert.equal(submissionCount,2);

 const wrong=await submit();
 const mismatch=await get(wrong);
 assert.equal(mismatch.status,502);
 assert.match((await mismatch.json()).error,/SHA-256 does not match/);
 assert.equal((await get(wrong+'/screenshots')).status,409);
 assert.equal(screenshotCount,1);
 assert.equal((await get('/api/analysis/00000000-0000-0000-0000-000000000000')).status,404);
 assert.equal((await get(path,{headers:{'sec-fetch-site':'cross-site'}})).status,403);
});
