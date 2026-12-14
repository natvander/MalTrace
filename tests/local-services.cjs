const assert=require('node:assert/strict');
const {test}=require('node:test');
const {mkdtemp,readFile,readdir,rm,writeFile}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
const {setTimeout:delay}=require('node:timers/promises');
const services=import('../server/local-services.mjs');

async function workspace(t){
  const path=await mkdtemp(join(tmpdir(),'maltrace-v39-test-'));
  t.after(()=>rm(path,{recursive:true,force:true}));
  return path;
}
test('hardware thresholds and monitor report Local, Remote, and low-memory Remote',async()=>{
  const {createHardware,defaults,MiB}=await services;
  let ram=4096*MiB,idle=500,user=500;
  const system={cpus:()=>Array.from({length:8},()=>({times:{idle,user}})),freemem:()=>ram,
    totalmem:()=>16384*MiB,statfs:async()=>({blocks:65536,bsize:MiB,bavail:32768})};
  const read=createHardware('fixture-volume',system);
  const first=await read(defaults);
  assert.equal(first.recommendation,'local');assert.equal(first.cpu,null);assert.equal(first.cores,8);
  assert.equal(first.disk.free,32768*MiB);
  idle+=20;user+=80;
  assert.equal((await read({...defaults,localCores:16})).recommendation,'remote');
  idle+=30;user+=70;ram=128*MiB;
  const low=await read(defaults);
  assert.equal(low.recommendation,'remote');assert.equal(low.lowMemory,true);assert.equal(low.cpu,70);
  system.statfs=async()=>{throw Error('Missing volume')};
  ram=4096*MiB;assert.equal((await read(defaults)).recommendation,'remote');
});
test('dependencies detect missing paths, preserve approved configuration, and read Ghidra metadata',async t=>{
  const {openSettings,createDependencies}=await services;
  const {mkdir}=require('node:fs/promises');
  const root=await workspace(t), dir=join(root,'support');
  await mkdir(dir);await mkdir(join(root,'Ghidra'));
  const launcher=join(dir,process.platform==='win32'?'analyzeHeadless.bat':'analyzeHeadless');
  await writeFile(launcher,'synthetic launcher, never executed',{mode:0o755});
  await writeFile(join(root,'Ghidra','application.properties'),'application.version=12.1.3\n');
  const settings=await openSettings(root);
  const check=createDependencies(settings.paths,process.env,process.env);
  const absent=join(root,process.platform==='win32'?'capa.exe':'capa');
  assert.equal((await check.check('capa',absent)).status,'Unavailable');
  await assert.rejects(settings.update({}, {ghidra:'relative'}),{status:400});
  await settings.update({performance:true,interval:1000},{ghidra:launcher,capa:absent});
  assert.deepEqual((await check.check('ghidra')).version,'12.1.3');
  const restored=await openSettings(root);
  assert.equal(restored.paths.ghidra,launcher);assert.equal(restored.values.performance,true);
  await restored.update({}, {ghidra:''});assert.equal(restored.paths.ghidra,undefined);
});
test('queue bounds pending/running work, cancels a child, times out, and refuses low resources',async()=>{
  const {createQueue,runTool,defaults,MiB}=await services;
  let availableRam=4096*MiB;
  const values={...defaults};
  const queue=createQueue(values,async()=>({availableRam,disk:{free:4096*MiB}}));
  let started;
  const ready=new Promise(resolve=>{started=resolve});
  const active=queue.reserve(1).submit('Decompile',signal=>{
    started();return runTool(process.execPath,['-e','setInterval(()=>{},500)'],{env:process.env,signal,timeout:10000,maxBuffer:4096});
  });
  const inactive=queue.reserve(1).submit('Assembly',()=>assert.fail('Cancelled pending job ran'));
  const pending=assert.rejects(inactive.result,{status:409});
  const running=assert.rejects(active.result,{status:409});
  await ready;
  assert.deepEqual(queue.list().map(job=>job.state),['Pending','Running']);
  assert.throws(()=>queue.reserve(61*MiB),{status:429});
  assert.equal(queue.cancel(inactive.id),true);await pending;
  assert.equal(queue.cancel(active.id),true);await running;
  assert.deepEqual(queue.list().map(job=>job.state),['Cancelled','Cancelled']);
  const complete=queue.reserve(1).submit('Assembly',async()=>42);
  assert.equal(await complete.result,42);
  availableRam=64*MiB;
  const low=queue.reserve(1).submit('Assembly',()=>assert.fail('Low-memory job ran'));
  await assert.rejects(low.result,/available RAM/);
  availableRam=4096*MiB;values.timeout=.05;
  const timeout=queue.reserve(1).submit('Assembly',signal=>delay(3000,undefined,{signal}));
  await assert.rejects(timeout.result,{status:504});
  assert.deepEqual(queue.list().slice(0,3).map(job=>job.state),['Failed','Failed','Completed']);
});
test('cache survives restart, keys on bytes/tool/config, rejects changed schemas, and clears',async t=>{
  const {createCache,defaults}=await services;
  const root=await workspace(t), signal=new AbortController().signal;
  let cache=createCache(root,defaults), runs=0;
  const use=(bytes='pe',rva='1000',version='v1')=>cache.use('Decompile',Buffer.from(bytes),{rva},[version],signal,()=>{},async()=>({run:++runs}));
  assert.deepEqual(await use(),{run:1});
  cache=createCache(root,defaults);
  assert.deepEqual(await use(),{run:1});
  assert.equal((await cache.summary()).hits,1);
  const file=join(root,'cache',(await readdir(join(root,'cache'))).find(name=>name!=='history.json'));
  const entry=JSON.parse(await readFile(file,'utf8'));entry.schema=0;await writeFile(file,JSON.stringify(entry));
  assert.deepEqual(await use(),{run:2});
  assert.deepEqual(await use('pe','1000','v2'),{run:3});
  assert.deepEqual(await use('pe','2000'),{run:4});
  assert.deepEqual(await use('other'),{run:5});
  const stats=await cache.summary();
  assert.equal(stats.entries,4);assert.ok(stats.bytes>0);assert.equal(stats.history.length,6);
  await cache.clear();assert.deepEqual(await cache.summary(),{entries:0,bytes:0,hits:0,history:[]});
});
test('cache obeys a lower disk budget before the first lookup after restart',async t=>{
  const {createCache,defaults,MiB}=await services;
  const root=await workspace(t), signal=new AbortController().signal;
  const cache=createCache(root,{...defaults,cacheMiB:16});
  const use=(store,input,work)=>store.use('Decompile',Buffer.from(input),{},['test-tool'],signal,()=>{},work);
  const payload={text:'x'.repeat(5*MiB)};
  await use(cache,'old',async()=>payload);
  await delay(25);
  await use(cache,'recent',async()=>payload);
  const reopened=createCache(root,{...defaults,cacheMiB:8});
  assert.deepEqual(await use(reopened,'old',async()=>({text:'regenerated'})),{text:'regenerated'});
  assert.ok((await reopened.summary()).bytes<=8*MiB);
});
test('remote profile names cannot persist known tokens and Forget always clears credentials',async t=>{
  const {openRemote}=await import('../server/remote-reports.mjs');
  const root=await workspace(t), remote=await openRemote(root,()=>{});
  const token='synthetic_qa_credential_fixture',url='https://192.168.1.20/apiv2/';
  await assert.rejects(remote.edit({name:token,url,token}),{status:400});
  const id=await remote.edit({name:'Fixture',url,token});
  await assert.rejects(remote.edit({id,name:'Fixture '+token,url}),{status:400});
  await remote.edit({id,name:'Fixture',url,token,clearToken:true});
  assert.equal(remote.list()[0].hasCredential,false);
  assert.doesNotMatch(await readFile(join(root,'remote-connections.json'),'utf8'),new RegExp(token));
  assert.equal((await openRemote(root,()=>{})).list()[0].hasCredential,false);
});
test('HTTP static analysis can be cancelled from the queue and removes its working files',{timeout:20000},async t=>{
  const {spawn}=require('node:child_process');
  const {once}=require('node:events');
  const {createServer}=require('node:net');
  const {mkdir,access}=require('node:fs/promises');
  const {delimiter,dirname,resolve}=require('node:path');
  const root=await workspace(t), work=join(root,'temp'), win=process.platform==='win32';
  await mkdir(work);
  const stub=join(root,'hold.cjs'), wrapper=win?join(root,'headless.bat'):stub;
  await writeFile(stub,"#!/usr/bin/env node\nrequire('node:fs').writeFileSync('fixture-running', 'ready'); setInterval(()=>{},1000);\n",{mode:0o755});
  if(win)await writeFile(wrapper,'@echo off\r\nnode "%~dp0hold.cjs"\r\n');
  const reservation=createServer().listen(0,'127.0.0.1');
  await once(reservation,'listening');
  const port=reservation.address().port;
  await new Promise(resolve=>reservation.close(resolve));
  const base='http://127.0.0.1:'+port;
  const env={...process.env,MALTRACE_PORT:String(port),MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',
    MALTRACE_DATA_DIR:join(root,'data'),MALTRACE_GHIDRA_HEADLESS:wrapper,TMP:work,TEMP:work,TMPDIR:work, JAVA_HOME:join(root,'no-jdk')};
  for(const key of Object.keys(env))if(key.toUpperCase()==='PATH')delete env[key];
  env.PATH=[dirname(process.execPath),process.env.PATH].filter(Boolean).join(delimiter);
  const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env,stdio:['ignore','pipe','inherit']});
  const closed=once(server,'close');
  try{
    await Promise.race([once(server.stdout,'data'),closed.then(()=>{throw Error('Server exited early')})]);
    const pe=Buffer.alloc(512);
    pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);
    const result=fetch(base+'/api/decompile',{method:'POST',headers:{origin:base,'content-type':'application/octet-stream','x-maltrace-rva':'1000'},body:pe});
    let running=false;
    for(let attempt=0;attempt<80&&!running;attempt++){
      const entries=await readdir(work);
      for(const entry of entries)if(await access(join(work,entry,'fixture-running')).then(()=>true,()=>false))running=true;
      if(!running)await delay(80);
    }
    assert.ok(running,'The fake analyzer did not start.');
    const {jobs:[job]}=await fetch(base+'/api/queue').then(res=>res.json());
    assert.equal(job.state,'Running');
    const cancelled=await fetch(base+'/api/queue/cancel',{method:'POST',headers:{origin:base,'content-type':'application/json'},body:JSON.stringify({id:job.id})});
    assert.equal(cancelled.status,200);assert.equal((await result).status,409);
    assert.deepEqual(await readdir(work),[]);
    const {jobs:[done]}=await fetch(base+'/api/queue').then(res=>res.json());
    assert.equal(done.state,'Cancelled');
  }finally{server.kill();await closed}
});
