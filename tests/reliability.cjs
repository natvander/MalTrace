// V56 negative tests: unavailable tools, malformed requests and a remote server that refuses connections. The server
// must answer each with a bounded, path-free error and keep serving. No real tool or network beyond loopback is used.
const test=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createServer}=require('node:net');
const {mkdtemp,rm,readFile}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');

const entry=resolve(__dirname,'../server/server.mjs');
const freePort=()=>new Promise(ok=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>ok(p))})});

test('unavailable tools, malformed requests and refused remote connections fail cleanly',{timeout:60000},async t=>{
 const data=await mkdtemp(join(tmpdir(),'mt56-rel-'));
 const missing=join(data,'no-such-tool.exe');
 const port=await freePort(),base='http://127.0.0.1:'+port;
 const child=spawn(process.execPath,[entry],{env:{...process.env,MALTRACE_PORT:String(port),MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',
   MALTRACE_GHIDRA_HEADLESS:missing,MALTRACE_OBJDUMP:missing,MALTRACE_YARA:missing,MALTRACE_REMOTE_LOOPBACK:'1'},stdio:['ignore','pipe','inherit']});
 const closed=once(child,'close');
 t.after(async()=>{child.kill();await closed.catch(()=>{});await rm(data,{recursive:true,force:true})});
 let out='';child.stdout.on('data',d=>{out+=d});
 const code=await Promise.race([new Promise(ok=>{const look=()=>{const m=out.match(/Tool configuration code \(Settings\): ([a-f0-9-]{36})/);if(m)ok(m[1]);else setTimeout(look,30)};look()}),
   closed.then(([c])=>{throw Error('Server exited: '+c)})]);
 const req=(path,{method='GET',headers={},body}={})=>fetch(base+path,{method,headers:{origin:base,...headers},body,signal:AbortSignal.timeout(15000)});
 const json=(path,obj)=>req(path,{method:'POST',headers:{'content-type':'application/json'},body:typeof obj==='string'?obj:JSON.stringify(obj)});
 const noPath=async(res,label)=>{const text=await res.text();assert.ok(!text.includes(data)&&!/[A-Za-z]:\\\\/.test(text),label+' must not echo local paths: '+text);return text};

 // Dependency check: every missing tool is reported unavailable, none as Ready. (Settings shows the local user the
 // configured paths on purpose; analysis errors below must not.)
 const deps=await json('/api/dependencies',{});
 assert.equal(deps.status,200);
 const tools=(await deps.json()).tools;
 for(const id of ['ghidra','objdump','yara'])if(tools[id])assert.notEqual(tools[id].status,'Ready',id+' must not be Ready when its executable is missing');

 // Analysis endpoints without their tool: a clear error, never a crash or a hang.
 const pe=await readFile(resolve(__dirname,'../fixtures/pe/bin/fixture-x64-release.exe'));
 const bin=(path,extra)=>req(path,{method:'POST',headers:{'content-type':'application/octet-stream',...extra},body:pe});
 for(const [path,headers,label] of [['/api/decompile',{'x-maltrace-rva':'1000'},'Decompile'],['/api/code-index',{},'Code index']]){
   const res=await bin(path,headers);
   assert.ok(res.status>=400&&res.status<600&&res.status!==500,label+' without Ghidra returned '+res.status);
   const body=JSON.parse(await noPath(res,label));assert.equal(typeof body.error,'string');assert.ok(body.error.length<300);
 }
 const dis=await req('/api/disassembly',{method:'POST',headers:{'content-type':'application/octet-stream','x-maltrace-arch':'x64','x-maltrace-address':'0x1000'},body:pe.subarray(0,64)});
 assert.ok(dis.status>=400&&dis.status!==500,'Assembly without objdump returned '+dis.status);await noPath(dis,'Assembly');
 const rules=Buffer.from('rule demo { strings: $a = "MZ" condition: $a }');
 const yara=await req('/api/yara',{method:'POST',headers:{'content-type':'application/octet-stream','x-maltrace-rules-length':String(rules.length)},body:Buffer.concat([rules,pe])});
 assert.ok(yara.status>=400&&yara.status!==500,'YARA without a scanner returned '+yara.status);await noPath(yara,'YARA');

 // Malformed and hostile requests.
 assert.equal((await json('/api/settings','{not json')).status,400);
 assert.equal((await json('/api/settings','[1,2]')).status,400);
 assert.equal((await json('/api/settings',{values:{timeout:'soon'}})).status,400);
 assert.equal((await json('/api/settings',{paths:{ghidra:'C:\\x'}})).status,403,'tool paths need the terminal code');
 assert.equal((await req('/api/settings',{method:'POST',headers:{'content-type':'text/plain'},body:'{}'})).status,403);
 assert.equal((await fetch(base+'/api/settings',{method:'POST',headers:{origin:'http://evil.example','content-type':'application/json'},body:'{}'})).status,403);
 assert.equal((await bin('/api/decompile',{'x-maltrace-rva':'zz'})).status,400);
 assert.equal((await req('/api/decompile',{method:'POST',headers:{'content-type':'application/octet-stream','x-maltrace-rva':'1000'},body:Buffer.alloc(40)})).status,413);
 assert.equal((await req('/api/no-such-endpoint')).status>=400,true);

 // Remote server that refuses connections: the test reports the failure and the server keeps working.
 const dead=await freePort();
 const prof=await json('/api/remote/profile',{approval:code,name:'Unreachable mock',url:'http://127.0.0.1:'+dead+'/apiv2/',token:'synthetic_token_value'});
 const profText=await prof.text();
 assert.equal(prof.status,200,profText);
 assert.ok(!profText.includes('synthetic_token_value'),'tokens are never echoed');
 const id=JSON.parse(profText).id;
 const started=Date.now();
 const probe=await json('/api/remote/test',{id});
 const probeText=await probe.text();
 assert.ok(probe.status>=400&&probe.status!==500,'refused connection returned '+probe.status+' '+probeText);
 assert.ok(!probeText.includes('synthetic_token_value'));
 assert.ok(Date.now()-started<14000,'a refused connection fails fast');
 const imp=await json('/api/remote/import',{id,task:1});
 assert.ok(imp.status>=400&&imp.status!==500,'import from a refused connection returned '+imp.status);
 assert.ok(!(await imp.text()).includes('synthetic_token_value'));

 // Still serving.
 assert.equal((await req('/')).status,200);
 assert.equal((await req('/api/settings')).status,200);
});
