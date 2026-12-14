// Demo & Validation Suite 2.0: the benign PE fixtures through MalTrace's real local analysis endpoints.
// objdump disassembly runs when GNU objdump is available (MALTRACE_OBJDUMP or the MSYS2 default path).
// Ghidra (code index + decompilation) is slow and runs only with MT_GHIDRA=1 and MALTRACE_GHIDRA_HEADLESS set.
//   node tests/demo-pe-tools.cjs
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync,existsSync,mkdtempSync,rmSync}=require('node:fs');
const {join,resolve}=require('node:path');
const {tmpdir}=require('node:os');
(async()=>{
 const root=resolve(__dirname,'..'),bin=join(root,'fixtures/pe/bin');
 if(!existsSync(join(bin,'fixture-x64-debug.exe'))){console.log('SKIP: build the fixtures first (bash fixtures/pe/build.sh).');return}
 const objdump=process.env.MALTRACE_OBJDUMP||'C:\\msys64\\ucrt64\\bin\\objdump.exe';
 const ghidra=process.env.MT_GHIDRA==='1'?process.env.MALTRACE_GHIDRA_HEADLESS:'';
 const port=process.env.MT_TEST_PORT||'21320',origin='http://127.0.0.1:'+port,data=mkdtempSync(join(tmpdir(),'maltrace-pe-'));
 const env={...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_DATA_DIR:data,MALTRACE_OBJDUMP:existsSync(objdump)?objdump:'',MALTRACE_GHIDRA_HEADLESS:ghidra||''};
 const server=spawn(process.execPath,[join(root,'server','server.mjs')],{env,stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');const done=[];
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([c])=>{throw Error('Server exited: '+c)})]);
  const post=async(path,bytes,headers={})=>{const r=await fetch(origin+path,{method:'POST',headers:{origin,'content-type':'application/octet-stream',...headers},body:bytes});return {status:r.status,body:await r.json()}};
  // Section table: find .text for a byte window at a known address.
  const section=(b,name)=>{const pe=b.readUInt32LE(60),n=b.readUInt16LE(pe+6),opt=b.readUInt16LE(pe+20),x64=b.readUInt16LE(pe+24)===0x20b,base=x64?b.readBigUInt64LE(pe+24+24):BigInt(b.readUInt32LE(pe+24+28));
   for(let i=0;i<n;i++){const o=pe+24+opt+i*40;if(b.toString('latin1',o,o+8).replace(/\0+$/,'')===name)return {va:b.readUInt32LE(o+12),raw:b.readUInt32LE(o+20),base,x64}}};
  for(const name of ['fixture-x64-debug.exe','fixture-x86-release.exe']){
   const b=readFileSync(join(bin,name)),t=section(b,'.text');assert.ok(t,name+' has .text');
   const window=b.subarray(t.raw,t.raw+256),address='0x'+(t.base+BigInt(t.va)).toString(16);
   const r=await post('/api/disassembly',window,{'x-maltrace-arch':t.x64?'x64':'x86','x-maltrace-address':address});
   if(!existsSync(objdump)){assert.equal(r.status,503);done.push(name+' objdump unavailable (503 reported)');continue}
   assert.equal(r.status,200,JSON.stringify(r.body));
   assert.ok(r.body.instructions.length>20,name+' decoded '+r.body.instructions.length+' instructions');
   done.push(name+': objdump decoded '+r.body.instructions.length+' instructions at '+address);
  }
  if(ghidra){
   const b=readFileSync(join(bin,'fixture-x64-debug.exe'));let t=Date.now();
   const idx=await post('/api/code-index',b);assert.equal(idx.status,200,JSON.stringify(idx.body));
   const text=JSON.stringify(idx.body);for(const f of ['insertion_sort','binary_search','inventory_total','normalize_word'])assert.match(text,new RegExp(f),'Ghidra indexed '+f);
   done.push('Ghidra code index in '+(Date.now()-t)+' ms');
   const fn=(idx.body.functions||[]).find(f=>/^main$/.test(f.name||''));assert.ok(fn,'main in index');
   const rva=(fn.rva??fn.address??'').toString(16).replace(/^0x/,'');t=Date.now();
   const dec=await post('/api/decompile',b,{'x-maltrace-rva':rva});assert.equal(dec.status,200,JSON.stringify(dec.body));
   assert.match(JSON.stringify(dec.body),/inventory_add|insertion_sort|printf/,'decompiled main calls the fixture functions');
   done.push('Ghidra decompiled main in '+(Date.now()-t)+' ms');
  }else done.push('Ghidra skipped (set MT_GHIDRA=1 and MALTRACE_GHIDRA_HEADLESS)');
  console.log('PASS: benign PE fixtures through MalTrace local analysis: '+done.join('; ')+'.');
 }finally{server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
