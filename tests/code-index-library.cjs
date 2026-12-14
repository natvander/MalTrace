// V45 reusable code indexes: indexes made by Automatic Code Compare are kept in IndexedDB by SHA-256, survive a
// reload, are reused without another /api/code-index request (Automatic Code Compare and Static Workbench), feed a
// separate "Code similarity" panel in Compare, and damaged records are ignored. Synthetic PEs, never executed;
// Ghidra is a test launcher.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,writeFile,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {delimiter,dirname,join,resolve}=require('node:path');
const {createHash}=require('node:crypto');
const {chromium}=require('playwright');

function syntheticPE(marker){
 const pe=Buffer.alloc(2048),opt=0x98,section=opt+240;
 pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);pe.writeUInt16LE(34404,132);
 pe.writeUInt16LE(1,134);pe.writeUInt16LE(240,148);pe.writeUInt16LE(0x20b,opt);pe.writeUInt32LE(0x1000,opt+16);
 pe.writeBigUInt64LE(0x140000000n,opt+24);pe.writeUInt32LE(16,opt+108);
 pe.write('.text',section);pe.writeUInt32LE(0x800,section+8);pe.writeUInt32LE(0x1000,section+12);
 pe.writeUInt32LE(0x600,section+16);pe.writeUInt32LE(0x200,section+20);pe.writeUInt32LE(0x60000020,section+36);
 for(let i=0;i<0x100;i++)pe[0x300+i]=(i*73+marker)&255;
 return pe;
}

(async()=>{
 const workspace=await mkdtemp(join(tmpdir(),'mt45-test-'));
 const windows=process.platform==='win32';
 const launcherScript=join(workspace,'test-launcher.mjs'),fake=windows?join(workspace,'test-launcher.bat'):launcherScript;
 const sample=syntheticPE(1),reference=syntheticPE(2);
 const hash=b=>createHash('sha256').update(b).digest('hex');
 let server,browser,closed;
 try{
  await writeFile(launcherScript,`#!/usr/bin/env node
import {writeFileSync,readFileSync} from 'node:fs';
const a=process.argv.slice(2), i=a.indexOf('-postScript');
if(a[i+1]!=='MalTraceIndex.java'||!readFileSync(a[a.indexOf('-import')+1]).subarray(0,2).equals(Buffer.from('MZ')))process.exit(2);
const enc=s=>Buffer.from(s).toString('base64');
const code=['PUSH RBP','MOV RBP,RSP','MOV EAX,4','ADD EAX,2','CMP EAX,9','POP RBP','RET'];
writeFileSync(a[i+2],['OK','F|1000|0|0|'+enc('test_worker'),...code.map((x,n)=>'I|'+(0x140001000+n).toString(16)+'|'+enc(x))].join('\\n'));
`,{mode:0o700});
  if(windows)await writeFile(fake,'@echo off\r\nnode "%~dp0test-launcher.mjs" %*\r\nexit /b %errorlevel%\r\n');
  const port=process.env.MT_TEST_PORT||'21110',base='http://127.0.0.1:'+port;
  const env={...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:fake,MALTRACE_DATA_DIR:join(workspace,'data')};
  for(const key of Object.keys(env))if(key.toUpperCase()==='PATH')delete env[key];
  env.PATH=[dirname(process.execPath),process.env.PATH].filter(Boolean).join(delimiter);
  server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env,stdio:['ignore','pipe','inherit']});
  closed=once(server,'close');
  await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Server startup failed')})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(8000);
  await p.addInitScript(()=>{localStorage.setItem('maltrace.setup.seen.v1','1');localStorage.setItem('maltrace.compare.view.v1','detailed')});
  const errors=[],ext=[];let indexed=0;p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{
    const url=r.request().url();
    if(!url.startsWith(base+'/')){ext.push(url);return r.abort()}
    if(url===base+'/api/code-index')indexed++;
    return r.continue();
  });
  const file=(name,buffer)=>({name,mimeType:'application/octet-stream',buffer});
  const result=p.locator('#auto-result'),saved=p.locator('#auto-saved');
  const openAuto=async()=>{await p.goto(base+'/#compare-title');if(await p.locator('#auto-compare-tool').getAttribute('open')===null)await p.locator('#auto-compare-tool > summary').click()};

  // 1. Compare before any index exists: the panel says unavailable and never implies "no similarity".
  const cape=(name,sha)=>({target:{file:{name,sha256:sha}},behavior:{processes:[{process_name:name,process_id:5,parent_id:1}]}});
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([{name:'s.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape('sample.exe',hash(sample))))},
    {name:'r.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape('reference.exe',hash(reference))))}]);
  await p.getByText('2 reports processed.',{exact:true}).waitFor();
  await p.locator('#query').selectOption({label:'sample.exe'});
  const panel=p.locator('#detail').getByRole('region',{name:'Code similarity'});
  await panel.getByText(/Code index unavailable for sample\.exe and reference\.exe/).waitFor();
  assert.match(await panel.textContent(),/not evidence that the code differs/);
  const scoreBefore=await p.locator('#detail .compare-metrics').first().textContent();

  // 2. Index both through Automatic Code Compare (two Ghidra requests); both are saved.
  await openAuto();
  await saved.getByText('Saved code indexes (0)').waitFor();
  await p.locator('#auto-refs').setInputFiles(file('reference.exe',reference));
  await result.getByText(/1 indexed reference.*saved in this browser/).waitFor();
  await p.locator('#auto-sample').setInputFiles(file('sample.exe',sample));
  await result.getByRole('heading',{name:'reference.exe · 100% code similarity'}).waitFor();
  await saved.getByText('Saved code indexes (2)').waitFor();
  assert.equal(indexed,2);

  // 3. After a reload, saved indexes compare again with no new request.
  await p.reload();await openAuto();
  await saved.getByText('Saved code indexes (2)').waitFor();
  await saved.locator('summary').click();
  await saved.getByRole('button',{name:'Use as reference: reference.exe'}).click();
  await saved.getByRole('button',{name:'Use as sample: sample.exe'}).click();
  await result.getByRole('heading',{name:'reference.exe · 100% code similarity'}).waitFor();
  assert.match(await result.textContent(),/test_worker.*RVA 0x1000/s);
  await saved.getByRole('button',{name:'Use as reference: reference.exe'}).click();
  await p.locator('#auto-status').getByText('reference.exe: already a reference.').waitFor();
  // Choosing the same file again reuses the saved index.
  await p.locator('#auto-clear').click();
  await p.locator('#auto-refs').setInputFiles(file('reference.exe',reference));
  await p.locator('#auto-status').getByText(/Reused 1 saved index without running Ghidra/).waitFor();
  assert.equal(indexed,2);

  // 4. Compare now shows the separate code measure; the behavior similarity metrics are unchanged.
  await p.goto(base+'/#compare-title');
  await p.locator('#query').selectOption({label:'sample.exe'});
  await panel.locator('.code-similarity-score').waitFor();
  assert.match(await panel.locator('.code-similarity-score').textContent(),/^100% code similarity · 1 matched function pairs/);
  assert.match(await panel.textContent(),/test_worker \(RVA 0x1000\) ↔ test_worker \(RVA 0x1000\)/);
  assert.match(await panel.textContent(),/not part of the similarity score above/);
  assert.equal(await p.locator('#detail .compare-metrics').first().textContent(),scoreBefore);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);

  // 5. Static Workbench opens the saved index for the same SHA-256 without running Ghidra.
  await p.goto(base+'/#expert-title');
  await p.locator('#inspect-file').setInputFiles(file('sample.exe',sample));
  await p.getByRole('button',{name:'Functions',exact:true}).click();
  await p.locator('#functions-status').getByText(/1 of 1 functions\. Saved index from .* UTC\./).waitFor();
  assert.match(await p.locator('#functions-list').textContent(),/test_worker.*0x1000/);
  assert.equal(indexed,2);

  // 6. Damaged records are ignored, and Delete removes a saved index.
  await p.evaluate(()=>new Promise((ok,no)=>{const o=indexedDB.open('maltrace-code-index',1);o.onerror=no;o.onsuccess=()=>{
    const tx=o.result.transaction('indexes','readwrite');tx.objectStore('indexes').put({sha256:'c'.repeat(64),name:'bad',machine:'x64',indexedAt:'2026-01-01T00:00:00Z',
      functions:[{rva:'zz',name:'x',runtime:false,truncated:false,instructions:[]}]});tx.oncomplete=()=>{o.result.close();ok()};tx.onerror=no}}));
  assert.equal(await p.evaluate(()=>codeIndexGet('c'.repeat(64))),null);
  await p.reload();await openAuto();
  await saved.getByText('Saved code indexes (2)').waitFor();
  await saved.locator('summary').click();
  await saved.getByText('1 damaged saved index was ignored.').waitFor();
  await saved.getByRole('button',{name:'Delete: sample.exe'}).click();
  await saved.getByText('Saved code indexes (1)').waitFor();
  assert.equal(await p.evaluate(s=>codeIndexGet(s),hash(sample)),null);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(ext,[]);
  console.log('PASS: saved code indexes persist, are reused without Ghidra (Automatic Code Compare, Static Workbench), feed a separate Compare measure, and damaged records are ignored ('+width+'px).');
 }finally{await browser?.close();if(server){server.kill();await closed}await rm(workspace,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
