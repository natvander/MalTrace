// V40 static workbench: hashes, entropy, exports, function navigation (mock index adapter),
// CAPA capability import, and evidence bookmarks, using a synthetic PE that is never executed.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {createHash}=require('node:crypto');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

function syntheticPE(){
 const pe=Buffer.alloc(2048),opt=0x98,section=opt+240;
 pe.write('MZ');pe.writeUInt32LE(128,60);pe.write('PE\0\0',128);pe.writeUInt16LE(34404,132);
 pe.writeUInt16LE(1,134);pe.writeUInt16LE(240,148);pe.writeUInt16LE(0x20b,opt);pe.writeUInt32LE(0x1000,opt+16);
 pe.writeBigUInt64LE(0x140000000n,opt+24);pe.writeUInt32LE(16,opt+108);
 pe.writeUInt32LE(0x1200,opt+112);pe.writeUInt32LE(0x100,opt+116);           // export directory RVA/size
 pe.write('.text',section);pe.writeUInt32LE(0x800,section+8);pe.writeUInt32LE(0x1000,section+12);
 pe.writeUInt32LE(0x600,section+16);pe.writeUInt32LE(0x200,section+20);pe.writeUInt32LE(0x60000020,section+36);
 const at=rva=>rva-0x1000+0x200, e=at(0x1200);
 pe.writeUInt32LE(0x1280,e+12);pe.writeUInt32LE(1,e+16);pe.writeUInt32LE(1,e+20);pe.writeUInt32LE(1,e+24);
 pe.writeUInt32LE(0x1240,e+28);pe.writeUInt32LE(0x1250,e+32);pe.writeUInt32LE(0x1260,e+36);
 pe.writeUInt32LE(0x1010,at(0x1240));pe.writeUInt32LE(0x1290,at(0x1250));pe.writeUInt16LE(0,at(0x1260));
 pe.write('fixture.dll\0',at(0x1280));pe.write('FixtureExport\0',at(0x1290));
 for(let i=0;i<0x100;i++)pe[0x300+i]=(i*73)&255;
 return pe;
}

(async()=>{
 const port=process.env.MT_TEST_PORT||'21060',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(6000);
  const errors=[],external=[];let indexed=0;
  p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{
    const url=r.request().url();
    if(!url.startsWith(base+'/')){external.push(url);return r.abort()}
    // Mock adapter for the local Ghidra index: the browser contract only.
    if(url===base+'/api/code-index'){indexed++;return r.fulfill({json:{partial:false,functions:[
      {rva:'1010',name:'FixtureExport',runtime:false,truncated:false,instructions:[{address:'1010',text:'ret'}]},
      {rva:'1020',name:'helper',runtime:false,truncated:true,instructions:Array.from({length:96},()=>({address:'1020',text:'nop'}))}]}})}
    return r.continue();
  });
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#expert-title');
  const pe=syntheticPE();
  await p.locator('#inspect-file').setInputFiles({name:'fixture.dll',mimeType:'application/octet-stream',buffer:pe});
  const hashes=p.getByRole('region',{name:'File hashes'});
  await hashes.getByText(createHash('sha256').update(pe).digest('hex')).waitFor();
  await hashes.getByText(createHash('sha1').update(pe).digest('hex')).waitFor();
  await hashes.getByText(createHash('md5').update(pe).digest('hex')).waitFor();
  const entropy=await p.getByRole('region',{name:'Entropy'}).textContent();
  assert.match(entropy,/Whole file/);assert.match(entropy,/\.text/);assert.match(entropy,/not proof of packing/);
  const exports=await p.getByRole('region',{name:'Exports'}).textContent();
  assert.match(exports,/fixture\.dll · 1 exported functions/);assert.match(exports,/FixtureExport\s*1\s*0x00001010/);

  await p.getByRole('button',{name:'Functions',exact:true}).click();
  await p.getByRole('button',{name:'Index functions'}).click();
  await p.locator('#functions-status').getByText('2 of 2 functions.').waitFor();
  assert.equal(indexed,1);
  await p.locator('#functions-filter').fill('helper');
  assert.match(await p.locator('#functions-list').textContent(),/helper.*0x1020.*96\+ \(truncated\)/);
  await p.locator('#functions-list').getByRole('button',{name:'Decompile'}).click();
  assert.equal(await p.locator('#decomp-rva').inputValue(),'0x00001020');
  assert.equal(await p.locator('#pane-decompile').isVisible(),true);

  await p.getByRole('button',{name:'Bookmarks',exact:true}).click();
  await p.locator('#bookmark-note').fill('Helper loop to review');
  await p.getByRole('button',{name:'Bookmark current location'}).click();
  await p.locator('#bookmark-list').getByText('decompile · 0x00001020').waitFor();

  const capa={meta:{sample:{sha256:createHash('sha256').update(pe).digest('hex')}},rules:{
    'write file on Windows':{meta:{namespace:'host-interaction/file-system/write',attack:[{id:'T1565'}]},matches:[[{type:'absolute',value:0x140001010},{}]]},
    'contain an embedded PE file':{meta:{namespace:'executable/subfile/pe'},matches:{}}}};
  await p.getByRole('button',{name:'Capabilities',exact:true}).click();
  await p.locator('#capa-file').setInputFiles({name:'capa.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(capa))});
  await p.locator('#capa-status').getByText(/matches the open file/).waitFor();
  await p.getByText('write file on Windows · T1565').click();
  await p.locator('#capa-list').getByRole('button',{name:'0x140001010'}).click();
  assert.equal(await p.locator('#asm-rva').inputValue(),'0x00001010');
  assert.match(await p.locator('#capa-list').textContent(),/File-level match; no address reported/);

  await p.reload();
  await p.locator('#inspect-file').setInputFiles({name:'fixture.dll',mimeType:'application/octet-stream',buffer:pe});
  await p.getByRole('button',{name:'Bookmarks',exact:true}).click();
  await p.locator('#bookmark-list').getByText('decompile · 0x00001020').waitFor();
  await p.locator('#bookmark-list').getByText('decompile · 0x00001020').click();
  assert.equal(await p.locator('#pane-decompile').isVisible(),true);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: static workbench hashes, entropy, exports, mock function index navigation, CAPA capabilities, persistent bookmarks ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
