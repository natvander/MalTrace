// V55 redesign: charcoal glass with low background saturation, one table style, accessible file pickers with drag-and-drop
// and type checks, four-part Settings behind a gear icon with one Check setup action (real tool detection on this
// computer), Encyclopedia readability and navigation to Compare. Benign fixtures and synthetic reports only.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm,readFile}=require('node:fs/promises');
const {existsSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const data=await mkdtemp(join(tmpdir(),'mt55-test-'));
 const port=process.env.MT_TEST_PORT||'21530',base='http://127.0.0.1:'+port;
 const objdump='C:/msys64/ucrt64/bin/objdump.exe';
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',
   MALTRACE_DATA_DIR:data,MALTRACE_OBJDUMP:existsSync(objdump)?objdump:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Server startup failed')})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(url.startsWith(base+'/'))return r.continue();external.push(url);return r.abort()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const noOverflow=async label=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,label+' must not widen the page');
  await p.goto(base+'/#compare-title');
  await p.getByRole('heading',{name:'Compare Findings',exact:true}).waitFor();

  // 1. Visual identity: neutral charcoal panels (low saturation), white primary text, one blur level, no nested glass.
  const look=await p.evaluate(()=>{
    const rgb=c=>c.match(/[\d.]+/g).slice(0,3).map(Number),sat=([r,g,b])=>{const mx=Math.max(r,g,b),mn=Math.min(r,g,b);return mx===0?0:(mx-mn)/mx};
    const panel=document.querySelector('#compare-workspace .compare-controls'),cs=getComputedStyle(panel);
    const bg=cs.backgroundColor;return {panelSat:sat(rgb(bg)),text:getComputedStyle(document.body).color,blur:cs.backdropFilter,
      nested:[...document.querySelectorAll('main .panel .panel')].filter(e=>/blur/.test(getComputedStyle(e).backdropFilter)).length};
  });
  assert.ok(look.panelSat<.25,'charcoal panels, saturation '+look.panelSat.toFixed(2));
  assert.match(look.text,/rgb\(24[0-9], 24[0-9], 24[0-9]\)/);
  assert.match(look.blur,/blur\(12px\)/);assert.equal(look.nested,0);

  // 2. File picker: an accessible button, the selected file, a type error for a dropped file, and drop-to-import.
  const picker=p.locator('#auto-refs + .fp');
  const choose=picker.getByRole('button',{name:'Reference executables: choose files'});
  assert.equal(await choose.isVisible(),true);
  assert.equal(await p.locator('#auto-refs').evaluate(e=>getComputedStyle(e).opacity),'0','the native control is replaced');
  assert.match(await picker.textContent(),/or drop files here · \.exe, \.dll, \.sys.*No file selected/s);
  const drop=(selector,name,type,text)=>p.evaluate(([selector,name,type,text])=>{
    const dt=new DataTransfer();dt.items.add(new File([text],name,{type}));const zone=document.querySelector(selector);
    for(const t of ['dragenter','dragover','drop'])zone.dispatchEvent(new DragEvent(t,{bubbles:true,cancelable:true,dataTransfer:dt}));
  },[selector,name,type,text]);
  await drop('#auto-refs + .fp','notes.txt','text/plain','not an executable');
  assert.equal(await picker.getByRole('alert').textContent(),'notes.txt is not a supported file type. Expected .exe, .dll, .sys.');
  assert.equal(await p.locator('#auto-refs').evaluate(e=>e.files.length),0,'a rejected file never reaches the handler');
  await p.locator('#auto-sample').setInputFiles(resolve(__dirname,'../fixtures/pe/bin/fixture-x64-release.exe'));
  await p.locator('#auto-sample + .fp').getByText(/^fixture-x64-release\.exe · \d+ KiB$/).waitFor();
  // Dropping a JSON report on the Compare setup imports it through the normal importer and its validation.
  const report={schema:'maltrace/v1',schemaVersion:2,name:'dropped-report.exe',synthetic:true,findings:[{id:'attack-t1083',label:'File and Directory Discovery',source:'static',evidence:'Synthetic evidence'}]};
  await drop('#compare-workspace .compare-controls','dropped.json','application/json',JSON.stringify(report));
  await p.getByText('1 reports processed.',{exact:true}).waitFor();
  await drop('#compare-workspace .compare-controls','dropped.exe','application/octet-stream','MZ');
  await p.locator('#status').getByText(/dropped\.exe is not a supported file type\. Expected \.json, \.md, \.html, \.htm, \.txt\./).waitFor();
  await noOverflow('Compare');

  // 3. Settings: gear icon, four groups, one Check setup action with real local tool detection.
  assert.equal(await p.locator('.main-nav').getByText('Settings').count(),0);
  const gear=p.locator('.header-tools').getByRole('button',{name:'Settings',exact:true});
  assert.equal((await gear.textContent()).trim(),'','icon only');
  await gear.click();
  const dialog=p.getByRole('dialog',{name:'Settings'});
  assert.deepEqual(await dialog.locator('[data-settings-group]>summary').allTextContents(),['General','Analysis Setup','Storage & Data','About & Diagnostics']);
  await dialog.getByText(/^Recommended: /).waitFor();
  await dialog.getByText('Analysis Setup',{exact:true}).click();
  const check=dialog.getByRole('button',{name:'Check setup'});
  await p.waitForFunction(()=>!document.getElementById('check-dependencies').disabled);
  await check.click();
  const report2=dialog.locator('#setup-report');
  await report2.locator('li').filter({hasText:'CAPE sandbox'}).waitFor({timeout:60000});
  const lines=await report2.locator('li').allTextContents();
  assert.ok(lines.some(l=>/^GNU objdump: /.test(l)),'objdump is reported: '+lines.join(' | '));
  if(existsSync(objdump))assert.ok(lines.some(l=>/^GNU objdump: Ready · version /.test(l)),'objdump available on this computer: '+lines.join(' | '));
  assert.ok(lines.some(l=>/^Remote connections: None configured/.test(l)));
  for(const name of ['Local tools','Remote connections'])await dialog.getByRole('heading',{name,exact:true}).waitFor();
  await dialog.getByText('About & Diagnostics',{exact:true}).click();
  await dialog.getByText(/managed automatically/).waitFor();
  await dialog.locator('#resource-readout dt').first().waitFor();
  assert.equal(await dialog.getByRole('button',{name:'Save hardware settings'}).isVisible(),false,'limits stay behind Advanced limits');
  await dialog.getByRole('button',{name:'Close settings'}).click();

  // 4. Encyclopedia: readable reference tables, unavailable evidence labelled, navigation to Compare.
  await p.goto(base+'/#encyclopedia/wannacry');
  await p.locator('#encyclopedia-article-title',{hasText:'WannaCry'}).waitFor();
  assert.match(await p.locator('#encyclopedia').textContent(),/Unavailable:.*Indicators of compromise/s);
  // V56: the profile's tables re-render once the on-demand library arrives, so measure the live first cell until it
  // is laid out (it failed twice at 390 px under load when a replaced cell was measured).
  const measured=await (await p.waitForFunction(()=>{const e=document.querySelector('#encyclopedia .report-table td:first-child');if(!e)return false;
    const r=document.createRange();r.selectNodeContents(e);const rects=[...r.getClientRects()];
    return rects.length?{ws:getComputedStyle(e).whiteSpace,lines:new Set(rects.map(x=>Math.round(x.top))).size}:false})).jsonValue();
  assert.equal(measured.ws,'nowrap');
  assert.equal(measured.lines,1,'identifier cells stay on one line');
  await p.getByRole('button',{name:'Compare MITRE profile'}).click();
  await p.waitForFunction(()=>document.body.dataset.room==='compare');
  await noOverflow('Encyclopedia to Compare');

  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V55 charcoal glass, file pickers and drop import, four-part Settings with Check setup ('+lines.length+' setup lines), Encyclopedia tables and navigation ('+width+'px)');
 }catch(e){console.error(e);process.exitCode=1}
 finally{await browser?.close();server.kill();await closed;await rm(data,{recursive:true,force:true})}
})();
