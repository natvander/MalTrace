const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm}=require('node:fs/promises');
const {resolve,join}=require('node:path');
const {tmpdir}=require('node:os');
const {chromium}=require('playwright');

(async()=>{
 const port=process.env.MT_TEST_PORT||'20819',base='http://127.0.0.1:'+port;
 const directory=await mkdtemp(join(tmpdir(),'maltrace-v39-settings-'));
 const ext=process.platform==='win32'?'.exe':'';
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_DATA_DIR:directory,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',
   MALTRACE_OBJDUMP:join(directory,'objdump'+ext)},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');
 let browser;
 try{
   const code=await Promise.race([new Promise(resolve=>{
     let output='';
     server.stdout.on('data',data=>{output+=data;const match=output.match(/Tool configuration code \(Settings\): ([a-f0-9-]{36})/);if(match)resolve(match[1])});
   }),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
   browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
   const width=Number(process.env.MT_TEST_WIDTH||1280);
   const page=await browser.newPage({viewport:{width,height:840},reducedMotion:'no-preference'});
    const errors=[],external=[];let lowFixture=false,hardwareCalls=0,settingsUnavailable=false,hardwareUnavailable=false;
   const GiB=1024**3;
   page.on('pageerror',error=>errors.push(error.message));
   await page.route('**/*',route=>{
     const url=route.request().url();
      if(!url.startsWith(base+'/')){external.push(url);return route.abort()}
      if(settingsUnavailable&&url===base+'/api/settings')return route.fulfill({status:503,json:{error:'Fixture settings unavailable.'}});
      if(url===base+'/api/hardware'){
        hardwareCalls++;
        if(hardwareUnavailable)return route.fulfill({status:503,json:{error:'Fixture hardware unavailable.'}});
       return route.fulfill({json:{cores:2,cpu:37,totalRam:8*GiB,availableRam:.25*GiB,disk:{total:90*GiB,free:40*GiB},
         lowMemory:lowFixture,recommendation:lowFixture?'remote':'local'}});
     }
     return route.continue();
   });
   await page.goto(base);
    await page.getByRole('heading',{name:'Compare Findings'}).waitFor();
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    const ambient=()=>page.evaluate(()=>[...document.querySelectorAll('.ambient-field')].map(node=>{
      const style=getComputedStyle(node,'::before');return [style.animationName,style.animationPlayState];
    }));
    assert.deepEqual(await ambient(),[['aura-drift','paused'],['aura-drift','paused'],['aura-drift','running']]);
    await page.emulateMedia({reducedMotion:'reduce'});
    assert.deepEqual((await ambient()).map(([name])=>name),['none','none','none']);
    await page.emulateMedia({reducedMotion:'no-preference'});
    lowFixture=true;
   await page.getByRole('button',{name:'Setup Guide'}).click();
   await page.locator('#setup-hardware').getByText(/Recommended: retrieve from a remote server/).waitFor();
   await page.getByRole('button',{name:'Close setup guide'}).click();
   await page.getByRole('button',{name:'Settings',exact:true}).click();
   const dialog=page.getByRole('dialog',{name:'Settings'});
   await dialog.getByText(/Recommended: retrieve from a remote server/).waitFor();
   // V55: four groups; limits are optional and live under About & Diagnostics.
   assert.deepEqual(await dialog.locator('[data-settings-group]>summary').allTextContents(),['General','Analysis Setup','Storage & Data','About & Diagnostics']);
   await dialog.getByText('About & Diagnostics',{exact:true}).click();
   await dialog.getByText('Advanced limits (optional)').click();
   await dialog.getByLabel('Monitoring interval (ms)').fill('1000');
   await dialog.getByRole('button',{name:'Save hardware settings'}).click();
   await dialog.getByText('Settings updated.',{exact:true}).waitFor();
   await dialog.getByText(/Available memory is below/).waitFor();
   await dialog.getByText('37%',{exact:true}).waitFor();
   await page.evaluate(()=>{Object.defineProperty(document,'hidden',{configurable:true,value:true});document.dispatchEvent(new Event('visibilitychange'))});
   const paused=hardwareCalls;
   await new Promise(resolve=>setTimeout(resolve,1250));
   assert.equal(hardwareCalls,paused);
   await page.evaluate(()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'))});
   assert.equal(await dialog.getByLabel(/Performance Mode/).count(),0);
    await page.waitForFunction(()=>document.body.hasAttribute('data-performance'));
    assert.deepEqual((await ambient()).map(([name])=>name),['none','none','none']);
   await dialog.getByText('Analysis Setup',{exact:true}).click();
   for(const [label,filename] of [['Ghidra','headless'+(ext?'.bat':'')],['Java JDK',join('bin','java'+ext)],['CAPA','capa'+ext],['GNU objdump','objdump'+ext]])
     await dialog.getByLabel(label+' executable path',{exact:true}).fill(join(directory,filename));
   await dialog.getByRole('button',{name:'Save paths and validate'}).click();
   await dialog.getByText('Enter the tool configuration code from the MalTrace terminal.').waitFor();
   await dialog.getByLabel(/Tool configuration code/).fill(code);
   await dialog.getByRole('button',{name:'Save paths and validate'}).click();
   await dialog.getByText('Unavailable',{exact:true}).first().waitFor();
   assert.equal(await dialog.getByText('Unavailable',{exact:true}).count(),4);
   assert.equal(await dialog.getByRole('link',{name:'Official CAPA download'}).getAttribute('href'),'https://github.com/mandiant/capa/releases');
   await dialog.getByText('No local analysis jobs yet.').waitFor();
   assert.equal(await dialog.getByLabel('Concurrent local tasks').inputValue(),'1');
   await dialog.getByText('Storage & Data',{exact:true}).click();
   await dialog.getByText(/0 cached reports/).waitFor();
   const confirmation=page.waitForEvent('dialog');
   const click=dialog.getByRole('button',{name:'Clear cached reports'}).click();
   await (await confirmation).accept();await click;
   await dialog.getByText('Settings updated.',{exact:true}).waitFor();
   await page.reload();
    assert.equal(await page.locator('body').getAttribute('data-room'),'compare');
    assert.equal(await page.locator('body').getAttribute('data-performance'),'');
    settingsUnavailable=true;
    await page.getByRole('button',{name:'Settings',exact:true}).click();
    await dialog.getByText('Fixture settings unavailable.').waitFor();
    await dialog.getByText('Analysis Setup',{exact:true}).click();
    assert.equal(await dialog.getByRole('button',{name:'Check setup'}).isEnabled(),false);
    assert.equal(await dialog.getByRole('button',{name:'Save paths and validate'}).isEnabled(),false);
    await dialog.getByRole('button',{name:'Close settings'}).click();
    settingsUnavailable=false;hardwareUnavailable=true;
    await page.getByRole('button',{name:'Settings',exact:true}).click();
    await dialog.getByText('Hardware information is unavailable.').waitFor();
    await page.waitForFunction(()=>!document.getElementById('check-dependencies').disabled);
   assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
   console.log('PASS: V39 settings, onboarding, low-memory UI, paused monitoring, saved performance, tool approval, queue and cache ('+width+'px).');
 }finally{await browser?.close();server.kill();await closed;await rm(directory,{recursive:true,force:true})}
})().catch(error=>{console.error(error);process.exitCode=1});
