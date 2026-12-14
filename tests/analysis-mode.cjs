const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
  const port=process.env.MT_TEST_PORT||'20814',base='http://127.0.0.1:'+port;
  const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,
    MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
  const closed=once(server,'close');
  let browser;
  try{
    await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
    browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
    const width=Number(process.env.MT_TEST_WIDTH||1280);
    const p=await browser.newPage({viewport:{width,height:840},reducedMotion:'reduce'});
    p.setDefaultTimeout(5500);
    const external=[],errors=[],api=[];
    p.on('pageerror',err=>errors.push(err.message));
    await p.route('**/*',r=>{
      const url=r.request().url();
      if(!url.startsWith(base+'/')){external.push(url);return r.abort()}
      const path=new URL(url).pathname;
      if(!path.startsWith('/api/'))return r.continue();
      api.push([r.request().method(),path]);
      if(path==='/api/config')return r.fulfill({json:{enabled:true,live:false}});
      if(path==='/api/disassembly/config')return r.fulfill({json:{enabled:false}});
      if(path==='/api/decompile/config')return r.fulfill({json:{configured:false}});
      return r.abort();
    });
    const room=()=>p.locator('body').getAttribute('data-room');
    const nav=name=>p.getByRole('navigation',{name:'Workspace'}).getByRole('link',{name,exact:true});
    async function importReport(name){
      const report={schema:'maltrace/v1',name,findings:[{id:'review-note',source:'static',label:'Fixture',evidence:'Synthetic report'}]};
      await p.locator('#files').setInputFiles({name:'report.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
      await p.locator('#query').getByRole('option',{name,exact:true}).waitFor({state:'attached'});
    }
    // A V39 Lightweight preference must not hide anything in V40.
    await p.addInitScript(()=>{if(!sessionStorage.getItem('seeded')){sessionStorage.setItem('seeded','1');
      localStorage.setItem('maltrace.analysisMode.v1','lightweight');localStorage.setItem('maltrace.performance.v1','1')}});
    await p.goto(base);
    await p.getByRole('heading',{name:'Compare Findings'}).waitFor();
    assert.equal(await room(),'compare');
    assert.equal(await p.getByRole('combobox',{name:'Analysis mode'}).count(),0);
    // V54: five primary sections; Sandbox is part of Analysis · Dynamic and History is Investigations.
    // V55: Settings is the header gear icon.
    for(const name of ['Compare','Analysis','Encyclopedia','Investigations'])assert.equal(await nav(name).count(),1,name);
    assert.equal(await p.getByRole('button',{name:'Settings',exact:true}).count(),1);
    for(const name of ['Sandbox','History'])assert.equal(await nav(name).count(),0,name);
    assert.equal(await p.locator('#auto-compare-tool').isVisible(),true);
    assert.equal(await p.locator('#inspect-functions').isVisible(),true);
    assert.equal(await p.evaluate(()=>localStorage.getItem('maltrace.performance.v1')),null);

    await nav('Analysis').click();
    await p.waitForFunction(()=>document.body.dataset.room==='standard');
    await p.waitForFunction(()=>!document.getElementById('analyze').disabled);
    assert.equal(await p.getByRole('link',{name:'Dynamic',exact:true}).getAttribute('aria-current'),'true');
    await p.getByRole('heading',{name:'Session investigation'}).waitFor();
    await p.getByRole('link',{name:'Static',exact:true}).click();
    await p.getByRole('button',{name:'Open executable'}).waitFor();
    assert.equal(await room(),'expert');
    await p.locator('#listing-file').setInputFiles({name:'synthetic.txt',mimeType:'text/plain',buffer:Buffer.from('Synthetic listing')});
    await p.waitForFunction(()=>document.getElementById('listing-output').textContent.includes('Synthetic listing'));
    assert.ok(api.some(([,path])=>path==='/api/disassembly/config'));
    await p.goto(base);
    assert.equal(await room(),'compare');
    await nav('Analysis').click();
    await p.waitForFunction(()=>document.body.dataset.room==='expert');

    await p.getByRole('button',{name:'Settings',exact:true}).click();
    const dialog=p.getByRole('dialog',{name:'Settings'});
    await dialog.waitFor();
    // V55: Processing location is part of General, which opens by default.
    const location=dialog.getByRole('combobox',{name:'Processing location'});
    assert.equal(await location.inputValue(),'local');
    await location.selectOption('remote');
    await dialog.getByRole('button',{name:'Close settings'}).click();
    await nav('Compare').click();
    await p.getByRole('button',{name:'Import external report JSON'}).waitFor();
    assert.equal(await p.locator('#remote-open').isVisible(),true);
    assert.equal(await p.locator('#inspect-functions').isVisible(),true);
    await importReport('External fixture');
    await p.goto(base);
    assert.equal(await room(),'compare');
    assert.equal(await p.locator('#remote-open').isVisible(),true);
    await nav('Investigations').click();
    await p.getByRole('heading',{name:'Investigations',level:1}).waitFor();
    await p.getByRole('button',{name:'Open cases'}).waitFor();
    await p.locator('#history-list').getByText('External fixture',{exact:true}).waitFor();
    await p.goto(base+'/#sandbox-title');
    await p.waitForFunction(()=>document.body.dataset.room==='standard');
    assert.equal(await p.getByRole('link',{name:'Analysis',exact:true}).getAttribute('aria-current'),'page');
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    assert.deepEqual(api.filter(([method])=>method!=='GET'),[]);
    assert.deepEqual(external,[]);assert.deepEqual(errors,[]);
    console.log('PASS: five-section navigation, Lightweight and Performance Mode migration, Standard/Expert presentation memory, processing location persistence, Investigations and Dynamic analysis routes ('+width+'px).');
  }finally{await browser?.close();server.kill();await closed}
})().catch(err=>{console.error(err);process.exitCode=1});
