const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
  const port=process.env.MT_TEST_PORT||'20814',base='http://127.0.0.1:'+port;
  const server=spawn(process.execPath,[resolve(__dirname,'../server.mjs')],{env:{...process.env,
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
    const mode=p.getByRole('combobox',{name:'Analysis mode'});
    const room=()=>p.locator('body').getAttribute('data-room');
    const select=value=>mode.selectOption(value);
    async function importReport(name){
      const report={schema:'maltrace/v1',name,findings:[{id:'review-note',source:'static',label:'Fixture',evidence:'Synthetic report'}]};
      await p.locator('#files').setInputFiles({name:'report.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(report))});
      await p.locator('#query').getByRole('option',{name,exact:true}).waitFor({state:'attached'});
    }

    await p.goto(base);
    await p.getByRole('heading',{name:'Compare Findings'}).waitFor();
    assert.equal(await mode.inputValue(),'local');
    await p.getByRole('link',{name:'Expert Workbench',exact:true}).click();
    await p.getByRole('button',{name:'Open executable'}).waitFor();
    assert.equal(await mode.inputValue(),'local');
    assert.equal(await room(),'expert');
    await p.locator('#listing-file').setInputFiles({name:'synthetic.txt',mimeType:'text/plain',buffer:Buffer.from('Synthetic listing')});
    await p.waitForFunction(()=>document.getElementById('listing-output').textContent.includes('Synthetic listing'));
    assert.ok(api.some(([,path])=>path==='/api/disassembly/config'));

    await select('lightweight');
    assert.equal(await room(),'expert');
    assert.equal(new URL(p.url()).hash,'#expert-title');
    assert.equal(await p.getByRole('button',{name:'Open executable'}).count(),0);
    api.length=0;
    await p.goto(base);
    assert.equal(await mode.inputValue(),'lightweight');
    assert.equal(await room(),'compare');
    assert.equal(await p.locator('#auto-compare-tool').isVisible(),false);
    await importReport('Lightweight fixture');
    await p.getByRole('link',{name:'Encyclopedia',exact:true}).click();
    await p.waitForFunction(()=>document.body.dataset.room==='encyclopedia');
    assert.equal(await room(),'encyclopedia');
    assert.equal(await mode.inputValue(),'lightweight');
    await p.getByRole('link',{name:'Analyze',exact:true}).click();
    await p.getByRole('heading',{name:'Analyze reports'}).waitFor();
    assert.equal(await room(),'standard');

    await select('remote');
    assert.equal(await room(),'standard');
    assert.equal(await p.getByRole('button',{name:'Analyze an EXE'}).count(),0);
    await p.getByRole('link',{name:'Go to report import'}).click();
    await p.getByRole('button',{name:'Import external report JSON'}).waitFor();
    await importReport('External fixture');
    await p.goto(base);
    assert.equal(await mode.inputValue(),'remote');
    assert.equal(await room(),'compare');
    assert.equal(await p.locator('#code-evidence').isVisible(),false);
    assert.equal(await p.locator('#query').getByRole('option',{name:'External fixture',exact:true}).count(),1);
    assert.deepEqual(api,[],'Report-only modes should not call analysis APIs');

    await select('local');
    assert.equal(await room(),'compare');
    assert.equal(await p.locator('#code-evidence').isVisible(),true);
    await p.getByRole('link',{name:'Analyze',exact:true}).click();
    await p.waitForFunction(()=>!document.getElementById('analyze').disabled);
    assert.equal(await mode.inputValue(),'local');
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    await p.goto(base);
    assert.equal(await mode.inputValue(),'local');
    assert.equal(await room(),'compare');
    assert.deepEqual(api.filter(([method])=>method!=='GET'),[]);
    assert.deepEqual(external,[]);assert.deepEqual(errors,[]);
    console.log('PASS: three modes, preference persistence, independent Standard and Expert workspaces, Local tools, report-only imports, and Compare landing ('+width+'px).');
  }finally{await browser?.close();server.kill();await closed}
})().catch(err=>{console.error(err);process.exitCode=1});
