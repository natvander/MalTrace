// V46 full-width glass workspace: every room uses the viewport width without horizontal overflow, top-level panels
// are translucent glass (blur only there, never nested), themes keep their hues, former accordions are visible
// sections, and reduced motion stops the theme transition. Run with MT_TEST_WIDTH=1920|1440|1366|1280|830|390.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const data=await mkdtemp(join(tmpdir(),'mt46-glass-'));
 const port=process.env.MT_TEST_PORT||'21170',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:'',MALTRACE_DATA_DIR:data},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const gutter=width<=620?10:Math.min(24,Math.max(12,width*.0125));
  const layout=()=>p.evaluate(()=>{
    const main=document.querySelector('main').getBoundingClientRect();
    const glass=[...document.querySelectorAll('main>section>.panel,main>section.panel,.aura-banner,.benchmark-page,.demo-page,.intel-page')].filter(e=>e.offsetParent&&!e.parentElement.closest('.panel'));
    const style=e=>getComputedStyle(e);
    const alpha=c=>{const m=c.match(/rgba?\(([^)]+)\)/);if(!m)return 1;const v=m[1].split(/[ ,/]+/).filter(Boolean);return v.length>3?Number(v[3]):1};
    const nested=[...document.querySelectorAll('.panel .panel')].filter(e=>e.offsetParent);
    return {overflow:document.documentElement.scrollWidth-innerWidth,mainWidth:main.width,inner:document.documentElement.clientWidth,
      glass:glass.length,blurred:glass.filter(e=>/blur/.test(style(e).backdropFilter||style(e).webkitBackdropFilter||'')).length,
      translucent:glass.filter(e=>alpha(style(e).backgroundColor)<1).length,
      nestedBlur:nested.filter(e=>/blur/.test(style(e).backdropFilter||'')).length,
      hue:style(document.body).getPropertyValue('--h').trim()};
  });
  const check=async(room,hue)=>{
    const l=await layout();
    assert.equal(l.overflow,0,room+': horizontal overflow');
    assert.ok(l.mainWidth>=l.inner-2*gutter-2,room+': main uses the viewport width ('+l.mainWidth+' of '+l.inner+')');
    assert.ok(l.glass>0,room+': has glass panels');
    assert.equal(l.blurred,l.glass,room+': every top-level panel is frosted');
    assert.equal(l.translucent,l.glass,room+': every top-level panel is translucent');
    assert.equal(l.nestedBlur,0,room+': no nested blur');
    if(hue)assert.equal(Number(l.hue),hue,room+': theme hue');
    return l;
  };
  // Theme transitions finish before measuring the hue.
  const settle=()=>p.waitForTimeout(650);

  // Compare (landing): blue; the code tools are visible sections, not accordions.
  await p.goto(base+'/');await settle();
  assert.equal(await p.locator('body').getAttribute('data-room'),'compare');
  await check('compare',215);
  for(const id of ['auto-compare-tool','code-evidence'])assert.equal(await p.locator('#'+id).evaluate(e=>e.tagName),'SECTION',id);
  assert.equal(await p.locator('#auto-title').isVisible(),true);
  // V53: function inspection is a compact action; the inspector opens inside the comparison workspace.
  assert.equal(await p.locator('#code-compare-title').isVisible(),false);
  await p.locator('#inspect-functions').click();
  assert.equal(await p.locator('#code-compare-title').isVisible(),true);
  await p.getByRole('button',{name:'Close function inspection'}).click();
  assert.equal(await p.locator('#code-evidence').isVisible(),false);
  await p.getByRole('button',{name:'Detailed',exact:true}).click();
  const detail=p.locator('#detail');
  await detail.getByRole('heading',{name:/^Shared findings \(\d+\)$/}).waitFor();
  assert.equal(await detail.getByRole('heading',{name:'Analyst review'}).isVisible(),true);
  assert.equal(await detail.getByRole('heading',{name:'Process branches and timeline'}).isVisible(),true);

  // Standard: green; evidence categories are visible and the summary links still reach them.
  await p.goto(base+'/#run-title');await p.getByRole('button',{name:'Open complex demo'}).click();await settle();
  await check('standard',124);
  const expert=p.locator('.run-evidence');
  assert.equal(await expert.evaluate(e=>e.tagName),'SECTION');
  assert.equal(await expert.getByRole('heading',{name:'Report evidence'}).isVisible(),true);
  const services=expert.getByRole('heading',{name:/^Services · \d+ entr/});
  assert.equal(await services.isVisible(),true);
  await p.getByRole('button',{name:'View services evidence'}).click();
  assert.equal(await services.evaluate(e=>e===document.activeElement),true);
  assert.equal(await expert.getByRole('heading',{name:/^API call timeline/}).isVisible(),true);

  // Expert: red.
  await p.goto(base+'/#expert-title');await settle();await check('expert',355);
  // Dynamic analysis workspace (former Sandbox): the process graph is shown without opening anything.
  await p.goto(base+'/#sandbox-title');await p.getByRole('button',{name:'Open synthetic demo session'}).click();await settle();
  await check('standard',124);
  await p.getByRole('region',{name:'Process relationship graph'}).first().waitFor();
  // Sub-pages and the remaining rooms.
  for(const [hash,room,hue] of [['#intel-workspace','intel'],['#encyclopedia','encyclopedia',43],['#history-title','history',215],['#demo-center','demo',215],['#benchmark','benchmark',215]]){
    await p.goto(base+'/'+hash);await settle();
    assert.equal(await p.locator('body').getAttribute('data-room'),room);
    await check(room,hue);
  }
  // Settings uses the wider workspace too.
  await p.goto(base+'/#compare-title');await p.locator('#settings-open').click();
  const [dialogWidth,client]=await p.locator('#settings-dialog').evaluate(e=>[e.getBoundingClientRect().width,document.documentElement.clientWidth]);
  assert.ok(dialogWidth>=Math.min(1280,client-2*gutter)-24,'settings width '+dialogWidth+' of '+client);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  await p.keyboard.press('Escape');

  // Reduced motion: no theme transition and no ambient animation.
  await p.emulateMedia({reducedMotion:'reduce'});
  assert.equal(await p.evaluate(()=>getComputedStyle(document.body).transitionDuration),'0s');
  assert.equal(await p.evaluate(()=>getComputedStyle(document.querySelector('.ambient-compare'),'::before').animationName),'none');
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: full-width glass workspace in every room, translucent top-level panels without nested blur, theme hues, visible former accordions, reduced motion ('+width+'px).');
 }finally{await browser?.close();server.kill();await closed;await rm(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
