// V40 Encyclopedia: explicit IOC, defense and screenshot sections, labelled educational diagram, Compare link.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21080',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(6000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#encyclopedia');
  await p.locator('#encyclopedia-search').fill('WannaCry');
  await p.locator('#encyclopedia-cards').getByRole('link').first().click();
  const article=p.locator('#encyclopedia-article');
  await article.getByRole('heading',{name:/WannaCry/,level:2}).waitFor();
  const toc=article.getByRole('navigation',{name:'Article contents'});
  for(const name of ['Documented behavior tree','Indicators of compromise','Defensive recommendations','Screenshot evidence','References'])
    await toc.getByRole('button',{name,exact:true}).waitFor();
  await article.getByText(/Educational diagram · arranged from documented public mappings/).waitFor();
  await article.getByText('Evidence unavailable: no documented screenshots are bundled for this entry.').waitFor();
  assert.match(await article.textContent(),/No published indicators are bundled for this entry/);
  assert.match(await article.textContent(),/T1486 · Data Encrypted for Impact\s*Investigate:/);
  await toc.getByRole('button',{name:'Defensive recommendations',exact:true}).click();
  assert.equal(await p.evaluate(()=>document.activeElement.textContent),'Defensive recommendations');
  await article.getByRole('button',{name:/Compare/}).first().click();
  await p.waitForFunction(()=>document.body.dataset.room==='compare');
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: Encyclopedia sections for indicators, defense and screenshots, labelled diagram, contents navigation, Compare link ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
