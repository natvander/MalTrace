// V43 investigation replay: recorded-data banner, step/scrub/play/speed, filters, process selection,
// screenshot synchronization by documented time, image hash verification, bookmarks and notes, export.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync}=require('node:fs');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21220',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await (await browser.newContext({viewport:{width,height:900},acceptDownloads:true})).newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#sandbox-title');
  await p.getByRole('button',{name:'Open synthetic demo session'}).click();
  await p.getByRole('tab',{name:/^Replay/}).click();
  const panel=p.locator('.sb-tabpanel');
  await panel.getByText(/This is not a live session\./).waitFor();
  const pos=async()=>(await panel.locator('.rp-bar .mono').textContent()).trim();
  const total=Number((await pos()).split(' / ')[1]);assert.ok(total>=5,'demo has timed events');
  assert.equal(await pos(),'1 / '+total);
  await panel.getByRole('button',{name:'Next event'}).click();assert.equal(await pos(),'2 / '+total);
  await panel.getByRole('button',{name:'Previous event'}).click();assert.equal(await pos(),'1 / '+total);
  // Scrub to the end; screenshot synchronization must say how it was chosen.
  await panel.getByRole('slider',{name:'Timeline position'}).fill(String(total-1));
  assert.equal(await pos(),total+' / '+total);
  const stage=panel.locator('.rp-stage');
  assert.match(await stage.textContent(),/Synchronization(Documented for this event in the report\.|Nearest earlier capture by documented time|Selected screenshot)/);
  assert.match(await stage.textContent(),/SourceIllustrative|Source(Synthetic|illustrative)/i);
  await stage.getByRole('button',{name:'Verify image hash'}).click();
  await stage.getByText(/^[a-f0-9]{64}$/).waitFor();
  // Play advances, Pause stops, speed is selectable.
  await panel.getByRole('slider',{name:'Timeline position'}).fill('0');
  await panel.getByRole('combobox',{name:'Playback speed'}).selectOption('4');
  await panel.getByRole('button',{name:'Play'}).click();
  await p.waitForFunction(()=>{const t=document.querySelector('.rp-bar .mono')?.textContent||'';return Number(t.split(' / ')[0])>=3});
  await panel.getByRole('button',{name:'Pause'}).click();
  const paused=await pos();await p.waitForTimeout(700);assert.equal(await pos(),paused,'pause stops playback');
  // Bookmark and note persist across re-render.
  await panel.getByRole('button',{name:'Bookmark event'}).click();
  await panel.getByRole('textbox',{name:'Analyst note for this event'}).fill('Synthetic analyst note');
  await panel.getByRole('textbox',{name:'Analyst note for this event'}).blur();
  await p.getByRole('tab',{name:/^API timeline/}).click();await p.getByRole('tab',{name:/^Replay/}).click();
  assert.equal(await panel.getByRole('textbox',{name:'Analyst note for this event'}).inputValue(),'Synthetic analyst note');
  assert.ok(await panel.locator('.rp-lists').getByText('Bookmarked').count()>=1);
  await panel.locator('.rp-lists').locator('h4',{hasText:'Bookmarks'}).locator('..').getByRole('button').first().waitFor();
  // Filters: search narrows, category filter can hide everything, process selection exists.
  await panel.getByText('Search and filter events').click();
  await panel.getByRole('searchbox',{name:'Search events'}).fill('screenshot');await panel.getByRole('searchbox',{name:'Search events'}).press('Enter');
  const filtered=Number((await pos()).split(' / ')[1]);assert.ok(filtered>=1&&filtered<total);
  await panel.getByRole('searchbox',{name:'Search events'}).fill('');await panel.getByRole('searchbox',{name:'Search events'}).press('Enter');
  assert.ok(await panel.getByRole('combobox',{name:'Process'}).locator('option').count()>=2);
  for(const label of ['Process activity','Reported API events','Network observations','Screenshots'])await panel.getByLabel(new RegExp('^ '+label)).uncheck();
  await panel.getByText('No timed event matches the current filters.').waitFor();
  for(const label of ['Process activity','Reported API events','Network observations','Screenshots'])await panel.getByLabel(new RegExp('^ '+label)).check();
  assert.match(await panel.locator('.rp-untimed summary').textContent(),/Recorded activity without timestamps \(\d+\)/);
  // Session export carries bookmarks and notes.
  const [dl]=await Promise.all([p.waitForEvent('download'),p.getByRole('button',{name:'Export session evidence'}).click()]);
  const exp=JSON.parse(readFileSync(await dl.path(),'utf8'));
  assert.equal(exp.replay.bookmarks.length,1);assert.equal(Object.values(exp.replay.notes)[0],'Synthetic analyst note');
  assert.match(exp.replay.note,/not a live session/);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V43 replay: banner, step/scrub/play/pause/speed, screenshot sync and hash verification, bookmarks and notes, search/category/process filters, untimed list, export ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
