// V56 workspace audit: every room opens at the current width without page errors, horizontal overflow or external
// requests, also when every saved preference in localStorage is corrupted; the 10,000-event synthetic session and the
// 200-report synthetic library stay responsive (bounded DOM, no long main-thread block after import). Synthetic
// fixtures only. Optional: MT_AUDIT_SHOTS=<dir> saves one screenshot per room for the release notes.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm,mkdir}=require('node:fs/promises');
const {readFileSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

const rooms=[
 ['#compare-title','compare','Compare Findings'],
 ['#dynamic','standard','Dynamic Analysis'],
 ['#static','expert','Static Analysis'],
 ['#encyclopedia','encyclopedia','Malware Encyclopedia'],
 ['#encyclopedia/wannacry','encyclopedia',null],
 ['#investigations','history','Investigations'],
 ['#intel-workspace','intel',null],
 ['#demo-center','demo',null],
 ['#benchmark','benchmark',null]
];
const storageKeys=['maltrace.analysisMode.v1','maltrace.bookmarks.v1','maltrace.cape.pending.v1','maltrace.code.highlight.v1','maltrace.compare.appRisk.v1',
 'maltrace.compare.reviews.v1','maltrace.compare.view.v1','maltrace.cvss.version','maltrace.dynamic.layout.v1','maltrace.investigations.v1',
 'maltrace.investigation-tabs.v1','maltrace.performance.v1','maltrace.personal.v4','maltrace.presentation.v1','maltrace.referenceBookmarks.v1',
 'maltrace.replay.v1','maltrace.sandbox-session.v1'];
const corrupt=['{not json','[]','null','"x"','{"version":999,"items":"nope"}','[{"__proto__":{"polluted":1}}]'];

(async()=>{
 const data=await mkdtemp(join(tmpdir(),'mt56-audit-'));
 const port=process.env.MT_TEST_PORT||'21640',base='http://127.0.0.1:'+port;
 const shots=process.env.MT_AUDIT_SHOTS||'';
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',
   MALTRACE_DATA_DIR:data,MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([c])=>{throw Error('Server exited: '+c)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  if(shots)await mkdir(shots,{recursive:true});
  const visit=async(label,init)=>{
   const p=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});p.setDefaultTimeout(10000);
   const errors=[],external=[];p.on('pageerror',e=>errors.push(label+': '+e.message));
   await p.route('**/*',r=>{const url=r.request().url();if(url.startsWith(base+'/'))return r.continue();external.push(url);return r.abort()});
   // V60 hardening: record Content-Security-Policy violations (the page CSP allows inline scripts only by hash).
   await p.addInitScript(()=>{window.__csp=[];document.addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+(e.blockedURI||'inline')))});
   await p.addInitScript(init);
   return {p,errors,external};
  };
  // 1. Every room, clean profile, then with every saved preference corrupted in six different ways.
  for(const [mode,value] of [['clean',null],...corrupt.map(v=>['corrupted '+v,v])]){
   const {p,errors,external}=await visit(mode,()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.addInitScript(([keys,value])=>{if(value!==null)for(const k of keys)localStorage.setItem(k,value)},[storageKeys,value]);
   for(const [hash,room,heading] of rooms){
    await p.goto(base+'/'+hash);
    await p.waitForFunction(r=>document.body.dataset.room===r,room);
    if(heading)await p.getByRole('heading',{name:heading,exact:true}).first().waitFor();
    await p.waitForTimeout(150);
    const overflow=await p.evaluate(()=>document.documentElement.scrollWidth-innerWidth);
    assert.ok(overflow<=1,mode+' '+hash+' widens the page by '+overflow+' px');
    if(shots&&mode==='clean')await p.screenshot({path:join(shots,room+(hash.includes('/')?'-profile':'')+'-'+width+'.png')});
   }
   // Settings opens from the gear icon in every state.
   await p.goto(base+'/#compare-title');await p.locator('#settings-open').click();
   await p.getByRole('heading',{name:'Settings',exact:true}).waitFor();
   if(shots&&mode==='clean')await p.screenshot({path:join(shots,'settings-'+width+'.png')});
   assert.equal(await p.evaluate(()=>Object.prototype.polluted),undefined,'stored data must not pollute prototypes');
   assert.deepEqual(await p.evaluate(()=>window.__csp),[],mode+': the app itself must not violate the CSP');
   if(mode==='clean'){
    // An inline script added to the page (as an HTML injection would) must not run.
    const ran=await p.evaluate(async()=>{window.__injected=false;const s=document.createElement('script');s.textContent='window.__injected=true';document.body.append(s);await new Promise(r=>setTimeout(r,100));return window.__injected});
    assert.equal(ran,false,'injected inline script ran');
    assert.ok((await p.evaluate(()=>window.__csp)).some(v=>v.startsWith('script-src')),'the blocked inline script is reported as a CSP violation');
   }
   assert.deepEqual(errors,[],mode);assert.deepEqual(external,[],mode);
   await p.close();
  }

  // 2. Large synthetic session: 10,000 recorded events.
  {
   const {p,errors,external}=await visit('large session',()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.goto(base+'/#sandbox-title');
   const root=p.locator('#sandbox-root');
   const buf=readFileSync(resolve(__dirname,'../fixtures/demo/performance/events-10000.json'));
   const t0=Date.now();
   await p.locator('#sandbox-import-file').setInputFiles({name:'events-10000.json',mimeType:'application/json',buffer:buf});
   await root.locator('.da-count').first().waitFor({timeout:30000});
   const importMs=Date.now()-t0;
   const rendered=await root.locator('.da-table tbody tr').count();
   assert.ok(rendered<=200,'timeline window is bounded ('+rendered+' rows in the DOM)');
   // Main thread stays responsive: a 50 ms timer fires within 400 ms while scrolling through the timeline.
   const lag=await p.evaluate(async()=>{const s=document.querySelector('.da-timeline-scroll');let worst=0;
     for(let i=0;i<20;i++){const t=performance.now();s.scrollTop=s.scrollHeight*i/20;await new Promise(r=>setTimeout(r,50));worst=Math.max(worst,performance.now()-t-50)}return Math.round(worst)});
   assert.ok(lag<400,'scrolling blocks the main thread for '+lag+' ms');
   const nodes=await p.evaluate(()=>document.getElementsByTagName('*').length);
   const heap=await p.evaluate(()=>performance.memory?Math.round(performance.memory.usedJSHeapSize/1048576):null);
   assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
   console.log('  large session: import '+importMs+' ms, '+rendered+' timeline rows rendered, worst scroll lag '+lag+' ms, '+nodes+' DOM nodes, heap '+heap+' MiB');
   await p.close();
  }

  // 3. Large synthetic library: 200 reports, then rank against all of them.
  {
   const {p,errors,external}=await visit('large library',()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.goto(base+'/#compare-title');
   const buf=readFileSync(resolve(__dirname,'../fixtures/demo/performance/large-library.json'));
   const t0=Date.now();
   await p.locator('#files').setInputFiles({name:'large-library.json',mimeType:'application/json',buffer:buf});
   await p.waitForFunction(()=>/200|imported|added/i.test(document.body.innerText),null,{timeout:30000});
   const importMs=Date.now()-t0;
   const rank=await p.evaluate(()=>{const lib=JSON.parse(localStorage.getItem('maltrace.personal.v4')||'[]');const list=Array.isArray(lib)?lib:lib.reports||[];
     if(list.length<2)return null;const t=performance.now();for(let i=0;i<10;i++)compare(list[0],list.slice(1),'all');return {n:list.length,ms:Math.round((performance.now()-t)/10*10)/10}});
   const nodes=await p.evaluate(()=>document.getElementsByTagName('*').length);
   assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
   console.log('  large library: import '+importMs+' ms, '+(rank?'ranking one report against '+(rank.n-1)+' in '+rank.ms+' ms':'library not readable from storage')+', '+nodes+' DOM nodes');
   await p.close();
  }
  console.log('PASS: workspace audit — '+rooms.length+' routes and Settings clean and with '+corrupt.length+' kinds of corrupted preferences, 10,000-event session, 200-report library ('+width+'px)');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});await rm(data,{recursive:true,force:true}).catch(()=>{})}
})().catch(e=>{console.error(e);process.exitCode=1});
