// V42 unified evidence graph: Sandbox graph controls, inspector, relationship classes, no fabricated ancestry,
// progressive loading, export, and the side-by-side comparison graph with synchronized selection.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync}=require('node:fs');
const {resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21210',base='http://127.0.0.1:'+port;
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
  // Synthetic CAPE report: PID 300 names a parent (PID 999) that is not in the report; no ancestry may be invented.
  const call=(api,t)=>({api,timestamp:'2026-12-01 10:00:0'+t+',000',category:'registry',status:true,arguments:[]});
  const cape={info:{id:77,started:'2026-12-01 10:00:00'},target:{file:{name:'fixture.exe'}},
   behavior:{processes:[{process_id:100,parent_id:4,process_name:'root.exe',calls:[call('RegSetValueExW',1)]},{process_id:200,parent_id:100,process_name:'child.exe',calls:[call('NtWriteFile',2)]},
     {process_id:300,parent_id:999,process_name:'orphan.exe',calls:[]}],
    summary:{write_files:Array.from({length:45},(_,i)=>'C:\\Synthetic\\file'+i+'.tmp'),write_keys:['HKCU\\Software\\Synthetic\\Run']}},
   network:{dns:[{request:'fixture.example',type:'A',answers:[]}]},screenshots:[{number:1,timestamp:'2026-12-01 10:00:02,500',process_id:200,event:'behavior.processes[1].calls[0]'}]};
  await p.goto(base+'/#sandbox-title');
  await p.locator('#sandbox-root input[type=file]').first().setInputFiles({name:'cape.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(cape))});
  await p.getByRole('tab',{name:/Evidence graph/}).click();
  const g=p.locator('.eg-wrap').first();
  await g.locator('.eg-status').filter({hasText:/nodes shown/}).waitFor();
  // Progressive loading: 45 files, collapsed by default, first 40 then "Load 5 more".
  await g.locator('.eg-group').filter({hasText:'Files · 45'}).dispatchEvent('click');
  await g.locator('.eg-more').filter({hasText:'Load 5 more of 5'}).dispatchEvent('click');
  assert.equal(await g.locator('.eg-file').count(),45);
  // Search, inspector, documented parent.
  const search=g.getByRole('searchbox');await search.fill('child.exe');await g.getByRole('button',{name:'Find next'}).click();
  const insp=g.locator('.eg-inspector');
  await insp.getByText('The report lists PID 100 as the parent of PID 200.').waitFor();
  assert.match(await insp.textContent(),/Documented.*root\.exe \(PID 100\)/s);
  assert.match(await insp.textContent(),/Screenshot 1.*Screenshot metadata documents PID 200/s);
  await search.fill('orphan');await g.getByRole('button',{name:'Find next'}).click();
  await insp.getByText('Recorded in the report. No relationship to another item is recorded.').waitFor();
  assert.match(await insp.textContent(),/Parent PID\s*999/);
  assert.doesNotMatch(await insp.textContent(),/lists PID 999 as the parent/);
  // Zoom, fit, minimap, filters, severity highlighting.
  const tf=()=>g.locator('svg.eg-svg > g').getAttribute('transform');
  const before=await tf();await g.getByRole('button',{name:'Zoom in'}).click();assert.notEqual(await tf(),before);
  await g.getByRole('button',{name:'Fit'}).click();
  await g.locator('.eg-stage').hover();await p.mouse.wheel(0,-300);assert.ok((await tf()).includes('scale('));
  assert.equal(await g.locator('svg.eg-mini').count(),1);
  await g.getByText('Categories, highlighting and export').click();
  await g.getByLabel(/^ Files \(45\)$/).uncheck();assert.equal(await g.locator('.eg-file').count(),0);
  await g.getByLabel(/^ Files \(45\)$/).check();
  await g.getByLabel(/Highlight severity evidence/).check();
  const [dl]=await Promise.all([p.waitForEvent('download'),g.getByRole('button',{name:'Export JSON'}).click()]);
  const exp=JSON.parse(readFileSync(await dl.path(),'utf8'));
  assert.equal(exp.schema,'maltrace/evidence-graph-v1');
  assert.ok(exp.edges.some(e=>e.from==='process:100'&&e.to==='process:200'&&e.class==='documented'));
  assert.ok(!exp.edges.some(e=>e.to==='process:300'&&e.from.startsWith('process:')),'no invented parent for PID 300');
  const [svg]=await Promise.all([p.waitForEvent('download'),g.getByRole('button',{name:'Export SVG'}).click()]);
  assert.match(readFileSync(await svg.path(),'utf8'),/^<svg[^>]*xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  // Keyboard-accessible list alternative.
  await g.getByText('Show visible nodes as a list').click();
  await g.locator('.eg-list').getByRole('button',{name:'root.exe (PID 100)'}).click();
  await insp.getByRole('heading',{name:'root.exe (PID 100)'}).waitFor();
  // Comparison graph in Compare.
  const F=(source,id,label)=>({id,source,label,evidence:'Synthetic '+label,evidenceState:'observed'});
  const tel=(target)=>({networkAvailable:true,records:[{kind:'dns',protocol:'DNS',target,port:'53',path:'',actor:'',time:'',value:''}],processes:[{pid:10,ppid:null,name:'a.exe',path:'C:\\a.exe'}],timeline:[]});
  const ra={schema:'maltrace/v1',name:'Graph A',findings:[F('dynamic','attack-t1112','Modify Registry'),F('static','cap-x','Cap X')],telemetry:tel('shared.example')};
  const rb={schema:'maltrace/v1',name:'Graph B',findings:[F('dynamic','attack-t1112','Modify Registry'),F('static','cap-y','Cap Y')],telemetry:tel('other.example')};
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([['a.json',ra],['b.json',rb]].map(([name,o])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(o))})));
  await p.locator('#query').getByRole('option',{name:/Graph B/}).waitFor({state:'attached'});
  await p.locator('#query').selectOption({label:(await p.locator('#query option').filter({hasText:'Graph A'}).textContent()).trim()});
  await p.getByText('Supporting evidence',{exact:true}).click();
  const cmp=p.locator('#evidence-graph-compare');
  await cmp.getByRole('button',{name:'Show evidence graphs'}).click();
  await cmp.getByText(/items in both graphs/).waitFor();
  const [ga,gb]=[cmp.locator('.eg-wrap').nth(0),cmp.locator('.eg-wrap').nth(1)];
  await ga.getByRole('searchbox').fill('t1112');await ga.getByRole('button',{name:'Find next'}).click();
  await ga.locator('.eg-inspector').getByText('Also present in the other report.').waitFor();
  assert.match(await gb.locator('.eg-inspector h4').textContent(),/T1112/,'selection is synchronized');
  await ga.getByRole('searchbox').fill('Cap X');await ga.getByRole('button',{name:'Find next'}).click();
  await ga.locator('.eg-inspector').getByText(/Not present in the other report/).waitFor();
  assert.ok(await ga.locator('.eg-shared').count()>=2&&await ga.locator('.eg-unique').count()>=1);
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V42 evidence graph: progressive loading, search, inspector, documented vs recorded relationships, no invented ancestry, zoom/fit/minimap/filters/severity, JSON+SVG export, list view, synchronized comparison graphs ('+width+'px).');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
