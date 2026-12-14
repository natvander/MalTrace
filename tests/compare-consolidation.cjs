// V53 Compare consolidation: function inspection is a compact action inside the comparison workspace; every matched
// finding (report × report and report × MITRE profile) uses one evidence card with provenance and the shared
// Assembly + C viewer; Why this match? and the Evidence inspector link to that card instead of repeating code;
// saved code indexes open matched function pairs in the same viewer; references sit above a full-width comparison.
// Synthetic reports and synthetic code indexes only; nothing is executed and no external request is allowed.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const data=await mkdtemp(join(tmpdir(),'mt53-test-'));
 const port=process.env.MT_TEST_PORT||'21330',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_DATA_DIR:data},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),once(server,'exit').then(()=>{throw Error('Server startup failed')})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280),narrow=width<=770;
  const p=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(url.startsWith(base+'/'))return r.continue();external.push(url);return r.abort()});
  await p.addInitScript(()=>{if(!sessionStorage.getItem('seeded')){sessionStorage.setItem('seeded','1');localStorage.setItem('maltrace.setup.seen.v1','1');localStorage.setItem('maltrace.compare.view.v1','detailed')}});
  const detail=p.locator('#detail');
  const noOverflow=async label=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,label+' must not widen the page');

  // 1. Function inspection: a compact action, closed by default, opened in place and by its route.
  await p.goto(base+'/#compare-title');
  await p.getByRole('heading',{name:'Compare Findings',exact:true}).waitFor();
  const action=p.locator('#inspect-functions'),inspector=p.locator('#code-evidence');
  assert.equal(await inspector.isVisible(),false);
  assert.equal(await action.getAttribute('aria-expanded'),'false');
  assert.equal(await p.locator('#compare-workspace #code-evidence').count(),1,'the inspector lives in the comparison workspace');
  assert.equal(await p.locator('#code-a-file').count(),1,'exactly one manual function form');
  await action.click();
  assert.equal(await inspector.isVisible(),true);assert.equal(await action.getAttribute('aria-expanded'),'true');
  assert.equal(await p.evaluate(()=>document.activeElement.id),'code-compare-title');
  await inspector.getByRole('button',{name:'Open code comparison demo'}).click();
  const demo=inspector.locator('#code-compare-result .code-viewer');
  assert.match(await inspector.locator('#code-compare-result').textContent(),/Illustrative code demo.*textual heuristic/s);
  assert.equal(await demo.locator('.cv-tab[aria-selected="true"]').textContent(),' Assembly + C','Assembly + C is the default view');
  await inspector.getByRole('button',{name:'Close function inspection'}).click();
  assert.equal(await inspector.isVisible(),false);assert.equal(await action.getAttribute('aria-expanded'),'false');
  await p.goto(base+'/#code-evidence');
  await p.locator('#code-compare-title').waitFor();
  assert.equal(await inspector.isVisible(),true,'the #code-evidence route opens the inspector');

  // 2. Report × report (built-in Sample C × Sample A): one card per shared finding, code shown once.
  await p.goto(base+'/#compare-title');
  await p.getByRole('combobox',{name:'Reference library'}).selectOption('mine');
  const pick=async(sel,name)=>p.locator(sel).selectOption({label:(await p.locator(sel+' option').filter({hasText:name}).first().textContent()).trim()});
  await pick('#query','Sample C');await pick('#reference','Sample A');
  const where=detail.getByRole('region',{name:'Where they match'});
  const cards=where.locator('details.match-card');
  assert.equal(await cards.count(),4,'Detailed shows a card for every shared finding');
  for(let i=0;i<4;i++){
    const c=cards.nth(i);
    assert.match(await c.locator('.match-basis').textContent(),/^Textual match Both reports name the same finding ID.*does not verify/);
    assert.match(await c.locator('.proof-mine').textContent(),/Sample C.*Sample.*Provenance: built-in simulated report.*Code excerpt: /s);
    assert.match(await c.locator('.proof-theirs').textContent(),/Sample A.*Reference.*Provenance: /s);
    assert.equal(await c.locator('.match-code-title').textContent(),'Code evidence');
  }
  const coded=cards.filter({has:p.locator('.code-viewer')});
  assert.equal(await coded.count(),3);
  assert.equal(await cards.first().locator('.code-viewer').count(),1,'cards with code come first');
  const plain=cards.filter({hasNot:p.locator('.code-viewer')});
  assert.equal(await plain.count(),1);
  assert.match(await plain.locator('.match-code .cv-missing').textContent({timeout:2000}),/^Code evidence unavailable: neither report supplies a code excerpt for this finding\./);
  // The code viewer appears only in the cards: not in Why this match? and not again in the Evidence inspector.
  const why=detail.getByRole('region',{name:'Why this match?',exact:true});
  assert.equal(await why.locator('.code-viewer').count(),0);
  await p.getByText('Supporting evidence',{exact:true}).click().catch(()=>{});
  const insp=p.locator('#evidence-inspector');await insp.waitFor();
  assert.equal(await insp.locator('.code-viewer').count(),0,'a shared finding is not shown twice');
  await insp.getByRole('link',{name:'Open its evidence card'}).click();
  await p.waitForFunction(()=>document.activeElement?.closest('details.match-card')?.open===true);
  assert.equal(await detail.locator('.code-viewer').count(),3,'one viewer per shared finding with code');
  // The viewer keeps line numbers, addresses, provenance and the textual-match caveat.
  const v=coded.first().locator('.code-viewer');
  assert.ok(await v.locator('.cv-ln').count()>0);
  assert.match(await v.locator('.cv-meta').first().textContent(),/0x40/);
  assert.match(await v.locator('.cv-basis').textContent(),/not verified equivalent behavior/);
  assert.match(await v.locator('.cv-context').textContent(),/Report provenance/);
  // One Code evidence section explains what code exists on each side.
  const codeSec=detail.getByRole('region',{name:'Code evidence'});
  assert.match(await codeSec.locator('.code-availability').textContent(),/Sample C: 3 of 4 matched findings carry a code excerpt\. No sample SHA-256.*Sample A: 3 of 4/s);
  assert.match(await codeSec.getByRole('region',{name:'Code similarity'}).textContent(),/Code index unavailable/);
  assert.equal(await detail.getByText('Open Code Evidence').count(),0,'the old Code Evidence note is gone');
  await noOverflow('Report × report');
  // Overview shows at most three cards and offers the rest.
  await detail.getByRole('button',{name:'Overview',exact:true}).click();
  assert.equal(await where.locator('details.match-card').count(),3);
  await where.getByRole('button',{name:'Show all 4 matches'}).click();
  assert.equal(await detail.getByRole('button',{name:'Detailed',exact:true}).getAttribute('aria-pressed'),'true');
  assert.equal(await where.locator('details.match-card').count(),4);

  // 3. Report × MITRE profile: the same card, with the documented association and the profile's missing code stated.
  await p.getByRole('combobox',{name:'Reference library'}).selectOption('built');
  await pick('#query','Sample A');
  await p.getByRole('combobox',{name:'Compare with'}).selectOption('S0366');
  await detail.getByRole('heading',{name:'Sample A × WannaCry',exact:true}).waitFor();
  const pcards=where.locator('details.match-card');
  assert.ok(await pcards.count()>3);
  for(const i of [0,await pcards.count()-1]){
    const c=pcards.nth(i);
    assert.match(await c.locator('.match-basis').textContent(),/^Documented association .*not verified behavior/);
    assert.match(await c.locator('.proof-theirs').textContent(),/WannaCry.*MITRE ATT&CK public profile.*Provenance: MITRE ATT&CK® Enterprise.*Code excerpt: none\. Public profiles document techniques/s);
  }
  const pplain=pcards.filter({hasNot:p.locator('.code-viewer')}).first();
  if(await pplain.getAttribute('open')===null)await pplain.locator('summary').click();
  assert.match(await pplain.locator('.match-code .cv-missing').textContent(),/^Code evidence unavailable: Sample A supplies no code excerpt for this technique, and public ATT&CK profiles document techniques, not executable code\.$/);
  const pcoded=pcards.filter({has:p.locator('.code-viewer')}).first();
  assert.match(await pcoded.locator('.cv-pane[data-side="b"] .cv-missing').first().textContent(),/^Code evidence unavailable: public ATT&CK profiles document techniques/);
  assert.match(await detail.getByRole('region',{name:'Code evidence'}).textContent(),/WannaCry: Code evidence unavailable: public ATT&CK profiles document techniques, not executable code\./);
  assert.equal(await detail.getByRole('region',{name:'Why this match?',exact:true}).locator('.code-viewer').count(),0);
  await noOverflow('Report × profile');

  // 4. Saved code indexes: matched function pairs open in the shared viewer; Assembly only, unnamed pairs flagged.
  const shaA='a'.repeat(64),shaB='b'.repeat(64);
  await p.evaluate(async([a,b])=>{
    const ins=(base,lines)=>lines.map((text,i)=>({address:(base+i*4).toString(16),text}));
    const body=['PUSH RBP','MOV RBP,RSP','SUB RSP,0x20','MOV EAX,0x4','ADD EAX,0x2','IMUL EAX,ECX','CMP EAX,0x9','JNE 0x140001030','ADD RSP,0x20','POP RBP','RET'];
    const other=['XOR EAX,EAX','SHL EAX,0x1','ROL EAX,0x8','DEC ECX','AND EDX,0x1','ADC EDX,0x7','RET'];
    const f=(rva,name,lines,base)=>({rva,name,runtime:false,truncated:false,instructions:ins(base,lines)});
    await codeIndexSave({sha256:a,machine:'x64',partial:false,functions:[f('1000','FUN_140001000',body,0x140001000),f('2000','decode_config',other,0x140002000)]},'index-a.exe');
    await codeIndexSave({sha256:b,machine:'x64',partial:false,functions:[f('1400','FUN_140001400',body.map(x=>x.replace('0x4','0x5')),0x140001400),f('2400','decode_config',other,0x140002400)]},'index-b.exe');
  },[shaA,shaB]);
  const cape=(name,sha)=>({target:{file:{name,sha256:sha}},behavior:{processes:[{process_name:name,process_id:5,parent_id:1}]}});
  await p.locator('#files').setInputFiles([['ia.json',cape('index-a.exe',shaA)],['ib.json',cape('index-b.exe',shaB)]].map(([name,obj])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))})));
  await p.getByText('2 reports processed.',{exact:true}).waitFor();
  await p.getByRole('combobox',{name:'Reference library'}).selectOption('mine');
  await pick('#query','index-a.exe');await pick('#reference','index-b.exe');
  const sim=detail.getByRole('region',{name:'Code similarity'});
  await sim.locator('.code-pairs button').first().waitFor();
  assert.equal(await sim.locator('.code-pairs button').count(),2);
  assert.match(await sim.textContent(),/1 of 2 matched pairs are between unnamed functions.*compiler runtime/s);
  const pv=sim.locator('.code-pair-view .code-viewer');await pv.waitFor();
  assert.equal(await sim.locator('.code-pairs button[aria-pressed="true"]').count(),1);
  assert.ok(await pv.locator('.cv-pane[data-side="a"] .cv-line[data-hl="exact"]').count()>=4,'identical instructions are exact');
  assert.match(await pv.locator('.cv-meta').first().textContent(),/decode_config · RVA 0x2000 · Saved Ghidra code index · index-a\.exe/);
  assert.match(await pv.locator('.cv-block[data-tab="c"] .cv-missing').first().textContent(),/^Code evidence unavailable: saved code indexes store assembly only\./);
  await sim.locator('.code-pairs button').nth(1).click();
  assert.equal(await sim.locator('.code-pairs button').nth(1).getAttribute('aria-pressed'),'true');
  assert.match(await pv.locator('.cv-meta').first().textContent(),/FUN_140001000 · RVA 0x1000/);
  assert.ok(await pv.locator('.cv-pane[data-side="a"] .cv-line[data-hl="partial"]').count()>=1,'a changed constant is partial');
  // Code similarity stays a separate measure: the finding score is unaffected by the indexes.
  assert.match(await detail.getByRole('region',{name:'Code evidence'}).textContent(),/never enter the similarity score above/);
  await noOverflow('Index pair viewer');

  // 5. Layout: references sit next to the setup on wide screens and after the comparison on narrow ones;
  //    the comparison and its tables use the full width.
  const box=async sel=>p.locator(sel).first().boundingBox();
  const rank=await box('#compare-workspace .compare-rank'),det=await box('#detail'),controls=await box('#compare-workspace .compare-controls');
  if(narrow)assert.ok(rank.y>det.y,'narrow: references follow the comparison');
  else{assert.ok(rank.y<det.y,'wide: references precede the comparison');assert.ok(Math.abs(det.width-controls.width)<2,'comparison is full width')}
  await p.getByText('Supporting evidence',{exact:true}).click().catch(()=>{});
  const table=await box('#detail .side-by-side'),wrap=await box('#detail .table-scroll');
  assert.ok(table.width>=wrap.width-4,'tables fill their container');
  const cols=await p.locator('#detail .compare-table').first().evaluate(t=>[...t.rows[0].cells].map(c=>Math.round(c.getBoundingClientRect().width)));
  assert.ok(cols[0]<cols.reduce((n,x)=>n+x,0)*.4,'the label column does not dominate: '+cols);
  await noOverflow('Layout');

  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V53 compare consolidation, one evidence card, index pair viewer and layout ('+width+'px)');
 }catch(e){console.error(e);process.exitCode=1}
 finally{await browser?.close();server.kill();await closed;await rm(data,{recursive:true,force:true})}
})();
