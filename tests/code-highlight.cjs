// V48 code comparison highlighting: side-by-side Assembly / Decompiled C viewer (web/code-highlight.js).
// Benign synthetic code only. Checks ON/OFF, persistence, highlight accuracy, navigation, tabs, missing code,
// evidence links, fullscreen and a large listing.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21220',base='http://127.0.0.1:'+port,width=Number(process.env.MT_TEST_WIDTH||1280);
 const data=mkdtempSync(join(tmpdir(),'mt-codehl-'));
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const ctx=await browser.newContext({viewport:{width,height:900}});
  const p=await ctx.newPage();p.setDefaultTimeout(8000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  const noOverflow=async why=>assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,why+': page must not scroll sideways');
  const hl=v=>v.locator('.cv-line[data-hl]');
  const classes=async(v,side)=>v.locator('.cv-pane[data-side="'+side+'"] .cv-line:not(.cv-gap)').evaluateAll(n=>n.map(x=>x.dataset.hl));
  const lineOf=(v,side,text)=>v.locator('.cv-pane[data-side="'+side+'"] .cv-line').filter({hasText:text});
  const openDemo=async()=>{await p.goto(base+'/#code-evidence');await p.getByRole('button',{name:'Open code comparison demo'}).click();const v=p.locator('#code-compare-result .code-viewer');await v.waitFor();return v};

  // 1. Ghidra Code Evidence demo: accuracy of the existing alignment and Ghidra's line mapping.
  let v=await openDemo();
  // V50: Assembly + C is the default; both blocks are shown, Assembly first.
  assert.equal(await v.getByRole('tab',{name:'Assembly + C'}).getAttribute('aria-selected'),'true');
  assert.deepEqual(await v.locator('.cv-block-title').allTextContents(),['Assembly','Decompiled C']);
  assert.deepEqual(await classes(v,'a'),['exact','partial','related','partial','exact','partial','exact','exact']);
  assert.equal(await v.locator('.cv-pane[data-side="a"] .cv-meta').count(),1,'function and source are shown once');
  // Show mapped assembly marks the Assembly block without leaving Assembly + C.
  await lineOf(v,'a','total += value').click();
  await v.getByRole('button',{name:'Show mapped assembly for A line 2'}).click();
  assert.equal(await v.getByRole('tab',{name:'Assembly + C'}).getAttribute('aria-selected'),'true');
  assert.match(await v.locator('.code-mapped').textContent(),/0x140001002.*ADD EAX,ECX/);
  await v.getByRole('tab',{name:'Assembly',exact:true}).click();
  assert.equal(await v.locator('.cv-block-title').count(),0,'a single view has no block titles');
  assert.deepEqual(await classes(v,'a'),['exact','partial','related','partial','exact']);
  assert.deepEqual(await classes(v,'b'),['exact','partial','related','partial','exact']);
  assert.match(await lineOf(v,'a','CMP EDX,0x4').getAttribute('title'),/^Related documented evidence: Ghidra maps this instruction to pseudocode line 1.*operands differ/);
  assert.match(await v.locator('.cv-pane[data-side="a"] .cv-line').first().textContent(),/1\s*0x140001000\s*XOR EAX,EAX/,'line number, address and code');
  assert.match(await v.locator('.cv-pane[data-side="a"] .cv-meta').textContent(),/demo_mix · VA 0x140001000 · Illustrative code demo/);
  assert.match(await v.textContent(),/Comparison finding.*None recorded.*ATT&CK association.*No documented association/s);
  // Syntax colors are present with highlighting on.
  assert.ok(await v.locator('.syn-op').count()>=10&&await v.locator('.syn-reg').count()>=10);
  // Tab switching (click and arrow key).
  await v.getByRole('tab',{name:'Decompiled C'}).click();
  assert.equal(await v.getByRole('tab',{name:'Decompiled C'}).getAttribute('aria-selected'),'true');
  assert.equal(await v.getByRole('tabpanel').getAttribute('aria-labelledby'),await v.getByRole('tab',{name:'Decompiled C'}).getAttribute('id'));
  assert.deepEqual(await classes(v,'a'),['partial','exact','exact']);
  assert.ok(await v.locator('.code-c .syn-kw').count()>0,'C keywords are syntax colored');
  await v.getByRole('tab',{name:'Decompiled C'}).press('ArrowLeft');
  assert.equal(await v.getByRole('tab',{name:'Assembly',exact:true}).getAttribute('aria-selected'),'true');
  assert.equal(await p.evaluate(()=>document.activeElement.textContent.trim()),'Assembly');

  // 2. Side-by-side navigation: selecting a line selects and reveals its aligned counterpart; previous/next.
  await lineOf(v,'a','ADD EAX,ECX').click();
  assert.equal(await v.locator('.cv-line.cv-selected').count(),2);
  assert.match(await lineOf(v,'b','ADD EAX,EDI').getAttribute('class'),/cv-selected/);
  assert.match(await v.locator('.cv-detail').textContent(),/A · Synthetic A line 2 · 0x140001002 · Partial match.*Counterpart: B · Synthetic B line 2 · 0x150001002 \(partial match\), scrolled into view/s);
  await v.getByRole('button',{name:'Next match'}).click();
  assert.match(await v.getByRole('status').first().textContent(),/Match 3 of 5/);
  assert.match(await lineOf(v,'a','CMP EDX,0x4').getAttribute('class'),/cv-selected/);
  await v.getByRole('button',{name:'Previous match'}).click();await v.getByRole('button',{name:'Previous match'}).click();await v.getByRole('button',{name:'Previous match'}).click();
  assert.match(await v.getByRole('status').first().textContent(),/Match 5 of 5/,'previous wraps around');
  // Matched-only filter: every demo line has an association, so nothing is hidden; search within displayed code.
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('matched');
  assert.equal(await v.locator('.cv-line.cv-hidden').count(),0);
  await v.getByRole('searchbox',{name:'Search displayed code'}).fill('eax');
  assert.match(await v.getByRole('status').first().textContent(),/2 matching lines for “eax”/);
  await v.getByRole('searchbox',{name:'Search displayed code'}).press('Enter');
  assert.match(await v.locator('.cv-pane[data-side="a"] .cv-line.cv-selected').textContent(),/EAX/);
  assert.equal(await v.locator('.cv-line.cv-hit').count(),4);

  // 3. Highlighting OFF restores plain syntax highlighting and disables the evidence controls.
  const bg=()=>lineOf(v,'a','XOR EAX,EAX').evaluate(n=>getComputedStyle(n).backgroundColor);
  const alpha=c=>{const m=c.match(/rgba?\(([^)]+)\)/);const x=m[1].split(/[ ,/]+/).filter(Boolean);return x.length>3?Number(x[3]):1};
  const onBg=await bg();assert.ok(alpha(onBg)>0&&alpha(onBg)<=0.2,'translucent highlight: '+onBg);
  const toggle=v.getByRole('button',{name:/Highlighting/});
  assert.equal(await toggle.getAttribute('aria-pressed'),'true');
  await toggle.click();
  assert.equal(await toggle.getAttribute('aria-pressed'),'false');
  assert.equal(alpha(await bg()),0,'no highlight background when off');
  assert.equal(await v.locator('.cv-legend').isHidden(),true);
  assert.equal(await v.getByRole('combobox',{name:'Lines to show'}).isDisabled(),true);
  assert.equal(await v.getByRole('button',{name:'Next match'}).isDisabled(),true);
  assert.equal(await v.locator('.cv-line.cv-hidden').count(),0,'all code shown while off');
  assert.match(await v.getByRole('status').first().textContent(),/Highlighting off: syntax colors only/);
  const opColor=await v.locator('.syn-op').first().evaluate(n=>getComputedStyle(n).color),txt=await v.locator('.cv-scroll').first().evaluate(n=>getComputedStyle(n).color);
  assert.notEqual(opColor,txt,'syntax colors remain when highlighting is off');
  assert.equal(await v.locator('.cv-mark').first().evaluate(n=>getComputedStyle(n).visibility),'hidden');

  // 4. Persistence: off, Decompiled C and the line filter survive a reload and apply to new viewers.
  await v.getByRole('tab',{name:'Decompiled C'}).click();
  assert.deepEqual(await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.code.highlight.v1'))),{on:false,filter:'matched',tab:'c',v:2});
  await p.reload();v=await openDemo();
  assert.equal(await v.getByRole('button',{name:/Highlighting/}).getAttribute('aria-pressed'),'false');
  assert.equal(await v.getByRole('tab',{name:'Decompiled C'}).getAttribute('aria-selected'),'true');
  await v.getByRole('button',{name:/Highlighting/}).click();
  assert.equal(await v.getByRole('combobox',{name:'Lines to show'}).inputValue(),'matched');
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('all');
  await v.getByRole('tab',{name:'Assembly',exact:true}).click();
  assert.deepEqual(await p.evaluate(()=>JSON.parse(localStorage.getItem('maltrace.code.highlight.v1'))),{on:true,filter:'all',tab:'assembly',v:2});
  // Mapped assembly from a C line.
  await v.getByRole('tab',{name:'Decompiled C'}).click();
  await lineOf(v,'a','total += value').click();
  await v.getByRole('button',{name:'Show mapped assembly for A line 2'}).click();
  assert.equal(await v.getByRole('tab',{name:'Assembly',exact:true}).getAttribute('aria-selected'),'true');
  assert.match(await v.locator('.code-mapped').textContent(),/0x140001002.*ADD EAX,ECX/);
  // Fullscreen (Fullscreen API, or the in-page expanded fallback).
  const full=v.getByRole('button',{name:'Expand code viewer'});
  await full.click();
  await p.waitForFunction(()=>{const x=document.querySelector('#code-compare-result .code-viewer');return document.fullscreenElement===x||x.classList.contains('cv-expanded')});
  assert.equal(await v.getByRole('button',{name:'Exit full screen'}).getAttribute('aria-pressed'),'true');
  const tall=await v.locator('.cv-scroll').first().evaluate(n=>n.getBoundingClientRect().height);
  await v.getByRole('button',{name:'Exit full screen'}).click();
  await p.waitForFunction(()=>{const x=document.querySelector('#code-compare-result .code-viewer');return document.fullscreenElement!==x&&!x.classList.contains('cv-expanded')});
  assert.ok(tall>=240,'fullscreen code area is tall: '+tall);
  await noOverflow('Code Evidence');

  // 5. Report excerpts: shared finding (line rules), one-sided C, unique finding, evidence integration.
  const F=(source,id,label,evidence,extra={})=>({id,source,label,evidence,evidenceState:'observed',...extra});
  const sample={schema:'maltrace/v1',name:'Code fixture sample',findings:[
   F('static','cap-xor','XOR decoding','Synthetic: decode loop at 0x401230',{references:['capa.rules[3]'],code:{function:'decode',address:'0x401230',origin:'Synthetic benign excerpt',
     assembly:'0x401230 mov ecx, 0x10        ; counter\n0x401235 xor byte [esi], 0x5a\n0x401238 inc esi\n0x401239 add eax, ebx\n0x40123b push eax\n0x40123c loop 0x401235\n; done',
     pseudocode:'for (int i = 0; i < 16; i++)\n  buf[i] ^= 0x5a;'}}),
   F('static','cap-http','HTTP client','Synthetic: WinHttpOpen import',{code:{function:'connect',address:'0x402000',origin:'Synthetic benign excerpt',assembly:'call dword [WinHttpOpen]\nret'}}),
   F('dynamic','attack-t1112','Modify Registry','behavior.processes[0].calls[3] RegSetValueExW',{code:{function:'set_value',assembly:'call dword [RegSetValueExW]'}})]};
  const ref={schema:'maltrace/v1',name:'Code fixture reference',findings:[
   F('static','cap-xor','XOR decoding','Synthetic: decode loop',{code:{function:'decode_ref',address:'0x501230',origin:'Synthetic benign excerpt',
     assembly:'0x501230 mov ecx, 0x20        ; other counter\n0x501235 xor byte [esi], 0x5a\n0x501238 inc esi\n0x501239 add ecx, [edi]\n0x50123b pop ebx\n0x50123c loop 0x501235'}}),
   F('dynamic','attack-t1112','Modify Registry','Synthetic reference registry write',{code:{function:'set_value',assembly:'call dword [RegSetValueExW]'}})]};
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([['sample.json',sample],['reference.json',ref]].map(([name,obj])=>({name,mimeType:'application/json',buffer:Buffer.from(JSON.stringify(obj))})));
  await p.locator('#query').getByRole('option',{name:/Code fixture reference/}).waitFor({state:'attached'});
  const pick=async(sel,name)=>p.locator(sel).selectOption({label:(await p.locator(sel+' option').filter({hasText:name}).first().textContent()).trim()});
  if(await p.locator('#source-pool').isVisible())await p.locator('#source-pool').selectOption('mine').catch(()=>{});
  await pick('#query','Code fixture sample');await pick('#reference','Code fixture reference');
  if(!await p.getByText('Supporting evidence',{exact:true}).isVisible()){await p.locator('#compare-options > summary').click();await p.locator('#detail').getByRole('button',{name:'Detailed',exact:true}).click()}
  await p.getByText('Supporting evidence',{exact:true}).click();
  const insp=p.locator('#evidence-inspector');await insp.waitFor();
  const choose=label=>insp.getByRole('combobox',{name:'Finding to inspect'}).selectOption({label});
  // V53: a shared finding's code is shown once, in its Where they match card; the inspector links there.
  const cardFor=name=>p.locator('#detail .where-match details.match-card').filter({has:p.locator('summary',{hasText:name})}).first();
  await choose('Shared · XOR decoding');
  assert.equal(await insp.locator('.code-viewer').count(),0);
  assert.match(await insp.locator('.inspector-code').textContent(),/Code excerpts for this shared finding are shown once, in Where they match/);
  let card=cardFor('XOR decoding');if(await card.getAttribute('open')===null)await card.locator('summary').click();
  v=card.locator('.code-viewer');
  assert.deepEqual(await classes(v,'a'),['partial','exact','exact','related','related','partial','blank']);
  assert.deepEqual(await classes(v,'b'),['partial','exact','exact','related','related','partial']);
  assert.equal(await lineOf(v,'a','mov ecx').getAttribute('data-row'),await lineOf(v,'b','mov ecx').getAttribute('data-row'),'aligned partial pair on one row');
  assert.match(await lineOf(v,'a','add eax').getAttribute('title'),/Aligned by mnemonic only; operands differ\. Related through the shared finding, not a line match/);
  assert.match(await lineOf(v,'a','push eax').getAttribute('title'),/no line-level counterpart/);
  assert.notEqual(await lineOf(v,'a','push eax').getAttribute('data-row'),await lineOf(v,'b','pop ebx').getAttribute('data-row'),'different instructions are never paired');
  assert.deepEqual(await lineOf(v,'a','mov ecx').locator('mark.code-change').allTextContents(),['1'],'comment differences are not marked');
  assert.match(await lineOf(v,'a','mov ecx').locator('.cv-addr').textContent(),/^0x401230$/);
  assert.match(await v.locator('.cv-context').textContent(),/Comparison finding.*Shared by both reports · XOR decoding.*Evidence references.*Code fixture sample: capa\.rules\[3\].*Code fixture reference: no references recorded.*ATT&CK association.*None documented.*Report provenance/s);
  assert.match(await insp.locator('.inspector-card').first().textContent(),/decode · 0x401230 · /);
  assert.match(await card.locator('.match-basis').textContent(),/Textual match/);
  // One-sided C: the sample's lines are related through the shared finding; the reference says it has no C.
  await v.getByRole('tab',{name:'Decompiled C'}).click();
  assert.deepEqual(await classes(v,'a'),['related','related']);
  assert.match(await v.locator('.cv-pane[data-side="b"] .cv-missing').textContent(),/^Code evidence unavailable: Code fixture reference supplies no C pseudocode excerpt for this finding\.$/);
  await v.getByRole('tab',{name:'Assembly',exact:true}).click();
  // Matched-only hides the comment line only.
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('matched');
  assert.equal(await v.locator('.cv-pane[data-side="a"] .cv-line.cv-hidden').count(),1);
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('all');
  // Unique finding: purple, reference unavailable stated explicitly.
  await choose('Sample only · HTTP client');
  v=insp.locator('.code-viewer');
  assert.deepEqual(await classes(v,'a'),['unique','unique']);
  assert.match(await v.locator('.cv-pane[data-side="b"] .cv-missing').textContent(),/Code evidence unavailable: Code fixture reference has no "HTTP client" finding\. Unavailable is not evidence of absence\./);
  await v.getByRole('button',{name:'Next match'}).isDisabled().then(x=>assert.equal(x,true,'unique lines are not matches'));
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('matched');
  assert.match(await v.textContent(),/No matched evidence in this view/);
  await v.getByRole('combobox',{name:'Lines to show'}).selectOption('all');
  // Identical excerpts of a shared ATT&CK finding: exact, with the documented technique link.
  card=cardFor('Modify Registry');if(await card.getAttribute('open')===null)await card.locator('summary').click();
  v=card.locator('.code-viewer');
  assert.deepEqual(await classes(v,'a'),['exact']);
  assert.match(await v.locator('.cv-context').textContent(),/T1112 · Modify Registry · from the finding ID, MITRE ATT&CK/);
  await noOverflow('Evidence inspector');

  // 6. Built-in demo: the Where they match card keeps both owners and the simulated-excerpt flag.
  await p.goto(base+'/#compare-title');
  await p.getByRole('combobox',{name:'Reference library'}).selectOption('mine');
  await pick('#query','Sample C');await pick('#reference','Sample A');
  const proof=cardFor('Data Encrypted for Impact');if(await proof.getAttribute('open')===null)await proof.locator('summary').click();
  assert.deepEqual(await proof.locator('.code-owner').allTextContents(),['Sample C','Sample A']);
  assert.match(await proof.textContent(),/Simulated excerpt: written for demonstration/);
  const pcls=await classes(proof.locator('.code-viewer'),'a');
  assert.ok(pcls.includes('exact')&&pcls.includes('partial'),'demo excerpts have exact and partial lines: '+pcls);
  // Report vs public profile: the report's code beside a profile that documents the technique but has no code.
  await p.getByRole('combobox',{name:'Reference library'}).selectOption('built');
  await pick('#query','Sample A');
  await p.getByRole('combobox',{name:'Compare with'}).selectOption('S0366');
  await p.locator('#detail').getByRole('heading',{name:'Sample A × WannaCry',exact:true}).waitFor();
  card=p.locator('.match-card').filter({has:p.locator('.code-viewer')}).filter({hasText:'Data Encrypted for Impact'}).first();
  v=card.locator('.code-viewer');
  assert.match(await card.locator('.proof-mine').textContent(),/Code excerpt: encrypt_file · 0x4023f0 · /);
  assert.match(await v.locator('.cv-pane[data-side="b"] .cv-missing').textContent(),/^Code evidence unavailable: public ATT&CK profiles document techniques, not executable code\.$/);
  assert.match(await v.locator('.cv-pane[data-side="b"] .code-owner').textContent(),/WannaCry/);
  assert.ok((await classes(v,'a')).every(c=>c==='related'||c==='blank'));
  assert.match(await v.locator('.cv-context').textContent(),/Technique documented by both · Data Encrypted for Impact.*T1486/s);
  await noOverflow('Report vs public profile');

  // 7. Large listing: 1,500 lines a side stays aligned, readable and quick.
  const big=await p.evaluate(()=>{
   const asm=k=>Array.from({length:1500},(_,i)=>i%10===3?'mov  eax, 0x'+(i*k).toString(16)+'    ; slot '+i:i%10===7?'call dword [Api'+i+']':'add  dword [ebp-0x'+(i%64).toString(16)+'], ecx').join('\n');
   const rep=name=>({name,analysis:{source:'file-import'},provenance:'imported'});
   const f=k=>({id:'cap-big',label:'Large listing',source:'static',evidence:'synthetic',code:{function:'big_'+k,address:'0x401000',origin:'Synthetic large listing',assembly:asm(k)}});
   const host=document.createElement('section');host.className='panel pad';host.id='big-host';document.querySelector('main')?.prepend(host);
   const t0=performance.now();host.append(codeHlFindingViewer(rep('Large A'),f(1),rep('Large B'),f(2)));const ms=performance.now()-t0;
   const sc=[...host.querySelectorAll('.cv-scroll')],rows=sc.map(s=>s.querySelectorAll('.cv-line').length);
   const hs=new Set([...sc[0].querySelectorAll('.cv-line')].slice(0,300).map(n=>n.getBoundingClientRect().height));
   sc[0].scrollTop=sc[0].scrollHeight;
   const cs=getComputedStyle(sc[0]);
   return {ms,rows,heights:[...hs],fontSize:parseFloat(cs.fontSize),lineHeight:parseFloat(getComputedStyle(sc[0].querySelector('.cv-line')).height),
     scrolls:sc[0].scrollHeight>sc[0].clientHeight,maxH:sc[0].clientHeight,vh:innerHeight};
  });
  assert.equal(big.rows[0],big.rows[1],'both sides have the same number of aligned rows');
  assert.ok(big.rows[0]>=1500);
  assert.equal(big.heights.length,1,'every row has the same height');
  assert.ok(big.fontSize>=12,'font size '+big.fontSize);
  assert.ok(big.lineHeight>=big.fontSize*1.4,'line height '+big.lineHeight);
  assert.ok(big.scrolls&&big.maxH<=big.vh*0.7,'the listing scrolls inside its pane');
  assert.ok(big.ms<3000,'render time '+Math.round(big.ms)+' ms');
  await p.waitForFunction(()=>{const s=[...document.querySelectorAll('#big-host .cv-scroll')];return s[1].scrollTop>0&&Math.abs(s[0].scrollTop-s[1].scrollTop)<2},null,{timeout:3000});
  const bigView=p.locator('#big-host .code-viewer');
  assert.match(await bigView.getByRole('status').first().textContent(),/Lines on both sides: 2700 exact · 300 partial/);
  await noOverflow('Large listing');

  // A pre-V50 record stored "assembly" even when it was only the default: it now opens Assembly + C. Decompiled C is kept.
  await p.evaluate(()=>localStorage.setItem('maltrace.code.highlight.v1',JSON.stringify({on:true,filter:'all',tab:'assembly'})));
  await p.reload();v=await openDemo();
  assert.equal(await v.getByRole('tab',{name:'Assembly + C'}).getAttribute('aria-selected'),'true');
  await v.getByRole('tab',{name:'Assembly + C'}).press('ArrowRight');
  assert.equal(await v.getByRole('tab',{name:'Assembly',exact:true}).getAttribute('aria-selected'),'true');

  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: code highlighting on/off, persistence, accuracy, side-by-side navigation, tabs, missing code, evidence links, fullscreen, large listing ('+width+'px, '+Math.round(big.ms)+' ms for 2×1500 lines)');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
