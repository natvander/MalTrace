// V59 reference library: technique filter, related profiles, sources and review panel (automated source check),
// tactic-level potential impact in the technique inspector, and illustrative labelling. Bundled public data only.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync,rmSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');
const quality=require('../web/library-quality.js');
(async()=>{
 const port=process.env.MT_TEST_PORT||'21657',base='http://127.0.0.1:'+port;
 const data=mkdtempSync(join(tmpdir(),'mt-v59-'));
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(10000);
  const errors=[],external=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#encyclopedia');
  await p.getByRole('heading',{name:'Malware Encyclopedia',exact:true}).waitFor();
  const count=()=>p.evaluate(()=>document.querySelectorAll('#encyclopedia-cards article').length);
  const all=await count();
  // Technique filter: by ID prefix and by name.
  const tech=p.getByRole('combobox',{name:'Technique'});
  await tech.fill('T1486');await p.waitForTimeout(100);
  const ransom=await count();
  assert.ok(ransom>0&&ransom<all,'T1486 narrows the list ('+ransom+' of '+all+')');
  assert.match(await p.locator('#encyclopedia-cards').textContent(),/WannaCry/);
  await tech.fill('keylogging');await p.waitForTimeout(100);
  assert.ok(await count()>0&&await count()<all);
  await tech.fill('T9999');await p.waitForTimeout(100);
  assert.match(await p.locator('#encyclopedia').textContent(),/Try a different search or clear the filters/);
  await p.locator('#encyclopedia-reset').click();
  assert.equal(await tech.inputValue(),'');assert.equal(await count(),all);
  // Article: related profiles and the sources and review panel.
  await p.goto(base+'/#encyclopedia/wannacry');
  await p.locator('#encyclopedia-article-title',{hasText:'WannaCry'}).waitFor();
  const article=p.locator('#encyclopedia');
  const related=article.getByRole('region',{name:'Related profiles'}).or(article.locator('[aria-label="Related profiles"]'));
  await related.first().waitFor();
  assert.ok(await related.first().locator('tbody tr').count()>=1);
  assert.match(await article.textContent(),/not a relationship or attribution/);
  const firstRelated=await related.first().locator('tbody tr a').first().getAttribute('href');
  assert.match(firstRelated,/^#encyclopedia\//);
  const review=article.locator('.profile-review');
  const q=quality.profiles.S0366;
  assert.match(await review.textContent(),new RegExp('Last reviewed\\s*'+quality.checkedAt+' · automated source check \\(validator '+quality.validatorVersion.replace(/\./g,'\\.')+'\\): '+q.passed+' of '+q.checks+' checks passed'));
  assert.match(await review.textContent(),/Aliases\s*WanaCry, WanaCrypt/);
  assert.match(await review.textContent(),/Source release\s*MITRE ATT&CK Enterprise 20\.1 · released 2026-11-05/);
  assert.match(await review.textContent(),/not an analyst review of the underlying reporting/);
  // Technique inspector: why it is listed, tactic-level potential impact.
  await article.locator('.attack-matrix .attack-cell[data-technique-id="T1486"]').first().click();
  const inspector=article.getByRole('region',{name:'Technique evidence inspector'});
  await inspector.getByText(/Potential impact:/).waitFor();
  assert.match(await inspector.textContent(),/Why it is listed for WannaCry: .*Potential impact: Reduced availability or integrity of systems and data\..*general meaning of the tactic, not a finding about this profile/s);
  // Behavior diagram stays labelled as illustrative.
  assert.match(await article.textContent(),/Educational diagram · arranged from documented public mappings\. It is not a recorded execution/);
  // A profile without references says so in its review notes.
  const bare=Object.entries(quality.profiles).find(([,v])=>v.warnings.includes('no external references'));
  if(bare){await p.goto(base+'/#encyclopedia/'+bare[0].toLowerCase());await article.locator('.profile-review').waitFor();assert.match(await article.locator('.profile-review').textContent(),/no external references/)}
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true,'no horizontal overflow');
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: V59 technique filter, related profiles, sources and review ('+quality.checkedAt+'), potential impact, illustrative labels ('+width+'px)');
 }finally{await browser?.close();server.kill();await closed.catch(()=>{});rmSync(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
