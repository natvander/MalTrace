// V47 reference library: the generated ATT&CK catalog (profiles shared by Encyclopedia and Compare) is consistent,
// long text loads on demand, standardized profile sections state unavailable data, technique selection links the
// matrix, table and inspector, and Compare filters references by category and platform. Public reference metadata only.
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm,readFile}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const vm=require('node:vm');
const {chromium}=require('playwright');

async function catalog(){
 const ctx={};vm.createContext(ctx);
 for(const f of ['attack-catalog.js','attack-reports.js','attack-library.js'])
   vm.runInContext((await readFile(resolve(__dirname,'../web',f),'utf8'))+
     ';globalThis.out=Object.assign(globalThis.out||{},{attackCatalogVersion:typeof attackCatalogVersion!=="undefined"?attackCatalogVersion:undefined,'+
     'attackTechniqueCatalog:typeof attackTechniqueCatalog!=="undefined"?attackTechniqueCatalog:undefined,attackPublicProfiles:typeof attackPublicProfiles!=="undefined"?attackPublicProfiles:undefined,'+
     'attackReportSources:typeof attackReportSources!=="undefined"?attackReportSources:undefined,attackProfileReports:typeof attackProfileReports!=="undefined"?attackProfileReports:undefined,'+
     'attackTacticOrder:typeof attackTacticOrder!=="undefined"?attackTacticOrder:undefined,attackProfileLibrary:typeof attackProfileLibrary!=="undefined"?attackProfileLibrary:undefined,'+
     'attackTechniqueLibrary:typeof attackTechniqueLibrary!=="undefined"?attackTechniqueLibrary:undefined})',ctx);
 return Object.fromEntries(Object.entries(ctx.out).filter(([,v])=>v!==undefined));
}

(async()=>{
 // 1. Dataset consistency (no browser).
 const c=await catalog(), profiles=c.attackPublicProfiles, reports=c.attackProfileReports;
 assert.equal(c.attackReportSources.Enterprise.version,c.attackReportSources.ICS.version);
 assert.match(c.attackReportSources.Enterprise.released,/^\d{4}-\d{2}-\d{2}$/);
 assert.match(c.attackReportSources.Enterprise.sha256,/^[0-9a-f]{64}$/);
 assert.equal(c.attackCatalogVersion,c.attackReportSources.Enterprise.version);
 assert.ok(profiles.length>=100,'at least 100 profiles ('+profiles.length+')');
 assert.equal(c.attackReportSources.profiles,profiles.length);
 assert.equal(new Set(profiles.map(p=>p[0])).size,profiles.length,'unique profile IDs');
 assert.equal(new Set(profiles.map(p=>p[1].toLowerCase())).size,profiles.length,'unique profile names');
 const categories=new Set(),tactics=new Set(c.attackTacticOrder);
 for(const [uid,name,ids] of profiles){
   const r=reports[uid];
   assert.match(uid,/^S\d{4}$/);assert.ok(r,uid+' report');
   for(const k of ['category','categorySource','summary','created','modified','platforms','aliases','coverage','cves','techniques','references','groups','campaigns'])assert.ok(k in r,uid+' '+k);
   assert.ok(['editorial','attack-description','unclassified'].includes(r.categorySource),uid);
   assert.ok(['standard','limited'].includes(r.coverage),uid);
   assert.equal(r.coverage,r.techniques.filter(t=>t.domain==='Enterprise').length>=10?'standard':'limited',uid+' coverage label');
   categories.add(r.category);
   const aliasKeys=r.aliases.map(a=>a.toLowerCase());
   assert.equal(new Set(aliasKeys).size,aliasKeys.length,uid+' aliases deduplicated');
   assert.ok(!aliasKeys.includes(name.toLowerCase()),uid+' alias repeats the name');
   assert.equal(JSON.stringify([...ids]),JSON.stringify([...new Set(ids)].sort()),uid+' technique IDs sorted and unique');
   for(const id of ids)assert.ok(Object.hasOwn(c.attackTechniqueCatalog,id),uid+' unknown technique '+id);
   const refs=new Set(r.references.map(x=>x[1]));
   for(const [label,url,date] of r.references){assert.ok(label&&url.startsWith('https://'),uid+' reference');if(date)assert.match(date,/^\d{4}(-\d{2}(-\d{2})?)?$/)}
   for(const t of r.techniques){
     assert.match(t.id,/^T\d{4}(\.\d{3})?$/);assert.ok(Array.isArray(t.tactics));
     for(const x of t.tactics)assert.ok(tactics.has(x),uid+' tactic '+x);
     for(const u of t.sources)assert.ok(refs.has(u),uid+' technique source is a cited reference');
     assert.ok(c.attackTechniqueLibrary[t.id],uid+' technique library '+t.id);
   }
   for(const id of r.cves)assert.match(id,/^CVE-\d{4}-\d{4,7}$/);
   for(const camp of r.campaigns){assert.match(camp.id,/^C\d{4}$/);if(camp.firstSeen)assert.match(camp.firstSeen,/^\d{4}-\d{2}-\d{2}$/)}
   assert.ok(c.attackProfileLibrary[uid]?.background,uid+' background');
   // Indicators are never bundled: profiles carry no IOC field.
   assert.ok(!('iocs' in r)&&!('indicators' in r),uid+' bundles no indicators');
 }
 for(const t of Object.values(c.attackTechniqueLibrary)){
   for(const [m] of t.mitigations)assert.match(m,/^M\d{4}$/);
   assert.ok(typeof t.description==='string');
 }
 assert.ok(categories.size>=8,'covers several malware categories: '+[...categories].join(', '));
 const curated=Object.values(reports).filter(r=>r.categorySource==='editorial').length;
 assert.equal(curated,c.attackReportSources.curated);

 // 2. Browser.
 const data=await mkdtemp(join(tmpdir(),'mt47-ref-'));
 const port=process.env.MT_TEST_PORT||'21108',base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,
   MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:'',MALTRACE_DATA_DIR:data},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await Promise.race([once(server.stdout,'data'),closed.then(([code])=>{throw Error('Server exited: '+code)})]);
  browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
  const width=Number(process.env.MT_TEST_WIDTH||1280);
  const p=await browser.newPage({viewport:{width,height:900}});p.setDefaultTimeout(10000);
  const errors=[],external=[],libraryRequests=[];p.on('pageerror',e=>errors.push(e.message));
  await p.route('**/*',r=>{const url=r.request().url();if(!url.startsWith(base+'/')){external.push(url);return r.abort()}
    if(url.endsWith('/attack-library.js'))libraryRequests.push(url);return r.continue()});
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));

  // Index: every profile listed; category and platform filters.
  let t0=Date.now();
  await p.goto(base+'/#encyclopedia');await p.locator('#encyclopedia-cards article').first().waitFor();
  const indexMs=Date.now()-t0;
  assert.equal(await p.locator('#encyclopedia-cards article[data-kind="report"]').count(),profiles.length);
  assert.equal(libraryRequests.length,0,'library is not loaded for the index');
  assert.equal(await p.evaluate(()=>typeof attackProfileLibrary),'undefined');
  await p.locator('#encyclopedia-platform').selectOption('Linux');
  const linux=profiles.filter(([uid])=>reports[uid].platforms.includes('Linux')).length;
  assert.equal(await p.locator('#encyclopedia-cards article[data-kind="report"]').count(),linux);
  await p.locator('#encyclopedia-kind').selectOption('Ransomware');
  const linuxRansom=profiles.filter(([uid])=>reports[uid].platforms.includes('Linux')&&reports[uid].category==='Ransomware').length;
  assert.equal(await p.locator('#encyclopedia-cards article[data-kind="report"]').count(),linuxRansom);
  await p.getByRole('button',{name:'Reset filter'}).click();
  assert.equal(await p.locator('#encyclopedia-platform').inputValue(),'');

  // A profile added from ATT&CK (not curated): standardized facts, availability, sections; library loads on demand.
  const [uid,name]=profiles.find(([u])=>reports[u].categorySource!=='editorial'&&reports[u].campaigns.some(x=>x.firstSeen))||profiles.find(([u])=>reports[u].categorySource!=='editorial');
  const r=reports[uid];
  t0=Date.now();
  await p.goto(base+'/#encyclopedia/'+uid.toLowerCase());
  const article=p.locator('#encyclopedia-article');
  await article.getByRole('heading',{name,exact:true,level:2}).waitFor();
  await article.getByText('Published background (MITRE ATT&CK description)').waitFor();
  const articleMs=Date.now()-t0;
  assert.equal(libraryRequests.length,1,'library requested once, on demand');
  const facts=await article.locator('.encyclopedia-facts').textContent();
  for(const label of ['Category','Classification source','Discovery','Last profile update','Comparison coverage','ATT&CK release'])assert.ok(facts.includes(label),label);
  assert.match(facts,r.categorySource==='attack-description'?/Derived from the wording of the ATT&CK description/:/No category stated/);
  const availability=await article.getByRole('region',{name:'Evidence availability'}).textContent();
  assert.match(availability,/Published:.*Observed: None bundled.*Educational illustration:.*Unavailable: Indicators of compromise and screenshots/s);
  const titles=await article.locator('h3').allTextContents();
  for(const s of ['ATT&CK matrix','Evidence inspector','Background and timeline','Techniques Used','Impact','Detection guidance','Mitigations','Relevant CVEs','Indicators of compromise','Screenshot evidence','References'])
    assert.ok(titles.includes(s),'section '+s);
  if(r.campaigns.some(x=>x.firstSeen))assert.ok(await article.locator('.campaign-timeline li').count()>=1);
  assert.match(await article.getByText(/^(ATT&CK detection strategies|Unavailable: no detection)/).first().textContent(),/./);
  // Matrix: one cell per technique and tactic; selecting a cell links table, matrix and inspector.
  const cells=r.techniques.reduce((n,t)=>n+Math.max(1,t.tactics.length),0);
  assert.equal(await article.locator('.attack-matrix .attack-cell').count(),cells);
  const tech=r.techniques[0];
  await article.locator('.attack-matrix .attack-cell[data-technique-id="'+tech.id+'"]').first().click();
  const inspector=article.getByRole('region',{name:'Technique evidence inspector'});
  await inspector.getByRole('heading',{name:tech.id+' · '+tech.name}).waitFor();
  assert.match(await inspector.textContent(),/Why it is listed for .*Potential impact: .*general meaning of the tactic.*ATT&CK technique description:.*Detection strategies:.*Mitigations:.*Sources:/s);
  assert.equal(await article.locator('tr.tech-linked').count(),await article.locator('tr[data-technique-id="'+tech.id+'"]').count());
  assert.ok(await article.locator('.attack-cell.tech-linked').count()>=1);
  assert.equal(await article.locator('.attack-cell.tech-linked:not([data-technique-id="'+tech.id+'"])').count(),0);
  // Sortable technique table.
  const table=article.getByRole('region',{name:'Techniques used'});
  await table.getByRole('button',{name:'ID',exact:true}).click();
  const ids=await table.locator('tbody tr').evaluateAll(rows=>rows.map(r=>r.dataset.techniqueId));
  assert.deepEqual(ids,[...ids].sort((a,b)=>a.localeCompare(b,undefined,{numeric:true})));
  assert.equal(await table.locator('th[aria-sort="ascending"]').count(),1);

  // Compare: the same catalog feeds the reference selector; category and platform filters; bookmarks persist.
  await p.goto(base+'/#compare-title');
  await p.locator('#source-pool').selectOption('built');
  await p.locator('#reference-filters').waitFor();
  const optionCount=()=>p.locator('#reference option:not([value="all"])').count();
  assert.equal(await optionCount(),profiles.length);
  await p.locator('#reference-category').selectOption('Ransomware');
  const ransom=profiles.filter(([u])=>reports[u].category==='Ransomware');
  assert.equal(await optionCount(),ransom.length);
  await p.locator('#reference-platform').selectOption('Linux');
  assert.equal(await optionCount(),ransom.filter(([u])=>reports[u].platforms.includes('Linux')).length);
  await p.locator('#reference-platform').selectOption('');
  const pick=ransom[0][0];
  await p.locator('#reference').selectOption(pick);
  const overlap=p.locator('#detail table.overlap-table');
  await overlap.waitFor();
  const firstRow=overlap.locator('tbody tr').first(),rowId=await firstRow.getAttribute('data-technique-id');
  await firstRow.locator('td').nth(2).click();
  assert.ok(await p.locator('#detail .tech-linked').count()>=1);
  assert.equal(await p.locator('#detail .tech-linked:not([data-technique-id="'+rowId+'"])').count(),0);
  await p.evaluate(u=>setPublicBookmark(u,true),pick);
  await p.reload();
  assert.ok(await p.evaluate(u=>publicBookmarks.has(u),pick),'bookmark persists');
  assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  assert.ok(indexMs<5000&&articleMs<8000,'render time index '+indexMs+' ms, profile '+articleMs+' ms');
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log('PASS: '+profiles.length+' profiles ('+curated+' curated) consistent with ATT&CK '+c.attackReportSources.Enterprise.version+
    ', on-demand library, standardized sections, linked technique highlighting, sortable tables, Compare filters and bookmarks; index '+indexMs+' ms, profile '+articleMs+' ms ('+width+'px).');
 }finally{await browser?.close();server.kill();await closed;await rm(data,{recursive:true,force:true})}
})().catch(e=>{console.error(e);process.exitCode=1});
