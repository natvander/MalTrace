'use strict';

const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtemp,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
  const dir=await mkdtemp(join(tmpdir(),'maltrace-investigation-'));
  const port=process.env.MT_TEST_PORT||'21245', base='http://127.0.0.1:'+port;
  const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env:{...process.env,
    MALTRACE_PORT:port,MALTRACE_DATA_DIR:dir,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',
    MALTRACE_OBJDUMP:join(dir,'missing.exe')},stdio:['ignore','pipe','inherit']});
  const closed=once(server,'close');let browser;
  try{
    await Promise.race([once(server.stdout,'data'),closed.then(()=>{throw Error('Server exited')})]);
    browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
    const width=Number(process.env.MT_TEST_WIDTH||1280), p=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});
    p.setDefaultTimeout(6500);
    const errors=[],outside=[];
    p.on('pageerror',error=>errors.push(error.message));
    await p.route('**/*',route=>{if(route.request().url().startsWith(base+'/'))return route.continue();
      outside.push(route.request().url());return route.abort()});
    const button=name=>p.getByRole('button',{name,exact:true});
    await p.goto(base);
    await p.getByRole('heading',{name:'Compare Findings'}).waitFor();
    await button('Investigations').click();
    const dialog=p.getByRole('dialog',{name:'Investigations'});
    await dialog.getByLabel('New case name').fill('Synthetic review');
    await button('Create case').click();
    await dialog.getByLabel('Case name',{exact:true}).fill('Renamed review');
    await dialog.getByLabel('Case status').selectOption('Investigating');
    await dialog.getByLabel('Analyst notes').fill('Benign QA fixture');
    await dialog.getByLabel('Case tags').fill('local, training');
    await dialog.getByLabel('Report to link').selectOption({label:'Sample A · demo'});
    await button('Link report').click();
    await dialog.getByLabel('Report to link').selectOption({label:'Sample B · demo'});
    await button('Link report').click();
    await button('Close investigations').click();
    await p.goto(base+'/#code-evidence');
    await button('Open code comparison demo').click();
    const viewer=p.locator('#code-compare-result .code-viewer');
    await viewer.locator('.cv-line[data-hl]').first().click();
    await button('Add assembly to case').click();
    assert.match(await viewer.locator('.cv-detail').innerText(),/does not establish equivalent behavior/);
    await p.locator('#inv-announcement').getByText(/Evidence added/).waitFor({state:'attached'});
    await viewer.getByRole('tab',{name:'Decompiled C'}).click();
    await viewer.locator('.cv-line[data-hl]').first().click();
    await button('Add decompiled c to case').click();
    await button('Investigations').click();
    const cards=dialog.locator('.inv-card');
    assert.equal(await cards.count(),2);
    await cards.first().getByLabel('Evidence note').fill('Exact text only');
    await cards.first().getByLabel('Evidence tags').fill('textual');
    await cards.first().getByLabel('Include in report').uncheck();
    await cards.first().getByLabel(/Analyst-confirmed evidence/).check();
    await cards.last().getByRole('button',{name:'Move up'}).click();
    assert.match(await cards.first().innerText(),/Decompiled C/);
    await dialog.getByLabel('Evidence category').selectOption('Assembly');
    assert.equal(await cards.count(),1);
    await dialog.getByLabel('Search evidence board').fill('Exact text only');
    assert.equal(await cards.count(),1);
    await dialog.getByLabel('Search evidence board').clear();
    await dialog.getByLabel('Evidence category').selectOption('');
    await button('Archive case').click();
    assert.equal(await dialog.getByLabel('Case name',{exact:true}).getAttribute('readonly'),'');
    await button('Reopen case').click();
    assert.equal(await dialog.getByLabel('Case status').inputValue(),'Open');
    await p.reload();
    await button('Investigations').click();
    assert.equal(await dialog.getByLabel('Case name',{exact:true}).inputValue(),'Renamed review');
    assert.equal(await dialog.getByLabel('Analyst notes').inputValue(),'Benign QA fixture');
    assert.equal(await dialog.locator('#inv-report-list li').count(),2);
    assert.equal(await cards.count(),2);
    assert.equal(await cards.last().getByLabel('Include in report').isChecked(),false);
    assert.equal(await cards.last().getByLabel(/Analyst-confirmed evidence/).isChecked(),true);
    await cards.last().getByRole('button',{name:'Go to source'}).click();
    assert.equal(new URL(p.url()).hash,'#code-evidence');
    await p.keyboard.press('Control+k');
    const search=p.getByRole('dialog',{name:'Global search'});
    await search.getByLabel('Search investigation evidence').fill('Wannacry');
    await search.locator('#iv-search-category').selectOption('Encyclopedia');
    await search.locator('#iv-search-results').getByRole('button',{name:'WannaCry',exact:true}).waitFor();
    assert.equal(await search.locator('mark').count()>0,true);
    await search.locator('#iv-search-results').getByRole('button',{name:'WannaCry',exact:true}).click();
    await p.waitForURL('**/#encyclopedia/wannacry');
    await p.keyboard.press('Control+f');
    await p.getByRole('dialog',{name:'Search this workspace'}).waitFor();
    await button('Close global search').click();
    await button('Investigations').click();await button('Keep workspace as a tab').click();await button('Close investigations').click();
    const tabs=p.getByRole('navigation',{name:'Open investigation tabs'});
    await tabs.getByRole('button',{name:/Encyclopedia · wannacry/}).first().waitFor();
    await p.getByRole('link',{name:'Compare',exact:true}).click();
    await p.locator('#compare-options > summary').click();
    await p.locator('#mode').selectOption('static');
    await button('Investigations').click();await button('Keep workspace as a tab').click();await button('Close investigations').click();
    await tabs.getByRole('button',{name:/^Encyclopedia · wannacry/}).click();
    await p.waitForURL('**/#encyclopedia/wannacry');
    await tabs.getByRole('button',{name:/^Compare ·/}).click();
    await p.waitForURL('**/#compare-title');
    assert.equal(await p.locator('#mode').inputValue(),'static');
    await tabs.getByRole('button',{name:/^Pin Compare/}).click();
    assert.equal(await tabs.getByRole('button',{name:/^Close Compare/}).isEnabled(),false);
    await tabs.getByRole('button',{name:/^Close Encyclopedia/}).click();
    await button('Restore closed tab').click();
    await p.waitForURL('**/#encyclopedia/wannacry');
    await p.goto(base);
    assert.equal(await tabs.getByRole('button',{name:/^Compare ·/}).count(),1);
    await p.getByRole('heading',{name:'Compare Findings'}).waitFor();
    assert.equal(await p.evaluate(()=>{
      const q=reports.find(r=>r.uid===$('query').value), pool=compare(q,mineFor(q),'all');
      const summary=invSummaryModel(q,pool,'all','weighted',pool[0]?.r);
      return summary.severity===assess(q).level&&summary.limitations.some(x=>x.includes('Identical text'))&&
        JSON.stringify(summary)===JSON.stringify(invSummaryModel(q,pool,'all','weighted',pool[0]?.r));
    }),true);
    // Use the existing synthetic sandbox fixture and a long legacy-format report.
    await p.goto(base+'/#compare-title');
    const large={schema:'maltrace/v1',name:'Pagination fixture',synthetic:true,
      findings:Array.from({length:135},(_,i)=>({id:'fixture-'+i,label:'Static fixture '+i,source:'static',
        evidence:(i===0?'=INERT_FORMULA_TEXT ':'')+'A synthetic finding with bounded evidence and no observed execution. '.repeat(6),
        code:i===0?{function:'fixture_worker',address:'0x140001000',origin:'Synthetic excerpt',assembly:'140001000 nop\n'.repeat(140)}:undefined})),
      telemetry:{processes:[{pid:1,ppid:null,name:'Fixture parent',path:'behavior.processes[0]'},
        {pid:2,ppid:1,name:'Fixture child',path:'behavior.processes[1]'}]}};
    await p.locator('#files').setInputFiles({name:'builder-pagination.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(large))});
    await p.locator('#query option').filter({hasText:'Pagination fixture'}).waitFor({state:'attached'});
    await button('Investigations').click();
    const pickReport=async name=>{
      const field=dialog.getByLabel('Report to link');
      const option=field.locator('option').filter({hasText:name});
      await field.selectOption(await option.getAttribute('value'));await button('Link report').click();
    };
    await pickReport('Pagination fixture');
    // Sessions are in-memory; recover the existing Aurora demo before building the report.
    await button('Close investigations').click();
    await p.goto(base+'/#run-title');await p.locator('#run-complex-demo').click();
    await p.waitForFunction(()=>typeof sandboxCurrent!=='undefined'&&sandboxCurrent?.frames.length>0);
    await button('Investigations').click();
    await pickReport('Aurora Case');
    await button('Build case report').click();
    const builder=p.getByRole('dialog',{name:'Investigation report builder'});
    await builder.getByLabel('Report title').fill('Professional validation report');
    await builder.getByLabel('Analyst name').fill('QA analyst');
    await button('Refresh preview').click();
    await builder.getByRole('heading',{name:'Professional validation report',exact:true}).waitFor();
    await builder.getByText('Choose and order sections',{exact:true}).click();
    await builder.getByRole('button',{name:'Move up Sample information',exact:true}).click();
    await builder.locator('#rb-sections').getByLabel('Threat intelligence',{exact:true}).uncheck();
    assert.equal(await builder.locator('#rb-preview-screens img').count()>0,true,
      JSON.stringify(await p.evaluate(()=>({links:rbCase.reports.map(invReport).map(r=>[r?.name,r&&sandboxScreens(r).length]),section:$('rb-preview-screens')?.textContent}))));
    assert.equal(await builder.locator('#rb-preview-process svg').count()>0,true);
    assert.equal(await builder.locator('#rb-preview-code pre').count()>0,true);
    const event=p.waitForEvent('download');await button('Export report JSON').click();
    const {readFile}=require('node:fs/promises');
    const exported=JSON.parse(await readFile(await (await event).path(),'utf8'));
    assert.equal(exported.sections[0].id,'sample');assert.ok(!exported.sections.some(section=>section.id==='notes'||section.id==='intel'));
    const csv=p.waitForEvent('download');await button('Export tables CSV').click();
    assert.match(await readFile(await (await csv).path(),'utf8'),/\"'=INERT_FORMULA_TEXT/);
    await p.evaluate(()=>{window.print=()=>{window.invPrinted=document.getElementById('report-print').cloneNode(true)}});
    const started=Date.now();
    await builder.getByRole('button',{name:'Print or save as PDF',exact:true}).click();
    await p.waitForFunction(()=>Boolean(window.invPrinted));
    await p.evaluate(()=>{
      document.getElementById('report-print').replaceWith(window.invPrinted);
      document.body.dataset.printReport='';document.body.dataset.investigationPrint='';
    });
    const pdf=await p.pdf({preferCSSPageSize:true,printBackground:true});
    const pages=(pdf.toString('latin1').match(/\/Type\s*\/Page\b/g)||[]).length;
    assert.ok(pages>=2,'Expected a multi-page PDF for the large report.');
    assert.match(pdf.toString('latin1'),/\/Subtype\s*\/Image\b/);
    console.log('Report export: '+pages+' PDF pages, '+pdf.length+' bytes, '+(Date.now()-started)+' ms ('+width+'px).');
    await p.evaluate(()=>{delete document.body.dataset.printReport;delete document.body.dataset.investigationPrint});
    await button('Close report builder').click();await button('Close investigations').click();
    assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
    assert.deepEqual(errors,[]);assert.deepEqual(outside,[]);
    console.log('PASS: cases, evidence board, global/workspace search, persistent tabs and report builder ('+width+'px).');
  }finally{await browser?.close();server.kill();await closed;await rm(dir,{recursive:true,force:true})}
})().catch(error=>{console.error(error);process.exitCode=1});
