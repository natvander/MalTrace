const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const port=process.env.MT_TEST_PORT||'18769';
 const base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{
   env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:''},stdio:['ignore','pipe','inherit']
 });
 let browser;
 try{
   await new Promise((ok,no)=>{server.stdout.once('data',ok);server.once('error',no);server.once('exit',code=>no(Error('Server exited: '+code)))});
   browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
   const p=await browser.newPage({viewport:{width:1280,height:850}});p.setDefaultTimeout(4000);
   const pageErrors=[], external=[];
   p.on('pageerror',e=>pageErrors.push(e.message));
   await p.route('**/*',route=>{if(route.request().url().startsWith(base+'/'))return route.continue();external.push(route.request().url());return route.abort()});
   await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.goto(base);
   await p.getByRole('link',{name:'Encyclopedia',exact:true}).click();
   const section=p.locator('#encyclopedia');
   const article=section.locator('#encyclopedia-article');
   const cards=section.locator('.encyclopedia-card');
   await section.waitFor();
   assert.equal(await cards.filter({has:p.locator('h3')}).count(),await p.evaluate(()=>attackPublicProfiles.length)+1);
   assert.equal(await cards.locator('xpath=self::*[@data-kind="report"]').count(),await p.evaluate(()=>attackPublicProfiles.length));
   assert.equal(await p.getByRole('link',{name:'Encyclopedia',exact:true}).getAttribute('aria-current'),'page');

   const input=section.getByRole('searchbox',{name:'Search malware'});
   const filter=section.getByRole('combobox',{name:'Category'});
   await input.fill('  geodo WINDOWS ');
   assert.equal(await cards.count(),1);
   assert.match(await cards.first().textContent(),/Emotet/);
   await filter.selectOption('Wiper');
   assert.equal(await cards.count(),0);
   await section.getByRole('button',{name:'Reset filter'}).click();
   await input.fill('S0366');
   assert.equal(await cards.count(),1);
   await cards.getByRole('link',{name:'WannaCry'}).click();
   await article.getByRole('heading',{name:'WannaCry',exact:true}).waitFor();
   const tree=article.getByRole('region',{name:'Documented behavior tree'});
   const treeDomains=tree.getByRole('combobox',{name:'Tree domain'});
   const graph=tree.getByRole('region',{name:'Documented behavior graph'});
   const canvas=graph.locator('.process-graph-canvas');
   const selection=tree.locator('.process-graph-selection');
   const zoom=tree.locator('.process-graph-toolbar output');
   const matrix=()=>canvas.evaluate(e=>{const m=new DOMMatrix(getComputedStyle(e).transform);return {x:m.e,y:m.f,z:m.a}});
   await article.getByRole('button',{name:'Documented behavior tree',exact:true}).click();
   assert.equal(await p.locator(':focus').textContent(),'Documented behavior tree');
   assert.match(await tree.locator(".behavior-note").textContent(),/not show execution order or parent-child processes/);
   await graph.scrollIntoViewIfNeeded();
   await p.waitForFunction(()=>document.querySelector('.behavior-graph output').value!=='100%');
   assert.ok((await matrix()).z<1);
   assert.equal(await graph.locator('svg path').count(),await graph.getByRole('button').count()-1);
   await graph.getByRole('button',{name:/Data Encrypted for Impact T1486/}).click();
   assert.match(await selection.textContent(),/encrypts user files/i);
   assert.equal(await selection.getByRole('link',{name:'T1486',exact:true}).getAttribute('href'),'https://attack.mitre.org/techniques/T1486/');
   assert.equal(await selection.getByRole('link',{name:'MITRE',exact:true}).getAttribute('href'),'https://attack.mitre.org/software/S0366/#techniques');
   const fit=await matrix();
   await tree.getByRole('button',{name:'Zoom in',exact:true}).click();
   assert.ok((await matrix()).z>fit.z);
    await tree.getByRole('button',{name:'Reset graph view',exact:true}).click();
    assert.equal(await zoom.textContent(),'100%');
    const gestures=tree.getByRole('button',{name:'Graph gestures',exact:true});
    assert.equal(await gestures.getAttribute('aria-pressed'),'false');
    await gestures.click();
    assert.equal(await gestures.getAttribute('aria-pressed'),'true');
   await graph.scrollIntoViewIfNeeded();
   const box=await graph.boundingBox(), beforeDrag=await matrix();
   const x=box.x+box.width/2,y=box.y+box.height/2;
   await p.mouse.move(x,y);
   await p.mouse.down();
   await p.mouse.move(x-50,y-65,{steps:6});
   await p.mouse.up();
   assert.ok((await matrix()).y<beforeDrag.y);
   await p.mouse.move(x,y);await p.mouse.wheel(0,-90);
   await p.waitForFunction(()=>Number(document.querySelector('.behavior-graph output').value.replace('%',''))>100);
   await tree.getByRole('button',{name:'Fit graph',exact:true}).click();
   assert.ok((await matrix()).z<1);
   await tree.getByText('Text view',{exact:true}).click();
   await tree.getByRole('button',{name:'Collapse all branches'}).click();
   assert.equal(await tree.locator('.behavior-group[open]').count(),0);
   await tree.getByRole('button',{name:'Expand all branches'}).click();
   assert.equal(await tree.locator('.behavior-group:not([open])').count(),0);
   await treeDomains.selectOption('ICS');
   assert.equal(await tree.locator('[data-domain="Enterprise"]').count(),0);
   assert.equal(await graph.getByRole('button',{name:/Enterprise/}).count(),0);
   assert.equal(await graph.getByRole('button',{name:/T0866/}).count(),2);
   assert.match(await tree.locator('.behavior-count').textContent(),/2 documented mappings/);
   assert.equal(await tree.locator('[data-behavior-technique="T0866"]').count(),2);
   await treeDomains.selectOption('');
   await tree.getByRole('button',{name:'Expand all branches'}).click();
   assert.equal(await article.locator('.report-techniques tbody tr').count(),18);
   assert.equal(await article.locator('tr[data-technique-id="T1543.003"] a').first().getAttribute('href'),'https://attack.mitre.org/techniques/T1543/003/');
   assert.match(await article.locator('tr[data-technique-id="T1543.003"]').textContent(),/newly created Windows services/);
   assert.equal(await article.getByRole('link',{name:'G0032',exact:true}).getAttribute('href'),'https://attack.mitre.org/groups/G0032/');
   await article.getByRole('combobox',{name:'Domain',exact:true}).selectOption('ICS');
   assert.equal(await article.locator('.report-techniques tbody tr').count(),2);
   await article.getByRole('searchbox',{name:'Search techniques'}).fill('t0866');
   assert.equal(await article.locator('.report-techniques tbody tr').count(),1);
   await article.getByRole('searchbox',{name:'Search techniques'}).fill('not-a-technique');
   assert.match(await article.locator('.report-techniques').getByRole('status').textContent(),/No matching techniques/);
   await article.getByRole('button',{name:'Impact',exact:true}).click();
   assert.equal(await p.locator(':focus').textContent(),'Impact');
   await p.setViewportSize({width:390,height:844});
   await tree.getByRole('button',{name:'Fit graph',exact:true}).click();
   await article.getByRole('searchbox',{name:'Search techniques'}).fill('');
   assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   await p.setViewportSize({width:1280,height:850});

   const checked=await p.evaluate(()=>{
     const page=hash=>renderEncyclopedia(encyclopediaRoute(hash),false);
     const ids=new Set(), results=[];
     for(const [uid,name,techniqueIds] of attackPublicProfiles){
       page('#encyclopedia/'+uid);
       const a=document.getElementById('encyclopedia-article');
       const rows=[...a.querySelectorAll('.report-techniques tbody tr')];
       const mapped=rows.filter(r=>r.dataset.domain==='Enterprise').map(r=>r.dataset.techniqueId.toLowerCase()).sort();
       const targetIds=[...techniqueIds].sort();
       const match=mapped.length===targetIds.length&&mapped.every((id,i)=>id===targetIds[i]);
       const treeRows=[...a.querySelectorAll('.behavior-tree [data-behavior-technique]')];
       const graphTechniques=[...a.querySelectorAll('.behavior-graph [data-node-kind="technique"] small')].map(e=>e.textContent).sort();
       const textTechniques=treeRows.map(row=>row.dataset.behaviorTechnique).sort();
       const sameGraphTechniqueNodes=graphTechniques.length===textTechniques.length
         &&graphTechniques.every((id,i)=>id===textTechniques[i]);
       const visualKeys=new Set(treeRows.map(row=>row.dataset.domain+':'+row.dataset.behaviorTechnique));
       const tableKeys=new Set(rows.map(row=>row.dataset.domain+':'+row.dataset.techniqueId));
       const sameVisualMappings=visualKeys.size===tableKeys.size&&[...tableKeys].every(key=>visualKeys.has(key));
       const sectionTitles=new Set([...a.querySelectorAll('h3')].map(e=>e.textContent));
       results.push({uid, valid:a.querySelector('h2')?.textContent===name&&match&&sameVisualMappings&&sameGraphTechniqueNodes
         &&rows.length===attackProfileReports[uid].techniques.length
         &&rows.every(row=>row.cells.length===6&&row.cells[4].textContent.includes(name)&&row.cells[5].querySelector('a[href^="https://attack.mitre.org/software/"]'))
         &&['Background and timeline','How it works','Impact','What analysts look for','Techniques Used','Groups That Use This Software','Associated Campaigns','References'].every(s=>sectionTitles.has(s))
         &&!!a.querySelector('.toolbar button.primary')&&!!a.querySelector('.encyclopedia-refs a')&&!ids.has(uid)});
       ids.add(uid);
     }
     return results;
   });
   assert.equal(checked.length,await p.evaluate(()=>attackPublicProfiles.length));
   assert.deepEqual(checked.filter(x=>!x.valid),[]);

    await p.goto(base+'/#encyclopedia/s0603');
    await p.reload();
    await article.getByRole('heading',{name:'Stuxnet',exact:true}).waitFor();
    await p.getByRole('link',{name:/Back to top/}).click();
    assert.equal(await p.evaluate(()=>location.hash),'#encyclopedia/s0603');
    assert.equal(await p.locator(':focus').getAttribute('id'),'encyclopedia-article-title');
    await article.getByRole('button',{name:'Compare MITRE profile'}).click();
   const detail=p.locator('#detail');
   await detail.getByRole('heading',{name:'Stuxnet × NotPetya'}).waitFor();
   await detail.getByRole('link',{name:'Stuxnet report',exact:true}).click();
   await article.getByRole('heading',{name:'Stuxnet',exact:true}).waitFor();
   await p.goBack();
   await detail.getByRole('heading',{name:'Stuxnet × NotPetya'}).waitFor();
   await p.goto(base+'/#encyclopedia/mirai');
   await article.getByRole('heading',{name:'Mirai',exact:true}).waitFor();
   assert.equal(await article.getByRole('button',{name:'Compare MITRE profile'}).count(),0);
   assert.equal(await tree.locator('.behavior-group').count(),3);
   assert.equal(await tree.locator('[data-behavior-technique]').count(),0);
   await graph.getByRole('button',{name:/How it works Article topic/}).click();
   assert.ok(await selection.getByRole('link',{name:'Open reference 1',exact:true}).isVisible());
   await p.goto(base+'/#encyclopedia/not-an-article');
   await article.getByRole('heading',{name:'Article not found'}).waitFor();
   assert.deepEqual(external,[]);
   assert.deepEqual(pageErrors,[]);
   console.log('PASS: Encyclopedia graphs across all bundled profiles, Fit, zoom, drag, node details, Mirai, domain filter, text view, navigation and mobile');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
