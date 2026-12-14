const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const port=process.env.MT_TEST_PORT||'18775', base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{
   env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','inherit']
 });
 let browser;
 try{
   await new Promise((ok,no)=>{server.stdout.once('data',ok);server.once('error',no);server.once('exit',code=>no(Error('Server exited: '+code)))});
   browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
   const p=await browser.newPage({viewport:{width:1280,height:850}});
   p.setDefaultTimeout(4500);
   const errors=[],external=[];
   p.on('pageerror',e=>errors.push(e.message));
   await p.route('**/*',r=>{if(r.request().url().startsWith(base+'/'))return r.continue();external.push(r.request().url());return r.abort()});
   await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.goto(base+'/#compare-title');
   const pool=p.getByRole('combobox',{name:'Reference library'}), sample=p.getByRole('combobox',{name:'Sample',exact:true});
   const reference=p.getByRole('combobox',{name:'Compare with'}), filtered=p.getByRole('combobox',{name:'Evidence type'});
   const bookmarks=p.locator('#rank'), detail=p.locator('#detail');
   const options=()=>reference.locator('option').allTextContents();
   const selectedOption=()=>reference.locator('option:checked').textContent();
   const ids=await p.evaluate(()=>attackPublicProfiles.find(([id])=>id==='S0366')[2]);
   const finding=(id,source='static')=>({id:'attack-'+id,label:id,source,evidence:'Synthetic '+source+' evidence '+id});
   const report=(name,findings)=>({schema:'maltrace/v1',name,findings});
   const fixtures=[
     report('Partial', [finding('t1047'),finding('t1047','dynamic'),finding('t1003.001')]),
     report('Exact', ids.map(id=>finding(id))),
     report('No mapped evidence',[{id:'unmapped',label:'Unknown',source:'static',evidence:'Synthetic fixture'}])
   ];
   await p.locator('#files').setInputFiles({name:'bookmarks.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(fixtures))});
   await p.getByText('3 reports processed.',{exact:true}).waitFor();
   await sample.selectOption({label:'Partial'});
   await pool.selectOption('built');
   assert.equal((await options()).length,await p.evaluate(()=>attackPublicProfiles.length)+1);
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),0);
   assert.equal(await detail.getByRole('heading',{name:'Choose a MITRE profile'}).count(),1);
   assert.equal(await reference.locator('option[value="S0366"]').textContent(),'WannaCry · 6%');
   const percentages=(await options()).slice(1).map(t=>Number(/· (\d+)%/.exec(t)[1]));
   assert.deepEqual(percentages,[...percentages].sort((a,b)=>b-a));
   assert.ok(percentages.includes(0));
   await reference.selectOption('S0366');
   assert.equal(await selectedOption(),'WannaCry · 6% · Bookmarked');
   assert.match(await bookmarks.getByRole('button',{name:/WannaCry.*6%/}).textContent(),/1 shared technique/);
   assert.match(await detail.textContent(),/1 shared \/ 17 distinct techniques/);
   assert.match(await detail.textContent(),/Synthetic static evidence t1047/);
   assert.match(await detail.textContent(),/Synthetic dynamic evidence t1047/);
   await detail.getByRole('button',{name:'Detailed',exact:true}).click();
   // Ownership: the overlap table names which side each technique comes from.
   const only=detail.locator('#technique-overlap tr.overlap-mine');
   assert.equal(await only.count(),1);
   assert.equal(await only.getByRole('link',{name:'T1003.001',exact:true}).isVisible(),true);
   assert.match(await only.textContent(),/Only in Partial/);
   assert.match(await detail.locator('.owner-metrics').textContent(),/Only in WannaCry/);
   assert.equal(await detail.getByRole('link',{name:'Source mapping'}).getAttribute('href'),'https://attack.mitre.org/software/S0366/#techniques');
   await detail.getByRole('button',{name:'Overview'}).click();
   assert.match(await detail.textContent(),/Where they match/);
   assert.equal(await detail.locator('#technique-overlap tr.overlap-mine').count(),1);
   await reference.selectOption('S0334');
   assert.match(await bookmarks.getByRole('button',{name:/DarkComet/}).first().textContent(),/0%/);
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),2);
   await bookmarks.getByRole('button',{name:/WannaCry.*6%/}).click();
   await detail.getByRole('heading',{name:'Partial × WannaCry'}).waitFor();
   assert.equal(await p.locator(':focus').textContent(),'Partial × WannaCry');
   await sample.selectOption({label:'Exact'});
   assert.match(await bookmarks.getByRole('button',{name:/WannaCry.*100%/}).textContent(),/16 shared techniques/);
   await p.locator('#compare-options > summary').click();
   await filtered.selectOption('dynamic');
   assert.match(await bookmarks.getByRole('button',{name:/WannaCry.*—/}).textContent(),/No comparable evidence/);
   assert.match(await detail.textContent(),/Not enough mapped evidence/);
   await filtered.selectOption('all');

   await p.reload();
   await sample.selectOption({label:'No mapped evidence'});
   await pool.selectOption('built');
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),2);
   assert.ok((await options()).slice(1).every(t=>t.includes('—')));
   await sample.selectOption({label:'Partial'});
   await bookmarks.getByRole('button',{name:'Remove DarkComet bookmark'}).click();
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),1);
   await p.goto(base+'/#encyclopedia/emotet');
   await p.getByRole('button',{name:'Compare with selected report',exact:true}).click();
   await detail.getByRole('heading',{name:'Partial × Emotet'}).waitFor();
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),2);
   await reference.selectOption('S0367');
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),2);
   await p.setViewportSize({width:390,height:844});
   assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   await p.reload();
   await pool.selectOption('built');
   assert.equal(await bookmarks.locator('.bookmarked-reference').count(),2);
   assert.equal(await bookmarks.getByRole('button',{name:'Remove DarkComet bookmark'}).count(),0);
   assert.deepEqual(errors,[]);
   assert.deepEqual(external,[]);
   console.log('PASS: ranked percentages, exact/partial/zero/unknown scores, dual-source evidence, bookmark persistence and removal, Encyclopedia handoff, mobile');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
