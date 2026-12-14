const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {resolve}=require('node:path');
const {chromium}=require('playwright');

(async()=>{
 const port=process.env.MT_TEST_PORT||'18770';
 const base='http://127.0.0.1:'+port;
 const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{
   env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},
   stdio:['ignore','pipe','inherit']
 });
 let browser;
 try{
   await new Promise((ok,no)=>{server.stdout.once('data',ok);server.once('error',no);server.once('exit',code=>no(Error('Server exited: '+code)))});
   browser=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
   const p=await browser.newPage({viewport:{width:1280,height:850}});
   p.setDefaultTimeout(4500);
   const errors=[],external=[];
   await p.route('**/*',route=>{if(route.request().url().startsWith(base+'/'))return route.continue();external.push(route.request().url());return route.abort()});
   p.on('pageerror',e=>errors.push(e.message));
   await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
   await p.goto(base+'/#compare-title');
   const pool=p.getByRole('combobox',{name:'Reference library'});
   const first=p.getByRole('combobox',{name:'First public profile'});
   const second=p.getByRole('combobox',{name:'Compare with'});
   const detail=p.locator('#detail');
   const heading=name=>detail.getByRole('heading',{name,exact:true});
   await pool.selectOption('public-pair');
   await heading('WannaCry × NotPetya').waitFor();
   const profileCount=await p.evaluate(()=>attackPublicProfiles.length);
   assert.equal(await first.locator('option').count(),profileCount);
   assert.equal(await second.locator('option').count(),profileCount-1);
   assert.equal(await p.getByRole('combobox',{name:'Sample',exact:true}).count(),0);
   assert.equal(await p.getByRole('combobox',{name:'Evidence type'}).count(),0);
   await heading('Shared techniques (4)').waitFor();
   assert.equal(await heading('Documented only for WannaCry (12)').count(),0);
   assert.equal(await detail.getByRole('link',{name:'T1486',exact:true}).getAttribute('href'),'https://attack.mitre.org/techniques/T1486/');
   assert.equal(await detail.getByRole('link',{name:'NotPetya · S0368',exact:true}).getAttribute('href'),'https://attack.mitre.org/software/S0368/');
   await detail.getByRole('button',{name:'Detailed',exact:true}).click();
   await heading('Documented only for WannaCry (12)').waitFor();
   await heading('Documented only for NotPetya (10)').waitFor();
   assert.equal(await detail.getByRole('link',{name:'T1543.003',exact:true}).getAttribute('href'),'https://attack.mitre.org/techniques/T1543/003/');
   await first.selectOption('S0368');
   await heading('NotPetya × WannaCry').waitFor();
   assert.equal(await second.locator('option[value="S0368"]').count(),0);
   await second.selectOption('S1039');
   await heading('NotPetya × Bumblebee').waitFor();
   await first.selectOption('S0334');
   await second.selectOption('S0368');
   await heading('DarkComet × NotPetya').waitFor();
   await heading('Shared techniques (0)').waitFor();
   assert.match(await detail.textContent(),/No documented overlap/);

   await p.setViewportSize({width:390,height:844});
   assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
   await pool.selectOption('mine');
   await p.getByRole('combobox',{name:'Sample',exact:true}).waitFor();

   const capa={meta:{sample:{},flavor:'static'},rules:{'QA synthetic technique':{
     meta:{name:'QA synthetic technique',attck:[{id:'T1047'}]},matches:[[{value:4096}]]
   }}};
   await p.locator('#files').setInputFiles({name:'qa-static.json',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(capa))});
   await p.getByText('1 reports processed.',{exact:true}).waitFor();
   await pool.selectOption('built');
   assert.equal(await second.locator('option').count(),await p.evaluate(()=>attackPublicProfiles.length)+1);
   await second.selectOption('S0366');
   await heading('qa-static.json × WannaCry').waitFor();
   assert.match(await detail.textContent(),/1 of 16 WannaCry techniques/);
   const overlap=detail.locator('#technique-overlap');
   assert.equal(await overlap.locator('tr.overlap-shared').count(),1);
   assert.equal(await overlap.locator('tr.overlap-theirs').count(),15);
   assert.match(await overlap.locator('tr.overlap-shared').textContent(),/T1047.*Static.*Documented by MITRE.*Shared by both/s);
   assert.match(await detail.locator('.match-card .proof-mine').first().textContent(),/qa-static\.json.*Your report.*Code excerpt: none recorded/s);
   assert.match(await detail.locator('.match-card .proof-theirs').first().textContent(),/WannaCry.*MITRE ATT&CK public profile.*Code excerpt: none\. Public profiles document techniques/s);
   assert.match(await detail.textContent(),/tag ATT&CK T1047 from the capa rule/);
   const guidance=detail.getByRole('region',{name:'Technique IDs and response'});
   assert.equal(await guidance.getByRole('link',{name:'T1047',exact:true}).getAttribute('href'),'https://attack.mitre.org/techniques/T1047/');
   await p.locator('#compare-options > summary').click();
   await p.getByRole('combobox',{name:'Evidence type'}).selectOption('dynamic');
   assert.equal(await guidance.getByRole('link',{name:'T1047',exact:true}).count(),0);
   await pool.selectOption('public-pair');
   await pool.selectOption('built');
   await p.getByRole('combobox',{name:'Sample',exact:true}).waitFor();
   assert.equal(await p.locator('#query option:checked').textContent(),'qa-static.json');

   await p.goto(base+'/#encyclopedia/emotet');
   await p.getByRole('button',{name:'Compare MITRE profile',exact:true}).click();
   await heading('Emotet × NotPetya').waitFor();
   assert.equal(new URL(p.url()).hash,'#compare-title');
   assert.deepEqual(errors,[]);
   assert.deepEqual(external,[]);
   console.log('PASS: 50-source catalog, public pair split and links, report mapping and filters, mobile layout, Encyclopedia handoff, offline loading');
 }finally{await browser?.close();server.kill()}
})().catch(e=>{console.error(e);process.exitCode=1});
