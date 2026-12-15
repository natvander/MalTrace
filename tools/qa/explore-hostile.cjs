// Exploratory: hostile report content in every importer, then click through every room.
// Detects: script execution (canary), injected elements, page errors, console errors, external requests, overflow.
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {mkdtempSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require(process.env.NODE_PATH+'/playwright');
const root=process.argv[2],width=Number(process.argv[3]||1280),port=String(process.argv[4]||22060),base='http://127.0.0.1:'+port;
const X=tag=>`<img src=x data-xss=${tag} onerror=__xss.push('${tag}')>`;
const J=tag=>'javascript:(window.__xss=window.__xss||[]).push("'+tag+'")';
const sha='a'.repeat(64);
const v1={schema:'maltrace/v1',schemaVersion:2,name:'H '+X('name'),sha256:sha,
 sample:{name:X('sample.name'),type:X('sample.type'),architecture:X('arch'),size:123,sha256:sha},
 findings:[
  {id:'attack-t1055',label:'Process Injection '+X('label'),source:'dynamic',evidence:X('evidence'),evidenceState:'observed',
   references:[{kind:X('ref.kind'),value:X('ref.value'),url:J('ref.url'),label:X('ref.label')}],
   code:{function:X('code.fn'),address:'0x401000',assembly:'mov eax, 1 ; '+X('asm'),pseudocode:'int f(){ return 1; } // '+X('c'),origin:X('code.origin')}},
  {id:'attack-t1055.001',label:X('label2'),source:'static',evidence:'</script><script>(window.__xss=window.__xss||[]).push("script")</script>'},
  {id:'attack-t1059',label:X('label3'),source:'static',evidence:X('ev3')},
  {id:'attack-t1486',label:'Data Encrypted for Impact',source:'dynamic',evidence:'‮exe.txt '+'A'.repeat(700)}
 ],
 // readVulnerabilities only accepts a strict CVE ID and CVSS vector; the rating source is the free-text field.
 vulnerabilities:[{id:'CVE-2099-0001',ratings:{'3.1':{score:9.9,vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',source:X('cvss.source')}}}],
 telemetry:{processes:[{name:X('proc'),pid:100,ppid:4,commandLine:X('cmd'),path:X('path')},{name:'child.exe',pid:101,ppid:100}],
  network:[{type:'dns',value:X('dns')},{type:'http',value:'http://evil.invalid/'+X('url')}],timeline:[{time:X('time'),api:X('api'),args:X('args'),pid:100}]},
 yara:[{rule:X('yara.rule'),namespace:X('ns'),source:'report',scope:'sample',description:X('yara.desc'),reference:J('yara.ref'),meta:{author:X('meta')},strings:[{id:'$a',offset:'0x10',data:X('ystr')}]}],
 attackMappings:[X('map')],assessment:{severity:X('sev'),confidence:X('conf')}};
const cape={target:{file:{name:X('cape.name'),sha256:'b'.repeat(64),size:4096,type:X('cape.type'),yara:[{name:X('cape.yara'),meta:{description:X('cape.ymeta')},strings:[X('cape.ys')]}]}},
 info:{id:7,started:X('started'),machine:{name:X('machine')}},
 signatures:[{name:X('sig.name'),description:X('sig.desc'),severity:3,ttp:['T1055',X('sig.ttp')],data:[{x:X('sig.data')}]}],
 ttps:[{ttp:'T1055',signature:X('ttp.sig')}],
 behavior:{processes:[{process_name:X('cape.proc'),process_id:5,parent_id:1,module_path:X('modpath'),command_line:X('cmdline'),
   calls:[{timestamp:'2026-01-01 10:00:00.100',api:X('cape.api'),category:X('cat'),status:true,arguments:[{name:X('argname'),value:X('argval')}],return:X('ret')}]},
   {process_name:'child.exe',process_id:6,parent_id:5,calls:[]}],
  summary:{created_services:[X('svc')],write_files:[X('wf')],mutexes:[X('mutex')],regkey_written:[X('reg')],executed_commands:[X('exec')]}},
 network:{dns:[{request:X('cape.dns'),answers:[{data:X('ans')}]}],http:[{uri:'http://evil.invalid/'+X('cape.http'),host:X('host')}],hosts:[X('h')],domains:[{domain:X('dom'),ip:'10.0.0.1'}]},
 dropped:[{name:X('dropped'),sha256:'c'.repeat(64),yara:[{name:X('dropped.yara')}]}],
 CAPE:{payloads:[{sha256:'d'.repeat(64),cape_type:X('payload'),cape_yara:[{name:X('payload.yara')}]}]}};
const feed={schema:'maltrace/intel-feed-v1',name:X('feed'),publisher:X('pub'),published:'2026-01-01',
 indicators:[{type:'Domain',value:X('ind'),family:X('fam'),confidence:X('icf'),references:[J('ind.ref'),'https://example.invalid/'+X('iref')]},{type:'SHA-256',value:sha,family:X('fam2')}],
 families:[{name:X('family'),aliases:[X('alias')],attackId:X('aid'),references:[J('fam.ref')]}],
 vulnerabilities:[{id:'CVE-2099-0002',advisories:[X('adv')],mitigations:[X('mit')],published:X('pubd')}]};
const file=(name,obj)=>({name,mimeType:'application/json',buffer:Buffer.from(typeof obj==='string'?obj:JSON.stringify(obj))});
(async()=>{
 const data=mkdtempSync(join(tmpdir(),'mt-explore-'));
 const server=spawn(process.execPath,[resolve(root,'server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_DATA_DIR:data,MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;const issues=[];
 try{
  await once(server.stdout,'data');
  browser=await chromium.launch({executablePath:process.env.CHROME_PATH});
  const ctx=await browser.newContext({viewport:{width,height:900},acceptDownloads:true});
  const p=await ctx.newPage();p.setDefaultTimeout(8000);
  const log=(kind,msg)=>{issues.push(kind+': '+msg);};
  p.on('pageerror',e=>log('pageerror',e.message.split('\n')[0]));
  p.on('console',m=>{if(m.type()==='error'&&!/Failed to load resource.*net::ERR_FAILED|ERR_BLOCKED/.test(m.text()))log('console.error',m.text().slice(0,200))});
  p.on('dialog',d=>{log('dialog',d.type()+' '+d.message().slice(0,80));d.dismiss()});
  await p.route('**/*',r=>{const u=r.request().url();if(u.startsWith(base+'/')||u.startsWith('blob:')||u.startsWith('data:'))return r.continue();log('external',u);return r.abort()});
  await p.addInitScript(()=>{localStorage.setItem('maltrace.setup.seen.v1','1');window.__xss=[];window.__csp=[];
    document.addEventListener('securitypolicyviolation',e=>window.__csp.push(e.violatedDirective+' '+e.blockedURI))});
  const check=async(where)=>{
   const r=await p.evaluate(()=>({xss:window.__xss||[],csp:window.__csp||[],inj:[...document.querySelectorAll('[data-xss]')].map(e=>e.tagName+':'+e.dataset.xss),
     js:[...document.querySelectorAll('a[href^="javascript:" i],[src^="javascript:" i]')].map(a=>a.outerHTML.slice(0,80)),
     ov:document.documentElement.scrollWidth-innerWidth}));
   if(r.xss.length)log('XSS EXECUTED @'+where,r.xss.join(','));
   if(r.inj.length)log('INJECTED ELEMENTS @'+where,[...new Set(r.inj)].join(','));
   if(r.js.length)log('JAVASCRIPT URL @'+where,r.js.join(' | '));
   if(r.csp.length)log('CSP @'+where,r.csp.join(','));
   if(r.ov>1)log('OVERFLOW @'+where,r.ov+'px');
   await p.evaluate(()=>{window.__xss=[];window.__csp=[]});
  };
  // Click every visible, enabled button/summary inside a container, skipping destructive or modal-breaking ones.
  const skip=/delete|remove|clear|reset|forget|print|pdf|discard|close all|sign|restore|import|choose|open file|load file|upload|browse/i;
  const crawl=async(sel,where,max=80)=>{
   const loc=p.locator(sel+' button:visible, '+sel+' summary:visible, '+sel+' [role=tab]:visible');
   const n=Math.min(await loc.count(),max);let clicked=0;console.log('  crawl',where,n,'candidates');
   for(let i=0;i<n;i++){
    const el=loc.nth(i);let name='';
    try{name=((await el.getAttribute('aria-label'))||(await el.innerText())).trim().slice(0,40)}catch{continue}
    if(skip.test(name))continue;
    try{if(!(await el.isVisible())||!(await el.isEnabled()))continue;await el.click({timeout:1500});clicked++;await p.waitForTimeout(60);
      if(await p.locator('dialog[open]').count()){await p.keyboard.press('Escape').catch(()=>{});}
      const r=await p.evaluate(()=>(window.__xss||[]).length);if(r)await check(where+' after "'+name+'"');
    }catch(e){/* element went away: fine */}
    if(!p.url().startsWith(base))await p.goBack();
   }
   await check(where+' (crawl '+clicked+' clicks)');
  };
  // 1. Compare: hostile maltrace/v1 + CAPE reports.
  await p.goto(base+'/#compare-title');
  await p.locator('#files').setInputFiles([file('hostile-v1.json',v1),file('hostile-cape.json',cape),file('broken.json','{"findings":[{"id":null,"label":{},"source":7}],"name":["x"]}'),file('empty.json','{}'),file('arr.json','[1,2,null,"x"]')]);
  await p.waitForTimeout(1500);console.log('import status:',(await p.locator('body').innerText()).match(/\d+ reports? processed[^\n]*|does not follow[^\n]*|Duplicate[^\n]*/g));await check('compare import');
  const opts=await p.locator('#query option').allTextContents();console.log('query options:',opts.length);
  // Measure every query option: the hostile reports are not necessarily first in the list.
  const textHits=()=>p.evaluate(()=>(document.querySelector('#detail').innerText.match(/<img src=x/g)||[]).length);
  let hostileIndex=-1;
  for(let i=0;i<opts.length;i++){await p.locator('#query').selectOption({index:i});await p.waitForTimeout(400);await check('compare query '+i);const n=await textHits();console.log('  query '+i+' '+JSON.stringify(opts[i].slice(0,50))+': payload as text in #detail '+n);if(n&&hostileIndex<0&&/<img/.test(opts[i]))hostileIndex=i;}
  if(hostileIndex<0)log('note','no query option showed the hostile v1 payloads as text');
  await p.locator('#query').selectOption({index:Math.max(hostileIndex,0)});await p.waitForTimeout(400);await crawl('#detail','compare detail (query '+hostileIndex+')');
  await p.goto(base+'/#compare-title');await crawl('main','compare page');
  // 2. Dynamic: hostile CAPE session.
  await p.goto(base+'/#dynamic');await p.waitForTimeout(300);
  await p.locator('#sandbox-import-file').setInputFiles(file('hostile-cape.json',cape));await p.waitForTimeout(1200);await check('dynamic import');
  console.log('payload as text in dynamic:',await p.evaluate(()=>(document.querySelector('#sandbox-root').innerText.match(/<img src=x/g)||[]).length));await crawl('#sandbox-root','dynamic');
  await p.locator('#sandbox-import-file').setInputFiles(file('hostile-v1.json',v1)).catch(e=>log('dynamic v1 import',e.message));await p.waitForTimeout(800);await check('dynamic v1 import');
  // 3. Intel feed.
  await p.goto(base+'/#intel-workspace');await p.waitForTimeout(500);await p.getByRole('tab',{name:'Sources and lookup'}).click().catch(e=>log('intel tab',e.message));
  const feedInput=p.locator('input[type=file][aria-label="Import intelligence feed"]');
  if(await feedInput.count()){await feedInput.setInputFiles(file('feed.json',feed));await p.waitForTimeout(800);await check('intel import');await crawl('main','intel');}
  else log('note','intel feed input not found');
  // 4. Searches with payloads.
  await p.goto(base+'/#encyclopedia');await p.waitForTimeout(500);
  await p.locator('#encyclopedia-search').fill(X('enc.search')).catch(e=>log('enc search',e.message));await p.waitForTimeout(500);await check('encyclopedia search');
  await p.locator('#iv-search-open').click().catch(()=>{});await p.locator('#iv-search-query').fill('Hostile '+X('gsearch')).catch(()=>{});await p.keyboard.press('Enter');await p.waitForTimeout(800);await check('global search');
  await p.keyboard.press('Escape');
  // 5. Every room crawl.
  for(const h of ['#static','#encyclopedia/wannacry','#investigations','#demo-center','#benchmark']){await p.goto(base+'/'+h);await p.waitForTimeout(500);await crawl('main',h,60);}
  await p.goto(base+'/#settings');await p.waitForTimeout(300);await p.locator('#settings-open').click().catch(()=>{});await crawl('#settings-dialog, [role=dialog]','settings',40);
  console.log('ISSUES ('+width+'):');for(const i of [...new Set(issues)])console.log('  '+i);
 }finally{await browser?.close();server.kill();await closed.catch(()=>{})}
})().catch(e=>{console.error('FATAL',e);process.exitCode=1});
