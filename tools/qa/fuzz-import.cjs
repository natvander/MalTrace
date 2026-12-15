// Mutation fuzzing of the report importers in the page: adapters() (maltrace/v1, CAPE, capa) plus compare()
// on whatever is accepted. A thrown TypeError/RangeError/ReferenceError is a crash; a plain Error is a validation message.
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {readFileSync,mkdtempSync}=require('node:fs');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {chromium}=require(process.env.NODE_PATH+'/playwright');
const root=process.argv[2],port=String(process.argv[3]||22070),base='http://127.0.0.1:'+port,iterations=Number(process.argv[4]||3000);
const seeds={
 'aurora-cape':JSON.parse(readFileSync(join(root,'examples/aurora-cape-demo.json'),'utf8')),
 'walkthrough-v1':JSON.parse(readFileSync(join(root,'examples/compare-walkthrough.json'),'utf8')),
 ...Object.fromEntries(['benign','rat','ransomware'].map(n=>['demo-'+n,JSON.parse(readFileSync(join(root,'fixtures/demo/reports/'+n+'.json'),'utf8'))])),
 'capa':{meta:{flavor:'static',sample:{md5:'0'.repeat(32),sha1:'0'.repeat(40),sha256:'e'.repeat(64),path:'x.exe'},analysis:{format:'pe',arch:'amd64'}},
   rules:{'create process on Windows':{meta:{name:'create process on Windows',namespace:'host-interaction/process/create','att&ck':[{parts:['Execution','Native API'],tactic:'Execution',technique:'Native API',id:'T1106'}],mbc:[{objective:'Process',behavior:'Create Process',id:'C0017'}]},matches:[[{type:'absolute',value:4198400},{success:true}]]},
     'inject thread':{meta:{name:'inject thread','att&ck':['Defense Evasion::Process Injection [T1055]']},matches:[[{type:'absolute',value:4198656},{}]]}}}
};
(async()=>{
 const data=mkdtempSync(join(tmpdir(),'mt-fuzz-import-'));
 const server=spawn(process.execPath,[resolve(root,'server/server.mjs')],{env:{...process.env,MALTRACE_PORT:port,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_DATA_DIR:data},stdio:['ignore','pipe','inherit']});
 const closed=once(server,'close');let browser;
 try{
  await once(server.stdout,'data');
  browser=await chromium.launch({executablePath:process.env.CHROME_PATH});
  const p=await browser.newPage();const pageErrors=[];p.on('pageerror',e=>pageErrors.push(e.message));
  await p.addInitScript(()=>localStorage.setItem('maltrace.setup.seen.v1','1'));
  await p.goto(base+'/#compare-title');await p.waitForFunction(()=>typeof adapters==='function'&&typeof compare==='function');
  // Seeds must import cleanly first.
  console.log('seeds:',JSON.stringify(await p.evaluate(seeds=>Object.fromEntries(Object.entries(seeds).map(([k,v])=>{try{return [k,adapters(structuredClone(v),k+'.json').length+' report(s)']}catch(e){return [k,e.name+': '+e.message]}})),seeds)));
  const result=await p.evaluate(({seeds,iterations})=>{
   let seed=12345;const rnd=()=>{seed=(seed*1103515245+12345)&0x7fffffff;return seed/0x7fffffff};
   const pick=a=>a[Math.floor(rnd()*a.length)];
   const weird=()=>pick([null,undefined,0,-1,1e308,NaN,'', ' ','x'.repeat(5000),'\u0000','<b>x</b>','__proto__',[],[null],{},{a:{b:{}}},true,'2026-13-45 99:99:99','0x','T1055','attack-t1055','-1',Infinity,[1,2,3],{length:5},'constructor','toString']);
   const paths=(o,pre=[],out=[],depth=0)=>{if(depth>7||!o||typeof o!=='object')return out;for(const k of Object.keys(o).slice(0,60)){out.push([...pre,k]);paths(o[k],[...pre,k],out,depth+1)}return out};
   const mutate=o=>{const c=structuredClone(o);const all=paths(c);const n=1+Math.floor(rnd()*4);
     for(let i=0;i<n&&all.length;i++){const path=pick(all);let t=c;for(const k of path.slice(0,-1)){t=t?.[k];if(!t||typeof t!=='object')break}
       if(!t||typeof t!=='object')continue;const k=path[path.length-1];const op=rnd();
       if(op<0.3)delete t[k];else if(op<0.85)t[k]=weird();else if(Array.isArray(t[k]))t[k]=t[k].concat(t[k]);else t[k]=[t[k]];}
     // Every import path parses JSON text; a JSON round-trip turns array holes left by `delete` into null
     // (sparse arrays cannot come from a file) and drops undefined/NaN/Infinity the same way a real file would.
     return JSON.parse(JSON.stringify(c))};
   const crashes=new Map();let ok=0,rejected=0;const keys=Object.keys(seeds);
   const ref=adapters(structuredClone(seeds['demo-rat']),'ref.json');
   for(let i=0;i<iterations;i++){
    const name=keys[i%keys.length];const m=mutate(seeds[name]);let stage='adapters';
    try{const reps=adapters(m,name+'.json');stage='compare';for(const r of reps){compare(r,ref,'all');if(typeof compareBaseline==='function')compareBaseline(r,ref,'all')}ok++}
    catch(e){if(e instanceof TypeError||e instanceof RangeError||e instanceof ReferenceError||e instanceof SyntaxError){const k=name+' @'+stage+' '+e.name+': '+e.message;
       if(!crashes.has(k))crashes.set(k,{count:0,sample:JSON.stringify(m).slice(0,400),stack:(e.stack||'').split('\n').slice(1,3).join(' | ')});crashes.get(k).count++}else rejected++}
   }
   return {ok,rejected,crashes:[...crashes].map(([k,v])=>({k,...v}))};
  },{seeds,iterations});
  console.log('accepted',result.ok,'rejected with message',result.rejected,'crash kinds',result.crashes.length);
  for(const c of result.crashes)console.log('\nCRASH x'+c.count+' '+c.k+'\n  at '+c.stack+'\n  input: '+c.sample);
  console.log('page errors:',pageErrors);
 }finally{await browser?.close();server.kill();await closed.catch(()=>{})}
})().catch(e=>{console.error('FATAL',e);process.exitCode=1});
