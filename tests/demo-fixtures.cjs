// Demo & Validation Suite 2.0 (node:test): fixture determinism, synthetic labeling, inert indicators,
// expected comparison relationships (ordinal, independent of engine percentages), benchmark corpus,
// and the benign PE fixtures (valid headers, hashes, import allow-list, objdump function symbols).
const test=require('node:test'),assert=require('node:assert/strict');
const {readFileSync,existsSync,readdirSync}=require('node:fs');
const {join,resolve}=require('node:path');
const {createHash}=require('node:crypto');
const {execFileSync,spawnSync}=require('node:child_process');
const root=resolve(__dirname,'..'),fx=require('../web/demo-fixtures.js'),engine=require('../web/compare-engine.js');
const files=fx.demoFixtureFiles();
const walk=(o,fn,path='')=>{if(Array.isArray(o))o.forEach((v,i)=>walk(v,fn,path+'['+i+']'));else if(o&&typeof o==='object')for(const [k,v] of Object.entries(o))walk(v,fn,path+'.'+k);else fn(o,path)};

test('fixture files on disk match the deterministic generator',()=>{
 const again=fx.demoFixtureFiles();assert.deepEqual(Object.keys(again),Object.keys(files));
 for(const [name,text] of Object.entries(files)){
  assert.equal(again[name],text,name+' is deterministic');
  const disk=readFileSync(join(root,'fixtures/demo',name),'utf8').replace(/\r\n/g,'\n');
  assert.equal(createHash('sha256').update(disk).digest('hex'),createHash('sha256').update(text).digest('hex'),name+' on disk is current (run node tools/build-demo-fixtures.mjs)');
 }
 const manifest=JSON.parse(readFileSync(join(root,'fixtures/demo/manifest.json'),'utf8'));
 assert.deepEqual(Object.keys(manifest.files).sort(),Object.keys(files).sort());
});

test('every synthetic fixture is labeled synthetic and every indicator is inert',()=>{
 let reports=0,sessions=0;
 const domainOk=d=>/(^|\.)(example|invalid|test)$/i.test(d)||/\.example(\/|$)/.test(d);
 const ipOk=ip=>/^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/.test(ip)||ip==='10.0.2.15';
 for(const [name,text] of Object.entries(files)){
  if(name.startsWith('errors/')&&!name.includes('session'))continue;
  const data=JSON.parse(text),list=Array.isArray(data)?data:[data];
  for(const r of list){
   if(r.schema==='maltrace/v1'){reports++;assert.equal(r.synthetic,true,name+' '+r.name+' synthetic');assert.match(r.sample?.type||'Synthetic',/Synthetic/)}
   if(r.target?.file){sessions++;assert.equal(r.demo?.synthetic,true,name+' CAPE demo.synthetic');assert.match(r.target.file.type,/Synthetic/)}
  }
  walk(data,(v,path)=>{
   if(typeof v!=='string')return;
   for(const ip of v.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)||[])assert.ok(ipOk(ip),name+path+' uses documentation IP ranges: '+ip);
   for(const url of v.match(/https?:\/\/[^\s'"\]]+/g)||[])assert.ok(/^https:\/\/(example\.org|attack\.mitre\.org)\//.test(url)||domainOk(new URL(url).hostname),name+path+' URL is reserved or a citation: '+url);
   if(/^(target|request|host|value)$/.test(path.split('.').pop())&&/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v)&&!/\.(exe|dll|dat|txt|zip|bin|ini|tmp|docx|locked)$/i.test(v))assert.ok(domainOk(v),name+path+' domain is reserved: '+v);
  });
 }
 assert.ok(reports===219&&sessions===8,'counted '+reports+' reports and '+sessions+' sessions');
 for(const v of fx.demoFeed().vulnerabilities)assert.match(v.id,/^CVE-2099-/);
});

test('expected comparison relationships hold (ordinal; no percentages)',()=>{
 const {reports,relations,ordering}=fx.demoComparisons();
 const rows=reports.map((r,i)=>({...r,id:i}));
 const score=(a,b)=>engine.compare(rows[a],rows.filter(x=>x.id!==a),'all').find(x=>x.r.id===b).score;
 const by=Object.fromEntries(relations.map(x=>[x.relation,score(x.a,x.b)]));
 assert.equal(by.identical,1);
 for(const [a,op,b] of ordering){
  const x=by[a],y=by[b],ok=op==='>'?x>y:op==='>='?x>=y:Math.abs(x-y)<1e-12;
  assert.ok(ok,`${a} (${x}) ${op} ${b} (${y})`);
 }
 // Missing evidence: the static-only report has no dynamic findings, so only the static type is comparable.
 const miss=engine.compare(rows[0],rows.filter(x=>x.id!==0),'dynamic').find(x=>x.r.id===9);
 assert.equal(miss.score,null,'dynamic similarity is not comparable when one side has no dynamic evidence');
 // Contradictory runs keep the same sample hash but disagree.
 assert.equal(reports[10].sha256,reports[11].sha256);assert.notEqual(reports[10].reportedAssessment.level,reports[11].reportedAssessment.level);
 // Duplicated observations: same network/process sets as the identical copy.
 const bd=engine.similarityBreakdown(rows[0],rows[12],rows.filter(x=>x.id!==0)),bi=engine.similarityBreakdown(rows[0],rows[1],rows.filter(x=>x.id!==0));
 assert.deepEqual(bd.map(c=>[c.id,c.value]),bi.map(c=>[c.id,c.value]));
 // Nothing in the expected-relationships file states a percentage.
 assert.doesNotMatch(files['comparison/expected-relationships.json'],/\d+(\.\d+)?\s*%/);
});

test('synthetic benchmark corpus: labeled before scoring, reproducible, ambiguous excluded',async()=>{
 const {evaluateDemoBenchmark}=await import('../tools/run-demo-benchmark.mjs');
 const out=evaluateDemoBenchmark({runs:3});
 assert.equal(out.fingerprints.length,1,'three runs give identical rankings');
 assert.equal(out.reports,20);assert.equal(out.excludedAmbiguous,2);assert.equal(out.pairs,190);
 for(const k of ['precision','recall','f1','falsePositiveRate'])assert.ok(out.metrics[k]>=0&&out.metrics[k]<=1,k);
 assert.ok(out.top1.queries>0&&out.incomplete.pairs>0);
 assert.match(out.note,/not real-world classification accuracy/);
});

const pe=join(root,'fixtures/pe/bin'),haveBins=existsSync(join(pe,'SHA256SUMS'));
test('benign PE fixtures: valid headers, recorded hashes, benign import allow-list',{skip:!haveBins&&'build with bash fixtures/pe/build.sh'},()=>{
 const sums=Object.fromEntries(readFileSync(join(pe,'SHA256SUMS'),'utf8').trim().split('\n').map(l=>l.trim().split(/\s+\*?/).reverse()));
 const allowedDll=/^(kernel32\.dll|msvcrt\.dll|api-ms-win-crt-[a-z]+-l1-1-0\.dll)$/i;
 const allowedKernel=new Set(['DeleteCriticalSection','EnterCriticalSection','GetLastError','InitializeCriticalSection','LeaveCriticalSection','SetUnhandledExceptionFilter','Sleep','TlsGetValue','VirtualProtect','VirtualQuery','GetStartupInfoA','GetCPInfo','MultiByteToWideChar','WideCharToMultiByte',
  // MinGW i686 start-up looks up its optional unwinder DLL with these three; the program itself loads nothing.
  'GetModuleHandleA','GetProcAddress','FreeLibrary','LoadLibraryA']);
 const deniedCrt=/^_?(system|w?popen|spawn\w*|exec\w*|w?fopen|_wfopen|remove|rename|_unlink|getenv)$/;
 for(const name of ['fixture-x64-debug.exe','fixture-x64-release.exe','fixture-x86-debug.exe','fixture-x86-release.exe']){
  const b=readFileSync(join(pe,name));
  assert.equal(createHash('sha256').update(b).digest('hex'),sums[name],name+' hash recorded');
  assert.equal(b.toString('latin1',0,2),'MZ');const off=b.readUInt32LE(0x3c);assert.equal(b.toString('latin1',off,off+4),'PE\0\0');
  const machine=b.readUInt16LE(off+4),magic=b.readUInt16LE(off+24);
  assert.equal(machine,name.includes('x64')?0x8664:0x14c);assert.equal(magic,name.includes('x64')?0x20b:0x10b);
  assert.equal(b.readUInt16LE(off+24+68),3,name+' is a console (CUI) program');
  const objdump=process.env.MALTRACE_OBJDUMP||'C:/msys64/ucrt64/bin/objdump.exe';
  if(!existsSync(objdump))continue;
  const p=execFileSync(objdump,['-p',join(pe,name)],{encoding:'utf8',maxBuffer:8<<20});
  const dlls=[...p.matchAll(/DLL Name: (\S+)/g)].map(m=>m[1]);
  for(const d of dlls)assert.match(d,allowedDll,name+' imports only the C runtime and KERNEL32: '+d);
  const kernel=p.split(/DLL Name: /).find(s=>/^KERNEL32\.dll/i.test(s));
  for(const m of kernel.matchAll(/^\s+[0-9a-f]+\s+(?:<none>\s+)?[0-9a-f]+\s+(\w+)\s*$/gmi))assert.ok(allowedKernel.has(m[1]),name+' KERNEL32 import is runtime start-up only: '+m[1]);
  const crt=p.split(/DLL Name: /).filter(s=>!/^KERNEL32/i.test(s)).join('\n');
  for(const m of crt.matchAll(/^\s+[0-9a-f]+\s+(?:<none>\s+)?[0-9a-f]+\s+(\w+)\s*$/gmi))assert.doesNotMatch(m[1],deniedCrt,name+' does not import file, environment or process functions');
  if(name.includes('debug')){
   const syms=execFileSync(objdump,['-t',join(pe,name)],{encoding:'utf8',maxBuffer:16<<20});
   for(const f of ['main','normalize_word','insertion_sort','binary_search','inventory_total','classify','compare_items','factorial'])assert.match(syms,new RegExp('\\b_?'+f+'\\b'),name+' has symbol '+f);
   const dis=execFileSync(objdump,['-d','--no-show-raw-insn',join(pe,name)],{encoding:'utf8',maxBuffer:64<<20});
   assert.match(dis,/<_?insertion_sort>:/);assert.match(dis,/call\s+\S+\s+<_?is_prime>/,'call relationship classify -> is_prime is visible');
  }
 }
});
test('benign PE fixtures run and print the expected deterministic output',{skip:(process.platform!=='win32'||!haveBins)&&'Windows with built fixtures only'},()=>{
 for(const name of ['fixture-x64-release.exe','fixture-x86-release.exe']){
  const env={...process.env,PATH:'C:\\msys64\\ucrt64\\bin;C:\\msys64\\mingw32\\bin;'+process.env.PATH};
  const ok=spawnSync(join(pe,name),['date'],{encoding:'utf8',env,timeout:10000});
  assert.equal(ok.status,0,name+' exits 0');assert.match(ok.stdout,/sorted: 3 7 14 19 25 42 50 61 88 97/);assert.match(ok.stdout,/lookup date: found\r?\nreversed: etad/);
  const bad=spawnSync(join(pe,name),['bad word!'],{encoding:'utf8',env,timeout:10000});
  assert.equal(bad.status,2,'error path returns 2');assert.match(bad.stdout,/lookup failed: invalid format/);
 }
});
