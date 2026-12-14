'use strict';
// V50 local YARA scan: output parsing, rule checks and the bounded runner (server/yara.mjs).
// Mock tests need no scanner; set MT_REAL_YARA_X to opt into benign native validation.
const test=require('node:test');
const assert=require('node:assert/strict');
const {mkdtemp,writeFile,readdir,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join}=require('node:path');
const load=()=>import('../server/yara.mjs');

test('classic YARA output: rules, namespace, metadata and matched strings',async()=>{
  const {parseClassicYara}=await load();
  const target='C:\\Temp\\maltrace-yara-x\\sample.bin';
  const out=[
    'default:Ransom_Note [author="Lab, team",score=80,active=true] '+target,
    '0x1a2:$note: YOUR FILES ARE ENCRYPTED',
    '0x2f0:$ext: .wncry',
    'packers:UPX_Packed [] '+target,
    'warning: something unrelated',
    'default:Other_Rule '+target+'.other'
  ].join('\r\n');
  const {matches,truncated}=parseClassicYara(out,target);
  assert.equal(truncated,false);
  assert.deepEqual(matches.map(m=>[m.namespace,m.rule]),[['default','Ransom_Note'],['packers','UPX_Packed']]);
  assert.deepEqual(matches[0].meta,{author:'Lab, team',score:'80',active:'true'});
  assert.deepEqual(matches[0].strings,[{id:'$note',offset:'0x1a2',data:'YOUR FILES ARE ENCRYPTED'},{id:'$ext',offset:'0x2f0',data:'.wncry'}]);
  assert.deepEqual(matches[1].strings,[]);
});

test('YARA-X ndjson output, with unknown field shapes left out',async()=>{
  const {parseYaraX}=await load();
  const out=[
    JSON.stringify({path:'sample.bin',rules:[
      {identifier:'Ransom_Note',namespace:'default',meta:[['author','Lab'],['score',80],['nested',{x:1}]],patterns:[{identifier:'$note',matches:[{offset:418,data:'YOUR FILES'}]}]},
      {identifier:'Bad name!',namespace:'default'},
      {identifier:'Plain'}
    ]}),
    'not json',''
  ].join('\n');
  const {matches}=parseYaraX(out);
  assert.deepEqual(matches.map(m=>m.rule),['Ransom_Note','Plain']);
  assert.deepEqual(matches[0].meta,{author:'Lab',score:'80'});
  assert.deepEqual(matches[0].strings,[{id:'$note',offset:'0x1a2',data:'YOUR FILES'}]);
  assert.deepEqual(matches[1],{rule:'Plain',namespace:'default',meta:{},strings:[]});
});

test('parsers stay bounded',async()=>{
  const {parseClassicYara,yaraLimits}=await load();
  const target='/tmp/s.bin';
  const lines=[];
  for(let i=0;i<yaraLimits.rules+5;i++)lines.push('default:R'+i+' '+target);
  lines.splice(1,0,...Array.from({length:40},(_,i)=>'0x'+i.toString(16)+':$s: '+'A'.repeat(500)));
  const {matches,truncated}=parseClassicYara(lines.join('\n'),target);
  assert.equal(matches.length,yaraLimits.rules);assert.equal(truncated,true);
  assert.equal(matches[0].strings.length,yaraLimits.strings);assert.equal(matches[0].moreStrings,true);
  assert.ok(matches[0].strings.every(s=>s.data.length<=120));
});

test('rule files: includes, non-text and empty files are refused',async()=>{
  const {checkYaraRules,yaraFlavor}=await load();
  assert.match(checkYaraRules(Buffer.from('rule a { condition: true }')),/rule a/);
  assert.throws(()=>checkYaraRules(Buffer.from('include "other.yar"\nrule a { condition: true }')),/include/);
  assert.throws(()=>checkYaraRules(Buffer.from([0xff,0xfe,0x00])),/UTF-8/);
  assert.throws(()=>checkYaraRules(Buffer.alloc(0)),/Choose a YARA rule file/);
  assert.throws(()=>checkYaraRules(Buffer.from('// nothing here')),/no YARA rule/);
  assert.throws(()=>checkYaraRules(Buffer.alloc(1024*1024+1,0x61)),/1 MiB/);
  assert.equal(yaraFlavor('C:\\Tools\\yr.exe'),'yara-x');
  assert.equal(yaraFlavor('C:\\Tools\\yara64.exe'),'yara');
});

test('runner writes rules and sample to a private directory, parses output and cleans up',async()=>{
  const {scanYara}=await load();
  const scratch=await mkdtemp(join(tmpdir(),'maltrace-yara-test-'));
  try{
    const fake=join(scratch,'fake-yara.js');
    await writeFile(fake,`const fs=require('fs');const [rules,target]=process.argv.slice(2);
      if(!fs.readFileSync(rules,'utf8').includes('rule Demo'))process.exit(2);
      if(fs.readFileSync(target).toString()!=='MZ fixture')process.exit(3);
      console.log('default:Demo [description="fixture"] '+target);console.log('0x0:$mz: MZ');`);
    const before=new Set((await readdir(tmpdir())).filter(n=>n.startsWith('maltrace-yara-')));
    const result=await scanYara(process.execPath,'rule Demo { strings: $mz = "MZ" condition: $mz }',Buffer.from('MZ fixture'),
      {env:process.env,timeout:10000,argv:(rules,target)=>[fake,rules,target],flavor:'yara'});
    assert.equal(result.flavor,'yara');
    assert.deepEqual(result.matches,[{rule:'Demo',namespace:'default',meta:{description:'fixture'},strings:[{id:'$mz',offset:'0x0',data:'MZ'}]}]);
    assert.match(result.rulesSha256,/^[a-f0-9]{64}$/);assert.match(result.sampleSha256,/^[a-f0-9]{64}$/);
    const after=(await readdir(tmpdir())).filter(n=>n.startsWith('maltrace-yara-')&&!before.has(n)&&!n.startsWith('maltrace-yara-test-'));
    assert.deepEqual(after,[],'temporary rule and sample copies are removed');
    // A compile error is reported without the temporary path.
    const failing=join(scratch,'fail.js');
    await writeFile(failing,`console.error('error: '+process.argv[2]+'(1): syntax error, unexpected identifier');process.exit(1)`);
    await assert.rejects(scanYara(process.execPath,'rule Broken { condition: nope }',Buffer.from('x'),
      {env:process.env,timeout:10000,argv:rules=>[failing,rules],flavor:'yara'}),
      error=>error.status===422&&/could not be compiled/.test(error.message)&&!/maltrace-yara-/.test(error.message));
  }finally{await rm(scratch,{recursive:true,force:true})}
});

// Server endpoint: origin check, bounded framing, rule checks, missing tool and a tool that cannot run the rules.
async function startServer(yaraPath){
  const {spawn}=require('node:child_process'),{once}=require('node:events'),{createServer}=require('node:net'),{resolve,dirname}=require('node:path');
  const data=await mkdtemp(join(tmpdir(),'maltrace-yara-data-'));
  const probe=createServer().listen(0,'127.0.0.1');await once(probe,'listening');const port=probe.address().port;await new Promise(r=>probe.close(r));
  const env={...process.env,MALTRACE_PORT:String(port),MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_DATA_DIR:data,MALTRACE_YARA:yaraPath};
  for(const key of Object.keys(env))if(key.toUpperCase()==='PATH')delete env[key];
  env.PATH=dirname(process.execPath);
  const server=spawn(process.execPath,[resolve(__dirname,'../server/server.mjs')],{env,stdio:['ignore','pipe','inherit']});
  const closed=once(server,'close');
  await Promise.race([once(server.stdout,'data'),closed.then(()=>{throw Error('Server exited early')})]);
  const base='http://127.0.0.1:'+port;
  const scan=(rules,sample,headers={})=>{const r=Buffer.from(rules),body=Buffer.concat([r,Buffer.from(sample)]);
    return fetch(base+'/api/yara',{method:'POST',headers:{origin:base,'content-type':'application/octet-stream','x-maltrace-rules-length':String(r.length),...headers},body})
      .then(async res=>({status:res.status,body:await res.json()}))};
  return {base,scan,async stop(){server.kill();await closed;await rm(data,{recursive:true,force:true})}};
}
const rule='rule Demo { strings: $mz = "MZ" condition: $mz }';

test('native YARA-X returns real metadata and matched patterns for the benign PE fixtures',
  {skip:!process.env.MT_REAL_YARA_X},async()=>{
    const {readFile}=require('node:fs/promises');
    const dir=join(__dirname,'../demo-testing/executables');
    const s=await startServer(process.env.MT_REAL_YARA_X);
    try{
      const files=(await readdir(dir)).filter(name=>name.endsWith('.exe'));
      assert.equal(files.length,5);
      for(const file of files){
        const out=await s.scan('rule Benign_PE { meta: purpose = "fixture" strings: $dos = "MZ" condition: $dos at 0 }',
          await readFile(join(dir,file)));
        assert.equal(out.status,200,JSON.stringify(out.body));
        assert.equal(out.body.flavor,'yara-x');
        assert.deepEqual(out.body.matches,[{rule:'Benign_PE',namespace:'default',meta:{purpose:'fixture'},
          strings:[{id:'$dos',offset:'0x0',data:'MZ'}]}]);
      }
    }finally{await s.stop()}
  });

test('endpoint refuses foreign origins, bad framing and include statements, and reports a missing tool',async()=>{
  const missing=join(tmpdir(),'maltrace-no-yara',process.platform==='win32'?'yara.exe':'yara');
  const s=await startServer(missing);
  try{
    assert.equal((await s.scan(rule,'MZ',{origin:'http://evil.example'})).status,403);
    assert.equal((await s.scan(rule,'MZ',{'x-maltrace-rules-length':'0'})).status,413);
    assert.equal((await s.scan(rule,'',{})).status,413,'an empty sample is refused');
    const include=await s.scan('include "x.yar"\n'+rule,'MZ');
    assert.equal(include.status,400);assert.match(include.body.error,/include/);
    const none=await s.scan(rule,'MZ fixture');
    assert.equal(none.status,503);assert.match(none.body.error,/not configured/);
  }finally{await s.stop()}
});

test('a tool that cannot run the rules returns 422 without temporary paths',{skip:process.platform!=='win32'&&'Windows tool path rules'},async()=>{
  const {copyFile}=require('node:fs/promises');
  const dir=await mkdtemp(join(tmpdir(),'maltrace-yara-tool-'));
  // node.exe renamed yara.exe passes the version check ("v24.x") but rejects YARA's options, like a broken install.
  const fake=join(dir,'yara.exe');await copyFile(process.execPath,fake);
  const s=await startServer(fake);
  try{
    const out=await s.scan(rule,'MZ fixture');
    assert.equal(out.status,422);assert.match(out.body.error,/could not be compiled or run/);
    assert.doesNotMatch(out.body.error,/maltrace-yara-/);
  }finally{await s.stop();await rm(dir,{recursive:true,force:true})}
});
