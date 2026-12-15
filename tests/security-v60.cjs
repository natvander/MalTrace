// V60 security regression tests (local, isolated): HTTP security headers, DNS-rebinding and cross-site guards, CSRF
// origin checks, path traversal on static routes, prototype-pollution keys, request bounds, SSRF rules for remote
// profiles and the YARA include check. Temporary data directory; loopback only; no external service is contacted.
const test=require('node:test');
const assert=require('node:assert/strict');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const http=require('node:http');
const {createServer}=require('node:net');
const {mkdtemp,rm}=require('node:fs/promises');
const {tmpdir}=require('node:os');
const {join,resolve}=require('node:path');
const {pathToFileURL}=require('node:url');

const entry=resolve(__dirname,'../server/server.mjs');
const freePort=()=>new Promise(ok=>{const s=createServer();s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>ok(p))})});
// Raw request so the Host header and the path are sent exactly as written (fetch normalizes both).
const raw=(port,{method='GET',path='/',headers={},body}={})=>new Promise((ok,fail)=>{
 const req=http.request({host:'127.0.0.1',port,method,path,headers:{host:'127.0.0.1:'+port,...headers},setHost:false},res=>{const c=[];res.on('data',d=>c.push(d));res.on('end',()=>ok({status:res.statusCode,headers:res.headers,body:Buffer.concat(c).toString()}))});
 req.on('error',fail);req.end(body);
});

test('local server security controls',{timeout:60000},async t=>{
 const data=await mkdtemp(join(tmpdir(),'mt60-sec-'));
 const port=await freePort(),origin='http://127.0.0.1:'+port;
 const child=spawn(process.execPath,[entry],{env:{...process.env,MALTRACE_PORT:String(port),MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:'',MALTRACE_GHIDRA_HEADLESS:'',MALTRACE_OBJDUMP:''},stdio:['ignore','pipe','inherit']});
 const closed=once(child,'close');
 t.after(async()=>{child.kill();await closed.catch(()=>{});await rm(data,{recursive:true,force:true})});
 let out='';child.stdout.on('data',d=>{out+=d});
 const code=await Promise.race([new Promise(ok=>{const look=()=>{const m=out.match(/Tool configuration code \(Settings\): ([a-f0-9-]{36})/);if(m)ok(m[1]);else setTimeout(look,30)};look()}),closed.then(([c])=>{throw Error('Server exited: '+c)})]);
 const json=(path,obj,headers={})=>raw(port,{method:'POST',path,headers:{origin,'content-type':'application/json',...headers},body:typeof obj==='string'?obj:JSON.stringify(obj)});

 // Headers on the page, a script and an API response.
 for(const path of ['/','/compare-engine.js','/api/settings']){
   const r=await raw(port,{path});assert.equal(r.status,200,path);
   assert.equal(r.headers['x-frame-options'],'DENY',path);
   assert.equal(r.headers['content-security-policy'],"frame-ancestors 'none'",path);
   assert.equal(r.headers['referrer-policy'],'no-referrer',path);
   assert.equal(r.headers['x-content-type-options'],'nosniff',path);
   assert.equal(r.headers['cache-control'],'no-store',path);
 }
 const page=await raw(port,{path:'/'});
 // Scripts: same origin plus the hash of each inline script actually served; never 'unsafe-inline', so an injected
 // inline script would not run.
 const csp=page.body.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)"/)?.[1]||'';
 const scriptSrc=csp.split(';').map(x=>x.trim()).find(x=>x.startsWith('script-src '))||'';
 assert.match(csp,/^default-src 'none'; /);
 assert.doesNotMatch(scriptSrc,/unsafe-inline|unsafe-eval/);
 const inline=[...page.body.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/json")[^>]*>([\s\S]*?)<\/script>/g)].map(m=>m[1]);
 assert.ok(inline.length>=1,'the page has an inline application script');
 for(const body of inline)assert.ok(scriptSrc.includes("'sha256-"+require('node:crypto').createHash('sha256').update(body.replace(/\r\n?/g,'\n'),'utf8').digest('base64')+"'"),'inline script hash in script-src');
 assert.doesNotMatch(page.body,/unsafe-eval/);

 // DNS rebinding and cross-site requests.
 for(const host of ['evil.example:'+port,'localhost:'+port,'127.0.0.1','127.0.0.1:1','[::1]:'+port])
   assert.equal((await raw(port,{path:'/api/settings',headers:{host}})).status,403,'Host '+host);
 assert.equal((await raw(port,{path:'/',headers:{'sec-fetch-site':'cross-site'}})).status,403);
 assert.equal((await raw(port,{path:'/api/settings',headers:{'sec-fetch-site':'same-site'}})).status,403);

 // CSRF: state-changing requests need the dashboard origin and the expected content type.
 assert.equal((await json('/api/settings',{values:{}},{origin:'http://evil.example'})).status,403);
 assert.equal((await raw(port,{method:'POST',path:'/api/settings',headers:{'content-type':'application/json'},body:'{}'})).status,403,'missing Origin');
 assert.equal((await raw(port,{method:'POST',path:'/api/settings',headers:{origin,'content-type':'text/plain'},body:'{}'})).status,403,'simple-request content type');
 {const r=await raw(port,{method:'POST',path:'/api/analyze',headers:{origin:'null','content-type':'application/octet-stream'},body:'MZ'});assert.ok([403,503].includes(r.status),'no analysis is started ('+r.status+')')}
 assert.equal((await json('/api/cache/clear',{confirm:true},{origin:'http://127.0.0.1:'+(port+1)})).status,403);

 // Path traversal: static routes are exact names; nothing outside the served set is reachable.
 for(const path of ['/../server/server.mjs','/%2e%2e/server/server.mjs','/fixtures/../server/server.mjs','/web/index.html','/server/server.mjs',
   '/fixtures/pe/bin/../../../AGENTS.md','/demo/..%2f..%2fserver%2fserver.mjs','/index.html%00.js','/compare-engine.js/','/COMPARE-ENGINE.JS','//etc/passwd'])
   // Unknown routes end in 404, also without CAPE (QA after V60: they used to answer 503 "CAPE is not configured"); never a file.
   {const r=await raw(port,{path});assert.equal(r.status,404,path+' returned '+r.status);assert.doesNotMatch(r.body,/createServer|readFileSync|<!DOCTYPE/i)}
 for(const [method,path] of [['HEAD','/'],['PUT','/api/settings'],['OPTIONS','/api/settings'],['GET','/?x=1'],['GET','/api/unknown']])
   assert.equal((await raw(port,{method,path})).status,404,method+' '+path);
 // Only the CAPE routes report that CAPE is not configured.
 for(const [method,path,headers] of [['POST','/api/analyze',{origin,'content-type':'application/octet-stream'}],['GET','/api/analysis/00000000-0000-0000-0000-000000000000'],['GET','/api/analysis/00000000-0000-0000-0000-000000000000/screenshots/1']])
   {const r=await raw(port,{method,path,headers,body:method==='POST'?'MZ':undefined});assert.equal(r.status,503,method+' '+path);assert.match(r.body,/CAPE is not configured/)}

 // Prototype pollution and malformed settings.
 for(const body of ['{"values":{"__proto__":{"polluted":1}}}','{"__proto__":{"values":{"timeout":5}}}','{"values":{"constructor":{"prototype":{"x":1}}}}','{"paths":{"__proto__":"C:\\\\x.exe"},"approval":"'+code+'"}']){
   // Rejected, or accepted as an empty change: JSON.parse makes "__proto__" an ordinary key that matches no setting.
   const before=(await raw(port,{path:'/api/settings'})).body;
   const r=await json('/api/settings',body);assert.ok([200,400,403].includes(r.status),body+' → '+r.status);
   if(r.status===200)assert.deepEqual(JSON.parse((await raw(port,{path:'/api/settings'})).body).values,JSON.parse(before).values,'nothing changed: '+body);
 }
 assert.equal(({}).polluted,undefined);
 const after=JSON.parse((await raw(port,{path:'/api/settings'})).body);
 assert.equal(Object.hasOwn(after.values,'polluted'),false);

 // Request bounds.
 assert.equal((await json('/api/settings','{"values":{"pad":"'+'x'.repeat(9000)+'"}}')).status,413);
 // A declared 30 MiB upload is refused from its header, before the body is read.
 {const r=await new Promise((ok,fail)=>{const q=http.request({host:'127.0.0.1',port,method:'POST',path:'/api/decompile',headers:{origin,'content-type':'application/octet-stream','x-maltrace-rva':'1000','content-length':String(30*1024*1024)}},res=>{res.resume();ok(res.statusCode);q.destroy()});
   q.on('error',e=>e.code==='ECONNRESET'||e.code==='EPIPE'?ok('reset'):fail(e));q.write(Buffer.alloc(1024))});
  assert.ok(r===413||r==='reset','oversized upload → '+r)}

 // SSRF: remote profiles accept only HTTPS on private IPv4 (loopback is not enabled in this server).
 for(const url of ['https://8.8.8.8/apiv2/','http://192.168.1.10/apiv2/','https://127.0.0.1/apiv2/','https://2130706433/apiv2/','https://0x7f.0.0.1/apiv2/',
   'https://010.0.0.1/apiv2/','https://[::1]/apiv2/','https://cape.local/apiv2/','https://user@192.168.1.10/apiv2/','https://192.168.1.10/other/','https://192.168.1.10/apiv2/../x','https://169.254.169.254/apiv2/','https://10.0.0.1:99999/apiv2/','file:///etc/passwd'])
   {const r=await json('/api/remote/profile',{approval:code,name:'SSRF probe',url,token:'synthetic_token_value_0001'});assert.equal(r.status,400,url+' → '+r.status);
    assert.match(JSON.parse(r.body).error,/IPv4|URL|HTTPS/,'rejected because of the URL: '+url)}
 assert.equal((await json('/api/remote/profile',{approval:'wrong',name:'x',url:'https://192.168.1.10/apiv2/',token:'synthetic_token_value_0001'})).status,403);
 const ok=await json('/api/remote/profile',{approval:code,name:'Private lab',url:'https://192.168.56.10/apiv2/',token:'secret_token_value_0002'});
 assert.equal(ok.status,200,ok.body);assert.doesNotMatch(ok.body,/secret_token_value_0002/);
 assert.doesNotMatch((await raw(port,{path:'/api/remote'})).body,/secret_token_value_0002/);
});

test('YARA include check resists comments and is linear',async()=>{
 const {checkYaraRules,hasYaraInclude}=await import(pathToFileURL(resolve(__dirname,'../server/yara.mjs')).href);
 const rejected=['include "a.yar"\nrule r { condition: true }','/* note */ include "C:/x.yar"\nrule r { condition: true }','rule r { condition: true }\ninclude // c\n /* c */ "b.yar"','\tinclude\t"c.yar" rule r { condition: true }'];
 for(const t of rejected)assert.throws(()=>checkYaraRules(Buffer.from(t)),/include statements are not supported/,t);
 for(const t of ['rule includes_x { condition: true }','rule r { strings: $a = "abc" condition: $a }','rule r { condition: true } // include later'])
   assert.doesNotThrow(()=>checkYaraRules(Buffer.from(t)),t);
 assert.equal(hasYaraInclude('include /* never closed "x"'),false,'an include inside an unclosed comment is not an include');
 const t0=performance.now();hasYaraInclude('include/*'.repeat(110000));hasYaraInclude('include '.repeat(130000)+'x');
 assert.ok(performance.now()-t0<2000,'crafted rule text is checked quickly');
});
