// Exploratory server fuzzing: malformed requests must give 4xx, never 500, a hang or a crash.
import {spawn} from 'node:child_process';
import {mkdtempSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import net from 'node:net';
const root=process.argv[2],port=22050,host='127.0.0.1:'+port,origin='http://'+host;
const data=mkdtempSync(join(tmpdir(),'mt-fuzz-'));
const srv=spawn(process.execPath,[join(root,'server/server.mjs')],{env:{...process.env,MALTRACE_PORT:String(port),MALTRACE_DATA_DIR:data,MALTRACE_CAPE_URL:'',MALTRACE_CAPE_TOKEN:''},stdio:['ignore','pipe','pipe']});
let out='';srv.stdout.on('data',d=>out+=d);srv.stderr.on('data',d=>out+=d);
let exited=null;srv.on('exit',c=>exited=c);
await new Promise(r=>{const t=setInterval(()=>{if(out.includes('Tool configuration code')){clearInterval(t);r()}},50)});
const approval=out.match(/code \(Settings\): (\S+)/)[1];
const results=[];
function raw(text,timeout=4000){return new Promise(resolve=>{const s=net.connect(port,'127.0.0.1');let buf='';const t=setTimeout(()=>{s.destroy();resolve('TIMEOUT '+buf.slice(0,60))},timeout);
 s.on('data',d=>buf+=d);s.on('end',()=>{clearTimeout(t);resolve(buf)});s.on('error',e=>{clearTimeout(t);resolve('ERR '+e.message)});s.write(text);})}
async function req(name,method,path,{headers={},body}={}){
 const h={'Host':host,...headers};
 try{const r=await fetch('http://127.0.0.1:'+port+path,{method,headers:h,body,signal:AbortSignal.timeout(8000)});const t=await r.text();results.push({name,status:r.status,body:t.slice(0,120)});return r}
 catch(e){results.push({name,status:'EXC',body:e.message});}
}
const J={'Origin':origin,'Content-Type':'application/json'},B={'Origin':origin,'Content-Type':'application/octet-stream'};
await req('settings: array body','POST','/api/settings',{headers:J,body:'[]'});
await req('settings: null','POST','/api/settings',{headers:J,body:'null'});
await req('settings: values string','POST','/api/settings',{headers:J,body:JSON.stringify({values:'x'})});
await req('settings: values deep','POST','/api/settings',{headers:J,body:JSON.stringify({values:{timeout:{a:1},cacheLimit:-5,concurrency:1e309}})});
await req('settings: values proto','POST','/api/settings',{headers:J,body:'{"values":{"__proto__":{"polluted":1}}}'});
await req('settings: paths wrong approval','POST','/api/settings',{headers:J,body:JSON.stringify({paths:{objdump:'C:/x'},approval:'nope'})});
await req('settings: paths bad types','POST','/api/settings',{headers:J,body:JSON.stringify({paths:{objdump:5,ghidra:['a'],java:{}},approval})});
await req('settings: paths traversal/UNC','POST','/api/settings',{headers:J,body:JSON.stringify({paths:{objdump:'\\\\evil\\share\\objdump.exe'},approval})});
await req('settings: paths cmd chars','POST','/api/settings',{headers:J,body:JSON.stringify({paths:{ghidra:'C:/a&calc.exe'},approval})});
await req('settings: unknown keys','POST','/api/settings',{headers:J,body:JSON.stringify({values:{zzz:1},paths:{zzz:'a'},approval})});
await req('settings: 9000 bytes','POST','/api/settings',{headers:J,body:JSON.stringify({values:{x:'a'.repeat(9000)}})});
await req('settings: bad json','POST','/api/settings',{headers:J,body:'{"values":'});
await req('settings: json charset','POST','/api/settings',{headers:{...J,'Content-Type':'application/json; charset=utf-8'},body:'{}'});
await req('settings: GET after','GET','/api/settings');
await req('queue cancel: obj id','POST','/api/queue/cancel',{headers:J,body:JSON.stringify({id:{a:1}})});
await req('queue cancel: no id','POST','/api/queue/cancel',{headers:J,body:'{}'});
await req('cache clear: confirm string','POST','/api/cache/clear',{headers:J,body:JSON.stringify({confirm:'true'})});
await req('cache clear: ok','POST','/api/cache/clear',{headers:J,body:JSON.stringify({confirm:true})});
await req('remote profile: wrong approval','POST','/api/remote/profile',{headers:J,body:JSON.stringify({approval:'x'})});
await req('remote profile: bad shape','POST','/api/remote/profile',{headers:J,body:JSON.stringify({approval,name:{},url:5,token:[]})});
await req('remote profile: public url','POST','/api/remote/profile',{headers:J,body:JSON.stringify({approval,name:'x',url:'https://8.8.8.8/apiv2/',token:'a'.repeat(30)})});
await req('remote profile: file url','POST','/api/remote/profile',{headers:J,body:JSON.stringify({approval,name:'x',url:'file:///C:/Windows/win.ini',token:'a'.repeat(30)})});
await req('remote test: unknown id','POST','/api/remote/test',{headers:J,body:JSON.stringify({id:'zzz'})});
await req('remote import: bad task','POST','/api/remote/import',{headers:J,body:JSON.stringify({id:'zzz',task:'../../x'})});
await req('remote import: task obj','POST','/api/remote/import',{headers:J,body:JSON.stringify({id:{},task:{}})});
await req('remote remove: unknown','POST','/api/remote/remove',{headers:J,body:JSON.stringify({approval,id:'nope'})});
await req('disasm: huge address','POST','/api/disassembly',{headers:{...B,'X-MalTrace-Arch':'x86','X-MalTrace-Address':'0xffffffffff'},body:new Uint8Array(4)});
await req('disasm: arch bad','POST','/api/disassembly',{headers:{...B,'X-MalTrace-Arch':'arm','X-MalTrace-Address':'0x1'},body:new Uint8Array(4)});
await req('disasm: 769 bytes','POST','/api/disassembly',{headers:{...B,'X-MalTrace-Arch':'x86','X-MalTrace-Address':'0x1'},body:new Uint8Array(769)});
await req('disasm: ok bytes','POST','/api/disassembly',{headers:{...B,'X-MalTrace-Arch':'x64','X-MalTrace-Address':'0x1000'},body:new Uint8Array([0x90,0xc3])});
await req('decompile: not PE','POST','/api/decompile',{headers:{...B,'X-MalTrace-RVA':'1000'},body:new Uint8Array(200)});
await req('decompile: bad rva','POST','/api/decompile',{headers:{...B,'X-MalTrace-RVA':'zz'},body:new Uint8Array(200)});
const pe=new Uint8Array(200);pe[0]=0x4d;pe[1]=0x5a;pe[60]=64;pe[64]=0x50;pe[65]=0x45;
await req('code-index: PE header only (truncated)','POST','/api/code-index',{headers:B,body:pe});
const pe2=new Uint8Array(200);pe2[0]=0x4d;pe2[1]=0x5a;pe2.set([0xf0,0xff,0xff,0x7f],60);
await req('code-index: e_lfanew huge','POST','/api/code-index',{headers:B,body:pe2});
await req('yara: rules > length','POST','/api/yara',{headers:{...B,'X-MalTrace-Rules-Length':'500'},body:new Uint8Array(100)});
await req('yara: rules binary garbage','POST','/api/yara',{headers:{...B,'X-MalTrace-Rules-Length':'50'},body:new Uint8Array(100).fill(0xff)});
await req('yara: rules NaN','POST','/api/yara',{headers:{...B,'X-MalTrace-Rules-Length':'abc'},body:new Uint8Array(100)});
await req('analyze: no cape','POST','/api/analyze',{headers:B,body:new Uint8Array(10)});
await req('static: traversal','GET','/../server/server.mjs');
await req('static: encoded traversal','GET','/%2e%2e/server/server.mjs');
await req('static: fixtures dir','GET','/fixtures/pe/bin/');
await req('static: query string','GET','/?x=1');
// fetch() ignores a Host header (forbidden header name), so wrong hosts go over a raw socket.
for(const h of ['localhost:'+port,'evil.example'])results.push({name:'raw: host '+h,status:(await raw('GET / HTTP/1.1\r\nHost: '+h+'\r\nConnection: close\r\n\r\n')).split('\r\n')[0]});
await req('sec-fetch cross-site','GET','/api/settings',{headers:{'Sec-Fetch-Site':'cross-site'}});
await req('method: PUT settings','PUT','/api/settings',{headers:J,body:'{}'});
await req('method: HEAD /','HEAD','/');
await req('method: OPTIONS','OPTIONS','/api/settings');
await req('screenshots: no cape','GET','/api/analysis/00000000-0000-0000-0000-000000000000/screenshots/1');
results.push({name:'raw: no Host',status:(await raw('GET / HTTP/1.1\r\nConnection: close\r\n\r\n')).split('\r\n')[0]});
// A body shorter than Content-Length gets 408 from requestTimeout (65 s + up to 30 s check interval), so a short wait reports TIMEOUT by design.
results.push({name:'raw: content-length lie (settings)',status:(await raw('POST /api/settings HTTP/1.1\r\nHost: '+host+'\r\nOrigin: '+origin+'\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}',3000)).split('\r\n')[0]});
results.push({name:'raw: content-length lie (disasm)',status:(await raw('POST /api/disassembly HTTP/1.1\r\nHost: '+host+'\r\nOrigin: '+origin+'\r\nContent-Type: application/octet-stream\r\nX-MalTrace-Arch: x86\r\nX-MalTrace-Address: 0x1\r\nContent-Length: 100\r\nConnection: close\r\n\r\nab',25000)).split('\r\n')[0]});
results.push({name:'raw: chunked settings',status:(await raw('POST /api/settings HTTP/1.1\r\nHost: '+host+'\r\nOrigin: '+origin+'\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n')).split('\r\n')[0]});
await req('queue after','GET','/api/queue');
await req('alive after','GET','/api/settings');
for(const r of results)console.log((String(r.status).padEnd(5))+' '+r.name+(r.status>=500||r.status==='EXC'||String(r.status).includes('TIMEOUT')?'   <<< '+r.body:''));
console.log('server exited:',exited);
const s=await fetch('http://127.0.0.1:'+port+'/api/settings',{headers:{Host:host}}).then(r=>r.json());console.log('settings now:',JSON.stringify(s.values),Object.prototype.polluted);
srv.kill();
