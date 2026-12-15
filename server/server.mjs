import {readScreenshots,screenshotArchiveLimit} from './sandbox-artifacts.mjs';
import {parseFunctionIndex} from '../web/auto-match.mjs';
import {openRemote} from './remote-reports.mjs';
import {checkYaraRules,scanYara,yaraFlavor,yaraRulesLimit} from './yara.mjs';
import {AppError, openSettings, createHardware, analysisResources, createDependencies, createQueue, createCache, runTool, safeCmdArg, tools, sha256} from './local-services.mjs';
import { createServer } from 'node:http';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { isIPv4 } from 'node:net';
import { mkdtemp, writeFile, readFile, stat, rm } from 'node:fs/promises';
import { delimiter, dirname, join } from 'node:path';
import { homedir, tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

// Layout: browser files in web/, server modules in server/, Ghidra scripts and fixtures at the project root.
const appRoot=new URL('../',import.meta.url),webRoot=new URL('../web/',import.meta.url);
const autoFiles=new Map(['/auto-match.mjs','/auto-compare.mjs','/sandbox-ui.mjs','/compare-workspace.js','/settings-ui.mjs',
   '/remote-ui.mjs','/report-schema.js','/compare-engine.js','/compare-explain.js','/benchmark-lab.js','/benchmark-dataset.js','/evidence-graph.js','/replay.js','/intel-workspace.js','/demo-fixtures.js','/demo-center.js','/sandbox-workspace.js','/compare-evidence.js','/static-workbench.js','/threat-intel.js','/code-index-library.js','/code-highlight.js','/attack-library.js','/investigations.js'].map(path=>[path,readFileSync(new URL('.'+path,webRoot))]));
const demoImages=new Map([1,2].map(i=>{
 const path='/demo/sandbox-frame-'+i+'.png';
 return [path,readFileSync(new URL('.'+path,webRoot))];
}));
autoFiles.set('/investigation-navigation.js',readFileSync(new URL('./investigation-navigation.js',webRoot)));
autoFiles.set('/dynamic-analysis.js',readFileSync(new URL('./dynamic-analysis.js',webRoot)));
autoFiles.set('/file-picker.js',readFileSync(new URL('./file-picker.js',webRoot)));
autoFiles.set('/investigation-summary.js',readFileSync(new URL('./investigation-summary.js',webRoot)));
autoFiles.set('/investigation-report.js',readFileSync(new URL('./investigation-report.js',webRoot)));
autoFiles.set('/yara-evidence.js',readFileSync(new URL('./yara-evidence.js',webRoot)));
autoFiles.set('/sandbox-persistence.js',readFileSync(new URL('./sandbox-persistence.js',webRoot)));
for(const name of ['virtual-table.js','benchmark-dataset-drift.js','evidence-inspector.js','library-quality.js'])autoFiles.set('/'+name,readFileSync(new URL('./'+name,webRoot)));
// Demo & Validation Suite 2.0: benign fixture assets read once at startup (exact names only, bounded size).
const demoAssets=new Map(),demoTypes={png:'image/png',json:'application/json; charset=utf-8',exe:'application/octet-stream'};
for(const [dir,pattern] of [['fixtures/screens',/^[a-z0-9-]+\.png$/],['fixtures/recordings',/^[a-z0-9-]+\.(png|json)$/],['fixtures/pe/bin',/^fixture-[a-z0-9-]+\.exe$/]]){
  let names=[];try{names=readdirSync(new URL('./'+dir+'/',appRoot))}catch{}
  for(const name of names.filter(n=>pattern.test(n)).slice(0,40)){
    const url=new URL('./'+dir+'/'+name,appRoot);if(statSync(url).size>4*1024*1024)continue;
    demoAssets.set('/'+dir+'/'+name,{type:demoTypes[name.split('.').pop()],data:readFileSync(url)});
  }
}
const htmlTemplate=readFileSync(new URL('./index.html',webRoot));
// Inline scripts are allowed by SHA-256 instead of 'unsafe-inline', so injected inline script cannot run. The hashes are
// computed at startup from the text the browser will hash: the HTML parser turns CRLF and CR into LF first, so a CRLF
// checkout still matches. application/json data blocks are not executed and need no hash.
const inlineScriptHashes=text=>[...text.matchAll(/<script(?![^>]*\bsrc=)(?![^>]*type="application\/json")[^>]*>([\s\S]*?)<\/script>/g)]
  .map(m=>"'sha256-"+createHash('sha256').update(m[1].replace(/\r\n?/g,'\n'),'utf8').digest('base64')+"'");
const pageHtml=(()=>{
 const text=htmlTemplate.toString('utf8'),hashes=inlineScriptHashes(text),out=text.replace("script-src 'self' 'unsafe-inline'","script-src 'self' "+hashes.join(' '));
 if(!hashes.length||out===text)throw Error("web/index.html must declare script-src 'self' 'unsafe-inline' in its CSP and contain the inline application script.");
 return out;
})();
const encyclopediaUI=readFileSync(new URL('./encyclopedia.js',webRoot));
const attackReports=readFileSync(new URL('./attack-reports.js',webRoot));
const attackCatalog=readFileSync(new URL('./attack-catalog.js',webRoot));
const compareInsights=readFileSync(new URL('./compare-insights.js',webRoot));
const compareUI=readFileSync(new URL('./compare-ui.js',webRoot));
const port=Number(process.env.MALTRACE_PORT || 8765);
const host='127.0.0.1', origin='http://'+host+':'+port;
const token=process.env.MALTRACE_CAPE_TOKEN;
const raw=process.env.MALTRACE_CAPE_URL;
const liveOptIn=process.env.MALTRACE_CAPE_LIVE==='1';
const embedOptIn=process.env.MALTRACE_CAPE_EMBED==='1';
const maxFile=20*1024*1024;
const maxReport=24*1024*1024;
const ttl=60*60*1000;
const sessions=new Map();
let capeBusy=false;
// Filter inherited credentials and runtime overrides; this is not OS isolation.
// Analyzers still run with the server user's filesystem and network access.
function analyzerEnv(needsJava=false){
 const keys=['PATH','TMPDIR','TMP','TEMP'];
 if(process.platform==='win32')keys.push('SystemRoot','WINDIR','COMSPEC','PATHEXT');
 if(needsJava){
   keys.push('JAVA_HOME','HOME');
   if(process.platform==='win32')keys.push('USERPROFILE','APPDATA','LOCALAPPDATA');
 }
 const env=Object.create(null);
 for(const key of keys)if(process.env[key]!==undefined)env[key]=process.env[key];
 return env;
}
const objdumpEnv=analyzerEnv(),ghidraEnv=analyzerEnv(true);
const stateDirectory=process.env.MALTRACE_DATA_DIR||join(homedir(),'.maltrace-v39');
const settings=await openSettings(stateDirectory);
const remote=await openRemote(stateDirectory,readBounded,{allowLoopback:process.env.MALTRACE_REMOTE_LOOPBACK==='1'});
const dependencies=createDependencies(settings.paths,objdumpEnv,ghidraEnv);
const getHardware=createHardware();
const queue=createQueue(settings.values,analysisResources);
const cache=createCache(stateDirectory,settings.values);
const toolApproval=randomUUID();
const scriptIdentity=sha256(Buffer.concat(['MalTraceDecompile.java','MalTraceIndex.java'].map(name=>readFileSync(new URL('./ghidra/'+name,appRoot)))));
const decodeSize=768;
async function removeWorkspace(dir){
  try{await rm(dir,{recursive:true,force:true,maxRetries:4,retryDelay:150})}
  catch{console.error('MalTrace could not remove a temporary analysis workspace.')}
}
async function decodeBytes(tool,bytes,arch,address,signal){
 const dir=await mkdtemp(join(tmpdir(),'maltrace-decode-'));
 try{
   const input=join(dir,'window.bin');
   await writeFile(input,bytes,{mode:0o600,flag:'wx'});
   const args=['-D','-z','-b','binary','-m',arch==='x64'?'i386:x86-64':'i386','-M','intel','--insn-width=16',
     '--adjust-vma='+address,input];
    const {stdout}=await runTool(tool,args,{env:objdumpEnv,cwd:dir,timeout:4000,maxBuffer:256*1024,signal});
   const lines=[];
   for(const line of stdout.split(/\r?\n/)){
     const m=line.match(/^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}(?:[ \t]+|$))+)(.*?)\s*$/i);
     if(m)lines.push({address:'0x'+m[1].toUpperCase(),bytes:m[2].trim().replace(/\s+/g,' '),text:m[3].trim()});
   }
   return lines;
  }finally{await removeWorkspace(dir)}
}
let cape;
if(raw||token){
  try{
    cape=new URL(raw);
    const [a,b]=cape.hostname.split('.').map(Number);
     if((cape.protocol!=='https:'&&!(cape.protocol==='http:'&&a===127))||!isIPv4(cape.hostname)||
       !(a===127||a===10||(a===172&&b>=16&&b<=31)||(a===192&&b===168))||
       cape.username||cape.password||cape.search||cape.hash||cape.pathname!=='/apiv2/'||
       !token||!/^[-_a-zA-Z0-9]{20,128}$/.test(token))throw Error();
   }catch{console.error('Set MALTRACE_CAPE_URL to an HTTPS URL on a private IPv4 address with the exact /apiv2/ path (HTTP is allowed only on 127.0.0.0/8 loopback). Set MALTRACE_CAPE_TOKEN to the lab token (20-128 letters, digits, hyphens or underscores).');process.exit(1)}
}
// Do not allow an iframe with both scripting and same-origin privileges to share the MalTrace origin.
const liveEnabled=Boolean(cape&&liveOptIn&&cape.origin!==origin);
const embedEnabled=liveEnabled&&embedOptIn;
const html=Buffer.from(embedEnabled?pageHtml.replace("frame-src 'none'","frame-src "+cape.origin):pageHtml);
let galleryCache=null;
const scriptSource=fileURLToPath(new URL('./ghidra/MalTraceDecompile.java',appRoot));
const analysisSeconds=120;
const ghidraProcessSeconds=185;
function invokeGhidra(tool,args,dir,signal){
 const env={...ghidraEnv,GHIDRA_HEADLESS_MAXMEM:'2G'};
 if(settings.paths.java){
   env.JAVA_HOME=dirname(dirname(settings.paths.java));
   env.PATH=[dirname(settings.paths.java),env.PATH].filter(Boolean).join(delimiter);
 }
 const options={env,cwd:dir,timeout:ghidraProcessSeconds*1000,maxBuffer:4*1024*1024,signal};
 if(process.platform!=='win32')return runTool(tool,args,options);
 const argv=[tool,...args];
 if(!argv.every(safeCmdArg))throw new AppError(503,'On Windows, use a Ghidra and temporary-folder path without CMD special characters.');
 const line='"'+argv.map(x=>'"'+x+'"').join(' ')+'"';
 return runTool(join(ghidraEnv.SystemRoot||'C:\\Windows','System32','cmd.exe'),['/d','/s','/c',line],
    {...options,windowsVerbatimArguments:true});
}
async function decompileFile(tool,bytes,rva,includeCodeLines,signal){
 const dir=await mkdtemp(join(tmpdir(),'maltrace-ghidra-'));
 try{
   const binary=join(dir,'sample.exe'), output=join(dir,'function.txt');
    await writeFile(binary,bytes,{mode:0o600,flag:'wx'});
    await writeFile(join(dir,'MalTraceDecompile.java'),await readFile(scriptSource),{mode:0o600,flag:'wx'});
   const args=[dir,'maltrace','-import',binary,'-scriptPath',dir,'-postScript','MalTraceDecompile.java',
     rva,output,...(includeCodeLines?['code-lines']:[]),'-analysisTimeoutPerFile',String(analysisSeconds),'-max-cpu','2','-deleteProject'];
    try{await invokeGhidra(tool,args,dir,signal)}catch(err){
     if(err instanceof AppError)throw err;
     const diagnostic=String(err.stderr||'')+'\n'+String(err.stdout||'');
     if(/Unable to prompt user for JDK path|java.*not (found|installed)|JDK.*(?:not found|could not be found|is not supported)|UnsupportedClassVersionError/i.test(diagnostic))
       throw new AppError(503,'Ghidra could not find or use a compatible full JDK. Set JAVA_HOME or configure Ghidra’s JDK, then restart MalTrace.');
     if(err.code==='ENOENT'||err.code==='EACCES')
       throw new AppError(503,'MalTrace could not start the Ghidra launcher. Check the configured path and permissions.');
     throw new AppError(502,'Ghidra exited before returning a result. Try importing the file in Ghidra directly to see the launcher or analysis error.');
   }
   const length=await stat(output).then(x=>x.size).catch(()=>0);
   if(!length||length>420000)throw new AppError(502,'Ghidra did not return a readable function result.');
   const [status,name,address,assembly,pseudocode,lineMap]=(await readFile(output,'utf8')).split(/\r?\n/);
   if(status==='INVALID_ADDRESS')throw new AppError(422,'The RVA is outside executable memory in the Ghidra program. Try the entry point or another known function address.');
   if(status==='ANALYSIS_TIMEOUT')throw new AppError(504,'Ghidra auto-analysis reached '+analysisSeconds+' seconds before it could return this function. Try opening the file in Ghidra directly.');
   if(status==='NO_FUNCTION')throw new AppError(422,'Ghidra found no function at that RVA. Try the entry point or another known function address.');
   if(status==='UNAVAILABLE')throw new AppError(422,'Ghidra identified a function but could not decompile it.');
   if(!['OK','PARTIAL'].includes(status)||!/^[0-9a-f]{1,16}$/i.test(address||'')||
      ![name,assembly,pseudocode].every(x=>typeof x==='string'&&/^[A-Za-z0-9+/]*={0,2}$/.test(x))||!pseudocode)
     throw new AppError(502,'Ghidra returned an unsupported function result.');
   const decode=x=>Buffer.from(x,'base64').toString('utf8');
   const result={name:decode(name),address:'0x'+address,assembly:decode(assembly),pseudocode:decode(pseudocode),analysisIncomplete:status==='PARTIAL'};
   if(includeCodeLines){
     const map=typeof lineMap==='string'&&/^[A-Za-z0-9+/]*={0,2}$/.test(lineMap)?decode(lineMap):'';
     result.codeLines=map.split('\n').slice(0,256).flatMap(row=>{
       const m=row.match(/^(\d{1,7})\|([0-9a-f,]*)\|([a-z0-9+/]*={0,2})$/i);
       if(!m)return [];
       const addresses=m[2].split(',').filter(a=>/^[0-9a-f]{1,16}$/i.test(a)).slice(0,16).map(a=>'0x'+a);
       return [{line:Number(m[1]),text:decode(m[3]).slice(0,1200),addresses}];
     });
     result.codeLinesTruncated=map.includes('TRUNCATED');
   }
   return result;
  }finally{await removeWorkspace(dir)}
}
async function indexFile(tool,bytes,signal){
 const pe=bytes.readUInt32LE(60),machine=bytes.readUInt16LE(pe+4),magic=bytes.readUInt16LE(pe+24);
 const arch=machine===34404&&magic===0x20b?'x64':machine===332&&magic===0x10b?'x86':'';
 if(!arch)throw new AppError(415,'Automatic Compare supports x86 and x64 PE files.');
 const dir=await mkdtemp(join(tmpdir(),'maltrace-index-'));
 try{
   const input=join(dir,'sample.exe'), output=join(dir,'index.txt'),script='MalTraceIndex.java';
   await writeFile(input,bytes,{mode:0o600,flag:'wx'});
   await writeFile(join(dir,script),readFileSync(new URL('./ghidra/'+script,appRoot)),{mode:0o600,flag:'wx'});
    try{await invokeGhidra(tool,[dir,'maltrace','-import',input,'-scriptPath',dir,'-postScript',script,output,
      '-analysisTimeoutPerFile',String(analysisSeconds),'-max-cpu','2','-deleteProject'],dir,signal)}
   catch(err){
     if(err instanceof AppError)throw err;
     throw new AppError(502,'Ghidra could not index this file. Verify the launcher and JDK, then try a known benign PE file.');
   }
   const size=await stat(output).then(x=>x.size).catch(()=>0);
   if(size<2||size>8*1024*1024)throw new AppError(502,'Ghidra did not return a readable function index.');
   try{return {...parseFunctionIndex(await readFile(output,'utf8')),machine:arch,sha256:createHash('sha256').update(bytes).digest('hex')}}
   catch{throw new AppError(502,'Ghidra returned an unsupported function index.')}
  }finally{await removeWorkspace(dir)}
}
function reply(res,status,data){
   if(res.destroyed)return;
   const json=Buffer.from(JSON.stringify(data));
  res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Content-Length':json.length});res.end(json);
}
async function readBounded(stream,limit,status,msg){
  let length=0;const chunks=[];
  for await(const chunk of stream.iterator?stream.iterator({destroyOnReturn:false}):stream){
    length+=chunk.length||chunk.byteLength;
    if(length>limit)throw new AppError(status,msg);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks,length);
}
async function requestCape(path,body,limit){
   const reportRead=path.startsWith('tasks/get/report/');
   const unavailable=body?502:503;
   let response;
  try{response=await fetch(new URL(path,cape),{method:body?'POST':'GET',body,redirect:'error',
    headers:{Authorization:'Token '+token},signal:AbortSignal.timeout(body?45000:20000)});}
   catch{throw new AppError(unavailable,'MalTrace could not reach CAPE. Check your lab connection.')}
   if(!response.ok){
     await response.body?.cancel().catch(()=>{});
     const status=response.status;
     const retry=!body&&(status===408||status===429||status>=500||(reportRead&&(status===404||status===409)));
     throw new AppError(retry?503:body&&status===404?404:502,'CAPE returned HTTP '+status+'.');
   }
   let bytes,data;
   try{bytes=await readBounded(response.body,limit,502,'The CAPE response exceeded the size limit.');}
   catch(err){
     if(err instanceof AppError)throw err;
     throw new AppError(unavailable,'The CAPE response was interrupted. Check your lab connection.');
   }
   try{data=JSON.parse(bytes.toString('utf8'));}
   catch{throw new AppError(502,'The CAPE response could not be read as JSON.');}
   if(reportRead&&data?.error===true)throw new AppError(503,'CAPE could not return the report yet.');
   if(!data||typeof data!=='object'||data.error===true)throw new AppError(502,'CAPE did not accept the job or could not return its result.');
   return data;
}
async function readAnalysis(job){
   if(job.capeTerminal!=='reported'){
     const out=await requestCape('tasks/view/'+job.id+'/',undefined,256*1024);
     const status=out.data?.task?.status??out.data?.status??out.task?.status??out.status;
     if(['failed_analysis','failed_processing','failed_reporting','failed','banned'].includes(status)){
       job.capeTerminal='failed';return {state:'failed'};
     }
     if(status!=='reported'){
       if(!['pending','running','completed','processing','distributed','recovered','pending_processing'].includes(status))
         throw new AppError(502,'The CAPE status format is unsupported. Check the lab API version.');
       const consoleUrl=status==='running'&&job.interactive&&liveEnabled?
         new URL('/submit/remote_session/'+job.id+'/',cape).href:null;
       return {state:'working',status,consoleUrl,embed:!!consoleUrl&&embedEnabled};
     }
     job.capeTerminal='reported';
   }
   // Keep the CAPE terminal state, not the full report. Replays fetch and verify it again.
   const report=await requestCape('tasks/get/report/'+job.id+'/',undefined,maxReport);
   const hash=report.target?.file?.sha256;
   if(typeof hash!=='string'||hash.toLowerCase()!==job.sha256){
     job.reportVerified=false;
     throw new AppError(502,'The report SHA-256 does not match the submitted sample.');
   }
   job.reportVerified=true;
   return {state:'done',report};
}
async function loadCapeGallery(id){
  let response;
  try{response=await fetch(new URL('tasks/get/screenshot/'+id+'/',cape),{redirect:'error',
    headers:{Authorization:'Token '+token},signal:AbortSignal.timeout(18000)});}
  catch{throw new AppError(502,'MalTrace could not retrieve the CAPE screenshots.')}
  const type=(response.headers.get('content-type')||'').split(';')[0].trim().toLowerCase();
  const max=type==='application/zip'||type==='application/octet-stream'?screenshotArchiveLimit:64*1024;
  if(!response.ok||Number(response.headers.get('content-length'))>max){
    await response.body?.cancel().catch(()=>{});
    if(!response.ok)throw new AppError(502,'CAPE screenshot endpoint returned HTTP '+response.status+'.');
    throw new AppError(502,'The CAPE screenshot archive exceeded the download limit.');
  }
  const data=await readBounded(response.body,max,502,'The CAPE screenshot archive exceeded the download limit.');
  if(type==='application/json'){
    let result;
    try{result=JSON.parse(data.toString('utf8'))}catch{}
    if(typeof result?.error_value==='string'&&/^No screenshots created for task \d+$/i.test(result.error_value))
      return {frames:[],limited:false};
    throw new AppError(502,'CAPE did not provide screenshots. Check the screenshot API and task permissions.');
  }
  if(type!=='application/zip'&&type!=='application/octet-stream')
    throw new AppError(502,'CAPE returned an unexpected screenshot format.');
  try{
    const gallery=readScreenshots(data);
    if(gallery.rejected)throw Error();
    return gallery;
  }catch{throw new AppError(502,'CAPE returned an unreadable screenshot archive.')}
}
async function getGallery(key,job){
   if(galleryCache?.key===key)return galleryCache.promise;
   if(capeBusy)throw new AppError(409,'Wait for the current CAPE request to finish.');
   capeBusy=true;
   const current={key};
   galleryCache=current;
   current.promise=loadCapeGallery(job.id).catch(err=>{
     galleryCache=null;
     throw err;
   }).finally(()=>{capeBusy=false});
  return current.promise;
}
function validPE(buf){
  if(buf.length<88||buf.readUInt16LE(0)!==0x5a4d)return false;
  const p=buf.readUInt32LE(60);
  return p>=64&&p+24<=buf.length&&buf.readUInt32LE(p)===0x00004550;
}
async function localAnalysis(req,res,length,kind,options,check,work){
  if(updatingPaths)throw new AppError(409,'Wait for the tool settings update to finish.');
  const slot=queue.reserve(length);
  try{
    const limit=kind==='Assembly'?decodeSize:kind==='YARA'?maxFile+yaraRulesLimit:maxFile;
    const signal=AbortSignal.timeout(20000);
    const destroy=()=>req.destroy();
    signal.addEventListener('abort',destroy,{once:true});
    let bytes;
    try{bytes=await readBounded(req,limit,413,'The analysis input exceeds its size limit.')}
    finally{signal.removeEventListener('abort',destroy)}
    if(bytes.length!==length)throw new AppError(400,'The analysis input is incomplete.');
    check?.(bytes);
    if(res.destroyed)return;
    const job=slot.submit(kind,async(signal,progress)=>{
      progress('Checking tool and cache');
      const id=kind==='Assembly'?'objdump':kind==='YARA'?'yara':'ghidra';
      const tool=await dependencies.check(id,undefined,signal);
      if(!tool.identity||(id==='objdump'||id==='yara')&&tool.status!=='Ready')
        throw new AppError(503,tool.name+' is not configured. See Settings or Setup Guide.');
      const java=id==='ghidra'?await dependencies.check('java',undefined,signal):null;
      signal.throwIfAborted();
      const run=()=>{progress('Running '+tool.name);return work(tool.path,bytes,signal)};
      if(!tool.version||java&&!java.version)return run();
      return cache.use(kind,bytes,options,[tool.identity,java?.identity,scriptIdentity,analysisSeconds,settings.values.timeout],signal,progress,run);
    });
    const disconnect=()=>queue.cancel(job.id);
    res.once('close',disconnect);
    try{const result=await job.result;if(!res.destroyed)reply(res,200,result)}
    finally{res.removeListener('close',disconnect)}
  }finally{slot.release()}
}
let checkingDependencies=false,updatingPaths=false;
async function settingsJson(req){
  if(req.headers.origin!==origin||req.headers['content-type']!=='application/json')throw new AppError(403,'Change settings from the local dashboard.');
  const length=Number(req.headers['content-length']);
  if(!Number.isSafeInteger(length)||length<2||length>8192)throw new AppError(413,'Invalid settings request size.');
  try{
    const bytes=await readBounded(req,8192,413,'The settings request exceeds its size limit.');
    const json=JSON.parse(bytes.toString());
    if(!json||typeof json!=='object'||Array.isArray(json))throw Error();
    return json;
  }catch(err){if(err instanceof AppError)throw err;throw new AppError(400,'Invalid settings request.')}
}
const server=createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Cache-Control','no-store');
  res.setHeader('Cross-Origin-Resource-Policy','same-origin');
  // V60: anti-framing and referrer controls at the HTTP level. The page's CSP is a <meta> tag, which cannot carry
  // frame-ancestors; Sec-Fetch-Site already blocks cross-site frames in current browsers, this covers the rest.
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Content-Security-Policy',"frame-ancestors 'none'");
  res.setHeader('Referrer-Policy','no-referrer');
  try{
    if(req.headers.host!==host+':'+port||(req.headers['sec-fetch-site']&&
      !['same-origin','none'].includes(req.headers['sec-fetch-site'])))throw new AppError(403,'Open the dashboard from the local MalTrace address.');
    if(req.method==='GET'&&demoImages.has(req.url)){
      const data=demoImages.get(req.url);res.writeHead(200,{'Content-Type':'image/png','Content-Length':data.length});return res.end(data);
    }
    if(req.method==='GET'&&demoAssets.has(req.url)){
      const {type,data}=demoAssets.get(req.url);res.writeHead(200,{'Content-Type':type,'Content-Length':data.length});return res.end(data);
    }
    if(req.method==='GET'&&autoFiles.has(req.url)){
      const data=autoFiles.get(req.url);res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':data.length});return res.end(data);
    }
    if(req.method==='GET'&&req.url==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Content-Length':html.length});return res.end(html)}
    if(req.method==='GET'&&req.url==='/encyclopedia.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':encyclopediaUI.length});return res.end(encyclopediaUI)}
    if(req.method==='GET'&&req.url==='/attack-reports.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':attackReports.length});return res.end(attackReports)}
    if(req.method==='GET'&&req.url==='/attack-catalog.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':attackCatalog.length});return res.end(attackCatalog)}
    if(req.method==='GET'&&req.url==='/compare-insights.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':compareInsights.length});return res.end(compareInsights)}
    if(req.method==='GET'&&req.url==='/compare-ui.js'){res.writeHead(200,{'Content-Type':'text/javascript; charset=utf-8','Content-Length':compareUI.length});return res.end(compareUI)}
    if(req.method==='GET'&&req.url==='/api/settings')return reply(res,200,{values:settings.values,paths:settings.paths,tools});
    if(req.method==='GET'&&req.url==='/api/remote')return reply(res,200,{profiles:remote.list()});
    if(req.method==='POST'&&['/api/remote/profile','/api/remote/remove'].includes(req.url)){
      const settings=await settingsJson(req);
      if(settings.approval!==toolApproval)throw new AppError(403,'Enter the configuration code printed in the MalTrace terminal.');
      const id=await remote.edit(settings,req.url.endsWith('/remove'));
      return reply(res,200,{id,profiles:remote.list()});
    }
    if(req.method==='POST'&&['/api/remote/test','/api/remote/import'].includes(req.url)){
      const {id,task}=await settingsJson(req);
      const controller=new AbortController();
      const disconnect=()=>controller.abort();
      res.once('close',disconnect);
      try{return reply(res,200,await remote.use(id,req.url.endsWith('/test')?'test':'import',task,controller.signal))}
      finally{res.removeListener('close',disconnect)}
    }
    if(req.method==='GET'&&req.url==='/api/hardware')return reply(res,200,await getHardware(settings.values));
    if(req.method==='GET'&&req.url==='/api/queue')return reply(res,200,{jobs:queue.list()});
    if(req.method==='GET'&&req.url==='/api/cache')return reply(res,200,await cache.summary());
    if(req.method==='POST'&&req.url==='/api/settings'){
      const {values,paths,approval}=await settingsJson(req);
      if(paths&&approval!==toolApproval)throw new AppError(403,'Enter the tool configuration code from the MalTrace terminal.');
      if(paths&&(checkingDependencies||queue.busy()))throw new AppError(409,'Wait for analysis and dependency checks to finish before changing tool paths.');
      if(updatingPaths)throw new AppError(409,'A tool settings update is already in progress.');
      updatingPaths=Boolean(paths);
      try{await settings.update(values,paths)}finally{updatingPaths=false}
      queue.pump();
      return reply(res,200,{values:settings.values,paths:settings.paths});
    }
    if(req.method==='POST'&&req.url==='/api/dependencies'){
      await settingsJson(req);
      if(checkingDependencies||updatingPaths)throw new AppError(409,'Dependency settings are already being checked or updated.');
      checkingDependencies=true;
      try{
        const result={};
        for(const id of Object.keys(tools)){
          const {identity,...status}=await dependencies.check(id);
          result[id]=status;
        }
        return reply(res,200,{tools:result});
      }finally{checkingDependencies=false}
    }
    if(req.method==='POST'&&req.url==='/api/queue/cancel'){
      const {id}=await settingsJson(req);
      if(!queue.cancel(id))throw new AppError(409,'This analysis is no longer pending or running.');
      return reply(res,200,{cancelled:true});
    }
    if(req.method==='POST'&&req.url==='/api/cache/clear'){
      const {confirm}=await settingsJson(req);
      if(confirm!==true)throw new AppError(400,'Confirm before clearing cached reports.');
      await cache.clear();
      return reply(res,200,await cache.summary());
    }
    if(req.method==='GET'&&req.url==='/api/config')return reply(res,200,{enabled:!!cape,live:liveEnabled,embed:embedEnabled});
    if(req.method==='GET'&&req.url==='/api/disassembly/config')return reply(res,200,{enabled:(await dependencies.check('objdump')).status==='Ready',maxBytes:decodeSize});
    if(req.method==='POST'&&req.url==='/api/disassembly'){
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/octet-stream')
        throw new AppError(403,'Open the Assembly view from the MalTrace dashboard.');
      const length=Number(req.headers['content-length']),arch=req.headers['x-maltrace-arch'],address=req.headers['x-maltrace-address'];
      if(!Number.isSafeInteger(length)||length<1||length>decodeSize)
        throw new AppError(413,'The assembly byte window must be between 1 and 768 bytes.');
      if(!['x86','x64'].includes(arch)||typeof address!=='string'||!/^0x[0-9a-f]{1,16}$/i.test(address)||
         BigInt(address)+BigInt(length)-1n>(arch==='x86'?0xffffffffn:0xffffffffffffffffn))
        throw new AppError(400,'Invalid processor type or address for disassembly.');
      return await localAnalysis(req,res,length,'Assembly',{arch,address},null,async(tool,bytes,signal)=>{
        try{return {instructions:await decodeBytes(tool,bytes,arch,address,signal)}}
        catch(err){if(err instanceof AppError)throw err;throw new AppError(422,'GNU objdump could not decode this byte window.')}
      });
    }
    if(req.method==='GET'&&req.url==='/api/decompile/config')return reply(res,200,{configured:(await dependencies.check('ghidra')).status==='Configured'});
    if(req.method==='POST'&&req.url==='/api/decompile'){
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/octet-stream')
        throw new AppError(403,'Submit the file from the local Decompile panel.');
      const length=Number(req.headers['content-length']),rva=req.headers['x-maltrace-rva'];
      if(!Number.isSafeInteger(length)||length<88||length>maxFile)
        throw new AppError(413,'Choose a Windows executable up to 20 MiB.');
      if(typeof rva!=='string'||!/^[0-9a-f]{1,8}$/i.test(rva))throw new AppError(400,'Enter a valid function RVA.');
      const codeLines=req.headers['x-maltrace-code-lines']==='1';
      return await localAnalysis(req,res,length,'Decompile',{rva,codeLines},bytes=>{
        if(!validPE(bytes))throw new AppError(415,'The file is incomplete or not a recognized Windows executable.');
      },(tool,bytes,signal)=>decompileFile(tool,bytes,rva,codeLines,signal));
    }
    if(req.method==='POST'&&req.url==='/api/yara'){
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/octet-stream')
        throw new AppError(403,'Run YARA from the local Static Workbench.');
      const length=Number(req.headers['content-length']),rulesLength=Number(req.headers['x-maltrace-rules-length']);
      if(!Number.isSafeInteger(rulesLength)||rulesLength<1||rulesLength>yaraRulesLimit)throw new AppError(413,'Choose a YARA rule file up to 1 MiB.');
      if(!Number.isSafeInteger(length)||length<=rulesLength||length-rulesLength>maxFile)throw new AppError(413,'Choose a file up to 20 MiB to scan.');
      let rulesText;
      return await localAnalysis(req,res,length,'YARA',{rulesLength},bytes=>{rulesText=checkYaraRules(bytes.subarray(0,rulesLength))},
        async(file,bytes,signal)=>{
          const tool=await dependencies.check('yara',undefined,signal);
          const out=await scanYara(file,rulesText,bytes.subarray(rulesLength),{env:objdumpEnv,signal,timeout:60000});
          return {tool:{name:tool.name,flavor:yaraFlavor(file),version:tool.version},scannedAt:new Date().toISOString(),...out};
        });
    }
    if(req.method==='POST'&&req.url==='/api/code-index'){
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/octet-stream')
        throw new AppError(403,'Select a file from the local Automatic Compare panel.');
      const length=Number(req.headers['content-length']);
      if(!Number.isSafeInteger(length)||length<90||length>maxFile)throw new AppError(413,'Choose a Windows executable up to 20 MiB.');
      return await localAnalysis(req,res,length,'Code index',{},bytes=>{
        if(!validPE(bytes)||bytes.readUInt32LE(60)+26>bytes.length)
          throw new AppError(415,'The file is incomplete or not a recognized Windows executable.');
      },indexFile);
    }
    // Only the CAPE routes report a missing CAPE configuration; anything else is an unknown route (404).
    if(!cape)throw req.url==='/api/analyze'||req.url?.startsWith('/api/analysis/')?new AppError(503,'CAPE is not configured. Demo mode and report import are available.'):new AppError(404,'Not found.');
    for(const [key,job] of sessions)if(Date.now()-job.created>ttl)sessions.delete(key);
    if(req.method==='POST'&&req.url==='/api/analyze'){
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/octet-stream')throw new AppError(403,'Submit the file from the MalTrace dashboard.');
       if(capeBusy||[...sessions.values()].some(j=>!j.capeTerminal))throw new AppError(409,'Wait for the current analysis to finish.');
      if(sessions.size>=12)throw new AppError(429,'The session job limit has been reached. Restart MalTrace after the current work is complete.');
      const interactive=req.headers['x-maltrace-interactive']==='1';
      if(interactive&&!liveEnabled)throw new AppError(409,'Interactive CAPE sessions are not configured.');
      const size=Number(req.headers['content-length']);
      if(!Number.isSafeInteger(size)||size<=0||size>maxFile)throw new AppError(413,'Choose one EXE file up to 20 MiB.');
       capeBusy=true;
      try{
        const bytes=await readBounded(req,maxFile,413,'The file exceeds 20 MiB.');
        if(!validPE(bytes))throw new AppError(415,'This file does not have a recognized Windows executable header.');
        const sha256=createHash('sha256').update(bytes).digest('hex');
        const form=new FormData();form.append('file',new Blob([bytes]),'sample.exe');
        if(interactive)form.append('options','interactive=1,nohuman=yes');
        const out=await requestCape('tasks/create/file/',form,128*1024);
        const ids=out.data?.task_ids??out.task_ids??[out.task_id];
        if(!Array.isArray(ids)||ids.length!==1||!Number.isSafeInteger(ids[0])||ids[0]<=0)throw new AppError(502,'CAPE did not return exactly one analysis ID.');
        const key=randomUUID();
         sessions.set(key,{id:ids[0],sha256,interactive,created:Date.now(),capeTerminal:null,reportVerified:false,next:0});
        return reply(res,202,{key,sha256});
       }finally{capeBusy=false}
    }
    const screenshots=req.url?.match(/^\/api\/analysis\/([a-f0-9-]{36})\/screenshots(?:\/(\d{1,2}))?$/);
    if(req.method==='GET'&&screenshots){
      const [,key,frame]=screenshots,job=sessions.get(key);
      if(!job)throw new AppError(404,'The analysis was not found or the session expired.');
      if(!job.reportVerified)throw new AppError(409,'Screenshots are available after the report is verified.');
      const gallery=await getGallery(key,job);
      if(frame===undefined)return reply(res,200,{frames:gallery.frames.map(x=>({number:x.number})),limited:gallery.limited});
      const shot=gallery.frames[Number(frame)];
      if(!shot)throw new AppError(404,'Screenshot unavailable.');
      res.writeHead(200,{'Content-Type':shot.mime,'Content-Length':shot.bytes.length});return res.end(shot.bytes);
    }
    const m=req.url?.match(/^\/api\/analysis\/([a-f0-9-]{36})$/);
    if(req.method==='GET'&&m){
      const job=sessions.get(m[1]);
      if(!job)throw new AppError(404,'The analysis was not found or the session expired.');
       if(job.capeTerminal==='failed')return reply(res,200,{state:'failed'});
       const now=Date.now();
       if(capeBusy||now<job.next){
         res.setHeader('Retry-After',String(Math.max(1,Math.ceil((job.next-now)/1000))));
         throw new AppError(429,'Wait before checking the status again.');
       }
       capeBusy=true;
       job.next=now+6000;
       try{return reply(res,200,await readAnalysis(job));}
       finally{capeBusy=false}
    }
    throw new AppError(404,'Not found.');
  }catch(err){
    if(!res.headersSent&&!res.destroyed)reply(res,err.status||500,{error:err.status?err.message:'An internal server error occurred.'});
  }
});
server.requestTimeout=65000;
server.listen(port,host,()=>{
  console.log('MalTrace: '+origin+(cape?' (CAPE settings present)':' (demo and import mode)'));
  console.log('Tool configuration code (Settings): '+toolApproval);
});
let stopping=false;
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,async()=>{
  if(stopping)return;
  stopping=true;
  server.close();
  server.closeAllConnections();
  await queue.shutdown();
  process.exit(0);
});
