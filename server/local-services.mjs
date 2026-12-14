import {spawn, execFile} from 'node:child_process';
import {createHash, randomUUID} from 'node:crypto';
import {access, mkdir, readFile, readdir, rename, rm, stat, statfs, writeFile} from 'node:fs/promises';
import {constants} from 'node:fs';
import {cpus, freemem, totalmem, tmpdir} from 'node:os';
import {join, dirname, basename, isAbsolute, delimiter} from 'node:path';

export class AppError extends Error {
  constructor(status,message){super(message);this.status=status}
}
export const sha256=value=>createHash('sha256').update(value).digest('hex');
export const MiB=1024*1024;
export const defaults={localRam:8192,localAvailable:2048,localCores:4,localDisk:10240,
  remoteRam:4096,lowMemory:512,interval:2500,performance:false,concurrency:1,timeout:190,cacheMiB:64};
const ranges={localRam:[512,1048576],localAvailable:[128,1048576],localCores:[1,256],
  localDisk:[128,1048576],remoteRam:[512,1048576],lowMemory:[128,65536],
  interval:[1000,60000],concurrency:[1,2],timeout:[5,190],cacheMiB:[8,256]};
export const tools={
  ghidra:{name:'Ghidra',url:'https://github.com/NationalSecurityAgency/ghidra/releases'},
  java:{name:'Java JDK',url:'https://adoptium.net/temurin/releases/'},
  capa:{name:'CAPA',url:'https://github.com/mandiant/capa/releases'},
  objdump:{name:'GNU objdump',url:'https://www.gnu.org/software/binutils/'},
  yara:{name:'YARA / YARA-X',url:'https://github.com/VirusTotal/yara-x/releases'}
};
const windows=process.platform==='win32';
export const safeCmdArg=value=>!/[\"%!?^&|<>()\r\n]/.test(value);

export function recommend(hardware,settings){
  if(hardware.totalRam<settings.remoteRam*MiB||hardware.availableRam<settings.lowMemory*MiB)
    return 'remote';
  if(hardware.totalRam>=settings.localRam*MiB&&hardware.availableRam>=settings.localAvailable*MiB&&
     hardware.cores>=settings.localCores&&hardware.disk&&hardware.disk.free>=settings.localDisk*MiB)return 'local';
  return 'remote';
}
export function createHardware(directory=tmpdir(),system={cpus,freemem,totalmem,statfs}){
  let previous;
  return async settings=>{
    const cores=system.cpus(), totals=cores.reduce((sum,{times})=>{
      sum.idle+=times.idle;sum.all+=Object.values(times).reduce((a,b)=>a+b,0);return sum;
    },{idle:0,all:0});
    const delta=previous&&totals.all-previous.all;
    const cpu=delta>0?Math.max(0,Math.min(100,100*(1-(totals.idle-previous.idle)/delta))):null;
    previous=totals;
    const volume=await system.statfs(directory).catch(()=>null);
    const hardware={cores:cores.length,cpu,totalRam:system.totalmem(),availableRam:system.freemem(),
      disk:volume?{total:volume.blocks*volume.bsize,free:volume.bavail*volume.bsize}:null};
    return {...hardware,lowMemory:hardware.availableRam<settings.lowMemory*MiB,recommendation:recommend(hardware,settings)};
  };
}
export async function analysisResources(){
  const volume=await statfs(tmpdir()).catch(()=>null);
  return {availableRam:freemem(),disk:volume?{free:volume.bavail*volume.bsize}:null};
}

async function atomicJson(file,value){
  const temp=file+'.'+randomUUID()+'.tmp';
  try{await writeFile(temp,JSON.stringify(value),{flag:'wx',mode:0o600});await rename(temp,file)}
  finally{await rm(temp,{force:true}).catch(()=>{})}
}
export async function openSettings(directory){
  const file=join(directory,'settings.json');
  const saved=await readFile(file,'utf8').then(JSON.parse).catch(()=>({}));
  const values={...defaults}, paths={};
  for(const [key,[min,max]] of Object.entries(ranges)){
    const value=saved?.values?.[key];
    if(Number.isInteger(value)&&value>=min&&value<=max)values[key]=value;
  }
  if(typeof saved?.values?.performance==='boolean')values.performance=saved.values.performance;
  for(const id of Object.keys(tools))if(validToolPath(id,saved?.paths?.[id]))paths[id]=saved.paths[id];
  let writing=false;
  return {values,paths,async update(patch,pathPatch){
    for(const value of [patch,pathPatch]){
      if(value!==undefined&&(!value||typeof value!=='object'||Array.isArray(value)))
        throw new AppError(400,'Settings and tool paths must be objects.');
    }
    if(writing)throw new AppError(409,'A settings update is already in progress.');
    writing=true;
    try{
      const next={...values}, nextPaths={...paths};
      for(const [key,value] of Object.entries(patch||{})){
        const range=ranges[key];
        if(key==='performance'?typeof value!=='boolean':
          !Object.hasOwn(ranges,key)||!Number.isInteger(value)||value<range[0]||value>range[1])
          throw new AppError(400,'Invalid value for '+key+'.');
        next[key]=value;
      }
      for(const [key,value] of Object.entries(pathPatch||{})){
        if(!Object.hasOwn(tools,key)||value!==''&&!validToolPath(key,value))throw new AppError(400,'Choose an absolute executable path supported on this platform.');
        if(value==='')delete nextPaths[key];else nextPaths[key]=value;
      }
      await mkdir(directory,{recursive:true,mode:0o700});
      await atomicJson(file,{values:next,paths:nextPaths});
      Object.assign(values,next);
      for(const key of Object.keys(paths))delete paths[key];
      Object.assign(paths,nextPaths);
    }finally{writing=false}
  }};
}
function validToolPath(id,value){
  if(typeof value!=='string'||value.length>1024||!isAbsolute(value)||/[\u0000-\u001f]/.test(value))return false;
  if(id==='java'&&(basename(value).toLowerCase()!==(windows?'java.exe':'java')||basename(dirname(value)).toLowerCase()!=='bin'))return false;
  if(!windows)return true;
  return !/^[/\\]{2}/.test(value)&&(id==='ghidra'?/\.bat$/i.test(value)&&safeCmdArg(value):/\.exe$/i.test(value));
}
async function executable(file){
  try{const info=await stat(file);if(!info.isFile())return null;
    if(!windows)await access(file,constants.X_OK);return info;
  }catch{return null}
}
async function findOnPath(name,extension=windows?'.exe':''){
  for(const directory of (process.env.PATH||'').split(delimiter).slice(0,128)){
    if(!isAbsolute(directory)||windows&&/^[/\\]{2}/.test(directory))continue;
    const file=join(directory,name+extension);
    if(await executable(file))return file;
  }
  return '';
}
export function createDependencies(paths,env,javaEnv){
  const probes=new Map(), pending=new Map();
  async function path(id){
    if(paths[id])return paths[id];
    const configured={ghidra:process.env.MALTRACE_GHIDRA_HEADLESS,java:process.env.JAVA_HOME&&join(process.env.JAVA_HOME,'bin',windows?'java.exe':'java'),
      capa:process.env.MALTRACE_CAPA,objdump:process.env.MALTRACE_OBJDUMP,yara:process.env.MALTRACE_YARA};
    if(configured[id]&&validToolPath(id,configured[id]))return configured[id];
    if(id==='ghidra')return findOnPath('analyzeHeadless',windows?'.bat':'');
    if(id==='objdump'&&!windows&&await executable('/usr/bin/objdump'))return '/usr/bin/objdump';
    if(id==='yara'){for(const name of ['yr','yara64','yara']){const found=await findOnPath(name);if(found)return found}return ''}
    return findOnPath(id);
  }
  async function check(id,override,signal){
    signal?.throwIfAborted();
    const file=override??await path(id);
    if(!file)return {...tools[id],path:'',status:'Missing',version:null};
    const result={...tools[id],path:file,status:'Unavailable',version:null};
    if(!validToolPath(id,file))return result;
    const info=await executable(file);
    if(!info)return result;
    const stamp=[file,info.size,info.mtimeMs,info.ctimeMs];
    if(id==='ghidra'){
      const metadata=join(dirname(dirname(file)),'Ghidra','application.properties');
      const properties=await stat(metadata).then(s=>s.size<=262144?readFile(metadata,'utf8'):'').catch(()=>'');
      result.version=properties.match(/^application\.version\s*=\s*(.+)$/m)?.[1].trim()||null;
      const launch=join(dirname(file),'launch.properties');
      const launchConfig=await stat(launch).then(s=>s.size<=262144?readFile(launch):'').catch(()=>'');
      stamp.push(sha256(properties),sha256(launchConfig));
      result.status='Configured';
    }else{
      const key=JSON.stringify(stamp);
      const cached=probes.get(id);
      let output=cached?.key===key?cached.output:null;
      if(output===null){
        const active=pending.get(id);
        if(active&&active.key!==key)return result;
        if(!active){
          // A cancelled queue job must not interrupt a version check shared with another request.
          const promise=runTool(file,[id==='java'?'-version':'--version'],{env:id==='java'?javaEnv:env,timeout:3000,maxBuffer:16384})
            .then(out=>{
              const text=(out.stdout+'\n'+out.stderr).trim();
              probes.set(id,{key,output:text});return text;
            }).catch(()=>null).finally(()=>pending.delete(id));
          pending.set(id,{key,promise});
        }
        output=await pending.get(id).promise;
        if(output===null)return result;
      }
      const patterns={java:/^(?:openjdk|java) version\s+["']?([^\s"']+)/im,capa:/\b(?:capa\s+)?v?(\d+\.\d+(?:\.\d+)?[^\s]*)/i,objdump:/^GNU objdump.*?\b(\d+\.\d+[^\s]*)/m,yara:/^(?:yara-x(?:-cli)?\s+|yr\s+)?v?(\d+\.\d+(?:\.\d+)?)\b/im};
      result.version=output.match(patterns[id])?.[1]||null;
      result.status=result.version?'Ready':'Unrecognized version';
      if(id==='java'&&result.version&&!await executable(join(dirname(file),windows?'javac.exe':'javac')))
        result.status='Java found; full JDK not verified';
    }
    return {...result,identity:[...stamp,result.version]};
  }
  return {path,check};
}

// Kill the launcher and its descendants before releasing the analysis slot.
export function runTool(file,args,{env,cwd,signal,timeout,maxBuffer,windowsVerbatimArguments=false}){
  signal?.throwIfAborted();
  return new Promise((resolve,reject)=>{
    const child=spawn(file,args,{env,cwd,windowsHide:true,windowsVerbatimArguments,detached:!windows,stdio:['ignore','pipe','pipe']});
    const output={stdout:[],stderr:[]}, sizes={stdout:0,stderr:0};
    let failure,termination;
    function stop(error){
      if(failure)return;
      failure=error;
      if(!child.pid)return;
      if(!windows){try{process.kill(-child.pid,'SIGKILL')}catch{child.kill('SIGKILL')}}
      else termination=new Promise(done=>{
        execFile(join(env.SystemRoot||'C:\\Windows','System32','taskkill.exe'),['/pid',String(child.pid),'/t','/f'],
          {env,windowsHide:true,timeout:5000},()=>{child.kill();done()});
      });
    }
    const cancel=()=>stop(signal.reason);
    const timer=setTimeout(()=>stop(new AppError(504,'The analysis tool exceeded its time limit.')),timeout);
    signal?.addEventListener('abort',cancel,{once:true});
    for(const name of ['stdout','stderr'])child[name].on('data',chunk=>{
      sizes[name]+=chunk.length;
      if(sizes[name]>maxBuffer)stop(new AppError(502,'The analysis tool exceeded its output limit.'));
      else if(!failure)output[name].push(chunk);
    });
    child.on('error',error=>{failure??=error});
    child.on('close',async code=>{
      clearTimeout(timer);signal?.removeEventListener('abort',cancel);
      await termination;
      const result={stdout:Buffer.concat(output.stdout).toString(),stderr:Buffer.concat(output.stderr).toString()};
      if(failure||code!==0)reject(Object.assign(failure||Error('Analysis tool exited with code '+code),result));
      else resolve(result);
    });
  });
}

export function createQueue(settings,resources){
  const jobs=new Map(), maxBytes=60*MiB;
  let uploads=0, bytes=0, running=0, stopping=false, stopResolve;
  const active=job=>job.state==='Pending'||job.state==='Running';
  function reserve(size){
    if(stopping)throw new AppError(503,'MalTrace is stopping.');
    if(uploads+[...jobs.values()].filter(active).length>=6||bytes+size>maxBytes)
      throw new AppError(429,'The local analysis queue is full. Wait for a job to finish.');
    uploads++;bytes+=size;
    let reserved=true;
    return {release(){if(reserved){reserved=false;uploads--;bytes-=size}},
      submit(kind,work){
        if(stopping)throw new AppError(503,'MalTrace is stopping.');
        if(!reserved)throw Error('Upload reservation was released.');
        reserved=false;uploads--;
        const job={id:randomUUID(),kind,state:'Pending',progress:'Waiting for a slot',created:Date.now(),size,work,controller:new AbortController()};
        const result=new Promise((resolve,reject)=>{job.resolve=resolve;job.reject=reject});
        jobs.set(job.id,job);queueMicrotask(pump);
        return {id:job.id,result};
      }};
  }
  function finish(job,state,progress){
    job.state=state;job.progress=progress;job.finished=Date.now();bytes-=job.size;
    delete job.work;delete job.resolve;delete job.reject;
    while(jobs.size>60){const old=[...jobs.values()].find(entry=>!active(entry));if(!old)break;jobs.delete(old.id)}
  }
  function cancel(id){
    const job=jobs.get(id);
    if(!job||!active(job))return false;
    if(job.controller.signal.aborted)return true;
    const reason=new AppError(409,'The analysis was cancelled.');
    job.controller.abort(reason);
    if(job.state==='Pending'){job.reject(reason);finish(job,'Cancelled',reason.message);pump()}
    else job.progress='Cancelling and cleaning up';
    return true;
  }
  function pump(){
    if(stopping)return;
    for(const job of jobs.values()){
      if(running>=settings.concurrency)return;
      if(job.state!=='Pending')continue;
      running++;job.state='Running';job.progress='Checking resources';
      const {signal}=job.controller;
      const timer=setTimeout(()=>job.controller.abort(new AppError(504,'The queued analysis exceeded its time limit.')),settings.timeout*1000);
      let watching=false;
      const watch=setInterval(async()=>{
        if(watching||signal.aborted)return;
        watching=true;
        try{
          const current=await resources();
          if(current.availableRam<128*MiB||current.disk&&current.disk.free<128*MiB)
            job.controller.abort(new AppError(503,'System resources became too low to continue this analysis.'));
        }catch{}finally{watching=false}
      },5000);
      Promise.resolve().then(async()=>{
        const resource=await resources();
        signal.throwIfAborted();
        if(resource.availableRam<settings.lowMemory*MiB)throw new AppError(503,'Not enough available RAM to start local analysis.');
        if(resource.disk&&resource.disk.free<Math.max(256*MiB,job.size*3))throw new AppError(507,'Not enough free space on the temporary volume.');
        const value=await job.work(signal,phase=>{if(!signal.aborted)job.progress=phase});
        signal.throwIfAborted();
        job.resolve(value);finish(job,'Completed',job.progress==='Cache hit'?'Cache hit':'Complete');
      }).catch(error=>{
        const reason=signal.aborted?signal.reason:error;
        job.reject(reason);finish(job,reason.status===409&&signal.aborted?'Cancelled':'Failed',reason.status?reason.message:'Analysis failed.');
      }).finally(()=>{
        clearTimeout(timer);clearInterval(watch);running--;
        if(stopping&&running===0)stopResolve?.();
        pump();
      });
    }
  }
  function shutdown(){
    stopping=true;
    for(const job of jobs.values())if(active(job))cancel(job.id);
    return running?new Promise(resolve=>{stopResolve=resolve}):Promise.resolve();
  }
  return {reserve,cancel,pump,shutdown,busy:()=>uploads>0||[...jobs.values()].some(active),
    list:()=>[...jobs.values()].reverse().map(({id,kind,state,progress,created,finished})=>({id,kind,state,progress,created,finished}))};
}

const reportSchema=1;
export function createCache(directory,settings){
  const root=join(directory,'cache'), entries=new Map();
  const history=[];let hits=0, generation=0;
  let operations=Promise.resolve();
  const serial=work=>{const next=operations.then(work);operations=next.catch(()=>{});return next};
  const ready=serial(async()=>{
    const saved=await readFile(join(root,'history.json'),'utf8').then(JSON.parse).catch(()=>null);
    if(Array.isArray(saved?.history)){
      history.push(...saved.history.slice(0,50).filter(row=>row&&typeof row.kind==='string'&&Number.isFinite(row.time)&&typeof row.hit==='boolean'));
      hits=Number.isSafeInteger(saved.hits)&&saved.hits>=0?saved.hits:0;
    }
    const files=await readdir(root).catch(()=>[]);
    for(const file of files.filter(name=>/^[a-f0-9]{64}\.json$/.test(name)).slice(0,2048)){
      const key=file.slice(0,64), info=await stat(join(root,file)).catch(()=>null);
      if(info?.isFile())entries.set(key,{size:info.size,time:info.mtimeMs});
    }
  });
  const bytes=()=>[...entries.values()].reduce((sum,entry)=>sum+entry.size,0);
  async function remove(key){await rm(join(root,key+'.json'),{force:true});entries.delete(key)}
  async function prune(){
    for(const [key] of [...entries].sort(([,a],[,b])=>a.time-b.time)){
      if(entries.size<=256&&bytes()<=settings.cacheMiB*MiB)break;
      await remove(key);
    }
  }
  async function record(kind,hit){
    if(hit)hits++;
    history.unshift({kind,hit,time:Date.now()});history.length=Math.min(history.length,50);
    await atomicJson(join(root,'history.json'),{hits,history});
  }
  return {
    async use(kind,input,options,identity,signal,progress,work){
      const key=sha256(JSON.stringify([reportSchema,kind,sha256(input),options,identity]));
      const revision=generation;
      const found=await serial(async()=>{
        if(entries.size>256||bytes()>settings.cacheMiB*MiB)await prune();
        if(!entries.has(key))return;
        const file=join(root,key+'.json');
        const entry=await stat(file).then(info=>info.isFile()&&info.size<=16*MiB?readFile(file,'utf8').then(JSON.parse):null).catch(()=>null);
        if(entry?.schema!==reportSchema||entry.key!==key||typeof entry.payload!=='string'||sha256(entry.payload)!==entry.digest){
          await remove(key).catch(()=>{});return;
        }
        try{return JSON.parse(entry.payload)}catch{await remove(key).catch(()=>{})}
      }).catch(()=>undefined);
      signal.throwIfAborted();
      if(found!==undefined){
        progress('Cache hit');
        await serial(async()=>{if(revision===generation)await record(kind,true)}).catch(()=>{});
        return found;
      }
      const result=await work();
      signal.throwIfAborted();
      await serial(async()=>{
        if(revision!==generation||signal.aborted)return;
        await mkdir(root,{recursive:true,mode:0o700});
        const payload=JSON.stringify(result);
        if(!result.partial&&!result.analysisIncomplete&&Buffer.byteLength(payload)<=8*MiB){
          const file=join(root,key+'.json');
          await atomicJson(file,{key,schema:reportSchema,digest:sha256(payload),payload});
          entries.set(key,{size:(await stat(file)).size,time:Date.now()});
          await prune();
        }
        await record(kind,false);
      }).catch(()=>{});
      return result;
    },
    async summary(){await ready;return serial(async()=>{
      await prune().catch(()=>{});
      return {entries:entries.size,bytes:bytes(),hits,history:[...history]};
    })},
    clear(){generation++;return serial(async()=>{
      for(const key of entries.keys())await remove(key);
      await rm(join(root,'history.json'),{force:true});history.length=0;hits=0;
    })}
  };
}
