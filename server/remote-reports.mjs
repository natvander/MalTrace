import {randomUUID} from 'node:crypto';
import {mkdir, readFile, rename, rm, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {AppError} from './local-services.mjs';

const maxProfiles=12;
export function remoteUrl(value,allowLoopback=false){
  if(typeof value!=='string'||!/^https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\/apiv2\/?$/.test(value))
    throw new AppError(400,'Enter a private IPv4 CAPE API URL ending in /apiv2/.');
  let url;
  try{url=new URL(value)}catch{throw new AppError(400,'The server URL is invalid.')}
  if(url.hostname!==value.match(/^https?:\/\/([^:/]+)/)[1])throw new AppError(400,'Enter the IPv4 address in standard dotted decimal notation.');
  const [a,b]=url.hostname.split('.').map(Number);
  const privateNetwork=a===10||a===172&&b>=16&&b<=31||a===192&&b===168;
  if(!(url.protocol==='https:'&&privateNetwork||allowLoopback&&a===127))
    throw new AppError(400,'Remote connections require HTTPS on a private IPv4 address.');
  url.pathname='/apiv2/';
  return url.href;
}
function nameOf(value){
  if(typeof value!=='string'||!value.trim()||value.length>100||/[\u0000-\u001f]/.test(value))
    throw new AppError(400,'Enter a server name up to 100 characters.');
  return value.trim();
}
const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value);
const taskNumber=value=>Number.isSafeInteger(value)&&value>0;
const isObject=value=>value&&typeof value==='object'&&!Array.isArray(value);

export async function openRemote(directory,readBounded,{allowLoopback=false}={}){
  const filename=join(directory,'remote-connections.json');
  const saved=await readFile(filename,'utf8').then(JSON.parse).catch(()=>[]);
  const profiles=new Map(), credentials=new Map(), states=new Map(), active=new Set();
  let editing=false;
  if(Array.isArray(saved))for(const row of saved.slice(0,maxProfiles)){
    try{if(uuid(row.id))profiles.set(row.id,{id:row.id,name:nameOf(row.name),url:remoteUrl(row.url,allowLoopback)})}catch{}
  }
  function requireProfile(id){
    const profile=profiles.get(id);
    if(!profile)throw new AppError(404,'Remote connection not found.');
    return profile;
  }
  async function persist(rows){
    await mkdir(directory,{recursive:true,mode:0o700});
    const temporary=filename+'.'+randomUUID()+'.tmp';
    try{await writeFile(temporary,JSON.stringify([...rows.values()]),{flag:'wx',mode:0o600});await rename(temporary,filename)}
    finally{await rm(temporary,{force:true}).catch(()=>{})}
  }
  async function edit(input,remove=false){
    if(editing||active.size)throw new AppError(409,'Wait for the remote connection operation to finish.');
    editing=true;
    try{
      const next=new Map(profiles), previous=input.id?requireProfile(input.id):null;
      if(remove){
        if(!previous)throw new AppError(400,'Choose a connection to remove.');
        next.delete(previous.id);
        await persist(next);
        profiles.delete(previous.id);credentials.delete(previous.id);states.delete(previous.id);
        return;
      }
      if(!previous&&profiles.size>=maxProfiles)throw new AppError(409,'Remove an existing profile before adding another.');
      const profile={id:previous?.id||randomUUID(),name:nameOf(input.name),url:remoteUrl(input.url,allowLoopback)};
      if(input.token!==undefined&&(typeof input.token!=='string'||input.token&&!/^[-_a-zA-Z0-9]{20,128}$/.test(input.token)))
        throw new AppError(400,'Use a CAPE API token of 20–128 letters, digits, hyphens, or underscores.');
      if([input.token,...credentials.values()].some(token=>token&&profile.name.includes(token)))
        throw new AppError(400,'Keep the API token out of the server name.');
      next.set(profile.id,profile);
      await persist(next);
      profiles.set(profile.id,profile);
      if(input.clearToken===true)credentials.delete(profile.id);
      else if(input.token)credentials.set(profile.id,input.token);
      else if(previous?.url!==profile.url)credentials.delete(profile.id);
      states.delete(profile.id);
      return profile.id;
    }finally{editing=false}
  }
  async function upstream(profile,path,token,limit,signal){
    if(profile.url.startsWith('https:')&&process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0')
      throw new AppError(502,'Remote connections require TLS certificate verification.');
    let response;
    try{
      response=await fetch(new URL(path,profile.url),{method:'GET',redirect:'error',
        headers:{Authorization:'Token '+token,Accept:'application/json'},
        signal:AbortSignal.any([signal,AbortSignal.timeout(12000)])});
    }catch{throw new AppError(502,'The remote server could not be reached. Check its URL, certificate, and network.')}
    if(!response.ok){
      await response.body?.cancel().catch(()=>{});
      if([401,403].includes(response.status))throw new AppError(502,'The remote server refused the credential or report access.');
      if(response.status===404)throw new AppError(404,'The remote task or API endpoint was not found.');
      throw new AppError(502,'The remote server returned HTTP '+response.status+'.');
    }
    let bytes;
    try{bytes=await readBounded(response.body,limit,502,'The remote response exceeded its size limit.')}
    catch(error){throw error.status?error:new AppError(502,'The remote connection was interrupted.')}
    if(bytes.includes(token))throw new AppError(502,'The remote response contained a credential and was rejected.');
    try{
      const data=JSON.parse(bytes.toString('utf8'));
      if(!isObject(data)||data.error===true||JSON.stringify(data).includes(token))throw Error();
      return data;
    }catch{throw new AppError(502,'The remote server did not return an accepted JSON response.')}
  }
  async function use(id,operation,task,signal){
    const profile=requireProfile(id), token=credentials.get(id);
    if(!token)throw new AppError(409,'Enter a token for this connection in Settings.');
    if(operation==='import'&&!taskNumber(task))throw new AppError(400,'Enter a positive numeric task ID.');
    if(editing||active.has(id)||active.size>=2)throw new AppError(409,'Wait for the current remote request to finish.');
    active.add(id);
    const status=(state,message)=>states.set(id,{state,message,checkedAt:new Date().toISOString()});
    try{
      if(operation==='test'){
        const out=await upstream(profile,'tasks/list/?limit=1',token,256*1024,signal);
        if(!Array.isArray(out.data??out.tasks))throw new AppError(502,'The server did not return a CAPE task list.');
        status('Connected','Read-only connection test succeeded.');
        return {status:'Connected'};
      }
      const out=await upstream(profile,'tasks/view/'+task+'/',token,256*1024,signal);
      const record=out.data?.task??out.task??out.data??out;
      if(record.status!=='reported')throw new AppError(409,'The remote task does not have a completed report yet.');
      const report=await upstream(profile,'tasks/get/report/'+task+'/',token,24*1024*1024,signal);
      const hash=report.target?.file?.sha256;
      if(typeof hash!=='string'||!/^[a-f0-9]{64}$/i.test(hash)||
         !(isObject(report.behavior)||Array.isArray(report.signatures))||
         (report.info?.id!==undefined&&Number(report.info.id)!==task))
        throw new AppError(422,'The remote report is invalid or belongs to a different task.');
      status('Connected','Completed report retrieved.');
      return {report,source:{name:profile.name,url:profile.url,task,retrievedAt:new Date().toISOString()}};
    }catch(error){
      if(!signal.aborted)status(error.status===409?'Connected':'Error',error.message);
      throw error;
    }finally{active.delete(id)}
  }
  return {edit,use,list:()=>[...profiles.values()].map(profile=>({...profile,hasCredential:credentials.has(profile.id),
    ...(states.get(profile.id)||{state:credentials.has(profile.id)?'Not tested':'Credential required'})}))};
}
