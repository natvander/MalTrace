'use strict';

// Private to this browser profile and loopback origin. Object URLs are never stored.
const sbArchiveBudget=64*1024*1024;
const sbArchiveSessionBudget=24*1024*1024;
const sbArchives=new Map();
const sbArchiveJobs=new Map();
const sbImageBytes=new WeakMap();

function sbLocalFrame(blob,frame){
  frame.src=URL.createObjectURL(blob);
  sbImageBytes.set(frame,blob);
  return frame;
}

function sbImageDimensions(bytes,png){
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  if(png){
    if(bytes.length>=24&&view.getUint32(12)===0x49484452)return [view.getUint32(16),view.getUint32(20)];
    return [];
  }
  for(let offset=2;offset+4<bytes.length;){
    if(bytes[offset++]!==255)break;
    while(bytes[offset]===255)offset++;
    const marker=bytes[offset++];
    if(offset+2>bytes.length||marker===0xda||marker===0xd9)break;
    const length=view.getUint16(offset);
    if(length<2||offset+length>bytes.length)break;
    if(length>=8&&[0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf].includes(marker))
      return [view.getUint16(offset+5),view.getUint16(offset+3)];
    offset+=length;
  }
  return [];
}

async function sbImageBlob(blob){
  if(!(blob instanceof Blob)||!blob.size||blob.size>sbLimits.frameBytes)return null;
  const head=new Uint8Array(await blob.slice(0,24).arrayBuffer());
  const png=[137,80,78,71,13,10,26,10].every((byte,i)=>byte===head[i]);
  const jpeg=head[0]===255&&head[1]===216&&head[2]===255;
  if(!png&&!jpeg)return null;
  const [width,height]=sbImageDimensions(png?head:new Uint8Array(await blob.arrayBuffer()),png);
  if(!width||!height||width>8192||height>8192||width*height>24000000)return null;
  const raster=blob.slice(0,blob.size,png?'image/png':'image/jpeg');
  try{
    const bitmap=await createImageBitmap(raster);
    const valid=bitmap.width<=8192&&bitmap.height<=8192&&bitmap.width*bitmap.height<=24000000;
    bitmap.close();
    return valid?raster:null;
  }catch{return null}
}

function sbArchiveSource(frame){
  return frame.origin==='cape'?'Retrieved from the verified CAPE task'+(frame.task?' '+frame.task:'')+' · image bytes verified against the local copy':
    'Analyst-supplied file '+frame.fileName+' · image hash verifies the local copy only';
}

async function sbStoreFrames(r,frames){
  const size=frames.reduce((sum,frame)=>sum+frame.blob.size,0);
  if(!frames.length||frames.length>sbLimits.frames||size>sbArchiveSessionBudget)return false;
  try{
    await storeBoundedEvidence('screenshots',{report:invLocation(r),size,frames},sbArchiveBudget,40);
    return true;
  }catch{return false}
}

function sbLoadArchive(r){
  if(!r?.saved||r.demo)return Promise.resolve({frames:[],missing:0});
  if(sbArchiveJobs.has(r.uid))return sbArchiveJobs.get(r.uid);
  const work=(async()=>{
    const archive=await readStoredEvidence('screenshots',invLocation(r));
    const frames=[];
    const saved=Array.isArray(archive?.frames)?archive.frames.slice(0,sbLimits.frames):[];
    let bytes=0,retained=0;
    for(const row of saved){
      if(!Number.isSafeInteger(row?.number)||row.number<0||!sha(row.sha256)||
        !['analyst','cape'].includes(row.origin)||!['image/png','image/jpeg'].includes(row.blob?.type)||
        !(row.blob instanceof Blob)||row.blob.size>sbLimits.frameBytes)continue;
      bytes+=row.blob.size;
      if(bytes>sbArchiveSessionBudget)break;
      if(await hashBytes(await row.blob.arrayBuffer())!==row.sha256)continue;
      const timestamp=sbText(row.timestamp,60);
      const frame=sbLocalFrame(row.blob,{number:row.number,timestamp,key:sbTime(timestamp),pid:sbPid(row.pid),event:sbText(row.event,200),
        task:typeof row.task==='string'&&/^\d{1,15}$/.test(row.task)?row.task:'',
        path:sbText(row.path,250),sha256:row.sha256,origin:row.origin,fileName:sbText(row.fileName,80),illustrative:false});
      frame.provenance=sbArchiveSource(frame);
      frames.push(frame);
      retained+=row.blob.size;
    }
    const previous=sbArchives.get(r.uid);
    // Retain reused frames while existing Sandbox and report views still refer to them.
    for(const frame of frames){
      const prior=previous?.frames.find(old=>old.sha256===frame.sha256&&old.number===frame.number&&old.provenance===frame.provenance);
      if(prior){URL.revokeObjectURL(frame.src);frame.src=prior.src}
    }
    for(const old of previous?.frames||[])if(!frames.some(frame=>frame.src===old.src))URL.revokeObjectURL(old.src);
    const result={frames,bytes:retained,missing:saved.length-frames.length,note:archive?'':'No local screenshot copy was found.'};
    sbArchives.delete(r.uid);
    sbArchives.set(r.uid,result);
    let total=[...sbArchives.values()].reduce((sum,item)=>sum+item.bytes,0);
    for(const [id,old] of sbArchives){
      if(total<=sbArchiveBudget&&sbArchives.size<=40)break;
      if(id===sandboxCurrent?.uid||id===r.uid)continue;
      for(const frame of old.frames)URL.revokeObjectURL(frame.src);
      const session=sandboxSessions.get(id);
      if(session?.frames===old.frames){session.frames=[];session.framesState='none'}
      total-=old.bytes;
      sbArchives.delete(id);
    }
    return result;
  })().catch(()=>({frames:[],missing:0,note:'Screenshot storage is unavailable.'})).finally(()=>sbArchiveJobs.delete(r.uid));
  sbArchiveJobs.set(r.uid,work);
  return work;
}

async function sbPreserveCape(r,s){
  if(!r?.saved||!s?.taskKey||!s.frames.length||s.frameSave)return s?.frameSave;
  s.frameSave=(async()=>{
    const frames=[];
    let bytes=0;
    const task=s.meta.find(field=>field.label==='Task ID')?.value;
    for(const frame of s.frames){
      try{
        const response=await fetch(frame.src);
        const size=Number(response.headers.get('content-length'));
        if(!response.ok||size>sbLimits.frameBytes||bytes+size>sbArchiveSessionBudget)continue;
        const blob=await sbImageBlob(await response.blob());
        if(!blob||bytes+blob.size>sbArchiveSessionBudget)continue;
        bytes+=blob.size;
        const sha256=await hashBytes(await blob.arrayBuffer());
        frame.sha256=sha256;
        const {number,timestamp,pid,event,path}=frame;
        frames.push({number,timestamp,pid,event,path,origin:'cape',task,sha256,blob});
      }catch{}
    }
    const saved=await sbStoreFrames(r,frames);
    if(!saved||frames.length<s.frames.length)
      s.framesNote=[s.framesNote,'Some CAPE screenshots could not be kept for restart.'].filter(Boolean).join(' ');
    if(saved)persistLibrary();
  })();
  return s.frameSave;
}
