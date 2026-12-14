'use strict';
// V45 reusable code indexes. Function indexes made by the local /api/code-index endpoint (Ghidra) are kept
// in this browser's IndexedDB, keyed by the executable's SHA-256. Static Workbench, Automatic Code Compare and
// Compare reuse them without running Ghidra again. Nothing is sent anywhere, and no index is ever synthesized:
// a missing index is shown as unavailable, never as "no similarity".

const codeIndexLimits={count:40,bytes:16*1024*1024};
function codeIndexDb(){
 return new Promise((resolve,reject)=>{
   if(typeof indexedDB==='undefined')return reject(Error('IndexedDB is unavailable.'));
   const open=indexedDB.open('maltrace-code-index',1);
   open.onupgradeneeded=()=>open.result.createObjectStore('indexes',{keyPath:'sha256'});
   open.onsuccess=()=>resolve(open.result);open.onerror=()=>reject(open.error);
 });
}
const ciDone=tx=>new Promise((resolve,reject)=>{tx.oncomplete=()=>resolve();tx.onerror=tx.onabort=()=>reject(tx.error)});
const ciValue=req=>new Promise((resolve,reject)=>{req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error)});
// Same bounds as parseFunctionIndex in auto-match.mjs; a stored record that breaks them is ignored.
function codeIndexClean(raw){
 const text=(v,max)=>typeof v==='string'&&v.length>0&&v.length<=max&&!/[\u0000-\u001f]/.test(v);
 const hex=(v,n)=>typeof v==='string'&&new RegExp('^[0-9a-f]{1,'+n+'}$','i').test(v);
 if(!raw||typeof raw!=='object'||!/^[a-f0-9]{64}$/.test(raw.sha256)||!['x86','x64'].includes(raw.machine)||!text(raw.name,160)||
   typeof raw.indexedAt!=='string'||Number.isNaN(Date.parse(raw.indexedAt))||!Array.isArray(raw.functions)||raw.functions.length>72)return null;
 const seen=new Set(),functions=[];
 for(const f of raw.functions){
   if(!f||!hex(f.rva,8)||seen.has(f.rva.toLowerCase())||!text(f.name,180)||typeof f.runtime!=='boolean'||typeof f.truncated!=='boolean'||
     !Array.isArray(f.instructions)||f.instructions.length>96)return null;
   seen.add(f.rva.toLowerCase());
   const instructions=[];
   for(const i of f.instructions){if(!i||!hex(i.address,16)||!text(i.text,240))return null;instructions.push({address:i.address,text:i.text})}
   functions.push({rva:f.rva,name:f.name,runtime:f.runtime,truncated:f.truncated,instructions});
 }
 return {sha256:raw.sha256,name:raw.name,machine:raw.machine,partial:raw.partial===true,functions,indexedAt:raw.indexedAt};
}
async function codeIndexSave(data,name){
 const rec=codeIndexClean({...data,name:String(name||'').slice(0,160)||'executable',indexedAt:new Date().toISOString()});
 if(!rec)return false;
 const size=JSON.stringify(rec).length,db=await codeIndexDb();
 try{
   const all=(await ciValue(db.transaction('indexes').objectStore('indexes').getAll())).filter(x=>x?.sha256!==rec.sha256);
   const tx=db.transaction('indexes','readwrite'),store=tx.objectStore('indexes');
   let total=all.reduce((n,x)=>n+JSON.stringify(x).length,0),count=all.length;
   for(const old of all.sort((a,b)=>String(a.indexedAt).localeCompare(String(b.indexedAt)))){
     if(count<codeIndexLimits.count&&total+size<=codeIndexLimits.bytes)break;
     store.delete(old.sha256);total-=JSON.stringify(old).length;count--;
   }
   store.put(rec);await ciDone(tx);
 }finally{db.close()}
 document.dispatchEvent(new CustomEvent('maltrace:code-index'));
 return true;
}
async function codeIndexGet(sha256){
 if(!/^[a-f0-9]{64}$/.test(String(sha256||'')))return null;
 const db=await codeIndexDb();
 try{return codeIndexClean(await ciValue(db.transaction('indexes').objectStore('indexes').get(sha256)))}finally{db.close()}
}
async function codeIndexList(){
 const db=await codeIndexDb();
 try{
   const raw=await ciValue(db.transaction('indexes').objectStore('indexes').getAll());
   const items=raw.map(codeIndexClean).filter(Boolean).sort((a,b)=>b.indexedAt.localeCompare(a.indexedAt));
   return {items,invalid:raw.length-items.length};
 }finally{db.close()}
}
async function codeIndexDelete(sha256){
 const db=await codeIndexDb();
 try{const tx=db.transaction('indexes','readwrite');tx.objectStore('indexes').delete(sha256);await ciDone(tx)}finally{db.close()}
 document.dispatchEvent(new CustomEvent('maltrace:code-index'));
}
async function codeIndexHash(bytes){
 return [...new Uint8Array(await crypto.subtle.digest('SHA-256',bytes))].map(b=>b.toString(16).padStart(2,'0')).join('');
}
const codeIndexDate=iso=>new Date(iso).toISOString().slice(0,16).replace('T',' ')+' UTC';
const codeIndexPercent=x=>x===null?'Not comparable':x===1?'100%':x>=.995?'>99%':x>0&&x<.005?'<1%':Math.round(x*100)+'%';
let codeIndexMatcher=null;
function codeIndexRank(sample,ref){return (codeIndexMatcher??=import('/auto-match.mjs')).then(m=>m.rankFunctions(sample,[ref])[0])}

// Compare panel. Code similarity is a separate measure: it is never added to the behavior similarity score.
// V53: nested inside the Compare "Code evidence" section; matched function pairs open in the shared code viewer.
function codeComparePanel(query,ref,nested=false){
 const box=document.createElement(nested?'div':'section');box.className=nested?'code-similarity':'compare-block';box.setAttribute('aria-label','Code similarity');
 const h=document.createElement(nested?'h4':'h3');h.textContent='Code similarity (separate measure)';box.append(h);
 const say=(text,cls='muted')=>{const p=document.createElement('p');p.className=cls;p.textContent=text;box.append(p);return p};
 const label=r=>r.demo?r.name:typeof reportLabel==='function'?reportLabel(r):r.name;
 const status=say('Checking saved code indexes…');
 (async()=>{
   const [a,b]=await Promise.all([query,ref].map(r=>r.sha256?codeIndexGet(r.sha256).catch(()=>null):null));
   status.remove();
   const missing=[[query,a],[ref,b]].filter(([,x])=>!x).map(([r])=>label(r)+(r.sha256?'':' (no sample hash)'));
   if(missing.length){
     say('Code index unavailable for '+missing.join(' and ')+'. Index the executable in Static Workbench or Automatic Code Compare; the index is matched by SHA-256.');
     say('An unavailable index is not evidence that the code differs.');
     return;
   }
   const row=await codeIndexRank(a,b);
   say((row.score===null?'Not comparable':codeIndexPercent(row.score)+' code similarity')+' · '+(row.reason||row.pairs.length+' matched function pairs · '+
     row.coverage.sample+' and '+row.coverage.reference+' eligible functions'),'code-similarity-score');
   if(a.partial||b.partial)say('At least one index is partial (analysis or the 72-function export limit was reached).');
   if(row.unnamedPairs)say(row.unnamedPairs+' of '+row.pairs.length+' matched pairs are between unnamed functions (Ghidra default FUN_ names, typical of stripped builds). Runtime and startup code cannot be recognized without names, so these pairs may be compiler runtime rather than shared program code.','muted unnamed-pairs');
   if(row.coverage.excluded)say(row.coverage.excluded+' recognized runtime or thunk functions were excluded across both indexes.');
   if(row.pairs.length){
     // Each matched pair opens its indexed assembly in the same viewer used for report excerpts.
     const ul=document.createElement('ul');ul.className='code-pairs';const view=document.createElement('div');view.className='code-pair-view';
     const show=(p,btn)=>{for(const b of ul.querySelectorAll('button'))b.setAttribute('aria-pressed',String(b===btn));
       view.replaceChildren(typeof codeHlIndexPairViewer==='function'?codeHlIndexPairViewer(a,b,p,label(query),label(ref)):document.createTextNode(''))};
     row.pairs.slice(0,5).forEach((p,i)=>{const li=document.createElement('li'),btn=document.createElement('button');btn.type='button';btn.className='button subtle code-pair';
       btn.textContent=p.a.name+' (RVA 0x'+p.a.rva+') ↔ '+p.b.name+' (RVA 0x'+p.b.rva+') · '+codeIndexPercent(p.score);btn.onclick=()=>show(p,btn);li.append(btn);ul.append(li);if(!i)queueMicrotask(()=>show(p,btn))});
     box.append(ul,view);
   }else say('No function pairs reached the matching threshold. That is not evidence that the code differs.');
   say('Indexed '+codeIndexDate(a.indexedAt)+' and '+codeIndexDate(b.indexedAt)+'. This measures indexed assembly text only. It is not part of the similarity score above and does not identify a malware family.');
 })().catch(err=>{status.remove();say('Code similarity unavailable: '+err.message)});
 return box;
}
