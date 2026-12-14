'use strict';
// V40 static workbench additions: hashes, entropy, exports, function navigation, CAPA capability
// findings and evidence bookmarks. All parsing happens in the browser except function indexing,
// which uses the existing local /api/code-index endpoint (Ghidra, queued, never executes the file).

let workbenchSha=null, workbenchFunctions=null, workbenchBusy=false, workbenchName='';
const bookmarkKey='maltrace.bookmarks.v1';

function md5Hex(bytes){
 const s=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
 const K=Array.from({length:64},(_,i)=>Math.floor(Math.abs(Math.sin(i+1))*2**32)>>>0);
 const n=bytes.length, padded=new Uint8Array(((n+8>>6)+1)*64);padded.set(bytes);padded[n]=0x80;
 const dv=new DataView(padded.buffer);dv.setUint32(padded.length-8,(n*8)>>>0,true);dv.setUint32(padded.length-4,Math.floor(n/2**29)>>>0,true);
 let a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
 for(let off=0;off<padded.length;off+=64){
   let a=a0,b=b0,c=c0,d=d0;
   for(let i=0;i<64;i++){
     let f,g;
     if(i<16){f=(b&c)|(~b&d);g=i}else if(i<32){f=(d&b)|(~d&c);g=(5*i+1)%16}else if(i<48){f=b^c^d;g=(3*i+5)%16}else{f=c^(b|~d);g=7*i%16}
     const tmp=d;d=c;c=b;const x=(a+f+K[i]+dv.getUint32(off+g*4,true))>>>0;b=(b+((x<<s[i])|(x>>>(32-s[i]))))>>>0;a=tmp;
   }
   a0=(a0+a)>>>0;b0=(b0+b)>>>0;c0=(c0+c)>>>0;d0=(d0+d)>>>0;
 }
 return [a0,b0,c0,d0].map(v=>[0,8,16,24].map(sh=>((v>>>sh)&255).toString(16).padStart(2,'0')).join('')).join('');
}
async function digestHex(name,bytes){return [...new Uint8Array(await crypto.subtle.digest(name,bytes))].map(v=>v.toString(16).padStart(2,'0')).join('')}
function shannon(bytes){
 if(!bytes.length)return 0;
 const counts=new Uint32Array(256);for(const b of bytes)counts[b]++;
 let h=0;for(const c of counts)if(c){const p=c/bytes.length;h-=p*Math.log2(p)}
 return h;
}

function enrichLayout(pane,pe,bytes,name){
 workbenchSha=null;workbenchFunctions=null;workbenchName=name;
 $('functions-list').replaceChildren();$('functions-filter').value='';
 $('functions-status').textContent=[332,34404].includes(pe.machine)?'Ready to index with local Ghidra when configured.':'Function indexing supports x86 and x64 executables only.';
 $('functions-index').disabled=![332,34404].includes(pe.machine)||workbenchBusy;
 $('capa-list').replaceChildren();$('capa-status').textContent='';
 const hashes=el('section','workbench-block');hashes.setAttribute('aria-label','File hashes');
 hashes.append(el('h3','','File hashes'));
 const dl=el('dl','hash-list');hashes.append(dl,el('p','muted','Calculated locally from the opened bytes. Use them to look up published reports manually; MalTrace does not submit files.'));
 pane.prepend(hashes);
 (async()=>{
   const [sha256,sha1]=await Promise.all([digestHex('SHA-256',bytes),digestHex('SHA-1',bytes)]);
   if(bytes!==inspectBytes)return;
   workbenchSha=sha256;
   for(const [k,v] of [['SHA-256',sha256],['SHA-1',sha1],['MD5',md5Hex(bytes)]])dl.append(el('dt','',k),el('dd','mono',v));
   $('bookmark-add').disabled=false;renderBookmarks();
   // V54: file reputation belongs to the file overview (hash lookup links only; nothing is submitted).
   if(typeof intelReputation==='function')hashes.append(intelReputation(sha256));
   // V45: reuse a saved function index for the same SHA-256 instead of running Ghidra again.
   if([332,34404].includes(pe.machine)&&typeof codeIndexGet==='function')codeIndexGet(sha256).then(saved=>{
     if(!saved||bytes!==inspectBytes||workbenchFunctions)return;
     workbenchFunctions={partial:saved.partial,functions:saved.functions};renderFunctions();
     $('functions-status').textContent+=' Saved index from '+codeIndexDate(saved.indexedAt)+'. Select Index functions to refresh it.';
   }).catch(()=>{});
 })().catch(()=>dl.append(el('dd','muted','Hashes unavailable in this browser.')));
 // Entropy
 const ent=el('section','workbench-block');ent.setAttribute('aria-label','Entropy');
 ent.append(el('h3','','Entropy'));
 const rows=[['Whole file',bytes.length,shannon(bytes)]];
 for(const sct of pe.sections)if(sct.valid&&sct.rawSize)rows.push([sct.name||'(unnamed)',sct.rawSize,shannon(bytes.subarray(sct.offset,sct.offset+sct.rawSize))]);
 ent.append(workTable(['Region','Bytes','Entropy (bits/byte)','Reading'],rows.map(([n,size,h])=>[n,size.toLocaleString('en-US'),h.toFixed(3),
   h>=7.2?'High: typical of compressed or encrypted data':h<=1?'Low: mostly repeated bytes':'Typical'])));
 ent.append(el('p','muted','High entropy is common in packed, compressed or encrypted content, and also in ordinary resources. It is not proof of packing.'));
 pane.append(ent);
 // Exports
 const ex=el('section','workbench-block');ex.setAttribute('aria-label','Exports');
 ex.append(el('h3','','Exports'),el('p','muted',pe.exports.note));
 if(pe.exports.names.length){
   if(pe.exports.name)ex.append(el('p','mono',pe.exports.name+' · '+pe.exports.count+' exported functions'));
   ex.append(workTable(['Name','Ordinal','RVA'],pe.exports.names.map(x=>[x.name,String(x.ordinal),x.forwarded?'Forwarded to '+x.forwarded:x.rva===null?'Unreadable':hex(x.rva)])));
 }
 pane.append(ex);
 // V50: local YARA scan with the analyst's own rule file.
 if(typeof yaraWorkbenchBlock==='function')pane.append(yaraWorkbenchBlock(bytes));
}

// ---------- Function navigation ----------
function renderFunctions(){
 const list=$('functions-list');list.replaceChildren();
 if(!workbenchFunctions)return;
 const term=$('functions-filter').value.trim().toLowerCase();
 const rows=workbenchFunctions.functions.filter(f=>!term||f.name.toLowerCase().includes(term)||f.rva.toLowerCase().includes(term));
 const t=el('table'),head=el('tr');['Function','RVA','Instructions','Open'].forEach(h=>head.append(el('th','',h)));t.append(head);
 for(const f of rows.slice(0,500)){
   const tr=el('tr'),open=el('td');
   const asm=el('button','button subtle','Assembly');asm.type='button';
   asm.onclick=()=>{$('asm-rva').value='0x'+f.rva.toUpperCase().padStart(8,'0');$('asm-data-preview').checked=false;clearAssembly();workView('assembly')};
   const dec=el('button','button subtle','Decompile');dec.type='button';
   dec.onclick=()=>{setDecompileRva('0x'+f.rva.toUpperCase().padStart(8,'0'));workView('decompile')};
   open.append(asm,dec);
   tr.append(el('td','',f.name+(f.runtime?' · runtime routine':'')),el('td','mono','0x'+f.rva.toUpperCase()),
     el('td','',f.instructions.length+(f.truncated?'+ (truncated)':'')),open);t.append(tr);
 }
 list.append(t);
 $('functions-status').textContent=rows.length+' of '+workbenchFunctions.functions.length+' functions'+(workbenchFunctions.partial?' · partial index':'')+'.';
}
$('functions-filter').oninput=renderFunctions;
$('functions-index').onclick=async()=>{
 if(!inspectBytes||!loadedPE||workbenchBusy)return;
 const bytes=inspectBytes;workbenchBusy=true;$('functions-index').disabled=true;
 $('functions-status').textContent='Indexing with local Ghidra. This can take a few minutes…';
 try{
   const data=await api('/api/code-index',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:new Blob([bytes])},queueRequestTimeout);
   if(bytes!==inspectBytes)return;
   workbenchFunctions={partial:Boolean(data.partial),functions:Array.isArray(data.functions)?data.functions.filter(f=>typeof f?.rva==='string'&&typeof f?.name==='string'):[]};
   renderFunctions();
   if(typeof codeIndexSave==='function'){
     const saved=await codeIndexSave(data,workbenchName).catch(()=>false);
     if(bytes===inspectBytes)$('functions-status').textContent+=saved?' Saved in this browser for reuse.':' This index could not be saved in this browser.';
   }
 }catch(err){if(bytes===inspectBytes)$('functions-status').textContent='Function index unavailable. '+err.message}
 finally{workbenchBusy=false;$('functions-index').disabled=!loadedPE||![332,34404].includes(loadedPE.machine)}
};

// ---------- CAPA capability findings ----------
$('capa-open').onclick=()=>$('capa-file').click();
$('capa-file').onchange=async e=>{
 const file=e.target.files[0];e.target.value='';if(!file)return;
 const out=$('capa-list');out.replaceChildren();
 try{
   if(file.size>32*1024*1024)throw Error('The CAPA result is larger than 32 MiB.');
   const raw=JSON.parse(await file.text());
   if(!obj(raw?.meta)||!obj(raw?.rules))throw Error('This is not a CAPA JSON result (meta and rules are required).');
   const capaSha=sha(raw.meta.sample?.sha256);
   const match=workbenchSha&&capaSha?capaSha===workbenchSha:null;
   $('capa-status').textContent=(match===true?'The CAPA sample SHA-256 matches the open file.':match===false?'Warning: the CAPA sample SHA-256 does not match the open file.':'The CAPA result could not be matched to an open file.')+
     ' Capabilities are reported by CAPA; MalTrace did not re-run its rules.';
   const rules=Object.entries(raw.rules).filter(([,r])=>obj(r)&&obj(r.meta)).slice(0,400);
   if(!rules.length){out.append(el('p','muted','CAPA reported no matched capabilities.'));return}
   for(const [name,rule] of rules){
     const d=el('details','evidence-category');
     const attack=(Array.isArray(rule.meta.attack)?rule.meta.attack:[]).map(a=>short(a?.id,20)).filter(Boolean);
     d.append(el('summary','',short(name,200)+(attack.length?' · '+attack.join(', '):'')));
     if(rule.meta.namespace)d.append(el('p','muted','Namespace: '+short(rule.meta.namespace,200)));
     const addrs=(Array.isArray(rule.matches)?rule.matches:obj(rule.matches)?Object.keys(rule.matches):[]).slice(0,24).map(m=>{
       const v=Array.isArray(m)?m[0]?.value??m[0]:obj(m)?m.value:m;
       return Number.isSafeInteger(Number(v))?Number(v):null;
     }).filter(v=>v!==null);
     if(addrs.length){
       const p=el('p','','Reported addresses: ');
       addrs.forEach((va,i)=>{
         const rva=loadedPE&&va>=loadedPE.base?va-Number(loadedPE.base):va;
         const b=el('button','evidence-jump mono',hex(va));b.type='button';
         b.onclick=()=>{$('asm-rva').value=hex(rva);$('asm-data-preview').checked=false;clearAssembly();workView('assembly')};
         if(i)p.append(' ');p.append(b);
       });
       d.append(p);
     }else d.append(el('p','muted','File-level match; no address reported.'));
     out.append(d);
   }
 }catch(err){$('capa-status').textContent=err instanceof SyntaxError?'The file is not valid JSON.':err.message}
};

// ---------- Evidence bookmarks ----------
function loadBookmarks(){try{const all=JSON.parse(localStorage.getItem(bookmarkKey)||'{}');return obj(all)?all:{}}catch{return {}}}
function renderBookmarks(){
 const list=$('bookmark-list');list.replaceChildren();
 if(!workbenchSha){$('bookmark-status').textContent='Open a file to use bookmarks.';return}
 const marks=Array.isArray(loadBookmarks()[workbenchSha])?loadBookmarks()[workbenchSha]:[];
 $('bookmark-status').textContent=marks.length?marks.length+' bookmarks for this file.':'No bookmarks for this file yet.';
 marks.forEach((m,i)=>{
   const li=el('li'),go=el('button','evidence-jump',m.view+' · '+m.location);go.type='button';
   go.onclick=()=>{
     if(m.view==='assembly'){$('asm-rva').value=m.location;$('asm-data-preview').checked=false;clearAssembly()}
     if(m.view==='decompile')setDecompileRva(m.location);
     if(m.view==='hex')goHex(parseInt(m.location,16)||0,true);
     workView(m.view==='hex'||m.view==='assembly'||m.view==='decompile'?m.view:'layout');
   };
   const del=el('button','button subtle','Remove');del.type='button';
   del.onclick=()=>{const all=loadBookmarks();all[workbenchSha]=(all[workbenchSha]||[]).filter((_,j)=>j!==i);
     try{localStorage.setItem(bookmarkKey,JSON.stringify(all))}catch{};renderBookmarks()};
   li.append(go,el('span','muted',' '+(m.note||'')+' '),del);list.append(li);
 });
}
$('bookmark-add').onclick=()=>{
 if(!workbenchSha)return;
 const view=['assembly','decompile','hex'].includes(lastWorkView)?lastWorkView:'layout';
 const location=view==='assembly'?$('asm-rva').value.trim()||hex(loadedPE?.entry||0):view==='decompile'?$('decomp-rva').value.trim():view==='hex'?hex(inspectOffset):'PE layout';
 const all=loadBookmarks(),marks=Array.isArray(all[workbenchSha])?all[workbenchSha]:[];
 if(marks.length>=200){$('bookmark-status').textContent='This file already has 200 bookmarks.';return}
 marks.push({view,location:short(location,20),note:short($('bookmark-note').value,160),created:new Date().toISOString()});
 all[workbenchSha]=marks;
 try{localStorage.setItem(bookmarkKey,JSON.stringify(all));$('bookmark-note').value=''}
 catch{$('bookmark-status').textContent='The bookmark could not be saved in this browser.';return}
 renderBookmarks();
};
// Remember the last inspection view so "Bookmark current location" works from the Bookmarks pane.
let lastWorkView='layout';
{const original=workView;workView=function(active,autoDecode){if(active!=='bookmarks')lastWorkView=active;return original(active,autoDecode)};
 for(const id of views)$('work-'+id).onclick=()=>workView(id);}
