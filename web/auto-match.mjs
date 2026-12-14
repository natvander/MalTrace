// Compiler runtime and startup routines are excluded by name: MSVC CRT names and, since V53, MinGW-w64 names (x86 adds
// one leading underscore). A stripped binary keeps Ghidra default names (FUN_…), so its runtime cannot be recognized;
// rankFunctions reports such pairs as unnamedPairs instead of guessing.
const runtime=new RegExp('^(?:'+['__security_(?:init_cookie|check_cookie)','_{0,3}w?(?:t|Win)?mainCRTStartup','__scrt_\\w+','_{1,3}initterm(?:_e)?',
 '_{2,3}mingw_\\w+','_{2,3}gcc_(?:register|deregister)_frame','_{2,3}do_global_(?:ctors|dtors)','_{2,3}main','_{1,3}chkstk(?:_ms)?',
 '_{0,2}pei386_runtime_relocator','mark_section_writable','_{0,2}fpreset','_{2,3}pformat_\\w+','_{2,3}\\w+_D2A','_{2,3}(?:gdtoa|freedtoa)','dtoa_lock',
 '_{1,3}w?getmainargs','_{1,3}w?setargv','_{1,3}matherr','_{2,3}report_error','_{1,3}XcptFilter','_{1,3}amsg_exit','_{1,3}(?:un)?lock_file','_{1,3}p__\\w+',
 '_{2,3}dyn_tls_\\w+','_{2,3}tlregdtor'].join('|')+')(?:@\\d+)?$','i');
const unnamed=/^(?:thunk_)?FUN_[0-9a-f]+$/i;
const limit=72;
export function instructionPattern(text){
 const direct=text.trim().match(/^((?:j[a-z]+|call))\s+(?:0x)?[0-9a-f]+$/i);
 if(direct)return direct[1].toLowerCase()+'<direct>';
 return text.toLowerCase().trim().replace(/\b(?:e(?:ax|bx|cx|dx|si|di)|r(?:ax|bx|cx|dx|si|di|[89]|1[0-5])d?)\b/g,r=>r.startsWith('e')||/^r\d+d$/.test(r)?'reg32':'reg64')
   .replace(/\s+/g,'');
}
function findings(index){
 const eligible=[];let runtimeCount=0,limited=0;
 for(const f of index.functions.slice(0,limit)){
   if(f.runtime||runtime.test(f.name)){runtimeCount++;continue}
   if(f.truncated||f.instructions.length<6){limited++;continue}
   const tokens=f.instructions.map(i=>instructionPattern(i.text)),grams=new Map();
   for(let i=2;i<tokens.length;i++){
     const k=tokens.slice(i-2,i+1).join('\n');
     grams.set(k,(grams.get(k)||0)+1);
   }
   eligible.push({f,grams,count:tokens.length-2});
 }
 return {eligible,runtimeCount,limited};
}
function similarity(a,b){
 let matches=0;
 for(const [k,n] of a.grams)matches+=Math.min(n,b.grams.get(k)||0);
 return matches/(a.count+b.count-matches);
}
export function rankFunctions(sample,refs){
 const q=findings(sample);
 return refs.map(ref=>{
   const r=findings(ref), candidates=[],pairs=[];
   const reason=sample.machine!==ref.machine?'Different processor architectures.':!q.eligible.length||!r.eligible.length?'No eligible functions on one or both sides.':'';
   if(!reason)for(const [i,a] of q.eligible.entries())for(const [j,b] of r.eligible.entries()){
     const score=similarity(a,b);
     if(score>=.30)candidates.push({i,j,score,a:a.f,b:b.f});
   }
   candidates.sort((a,b)=>b.score-a.score||a.i-b.i||a.j-b.j);
   const left=new Set(),right=new Set();
   for(const m of candidates)if(!left.has(m.i)&&!right.has(m.j)){left.add(m.i);right.add(m.j);pairs.push(m)}
   const score=reason?null:pairs.reduce((n,p)=>n+p.score,0)/Math.max(q.eligible.length,r.eligible.length);
   return {ref,pairs,score,reason,unnamedPairs:pairs.filter(p=>unnamed.test(p.a.name)&&unnamed.test(p.b.name)).length,
     coverage:{sample:q.eligible.length,reference:r.eligible.length,excluded:q.runtimeCount+r.runtimeCount,limited:q.limited+r.limited}};
 }).sort((a,b)=>(b.score??-1)-(a.score??-1)||a.ref.name.localeCompare(b.ref.name));
}
export function parseFunctionIndex(text){
 const [status,...lines]=text.trimEnd().split(/\r?\n/);
 if(!['OK','PARTIAL'].includes(status))throw Error('Invalid function index.');
 const functions=[];let current;const addresses=new Set();
 function hex(v,n){return new RegExp('^[0-9a-f]{1,'+n+'}$','i').test(v)}
 function decode(v,max){
   if(!/^[A-Za-z0-9+/]+={0,2}$/.test(v)||v.length>4*Math.ceil(max*4/3))throw Error('Invalid Ghidra text.');
   const raw=typeof Buffer!=='undefined'?Buffer.from(v,'base64').toString('utf8'):new TextDecoder().decode(Uint8Array.from(atob(v),c=>c.charCodeAt(0)));
   if(!raw||/[\u0000-\u001f]/.test(raw)||raw.length>max)throw Error('Invalid Ghidra text.');
   return raw;
 }
 for(const line of lines){
   const [type,a,b,c,d,...extra]=line.split('|');
   if(extra.length)throw Error('Invalid index entry.');
   if(type==='F'&&functions.length<72&&hex(a,8)&&!addresses.has(a.toLowerCase())&&/^[01]$/.test(b)&&/^[01]$/.test(c)){
     addresses.add(a.toLowerCase());
     current={rva:a,name:decode(d,180),runtime:b==='1',truncated:c==='1',instructions:[]};functions.push(current);
   }else if(type==='I'&&d===undefined&&c===undefined&&current&&current.instructions.length<96&&hex(a,16)){
     current.instructions.push({address:a,text:decode(b,240)});
   }else throw Error('Invalid function index entry.');
 }
 return {partial:status==='PARTIAL',functions};
}
