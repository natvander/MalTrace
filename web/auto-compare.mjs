import {rankFunctions,instructionPattern} from './auto-match.mjs';

const maxFile=20*1024*1024, maxRefs=8;
let refs=[],sample=null,busy=false,demo=false;
const percent=x=>x===null?'Not comparable':x===1?'100%':x>=.995?'>99%':x>0&&x<.005?'<1%':Math.round(x*100)+'%';
const $a=id=>document.getElementById('auto-'+id);
const add=(parent,tag,text,cls)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;parent.append(n);return n};
function state(message){$a('status').textContent=message}
function syncControls(){for(const id of ['sample','refs','demo','clear'])$a(id).disabled=busy}
function evidenceSection(parent,item){
 const evidence=add(parent,'section',undefined,'compare-block');
 add(evidence,'h3','Related MITRE ATT&CK evidence');
  const records=item.demo?[{id:'attack-t1083',evidence:'Illustrative static report tags file enumeration. No runtime behavior was observed. · Function RVA: 0x1840',source:'static'}]:
    (typeof reports==='undefined'?[]:reports.filter(r=>!r.demo&&r.sha256===item.sha256)
      .flatMap(r=>r.findings.map(f=>({...f,report:r}))));
 const ids=new Set(),list=add(evidence,'ul');
 for(const row of records){
   const id=row.id.slice(7);
    const key=id+':'+row.source+':'+(row.report?.uid||'demo');
    if(!row.id.startsWith('attack-')||!Object.hasOwn(attackTechniqueCatalog,id)||ids.has(key))continue;
    ids.add(key);const li=add(list,'li');
   const link=add(li,'a',id.toUpperCase()+' · '+attackTechniqueCatalog[id]);link.href='https://attack.mitre.org/techniques/'+id.toUpperCase().replace('.','/')+'/';link.target='_blank';link.rel='noopener noreferrer';
    if(row.report)add(li,'p',reportLabel(row.report)+(row.report.provenance==='cape-verified'?' · CAPE sample hash matched':' · Imported report hash'),'muted');
    add(li,'p',(row.source==='dynamic'?'Dynamic report: ':'Static report: ')+row.evidence,'muted');
   const explicit=row.source==='static'&&row.evidence.match(/(?:^| · )Function RVA: 0x([0-9a-f]{1,8})(?=$| · |\n)/i);
   const fn=explicit&&item.functions.find(f=>parseInt(f.rva,16)===parseInt(explicit[1],16));
   if(fn)add(li,'p','Report cites '+fn.name+' · RVA 0x'+fn.rva+' (function entry in this index).','muted');
   if(ids.size>=12)break;
 }
 if(!ids.size)add(evidence,'p','No mapped ATT&CK evidence from an imported report for this SHA-256. Import a matching CAPA, CAPE or MalTrace report to add context.','muted');
 else add(evidence,'p','These mappings describe the sample report. A matching code snippet alone does not establish a technique or a runtime observation.','muted');
}
function showPair(parent,pair){
 const detail=add(parent,'section',undefined,'compare-block flat-section');
 add(detail,'h4',pair.a.name+' (RVA 0x'+pair.a.rva+') ↔ '+pair.b.name+' (RVA 0x'+pair.b.rva+') · '+percent(pair.score),'section-title');
 const exact=(a,b)=>a.text.toLowerCase()===b.text.toLowerCase();
 const same=(a,b)=>instructionPattern(a.text)===instructionPattern(b.text);
 const aligned=alignEvidence(pair.a.instructions.slice(0,40),pair.b.instructions.slice(0,40),
   (a,b)=>exact(a,b)?5:same(a,b)?4:a.text.split(/\s+/)[0].toLowerCase()===b.text.split(/\s+/)[0].toLowerCase()?1:0);
 const matches=aligned.map(([x,y])=>{
   const kind=!x||!y?'Only on one side':exact(x,y)?'Exact text':same(x,y)?'Similar instruction shape':'Changed operands';
   const badge=document.createElement('span');badge.textContent=kind;
   if(kind==='Exact text'||kind==='Similar instruction shape')badge.className='auto-match-label';
   return [badge,x?'0x'+x.address+'  '+x.text:'—',y?'0x'+y.address+'  '+y.text:'—'];
 });
 add(detail,'p','Pattern score uses the indexed instruction windows. The aligned preview shows up to 40 instructions per side; addresses are preferred virtual addresses.','muted');
 detail.append(workTable(['Alignment','Sample assembly','Reference assembly'],matches));
}
function renderAuto(){
 const out=$a('result');out.replaceChildren();
 add(out,'p',refs.length?refs.length+' indexed reference'+(refs.length===1?'':'s')+': '+refs.map(r=>r.name).join(', ')+(demo?' · synthetic, not saved.':' · indexes are saved in this browser.'):'Add at least one reference EXE, or open the synthetic demo.','muted');
 if(!sample)return;
 add(out,'h3',sample.name+(demo?' · synthetic':''));
 if(sample.partial)add(out,'p','Partial sample index: analysis or the 72-function export limit was reached.','muted');
 if(refs.length){
   const rows=rankFunctions(sample,refs);
   const ranking=add(out,'ol',undefined,'auto-ranking');ranking.setAttribute('aria-label','Ranked code references');
   const selected=add(out,'div');
   const selectorLabel=add(out,'label','Reference details','field');
   const select=add(selectorLabel,'select');
   for(const [i,x] of rows.entries()){
     const li=add(ranking,'li');const button=add(li,'button',x.ref.name+' · '+percent(x.score),'button subtle');button.type='button';button.onclick=()=>{select.value=String(i);show()};
     const o=add(select,'option',x.ref.name+' · '+percent(x.score));o.value=String(i);
   }
   function show(){
     const row=rows[Number(select.value)];selected.replaceChildren();
     for(const [i,li] of [...ranking.children].entries())li.firstElementChild.setAttribute('aria-pressed',String(i===Number(select.value)));
     const panel=add(selected,'section',undefined,'compare-block');
     add(panel,'h4',row.ref.name+' · '+percent(row.score)+(row.score===null?'':' code similarity'));
     add(panel,'p',row.reason||row.pairs.length+' matched function pairs · '+row.coverage.sample+' eligible sample functions · '+row.coverage.reference+' eligible reference functions.');
     if(row.ref.partial)add(panel,'p','Partial reference index.','muted');
     add(panel,'p',row.coverage.excluded+' recognized runtime/thunk and '+row.coverage.limited+' short/truncated functions excluded across both indexes. Similarity covers indexed assembly and does not identify a malware family.','muted');
     if(row.unnamedPairs)add(panel,'p',row.unnamedPairs+' of '+row.pairs.length+' matched pairs are between unnamed functions (Ghidra default FUN_ names, typical of stripped builds). Runtime and startup code cannot be recognized without names, so these pairs may be compiler runtime rather than shared program code.','muted unnamed-pairs');
     for(const pair of row.pairs.slice(0,3))showPair(panel,pair);
     if(row.pairs.length>3){
       const rest=add(panel,'details');add(rest,'summary','Show '+(row.pairs.length-3)+' more matched function pairs');
       rest.addEventListener('toggle',()=>{if(rest.open&&rest.children.length===1)for(const p of row.pairs.slice(3))showPair(rest,p)});
     }
     if(row.score===0)add(panel,'p','No function pair met the pattern threshold.','muted');
   }
   out.insertBefore(selectorLabel,selected);select.onchange=show;show();
 }else add(out,'p','Sample indexed. Add a reference to compare automatically.','muted');
 evidenceSection(out,sample);
}
async function index(file){
 if(file.size<90||file.size>maxFile)throw Error('Choose an x86/x64 executable up to 20 MiB.');
 // V45: a saved index for the same SHA-256 is reused instead of running Ghidra again.
 const library=typeof codeIndexGet==='function';
 const sha=library?await file.arrayBuffer().then(codeIndexHash).catch(()=>null):null;
 const saved=sha&&await codeIndexGet(sha).catch(()=>null);
 if(saved)return {...saved,name:file.name,saved:true};
  const data=await api('/api/code-index',{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:file},queueRequestTimeout);
 if(library)await codeIndexSave(data,file.name).catch(()=>false);
 return {...data,name:file.name};
}
async function handle(files,isSample){
  if(!isLocalAnalysis()||!files.length||busy)return;
 if((demo?0:refs.length)+(!isSample?files.length:0)>maxRefs){state('Choose up to '+maxRefs+' references.');return}
 if(demo){demo=false;refs=[];sample=null}
 if(isSample)sample=null;
 busy=true;syncControls();renderAuto();
 const failures=[];let reused=0;
 try{
    for(const [i,file] of files.entries()){
      if(!isLocalAnalysis()){failures.push('Select Local to index more files.');break}
     state('Indexing '+file.name+' ('+(i+1)+' / '+files.length+') with local Ghidra…');
     try{
       const result=await index(file);if(result.saved)reused++;
       if(isSample){sample=result;}
       else if(refs.some(r=>r.sha256===result.sha256)){failures.push(file.name+': already indexed.');}
       else if(refs.length>=maxRefs){failures.push(file.name+': reference limit reached.');break;}
       else refs.push(result);
     }catch(error){failures.push(file.name+': '+error.message);}
   }
   state(failures.length?failures.join(' '):'Indexing complete. Results update automatically.'+(reused?' Reused '+reused+' saved index'+(reused===1?'':'es')+' without running Ghidra.':''));
   renderAuto();
 }finally{busy=false;syncControls()}
}
const make=(rva,name,text)=>({name,rva,instructions:text.split('|').map((t,i)=>({text:t,address:(0x140000000+parseInt(rva,16)+i*2).toString(16)}))});
const base='PUSH RBP|MOV RBP,RSP|MOV EAX,0x4|ADD EAX,0x2|CMP EAX,0x9|POP RBP|RET';
const control='PUSH RSI|POP RSI|XOR EAX,EAX|SHL EAX,1|AND EAX,7|DEC EAX|RET';
$a('demo').onclick=()=>{
 if(busy)return;
 demo=true;
 const common=make('4000','__security_init_cookie',control);
 sample={name:'Demo sample',machine:'x64',demo:true,functions:[make('1840','sample_worker',base),common]};
 refs=[
   {name:'Reference A · related code',machine:'x64',functions:[make('2210','reference_worker',base.replace('EAX','ECX')),common]},
   {name:'Reference B · runtime only',machine:'x64',functions:[common]},
   {name:'Reference C · unrelated code',machine:'x64',functions:[make('3430','unrelated',control)]}
 ];
 state('Synthetic demo · no sample ran and no Ghidra setup is needed.');renderAuto();
};
$a('clear').onclick=()=>{if(!busy){sample=null;refs=[];demo=false;state('Comparison cleared.');renderAuto()}};
for(const id of ['sample','refs'])$a(id).onchange=e=>{const files=[...e.target.files];e.target.value='';handle(files,id==='sample')};
document.addEventListener('maltrace:reports-changed',()=>{if(sample&&!sample.demo)renderAuto()});
// V45: saved code indexes can be used again without choosing the file.
const savedBox=document.createElement('details');savedBox.id='auto-saved';savedBox.className='auto-saved';savedBox.hidden=true;
$a('status').after(savedBox);
function useSaved(item,isSample){
 if(busy)return;
 if(demo){demo=false;refs=[];sample=null}
 if(isSample){sample={...item};state('Using the saved index of '+item.name+' as the sample.')}
 else if(refs.some(r=>r.sha256===item.sha256)){state(item.name+': already a reference.');return}
 else if(refs.length>=maxRefs){state('Choose up to '+maxRefs+' references.');return}
 else{refs.push({...item});state('Added the saved index of '+item.name+' as a reference.')}
 renderAuto();
}
async function renderSaved(){
 if(typeof codeIndexList!=='function')return;
 let list;try{list=await codeIndexList()}catch{savedBox.hidden=true;return}
 const open=savedBox.open;savedBox.replaceChildren();savedBox.hidden=false;savedBox.open=open;
 add(savedBox,'summary','Saved code indexes ('+list.items.length+')');
 if(!list.items.length)add(savedBox,'p','No saved indexes yet. Indexes made here or in Static Workbench are kept in this browser.','muted');
 if(list.invalid)add(savedBox,'p',list.invalid+' damaged saved index'+(list.invalid===1?' was':'es were')+' ignored.','muted');
 const ul=add(savedBox,'ul',undefined,'auto-saved-list');
 for(const item of list.items){
   const li=add(ul,'li');
   add(li,'span',item.name+' · '+item.machine+' · '+item.functions.length+' functions'+(item.partial?' (partial)':'')+' · '+codeIndexDate(item.indexedAt)+' ');
   for(const [text,action] of [['Use as reference',()=>useSaved(item,false)],['Use as sample',()=>useSaved(item,true)],
     ['Delete',async()=>{if(busy)return;await codeIndexDelete(item.sha256).catch(()=>{});state('Deleted the saved index of '+item.name+'.')}]]){
     const b=add(li,'button',text,'button subtle');b.type='button';b.setAttribute('aria-label',text+': '+item.name);b.onclick=action;
   }
 }
}
document.addEventListener('maltrace:code-index',renderSaved);
renderSaved();
renderAuto();
