'use strict';
// V55 file selection. Native file inputs stay in the page (and keep every existing validation and handler); this adds an
// accessible picker with drag-and-drop, the selected file names and a type check before the file reaches the handler.
// Files are only ever read locally by the existing handlers; nothing here uploads or stores them.

function fpAccepts(input,file){
 const rules=(input.accept||'').split(',').map(x=>x.trim().toLowerCase()).filter(Boolean);
 if(!rules.length)return true;
 const name=file.name.toLowerCase(),type=(file.type||'').toLowerCase();
 return rules.some(r=>r.startsWith('.')?name.endsWith(r):r.endsWith('/*')?type.startsWith(r.slice(0,-1)):type===r);
}
const fpTypes=input=>(input.accept||'').split(',').map(x=>x.trim()).filter(x=>x.startsWith('.')).join(', ')||'any file';
const fpSize=n=>n>=1048576?(n/1048576).toFixed(1)+' MiB':n>=1024?Math.round(n/1024)+' KiB':n+' bytes';
// Hands dropped files to the input exactly as if they had been chosen, after checking type and count.
function fpDeliver(input,files,say){
 const list=[...files];
 if(!list.length)return false;
 if(!input.multiple&&list.length>1){say('Drop one file. '+list.length+' files were dropped.');return false}
 const bad=list.filter(f=>!fpAccepts(input,f));
 if(bad.length){say(bad.map(f=>f.name.slice(0,80)).join(', ')+(bad.length===1?' is':' are')+' not a supported file type. Expected '+fpTypes(input)+'.');return false}
 const dt=new DataTransfer();list.forEach(f=>dt.items.add(f));input.files=dt.files;
 input.dispatchEvent(new Event('change',{bubbles:true}));return true;
}
function fpDragHandlers(zone,getInput,say){
 let depth=0;
 const has=e=>[...(e.dataTransfer?.types||[])].includes('Files');
 zone.addEventListener('dragenter',e=>{if(!has(e))return;e.preventDefault();depth++;zone.classList.add('fp-over')});
 zone.addEventListener('dragover',e=>{if(!has(e))return;e.preventDefault();e.dataTransfer.dropEffect='copy'});
 zone.addEventListener('dragleave',()=>{if(--depth<=0){depth=0;zone.classList.remove('fp-over')}});
 zone.addEventListener('drop',e=>{if(!has(e))return;e.preventDefault();depth=0;zone.classList.remove('fp-over');
   const input=getInput();if(input&&!input.disabled)fpDeliver(input,e.dataTransfer.files,say)});
}
/* A visible picker for an input that used to show the browser's own control. */
function fpEnhance(input,{label,hint}={}){
 if(!input||input.dataset.fp)return;input.dataset.fp='1';
 const box=el('div','fp');const id=input.id||'fp-'+Math.random().toString(36).slice(2);
 const btn=el('button','button fp-button');btn.type='button';
 btn.append(typeof daIcon==='function'?daIcon('upload-simple'):'',document.createTextNode(' '+(input.multiple?'Choose files':'Choose file')));
 btn.setAttribute('aria-label',(label||'File')+': '+(input.multiple?'choose files':'choose a file'));
 const drop=el('span','fp-drop muted',(input.multiple?'or drop files here':'or drop a file here')+' · '+fpTypes(input));
 const chosen=el('ul','fp-chosen');chosen.id=id+'-chosen';chosen.setAttribute('aria-live','polite');
 const error=el('p','fp-error');error.id=id+'-error';error.setAttribute('role','alert');error.hidden=true;
 input.classList.add('fp-native');input.tabIndex=-1;input.setAttribute('aria-hidden','true');
 input.setAttribute('aria-describedby',chosen.id+' '+error.id);btn.setAttribute('aria-describedby',chosen.id+' '+error.id);
 const say=t=>{error.textContent=t;error.hidden=!t};
 const show=()=>{const files=[...input.files||[]];chosen.replaceChildren(...(files.length?files.map(f=>el('li','',f.name.slice(0,140)+' · '+fpSize(f.size))):[el('li','muted','No file selected')]))};
 btn.onclick=()=>input.click();
 input.addEventListener('change',()=>{say('');show()});
 new MutationObserver(()=>{btn.disabled=input.disabled}).observe(input,{attributes:true,attributeFilter:['disabled']});btn.disabled=input.disabled;
 const row=el('div','fp-row');row.append(btn,drop);box.append(row,chosen,error);
 if(hint)box.append(el('p','muted fp-hint',hint));
 input.after(box);fpDragHandlers(box,()=>input,say);show();
 // Clearing the input from code (input.value='') resets the list on the next change or focus.
 btn.addEventListener('focus',show);
}
/* Drop support for an area whose file input is opened by an existing button. getInput is called at drop time. */
function fpDropZone(zone,getInput,statusEl){
 if(!zone||zone.dataset.fpZone)return;zone.dataset.fpZone='1';zone.classList.add('fp-zone');
 fpDragHandlers(zone,getInput,t=>{const s=typeof statusEl==='function'?statusEl():statusEl;if(s){s.textContent=t;s.classList?.add('error')}});
}
function fpInit(){
 for(const [id,label] of [['auto-refs','Reference executables'],['auto-sample','Sample executable'],['code-a-file','Sample A executable'],['code-b-file','Sample B executable']])fpEnhance($(id),{label});
 fpDropZone(document.querySelector('#compare-workspace .compare-controls'),()=>$('files'),()=>$('status'));
 fpDropZone($('sandbox-workspace'),()=>$('sandbox-import-file'),()=>$('sandbox-import-status'));
 fpDropZone($('expert'),()=>$('inspect-file'),()=>$('expert-status'));
}
fpInit();
