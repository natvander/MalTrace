// The native selector remains the source of truth, including for mobile OS pickers.
function wireReferenceSearch(){
 const root=$('reference-picker'), toggle=$('reference-search-open'), panel=$('reference-search-panel');
 const input=$('reference-search'),list=$('reference-search-list'),status=$('reference-search-status'),select=$('reference');
 let matches=[],active=-1;
 const normalized=value=>value.normalize('NFD').replace(/\p{Mark}/gu,'').toLowerCase().trim();
 function setActive(index,scroll=false){
   active=index;
   for(const [i,node] of Array.from(list.children).entries()){
     node.classList.toggle('is-active',i===index);
   }
   if(index>=0){
     const node=list.children[index];
     input.setAttribute('aria-activedescendant',node.id);
     if(scroll)node.scrollIntoView({block:'nearest'});
   }else input.removeAttribute('aria-activedescendant');
 }
 function close(refocus=false){
   if(panel.hidden)return;
   panel.hidden=true;
   toggle.setAttribute('aria-expanded','false');
   input.setAttribute('aria-expanded','false');
   input.removeAttribute('aria-activedescendant');list.replaceChildren();status.textContent='';matches=[];active=-1;
   if(refocus)toggle.focus();
 }
 function choose(option){
   if(!option)return;
   select.value=option.value;
   close(true);
   select.dispatchEvent(new Event('change',{bubbles:true}));
 }
 function refresh(){
   if(panel.hidden)return;
   const terms=normalized(input.value).split(/\s+/).filter(Boolean);
   matches=Array.from(select.options).filter(option=>option.value!=='all'&&!option.disabled&&
       terms.every(term=>normalized(option.textContent+' '+option.value).includes(term)));
   const entries=matches.map((option,i)=>{
     const row=el('li','reference-search-option',option.textContent);
     row.id='reference-option-'+i;
     row.setAttribute('role','option');
     row.setAttribute('aria-selected',String(option.value===select.value));
     row.addEventListener('mousedown',event=>event.preventDefault());
     row.onclick=()=>choose(option);
     return row;
   });
   list.replaceChildren(...entries);
   status.textContent=matches.length?matches.length+' matching '+(matches.length===1?'reference':'references'):'No matching references';
   setActive(matches.length?0:-1);
 }
 toggle.onclick=()=>{
   if(!panel.hidden){close();return}
   panel.hidden=false;
   toggle.setAttribute('aria-expanded','true');
   input.setAttribute('aria-expanded','true');
   input.value='';refresh();input.focus();
 };
 input.oninput=refresh;
 input.addEventListener('keydown',event=>{
   if(event.isComposing)return;
   if(event.key==='Escape'){event.preventDefault();close(true)}
   else if(event.key==='Enter'){event.preventDefault();if(active>=0)choose(matches[active])}
   else if(['ArrowDown','ArrowUp'].includes(event.key)){
     event.preventDefault();
     if(matches.length)setActive((active+(event.key==='ArrowDown'?1:-1)+matches.length)%matches.length,true);
   }
 });
 root.addEventListener('focusout',event=>{if(!root.contains(event.relatedTarget))close()});
 document.addEventListener('pointerdown',event=>{if(!root.contains(event.target))close()});
 window.addEventListener('hashchange',()=>close());
 select.addEventListener('change',()=>close());
 new MutationObserver(refresh).observe(select,{childList:true});
}
let reportModulesOpen=false;
function appendReportModules(body,...nodes){
 if(compareView==='detailed'){body.append(...nodes);return}
 const details=el('details','compare-tool report-modules');
 details.open=reportModulesOpen;
 details.addEventListener('toggle',()=>{if(details.isConnected)reportModulesOpen=details.open});
 details.append(el('summary','','Supporting evidence'),el('p','muted','Explore coverage, ranking changes, vulnerabilities, and other available evidence.'),...nodes);
 body.append(details);
}
