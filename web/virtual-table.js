'use strict';
// V56 windowed rendering for long evidence tables. Only the rows near the visible part of a scrolling container are in
// the DOM; the table's top and bottom margins stand in for the rest, so the scrollbar keeps the full length and every
// row stays reachable by scrolling. Row height is measured from the rendered rows (rows may wrap on narrow screens).
// Short tables (threshold or fewer rows) are rendered whole, exactly as before. Nothing here changes or drops a row.
function vtWindow(scroll,table,tbody,render,{threshold=150,overscan=24,estimate=36}={}){
 let rows=[],h=estimate,s=0,e=0,raf=0,lastSize='',samples=1;
 const virtual=()=>rows.length>threshold;
 function paint(force){
   const n=rows.length;
   if(!virtual()){
     if(!force)return;
     table.style.marginTop=table.style.marginBottom='';table.removeAttribute('aria-rowcount');delete table.dataset.rendered;
     tbody.replaceChildren(...rows.map((r,i)=>render(r,i)));s=0;e=n;return;
   }
   const hh=table.tHead?table.tHead.offsetHeight:0,vh=scroll.clientHeight||600;
   const first=Math.max(0,Math.min(n-1,Math.floor((scroll.scrollTop-hh)/h))),count=Math.ceil(vh/h)+1;
   const ns=Math.max(0,first-overscan),ne=Math.min(n,first+count+overscan);
   if(!force&&ns===s&&ne===e)return;
   s=ns;e=ne;
   tbody.replaceChildren(...rows.slice(s,e).map((r,i)=>{const tr=render(r,s+i);tr.setAttribute('aria-rowindex',String(s+i+2));return tr}));
   // Running mean of measured row heights. When the estimate changes, keep the first visible row where it was: the
   // same scrollTop would otherwise point at another row (rows that wrap on narrow screens are taller than estimated).
   const real=tbody.offsetHeight/(e-s||1);
   if(real>4&&Math.abs(real-h)>.5){
     const offset=scroll.scrollTop-hh-first*h,atEnd=e===n&&scroll.scrollTop+vh>=scroll.scrollHeight-2;
     samples=Math.min(samples+1,20);h=h+(real-h)/samples;
     table.style.marginTop=Math.round(s*h)+'px';table.style.marginBottom=Math.round((n-e)*h)+'px';
     scroll.scrollTop=atEnd?scroll.scrollHeight:hh+first*h+Math.max(0,offset);
   }
   table.style.marginTop=Math.round(s*h)+'px';table.style.marginBottom=Math.round((n-e)*h)+'px';
   table.setAttribute('aria-rowcount',String(n+1));table.dataset.rendered=(s+1)+'-'+e;
 }
 const schedule=()=>{if(!raf)raf=requestAnimationFrame(()=>{raf=0;paint(false)})};
 scroll.addEventListener('scroll',schedule,{passive:true});
 // A table inside a hidden tab has no height; repaint once it becomes visible or changes size.
 if(typeof ResizeObserver==='function')new ResizeObserver(()=>{const k=scroll.clientWidth+'x'+scroll.clientHeight;if(k!==lastSize){lastSize=k;if(virtual())paint(true)}}).observe(scroll);
 return {
   set(list,{keepScroll=false}={}){rows=list;if(!keepScroll)scroll.scrollTop=0;paint(true)},
   refresh(){paint(true)},
   range(){return [s,e]},
   get length(){return rows.length},
   reveal(i){if(i<0||i>=rows.length)return;if(virtual()){const hh=table.tHead?table.tHead.offsetHeight:0;scroll.scrollTop=Math.max(0,hh+i*h-(scroll.clientHeight||600)/3);paint(true)}
     tbody.querySelector('[aria-rowindex="'+(i+2)+'"]')?.scrollIntoView?.({block:'nearest'})}
 };
}
if(typeof module!=='undefined')module.exports={vtWindow};
