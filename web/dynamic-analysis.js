'use strict';
// V54 Dynamic Analysis helpers, shared by the investigation workspace (sandbox-workspace.js) and the run report
// (index.html): the API call timeline table, resizable workspace panels, and the recorded/live session label.
// Rows are only ever read from a report: nothing here infers an event, a result or a category.

/* Semantic category highlighting. The original category text from the report is always shown; the semantic group
   only chooses the color and the filter group. Unknown categories stay "Other". */
const daCategoryGroups=[
 [/^(file|filesystem|fs|directory|disk)/i,'file','File system'],[/^(registry|reg)/i,'registry','Registry'],
 [/^(network|socket|netapi|internet|dns|http|winsock|wininet|urlmon)/i,'network','Network'],
 [/^(process|thread|threading|injection|module|loader)/i,'process','Process and thread'],
 [/^(crypto|cryptography|certificate)/i,'crypto','Cryptography'],[/^(services?)/i,'service','Services'],
 [/^(memory|heap|virtual)/i,'memory','Memory'],
 [/^(system|misc|synchroni[sz]ation|hooking|resource|ole|com|device|ui|windows|exception|browser)/i,'system','System'],
 [/^screenshot$/i,'screenshot','Screenshot']
];
function daCategory(category){
 const text=String(category||'');
 for(const [re,kind,label] of daCategoryGroups)if(re.test(text))return {kind,label};
 return {kind:'other',label:'Other'};
}
const daResultKind=r=>r==='Succeeded'?'success':r==='Failed'?'failure':'unknown';
const daTimelineState=new Map();          // timeline id -> {q,cat,result,sort,dir,limit,picked:Set}
const daColumns=[['time','Timestamp'],['process','Process'],['pid','PID'],['api','API call'],['category','Category'],['result','Result']];
function daIcon(name){
 const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('class','ph-icon');s.setAttribute('aria-hidden','true');s.setAttribute('viewBox','0 0 256 256');
 const u=document.createElementNS('http://www.w3.org/2000/svg','use');u.setAttribute('href','#ph-'+name);s.append(u);return s;
}

/* rows: {key,time,process,pid,api,category,result,path,marker?} · opts: {id,report,source,classification,route,
   onSelect(row),selected(path),notes:[text],empty} */
function daTimeline(rows,opts){
 const id=opts.id||'timeline';
 const st=daTimelineState.get(id)||{q:'',cat:'',result:'',sort:'time',dir:1,picked:new Set()};
 daTimelineState.set(id,st);
 const box=el('section','da-timeline');box.setAttribute('aria-label',opts.label||'API call timeline');
 for(const note of opts.notes||[])if(note)box.append(el('p','muted',note));
 if(!rows.length){box.append(el('p','muted',opts.empty||'Evidence unavailable: the report contains no timed API calls.'));return box}
 // Controls
 const bar=el('div','da-timeline-bar');
 const search=el('input','da-search');search.type='search';search.placeholder='Search API, process, PID or source field';
 search.setAttribute('aria-label','Search timeline');search.value=st.q;search.maxLength=120;
 const groups=new Map();for(const r of rows){const g=daCategory(r.category);groups.set(g.kind,{label:g.label,n:(groups.get(g.kind)?.n||0)+1})}
 const cat=el('select','da-filter');cat.setAttribute('aria-label','Category');
 cat.append(new Option('All categories',''));for(const [k,g] of [...groups].sort((a,b)=>a[1].label.localeCompare(b[1].label)))cat.append(new Option(g.label+' · '+g.n,k));
 cat.value=groups.has(st.cat)?st.cat:'';
 const res=el('select','da-filter');res.setAttribute('aria-label','Result');
 for(const [v,l] of [['','All results'],['success','Succeeded'],['failure','Failed'],['unknown','Not reported']])res.append(new Option(l,v));res.value=st.result;
 const bookmarkSel=el('button','button subtle da-bookmark-selected');bookmarkSel.type='button';
 const status=el('p','da-count muted');status.setAttribute('role','status');
 bar.append(search,cat,res,bookmarkSel);box.append(bar,status);
 // Table
 const scroll=el('div','da-timeline-scroll');scroll.tabIndex=0;scroll.setAttribute('role','region');scroll.setAttribute('aria-label',(opts.label||'API call timeline')+' table');
 const table=el('table','da-table');const thead=el('thead'),hr=el('tr'),tbody=el('tbody');
 const allBox=el('input');allBox.type='checkbox';allBox.setAttribute('aria-label','Select all matching events');
 const th0=el('th','da-pick');th0.scope='col';th0.append(allBox);hr.append(th0);
 const heads={};
 for(const [key,label] of daColumns){
   const th=el('th','da-col-'+key);th.scope='col';const b=el('button','da-sort',label);b.type='button';
   const ind=el('span','da-sort-ind');ind.setAttribute('aria-hidden','true');b.append(ind);
   b.onclick=()=>{if(st.sort===key)st.dir=-st.dir;else{st.sort=key;st.dir=1}draw()};th.append(b);hr.append(th);heads[key]=th;
 }
 const thB=el('th','da-mark');thB.scope='col';thB.append(el('span','sr-only','Bookmark'));hr.append(thB);
 thead.append(hr);table.append(thead,tbody);scroll.append(table);box.append(scroll);
 const report=()=>typeof opts.report==='function'?opts.report():opts.report||null;
 const detail=r=>[r.time||'time not reported',r.process,r.pid!=null?'PID '+r.pid:'',r.category,r.result].filter(Boolean).join(' · ');
 const evidence=r=>({kind:r.marker?'Screenshot':'Timeline',title:r.api,reference:r.path,locator:r.marker?String(r.frameNumber??''):r.path,detail:detail(r),
   route:opts.route||'#sandbox-title',source:opts.source||'Report timeline',classification:opts.classification||'Reported event'});
 const save=r=>{if(typeof invBookmark!=='function'||typeof invAdd!=='function')return;
   const b=invBookmark(evidence(r),report());b.click()};
 let visible=[];const daMaxBookmark=200;
 const sortValue={time:r=>r.key||'~',process:r=>r.process.toLowerCase(),pid:r=>r.pid??-1,api:r=>r.api.toLowerCase(),category:r=>String(r.category).toLowerCase(),result:r=>r.result};
 function filtered(){
   const q=st.q.toLowerCase();
   return rows.filter(r=>(!st.cat||daCategory(r.category).kind===st.cat)&&(!st.result||daResultKind(r.result)===st.result)&&
     (!q||[r.api,r.process,r.pid,r.path,r.category,r.time].some(v=>v!=null&&String(v).toLowerCase().includes(q))))
     .sort((a,b)=>{const x=sortValue[st.sort](a),y=sortValue[st.sort](b);return (x<y?-1:x>y?1:0)*st.dir||(a.key||'~').localeCompare(b.key||'~')||a.path.localeCompare(b.path,'en',{numeric:true})});
 }
 function row(r){
   const tr=el('tr');tr.dataset.cat=daCategory(r.category).kind;tr.dataset.path=r.path;
   if(r.marker)tr.classList.add('da-marker');
   if(opts.selected?.(r.path)){tr.classList.add('da-hit');tr.setAttribute('aria-selected','true')}
   const pick=el('td','da-pick'),cb=el('input');cb.type='checkbox';cb.checked=st.picked.has(r.path);
   cb.setAttribute('aria-label','Select '+r.api+' at '+(r.time||'unknown time'));
   cb.onchange=()=>{cb.checked?st.picked.add(r.path):st.picked.delete(r.path);summary()};pick.append(cb);
   const time=el('td','da-time mono',r.time||'Not reported');
   const proc=el('td','da-process',r.process||'Not attributed');
   const pid=el('td','da-pid mono',r.pid!=null?String(r.pid):'—');
   const api=el('td','da-api');const go=el('button','evidence-jump da-api-name',r.api);go.type='button';go.onclick=()=>opts.onSelect?.(r);
   api.append(go,el('code','evidence-path da-source',r.path));
   const c=daCategory(r.category),catCell=el('td','da-category');const tag=el('span','da-cat',r.category||'Uncategorized');tag.dataset.cat=c.kind;tag.title=c.label;catCell.append(tag);
   const resCell=el('td','da-result');const rt=el('span','da-res',r.result||'Not reported');rt.dataset.result=daResultKind(r.result);resCell.append(rt);
   const mark=el('td','da-mark');const bm=el('button','button subtle da-bookmark');bm.type='button';
   bm.setAttribute('aria-label','Bookmark '+r.api+' at '+(r.time||'unknown time')+' to case');bm.title='Add to case';bm.append(daIcon('bookmark-simple'));
   bm.onclick=()=>save(r);mark.append(bm);
   tr.append(pick,time,proc,pid,api,catCell,resCell,mark);return tr;
 }
 const win=vtWindow(scroll,table,tbody,row,{threshold:150});
 scroll.addEventListener('scroll',()=>{st.top=scroll.scrollTop},{passive:true});
 const paths=new Set(rows.map(r=>r.path));let keep=false,drawn=false;
 function draw(){
   const list=filtered();visible=list;
   // The arrow is aria-hidden: aria-sort announces the order, and the button keeps its plain column name.
   for(const [key,th] of Object.entries(heads)){const on=st.sort===key;th.setAttribute('aria-sort',on?(st.dir>0?'ascending':'descending'):'none');th.querySelector('.da-sort-ind').textContent=on?(st.dir>0?' ▲':' ▼'):''}
   win.set(list,{keepScroll:keep});
   // The workspace re-renders on every selection: on a fresh table, put the selected event (or the last scroll
   // position) back in view.
   if(!drawn){const top=st.top;requestAnimationFrame(()=>{if(!scroll.isConnected)return;const i=opts.selected?list.findIndex(r=>opts.selected(r.path)):-1;
     if(i>=0)win.reveal(i);else if(top){scroll.scrollTop=top;win.refresh()}})}
   drawn=true;
   keep=false;
   status.textContent='Showing '+list.length+' of '+rows.length+' events'+(list.length>150?' (rows render as you scroll)':'')+
     ' · sorted by '+daColumns.find(([k])=>k===st.sort)[1].toLowerCase()+(st.dir>0?' ascending':' descending')+'.';
   summary();
 }
 function summary(){
   let n=0;for(const p of st.picked)if(paths.has(p))n++;
   const over=n>daMaxBookmark;
   bookmarkSel.disabled=!n||over;bookmarkSel.replaceChildren(daIcon('bookmark-simple'),document.createTextNode(' Bookmark selected'+(n?' ('+n+')':'')));
   bookmarkSel.title=over?'Select at most '+daMaxBookmark+' events to bookmark at once.':'';
   let all=visible.length>0,any=false;for(const r of visible){if(st.picked.has(r.path))any=true;else all=false}
   allBox.checked=all;allBox.indeterminate=!all&&any;
 }
 allBox.onchange=()=>{for(const r of visible)allBox.checked?st.picked.add(r.path):st.picked.delete(r.path);keep=true;draw()};
 bookmarkSel.onclick=()=>{
   const chosen=rows.filter(r=>st.picked.has(r.path));if(!chosen.length||chosen.length>daMaxBookmark)return;
   // One case entry per recorded event; invAdd asks for a case first when none is open and keeps the rest pending.
   if(typeof invCase==='function'&&(!invCase()||invCase().status==='Archived')){save(chosen[0]);return}
   for(const r of chosen)save(r);
   st.picked.clear();keep=true;draw();
 };
 let timer;search.oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>{st.q=search.value.trim();draw()},120)};
 cat.onchange=()=>{st.cat=cat.value;draw()};res.onchange=()=>{st.result=res.value;draw()};
 draw();
 return box;
}

/* Resizable workspace columns. The handle is a focusable separator: drag it, or use the arrow keys (Home resets).
   Widths are kept per layout in this browser only. */
const daLayoutKey='maltrace.dynamic.layout.v1';
function daLayoutRead(){try{const v=JSON.parse(localStorage.getItem(daLayoutKey)||'{}');return v&&typeof v==='object'?v:{}}catch{return {}}}
function daResizable(container,name,cssVar,{min=180,max=560,initial=260,side='left'}={}){
 const saved=Number(daLayoutRead()[name]),apply=w=>{container.style.setProperty(cssVar,Math.round(w)+'px');handle.setAttribute('aria-valuenow',String(Math.round(w)))};
 const handle=el('div','da-splitter');handle.tabIndex=0;handle.setAttribute('role','separator');handle.setAttribute('aria-orientation','vertical');
 handle.setAttribute('aria-valuemin',String(min));handle.setAttribute('aria-valuemax',String(max));handle.setAttribute('aria-label','Resize '+name.replace(/-/g,' '));
 handle.title='Drag or use the arrow keys to resize';
 let width=Number.isFinite(saved)&&saved>=min&&saved<=max?saved:initial;
 const store=()=>{const v=daLayoutRead();v[name]=Math.round(width);try{localStorage.setItem(daLayoutKey,JSON.stringify(v))}catch{}};
 const set=w=>{width=Math.max(min,Math.min(max,w));apply(width)};
 handle.onkeydown=e=>{
   const step=e.shiftKey?48:16,grow=side==='left'?1:-1;
   if(e.key==='ArrowRight')set(width+step*grow);else if(e.key==='ArrowLeft')set(width-step*grow);else if(e.key==='Home')set(initial);else return;
   e.preventDefault();store();
 };
 handle.onpointerdown=e=>{
   e.preventDefault();handle.setPointerCapture(e.pointerId);const x0=e.clientX,w0=width;handle.classList.add('da-dragging');
   handle.onpointermove=m=>set(w0+(m.clientX-x0)*(side==='left'?1:-1));
   handle.onpointerup=()=>{handle.onpointermove=null;handle.onpointerup=null;handle.classList.remove('da-dragging');store()};
 };
 apply(width);return handle;
}

/* Recorded vs live. Live means a CAPE task MalTrace started in this browser session whose console is available;
   everything else is a recording of something that already happened. */
function daSessionKind(s){
 if(s.provenance==='observed'&&s.taskKey&&typeof liveConsole==='string'&&liveConsole)
   return {kind:'live',label:'Live session',note:'A CAPE task started from MalTrace in this browser session. The console shows the lab VM now; screenshots and events are what CAPE has reported so far.'};
 if(s.video)return {kind:'recorded',label:'Recorded session · local video',note:'A recording you opened from a file on this computer. It is not uploaded or stored, and MalTrace cannot verify where it came from.'};
 if(s.provenance==='recorded')return {kind:'recorded',label:'Recorded session',note:'A recording of a benign fixture run, declared by the file. It is not a CAPE run and not malware.'};
 if(s.provenance==='synthetic')return {kind:'recorded',label:'Recorded session · synthetic',note:'Invented demonstration evidence. No file was executed.'};
 return {kind:'recorded',label:'Recorded session · report',note:'A completed run, read from its report. Nothing is running now.'};
}
