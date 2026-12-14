'use strict';

const ivTabKey='maltrace.investigation-tabs.v1';
// V54: the Sandbox room is part of Analysis · Dynamic (room "standard"); tabs saved for "sandbox" open there.
const ivRooms={compare:'#compare-title',standard:'#sandbox-title',expert:'#expert-title',encyclopedia:'#encyclopedia',sandbox:'#sandbox-title'};
const ivRoomLabels={compare:'Compare',standard:'Analysis · Dynamic',expert:'Analysis · Static',encyclopedia:'Encyclopedia',sandbox:'Analysis · Dynamic'};
const ivFilterIds=['mode','method','source-pool','public-query','reference-category','reference-platform','work-function-filter','string-filter'];
// Each room owns its own controls: a tab restores only those, so opening an Encyclopedia tab never resets Compare filters.
const ivRoomFilters={compare:ivFilterIds.slice(0,6),expert:['work-function-filter','string-filter']};
let ivTabs=null,ivTabPending=false,ivTabTimer,ivSession=null,ivSearchTimer,ivRequest=0,ivMatches=[],ivCursor=0,ivIndexDocuments;

function ivRoute(value,room){
  if(room==='encyclopedia'&&/^#encyclopedia\/[a-z0-9-]+$/i.test(value||'')&&encyclopediaRoute(value)?.id)return value;
  return ivRooms[room]||'#compare-title';
}
function ivTabRead(){
  let saved;try{saved=JSON.parse(localStorage.getItem(ivTabKey)||'{}')}catch{}
  const cleanup=list=>(Array.isArray(list)?list:[]).slice(0,12).filter(row=>row&&Object.hasOwn(ivRooms,row.room)&&typeof row.id==='string').map(row=>({
    id:invText(row.id,40),name:invText(row.name,120),room:row.room==='sandbox'?'standard':row.room,route:ivRoute(row.route,row.room==='sandbox'?'standard':row.room),pinned:row.pinned===true,
    scroll:Number.isFinite(row.scroll)?Math.max(0,Math.min(row.scroll,1000000)):0,query:invText(row.query,12000),reference:invText(row.reference,12000),
    view:row.view==='detailed'?'detailed':'overview',caseId:invText(row.caseId,40),publicRef:/^S\d{4}$/.test(row.publicRef)?row.publicRef:'',
     filters:Object.fromEntries(ivFilterIds.map(id=>[id,invText(row.filters?.[id],160)])),
     rank:invText(row.rank,12000),finding:invText(row.finding,100),
     sandbox:row.sandbox&&typeof row.sandbox==='object'?row.sandbox:null
  }));
  return {open:cleanup(saved?.open),closed:cleanup(saved?.closed).slice(0,6),last:invText(saved?.last,40)};
}
const ivTabState=()=>ivTabs??=ivTabRead();
function ivTabSave(){
  try{localStorage.setItem(ivTabKey,JSON.stringify(ivTabState()));ivTabPending=false}
  catch{ivTabPending=true;invNotice('Investigation tabs could not be saved in this browser.')}
}
function ivTabCapture(tab){
  if(document.body.dataset.room!==tab.room)return;
  tab.scroll=window.scrollY;
  tab.route=ivRoute(location.hash,tab.room);
  tab.filters=Object.fromEntries((ivRoomFilters[tab.room]||[]).map(id=>[id,$(id)?.value||'']));
   if(tab.room==='compare'){
     tab.view=compareView;
     tab.query=invLocation(reports.find(r=>r.uid===$('query').value));
     tab.reference=invLocation(reports.find(r=>r.uid===$('reference').value));
     tab.rank=invLocation(reports.find(r=>r.uid===selected));
     tab.finding=$('evidence-inspector')?.querySelector('select')?.value||'';
     tab.publicRef=/^S\d{4}$/.test($('reference').value)?$('reference').value:'';
   }
   if(tab.room==='standard'||tab.room==='sandbox'){
     const snapshot=sbSnapshot();
     if(snapshot)tab.sandbox=snapshot;
   }
}
function ivRemember(){
  if(!ivSession)return;
  clearTimeout(ivTabTimer);
  ivTabCapture(ivSession);ivTabPending=true;ivTabTimer=setTimeout(ivTabSave,200);
}
function ivTabDraw(){
  const {open,closed,last}=ivTabState(), bar=$('iv-tabs'), list=$('iv-tab-list');
  bar.hidden=!open.length&&!closed.length;
  list.replaceChildren(...open.map(tab=>{
    const item=el('div','iv-tab');
    const select=invButton(tab.name+(ivTabPending&&tab===ivSession?' · Unsaved':''),()=>ivTabOpen(tab),'button subtle');
    if(tab===ivSession)select.setAttribute('aria-current','page');
    const pin=invButton(tab.pinned?'Unpin':'Pin',()=>{
      tab.pinned=!tab.pinned;ivTabSave();ivTabDraw();
    });pin.setAttribute('aria-label',(tab.pinned?'Unpin ':'Pin ')+tab.name);
    const close=invButton('×',()=>{
      if(tab===ivSession){ivTabCapture(tab);ivSession=null}
      const state=ivTabState();state.open=state.open.filter(entry=>entry!==tab);state.closed=[tab,...closed].slice(0,6);
      if(state.last===tab.id)state.last=state.open[0]?.id||'';
      ivTabSave();ivTabDraw();
    });close.disabled=tab.pinned;close.setAttribute('aria-label','Close '+tab.name);
    item.append(select,pin,close);return item;
  }));
  $('iv-restore-tab').hidden=!closed.length;
  $('iv-last-tab').hidden=!last||ivSession?.id===last;
}
function ivTabAdd(){
  const room=document.body.dataset.room,state=ivTabState();
  if(!ivRooms[room]){invNotice('Open Compare, Analysis, Sandbox, or an Encyclopedia page to keep it as a tab.');return}
  if(state.open.length>=12){invNotice('Close an unpinned tab before opening another.');return}
  if(ivSession)ivTabCapture(ivSession);
  const c=invCase(), report=reports.find(r=>r.uid===$('query').value);
  const article=encyclopediaRoute(location.hash)?.id;
  const name=ivRoomLabels[room]+(room==='compare'&&report?' · '+report.name:room==='encyclopedia'&&article?' · '+article:'')+(c?' · '+c.name:'');
  const tab={id:crypto.randomUUID(),room,name:invText(name,120),pinned:false,caseId:c?.id||''};
  ivTabCapture(tab);state.open.push(tab);ivSession=tab;state.last=tab.id;ivTabSave();ivTabDraw();
}
function ivTabOpen(tab){
  if(!tab)return;
  if(ivSession&&ivSession!==tab)ivTabCapture(ivSession);
  ivSession=tab;ivTabState().last=tab.id;ivTabSave();ivTabDraw();
  if(tab.caseId&&invState().cases.some(c=>c.id===tab.caseId)){invState().active=tab.caseId;invSave()}
   const scroll=tab.scroll;
   if((tab.room==='standard'||tab.room==='sandbox')&&tab.sandbox){
     const r=sbResumeReport(tab.sandbox.report);
     if(r)sandboxSource={kind:'library',uid:r.uid,state:tab.sandbox,scroll};
     else{sandboxCurrent=null;sandboxSource=null;invNotice('The report saved in this tab is no longer available.')}
   }
  const restore=()=>{
    for(const id of ivRoomFilters[tab.room]||[]){const value=tab.filters?.[id];if($(id)&&value)$(id).value=value}
    if(tab.room==='compare'){
      const report=invReport(tab.query), reference=invReport(tab.reference);
      options(report?.uid||$('query').value);
      const id=reference?.uid||tab.publicRef;
      if([...$('reference').options].some(option=>option.value===id))$('reference').value=id;
       compareView=tab.view;selected=invReport(tab.rank)?.uid||null;render();
       const pick=$('evidence-inspector')?.querySelector('select');
       if(pick&&[...pick.options].some(option=>option.value===tab.finding)){
         pick.value=tab.finding;pick.onchange();
       }
    }
    requestAnimationFrame(()=>window.scrollTo({top:scroll,behavior:'instant'}));
  };
  if(location.hash!==tab.route){window.addEventListener('hashchange',restore,{once:true});location.hash=tab.route}
  else{syncRoom(true);restore()}
}

const ivCategories=['Reports','Findings','ATT&CK','Processes','Network','Timeline','Code','Notes','Encyclopedia'];
function ivIndexRows(){
  return ivIndexDocuments??=codeIndexList().then(({items})=>items.flatMap(index=>index.functions.map(fn=>({
    category:'Code',title:fn.name,detail:index.name+' · RVA 0x'+fn.rva,hash:index.sha256,
    reference:fn.instructions.map(line=>line.address).join(' '),route:'#expert-title',rva:fn.rva,
    source:'Local static inspection',date:index.indexedAt
  })))).catch(()=>[]);
}
function ivSearchValue(){
  const text=$('iv-search-query').value.trim().toLowerCase(), terms=text.split(/\s+/).filter(Boolean);
  const filters=Object.fromEntries(['category','severity','source','availability','relation','from','to'].map(name=>[name,$('iv-search-'+name).value]));
  return {text,terms,filters};
}
async function ivSearch(){
  const request=++ivRequest, {terms,filters}=ivSearchValue();
  if(!terms.length&&!Object.values(filters).some(Boolean)){ivMatches=[];ivShowMatches('Enter a search term or choose a filter.');return}
  const matches=[], limit=100;
  const ref=reports.find(r=>r.uid===$('reference').value), query=reports.find(r=>r.uid===$('query').value);
  const comparable=ref&&query?new Set(ref.findings.map(f=>key(f))):null;
  const add=entry=>{
    const {category,title,detail='',source='',severity='',date='',relation='',availability='available'}=entry;
    const day=typeof date==='string'?date.slice(0,10):'';
    if(matches.length>=limit||filters.category&&category!==filters.category||filters.severity&&severity!==filters.severity||
      filters.source&&source!==filters.source||filters.availability&&availability!==filters.availability||
      filters.relation&&relation!==filters.relation||(filters.from||filters.to)&&!day||
      filters.from&&day<filters.from||filters.to&&day>filters.to)return;
    if(terms.every(term=>[title,detail,entry.reference,source,severity,entry.hash].join(' ').toLowerCase().includes(term)))matches.push(entry);
  };
  const workspace=$('iv-search-dialog').dataset.scope;
  if(workspace!=='encyclopedia'){
    for(const [i,r] of reports.entries()){
      if(request!==ivRequest)return;
      if(i&&i%12===0){await new Promise(resolve=>setTimeout(resolve,0));if(request!==ivRequest)return}
      if(matches.length>=limit)break;
      if(workspace==='compare'&&r!==query&&r!==ref)continue;
      if((workspace==='sandbox'||workspace==='standard')&&r.uid!==(workspace==='sandbox'?sandboxCurrent?.uid:activeRun))continue;
      const common={report:invLocation(r),hash:r.sha256,source:r.demo||r.synthetic?'Synthetic':reportSourceLabel(r.analysis?.source||'file-import'),
        severity:assess(r).level,date:r.analysis?.completedAt||r.analysis?.importedAt,route:'#compare-title'};
      add({...common,category:'Reports',title:r.name,detail:r.sha256||'No sample SHA-256 reported',availability:r.sha256?'available':'unavailable'});
      const note=sessionReviews[reviewId(r)]?.note;
      if(note)add({...common,category:'Notes',title:r.name+' · analyst note',detail:note});
      for(const f of r.findings){
        const kind=f.id.startsWith('attack-')?'ATT&CK':'Finding';
        const peer=r===query?ref:r===ref?query:null;
        const relation=r===query&&comparable?comparable.has(key(f))?'matched':'unique':
          r===ref&&query?query.findings.some(q=>key(q)===key(f))?'matched':'unique':'';
        add({...common,category:kind==='Finding'?'Findings':kind,kind,title:f.label,detail:f.evidence,reference:f.id,
          locator:key(f),peer:invLocation(peer),relation,availability:f.evidenceState==='unavailable'?'unavailable':'available'});
        if(f.code)add({...common,category:'Code',kind:'Finding',title:f.code.function||f.label,detail:[f.code.address,f.code.assembly,f.code.pseudocode].join('\n').slice(0,1600),
          reference:f.id,locator:key(f),peer:invLocation(peer),relation});
      }
      for(const [category,kind,rows,name,detail] of [
        ['Processes','Process',r.telemetry?.processes,p=>p.name,p=>'PID '+p.pid+' · Parent '+(p.ppid??'unavailable')],
        ['Network','Network',r.telemetry?.records,n=>n.target,n=>[n.protocol,n.port,n.kind].filter(Boolean).join(' · ')],
        ['Timeline','Timeline',r.telemetry?.timeline,e=>e.api,e=>[e.time,e.actor,e.outcome].filter(Boolean).join(' · ')]
      ])for(const row of rows||[])add({...common,category,kind,title:name(row)||kind,detail:detail(row),locator:row.path,reference:row.path,route:'#sandbox-title',date:row.time||common.date});
    }
    if(!workspace||workspace==='expert'||workspace==='compare'){
      if(!filters.category||filters.category==='Code'){
        const indexed=await ivIndexRows();if(request!==ivRequest)return;
        for(const row of indexed){if(matches.length>=limit)break;add(row)}
      }
    }
  }
  if(!workspace||workspace==='encyclopedia'){
    for(const record of encyclopedia){
      const group={category:'Encyclopedia',article:record.id,source:'MITRE ATT&CK'};
      add({...group,title:record.name,detail:[record.aliases,record.summary,record.platform].join(' · '),reference:record.uid});
      for(const technique of built.find(profile=>profile.uid===record.uid)?.entries||[])
        add({...group,category:'ATT&CK',title:technique[1]+' · '+record.name,reference:technique[0],technique:technique[0]});
    }
  }
  if(!workspace)for(const c of invState().cases){
    const note={category:'Notes',caseId:c.id,source:'Analyst',date:c.updated};
    if(c.notes)add({...note,title:c.name,detail:c.notes});
    for(const card of c.evidence)add({...note,title:card.title,detail:[card.note,card.detail,...card.tags].join(' · '),reference:card.reference});
  }
  if(request!==ivRequest)return;
  ivMatches=matches;ivCursor=0;ivShowMatches(matches.length>=limit?'Showing the first '+limit+' matches. Narrow the filters for more specific results.':matches.length?matches.length+' matching results.':'No matching results.');
}
function ivMark(text,terms){
  const plain=String(text||''), out=document.createDocumentFragment(), lower=plain.toLowerCase();
  let start=0;
  while(start<plain.length){
    let position=Infinity, length=0;
    for(const term of terms){const at=lower.indexOf(term,start);if(at>=0&&(at<position||at===position&&term.length>length)){position=at;length=term.length}}
    if(!Number.isFinite(position)){out.append(document.createTextNode(plain.slice(start)));break}
    out.append(document.createTextNode(plain.slice(start,position)),el('mark','cv-hit',plain.slice(position,position+length)));
    start=position+length;
  }
  return out;
}
function ivShowMatches(message){
  const list=$('iv-search-results'),{terms}=ivSearchValue();
  $('iv-search-status').textContent=message;
  $('iv-search-prev').disabled=$('iv-search-next').disabled=ivMatches.length<2;
  list.replaceChildren(...ivMatches.map((entry,index)=>{
    const li=el('li',''), button=invButton('',()=>ivGo(entry),'button subtle');button.dataset.result=String(index);
    button.append(ivMark(entry.title,terms));if(index===ivCursor)button.setAttribute('aria-current','true');
    const excerpt=el('p','muted');excerpt.append(ivMark([entry.category,entry.reference?.slice(0,130),entry.detail?.slice(0,180)].filter(Boolean).join(' · '),terms));
    li.append(button,excerpt);return li;
  }));
}
function ivGo(entry){
  $('iv-search-dialog').close();
  if(entry.article){
    location.hash='#encyclopedia/'+entry.article;
    if(entry.technique)requestAnimationFrame(()=>document.querySelector('[data-technique="'+CSS.escape(entry.technique.toUpperCase())+'"]')?.scrollIntoView({block:'center'}));
  }else if(entry.caseId){invState().active=entry.caseId;invSave();invOpen()}
  else if(entry.rva){
    location.hash='#expert-title';workView('functions',false);
    invNotice('Saved function: '+entry.title+' · '+entry.detail+'. Open the associated file to view its instructions.');
  }else invNavigate(entry);
}
function initInvestigationNavigation(){
  const dialog=$('iv-search-dialog'), form=$('iv-search-form');
  const open=scope=>{
    dialog.dataset.scope=scope;
    $('iv-search-title').textContent=scope?'Search this workspace':'Global search';
    if(!dialog.open)dialog.showModal();
    $('iv-search-query').focus();void ivSearch();
  };
  const step=delta=>{
    if(!ivMatches.length)return;
    const old=ivCursor;ivCursor=(ivCursor+ivMatches.length+delta)%ivMatches.length;
    const list=$('iv-search-results');list.querySelector('[data-result="'+old+'"]')?.removeAttribute('aria-current');
    const next=list.querySelector('[data-result="'+ivCursor+'"]');next.setAttribute('aria-current','true');next.focus();
  };
  $('iv-search-open').onclick=()=>open('');
  $('iv-search-close').onclick=()=>dialog.close();
  $('iv-search-prev').onclick=()=>step(-1);$('iv-search-next').onclick=()=>step(1);
  form.onsubmit=event=>{event.preventDefault();void ivSearch()};
  form.oninput=()=>{clearTimeout(ivSearchTimer);ivSearchTimer=setTimeout(ivSearch,130)};
  $('iv-search-reset').onclick=()=>{form.reset();void ivSearch()};
  $('iv-search-category').append(...ivCategories.map(name=>new Option(name,name)));
  document.addEventListener('maltrace:code-index',()=>{ivIndexDocuments=null});
  $('iv-keep-tab').onclick=ivTabAdd;
  $('iv-restore-tab').onclick=()=>{
    const state=ivTabState();if(state.open.length>=12){invNotice('Close a tab before restoring one.');return}
    const tab=state.closed.shift();if(tab){state.open.push(tab);ivTabOpen(tab)}
  };
  $('iv-last-tab').onclick=()=>ivTabOpen(ivTabState().open.find(tab=>tab.id===ivTabState().last));
  document.addEventListener('keydown',event=>{
    if((!event.ctrlKey&&!event.metaKey)||event.altKey)return;
    const key=event.key.toLowerCase();
    if(key!=='k'&&key!=='f'||document.querySelector('dialog[open]')&&!dialog.open||key==='f'&&event.target.closest?.('input,textarea,[contenteditable]')&&!dialog.open)return;
    event.preventDefault();open(key==='f'?document.body.dataset.room:'');
  });
  window.addEventListener('scroll',ivRemember,{passive:true});
   for(const type of ['change','click'])document.addEventListener(type,event=>{if(event.target.closest?.('main'))ivRemember()});
  window.addEventListener('pagehide',()=>{if(ivSession){ivTabCapture(ivSession);ivTabSave()}});
  window.addEventListener('hashchange',()=>{if(ivSession&&ivSession.room!==document.body.dataset.room){ivTabSave();ivSession=null;ivTabDraw()}});
   ivTabDraw();
   document.addEventListener('DOMContentLoaded',()=>{
     const state=ivTabState(),last=state.open.find(tab=>tab.id===state.last);
     if(last&&last.route===location.hash)ivTabOpen(last);
   },{once:true});
}
