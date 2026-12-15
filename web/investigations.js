'use strict';

const invKey='maltrace.investigations.v1';
const invKinds=['Assembly','Decompiled C','Process','Network','Screenshot','ATT&CK','Comparison','Timeline','Finding'];
const invStatuses=['Open','Investigating','Resolved','Archived'];
const invText=(value,limit=400)=>typeof value==='string'?value.trim().slice(0,limit):'';
const invTime=value=>typeof value==='string'&&Number.isFinite(Date.parse(value))?value:null;
const invTags=value=>[...new Set((Array.isArray(value)?value:String(value??'').split(',')).map(x=>invText(x,32)).filter(Boolean))].slice(0,12);
const invLocation=r=>r?r.demo?JSON.stringify(['built-in-demo',r.name]):invText(reviewId(r),12000):'';
const invReport=id=>reports.find(r=>invLocation(r)===id||r.demo&&reviewId(r)===id);
const invRoutes=['#compare-title','#code-evidence','#expert-title','#run-title','#sandbox-title','#encyclopedia'];
let invData=null,invUnsaved=false,invPending=null,invSaveTimer;

function invEvidence(raw){
  if(!raw||!invKinds.includes(raw.kind)||!invText(raw.title))return null;
  return {id:invText(raw.id,40),kind:raw.kind,title:invText(raw.title,160),detail:invText(raw.detail,2000),
    reference:invText(raw.reference,600),source:invText(raw.source,200),classification:invText(raw.classification,100),
    report:invText(raw.report,12000),peer:invText(raw.peer,12000),route:invRoutes.includes(raw.route)?raw.route:'#compare-title',
    locator:invText(raw.locator,250),finding:invText(raw.finding,120),side:['a','b'].includes(raw.side)?raw.side:null,
     image:/^\/(?:demo\/sandbox-frame-[12]\.png|fixtures\/(?:screens|recordings)\/[a-z0-9-]+\.png)$/.test(raw.image||'')?raw.image:null,
     imageHash:sha(raw.imageHash),
    note:invText(raw.note,2000),tags:invTags(raw.tags),included:raw.included!==false,confirmedAt:invTime(raw.confirmedAt),created:invTime(raw.created)};
}
function invRead(){
  try{
    const raw=JSON.parse(localStorage.getItem(invKey)||'{}');
    const cases=(Array.isArray(raw.cases)?raw.cases:[]).slice(0,40).filter(c=>c&&invText(c.id)&&invText(c.name)).map(c=>({
      id:invText(c.id,40),name:invText(c.name,100),status:invStatuses.includes(c.status)?c.status:'Open',
       notes:invText(c.notes,8000),tags:invTags(c.tags),created:invTime(c.created),updated:invTime(c.updated),
       search:invText(c.search,200),category:invKinds.includes(c.category)?c.category:'',
      reports:[...new Set((Array.isArray(c.reports)?c.reports:[]).slice(0,200).map(id=>invText(id,12000)).filter(Boolean))],
      evidence:(Array.isArray(c.evidence)?c.evidence:[]).slice(0,150).map(invEvidence).filter(e=>e?.id)
    }));
    return {active:invText(raw.active,40),cases};
  }catch{return {active:'',cases:[]}}
}
const invState=()=>invData??=invRead();
const invCase=()=>invState().cases.find(c=>c.id===invState().active);
function invNotice(text){$('inv-announcement').textContent=text;$('inv-visible-status').textContent=text}
function invSave(c){
  clearTimeout(invSaveTimer);invSaveTimer=undefined;
  if(c)c.updated=new Date().toISOString();
  try{localStorage.setItem(invKey,JSON.stringify(invState()));invUnsaved=false}
  catch{invUnsaved=true}
  invNotice(invUnsaved?'Browser storage is full or unavailable. Changes are in memory only.':'Saved in this browser.');
  document.dispatchEvent(new Event('maltrace:case-changed'));
}
function invAutosave(c){
  clearTimeout(invSaveTimer);
  invSaveTimer=setTimeout(()=>invSave(c),220);
}
function invButton(text,fn,style='button subtle'){
  const button=el('button',style,text);button.type='button';button.onclick=fn;return button;
}
function invInput(label,value,max,onchange,type='text'){
  const field=el('label','field',label),input=el(type==='textarea'?'textarea':'input');
  if(type!=='textarea')input.type=type;
  input.value=value||'';input.maxLength=max;
  if(type==='textarea')input.oninput=()=>onchange(input.value);
  else input.onchange=()=>onchange(input.value);
  field.append(input);return field;
}
function invIcon(name){
  const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
  svg.setAttribute('class','ph-icon');svg.setAttribute('viewBox','0 0 256 256');svg.setAttribute('aria-hidden','true');
  const use=document.createElementNS(svg.namespaceURI,'use');use.setAttribute('href','#ph-'+name);svg.append(use);return svg;
}
function invAdd(raw){
  const c=invCase();
  if(!c||c.status==='Archived'){
    invPending=raw;invOpen();
    invNotice('Create or select an open case to save the selected evidence.');
    return;
  }
  const candidate=invEvidence(raw);
  if(!candidate)return;
  if(c.evidence.some(e=>e.kind===candidate.kind&&e.route===candidate.route&&e.report===candidate.report&&e.locator===candidate.locator&&
    e.reference===candidate.reference&&e.detail===candidate.detail&&e.side===candidate.side&&e.source===candidate.source)){
    invNotice('This source evidence is already on the board.');return;
  }
  if(c.evidence.length>=150){invNotice('This case already contains 150 evidence cards.');return}
  if(candidate.report&&!c.reports.includes(candidate.report)){
    if(c.reports.length>=200){invNotice('This case already links 200 reports.');return}
    c.reports.push(candidate.report);
  }
  c.evidence.push({...candidate,id:crypto.randomUUID(),created:new Date().toISOString()});
  invSave(c);
  invNotice(invUnsaved?'Evidence added in memory only.':'Evidence added to '+c.name+'.');
  if($('investigation-dialog').open)invRender();
}
function invBookmark(raw,report){
  const source=report?{report:invLocation(report),source:report.name+' · '+(report.provenance||'reported'),
    classification:report.demo||report.synthetic?'Synthetic':null}:null;
  const evidence={...source,...raw,classification:source?.classification||raw.classification||'Source excerpt'};
  const label=evidence.kind==='Finding'||evidence.kind==='ATT&CK'?'Add finding to case':'Add '+evidence.kind.toLowerCase()+' to case';
  const button=invButton(label,()=>invAdd(evidence));
  button.classList.add('inv-bookmark');button.dataset.invKind=evidence.kind;
  button.dataset.invLocator=evidence.locator||'';
  button.dataset.invSide=evidence.side||'';
  return button;
}
function invNavigate(entry){
  const r=entry.route==='#sandbox-title'?sbResumeReport(entry.report):invReport(entry.report),peer=invReport(entry.peer);
  if(entry.report&&!r){invNotice('The original report is no longer in this library. The saved source excerpt is still available.');return false}
  const route=invRoutes.includes(entry.route)?entry.route:'#compare-title';
  if(route==='#sandbox-title'&&r){
     sandboxSource={kind:'library',uid:r.uid,entry};
     renderSandboxWorkspace();
  }else if(r){
    if(peer&&peer!==r){
      $('source-pool').value='mine';options(r.uid);$('reference').value=peer.uid;$('mode').value='all';$('attack-only').checked=false;
      compareView='detailed';selected=peer.uid;render();
      if(entry.kind==='Finding'||entry.kind==='ATT&CK'||entry.finding)inspectFinding(entry.finding||entry.locator);
    }else{
      $('source-pool').value='mine';options(r.uid);compareView='detailed';selected=null;render();
    }
  }
  const targetDialog=$('investigation-dialog');if(targetDialog.open)targetDialog.close();
  if(location.hash!==route)location.hash=route;
  else syncRoom(true);
  requestAnimationFrame(()=>{
    const matching=[...document.querySelectorAll('.inv-bookmark')].find(button=>
      button.dataset.invKind===entry.kind&&button.dataset.invLocator===entry.locator&&button.dataset.invSide===(entry.side||'')&&button.getClientRects().length);
    if((entry.kind==='Assembly'||entry.kind==='Decompiled C')&&typeof codeHlLocateInvestigation==='function'&&codeHlLocateInvestigation(entry))return;
    if(matching){matching.scrollIntoView({block:'center'});matching.focus({preventScroll:true})}
    else if(entry.locator)invNotice('Opened the source workspace. The exact item is unavailable in the current view.');
  });
  return true;
}
function invOpen(){
  invRender();
  if(!$('investigation-dialog').open)$('investigation-dialog').showModal();
  $('investigation-title').focus();
}
function invCreate(event){
  event.preventDefault();
  const state=invState(), field=$('inv-name'), name=invText(field.value,100);
  if(!name)return;
  if(state.cases.length>=40){invNotice('This browser already holds 40 cases.');return}
  const time=new Date().toISOString(), c={id:crypto.randomUUID(),name,status:'Open',notes:'',tags:[],reports:[],evidence:[],created:time,updated:time};
  state.cases.push(c);state.active=c.id;field.value='';invSave(c);invRender();
}
function invRows(c){
   const out=$('inv-board'), term=(c.search||'').toLowerCase();
  out.replaceChildren();
  c.evidence.forEach((item,index)=>{
     if(c.category&&item.kind!==c.category||term&&![item.title,item.detail,item.reference,item.note,...item.tags].join(' ').toLowerCase().includes(term))return;
    const card=el('article','compare-block inv-card');
    card.append(el('h3','',item.title),el('p','muted',[item.kind,item.classification,item.source,item.reference].filter(Boolean).join(' · ')));
    if(item.detail)card.append(el('pre','evidence-excerpt',item.detail));
    const readonly=c.status==='Archived', fields=el('div','settings-fields');
    fields.append(invInput('Evidence note',item.note,2000,value=>{item.note=invText(value,2000);invAutosave(c)},'textarea'),
      invInput('Evidence tags',item.tags.join(', '),420,value=>{item.tags=invTags(value);invSave(c)}));
    if(readonly)fields.querySelectorAll('input,textarea').forEach(field=>{field.readOnly=true});
    const include=el('label','');const tick=el('input');tick.type='checkbox';tick.checked=item.included;tick.disabled=readonly;
    tick.onchange=()=>{item.included=tick.checked;invSave(c)};include.append(tick,document.createTextNode(' Include in report'));
    const confirmLabel=el('label','');const confirmed=el('input');confirmed.type='checkbox';confirmed.checked=Boolean(item.confirmedAt);confirmed.disabled=readonly;
    confirmed.onchange=()=>{item.confirmedAt=confirmed.checked?new Date().toISOString():null;invSave(c)};
    confirmLabel.append(confirmed,document.createTextNode(' Analyst-confirmed evidence (annotation only)'));
    const buttons=el('div','toolbar');buttons.append(invButton('Go to source',()=>invNavigate(item)));
    for(const direction of [-1,1]){
      const button=invButton(direction<0?'Move up':'Move down',()=>{
        [c.evidence[index],c.evidence[index+direction]]=[c.evidence[index+direction],c.evidence[index]];
        invSave(c);invRows(c);
      });
      button.disabled=readonly||!c.evidence[index+direction];buttons.append(button);
    }
    const remove=invButton('Remove from board',()=>{c.evidence.splice(index,1);invSave(c);invRows(c)});
    remove.disabled=readonly;buttons.append(remove);
    const annotations=el('div','toolbar');annotations.append(include,confirmLabel);
    card.append(fields,annotations,buttons);out.append(card);
  });
  if(!out.children.length)out.append(el('p','muted',c.evidence.length?'No saved evidence matches these filters.':'Use “Add … to case” in an evidence viewer to start this board.'));
}
function invRender(){
  const state=invState(),c=invCase(), pick=$('inv-case');
  pick.replaceChildren(new Option('Select a case',''),...state.cases.map(x=>new Option(x.name+' · '+x.status,x.id)));pick.value=c?.id||'';
  $('inv-case-content').hidden=!c;
  $('inv-save-pending').hidden=!invPending||!c||c.status==='Archived';
   if(!c)return;
   $('inv-search').value=c.search||'';
   $('inv-filter').value=c.category||'';
  const archived=c.status==='Archived', details=$('inv-case-details');
  const status=el('label','field','Case status'),statusSelect=el('select');
  for(const value of invStatuses)statusSelect.append(new Option(value,value));
  statusSelect.value=c.status;statusSelect.disabled=archived;
  statusSelect.onchange=()=>{c.status=statusSelect.value;invSave(c);invRender()};
  status.append(statusSelect);
  details.replaceChildren(invInput('Case name',c.name,100,value=>{
    c.name=invText(value,100)||c.name;invSave(c);pick.options[pick.selectedIndex].textContent=c.name+' · '+c.status;
  }),status,invInput('Case tags',c.tags.join(', '),420,value=>{c.tags=invTags(value);invSave(c)}),
  invInput('Analyst notes',c.notes,8000,value=>{c.notes=invText(value,8000);invAutosave(c)},'textarea'));
  details.querySelectorAll('input,textarea').forEach(input=>{input.readOnly=archived});
  $('inv-archive').textContent=archived?'Reopen case':'Archive case';
  $('inv-stamp').textContent='Created '+(c.created||'unavailable')+' · Last saved '+(c.updated||'unavailable');
  const attach=$('inv-report');attach.replaceChildren(...reports.filter(r=>!c.reports.includes(invLocation(r))).map(r=>new Option(reportLabel(r),invLocation(r))));
  attach.disabled=$('inv-attach').disabled=archived||!attach.options.length;
  $('inv-report-list').replaceChildren(...c.reports.map(id=>{
    const r=invReport(id),row=el('li','');
    if(r)row.append(invButton(reportLabel(r),()=>invNavigate({report:id,route:'#compare-title'})));
    else row.append(el('span','muted','Linked report unavailable'));
    const remove=invButton('Unlink report',()=>{c.reports=c.reports.filter(key=>key!==id);invSave(c);invRender()});
    remove.disabled=archived;row.append(remove);return row;
  }));
  invRows(c);
}
function initInvestigations(){
  const dialog=$('investigation-dialog');
  $('inv-open').onclick=invOpen;
  $('inv-close').onclick=()=>dialog.close();
  dialog.addEventListener('close',()=>{if(invSaveTimer)invSave(invCase());$('inv-open').focus()});
  window.addEventListener('pagehide',()=>{if(invSaveTimer)invSave(invCase())});
  $('inv-create').onsubmit=invCreate;
  $('inv-case').onchange=()=>{invState().active=$('inv-case').value;invSave();invRender()};
  $('inv-archive').onclick=()=>{const c=invCase();c.status=c.status==='Archived'?'Open':'Archived';invSave(c);invRender()};
  $('inv-attach').onclick=()=>{
    const c=invCase(),id=$('inv-report').value;if(!id||c.reports.length>=200)return;
    c.reports.push(id);invSave(c);invRender();
  };
  $('inv-save-pending').onclick=()=>{const entry=invPending;invPending=null;if(entry)invAdd(entry)};
   $('inv-search').maxLength=200;
   $('inv-search').oninput=()=>{const c=invCase();c.search=invText($('inv-search').value,200);invRows(c);invAutosave()};
  for(const kind of invKinds)$('inv-filter').append(new Option(kind,kind));
   $('inv-filter').onchange=()=>{const c=invCase();c.category=$('inv-filter').value;invRows(c);invSave()};
  window.addEventListener('storage',event=>{
    if(event.key!==invKey||invUnsaved||invSaveTimer)return;
    invData=null;if(dialog.open)invRender();
  });
}
