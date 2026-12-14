'use strict';
// V43 investigation replay: steps through recorded events of a Sandbox session in time order.
// It replays recorded data; it is never presented as a live session. Untimed activity is listed, not placed on the timeline.

const rpCats=[['process','Process activity'],['api','Reported API events'],['network','Network observations'],['screenshot','Screenshots'],
 ['file','File activity'],['registry','Registry observations'],['finding','Findings']];
const rpSpeeds=[0.5,1,2,4],rpStepMs=900,rpStoreKey='maltrace.replay.v1';
let rpState={session:null,index:0,speed:1,timer:null,query:'',pid:'',hidden:new Set()};
const rpKey=s=>{
  const r=reports.find(r=>r.uid===s.uid);
  return r?'report:'+invLocation(r):s.uid?'uid:'+s.uid:'name:'+s.name;
};
function rpStore(){try{const v=JSON.parse(localStorage.getItem(rpStoreKey)||'{}');return v&&typeof v==='object'?v:{}}catch{return {}}}
function rpSave(s,fn){const all=rpStore(),k=rpKey(s);const cur=all[k]||{bookmarks:[],notes:{}};fn(cur);
 cur.bookmarks=[...new Set(cur.bookmarks)].slice(0,200);cur.notes=Object.fromEntries(Object.entries(cur.notes).filter(([,v])=>v).slice(0,500));
  all[k]=cur;const keys=Object.keys(all).filter(key=>key.startsWith('report:'));while(keys.length>40)delete all[keys.shift()];
 try{localStorage.setItem(rpStoreKey,JSON.stringify(all))}catch{}}
function replayAnnotations(s){
  const a=rpStore()[rpKey(s)];
  return {bookmarks:a?.bookmarks||[],notes:a?.notes||{}};
}
function rpSnapshot(s){
  if(rpState.session!==s)return null;
  return {query:rpState.query,pid:rpState.pid,hidden:[...rpState.hidden],speed:rpState.speed,event:rpState.event||rpState.restoreEvent};
}
function rpRestore(s,state){
  rpStop();
  rpState={session:s,index:0,timer:null,query:sbText(state?.query,200),pid:sbText(state?.pid,16),
    hidden:new Set((Array.isArray(state?.hidden)?state.hidden:[]).filter(name=>rpCats.some(([cat])=>cat===name))),
    speed:rpSpeeds.includes(state?.speed)?state.speed:1,restoreEvent:sbText(state?.event,300)};
}
function rpEvents(s){
 const timed=[],untimed=[];
 const push=(e)=>(e.key?timed:untimed).push(e);
 for(const p of s.processes||[])push({id:p.path,cat:'process',key:sbTime(p.first),time:p.first||'',label:'Process '+p.name+(p.pid!=null?' (PID '+p.pid+')':'')+' first seen',pid:p.pid,path:p.path});
 for(const e of s.events||[])push({id:e.path,cat:'api',key:e.key,time:e.time,label:e.api+' · '+e.status,pid:e.pid,actor:e.actor,path:e.path});
 for(const c of s.network?.connections||[])push({id:c.path,cat:'network',key:sbTime(c.time),time:c.time,label:c.protocol+' '+c.dst+(c.dport?':'+c.dport:''),path:c.path});
 for(const d of s.network?.dns||[])push({id:d.path,cat:'network',key:null,time:'',label:'DNS '+d.request,path:d.path});
 for(const h of s.network?.http||[])push({id:h.path,cat:'network',key:null,time:'',label:'HTTP '+(h.method||'')+' '+h.host+(h.uri||''),path:h.path});
  (s.frames||[]).forEach((f,i)=>push({id:'frame:'+(f.sha256?sbFrameId(f):i),cat:'screenshot',key:f.key||null,time:f.timestamp||'',
    label:'Screenshot '+f.number,pid:f.pid??null,frame:i,path:f.path||'Screenshot '+f.number}));
 for(const f of s.files||[])push({id:f.path,cat:'file',key:null,time:'',label:f.op+' '+f.value,path:f.path});
 for(const k of s.registry||[])push({id:k.path,cat:'registry',key:null,time:'',label:k.op+' '+k.value,path:k.path});
 const r=s.uid&&typeof reports!=='undefined'?reports.find(x=>x.uid===s.uid):null;
 for(const f of r?.findings||[])push({id:'finding:'+f.source+':'+f.id,cat:'finding',key:null,time:'',label:f.label,path:f.evidence});
 timed.sort((a,b)=>a.key.localeCompare(b.key)||a.id.localeCompare(b.id,'en',{numeric:true}));
 return {timed,untimed};
}
function rpStop(){clearInterval(rpState.timer);rpState.timer=null}
function sandboxReplayTab(s,panel){
 if(rpState.session!==s){rpStop();rpState={...rpState,session:s,index:0,query:'',pid:'',hidden:new Set()}}
 const {timed,untimed}=rpEvents(s);
  const visible=e=>!rpState.hidden.has(e.cat)&&(!rpState.pid||String(e.pid)===rpState.pid)&&(!rpState.query||(e.label+' '+e.path).toLowerCase().includes(rpState.query));
  const list=timed.filter(visible);
  if(rpState.restoreEvent){
    const index=list.findIndex(e=>e.id===rpState.restoreEvent);
    if(index<0)panel.append(el('p','muted','The previously selected replay event is unavailable under the restored filters.'));
    else rpState.index=index;
    rpState.restoreEvent='';
  }
  rpState.index=Math.min(rpState.index,Math.max(0,list.length-1));
  rpState.event=list[rpState.index]?.id;
  const ann=replayAnnotations(s);
 panel.append(el('p','sb-replay-banner','Replay of recorded data from '+(t=>t[0].toLowerCase()+t.slice(1))(sbProvenance[s.provenance]||'A report')+'. This is not a live session. Events are shown in recorded time order, one step at a time; the spacing between steps is not real time.'));
 // Controls
 const bar=el('div','toolbar rp-bar');
  const b=(label,fn,extra)=>{const x=sbButton(label);x.onclick=fn;if(extra)x.setAttribute('aria-label',extra);return x};
  const legacy=Object.entries(rpStore()).filter(([key])=>/^(uid|task|name):/.test(key));
  if(legacy.length)panel.append(b('Export unlinked V50 replay annotations',()=>download({
    schema:'maltrace/unlinked-replay-v1',
    note:'Old session IDs are not stable report identifiers. Match these bookmarks and notes to the original report manually.',
    entries:legacy.map(([,entry])=>entry)
  },'maltrace-unlinked-replay.json')));
 const playing=Boolean(rpState.timer);
 const go=i=>{rpState.index=Math.max(0,Math.min(list.length-1,i));renderSandboxWorkspace();$('rp-scrub')?.focus({preventScroll:true})};
 bar.append(b('Previous event',()=>go(rpState.index-1)),
   b(playing?'Pause':'Play',()=>{if(rpState.timer){rpStop();renderSandboxWorkspace();return}
     if(rpState.index>=list.length-1)rpState.index=0;
     rpState.timer=setInterval(()=>{if(!$('rp-scrub')||document.hidden||document.body.dataset.room!=='standard'){rpStop();if($('rp-scrub'))renderSandboxWorkspace();return}
       if(rpState.index>=list.length-1){rpStop();renderSandboxWorkspace();return}rpState.index++;renderSandboxWorkspace()},rpStepMs/rpState.speed);renderSandboxWorkspace()}),
   b('Next event',()=>go(rpState.index+1)));
 const speed=el('select');speed.setAttribute('aria-label','Playback speed');rpSpeeds.forEach(v=>speed.append(new Option(v+'×',String(v))));speed.value=String(rpState.speed);
  speed.onchange=()=>{rpState.speed=Number(speed.value);if(rpState.timer){rpStop();bar.querySelector('button:nth-child(2)').click()}sbRemember()};
 const scrub=el('input');scrub.type='range';scrub.id='rp-scrub';scrub.min='0';scrub.max=String(Math.max(0,list.length-1));scrub.value=String(rpState.index);
 scrub.setAttribute('aria-label','Timeline position');scrub.disabled=!list.length;scrub.oninput=()=>{rpStop();rpState.index=Number(scrub.value);renderSandboxWorkspace();$('rp-scrub')?.focus({preventScroll:true})};
 const fs=b('Fullscreen',()=>{const st=panel.querySelector('.rp-stage');if(document.fullscreenElement)document.exitFullscreen();else st?.requestFullscreen?.().catch(()=>{})});
 bar.append(speed,scrub,el('span','muted mono',list.length?(rpState.index+1)+' / '+list.length:'0 / 0'),fs);
 panel.append(bar);
 // Filters
 const fl=el('details','rp-filters');fl.append(el('summary','','Search and filter events'));
 const q=el('input');q.type='search';q.placeholder='Search events';q.setAttribute('aria-label','Search events');q.value=rpState.query;
  q.maxLength=200;
  q.onchange=()=>{rpState.query=sbText(q.value,200).toLowerCase();rpState.index=0;rpStop();renderSandboxWorkspace()};
 const proc=el('select');proc.setAttribute('aria-label','Process');proc.append(new Option('All processes',''));
 for(const p of s.processes||[])if(p.pid!=null)proc.append(new Option(p.name+' (PID '+p.pid+')',String(p.pid)));proc.value=rpState.pid;
 proc.onchange=()=>{rpState.pid=proc.value;rpState.index=0;rpStop();renderSandboxWorkspace()};
 fl.append(q,proc);
 for(const [c,label] of rpCats){const l=el('label');const cb=el('input');cb.type='checkbox';cb.checked=!rpState.hidden.has(c);
   cb.onchange=()=>{cb.checked?rpState.hidden.delete(c):rpState.hidden.add(c);rpState.index=0;rpStop();renderSandboxWorkspace()};
   const n=timed.filter(e=>e.cat===c).length+untimed.filter(e=>e.cat===c).length;l.append(cb,document.createTextNode(' '+label+' ('+n+')'));fl.append(l)}
 fl.open=Boolean(rpState.filtersOpen||rpState.query||rpState.pid||rpState.hidden.size);fl.addEventListener('toggle',()=>{rpState.filtersOpen=fl.open});
 panel.append(fl);
 // Stage: current event and synchronized screenshot
 const stage=el('div','rp-stage');
 const cur=list[rpState.index];
 if(!cur){stage.append(el('p','sb-unavailable',timed.length?'No timed event matches the current filters.':'Evidence unavailable: this session has no events with recorded timestamps to replay.'))}
 else{
   const card=el('div','rp-event');
   card.append(el('p','eyebrow',rpCats.find(([c])=>c===cur.cat)[1]),el('h4','',cur.label),
     el('p','mono',cur.time||'Time not recorded'),el('p','muted','Source field: '+cur.path+(cur.actor?' · '+cur.actor:'')));
   const mark=sbButton(ann.bookmarks.includes(cur.id)?'Remove bookmark':'Bookmark event');
   mark.onclick=()=>{rpSave(s,a=>{a.bookmarks=a.bookmarks.includes(cur.id)?a.bookmarks.filter(x=>x!==cur.id):[...a.bookmarks,cur.id]});renderSandboxWorkspace()};
   const note=el('textarea');note.rows=3;note.maxLength=2000;note.setAttribute('aria-label','Analyst note for this event');note.placeholder='Analyst note for this event';note.value=ann.notes[cur.id]||'';
    note.oninput=()=>rpSave(s,a=>{a.notes[cur.id]=note.value.trim().slice(0,2000)});
   card.append(mark,note);
   // Screenshot: documented link first, else nearest earlier capture by documented time.
   const frames=s.frames||[];let fi=cur.cat==='screenshot'?cur.frame:frames.findIndex(f=>f.event&&f.event===cur.path),why='';
   if(fi>=0&&cur.cat!=='screenshot')why='Documented for this event in the report.';
   if(fi<0&&cur.key){let best=-1;frames.forEach((f,i)=>{if(f.key&&f.key<=cur.key&&(best<0||f.key>frames[best].key))best=i});
     if(best>=0){fi=best;why='Nearest earlier capture by documented time ('+frames[best].timestamp+'). Not documented for this event.'}}
   const shot=el('figure','rp-shot');
   if(fi>=0&&frames[fi]){const f=frames[fi];const img=el('img');img.onerror=()=>{img.replaceWith(el('p','sb-unavailable','Evidence unavailable: this image could not be loaded.'))};img.src=f.src;img.alt='Screenshot '+f.number+(f.illustrative?' (illustrative)':'');
     const dl=el('dl','sb-fields');const add=(k,v)=>dl.append(el('dt','',k),el('dd','',v));
      add('Capture time',f.timestamp||'Not documented');add('Session',s.name);
     add('Source',f.provenance||'Not recorded');add('Synchronization',why||'Selected screenshot');
     const hash=el('dd','mono','Not computed');dl.append(el('dt','','Image SHA-256'),hash);
      const verify=sbButton('Verify image hash');verify.onclick=async()=>{try{hash.textContent=await sbVerifyFrame(f)}
        catch(error){hash.textContent=error.message||'Could not read the image'}};
     shot.append(img,dl,verify)}
   else shot.append(el('p','sb-unavailable',frames.length?'No screenshot is documented for this event or earlier in time.':'Evidence unavailable: no screenshots are loaded for this session.'));
   stage.append(card,shot);
 }
 panel.append(stage);
 // Event list (window around the current event) and bookmarks
 const lists=el('div','rp-lists');
 const win=el('ol','rp-window');const from=Math.max(0,rpState.index-12);win.start=from+1;
 list.slice(from,from+25).forEach((e,i)=>{const li=el('li',from+i===rpState.index?'rp-current':'');const bt=sbButton((e.time||'—')+' · '+e.label,'evidence-jump');
   if(from+i===rpState.index)bt.setAttribute('aria-current','step');bt.onclick=()=>go(from+i);li.append(bt);if(ann.bookmarks.includes(e.id))li.append(el('span','xc','Bookmarked'));if(ann.notes[e.id])li.append(el('span','xc','Note'));win.append(li)});
 const left=el('div');left.append(el('h4','','Timed events'),win);
 const right=el('div');right.append(el('h4','','Bookmarks'));
 const marks=ann.bookmarks.map(id=>timed.find(e=>e.id===id)||untimed.find(e=>e.id===id)).filter(Boolean);
 if(!marks.length)right.append(el('p','muted','No bookmarks yet.'));
 else{const ul=el('ul');marks.forEach(e=>{const li=el('li');const bt=sbButton(e.label,'evidence-jump');
   bt.onclick=()=>{const i=list.indexOf(e);if(i>=0)go(i);else{rpState.hidden.clear();rpState.query='';rpState.pid='';const j=timed.indexOf(e);if(j>=0)go(j)}};li.append(bt);ul.append(li)});right.append(ul)}
 lists.append(left,right);panel.append(lists);
 const un=el('details','rp-untimed');un.append(el('summary','','Recorded activity without timestamps ('+untimed.filter(visible).length+')'),
   el('p','muted','The report records these items without a time, so they are listed here and not placed on the timeline.'));
 const ul=el('ul');untimed.filter(visible).slice(0,300).forEach(e=>ul.append(el('li','',rpCats.find(([c])=>c===e.cat)[1]+' · '+e.label)));un.append(ul);panel.append(un);
}
