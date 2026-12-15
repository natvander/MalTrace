'use strict';
// V40 Sandbox workspace. Everything shown here is read from a report or from screenshots the
// report's task produced. Nothing is inferred into an observation: missing data stays "unavailable".
// Raw reports are hydrated from verified local originals when available.

const sandboxSessions=new Map();          // report uid -> session
let sandboxPending=null;                  // raw report rendered in Analysis, waiting for its uid
let sandboxCurrent=null;
// V54: the investigation workspace is part of Analysis · Dynamic (room "standard"); the old Sandbox room is gone.
const sbActive=()=>document.body.dataset.room==='standard';
const sbLimits={calls:20000,events:5000,rows:100,frames:48,frameBytes:6*1024*1024};
const sbThumbs=new Map();                 // image URL -> thumbnail object URL (cached, bounded)
const sbText=(v,n=300)=>typeof v==='string'?v.trim().slice(0,n):Number.isFinite(v)?String(v):'';
const sbPid=v=>Number.isSafeInteger(v)&&v>=0?v:null;
const sbTime=v=>{
 const m=sbText(v,60).match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,](\d{1,6}))?/);
 return m?m[1]+' '+m[2]+'.'+(m[3]||'').padEnd(6,'0'):'';
};
const sbProvenance={
 synthetic:'Synthetic demonstration · no file was executed',
 observed:'Observed · CAPE lab task run from MalTrace',
 imported:'Reported · imported CAPE JSON (MalTrace cannot re-verify it)',
 remote:'Reported · retrieved from a remote CAPE-compatible server',
 excerpt:'Stored excerpt · bounded telemetry saved with the report',
 recorded:'Recorded benign session · the file declares a recording of harmless fixtures (not CAPE, not malware); MalTrace cannot re-verify it'
};

function sandboxSessionFromCape(raw,{name,demo=false,provenance}){
 const s={name:sbText(name,160)||'Unnamed report',demo,provenance:demo?'synthetic':provenance||'imported',raw,
   meta:[],processes:[],events:[],network:{connections:[],dns:[],http:[]},files:[],registry:[],
   frames:[],framesState:'none',framesNote:'',scanned:0,bounded:false,taskKey:null,uid:null,video:null};
 const info=obj(raw.info)?raw.info:{}, file=obj(raw.target?.file)?raw.target.file:{};
 const meta=(label,value,path)=>{const text=sbText(value,300);if(text)s.meta.push({label,value:text,path})};
 meta('Sample',file.name,'target.file.name');meta('SHA-256',sha(file.sha256)||'','target.file.sha256');
 meta('MD5',file.md5,'target.file.md5');meta('File type',file.type,'target.file.type');
 if(Number.isSafeInteger(file.size))meta('Size',file.size.toLocaleString('en-US')+' bytes','target.file.size');
 meta('Task ID',info.id,'info.id');meta('Started',info.started,'info.started');meta('Ended',info.ended,'info.ended');
 if(Number.isFinite(info.duration))meta('Duration',info.duration+' s','info.duration');
 meta('Analysis machine',info.machine?.name,'info.machine.name');meta('Package',info.package,'info.package');
 meta('CAPE version',info.version,'info.version');
 if(raw.demo?.synthetic===true)meta('Scenario',raw.demo.scenario||'Synthetic demonstration','demo.scenario');
 // Processes
 list(raw.behavior?.processes).slice(0,400).forEach((p,i)=>{
   if(!obj(p))return;
   const pid=sbPid(p.process_id??p.pid);
   const name=sbText(p.process_name??p.name,180);
   if(pid===null&&!name)return;
   s.processes.push({pid,ppid:sbPid(p.parent_id??p.ppid),name:name||'Unnamed process',index:i,
     command:sbText(p.environ?.CommandLine??p.command_line,500),module:sbText(p.module_path,300),
     first:sbText(p.first_seen,60),path:'behavior.processes['+i+']'});
 });
 // API events with timestamps, bounded
 scan: for(const proc of s.processes){
   const calls=list(raw.behavior.processes[proc.index]?.calls);
   for(const [ci,c] of calls.entries()){
     if(s.scanned>=sbLimits.calls){s.bounded=true;break scan}
     s.scanned++;
     if(!obj(c))continue;
     const api=sbText(c.api,120);if(!api)continue;
     if(s.events.length>=sbLimits.events){s.bounded=true;continue}
     s.events.push({key:sbTime(c.timestamp),time:sbText(c.timestamp,60),api,category:sbText(c.category,80)||'Uncategorized',
       pid:proc.pid,actor:proc.name+(proc.pid!==null?' · PID '+proc.pid:''),
       status:c.status===true?'Succeeded':c.status===false?'Failed':'Not reported',
       path:proc.path+'.calls['+ci+']'});
   }
 }
 s.events.sort((a,b)=>(a.key||'~').localeCompare(b.key||'~')||a.path.localeCompare(b.path,'en',{numeric:true}));
 // Network
 for(const key of ['tcp','udp'])list(raw.network?.[key]).slice(0,500).forEach((r,i)=>{
   if(!obj(r))return;
   s.network.connections.push({protocol:key.toUpperCase(),src:sbText(r.src,80),sport:sbText(r.sport,8),dst:sbText(r.dst,80),dport:sbText(r.dport,8),
     time:sbText(r.time,40),path:'network.'+key+'['+i+']'});
 });
 list(raw.network?.dns).slice(0,500).forEach((r,i)=>{
   if(!obj(r))return;
   const answers=list(r.answers).map(a=>sbText(a?.data,120)).filter(Boolean).slice(0,6).join(', ');
   s.network.dns.push({request:sbText(r.request,200),type:sbText(r.type,12),answers,path:'network.dns['+i+']'});
 });
 for(const key of ['http','https'])list(raw.network?.[key]).slice(0,500).forEach((r,i)=>{
   if(!obj(r))return;
   const code=r.status_code??r.response_code;
   s.network.http.push({method:sbText(r.method,12),host:sbText(r.host??r.dst,200),uri:sbText(r.uri??r.path,400),
     status:Number.isInteger(code)?String(code):'Not reported',path:'network.'+key+'['+i+']'});
 });
 // File and registry activity from the behavior summary
 const summary=obj(raw.behavior?.summary)?raw.behavior.summary:{};
 const collect=(target,fields)=>{for(const [field,op] of fields)list(summary[field]).slice(0,1000).forEach((v,i)=>{
   const text=sbText(v,500);if(text)target.push({op,value:text,path:'behavior.summary.'+field+'['+i+']'});
 })};
 collect(s.files,[['write_files','Written'],['file_written','Written'],['file_created','Created'],['delete_files','Deleted'],
   ['file_deleted','Deleted'],['read_files','Read'],['file_read','Read'],['files','Accessed'],['file_opened','Opened']]);
 collect(s.registry,[['write_keys','Written'],['regkey_written','Written'],['delete_keys','Deleted'],['regkey_deleted','Deleted'],
   ['read_keys','Read'],['regkey_read','Read'],['keys','Accessed'],['regkey_opened','Opened']]);
 // Screenshot metadata is used only when the report documents it (MalTrace "screenshots" extension).
 s.documentedShots=list(raw.screenshots).slice(0,sbLimits.frames).filter(obj).map((d,i)=>({
   number:Number.isSafeInteger(d.number)?d.number:i+1,timestamp:sbText(d.timestamp,60),key:sbTime(d.timestamp),
   pid:sbPid(d.process_id),event:sbText(d.event,200),note:sbText(d.note,200),path:'screenshots['+i+']'}));
 return s;
}

function sandboxSessionFromStored(r){
 const t=r.telemetry||{};
 const s={name:r.name,demo:r.demo,provenance:r.demo||r.synthetic?'synthetic':'excerpt',raw:null,meta:[],
   processes:list(t.processes).map((p,i)=>({pid:p.pid,ppid:p.ppid,name:p.name||'Unnamed process',index:i,command:'',module:'',first:'',path:p.path})),
   events:list(t.timeline).map(e=>({key:sbTime(e.time),time:e.time,api:e.api,category:'Not stored',pid:null,actor:e.actor,
     status:e.outcome==='success'?'Succeeded':e.outcome==='failure'?'Failed':'Not reported',path:e.path})),
   network:{connections:[],dns:[],http:[]},files:[],registry:[],frames:[],framesState:'none',framesNote:'',
    scanned:0,bounded:Boolean(t.truncated||t.timelineTruncated),documentedShots:r.screenshots||[],uid:r.uid,stored:true};
 for(const rec of list(t.records)){
   if(rec.kind==='dns')s.network.dns.push({request:rec.target,type:'',answers:'',path:rec.path});
   else if(rec.kind==='http'||rec.protocol?.startsWith('HTTP'))s.network.http.push({method:'',host:rec.target,uri:'',status:'Not stored',path:rec.path});
   else s.network.connections.push({protocol:rec.protocol,src:'',sport:'',dst:rec.target,dport:rec.port,time:rec.time,path:rec.path});
 }
 if(r.sha256)s.meta.push({label:'SHA-256',value:r.sha256,path:'sha256'});
 if(r.sample?.size)s.meta.push({label:'Size',value:Number(r.sample.size).toLocaleString('en-US')+' bytes',path:'sample.size'});
 if(r.analysis?.importedAt)s.meta.push({label:'Imported',value:r.analysis.importedAt,path:'analysis.importedAt'});
 if(r.analysis?.remote?.task)s.meta.push({label:'Remote task',value:String(r.analysis.remote.task),path:'analysis.remote.task'});
 return s;
}

// Called by Analysis after a report is rendered and its library entry exists.
function attachSandboxSession(uid){
 if(!sandboxPending)return;
 const r=reports.find(x=>x.uid===uid);
  const prov=sandboxPending.demo||r?.synthetic?'synthetic':sandboxPending.recorded?'recorded':r?.provenance==='cape-verified'?'observed':r?.provenance==='remote-retrieved'?'remote':'imported';
 const s=sandboxSessionFromCape(sandboxPending.raw,{name:sandboxPending.name,demo:sandboxPending.demo,provenance:prov});
 s.uid=uid;s.taskKey=sandboxPending.taskKey;
 sandboxPending=null;
  if(sandboxCurrent?.uid!==uid){sbStop();rpStop();sbState=sbDefaultState()}
  sbCacheSession(s);sandboxCurrent=s;
 sandboxLoadFrames(s);
 if(sbActive())renderSandboxWorkspace();
}

function sbCacheSession(s){
  sandboxSessions.delete(s.uid);
  sandboxSessions.set(s.uid,s);
  if(sandboxSessions.size>12){
    const [uid,old]=sandboxSessions.entries().next().value;
    for(const frame of old.frames)if(frame.temporary)URL.revokeObjectURL(frame.src);
    if(old.video)URL.revokeObjectURL(old.video.url);
    sandboxSessions.delete(uid);
  }
}

async function sandboxLoadFrames(s){
 if(s.demo&&s.raw){
   // Illustrative frames bundled with MalTrace. They are not sandbox evidence.
   const shots=s.documentedShots.length?s.documentedShots:[{number:1},{number:2}];
   s.frames=shots.slice(0,2).map((d,i)=>({...d,src:'/demo/sandbox-frame-'+(i+1)+'.png',illustrative:true,
     provenance:'Illustrative image · synthetic demonstration, not captured from a VM'}));
   s.framesState='ready';return;
 }
 if(!s.taskKey){
   s.framesState=s.documentedShots?.length?'metadata-only':'none';
   s.framesNote=s.documentedShots?.length?'The report documents screenshots, but the images are not available in MalTrace.':'';
   return;
 }
 s.framesState='loading';
 const path='/api/analysis/'+encodeURIComponent(s.taskKey)+'/screenshots';
 try{
   const gallery=await api(path,undefined,22000);
   const task=s.meta.find(m=>m.label==='Task ID')?.value;
   s.frames=list(gallery.frames).slice(0,sbLimits.frames).map((f,i)=>{
     const doc=s.documentedShots.find(d=>d.number===f.number)||{};
      return {...doc,number:f.number,src:path+'/'+i,provenance:'Captured by CAPE'+(task?' for task '+task:'')+' · sample SHA-256 matched the task report'};
   });
   s.framesState=s.frames.length?'ready':'none';
   s.framesNote=gallery.limited?'Some frames exceeded the gallery limits and are not shown.':'';
  }catch(err){s.framesState='error';s.framesNote='Screenshots unavailable. '+err.message}
  sbPreserveCape(reports.find(r=>r.uid===s.uid),s);
  if(sandboxCurrent===s&&sbActive())renderSandboxWorkspace();
}

function sandboxThumb(frame){
  const {src}=frame;
 if(sbThumbs.has(src))return Promise.resolve(sbThumbs.get(src));
 const job=(async()=>{
   try{
      const blob=sbImageBytes.get(frame)||await (await fetch(src)).blob();
     const bitmap=await createImageBitmap(blob);
     const scale=Math.min(1,320/bitmap.width), canvas=document.createElement('canvas');
     canvas.width=Math.max(1,Math.round(bitmap.width*scale));canvas.height=Math.max(1,Math.round(bitmap.height*scale));
     canvas.getContext('2d').drawImage(bitmap,0,0,canvas.width,canvas.height);bitmap.close?.();
     const small=await new Promise(ok=>canvas.toBlob(ok,'image/png'));
     return small?URL.createObjectURL(small):src;
   }catch{return src}
 })();
  if(sbThumbs.size>=96){const [old,url]=sbThumbs.entries().next().value;sbThumbs.delete(old);url.then(u=>{if(u!==old&&u.startsWith('blob:'))URL.revokeObjectURL(u)})}
 sbThumbs.set(src,job);return job;
}

// ---------- Rendering ----------
let sbPlayer=null,sbImportMessage='',sbLastSaved='',sbRestoreSequence=0;
function sbStop(){clearInterval(sbPlayer);sbPlayer=null}
const sbDefaultState=()=>({tab:'timeline',pid:null,page:0,frame:0,compare:[],selected:null,processCollapsed:false});
let sbState=sbDefaultState();
function sbButton(label,cls='button subtle'){const b=el('button',cls,label);b.type='button';return b}

const sbResumeKey='maltrace.sandbox-session.v1';
const sbAuroraId=JSON.stringify(['built-in-demo','Aurora Case · Complex demo']);
function sbResumeReport(id){
  const r=invReport(id);
  if(r||id!==sbAuroraId)return r;
  return complexDemoReport().sample;
}
function sbFrameId(f){return f?String(f.number)+(f.sha256?':'+f.sha256:''):''}
function sbSnapshot(){
  const s=sandboxCurrent;
  if(!s||s.restoring)return null;
  const r=reports.find(r=>r.uid===s.uid);
  if(!r?.saved&&!r?.demo)return null;
  return {report:invLocation(r),tab:sbState.tab,pid:sbState.pid,page:sbState.page,collapsed:sbState.processCollapsed,
     frame:sbState.selected?.missingFrame||sbFrameId(s.frames[sbState.frame]),compare:sbState.compare.map(i=>sbFrameId(s.frames[i])),
    path:sbState.selected?.path,kind:sbState.selected?.kind,replay:rpSnapshot(s),highlight:sbState.highlight};
}
function sbRemember(){
  const state=sbSnapshot();
  if(!state)return;
  const text=JSON.stringify(state);
  if(text===sbLastSaved)return;
  try{localStorage.setItem(sbResumeKey,text);sbLastSaved=text}catch{}
}
function sbApplySnapshot(s,state){
  if(!state)return;
  const tab=sbTabAlias[state.tab]||state.tab;if(sbTabs.some(([key])=>key===tab))sbState.tab=tab;
  sbState.pid=s.processes.some(p=>p.pid===state.pid)?state.pid:null;
  sbState.page=Number.isInteger(state.page)?Math.max(0,Math.min(200,state.page)):0;
  sbState.processCollapsed=state.collapsed===true;
  const find=id=>s.frames.findIndex(f=>id===sbFrameId(f)||id===String(f.number));
  const frame=find(state.frame);
  sbState.frame=Math.max(0,frame);
  sbState.compare=(Array.isArray(state.compare)?state.compare.slice(0,2):[]).map(find).filter(i=>i>=0);
  if(state.kind==='Screenshot'){
    if(frame>=0)sbSelectFrame(s,frame);
     else sbState.selected={title:'Selected screenshot unavailable',kind:'Screenshot',missingFrame:sbText(state.frame,90)};
  }else if(typeof state.path==='string'&&state.path){
    const row=[s.processes,s.events,s.network.connections,s.network.dns,s.network.http,s.files,s.registry,s.meta]
      .map(rows=>rows.find(item=>item.path===state.path)).find(Boolean);
    sbState.selected=row?{path:row.path,title:row.api||row.name||row.request||row.host||row.dst||row.value||row.label,
      kind:['Timeline','Process','Network'].includes(state.kind)?state.kind:null}:
      {title:'Selected evidence unavailable',path:sbText(state.path,250)};
  }
  sbState.highlight=sbText(state.highlight,250);
  rpRestore(s,state.replay);
}
async function sbRestoreEvidence(s,r,state,entry,scroll){
  const sequence=++sbRestoreSequence;
  let rebuilt;
  try{
    if(s.stored&&r.analysis?.integrity?.reportSha256){
      const saved=await loadOriginal(r.analysis.integrity.reportSha256);
      if(saved){
        const raw=JSON.parse(await saved.blob.text());
        if(obj(raw?.target?.file)&&(obj(raw.behavior)||Array.isArray(raw.signatures))){
          rebuilt=sandboxSessionFromCape(raw,{name:r.name,
            provenance:raw.recording?.kind==='benign-recording'?'recorded':r.synthetic?'synthetic':'imported'});
        }
      }
    }
  }catch{}
  if(sandboxCurrent!==s||sequence!==sbRestoreSequence)return;
  if(rebuilt)Object.assign(s,rebuilt,{uid:r.uid,stored:false});
  if(!s.frames.length){
    const archive=await sbLoadArchive(r);
    if(sandboxCurrent!==s||sequence!==sbRestoreSequence)return;
    s.frames=archive.frames;s.framesState=s.frames.length?'ready':s.documentedShots?.length?'metadata-only':'none';
    s.framesNote=archive.missing?'Some saved screenshots failed their integrity check and are unavailable.':
      !s.frames.length&&(s.documentedShots?.length||state?.frame)?archive.note||'Saved screenshots are unavailable.':'';
  }
  s.restoring=false;
  if(sandboxCurrent!==s)return;
  sbApplySnapshot(s,state);
  if(!entry||!sandboxLocateInvestigation(entry))renderSandboxWorkspace();
  if(Number.isFinite(scroll)&&sbActive())
    requestAnimationFrame(()=>window.scrollTo({top:scroll,behavior:'instant'}));
}

function renderSandboxWorkspace(){
 const root=$('sandbox-root');if(!root)return;
 if(sandboxSource?.kind==='library'){
    const {uid,state,entry,scroll}=sandboxSource;sandboxSource=null;
    const r=reports.find(x=>x.uid===uid);
    if(r){
      sbStop();rpStop();sbState=sbDefaultState();
      let s=sandboxSessions.get(uid);
      if(!s&&invLocation(r)===sbAuroraId){
        const {report}=complexDemoReport();
        s=sandboxSessionFromCape(report,{name:report.target.file.name,demo:true});
        s.uid=uid;sandboxLoadFrames(s);
        options($('query').value);
      }
      s??=sandboxSessionFromStored(r);
      sandboxCurrent=s;sbCacheSession(s);
      if((s.stored||!s.frames.length)&&r.saved&&!s.taskKey){
        // The requested section is shown at once; the rest of the saved state follows when the evidence is restored.
        const tab=sbTabAlias[state?.tab]||state?.tab;if(sbTabs.some(([k])=>k===tab))sbState.tab=tab;
        s.restoring=true;sbRestoreEvidence(s,r,state,entry,scroll);
      }else{
        sbApplySnapshot(s,state);
        if(entry&&sandboxLocateInvestigation(entry))return;
      }
    }
 }
 const s=sandboxCurrent;
 root.replaceChildren(sandboxToolbar(s));
 if(!s){
   const empty=el('section','panel pad sb-empty');
   empty.append(el('h2','','No session open'),
     el('p','muted','Open a session to investigate it here: start a run or open a demo above, import a CAPE JSON report, or open a saved report from Investigations.'),
     el('p','muted','Screenshots, recorded sessions and API events appear only when the report or its CAPE task provides them.'));
   root.append(empty);return;
 }
 const r=s.uid&&reports.find(x=>x.uid===s.uid);
 const kind=daSessionKind(s);
 // V54 Session overview: what this session is, whether it is live or recorded, and the file overview with reputation links.
 const head=el('section','panel pad sb-head sb-overview');head.setAttribute('aria-label','Session overview');
 const title=el('div','sb-overview-title');
 const badge=el('span','da-kind',kind.label);badge.dataset.kind=kind.kind;
 title.append(el('p','eyebrow',sbProvenance[s.provenance]||'Reported'),el('h2','',s.name),badge,el('p','muted sb-kind-note',kind.note));
 const actions=el('div','toolbar');
 if(r){
   const cmp=el('a','button primary','Compare this report');cmp.href='#compare-title';
   cmp.onclick=()=>{selected=null;options(s.uid);render()};actions.append(cmp);
 }
 const exp=sbButton('Export session evidence');exp.onclick=()=>sandboxExport(s);
 const prt=sbButton('Print or save as PDF');prt.onclick=()=>sandboxPrint(s);
 actions.append(exp,prt);head.append(title,actions);
  if(s.restoring)head.append(el('p','muted','Restoring locally saved evidence…'));
  else if(s.stored)head.append(el('p','muted','The original CAPE report is unavailable here. Showing the bounded telemetry saved with this report.'));
 const file=el('div','sb-file-overview');file.setAttribute('aria-label','File overview');
 const facts=el('section','compare-block flat-section sb-facts');facts.append(el('h3','section-title','File overview'));
 if(!s.meta.length)facts.append(el('p','muted','Evidence unavailable: no session metadata was reported.'));
 const dl=el('dl','sb-fields sb-meta');
 for(const m of s.meta)dl.append(el('dt','',m.label),el('dd','',m.value));
 facts.append(dl);
 const sha=r?.sha256||s.meta.find(m=>m.label==='SHA-256')?.value||null;
 file.append(facts,typeof intelReputation==='function'?intelReputation(sha):el('span'));head.append(file);
 const layout=el('div','sb-layout'+(sbState.processCollapsed?' sb-collapsed':''));
 const left=sbState.processCollapsed?el('span','sb-split-gap'):daResizable(layout,'process-panel','--sb-left',{side:'left',initial:260,min:180,max:520});
 layout.append(sandboxProcessPanel(s),left,sandboxStage(s),daResizable(layout,'inspector-panel','--sb-right',{side:'right',initial:300,min:220,max:560}),sandboxInspector(s));
  root.append(head,layout,sandboxTabs(s));
  sbRemember();
}

function sandboxToolbar(s){
 const bar=el('section','panel pad sb-sources');
 const input=el('input');input.type='file';input.accept='.json,application/json';input.hidden=true;input.id='sandbox-import-file';
 const imp=sbButton('Import CAPE report JSON','button'+(s?'':' primary'));imp.onclick=()=>input.click();
 const demo=sbButton('Open synthetic demo session');demo.onclick=()=>$('run-complex-demo').click()||sandboxAfterDemo();
 const status=el('p','status',sbImportMessage);status.id='sandbox-import-status';status.setAttribute('role','status');
 const say=text=>{sbImportMessage=text;$('sandbox-import-status').textContent=text};
 input.onchange=async()=>{
   const file=input.files[0];input.value='';if(!file)return;
   if(file.size>64*1024*1024){say('The report is larger than 64 MiB and was not opened.');return}
   try{
      const bytes=await file.arrayBuffer(),raw=JSON.parse(new TextDecoder().decode(bytes));
     if(!obj(raw)||!obj(raw.target?.file)||!(obj(raw.behavior)||Array.isArray(raw.signatures)))throw Error('This is not a CAPE report. The Sandbox workspace needs target.file and behavior.');
     const [normalized]=adapters(raw,file.name);
      const {ids:[uid],preserved}=await stageFileReports([normalized],bytes,file.name);
      const kept=persistLibrary();
      sandboxPending={raw,name:normalized.name,demo:raw.demo?.synthetic===true,recorded:raw.recording?.kind==='benign-recording'};
      attachSandboxSession(uid);refreshReports(uid);
      sbImportMessage='Opened '+file.name.slice(0,100)+'. Evidence is shown as reported; MalTrace did not run the file.'+
        (!kept?' Report could not be saved to this browser.':!preserved?' The original bytes could not be saved.':'');
      renderSandboxWorkspace();
   }catch(err){say(err instanceof SyntaxError?'The file is not valid JSON.':err.message)}
 };
 bar.append(el('h2','sb-sr','Session source'),imp,demo,input,status);
 bar.classList.add('toolbar');
 return bar;
}
function sandboxAfterDemo(){
 // The complex demo renders in Analysis; return to the Sandbox room and show its session.
 location.hash='#sandbox-title';renderSandboxWorkspace();
}

function sandboxProcessPanel(s){
 const panel=el('aside','panel pad sb-process');panel.setAttribute('aria-label','Process tree');
 const head=el('div','sb-panel-head');
 const toggle=sbButton(sbState.processCollapsed?'Show':'Hide','button subtle sb-small');
 toggle.setAttribute('aria-label',sbState.processCollapsed?'Show process panel':'Hide process panel');
 toggle.setAttribute('aria-expanded',String(!sbState.processCollapsed));
 toggle.onclick=()=>{sbState.processCollapsed=!sbState.processCollapsed;renderSandboxWorkspace()};
 head.append(el('h3','',sbState.processCollapsed?'':'Processes · '+s.processes.length),toggle);panel.append(head);
 if(sbState.processCollapsed)return panel;
 if(!s.processes.length){panel.append(el('p','muted','Evidence unavailable: the report lists no processes.'));return panel}
 const byPid=new Map(s.processes.filter(p=>p.pid!==null).map(p=>[p.pid,p]));
 const kids=new Map();
 for(const p of s.processes){const parent=byPid.get(p.ppid);if(parent&&parent!==p){if(!kids.has(parent))kids.set(parent,[]);kids.get(parent).push(p)}}
 const roots=s.processes.filter(p=>!byPid.get(p.ppid)||byPid.get(p.ppid)===p);
 const all=sbButton('All processes','sb-proc'+(sbState.pid===null?' active':''));
 all.onclick=()=>{sbState.pid=null;sbState.page=0;renderSandboxWorkspace()};
 const tree=el('ul','sb-tree');tree.setAttribute('role','tree');
 const seen=new Set();
 const add=(p,parent,depth)=>{
   if(seen.has(p)||depth>24)return;seen.add(p);
   const li=el('li');li.setAttribute('role','treeitem');
   const b=sbButton(p.name+(p.pid!==null?' · '+p.pid:''),'sb-proc'+(sbState.pid===p.pid&&p.pid!==null?' active':''));
   b.onclick=()=>{sbState.pid=p.pid;sbState.page=0;sbState.selected={title:p.name,path:p.path,fields:[['PID',p.pid],['Parent PID',p.ppid],['Command line',p.command],['Module',p.module],['First seen',p.first]]};renderSandboxWorkspace()};
   li.append(b);const children=kids.get(p)||[];
   if(children.length){const ul=el('ul');ul.setAttribute('role','group');children.forEach(c=>add(c,ul,depth+1));li.append(ul)}
   parent.append(li);
 };
 roots.forEach(p=>add(p,tree,0));
 panel.append(all,tree);
 if(s.processes.length>1){
   // Shown immediately; very large sessions keep the graph behind a disclosure to bound rendering work.
   const eager=s.processes.length<=150;
   const graph=el(eager?'section':'details',eager?'sb-graph flat-section':'sb-graph');graph.append(el(eager?'h3':'summary',eager?'section-title':'',eager?'Process graph':'Process graph ('+s.processes.length+' processes)'));
   const build=()=>{
     if(graph.dataset.ready)return;graph.dataset.ready='1';
     const nodes=s.processes.map(p=>({pid:p.pid,parent:p.ppid,name:p.name,index:p.index,children:[],owner:null}));
     const map=new Map(nodes.filter(n=>n.pid!==null).map(n=>[n.pid,n]));
     for(const n of nodes){const parent=map.get(n.parent);if(parent&&parent!==n&&!sbAncestor(parent,n)){n.owner=parent;parent.children.push(n)}}
     const label=n=>n.name+(n.pid!==null?' · PID '+n.pid:'');
     graph.append(processGraph(nodes.filter(n=>!n.owner),label,n=>n.owner?'Reported parent: '+label(n.owner):'No linked parent process.',
       path=>{sbState.selected={title:'Process',path};renderSandboxWorkspace()},()=>reports.find(r=>r.uid===s.uid),'Session process graph'));
   };
   if(eager)build();else graph.ontoggle=()=>{if(graph.open)build()};
   panel.append(graph);
 }
 return panel;
}
function sbAncestor(node,target){for(let c=node,i=0;c&&i<64;c=c.owner,i++)if(c===target)return true;return false}

function sandboxStage(s){
 const stage=el('section','panel sb-stage');stage.setAttribute('aria-label','Session display');
 const kind=daSessionKind(s),stageHead=el('div','sb-stage-head'),stageBadge=el('span','da-kind',kind.kind==='live'?'Live':'Recorded');
 stageBadge.dataset.kind=kind.kind;stageHead.append(el('h3','','Sandbox display'),stageBadge);stage.append(stageHead);
 const frames=s.frames||[];
 if(s.video){
   const fig=el('figure','sb-figure');const v=el('video');v.controls=true;v.src=s.video.url;v.preload='metadata';
   fig.append(v,el('figcaption','muted','Recorded session supplied by the analyst from '+s.video.name+'. Provenance is not verified by MalTrace.'));
   stage.append(fig);
 }else if(s.framesState==='ready'&&frames.length){
   sbState.frame=Math.min(sbState.frame,frames.length-1);
   const f=frames[sbState.frame];
   const fig=el('figure','sb-figure');fig.id='sandbox-stage-figure';
   const img=el('img');img.src=f.src;img.alt=(f.illustrative?'Illustrative demo frame ':'Screenshot ')+f.number;img.decoding='async';
   img.onerror=()=>{img.replaceWith(el('p','sb-unavailable','Evidence unavailable: this image could not be loaded.'))};
   const cap=el('figcaption');
   cap.append(el('strong','',(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number+' of '+frames.length),
     el('span','muted',' · '+(f.timestamp?'Captured '+f.timestamp:'Capture time not documented')+' · '+f.provenance));
   fig.append(img,cap);stage.append(fig);
   const bar=el('div','toolbar sb-player');
   const prev=sbButton('Previous frame'),next=sbButton('Next frame'),play=sbButton(sbPlayer?'Pause':'Play');
   const full=sbButton('Fullscreen');
   const range=el('input');range.type='range';range.min='0';range.max=String(frames.length-1);range.value=String(sbState.frame);
   range.setAttribute('aria-label','Frame');
   prev.disabled=sbState.frame===0;next.disabled=sbState.frame>=frames.length-1;
   const go=i=>{sbState.frame=Math.max(0,Math.min(frames.length-1,i));sbSelectFrame(s,sbState.frame);renderSandboxWorkspace()};
   prev.onclick=()=>go(sbState.frame-1);next.onclick=()=>go(sbState.frame+1);range.onchange=()=>go(Number(range.value));
   play.disabled=frames.length<2;
   play.onclick=()=>{
     if(sbPlayer){sbStop();renderSandboxWorkspace();$('sandbox-stage-figure')?.parentElement.querySelector('.sb-player button:nth-child(2)')?.focus();return}
     if(sbState.frame>=frames.length-1)sbState.frame=0;
     sbPlayer=setInterval(()=>{
       if(sandboxCurrent!==s||!sbActive()||document.hidden||sbState.frame>=frames.length-1){sbStop();renderSandboxWorkspace();return}
       sbState.frame++;sbSelectFrame(s,sbState.frame);renderSandboxWorkspace();
     },1400);
     renderSandboxWorkspace();
   };
   full.onclick=()=>fig.requestFullscreen?.().catch(()=>{});
   bar.append(prev,play,next,range,full,invBookmark({kind:'Screenshot',title:img.alt,source:s.name+' · '+f.provenance,
     classification:f.illustrative?'Synthetic':s.provenance,reference:f.event||f.path||img.alt,locator:String(f.number),
      route:'#sandbox-title',image:f.src,imageHash:f.sha256},reports.find(r=>r.uid===s.uid)));stage.append(bar);
   if(f.illustrative)stage.append(el('p','sb-label-synthetic','Synthetic demonstration · illustrative image, not observed sandbox evidence'));
 }else{
    const msg=s.framesState==='loading'?'Fetching screenshots from CAPE…':
      s.framesNote||'Evidence unavailable: no screenshots or recorded session for this report.';
   stage.append(el('p','sb-unavailable',msg));
   if(typeof liveConsole==='string'&&liveConsole&&s.provenance==='observed'){
     const link=el('a','button','Open CAPE console');link.href=liveConsole;link.target='_blank';link.rel='noopener noreferrer';stage.append(link);
   }
 }
 const local=el('div','toolbar sb-video');
 const input=el('input');input.type='file';input.accept='video/webm,video/mp4';input.hidden=true;
 const load=sbButton(s.video?'Replace recorded session':'Load recorded session video');load.onclick=()=>input.click();
 input.onchange=()=>{
   const file=input.files[0];input.value='';if(!file)return;
   if(!/^video\/(webm|mp4)$/.test(file.type)||file.size>512*1024*1024){alert('Choose a WebM or MP4 recording up to 512 MiB.');return}
   if(s.video)URL.revokeObjectURL(s.video.url);
   s.video={url:URL.createObjectURL(file),name:file.name.slice(0,120)};renderSandboxWorkspace();
 };
 local.append(load,input);
 if(s.video){const clear=sbButton('Close recording');clear.onclick=()=>{URL.revokeObjectURL(s.video.url);s.video=null;renderSandboxWorkspace()};local.append(clear)}
 stage.append(local,el('p','muted','Recorded sessions are opened locally from a file you choose and are not uploaded or stored.'));
 return stage;
}

function sbSelectFrame(s,i){
 const f=s.frames[i];if(!f)return;
  sbState.selected={title:(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number,path:f.path||'',kind:'Screenshot',
   fields:[['Captured',f.timestamp||'Not documented'],['Report',s.name],['Session',s.taskKey?'CAPE task session':s.provenance],
      ['Process',f.pid!==null&&f.pid!==undefined?'PID '+f.pid:'Not documented'],['Timeline event',f.event||'Not documented'],
      ['Image SHA-256',f.sha256],['Provenance',f.provenance]]};
}

function sandboxLocateInvestigation(entry){
  const s=sandboxCurrent;
  if(!s)return;
  const locate=rows=>rows.find(row=>row.path===entry.locator);
  if(entry.kind==='Screenshot'){
    const index=s.frames.findIndex(frame=>String(frame.number)===entry.locator&&(!entry.imageHash||frame.sha256===entry.imageHash));
    if(index<0)sbState.selected={title:'Bookmarked screenshot unavailable'};
    else{sbState.frame=index;sbSelectFrame(s,index)}
  }else if(entry.kind==='Process'){
    const item=locate(s.processes);if(!item)return;
    sbState.selected={title:item.name,path:item.path,kind:'Process',fields:[['PID',item.pid],['Parent PID',item.ppid]]};
  }else if(entry.kind==='Timeline'||entry.kind==='Network'){
    const rows=entry.kind==='Timeline'?s.events:[...s.network.connections,...s.network.dns,...s.network.http];
    const item=locate(rows);if(!item)return;
    sbState.tab=entry.kind==='Timeline'?'timeline':'network';
    sbState.selected={title:entry.title,path:item.path,kind:entry.kind,fields:[['Time',item.time],['Process',item.actor],['Target',item.dst||item.request||item.host]]};
  }else return;
  renderSandboxWorkspace();return true;
}

function sandboxInspector(s){
 const box=el('aside','panel pad sb-inspector');box.setAttribute('aria-label','Evidence inspector');
 box.append(el('h3','','Evidence inspector'));
 const sel=sbState.selected;
 if(!sel){box.append(el('p','muted','Select a process, event, connection or screenshot to see its source.'));}
 else{
   box.append(el('strong','',sel.title));
   const dl=el('dl','sb-fields');
   for(const [k,v] of sel.fields||[]){if(v===null||v===undefined||v==='')continue;dl.append(el('dt','',k),el('dd','',String(v)))}
   box.append(dl);
   if(sel.path){box.append(el('p','muted','Source field'),el('code','evidence-path',sel.path))}
   if(s.raw&&sel.path){
     const value=sel.path.replace(/\[(\d+)\]/g,'.$1').split('.').reduce((v,k)=>v!=null&&typeof v==='object'?v[k]:undefined,s.raw);
     if(value!==undefined){const text=JSON.stringify(value,null,2)||'';box.append(el('pre','report-value sb-raw',text.length>2400?text.slice(0,2400)+'\n… [excerpt truncated]':text))}
   }
 }
 const sev=el('div','sb-severity');
  const r=s.uid&&reports.find(x=>x.uid===s.uid);
  // V58: a selected finding opens the unified evidence inspector (one button here, not one per row).
  const fsel=sel?.findingKey&&r?r.findings.find(f=>f.source+':'+f.id===sel.findingKey):null;
  if(fsel&&typeof evInspect==='function'){const b=el('button','button subtle sb-ei-open','Open evidence inspector');b.type='button';b.onclick=()=>evInspect(r,fsel,{origin:'dynamic',opener:b});box.append(b)}
  if(sel?.kind&&sel.kind!=='Screenshot')box.append(invBookmark({kind:sel.kind,title:sel.title,reference:sel.path,locator:sel.path,
    detail:(sel.fields||[]).filter(([,value])=>value!==undefined&&value!==null).map(([name,value])=>name+': '+value).join('\n'),
    route:'#sandbox-title',classification:sbProvenance[s.provenance]||'Reported',source:s.name},r));
 sev.append(el('h4','','Severity assessment'));
 if(r&&typeof assess==='function'){
   const a=assess(r);
   sev.append(el('p','',a.level+' · rule strength: '+a.confidence),el('p','muted',a.rule+'. '+a.why));
 }else sev.append(el('p','muted','Not assessed: no report findings are attached to this session.'));
 sev.append(el('p','muted','Severity is separate from similarity and evidence coverage.'));
 box.append(sev);
 return box;
}

// V54: tabs follow the investigation sections. Older saved tab ids map to the section that now holds their evidence.
const sbTabs=[['timeline','API timeline'],['replay','Replay'],['graph','Evidence graph'],['network','Network and indicators'],['files','Files and registry'],
 ['findings','Findings'],['vulns','Vulnerabilities'],['related','Compare'],['summary','Investigation summary'],['screens','Screenshots']];
const sbTabAlias={dnshttp:'network',registry:'files',api:'timeline',meta:'summary'};
const sbProcName=e=>String(e.actor||'').replace(/ · PID \d+$/,'')||'Not attributed';
function sandboxTabs(s){
 const r=s.uid&&reports.find(x=>x.uid===s.uid)||null;
 if(sbTabAlias[sbState.tab])sbState.tab=sbTabAlias[sbState.tab];
 const wrap=el('section','panel pad sb-tabs');wrap.setAttribute('aria-label','Investigation sections');
 const list=el('div','toolbar sb-tablist');list.setAttribute('role','tablist');list.setAttribute('aria-label','Investigation sections');
 const counts={timeline:s.events.length+(s.frames||[]).filter(f=>f.key).length,network:s.network.connections.length+s.network.dns.length+s.network.http.length,
   files:s.files.length+s.registry.length,screens:(s.frames||[]).length,findings:r?r.findings.length:0,vulns:r?.vulnerabilities?.length||0,
   replay:s.events.filter(e=>e.key).length+(s.frames||[]).filter(f=>f.key).length,
   graph:s.processes.length+s.files.length+s.registry.length+s.network.connections.length+s.network.dns.length+s.network.http.length+(s.frames||[]).length};
 for(const [id,label] of sbTabs){
   const t=sbButton(label+(Object.hasOwn(counts,id)?' · '+counts[id]:''),'button subtle sb-tab');t.setAttribute('role','tab');t.id='sb-tab-'+id;
   t.setAttribute('aria-controls','sb-tabpanel');
   t.setAttribute('aria-selected',String(sbState.tab===id));t.tabIndex=sbState.tab===id?0:-1;
   t.onclick=()=>{sbState.tab=id;sbState.page=0;renderSandboxWorkspace();$('sb-tab-'+id)?.focus()};
   t.onkeydown=e=>{
     const i=sbTabs.findIndex(([x])=>x===id),n=e.key==='ArrowRight'?i+1:e.key==='ArrowLeft'?i-1:null;
     if(n===null)return;e.preventDefault();const next=sbTabs[(n+sbTabs.length)%sbTabs.length][0];
     sbState.tab=next;sbState.page=0;renderSandboxWorkspace();$('sb-tab-'+next)?.focus();
   };
   list.append(t);
 }
 const panel=el('div','sb-tabpanel');panel.id='sb-tabpanel';panel.setAttribute('role','tabpanel');panel.setAttribute('aria-labelledby','sb-tab-'+sbState.tab);
 wrap.append(list,panel);
 const filt=arr=>sbState.pid===null?arr:arr.filter(x=>x.pid===sbState.pid);
 const pidNote=sbState.pid!==null?el('p','muted','Filtered to PID '+sbState.pid+'. Choose All processes to clear.'):null;
 if(pidNote&&sbState.tab==='timeline')panel.append(pidNote);
 const table=(rows,cols,select)=>{
   if(!rows.length){panel.append(el('p','muted','Evidence unavailable: the report contains no entries for this view.'));return}
   const pages=Math.ceil(rows.length/sbLimits.rows);sbState.page=Math.min(sbState.page,pages-1);
   const shown=rows.slice(sbState.page*sbLimits.rows,(sbState.page+1)*sbLimits.rows);
   const scroll=el('div','workbench-scroll sb-table');const t=el('table');const head=el('tr');
   cols.forEach(([h])=>head.append(el('th','',h)));t.append(head);
   for(const row of shown){
     const tr=el('tr');if(row.marker)tr.className='sb-marker';
     if(sbState.highlight&&row.path===sbState.highlight)tr.classList.add('sb-hit');
     cols.forEach(([,get],ci)=>{const td=el('td');
       if(ci===0){const b=sbButton(String(get(row)||'—'),'evidence-jump');b.onclick=()=>select(row);td.append(b)}else td.textContent=String(get(row)??'');
       tr.append(td)});
     t.append(tr);
   }
   scroll.append(t);panel.append(scroll);
   if(pages>1){
     const nav=el('div','toolbar'),p=sbButton('Previous page'),n=sbButton('Next page');
     p.disabled=sbState.page===0;n.disabled=sbState.page>=pages-1;
     p.onclick=()=>{sbState.page--;renderSandboxWorkspace()};n.onclick=()=>{sbState.page++;renderSandboxWorkspace()};
     nav.append(p,n,el('span','muted','Page '+(sbState.page+1)+' of '+pages+' · '+rows.length+' entries'));panel.append(nav);
   }
 };
 const kindOf={timeline:'Timeline',network:'Network'};
 const pick=(title,row,fields,kind)=>{sbState.selected={title,path:row.path,fields,kind:kind||kindOf[sbState.tab]||null,...(kind==='Finding'?{findingKey:row.source+':'+row.id}:{})};renderSandboxWorkspace()};
 const heading=t=>panel.append(el('h4','sb-subhead',t));
 if(sbState.tab==='timeline'){
   // V54: one readable table for every recorded API call, with screenshot capture rows where the report documents a time.
   const events=filt(s.events).map(e=>({key:e.key,time:e.time||'',process:sbProcName(e),pid:e.pid,api:e.api,category:e.category,result:e.status,path:e.path}));
   const markers=(s.frames||[]).filter(f=>f.key&&(sbState.pid===null||f.pid===sbState.pid)).map(f=>({marker:true,key:f.key,time:f.timestamp,process:'Screenshot',pid:f.pid??null,
     api:'Screenshot '+f.number+' captured',category:'Screenshot',result:'Not reported',path:f.path||'frame-'+f.number,frame:s.frames.indexOf(f),frameNumber:f.number}));
   const untimed=events.filter(e=>!e.key).length;
   panel.append(daTimeline(events.concat(markers),{id:'session:'+(s.uid||s.name),report:r,label:'API call timeline',
     source:s.name+' · '+(sbProvenance[s.provenance]||'Reported'),classification:s.provenance==='synthetic'?'Synthetic':'Reported event',route:'#sandbox-title',
     notes:[s.bounded?'Bounded view: '+s.scanned.toLocaleString('en-US')+' calls inspected; later events are not shown.':'',
       markers.length?'Screenshot rows use capture times documented in the report.':'',untimed?untimed+' calls have no usable timestamp and sort last.':'',
       'Times, results and categories are shown as reported. Category colors group similar CAPE categories; they do not rate the call.'],
     selected:path=>path===sbState.highlight,
     onSelect:row=>{
       if(row.marker){sbState.frame=row.frame;sbSelectFrame(s,row.frame);sbState.highlight=row.path;renderSandboxWorkspace();return}
       const linked=(s.frames||[]).findIndex(f=>f.event&&f.event===row.path);
       if(linked>=0)sbState.frame=linked;
       sbState.highlight=row.path;
       pick(row.api,row,[['Time',row.time||'Not reported'],['Process',row.process+(row.pid!=null?' · PID '+row.pid:'')],['Category',row.category],['Result',row.result],['Linked screenshot',linked>=0?'Frame '+s.frames[linked].number:'None documented']],'Timeline');
     }}));
   // Calls per API (the former API events tab).
   const counts=new Map();for(const e of filt(s.events)){const k=e.api+'\u0000'+e.category;const c=counts.get(k)||{api:e.api,category:e.category,count:0,failed:0,path:e.path,pid:e.pid};c.count++;if(e.status==='Failed')c.failed++;counts.set(k,c)}
   if(counts.size){
     const d=el('details','sb-api-counts');d.append(el('summary','','Calls per API · '+counts.size+' APIs'));
     d.append(el('p','muted','Counts of API calls reported in the inspected process data. A call does not establish intent.'),
       workTable(['API','Category','Calls','Failed','First example'],[...counts.values()].sort((a,b)=>b.count-a.count).slice(0,200).map(c=>[c.api,c.category,String(c.count),String(c.failed),c.path])));
     panel.append(d);
   }
 }else if(sbState.tab==='network'){
   heading('Connections');
   table(s.network.connections,[['Destination',r=>r.dst+(r.dport?':'+r.dport:'')],['Protocol',r=>r.protocol],['Source',r=>r.src+(r.sport?':'+r.sport:'')],['Time',r=>r.time||'Not reported']],
     row=>pick('Connection',row,[['Protocol',row.protocol],['Destination',row.dst+(row.dport?':'+row.dport:'')],['Outcome','Reported packet activity; connection outcome not confirmed']],'Network'));
   heading('DNS');
   table(s.network.dns,[['Request',r=>r.request],['Type',r=>r.type],['Answers',r=>r.answers||'Not reported']],row=>pick('DNS lookup',row,[['Request',row.request],['Answers',row.answers||'Not reported']],'Network'));
   heading('HTTP');
   table(s.network.http,[['Host',r=>r.host],['Method',r=>r.method],['URI',r=>r.uri],['Status',r=>r.status]],row=>pick('HTTP request',row,[['Host',row.host],['URI',row.uri],['Status',row.status]],'Network'));
   panel.append(intelIndicators(r||{sha256:s.meta.find(m=>m.label==='SHA-256')?.value,uid:s.uid}));
 }else if(sbState.tab==='files'){
   heading('Files');
   table(s.files,[['Path',r=>r.value],['Operation',r=>r.op]],row=>pick('File activity',row,[['Operation',row.op],['Path',row.value]]));
   heading('Registry');
   table(s.registry,[['Key',r=>r.value],['Operation',r=>r.op]],row=>pick('Registry activity',row,[['Operation',row.op],['Key',row.value]]));
   panel.append(el('p','muted','File and registry entries come from the report’s behavior summary. The summary does not say which process made them.'));
 }else if(sbState.tab==='findings'){
   if(!r)panel.append(el('p','muted','Evidence unavailable: no report findings are attached to this session.'));
   else{
     panel.append(el('p','muted','Findings recorded in the report, with their evidence class. Select one to inspect it; a finding is a report statement, not verified behavior.'));
     table(r.findings.map((f,i)=>({...f,path:f.references?.[0]||'findings['+i+'] · '+f.id})),
       [['Finding',f=>f.label],['Type',f=>f.source==='static'?'Static':'Dynamic'],['ATT&CK',f=>f.id.startsWith('attack-')?f.id.slice(7).toUpperCase():'—'],
        ['Evidence class',f=>typeof evidenceClass==='function'?evidenceClass(r,f).label:'Reported'],['Evidence',f=>f.evidence]],
       f=>pick(f.label,f,[['Type',f.source==='static'?'Static':'Dynamic'],['Evidence',f.evidence],['ATT&CK',f.id.startsWith('attack-')?f.id.slice(7).toUpperCase()+' · '+(attackTechniqueCatalog[f.id.slice(7)]||''):'Not mapped'],
         ['Evidence class',typeof evidenceClass==='function'?evidenceClass(r,f).label+' · '+evidenceClass(r,f).why:'Reported']],'Finding'));
     panel.append(intelAttack(r));
   }
 }else if(sbState.tab==='vulns'){
   panel.append(intelVulnerabilities(r));
 }else if(sbState.tab==='related'){
   if(r){const c=el('a','button','Compare with My library and demo reports');c.href='#compare-title';c.onclick=()=>{$('source-pool').value='mine';selected=null;options(r.uid);render()};
     const m=el('a','button subtle','Compare with MITRE ATT&CK profiles');m.href='#compare-title';m.onclick=()=>{$('source-pool').value='built';selected=null;options(r.uid);references();render()};
     const bar=el('div','toolbar');bar.append(c,m);panel.append(bar)}
   panel.append(intelRelated(r));
 }else if(sbState.tab==='summary'){
   panel.append(sandboxSummary(s,r),intelDefense(r),intelSources(r));
 }else if(sbState.tab==='screens'){
   sandboxScreensTab(s,panel);
 }else if(sbState.tab==='replay'&&typeof sandboxReplayTab==='function'){
   sandboxReplayTab(s,panel);
 }else if(sbState.tab==='graph'&&typeof egView==='function'){
   const gr=r||{name:s.name,findings:[],demo:s.demo,synthetic:s.provenance==='synthetic',provenance:s.provenance};
   panel.append(el('p','muted','Relationships come only from the report: parent and child processes from reported PIDs, actors named in network records, and PIDs documented in screenshot metadata. Everything else is shown under its category, without implying cause.'),egView(egModel(gr,s),{title:'Session evidence graph'}).el);
 }
 return wrap;
}
// V54 Investigation summary: deterministic counts from the session, never a verdict.
function sandboxSummary(s,r){
 const box=el('section','compare-block flat-section sb-summary');box.setAttribute('aria-label','Investigation summary');
 box.append(el('h3','section-title','Investigation summary'));
 const kind=daSessionKind(s);
 const dl=el('dl','sb-fields');
 for(const [k,v] of [['Session',kind.label],['Processes',s.processes.length],['API calls shown',s.events.length+(s.bounded?' (bounded)':'')],
   ['Network records',s.network.connections.length+s.network.dns.length+s.network.http.length],['File and registry entries',s.files.length+s.registry.length],
   ['Screenshots',(s.frames||[]).length],['Findings',r?r.findings.length:'Not attached']])dl.append(el('dt','',k),el('dd','',String(v)));
 box.append(dl);
 if(r&&typeof assess==='function'){const a=assess(r);box.append(el('p','','Severity: '+a.level+' · rule strength: '+a.confidence+'. '+a.rule+'. '+a.why))}
 box.append(el('p','muted','The summary counts what the report contains. Missing activity does not establish that the file is safe, and a count does not establish intent.'));
 return box;
}

function sandboxScreensTab(s,panel){
 const frames=s.frames||[];
 if(!frames.length){
   panel.append(el('p','sb-unavailable',s.framesNote||'Evidence unavailable: no screenshots for this report.'));
   if(s.documentedShots?.length)panel.append(el('p','muted',s.documentedShots.length+' screenshots are documented in the report metadata only.'));
 }else{
   if(frames.some(f=>f.illustrative))panel.append(el('p','sb-label-synthetic','Synthetic demonstration · these illustrative images are not observed sandbox evidence.'));
   if(s.framesNote)panel.append(el('p','muted',s.framesNote));
   panel.append(el('p','muted','Select two screenshots to compare them side by side.'));
   const grid=el('div','sb-shots');
   frames.forEach((f,i)=>{
     const card=el('figure','sb-shot'+(i===sbState.frame?' active':''));
     const open=sbButton('','sb-shot-open');open.setAttribute('aria-label','Show '+(f.illustrative?'illustrative frame ':'screenshot ')+f.number+' in the session display');
     const img=el('img');img.alt='';img.loading='lazy';img.decoding='async';img.onerror=()=>{img.replaceWith(el('p','sb-unavailable','Evidence unavailable: this image could not be loaded.'))};
      sandboxThumb(f).then(u=>{img.src=u});
     open.append(img);open.onclick=()=>{sbState.frame=i;sbSelectFrame(s,i);if(f.event)sbState.highlight=f.event;renderSandboxWorkspace()};
     const cap=el('figcaption');
     cap.append(el('strong','',(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number),
       el('span','muted',f.timestamp?'Captured '+f.timestamp:'Capture time not documented'),
       el('span','muted',f.pid!=null?'Process PID '+f.pid:'Process not documented'),
       el('span','muted',f.event?'Event '+f.event:'No timeline event documented'));
     const pickLabel=el('label','sb-pick');const box=el('input');box.type='checkbox';box.checked=sbState.compare.includes(i);
     box.onchange=()=>{sbState.compare=box.checked?[...sbState.compare,i].slice(-2):sbState.compare.filter(x=>x!==i);renderSandboxWorkspace()};
     pickLabel.append(box,' Compare');
     cap.append(pickLabel);card.append(open,cap);grid.append(card);
   });
   panel.append(grid);
   if(sbState.compare.length===2){
     const [a,b]=sbState.compare.map(i=>frames[i]);
     const cmp=el('div','sb-side');cmp.setAttribute('aria-label','Screenshot comparison');
     for(const f of [a,b]){const fig=el('figure');const img=el('img');img.onerror=()=>{img.replaceWith(el('p','sb-unavailable','Evidence unavailable: this image could not be loaded.'))};img.src=f.src;img.alt=(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number;
       fig.append(img,el('figcaption','muted',(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number+' · '+(f.timestamp||'time not documented')));cmp.append(fig)}
     const full=sbButton('View comparison fullscreen');full.onclick=()=>cmp.requestFullscreen?.().catch(()=>{});
     panel.append(cmp,full);
   }
 }
  // Attach local images without uploading them or accepting URLs from a report.
 const input=el('input');input.type='file';input.accept='image/png,image/jpeg';input.multiple=true;input.hidden=true;
 const add=sbButton('Attach screenshot files');add.onclick=()=>input.click();
 input.onchange=async()=>{
    const files=[...input.files].slice(0,sbLimits.frames);input.value='';
    if(!files.length||s.attaching)return;
    s.attaching=true;
    const accepted=[];
    let size=0;
    for(const file of files){
      if(size+file.size>sbArchiveSessionBudget)continue;
      try{
        const blob=await sbImageBlob(file);
        if(!blob)continue;
        const number=Number(file.name.match(/(\d{1,6})\.(?:png|jpe?g)$/i)?.[1])||accepted.length+1;
        const doc=s.documentedShots?.find(d=>d.number===number)||{};
        const sha256=await hashBytes(await blob.arrayBuffer());
        if(accepted.some(frame=>frame.sha256===sha256&&frame.number===number))continue;
        accepted.push({...doc,number,origin:'analyst',fileName:sbText(file.name,80),sha256,blob});size+=blob.size;
      }catch{}
    }
    const r=reports.find(r=>r.uid===s.uid);
    s.framesNote=files.length>accepted.length?(files.length-accepted.length)+' files were skipped (unsupported, duplicate or above the screenshot limits).':'';
    if(accepted.length){
      accepted.sort((a,b)=>a.number-b.number);
      const saved=r?.saved&&await sbStoreFrames(r,accepted);
      if(saved){
        for(const f of s.frames)if(f.temporary)URL.revokeObjectURL(f.src);
        s.frames=(await sbLoadArchive(r)).frames;
        persistLibrary();
      }else if(!s.frames.length){
        s.frames=accepted.map(({blob,...frame})=>sbLocalFrame(blob,{...frame,temporary:true,provenance:sbArchiveSource(frame)}));
        s.framesNote+=' These images could not be saved and are available only until this session closes.';
      }else s.framesNote+=' The replacement could not be saved. The previous screenshots are still available.';
      s.framesState=s.frames.length?'ready':s.framesState;
      if(sandboxCurrent===s){sbState.frame=0;sbState.compare=[];sbState.selected=null}
    }
    s.attaching=false;
    if(sandboxCurrent===s)renderSandboxWorkspace();
 };
 if(!s.taskKey&&!s.demo){panel.append(add,input)}
}

async function sandboxExport(s){
 const frames=[];
 for(const f of s.frames||[]){
   let digest=null;
    try{digest=await sbVerifyFrame(f)}catch{}
   frames.push({number:f.number,timestamp:f.timestamp||null,processId:f.pid??null,event:f.event||null,provenance:f.provenance,
      illustrative:Boolean(f.illustrative),sha256:digest,integrity:digest?(f.sha256?'verified-against-local-copy':'computed-at-export'):'unavailable'});
 }
 download({schema:'maltrace/session-v1',exported:new Date().toISOString(),report:s.name,provenance:sbProvenance[s.provenance]||'Reported',
   metadata:s.meta.map(({label,value,path})=>({label,value,path})),
   counts:{processes:s.processes.length,events:s.events.length,connections:s.network.connections.length,dns:s.network.dns.length,
     http:s.network.http.length,files:s.files.length,registry:s.registry.length},bounded:s.bounded,
   processes:s.processes.slice(0,400).map(({pid,ppid,name,path})=>({pid,ppid,name,path})),screenshots:frames,
   note:'Screenshot images are not embedded; SHA-256 identifies each image that was available at export time.',
   ...(typeof replayAnnotations==='function'?{replay:{...replayAnnotations(s),note:'Analyst bookmarks and notes on recorded events. Replay steps through recorded data; it is not a live session.'}}:{})},
   'maltrace-session-'+s.name.replace(/[^a-z0-9._-]+/gi,'_').slice(0,60)+'.json');
}

async function sbVerifyFrame(frame){
  let blob=sbImageBytes.get(frame);
  if(!blob){
    const response=await fetch(frame.src);
    if(!response.ok)throw Error('Image unavailable');
    blob=await response.blob();
  }
  const digest=await hashBytes(await blob.arrayBuffer());
  if(frame.sha256&&frame.sha256!==digest)throw Error('Image failed its SHA-256 check');
  return digest;
}

function sandboxPrint(s){
 const out=$('report-print');out.replaceChildren();
 out.append(el('h1','','MalTrace sandbox session · '+s.name),el('p','',sbProvenance[s.provenance]||'Reported'));
 const dl=el('dl');for(const m of s.meta)dl.append(el('dt','',m.label),el('dd','',m.value));out.append(dl);
 out.append(el('p','','Processes: '+s.processes.length+' · API events: '+s.events.length+' · Connections: '+s.network.connections.length+
   ' · DNS: '+s.network.dns.length+' · HTTP: '+s.network.http.length+' · Files: '+s.files.length+' · Registry: '+s.registry.length));
 for(const f of (s.frames||[]).slice(0,12)){
   const fig=el('figure');const img=el('img');img.onerror=()=>{img.replaceWith(el('p','sb-unavailable','Evidence unavailable: this image could not be loaded.'))};img.src=f.src;img.alt='';img.style.maxWidth='100%';
   fig.append(img,el('figcaption','',(f.illustrative?'Illustrative frame ':'Screenshot ')+f.number+' · '+(f.timestamp||'capture time not documented')+' · '+f.provenance));out.append(fig);
 }
 if(!(s.frames||[]).length)out.append(el('p','','Screenshots: evidence unavailable.'));
 document.body.dataset.printReport='';
 const done=()=>{delete document.body.dataset.printReport;out.replaceChildren();removeEventListener('afterprint',done)};
 addEventListener('afterprint',done);print();
}
$('open-sandbox').onclick=()=>{if(activeRun)sandboxSource={kind:'library',uid:activeRun}};
try{
  const state=JSON.parse(localStorage.getItem(sbResumeKey)||'null'),report=state&&sbResumeReport(state.report);
  if(report)sandboxSource={kind:'library',uid:report.uid,state};
  else if(state)sbImportMessage='The previously open report is no longer in this library.';
}catch{}
if(sbActive())renderSandboxWorkspace();
