'use strict';

const compareViewKey='maltrace.compare.view.v1';
const reviewKey='maltrace.compare.reviews.v1';
const severityLevels=['Low','Medium','High','Critical'];
const netLabels={
 dns:'DNS lookup',packet:'Packet activity · connection outcome unconfirmed',
 failed:'Reported failed connection attempt',confirmed:'Confirmed connection',attempt:'Connection attempt · outcome unconfirmed',http:'HTTP request · response unconfirmed'
};
function storedCompareView(){try{return localStorage.getItem(compareViewKey)==='detailed'?'detailed':'overview'}catch{return 'overview'}}
let compareView=storedCompareView();
let sessionReviews={};
try{const saved=JSON.parse(localStorage.getItem(reviewKey)||'{}');if(saved&&typeof saved==='object'&&!Array.isArray(saved))sessionReviews=saved}catch{}
const cmpText=(v,n=180)=>typeof v==='string'?v.trim().slice(0,n):Number.isSafeInteger(v)?String(v):'';
function cmpRecord(v){return Boolean(v&&typeof v==='object'&&!Array.isArray(v))}
function excerpt(v){
 const raw=JSON.stringify(v,null,2);
 return raw.length>700?raw.slice(0,700)+'… [excerpt truncated]':raw;
}
function sourceFields(obj,keys){
 const fields={};for(const key of keys){const value=obj[key];if(typeof value==='boolean'||Number.isSafeInteger(value))fields[key]=value;else if(typeof value==='string')fields[key]=value.slice(0,180)}return fields;
}
const compareSourcePath=new Intl.Collator('en',{numeric:true}).compare;
const compareTimedCalls=(a,b)=>a.time.localeCompare(b.time)||compareSourcePath(a.path,b.path);
function runTelemetry(report){
 const records=[],processes=[],timeline=[];
 const network=report.network, source=Array.isArray(report.behavior?.processes)?report.behavior.processes:[];
 let truncated=source.length>60, networkAvailable=false;
 function add(kind,protocol,target,port,path,raw,actor='',time=''){
   if(!target&&!(kind==='failed'||kind==='attempt'||kind==='confirmed'))return;
   if(records.length>=160){truncated=true;return}
   records.push({kind,protocol,target,port,path,actor,time,value:excerpt(raw)});
 }
 for(const [key,kind,protocol] of [['dns','dns','DNS'],['tcp','packet','TCP'],['udp','packet','UDP'],['http','http','HTTP'],['https','http','HTTPS']]){
   const values=network?.[key];
   if(!Array.isArray(values))continue;
   networkAvailable=true;
   if(values.length>32)truncated=true;
   values.slice(0,32).forEach((row,i)=>{
     if(!cmpRecord(row))return;
     const path='network.'+key+'['+i+']';
     const target=cmpText(kind==='dns'?row.request:kind==='http'?row.host??row.dst:row.dst);
     const code=Number(row.status_code??row.response_code??row.status);
     const outcome=kind==='http'&&Number.isInteger(code)&&code>=100&&code<=599?'confirmed':kind;
     const fields=kind==='dns'?['request','type']:kind==='http'?['host','dst','dport','port','method','status_code','response_code','status']:['src','sport','dst','dport','port'];
     add(outcome,protocol,target,cmpText(row.dport??row.port,8),path,sourceFields(row,fields));
   });
 }
 source.slice(0,60).forEach((p,pi)=>{
   const pid=p?.process_id??p?.pid, ppid=p?.parent_id??p?.ppid;
   const name=cmpText(p?.process_name??p?.name);
   if(Number.isSafeInteger(pid)&&pid>0)processes.push({pid,ppid:Number.isSafeInteger(ppid)?ppid:null,name,path:'behavior.processes['+pi+']'});
 });
 const processIds=new Set(processes.map(p=>p.pid));
 let scanned=0;
 outer:for(const [pi,p] of source.slice(0,60).entries()){
   const actor=[cmpText(p?.process_name??p?.name),Number.isSafeInteger(p?.process_id)?'PID '+p.process_id:''].filter(Boolean).join(' · ');
   for(const [ci,c] of (Array.isArray(p?.calls)?p.calls:[]).entries()){
     if(++scanned>10000){truncated=true;break outer}
     const api=cmpText(c?.api,96), time=cmpText(c?.timestamp,60), path='behavior.processes['+pi+'].calls['+ci+']';
     if(api&&/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/.test(time)){
       const role=Number.isSafeInteger(p?.parent_id??p?.ppid)?(processIds.has(p.parent_id??p.ppid)?'child':'top-level in report'):'';
       timeline.push({time:time.replace('T',' '),api,actor,path,role,outcome:c.status===true?'success':c.status===false?'failure':'unknown',
         value:excerpt(sourceFields(c,['api','timestamp','category','status','last_error','return_value']))});
     }
     if(!/^(?:connect|WSAConnect)$/i.test(api))continue;
     networkAvailable=true;
     const args=cmpRecord(c.arguments)?c.arguments:{};
     const result=cmpText(c.return_value??c.return,32);
     const error=cmpText(c.last_error??args.error,32);
     const zero=/^(?:0|0x0+)$/i.test(result);
     const socketError=/^(?:-1|0x[f]{8}|0x[f]{16})$/i.test(result);
     // Asynchronous sockets may report an error while the connection is still pending.
     const failure=c.status===false&&socketError&&/^(?:10013|10051|10060|10061|10065|0x(?:272d|2743|274c|274d|2751))$/i.test(error);
     const kind=c.status===true&&zero?'confirmed':failure?'failed':'attempt';
     add(kind,'Socket',cmpText(args.ip_address??args.dst??args.host),cmpText(args.port??args.dport,8),path,{...sourceFields(c,['api','status','return','return_value','last_error','timestamp']),arguments:sourceFields(args,['ip_address','dst','host','port','dport','error'])},actor,time);
   }
 }
 timeline.sort(compareTimedCalls);
 return {networkAvailable,records,processes,timeline:timeline.slice(0,40),truncated, timelineTruncated:timeline.length>40};
}
function readTelemetry(t){
  if(!cmpRecord(t))return null;
  const strings=(entry,keys)=>keys.every(k=>typeof entry[k]==='string'&&entry[k].length<=800);
  const take=(entry,keys)=>Object.fromEntries(keys.map(k=>[k,entry[k]]));
  const network=['protocol','target','port','path','actor','time','value'], timeline=['time','api','actor','path'];
  return {networkAvailable:t.networkAvailable===true,truncated:t.truncated===true,timelineTruncated:t.timelineTruncated===true,
    records:(Array.isArray(t.records)?t.records:[]).slice(0,160).filter(r=>cmpRecord(r)&&Object.hasOwn(netLabels,r.kind)&&strings(r,network))
      .map(r=>({kind:r.kind,...take(r,network)})),
    processes:(Array.isArray(t.processes)?t.processes:[]).slice(0,60).filter(r=>cmpRecord(r)&&Number.isSafeInteger(r.pid)&&strings(r,['name','path']))
      .map(r=>({pid:r.pid,ppid:Number.isSafeInteger(r.ppid)?r.ppid:null,...take(r,['name','path'])})),
    timeline:(Array.isArray(t.timeline)?t.timeline:[]).slice(0,40).filter(r=>cmpRecord(r)&&strings(r,timeline))
      .map(r=>({...take(r,timeline),role:['child','top-level in report'].includes(r.role)?r.role:'',outcome:['success','failure'].includes(r.outcome)?r.outcome:'unknown',value:cmpText(r.value,800)})).sort(compareTimedCalls)};
}
const reviewId=r=>r.runId&&r.provenance!=='legacy'?JSON.stringify(['run',r.runId]):JSON.stringify([r.demo?'demo':r.synthetic?'synthetic':'report',r.sha256||r.name,r.sha256?'':(r.fullFindings||r.findings).map(f=>[f.id,f.source,f.evidence]).slice(0,12)]);
function reviewState(r){const state=sessionReviews[reviewId(r)]?.state;return ['In review','Reviewed'].includes(state)?state:'Needs review'}
function assess(r,includeReview=true){
  if(r.fullFindings)r={...r,findings:r.fullFindings};   // V61: a filtered comparison view is rated on the whole report
  const review=includeReview?sessionReviews[reviewId(r)]:null;
 if(severityLevels.includes(review?.level)&&typeof review.note==='string'&&review.note.trim())
   return {level:review.level,confidence:'Analyst assessed',rule:'Analyst assessment',why:review.note};
 if(r.demo&&r.simulatedImpact)return {level:'Critical',confidence:'Simulated evidence',rule:'Demo impact confirmed',why:'The fixture records 24 lab files becoming unreadable after encryption. No file was actually encrypted.',source:'Synthetic observation: 24 of 24 lab files unreadable after the simulated run.'};
 const service=r.findings.find(f=>f.source==='dynamic'&&f.id==='attack-t1543.003'&&f.evidence.includes('behavior.summary.created_services['));
 if(service)return {level:'Medium',confidence:'Medium',rule:'Service creation reported',why:'The sandbox recorded a new Windows service; what it ran and its impact are unconfirmed.',source:service.evidence};
 const low=r.findings.find(f=>f.source==='dynamic'&&/^(temp-file|settings-file)$/.test(f.id));
 if(low)return {level:'Low',confidence:'Low',rule:'Routine activity recorded',why:'A routine action was recorded. This label does not establish overall safety.',source:low.evidence};
 return {level:'Insufficient evidence',confidence:'Not assessed',rule:'No supported impact rule fired',why:'Similarity, network metadata, and unverified signature descriptions do not prove harmful impact.'};
}
function metricTile(key,name,value,hint){const t=el('div','metric');t.dataset.metric=key;t.append(el('span','',name),el('strong','',value),el('small','',hint));return t}
function severityNote(a){
 const p=el('p','severity-note'),level=el('strong','','Severity: '+a.level);level.dataset.level=a.level.toLowerCase();
 p.append(level,document.createTextNode(' · rule strength: '+a.confidence+'. '+a.rule+': '+a.why+' Rated for this report alone, independent of similarity.'));return p;
}
function cmpHeading(title){return el('h3','',title)}
function viewButtons(){
 const box=el('div','toolbar compare-toggle');
 box.setAttribute('role','group');box.setAttribute('aria-label','Comparison view');
 for(const [id,label] of [['overview','Overview'],['detailed','Detailed']]){
   const b=el('button','button',label);b.type='button';b.dataset.view=id;b.setAttribute('aria-pressed',String(compareView===id));
   b.onclick=()=>{compareView=id;try{localStorage.setItem(compareViewKey,id)}catch{}render();document.querySelector('#detail [data-view="'+id+'"]')?.focus()};
   box.append(b);
 }
 return box;
}
function assessmentBox(query,similarity,summary){
 const a=assess(query), box=el('section','compare-summary');
  box.append(cmpHeading('Assessment · '+(query.demo?query.name:reportLabel(query))));
 const metrics=el('div','compare-metrics');
 // V61: comparison tiles only, each with its meaning in place; severity rates this report alone and sits below them.
 metrics.append(metricTile('similarity','Similarity',similarity,'How much of the comparable evidence matches. Not a probability or a family match.'));
  box.append(metrics,severityNote(a));
   if(query.synthetic)box.append(el('p','muted','Synthetic report. This is not evidence of an observed run.'));
   if(query.provenance==='cape-verified')box.append(el('p','muted','CAPE report: MalTrace matched the report’s sample hash to the uploaded file.'));
   else if(query.provenance==='remote-retrieved'){
     const remote=query.analysis?.remote;
     box.append(el('p','muted','Retrieved from '+(remote?remote.name+' · task '+remote.task:'a configured remote server')+'. The server supplied the sample hash.'));
   }
   else if(query.provenance==='local-static')box.append(el('p','muted','Local PE inspection. The file hash was calculated locally; runtime evidence is unavailable.'));
   else if(query.provenance==='imported')box.append(el('p','muted','Imported report. The supplied sample hash was not independently verified.'));
   if(query.reportedAssessment)box.append(el('p','muted','Source-reported assessment: '+query.reportedAssessment.level+' · '+query.reportedAssessment.confidence+'.'));
 box.append(el('p','muted','Review status: '+reviewState(query)));
  if(summary)box.append(el('p','muted',summary));
  if(compareView==='detailed'&&a.source)box.append(el('p','muted evidence-path',a.source));
  if(compareView==='detailed'&&query.analysis){
    const analysis=query.analysis, details=el('section','flat-section'), list=el('dl');
    details.append(el('h4','section-title','Report source and metadata'),list);
    const fields=[
      ['Analysis source',reportSourceLabel(analysis.source)],['SHA-256',query.sha256],['Sample type',query.sample?.type],
      ['Tools',analysis.tools.map(tool=>tool.name+(tool.version?' '+tool.version:' (version unavailable)')).join(', ')],
      ['Started',analysis.startedAt],['Completed',analysis.completedAt],['Imported',analysis.importedAt]
    ];
    if(analysis.remote)fields.push(['Remote task',analysis.remote.name+' · '+analysis.remote.task],['Retrieved',analysis.remote.retrievedAt]);
    for(const [label,value] of fields)list.append(el('dt','',label),el('dd','evidence-path',value||'Unavailable'));
    box.append(details);
  }
  return box;
}
function reviewEditor(query){
 const section=el('section','compare-block flat-section');section.append(el('h3','section-title','Analyst review'));
 const form=el('form','compare-review'), key=reviewId(query), saved=sessionReviews[key]||{};
 const level=el('label','field','Analyst severity'), select=el('select');
 for(const val of ['',...severityLevels]){const option=el('option','',val||'No analyst override');option.value=val;select.append(option)}
 select.value=severityLevels.includes(saved.level)?saved.level:'';
 const state=el('label','field','Review status'), stateSelect=el('select');
 for(const val of ['Needs review','In review','Reviewed'])stateSelect.append(el('option','',val));
 stateSelect.value=['Needs review','In review','Reviewed'].includes(saved.state)?saved.state:'Needs review';
 const note=el('label','field','Evidence or review note'), input=el('textarea');
 input.maxLength=600;input.rows=3;input.value=cmpText(saved.note,600);
 const submit=el('button','button primary','Save review');submit.type='submit';
 const message=el('p','muted');message.setAttribute('role','status');
 form.onsubmit=e=>{
   e.preventDefault();if(select.value&&!input.value.trim()){message.textContent='Add a note explaining the evidence for this severity.';input.focus();return}
   sessionReviews[key]={level:select.value,note:input.value.trim(),state:stateSelect.value};
   let persisted=true;try{localStorage.setItem(reviewKey,JSON.stringify(sessionReviews))}catch{persisted=false}
   render();const next=document.querySelector('#detail .compare-review');if(next){const host=next.closest('details');if(host)host.open=true;next.querySelector('[role=status]').textContent=persisted?'Review saved.':'Review saved for this session only.';next.querySelector('button').focus()}
 };
 level.append(select);state.append(stateSelect);note.append(input);
 form.append(level,state,note,submit,message);section.append(form);return section;
}
function evidenceButton(parent,record,dialog){
 const b=el('button','evidence-jump evidence-path',record.path);b.type='button';
 b.onclick=()=>{dialog.querySelector('h4').textContent=record.path;dialog.querySelector('pre').textContent=record.value;dialog.showModal()};
 parent.append(b);
}
function networkPanel(query,ref,profile=false,detailed=false){
 const panel=el('section','compare-block network-behavior');panel.setAttribute('aria-label','Network behavior');
 panel.append(cmpHeading('Network behavior'));
 const columns=el('div','compare-pair'), dialog=el('dialog','setup-dialog panel');
 const title=el('h4'), content=el('pre','report-value'), close=el('button','button','Close evidence');
 close.type='button';close.onclick=()=>dialog.close();dialog.setAttribute('aria-label','Network source excerpt');dialog.append(title,content,close);
 const sides=[[query,false],...(ref?[[ref,profile]]:[])];
 for(const [item,isProfile] of sides){
   const box=el('div','compare-source');box.append(el('h4','',item.name));columns.append(box);
   if(isProfile){box.append(el('p','muted','Profile has no run telemetry.'));continue}
   const t=item.telemetry;
   if(!t?.networkAvailable){box.append(el('p','muted','Telemetry unavailable in this report.'));continue}
   if(!t.records.length){box.append(el('p','muted','Network fields were present; no supported events were recorded.'));continue}
   const counts=new Map();
   for(const row of t.records)counts.set(row.kind,(counts.get(row.kind)||0)+1);
   box.append(el('p','', [...counts].map(([k,n])=>netLabels[k]+': '+n).join(' · ')));
   if(detailed){
     const events=el('section','flat-section');events.append(el('h4','section-title','Recorded events and sources'));
     for(const row of t.records){
       const line=el('div','evidence-entry');
       line.append(el('strong','',netLabels[row.kind]),el('p','muted',[row.protocol,row.target||'Destination not reported',row.port?'port '+row.port:'',row.actor||'Process not attributed',row.time].filter(Boolean).join(' · ')));
       evidenceButton(line,row,dialog);events.append(line);
     }
     box.append(events);
   }
   if(t.truncated)box.append(el('p','muted','Capture view is bounded; consult the original report for more records.'));
 }
 panel.append(columns);
 if(ref&&!profile){
   const destKey=r=>[r.protocol,r.target.toLowerCase().replace(/\.$/,''),r.port].join('|');
   const left=new Set((query.telemetry?.records||[]).filter(r=>r.target).map(destKey));
   const right=new Map((ref.telemetry?.records||[]).filter(r=>r.target&&left.has(destKey(r))).map(r=>[destKey(r),r]));
   if(right.size)panel.append(el('p','muted','Same reported destination and protocol: '+[...right.values()].slice(0,5).map(r=>r.target+(r.port?' (port '+r.port+')':'')).join(', ')+'. Outcomes can differ.'));
 }
 panel.append(el('p','muted','Events describe the sandbox report. They do not establish damage to your network.'),dialog);
 return panel;
}
function comparisonContext(a,b,profile=false){
 const section=el('section','compare-block flat-section');section.append(el('h3','section-title','Process branches and timeline'));
 const pair=el('div','compare-pair');
 for(const [r,isProfile] of [[a,false],[b,profile]]){
   const box=el('div','compare-source');box.append(el('h4','',r.name));pair.append(box);
   if(isProfile){box.append(el('p','muted','Profile has no process tree or timed run.'));continue}
   const t=r.telemetry;
   box.append(el('strong','','Reported process branches'));
   const byPid=new Map(), edges=new Map();
   for(const proc of t?.processes||[]){
     if(byPid.has(proc.pid))byPid.set(proc.pid,null);else byPid.set(proc.pid,proc);
   }
   for(const [pid,proc] of byPid){if(proc&&proc.ppid!==pid&&byPid.get(proc.ppid))edges.set(pid,proc.ppid)}
   function cyclic(pid){
     const seen=new Set();let x=pid;
     while(edges.has(x)){if(seen.has(x))return true;seen.add(x);x=edges.get(x)}
     return false;
   }
   const children=new Map();
   for(const [pid,parent] of edges){if(cyclic(pid))continue;if(!children.has(parent))children.set(parent,[]);children.get(parent).push(pid)}
   const attached=new Set([...children.values()].flat());
   function branch(ids){
     const ul=el('ul','compare-branches');
     for(const id of ids){
       const p=byPid.get(id), li=el('li','',p.name+' · PID '+id);li.append(el('small','muted evidence-path',p.path));
       if(children.has(id))li.append(branch(children.get(id)));ul.append(li);
     }
     return ul;
   }
   const roots=[...byPid].filter(([pid,p])=>p&&!attached.has(pid)).map(([pid])=>pid);
   box.append(roots.length?branch(roots):el('p','muted','No comparable process records.'));
   box.append(el('strong','','Timed API calls'));
   const events=t?.timeline||[];
   const origin=events.length?Date.parse(events[0].time.replace(' ','T')+'Z'):NaN;
   if(events.length){
     const ol=el('ol','compare-timeline');
     for(const e of events){
       const ms=Date.parse(e.time.replace(' ','T')+'Z')-origin;
       const item=el('li','',(Number.isFinite(ms)?'+'+ms+' ms':e.time)+' · '+e.api+(e.actor?' · '+e.actor:''));
       item.append(el('small','muted evidence-path',e.path));ol.append(item);
     }
     box.append(ol,el('p','muted','Time is relative to the first displayed call in this report.'+(t.timelineTruncated?' First 40 timed calls shown.':'')));
   }else box.append(el('p','muted','No timed calls available.'));
 }
 section.append(pair,el('p','muted','Branches use reported parent PIDs. Side-by-side timelines support manual comparison; matching order does not establish causation.'));
 return section;
}

function renderReviewQueue(){
 const target=$('review-queue');if(!target)return;
 const filter=$('review-filter').value;
 const items=reports.filter(r=>r.saved&&!r.demo&&(filter==='all'||reviewState(r)===filter));
 target.replaceChildren();
 if(!items.length){target.append(el('p','muted','No saved reports in this view.'));return}
 const priority=r=>severityLevels.indexOf(assess(r).level);
 items.sort((a,b)=>priority(b)-priority(a)||a.name.localeCompare(b.name));
 for(const row of items){
    const button=el('button','button',reportLabel(row)+' · '+assess(row).level+' · '+reviewState(row));button.type='button';
   button.onclick=()=>{compareView='detailed';$('source-pool').value='mine';options(row.uid);$('reference').value='all';selected=null;render();$('detail').querySelector('button')?.focus()};
   target.append(button);
 }
}
function openNetworkDemo(){
 const cases=[
   ['Network Demo · Lookup only',{dns:[{request:'demo.invalid'}]},[],false],
   ['Network Demo · No network data',undefined,[],false],
   ['Network Demo · Connection blocked',{dns:[{request:'demo.invalid'}]},[{status:false,last_error:10013,return_value:'0xffffffff'}],false],
   ['Network Demo · Confirmed + impact',{dns:[{request:'demo.invalid'}],tcp:[{dst:'192.0.2.42',dport:443}]},[{status:true,return_value:'0x00000000'}],true]
 ];
 let uid=null;
 for(const [name,network,calls,impact] of cases){
   let row=reports.find(r=>r.name===name&&r.demo);
   if(!row){
     const raw={target:{file:{name}},network,behavior:{summary:{created_services:['DemoService']},
       processes:[{process_name:'demo.exe',process_id:101,calls:[{api:'CreateProcessW',status:true,timestamp:'2026-01-01 10:00:00.010'},{api:'WriteFile',status:true,timestamp:'2026-01-01 10:00:00.040'},...calls.map(c=>({...c,api:'connect',timestamp:'2026-01-01 10:00:00.120',arguments:{ip_address:'192.0.2.42',port:443}}))]},{process_name:'demo-child.exe',process_id:102,parent_id:101}]}};
     const [sample]=adapters(raw,'Synthetic network demo');
     row=add({...sample,demo:true,simulatedImpact:impact});reports.push(row);
   }
   if(impact)uid=row.uid;
 }
 $('source-pool').value='mine';options(uid);$('reference').value='all';$('mode').value='all';$('attack-only').checked=false;selected=null;render();
}

/* Bounded sequence alignment. Higher affinity prefers a closer match but never reorders evidence. */
function alignEvidence(left,right,affinity){
 const n=left.length,m=right.length, width=m+1;
 const table=new Uint16Array((n+1)*width);
 for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--){
   const score=affinity(left[i],right[j]), pos=i*width+j;
   table[pos]=Math.max(table[pos+width],table[pos+1],score?score+table[pos+width+1]:0);
 }
 const rows=[];
 let i=0,j=0;
 while(i<n||j<m){
   const p=i*width+j, score=i<n&&j<m?affinity(left[i],right[j]):0;
   if(score&&table[p]===score+table[p+width+1])rows.push([left[i++],right[j++]]);
   else if(i<n&&(j===m||table[p+width]>=table[p+1]))rows.push([left[i++],null]);
   else rows.push([null,right[j++]]);
 }
 return rows;
}
const outcomeText={success:'Succeeded',failure:'Failed',unknown:'Outcome unavailable'};
function eventFamily(api){
 const k=api.toLowerCase();
 const alias={createprocessa:'createprocess',createprocessw:'createprocess',createprocessinternalw:'createprocess',ntcreateuserprocess:'createprocess',writefile:'writefile',ntwritefile:'writefile',wsaconnect:'connect',connect:'connect'};
 return Object.hasOwn(alias,k)?alias[k]:k;
}
function reportSequence(report){
 const t=report?.telemetry;
 return (t?.timeline||[]).map(e=>{
   const net=t.records.find(n=>n.path===e.path&&n.protocol==='Socket');
   const partial=(net?.kind==='confirmed'?'success':net?.kind==='failed'?'failure':net?'unknown':e.outcome)||'unknown';
   return {...e,key:eventFamily(e.api),role:e.role||'',outcome:partial,target:net?.target||'',port:net?.port||'',value:net?.value||e.value||''};
 });
}
function behaviorCompare(a,b,mode){
 const left=mode==='static'?[]:reportSequence(a),right=mode==='static'?[]:reportSequence(b);
 const rows=alignEvidence(left,right,(x,y)=>{
   if(x.key!==y.key||(x.role&&y.role&&x.role!==y.role))return 0;
   return x.outcome===y.outcome?3:2;
 });
 const paired=rows.filter(([x,y])=>x&&y);
 const differing=paired.filter(([x,y])=>x.outcome!=='unknown'&&y.outcome!=='unknown'&&x.outcome!==y.outcome);
 return {left,right,rows,paired,differing};
}
function comparableSocketOutcomes(a,b){
 const groups=t=>{
   const result=new Map();
   for(const r of t?.records||[]){
     if(r.protocol!=='Socket'||!r.target||!r.port||!['confirmed','failed'].includes(r.kind))continue;
     const key=(r.target.toLowerCase().replace(/\.$/,'')+'|'+r.port);
     if(!result.has(key))result.set(key,new Map());
     if(!result.get(key).has(r.kind))result.get(key).set(r.kind,r);
   }
   return result;
 };
 const left=groups(a?.telemetry), right=groups(b?.telemetry), changes=[];
 for(const [key,sideA] of left){
   const sideB=right.get(key);
   if(sideA.size!==1||sideB?.size!==1)continue; // mixed results are summarized in the Network panel
   const [x]=sideA.values(),[y]=sideB.values();
   if(x.kind!==y.kind)changes.push([x,y]);
 }
 return changes;
}
function prioritiesPanel(a,b,behavior,mode){
 const box=el('section','compare-block priority-differences');
 box.setAttribute('aria-label','Key differences');
 box.append(cmpHeading('Key differences'));
 if(mode==='static'){box.append(el('p','muted','Runtime comparisons are excluded by the Static only filter.'));return box}
 if(!a.telemetry?.networkAvailable||!b.telemetry?.networkAvailable){
   const missing=[a,b].filter(x=>!x.telemetry?.networkAvailable).map(x=>x.name);
   box.append(el('p','muted','Network data unavailable: '+missing.join(', ')+'. Connection outcome cannot be compared for that side.'));
 }
 const dialog=el('dialog','setup-dialog panel');
 dialog.setAttribute('aria-label','Outcome evidence');
 const close=el('button','button','Close evidence');close.type='button';close.onclick=()=>dialog.close();
 dialog.append(el('h4'),el('pre','report-value'),close);
 const socketPairs=comparableSocketOutcomes(a,b);
 const printed=new Set();
 function addDifference(label,x,y){
   const key=x.path+'|'+y.path;
   if(printed.has(key)||printed.size>=3)return;
   printed.add(key);
   const line=el('p','priority-change',label+' · Different observed outcomes: '+a.name+' '+outcomeText[x.outcome].toLowerCase()+'; '+b.name+' '+outcomeText[y.outcome].toLowerCase()+'.');
   for(const [side,e] of [[a,x],[b,y]])if(e.value)evidenceButton(line,{path:side.name+' · '+e.path,value:e.value},dialog);
   box.append(line);
 }
 for(const [x,y] of socketPairs)addDifference('Socket '+x.target+':'+x.port,...[x,y].map(r=>({...r,outcome:r.kind==='confirmed'?'success':'failure'})));
 for(const [x,y] of behavior.differing)addDifference(x.api,x,y);
 if(!printed.size&&a.telemetry?.networkAvailable&&b.telemetry?.networkAvailable){
   const aSocket=a.telemetry.records.some(x=>x.protocol==='Socket'),bSocket=b.telemetry.records.some(x=>x.protocol==='Socket');
   box.append(el('p','muted',aSocket!==bSocket?'Socket connection attempts are recorded only in '+(aSocket?a.name:b.name)+'. Not observed in the other available report slice.':'No conflicting outcomes found among the aligned steps. This does not establish identical behavior.'));
 }
 box.append(dialog);
 return box;
}
function coveragePanel(row,behavior,rankValue,mode){
 const section=el('section','compare-block evidence-coverage');
 section.setAttribute('aria-label','Evidence coverage');
 section.append(cmpHeading('Evidence coverage'),
   el('p','','Finding overlap: '+(row.score===null?'Not comparable':rankValue(row.score))+' · '+row.common.length+' shared / '+row.comparable+' comparable unique findings · '+row.queryCount+' A / '+row.refCount+' B.'),
   el('p','muted',mode==='static'?'Behavior alignment: excluded by the Static only filter.':
     'Behavior alignment: '+(behavior.left.length&&behavior.right.length?behavior.paired.length+' paired steps · '+behavior.left.length+' A / '+behavior.right.length+' B timed calls. '+behavior.differing.length+' paired steps have different known outcomes.':'Not comparable · '+behavior.left.length+' A / '+behavior.right.length+' B timed calls.')),
   el('p','muted','Small evidence sets can produce high overlap. Code similarity is a separate measure (see Code evidence); severity does not enter the score.'));
 return section;
}
function behaviorPanel(a,b,view){
 const panel=el('section','compare-block behavior-alignment');panel.setAttribute('aria-label','Behavior alignment');
 panel.append(cmpHeading('Behavior alignment'));
 if(!view.left.length||!view.right.length){
   panel.append(el('p','muted','Sequence data unavailable on at least one side; alignment was not calculated.'));return panel;
 }
 const dialog=el('dialog','setup-dialog panel'),close=el('button','button','Close evidence');close.type='button';close.onclick=()=>dialog.close();
 dialog.setAttribute('aria-label','Behavior source evidence');dialog.append(el('h4'),el('pre','report-value'),close);
 const details=el('section','flat-section');
 details.append(el('h4','section-title','Aligned steps · '+view.paired.length+' pairs'),el('p','muted','Pairs follow timestamp order and use API action and reported process role when available. They are candidates, and do not establish causation.'));
 const rows=view.rows.map(([x,y])=>{
   const gap=x||y, other=x?b:a;
   const status=x&&y?(x.outcome==='unknown'||y.outcome==='unknown'?'Outcome unavailable':x.outcome!==y.outcome?'Different outcome':x.target&&y.target&&(x.target!==y.target||x.port!==y.port)?'Different destination':'Shared step'):
     gap.key==='connect'&&!other.telemetry?.networkAvailable?'Network data unavailable on other side':'Not observed in other slice';
   const cell=e=>{
     const out=el('div','aligned-cell');
     if(!e){out.append(el('span','muted','—'));return out;}
     out.append(el('strong','',e.api),el('small','muted',[e.actor,e.role,e.time,outcomeText[e.outcome],e.target,e.port?'port '+e.port:''].filter(Boolean).join(' · ')));
     if(e.value)evidenceButton(out,e,dialog);else out.append(el('small','muted evidence-path',e.path));
     return out;
   };
   return [status,cell(x),cell(y)];
 });
 details.append(workTable(['Comparison',a.name,b.name],rows));panel.append(details,dialog);return panel;
}

const codeSampleLimit=20*1024*1024;
const codeSlots={a:null,b:null};
let codeComparison=null,codeBusy=false;
const codeReading=new Set();
function bareAddress(value){
 return typeof value==='string'&&/^(?:0x)?[0-9a-f]{1,16}$/i.test(value)?BigInt('0x'+value.replace(/^0x/i,'')).toString(16):'';
}
function instructionRows(value){
 return value.split('\n').flatMap(line=>{
   const m=line.match(/^((?:0x)?[0-9a-f]{1,16})\s+(.+)$/i);
   return m?[{address:bareAddress(m[1]),text:m[2].trim(),mnemonic:m[2].trim().split(/\s+/)[0].toLowerCase()}]:[];
 }).slice(0,256).map((r,i)=>({...r,line:i+1}));
}
function instructionShape(row,entry){
 const registers=new Map();
 return row.text.toLowerCase().replace(/\b(?:r(?:ax|bx|cx|dx|si|di|[89]|1[0-5])|e(?:ax|bx|cx|dx|si|di)|r(?:[89]|1[0-5])d)\b/g,r=>{
   const family=r.startsWith('e')||r.endsWith('d')?'32':'64';
   if(!registers.has(r))registers.set(r,family+':'+registers.size);
   return 'reg'+registers.get(r);
 }).replace(/\s+/g,'').replace(/^((?:j\w+|call))0x([0-9a-f]+)$/i,(full,op,addr)=>{
   const delta=BigInt('0x'+addr)-BigInt('0x'+entry);
   return delta>=-65536n&&delta<=65536n?op+'@'+delta.toString(16):full;
 });
}
function sampleCode(file,raw,out){
 const start=bareAddress(out.address);
 if(!start)throw Error('Ghidra did not return a valid function address.');
 const assembly=instructionRows(out.assembly);
 const mapped=Array.isArray(out.codeLines)&&out.codeLines.length>0;
 const lines=mapped?out.codeLines:out.pseudocode.split('\n').map((text,i)=>({line:i+1,text,addresses:[]}));
 return {file,raw,start,name:out.name,partial:!!out.analysisIncomplete,assembly,mapped,
   pseudocode:lines.slice(0,256).map(r=>({...r,addresses:r.addresses.map(bareAddress).filter(Boolean)})),truncated:lines.length>256||out.assembly.includes('[Additional')||!!out.codeLinesTruncated};
}
function compareCode(a,b){
 const exact=(a,b)=>a.text.toLowerCase().replace(/\s+/g,'')===b.text.toLowerCase().replace(/\s+/g,'');
 const shape=(x,y)=>instructionShape(x,a.start)===instructionShape(y,b.start);
 const result=alignEvidence(a.assembly,b.assembly,(x,y)=>x.mnemonic!==y.mnemonic?0:exact(x,y)?5:shape(x,y)?4:1);
 const asm=result.map(([x,y])=>({x,y,kind:!x||!y?'Only on one side':exact(x,y)?'Exact text':shape(x,y)?'Similar instruction shape':'Changed operands'}));
 const cShape=r=>r.text.trim().replace(/\b(?:0x[0-9a-f]+|[0-9]+)(?:[uUlL]*)\b/gi,'#');
 const sameText=(x,y)=>x.text.trim()===y.text.trim();
 const pse=alignEvidence(a.pseudocode,b.pseudocode,(x,y)=>sameText(x,y)?5:cShape(x)===cShape(y)?2:0)
   .map(([x,y])=>({x,y,kind:!x||!y?'Only on one side':sameText(x,y)?'Exact text':'Changed pseudocode'}));
 return {asm,pse,matches:asm.filter(r=>r.kind==='Exact text'||r.kind==='Similar instruction shape').length};
}
// V53: manual function inspection lives inside the comparison workspace and opens from a compact action.
function setCodePanelState(open){
 const box=$('code-evidence');if(!box)return;box.hidden=!open;
 for(const b of document.querySelectorAll('[aria-controls="code-evidence"]'))b.setAttribute('aria-expanded',String(open));
}
function openCodePanel(focus=true){
 setCodePanelState(true);
 if(focus!==false){$('code-evidence').scrollIntoView({block:'start'});$('code-compare-title').focus({preventScroll:true})}
}
function closeCodePanel(){setCodePanelState(false);$('inspect-functions')?.focus()}
function inspectButton(label='Inspect functions'){
 const b=el('button','button subtle inspect-functions',label);b.type='button';b.setAttribute('aria-controls','code-evidence');
 b.setAttribute('aria-expanded',String(!$('code-evidence')?.hidden));b.onclick=()=>openCodePanel();b.hidden=!isLocalAnalysis();return b;
}
const cmpName=r=>r.demo?r.name:typeof reportLabel==='function'?reportLabel(r):r.name;
// Opens a match card, switching to Detailed when the overview does not show it.
function jumpToMatch(id){
 let card=$(id);
 if(!card&&compareView!=='detailed'){compareView='detailed';try{localStorage.setItem(compareViewKey,'detailed')}catch{}render();card=$(id)}
 if(!card)return;card.open=true;card.scrollIntoView({block:'start'});card.querySelector('summary')?.focus({preventScroll:true});
}
function matchLink(id,label='View evidence in Where they match'){
 const a=el('a','match-jump',label);a.href='#'+id;a.onclick=e=>{e.preventDefault();jumpToMatch(id)};return a;
}
/* V53: one evidence card for every matched finding, used for report × report and report × MITRE profile.
   Both sides keep their owner, source fields and provenance; code comes only from what a report supplies. */
const matchBasis={
 finding:['Textual match','Both reports name the same finding ID and evidence type. This compares report text; it does not verify that the behavior is the same.'],
 technique:['Documented association','Your report maps to an ATT&CK technique that MITRE documents for this profile. This is an ID match, not verified behavior.']
};
function matchCard(o){
 const d=el('details','match-card');if(o.id)d.id=o.id;d.open=!!o.open;if(o.technique)d.dataset.techniqueId=o.technique;
 const s=el('summary');s.append(el('span','match-label',o.label+' '));for(const b of o.badges||[])s.append(el('span','badge',b));
 if(o.code)s.append(el('span','pill match-has-code','Code excerpt'));
 d.append(s);
 const [tag,text]=matchBasis[o.basis];
 const basis=el('p','match-basis');basis.append(el('span','basis-tag basis-'+o.basis,tag),document.createTextNode(' '+text));d.append(basis);
 if(o.note)d.append(el('p','muted match-note',o.note));
 const proof=el('div','proof');
 o.sides.forEach((x,i)=>{
   const side=el('div','proof-side '+(i?'proof-theirs':'proof-mine'));side.append(el('h4','',x.owner),el('p','proof-owner',x.role));
   for(const n of x.body)if(n)side.append(typeof n==='string'?el('p','',n):n);
   proof.append(side);
 });
 d.append(proof);
 const code=el('div','match-code');code.append(el('h5','match-code-title','Code evidence'));
 code.append(o.code||el('p','sb-unavailable cv-missing','Code evidence unavailable: '+o.codeMissing));
 d.append(code);return d;
}
function matchSide(r,f,role){
 const ctx=typeof findingContext==='function'?findingContext(f):{references:[]},cls=typeof evidenceClass==='function'?evidenceClass(r,f):null;
 const classLine=el('p','match-class');
 if(cls&&typeof xClassTag==='function')classLine.append(xClassTag(cls),document.createTextNode(' '+cls.why));else classLine.textContent='Evidence classification: '+(ctx.evidenceState||'unavailable');
 const refs=ctx.references.length?el('p','evidence-path','Source fields: '+ctx.references.slice(0,3).join(' · ')):el('p','muted','Source fields: none recorded');
 return {owner:cmpName(r),role,body:[el('p','match-finding',kind(f)+' · '+f.label),el('p','match-evidence',f.evidence),classLine,refs,
   el('p','muted','Provenance: '+(typeof codeHlSource==='function'?codeHlSource(r):'report')),
   el('p','muted',f.code?'Code excerpt: '+(f.code.function||'function not recorded')+(f.code.address?' · '+f.code.address:'')+' · '+f.code.origin:'Code excerpt: none recorded for this finding.')]};
}
function localMatchCards(query,row,n,method,detailed){
 const sec=el('section','compare-block where-match');sec.setAttribute('aria-label','Where they match');
 sec.append(cmpHeading('Where they match'),el('p','muted','Each card shows what '+cmpName(query)+' and '+cmpName(row.r)+' record for one shared finding, with the code excerpts either report supplies. Cards with code come first.'));
 if(!row.common.length){sec.append(el('p','muted','No findings matched with this filter. A missing match may reflect limited observation.'));return sec}
 const cap=detailed?row.common.length:3;
 const ordered=row.common.map((c,i)=>[c,i]).sort(([x,i],[y,j])=>(y.a.code||y.b.code?1:0)-(x.a.code||x.b.code?1:0)||i-j);
 ordered.slice(0,cap).forEach(([{a,b,count,weight},i],k)=>{
   const code=(a.code||b.code)&&typeof codeHlFindingViewer==='function'?codeHlFindingViewer(query,a,row.r,b):null;
   sec.append(matchCard({id:'evidence-'+i,open:k===0||(k<3&&!!code),label:a.label,badges:[kind(a)],basis:'finding',
     note:'Present in '+count+' of '+n+' reference reports.'+(method==='weighted'?' Weight '+weight.toFixed(2)+' of '+row.totalWeight.toFixed(2)+' comparable weight.':' Counts as one shared finding.'),
     sides:[matchSide(query,a,'Sample'),matchSide(row.r,b,'Reference')],code,
     codeMissing:'neither report supplies a code excerpt for this finding. Reports carry code only when their analysis exported it; use Inspect functions to compare two local executables.'}));
 });
 if(row.common.length>cap){
   const more=el('p','muted','Showing '+cap+' of '+row.common.length+' matches. ');
   const all=el('button','button subtle','Show all '+row.common.length+' matches');all.type='button';all.onclick=()=>jumpToMatch('evidence-'+ordered[cap][1]);
   more.append(all);sec.append(more);
 }
 return sec;
}
/* V53: one Code evidence section per comparison. It explains, per side, which code exists and why the rest is unavailable. */
function codeEvidenceSection(query,ref,opts={}){
 const sec=el('section','compare-block code-evidence-summary');sec.setAttribute('aria-label','Code evidence');
 const head=el('div','section-head');head.append(cmpHeading('Code evidence'),inspectButton());sec.append(head);
 const findings=opts.findings||[];
 const rows=[[query,findings.filter(([a])=>a?.code).length,false],[ref,opts.profile?0:findings.filter(([,b])=>b?.code).length,!!opts.profile]];
 const list=el('ul','code-availability');
 for(const [r,n,profile] of rows){
   const li=el('li');li.append(el('strong','',(profile?opts.profile:cmpName(r))+': '));
   li.append(document.createTextNode(profile?'Code evidence unavailable: public ATT&CK profiles document techniques, not executable code.':
     (n?n+' of '+findings.length+' matched finding'+(findings.length===1?'':'s')+' carry a code excerpt.':findings.length?'no matched finding carries a code excerpt.':'no matched findings under this filter.')+
     (r.sha256?' Sample SHA-256 recorded, so a saved code index can be used.':' No sample SHA-256, so a saved code index cannot be matched.')));
   list.append(li);
 }
 sec.append(list);
 if(!opts.profile&&typeof codeComparePanel==='function')sec.append(codeComparePanel(query,ref,true));
 sec.append(el('p','muted','Code similarity and line colors compare code text. They are a separate measure: they never enter the similarity score above and do not verify equivalent behavior.'));
 return sec;
}
function setCodeStatus(message){$('code-compare-status').textContent=message}
function updateCodeControls(){
  $('code-run').disabled=!isLocalAnalysis()||codeBusy||codeReading.size>0||!codeSlots.a||!codeSlots.b||!decompReady;
 $('code-demo').disabled=codeBusy;
 for(const id of ['a','b'])for(const part of ['file','rva'])$('code-'+id+'-'+part).disabled=codeBusy||(part==='file'&&codeReading.has(id));
}
async function selectCodeFile(id,file){
 codeSlots[id]=null;codeComparison=null;
 renderCodeDiff();
 $('code-'+id+'-rva').value='';
 if(!file){updateCodeControls();return}
 try{
   if(file.size<88||file.size>codeSampleLimit)throw Error('Choose an x86 or x64 PE file up to 20 MiB.');
   const bytes=new Uint8Array(await file.arrayBuffer()), pe=parsePE(bytes);
   if(![332,34404].includes(pe.machine))throw Error('Code Evidence supports x86 and x64 PE files.');
   const x=pe.sections.filter(s=>s.valid&&s.permission.includes('X')&&s.rawSize>0);
   if(!x.length)throw Error('No file-backed executable section was found.');
   const entry=x.some(s=>pe.entry>=s.rva&&pe.entry-s.rva<s.rawSize)?pe.entry:x[0].rva;
   codeSlots[id]={name:file.name,bytes,sections:x,machine:pe.machine};
   $('code-'+id+'-rva').value=hex(entry);
   setCodeStatus(decompReady?'Select functions by RVA, then compare.':'Ghidra is not configured. Try the built-in code demo.');
 }catch(err){setCodeStatus(err.message)}
 updateCodeControls();
}
function renderCodeDiff(){
 const result=$('code-compare-result');
 result.replaceChildren();
 if(!codeComparison)return;
 const {a,b,diff,demo}=codeComparison;
 const summary=el('div','note');
 summary.append(el('strong','',demo?'Illustrative code demo':'Ghidra function inspection'));
 summary.append(el('p','','Code similarity: '+(diff.asm.length?diff.matches+' / '+diff.asm.length+' aligned instruction slots share exact text or normalized shape.':'No assembly available.')));
 summary.append(el('p','muted',a.assembly.length+' instructions A · '+b.assembly.length+' instructions B. Register names and nearby direct branch addresses can be normalized. Immediate constants are kept. This is a textual heuristic: it does not verify equivalent behavior.'));
 if(a.partial||b.partial||a.truncated||b.truncated)summary.append(el('p','muted','At least one export is partial or bounded; coverage is limited to the displayed view.'));
 result.append(summary);
 const meta=(side,label)=>label+' · '+side.file+' · '+side.name+' · selected RVA '+side.raw+' · function VA 0x'+side.start;
 result.append(el('p','muted',meta(a,'A')),el('p','muted',meta(b,'B')));
 result.append(el('p','muted','Decompiled C line numbers refer to exported pseudocode, not source code. Select a C line to see the instructions Ghidra maps to it.'));
 // V48: side-by-side viewer with line-level evidence colors (code-highlight.js). compareCode() is unchanged.
 result.append(codeHlViewer(codeHlGhidraSpec(codeComparison)));
}
function openCodeDemo(){
 const make=(name,start,reg,count)=>{
   const a=BigInt(start),addr=n=>'0x'+(a+BigInt(n)).toString(16);
   const lines=['XOR EAX,EAX','ADD EAX,'+reg,'CMP EDX,0x'+count,'JB '+addr(2),'RET'];
   return sampleCode(name,'0x1000',{name:'demo_mix',address:start,
     assembly:lines.map((line,i)=>addr(i*2)+' '+line).join('\n'),
     codeLines:[{line:1,text:'for (int i = 0; i < '+count+'; i++) {',addresses:[addr(2),addr(4),addr(6)]},{line:2,text:'    total += value;',addresses:[addr(2)]},{line:3,text:'}',addresses:[]}]});
 };
 const a=make('Synthetic A','0x140001000','ECX',4);
 const b=make('Synthetic B','0x150001000','EDI',5);
 codeComparison={a,b,diff:compareCode(a,b),demo:true};
 setCodeStatus('Illustrative snippets · no executable was opened.');renderCodeDiff();
}
function wireCodeCompare(){
 for(const id of ['a','b']){
   $('code-'+id+'-file').onchange=e=>{
     codeReading.add(id);
     const file=e.target.files[0];
     // Serialize each input while it is being read, and disable Compare until both reads settle.
     updateCodeControls();
     selectCodeFile(id,file).finally(()=>{codeReading.delete(id);updateCodeControls()});
   };
   $('code-'+id+'-rva').oninput=()=>{codeComparison=null;renderCodeDiff()};
 }
 $('code-demo').onclick=openCodeDemo;
 $('code-inspect-close').onclick=closeCodePanel;
 $('inspect-functions').onclick=()=>$('code-evidence').hidden?openCodePanel():closeCodePanel();
 $('code-run').onclick=async()=>{
    if(!isLocalAnalysis()||codeBusy||codeReading.size||!decompReady||!codeSlots.a||!codeSlots.b)return;
   codeComparison=null;renderCodeDiff();
   try{
     const inputs=['a','b'].map(id=>{
       const raw=$('code-'+id+'-rva').value.trim().replace(/^0x/i,'');
       const slot=codeSlots[id];
       if(!/^[a-f0-9]{1,8}$/i.test(raw)||!slot.sections.some(s=>{const r=parseInt(raw,16);return r>=s.rva&&r-s.rva<s.rawSize}))
         throw Error('Sample '+id.toUpperCase()+': enter a valid RVA in a file-backed executable section.');
       return {raw,slot,id};
     });
     if(inputs[0].slot.machine!==inputs[1].slot.machine)throw Error('Choose two files with the same processor architecture for an assembly comparison.');
     codeBusy=true;updateCodeControls();
      const samples=[];
      for(const {raw,slot,id} of inputs){
        if(!isLocalAnalysis())throw Error('Select Local to start a code comparison.');
       setCodeStatus('Analyzing sample '+id.toUpperCase()+' with Ghidra…');
       try{
          const out=await api('/api/decompile',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-MalTrace-Rva':raw,'X-MalTrace-Code-Lines':'1'},body:slot.bytes},queueRequestTimeout);
         samples.push(sampleCode(slot.name,'0x'+raw.toUpperCase(),out));
       }catch(err){throw Error('Sample '+id.toUpperCase()+': '+err.message)}
     }
     const [a,b]=samples;codeComparison={a,b,diff:compareCode(a,b)};
     renderCodeDiff();setCodeStatus('Comparison complete.');
   }catch(err){setCodeStatus(err.message)}
   finally{codeBusy=false;updateCodeControls()}
 };
 updateCodeControls();
}

const responseGuidance={
 't1543.003':['Windows Service','Review new or modified services against approved changes. Check the binary path, publisher, service account, and creating process.','Restrict who can create services and monitor service installations. Escalate unexpected changes before disabling a service.'],
 't1486':['Data Encrypted for Impact','Correlate sudden file changes with the responsible process and affected storage. Confirm whether files became inaccessible.','If active encryption is confirmed, follow the incident plan for isolation and verify that offline or immutable backups can be restored.'],
 't1083':['File and Directory Discovery','Account for routine inventory, backup, and administrative software. Correlate unusual enumeration with the process identity and later events.','Limit access to sensitive files and monitor unusual enumeration in context.'],
 't1114.001':['Local Email Collection','Review access to local mail stores and identify the process and user account. Check separately for evidence of data transfer.','Limit access to mail stores and investigate unexpected processes reading mail data.']
};
const owaspGuidance={
 A01:['Broken Access Control','A01_2025-Broken_Access_Control','Enforce authorization on the server for every protected action and object. Verify permitted and denied cases with regression tests.'],
 A02:['Security Misconfiguration','A02_2025-Security_Misconfiguration','Compare settings to a hardened baseline, remove unnecessary features or permissions, and verify the deployed configuration.'],
 A05:['Injection','A05_2025-Injection','Use parameterized interfaces appropriate to the interpreter and avoid building commands or queries from untrusted text. Verify the fix with authorized regression tests.']
};
const appRiskKey='maltrace.compare.appRisk.v1';
let appRiskNotes={};
try{const shared=JSON.parse(localStorage.getItem(appRiskKey)||'{}');if(cmpRecord(shared))appRiskNotes=shared}catch{}
function referenceLink(title,url){
 const link=el('a','',title);link.href=url;link.target='_blank';link.rel='noopener noreferrer';return link;
}
function responsePanel(sample,other,matches,detailed){
 const panel=el('section','compare-block');panel.setAttribute('aria-label','Technique IDs and response');
 panel.append(cmpHeading('Technique IDs and response'));
 const byId=new Map();
 for(const row of matches)if(Object.hasOwn(responseGuidance,row.id)){
   if(!byId.has(row.id))byId.set(row.id,[]);
   byId.get(row.id).push(row);
 }
 const withoutGuidance=[...new Set(matches.map(row=>row.id))]
   .filter(id=>Object.hasOwn(attackTechniqueCatalog,id)&&!byId.has(id));
 if(!byId.size&&!withoutGuidance.length)panel.append(el('p','muted','No supported shared ATT&CK technique in this view.'));
 let shown=0;
 for(const [id,rows] of byId){
   const [label,investigate,respond]=responseGuidance[id];
   const code=id.toUpperCase();
   const link=referenceLink(code+' · '+label,'https://attack.mitre.org/techniques/'+code.replace('.','/')+'/');
   if(!detailed){const line=el('p');line.append(link);panel.append(line);continue}
   const box=el('details');box.open=shown++===0;
   box.append(el('summary','',code+' · '+label),link);
   const evidence=el('ul');
   for(const row of rows){
     evidence.append(el('li','',sample.name+' · '+row.left),el('li','',other.name+' · '+row.right));
   }
   box.append(el('strong','','Evidence behind this mapping'),evidence,el('p','','Investigate: '+investigate),el('p','','Defensive response: '+respond));
   panel.append(box);
 }
 for(const id of withoutGuidance){
   const line=el('p','',attackTechniqueCatalog[id]+' · ');line.append(attackTechniqueLink(id));panel.append(line);
 }
 if(byId.size||withoutGuidance.length)panel.append(el('p','muted','These IDs describe matched technique evidence or reported mappings. A match is not proof of malicious intent or malware family.'));
 panel.append(owaspReviewPanel(sample,detailed));
 return panel;
}
function owaspReviewPanel(sample,detailed){
 const key=reviewId(sample), note=appRiskNotes[key];
 const selected=note&&Object.hasOwn(owaspGuidance,note.category)&&typeof note.evidence==='string'&&note.evidence.trim()?note:null;
 const box=el('div','evidence-entry');box.append(el('h4','','OWASP Top 10:2025'));
 if(selected){
   const [name,slug,mitigation]=owaspGuidance[selected.category];
   box.append(referenceLink(selected.category+':2025 · '+name,'https://top10.owasp.org/2025/'+slug+'/'),el('p','','Analyst-supplied web application evidence: '+selected.evidence));
   if(detailed)box.append(el('p','','Defensive response: '+mitigation));
 }else box.append(el('p','muted','No web application weakness documented. Malware behavior alone is not mapped to OWASP.'));
 if(!detailed)return box;
 const editor=el('details');editor.append(el('summary','','Document a web application weakness'));
 editor.append(el('p','muted','Use this only if you independently verified a weakness in a web application. This note applies to '+sample.name+'.'));
 const form=el('form','compare-review');
 const categoryLabel=el('label','field','OWASP category'),category=el('select');
 for(const [id,label] of [['','No category'],...Object.entries(owaspGuidance).map(([id,[title]])=>[id,id+':2025 · '+title])]){
   const option=el('option','',label);option.value=id;category.append(option);
 }
 category.value=selected?.category||'';
 const evidenceLabel=el('label','field','Web application evidence'),evidence=el('textarea');
 evidence.rows=3;evidence.maxLength=600;evidence.value=selected?.evidence||'';
 const save=el('button','button','Save OWASP note');save.type='submit';
 const feedback=el('p','muted');feedback.setAttribute('role','status');
 categoryLabel.append(category);evidenceLabel.append(evidence);form.append(categoryLabel,evidenceLabel,save,feedback);editor.append(form);box.append(editor);
 form.onsubmit=e=>{
   e.preventDefault();
   const value=evidence.value.trim();
   if(category.value&&(!Object.hasOwn(owaspGuidance,category.value)||!value)){
     feedback.textContent='Add evidence from the verified web application weakness before saving.';evidence.focus();return;
   }
   if(category.value)appRiskNotes[key]={category:category.value,evidence:value};
   else delete appRiskNotes[key];
   let persisted=true;try{localStorage.setItem(appRiskKey,JSON.stringify(appRiskNotes))}catch{persisted=false}
   const replacement=owaspReviewPanel(sample,true);box.replaceWith(replacement);
   replacement.querySelector('details').open=true;
   replacement.querySelector('[role=status]').textContent=persisted?'OWASP note updated.':'OWASP note updated for this session only.';
   replacement.querySelector('button').focus();
 };
 return box;
}
