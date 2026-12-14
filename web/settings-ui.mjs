const dialog=$('settings-dialog');
let values, timer, refreshing=false, jobSnapshot='';
const performanceKey='maltrace.performance.v1';
// V55: four groups (General, Analysis Setup, Storage & Data, About & Diagnostics). A section is visible when its group is
// open and not filtered out; nested <details> must also be open.
const section=id=>{const n=$(id+'-settings'),g=n.closest('[data-settings-group]');return (n.tagName!=='DETAILS'||n.open)&&g.open&&!g.hidden};
const size=bytes=>(bytes/1024**3).toFixed(1)+' GiB';
const modeLabel=mode=>({local:'process on this computer',remote:'retrieve from a remote server'})[mode]||'process on this computer';
const post=(path,data={})=>api(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
const message=text=>{$('settings-status').textContent=text};

const fields={
  hardware:[
    ['localRam','Local: total RAM (MiB)',512,1048576],['localAvailable','Local: available RAM (MiB)',128,1048576],
    ['localCores','Local: logical CPU cores',1,256],['localDisk','Local: free disk (MiB)',128,1048576],
    ['remoteRam','Remote: minimum total RAM (MiB)',512,1048576],['lowMemory','Low memory warning (MiB)',128,65536],
    ['interval','Monitoring interval (ms)',1000,60000]
  ],
  queue:[['concurrency','Concurrent local tasks',1,2],['timeout','Running time limit (seconds)',5,190]],
  cache:[['cacheMiB','Cache limit (MiB)',8,256]]
};
for(const [group,controls] of Object.entries(fields)){
  for(const [name,label,min,max] of controls){
    const field=el('label','field',label),input=el('input');
    Object.assign(input,{name,type:'number',required:true,min,max});
    field.append(input);$(group+'-fields').append(field);
  }
}
// V40: no manual performance profile. Animations pause automatically for background tabs,
// reduced-motion preferences and low available memory. The V39 preference is discarded.
const reducedMotion=matchMedia('(prefers-reduced-motion: reduce)');
let lowMemoryNow=false;
function autoPerformance(){document.body.toggleAttribute('data-performance',reducedMotion.matches||lowMemoryNow||document.hidden)}
reducedMotion.addEventListener?.('change',autoPerformance);
document.addEventListener('visibilitychange',autoPerformance);
try{localStorage.removeItem(performanceKey)}catch{}
autoPerformance();
function fillSettings(data){
  values=data.values;
  for(const [group,controls] of Object.entries(fields)){
    const form=$(group+'-form');
    for(const [name] of controls)form.elements[name].value=values[name];
  }
}
function describe(h){
  const disk=h.disk?size(h.disk.free)+' free on the analysis volume':'Analysis volume unavailable';
  return `Recommended: ${modeLabel(h.recommendation)} · ${size(h.totalRam)} RAM (${size(h.availableRam)} available) · ${h.cores} logical CPU cores · ${disk}.`;
}
function renderHardware(h){
  $('hardware-summary').textContent=describe(h);
  const readings=[
    ['CPU',h.cpu===null?'Collecting first sample':Math.round(h.cpu)+'%'],
    ['RAM',size(h.totalRam-h.availableRam)+' used / '+size(h.totalRam)],
    ['Disk',h.disk?size(h.disk.total-h.disk.free)+' used / '+size(h.disk.total):'Unavailable']
  ];
  $('resource-readout').replaceChildren(...readings.flatMap(([label,text])=>[el('dt','',label),el('dd','',text)]));
  $('memory-warning').hidden=!h.lowMemory;
  lowMemoryNow=Boolean(h.lowMemory);autoPerformance();
}
function renderQueue({jobs}){
  const snapshot=JSON.stringify(jobs);
  if(snapshot===jobSnapshot)return;
  jobSnapshot=snapshot;
  $('queue-list').replaceChildren(...jobs.map(job=>{
    const row=el('li','',job.kind+' · '+job.state+' · '+job.progress+' ');
    if(['Pending','Running'].includes(job.state)){
      const button=el('button','button subtle','Cancel');button.type='button';
      button.setAttribute('aria-label','Cancel '+job.kind+' analysis');
      button.onclick=async()=>{
        button.disabled=true;
        try{await post('/api/queue/cancel',{id:job.id});renderQueue(await api('/api/queue'))}
        catch(err){message(err.message);button.disabled=false}
      };
      row.append(button);
    }
    return row;
  }));
  if(!jobs.length)$('queue-list').append(el('li','muted','No local analysis jobs yet.'));
}
function renderCache(data){
  $('cache-summary').textContent=`${data.entries} cached reports · ${(data.bytes/1024**2).toFixed(2)} MiB used · ${data.hits} cache hits.`;
  $('cache-history').replaceChildren(...data.history.map(row=>el('li','',new Date(row.time).toLocaleString('en')+' · '+row.kind+' · '+(row.hit?'Cache hit':'Analysis completed'))));
}
function canMonitor(){return dialog.open&&!document.hidden&&section('resource')}
function schedule(){
  clearTimeout(timer);
  if(!refreshing&&canMonitor())timer=setTimeout(update,0);
}
async function update(){
  if(!canMonitor())return;
  refreshing=true;
  try{
    const requests=[];
    if(section('resource'))requests.push(api('/api/hardware').then(data=>{if(dialog.open&&!document.hidden)renderHardware(data)}));
    if(section('queue'))requests.push(api('/api/queue').then(data=>{if(dialog.open&&!document.hidden)renderQueue(data)}));
    await Promise.all(requests);
  }catch(err){if(dialog.open)message(err.message)}
  finally{
    refreshing=false;
    if(canMonitor())timer=setTimeout(update,Math.max(values?.interval||2500,document.body.hasAttribute('data-performance')?5000:0));
  }
}
function fillTools(metadata,paths){
  $('dependency-fields').replaceChildren(...Object.entries(metadata).map(([id,tool])=>{
    const group=el('section','compare-block'),label=el('label','field',tool.name+' executable path');
    const input=el('input');input.name=id;input.value=paths[id]||'';input.maxLength=1024;input.spellcheck=false;
    input.placeholder='Use automatic detection';
    const status=el('p','muted','Not checked');status.id='dependency-'+id;
    label.append(input);group.append(label,status,referenceLink('Official '+tool.name+' download',tool.url));
    return group;
  }));
  $('check-dependencies').disabled=$('save-dependencies').disabled=false;
}
async function checkTools(){
  const {tools}=await post('/api/dependencies');
  const report=[];
  for(const [id,tool] of Object.entries(tools)){
    const status=$('dependency-'+id);
    if(status)status.replaceChildren(el('strong','',tool.status),document.createTextNode(' · Version: '+(tool.version||'Unknown')+' · Path: '+(tool.path||'Not detected')));
    report.push([tool.name||id,tool.status,tool.version?'version '+tool.version:'']);
  }
  // V55 Check setup: one summary of local tools, the CAPE sandbox and remote connections.
  const profiles=[...$('remote-profile').options].filter(o=>o.value).length;
  report.push(['CAPE sandbox',$('engine-cape')?.textContent.trim()||'Not checked',''],
    ['Remote connections',profiles?profiles+' saved profile'+(profiles===1?'':'s'):'None configured','test a profile below to check it']);
  $('setup-report').replaceChildren(...report.map(([name,state,note])=>{const li=el('li');li.dataset.state=/ready|available|configured|saved/i.test(state)&&!/unavailable|not/i.test(state)?'ok':'warn';
    li.append(el('strong','',name+': '),document.createTextNode(state+(note?' · '+note:'')));return li}));
}
async function action(work){
  message('Working…');
  try{await work();message('Settings updated.')}
  catch(err){message(err.message)}
}
for(const group of Object.keys(fields)){
  $(group+'-form').onsubmit=event=>{
    event.preventDefault();
    const form=event.currentTarget;
    const patch=Object.fromEntries(fields[group].map(([name])=>[name,form.elements[name].valueAsNumber]));
    action(async()=>{
      fillSettings(await post('/api/settings',{values:patch}));
      if(group==='hardware')renderHardware(await api('/api/hardware'));
      if(group==='cache')renderCache(await api('/api/cache'));
      schedule();
    });
  };
}
$('check-dependencies').onclick=()=>action(checkTools);
$('dependency-form').onsubmit=event=>{
  event.preventDefault();
  if($('save-dependencies').disabled)return;
  const paths=Object.fromEntries(['ghidra','java','capa','objdump'].map(id=>[id,event.currentTarget.elements[id].value.trim()]));
  const approval=$('tool-approval').value.trim();
  action(async()=>{
    await post('/api/settings',{paths,approval});
    $('tool-approval').value='';
    await checkTools();
    if(isLocalAnalysis()){checkDisassemblyConfig();checkDecompileConfig()}
  });
};
$('clear-cache').onclick=()=>{
  if(!confirm('Clear cached local analysis reports and cache history? Your report library is kept.'))return;
  action(async()=>renderCache(await post('/api/cache/clear',{confirm:true})));
};
$('settings-open').onclick=async event=>{
  event?.preventDefault();
  if(dialog.open)return;
  dialog.showModal();$('settings-title').focus();
  $('check-dependencies').disabled=$('save-dependencies').disabled=true;
  message('Reading local settings…');
  try{
    const [data,hardware]=await Promise.allSettled([api('/api/settings'),api('/api/hardware')]);
    if(!dialog.open)return;
    if(hardware.status==='fulfilled')renderHardware(hardware.value);
    else $('hardware-summary').textContent='Hardware information is unavailable.';
    if(data.status==='rejected')throw data.reason;
    fillSettings(data.value);fillTools(data.value.tools,data.value.paths);
    if(section('cache'))renderCache(await api('/api/cache'));
    message('');schedule();
  }catch(err){message(err.message)}
};
const groups=[...dialog.querySelectorAll('[data-settings-group]')];
let openedBeforeSearch=null;
$('settings-search').oninput=event=>{
  const terms=event.target.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
  if(terms.length&&!openedBeforeSearch)openedBeforeSearch=groups.map(group=>group.open);
  let matches=0;
  groups.forEach((group,index)=>{
    const words=(group.firstElementChild.textContent+' '+group.dataset.keywords).toLowerCase();
    const match=terms.every(term=>words.includes(term));group.hidden=!match;
    if(match)matches++;
    if(terms.length&&match)group.open=true;
    else if(!terms.length&&openedBeforeSearch)group.open=openedBeforeSearch[index];
  });
  if(!terms.length)openedBeforeSearch=null;
  $('settings-search-status').textContent=terms.length?(matches?matches+' matching settings sections.':'No matching settings.'):'';
  schedule();
};
$('settings-close').onclick=()=>dialog.close();
const backupShape='maltrace/settings-v1';
const preferenceValues={
  presentation:[presentationKey,['standard','expert']],
  processing:[analysisModeKey,['local','remote']],
  compareView:[compareViewKey,['overview','detailed']]
};
function backupPreferences(){
  const out={};
  for(const [name,[key,allowed]] of Object.entries(preferenceValues)){
    const value=localStorage.getItem(key);if(allowed.includes(value))out[name]=value;
  }
  out.highlight={on:codeHlPrefs.on,tab:codeHlPrefs.tab,filter:codeHlPrefs.filter};
  return out;
}
function readSettingsBackup(raw){
  if(!obj(raw)||raw.schema!==backupShape||Object.keys(raw).some(k=>!['schema','settings','preferences'].includes(k))||
    !obj(raw.settings)||!obj(raw.preferences))throw Error('This file is not a MalTrace settings backup.');
  const prefs={};
  for(const [name,value] of Object.entries(raw.preferences)){
    if(name==='highlight'){
      if(!obj(value)||typeof value.on!=='boolean'||!['both','assembly','c'].includes(value.tab)||!['all','matched'].includes(value.filter)||
         Object.keys(value).some(k=>!['on','tab','filter'].includes(k)))throw Error('Invalid highlighting preference in the backup.');
      prefs.highlight={on:value.on,tab:value.tab,filter:value.filter};
    }else{
      if(!Object.hasOwn(preferenceValues,name)||!preferenceValues[name][1].includes(value))
        throw Error('The backup contains an invalid browser preference.');
      prefs[name]=value;
    }
  }
  return {values:raw.settings,prefs};
}
$('settings-backup').onclick=async()=>{
  try{
    const data=await api('/api/settings');
    download({schema:backupShape,settings:data.values,preferences:backupPreferences()},'maltrace-settings.json');
    message('Settings backup downloaded.');
  }catch(error){message('Could not back up settings. '+error.message)}
};
$('settings-restore').onclick=()=>$('settings-backup-file').click();
$('settings-backup-file').onchange=async event=>{
  const file=event.currentTarget.files[0];event.currentTarget.value='';
  if(!file)return;
  let restoringServer=false;
  try{
    if(file.size>32768)throw Error('Choose a settings backup no larger than 32 KiB.');
    const backup=readSettingsBackup(JSON.parse(await file.text()));
    if(!confirm('Replace the supported preferences and resource settings with this backup?'))return;
    const data=await post('/api/settings',{values:backup.values});
    restoringServer=true;
    fillSettings(data);
    for(const [name,[key]] of Object.entries(preferenceValues))if(backup.prefs[name])localStorage.setItem(key,backup.prefs[name]);
    if(backup.prefs.highlight){
      localStorage.setItem(codeHlKey,JSON.stringify(backup.prefs.highlight));
      Object.assign(codeHlPrefs,backup.prefs.highlight);codeHlStore(true);
    }
    if(backup.prefs.presentation)presentation=backup.prefs.presentation;
    if(backup.prefs.processing){analysisMode=backup.prefs.processing;applyAnalysisMode()}
    if(backup.prefs.compareView){compareView=backup.prefs.compareView;render()}
    message('Settings restored.');schedule();
  }catch(error){
    message((restoringServer?'Server settings restored, but browser preferences could not all be saved. ':'Settings were not restored. ')+error.message);
  }
};
dialog.addEventListener('close',()=>{clearTimeout(timer);$('settings-open').focus()});
$('about-settings').addEventListener('toggle',schedule);
$('storage-settings').addEventListener('toggle',async()=>{
  if(!dialog.open||!section('cache'))return;
  try{renderCache(await api('/api/cache'))}catch(err){message(err.message)}
});
document.addEventListener('visibilitychange',schedule);
$('setup-open').addEventListener('click',async()=>{
  try{$('setup-hardware').textContent=describe(await api('/api/hardware'))}
  catch{$('setup-hardware').textContent='Hardware recommendation unavailable. Start the local MalTrace server to check this computer.'}
});
// One check at startup so low-memory systems pause decorative animation without polling.
api('/api/hardware').then(h=>{lowMemoryNow=Boolean(h.lowMemory);autoPerformance()}).catch(()=>{});
