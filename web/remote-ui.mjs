// V55: remote connections live in Settings → Analysis Setup; the group's disclosure controls visibility.
const section=$('setup-settings'), dialog=$('settings-dialog'), select=$('remote-profile'), form=$('remote-form');
let profiles=[], busy=false;
const current=()=>profiles.find(profile=>profile.id===select.value);
const request=(operation,body)=>api('/api/remote/'+operation,{
  method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)
},35000);
const feedback=(text,error=false)=>{
  $('remote-status').textContent=text;
  $('remote-status').classList.toggle('error',error);
};
function controls(){
  const profile=current();
  select.disabled=busy;
  $('remote-test').disabled=$('remote-import').disabled=busy||!profile?.hasCredential;
  $('remote-remove').disabled=busy||!profile;
  form.querySelector('[type=submit]').disabled=busy;
  $('remote-connection-state').textContent=profile?[profile.state,profile.message,profile.url].filter(Boolean).join(' · '):'Add a connection to get started.';
}
function showProfile(){
  const profile=current();
  form.elements.name.value=profile?.name||'';
  form.elements.url.value=profile?.url||'';
  form.elements.token.value='';
  form.elements.clearToken.checked=false;
  controls();
}
function fill(list,id=select.value){
  profiles=list;
  select.replaceChildren(...[{id:'',name:'New connection'},...list].map(({id,name})=>{
    const option=el('option','',name);option.value=id;return option;
  }));
  select.value=list.some(profile=>profile.id===id)?id:'';
  showProfile();
}
async function refresh(){
  const {profiles}=await api('/api/remote');
  fill(profiles);
}
async function run(progress,work){
  if(busy)return;
  busy=true;controls();feedback(progress);
  try{await work()}
  catch(error){feedback(error.message,true)}
  finally{busy=false;controls()}
}
select.onchange=()=>{showProfile();feedback('')};
form.onsubmit=event=>{
  event.preventDefault();
  const fields=form.elements;
  const data={id:select.value,name:fields.name.value.trim(),url:fields.url.value.trim(),token:fields.token.value.trim(),
    clearToken:fields.clearToken.checked,approval:fields.approval.value.trim()};
  fields.token.value=fields.approval.value='';
  run('Saving connection…',async()=>{
    const result=await request('profile',data);
    fill(result.profiles,result.id);feedback('Connection saved. Use Test connection before retrieving a report.');
  });
};
$('remote-remove').onclick=()=>{
  if(!form.elements.approval.reportValidity()||!confirm('Remove this connection and forget its token? Imported reports will be kept.'))return;
  const approval=form.elements.approval.value.trim();
  form.elements.approval.value='';
  run('Removing connection…',async()=>{
    const result=await request('remove',{id:select.value,approval});
    fill(result.profiles,'');feedback('Connection removed.');
  });
};
$('remote-test').onclick=()=>run('Testing read-only access…',async()=>{
  try{await request('test',{id:select.value});feedback('Connection successful.')}
  finally{await refresh().catch(()=>{})}
});
$('remote-import').onclick=()=>{
  const field=$('remote-task'),task=field.valueAsNumber;
  if(!Number.isSafeInteger(task)||task<=0){feedback('Enter a positive numeric task ID.',true);field.focus();return}
  run('Checking task status and retrieving the completed report…',async()=>{
    try{
      const {report,source}=await request('import',{id:select.value,task});
      feedback('Validating and importing the report…');
      const [record]=adapters(report,'Remote CAPE task '+task);
      record.provenance='remote-retrieved';
      record.analysis=reportAnalysis({...record.analysis,source:'remote-server',remote:source});
      const duplicate=reports.find(item=>item.provenance==='remote-retrieved'&&item.sha256===record.sha256&&
        item.analysis?.remote?.url===source.url&&item.analysis.remote.task===source.task);
      if(duplicate){refreshReports(duplicate.uid);feedback('This completed report is already in Compare.');return}
      const saved=saveNewReport(record);
      feedback(saved?'Completed report imported into Compare.':'Report is available in Compare but could not be saved. Export it before closing.',!saved);
    }finally{await refresh().catch(()=>{})}
  });
};
function visibleRefresh(){
  if(dialog.open&&section.open&&!section.hidden&&!busy)refresh().catch(error=>feedback(error.message,true));
}
section.addEventListener('toggle',visibleRefresh);
$('settings-open').addEventListener('click',visibleRefresh);
dialog.addEventListener('close',()=>{form.elements.token.value=form.elements.approval.value='';$('tool-approval').value=''});
$('remote-open').onclick=()=>{
  $('settings-search').value='';
  $('settings-search').dispatchEvent(new Event('input'));
  section.open=true;
  $('settings-open').click();
  $('remote-title').scrollIntoView({block:'start'});$('remote-profile').focus();
};
