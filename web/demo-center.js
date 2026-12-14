// MalTrace Demo Center (room "demo", #demo-center). Guided demonstrations that import synthetic reports,
// benign executables, a recorded benign session and inert intelligence through the normal importers.
// Depends on index.html globals ($, el, reports) and on demo-fixtures.js, sandbox-workspace.js,
// intel-workspace.js. Nothing here contacts the network: fixture assets are served by the local server.
const dcGroups=['Getting Started','Static Analysis','Behavioral Investigation','Advanced Comparison','Evidence Visualization','Threat Intelligence','Benchmarking'];
let dcStatus='';
const dcCmp=()=>demoComparisons().reports;
const dcCat=k=>demoCategoryReport(k);
const dcIllustration=(n)=>({src:'/fixtures/screens/illustration-'+n+'.png',illustrative:true,provenance:'Illustrative image · synthetic educational drawing, not captured from any machine'});
// Each card: what it shows, which data it uses, what to expect, and two actions.
const demoCards=[
 {id:'first-compare',group:'Getting Started',name:'First comparison: ransomware variants',difficulty:'Beginner',dataset:'Synthetic reports',
  description:'Compare a synthetic ransomware report with a close variant and read why they are similar.',
  features:['Compare ranking','Similarity explanation','Evidence inspector'],
  expected:['The close variant ranks first for the baseline.','The explanation lists shared and differing findings by category.','Every finding is labeled Synthetic.'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[0]],open:'Cmp · ransomware baseline'},compare:{reports:()=>dcCmp().slice(0,4),a:'Cmp · ransomware baseline',b:'Cmp · ransomware close variant'}},
 {id:'benign-control',group:'Getting Started',name:'Benign control',difficulty:'Beginner',dataset:'Synthetic reports',
  description:'A synthetic benign text editor compared with a second benign build. Similarity between two benign programs says nothing about risk.',
  features:['Severity kept separate from similarity','Declared assessment'],
  expected:['Severity stays Low; the high similarity does not raise it.','Common discovery findings appear on both sides.'],
  investigate:{kind:'stored',reports:()=>[dcCat('benign')],open:'Synthetic benign text editor'},compare:{reports:()=>dcCmp().slice(5,7),a:'Cmp · benign control A',b:'Cmp · benign control B'}},
 {id:'robustness',group:'Getting Started',name:'Invalid and incomplete inputs',difficulty:'Beginner',dataset:'Error fixtures',
  description:'Imports malformed JSON, an unsupported schema version, duplicate finding IDs and an unknown format next to valid edge cases.',
  features:['Import validation','Clear error messages','Backward compatibility'],
  expected:['Four files are rejected with a reason each.','Files with missing optional fields, duplicated records and broken references are accepted and show "Evidence unavailable" where data is missing.'],
  investigate:{kind:'errors'},compare:null,compareWhy:'Rejected files cannot be compared.'},
 {id:'pe-x64-debug',group:'Static Analysis',name:'Benign PE: x64 debug build',difficulty:'Intermediate',dataset:'Benign executable',
  description:'A harmless C program (sorting, searching, string handling, structures, error paths) built with symbols. Open it in the Expert Workbench.',
  features:['PE parsing','objdump disassembly','Ghidra decompilation','Function navigation'],
  expected:['Two sections or more and a PE32+ header.','With objdump configured, functions such as insertion_sort and binary_search are listed.','Ghidra, if configured, decompiles main into C.'],
  investigate:{kind:'static',path:'/fixtures/pe/bin/fixture-x64-debug.exe'},compare:null,compareWhy:'A local static report has one header finding, so a comparison would not be meaningful.'},
 {id:'pe-x86-release',group:'Static Analysis',name:'Benign PE: x86 release build',difficulty:'Intermediate',dataset:'Benign executable',
  description:'The same program built for 32-bit Windows with optimization and no symbols.',
  features:['PE32 parsing','Stripped binary navigation','Strings'],
  expected:['A PE32 header with machine i386.','No function names: navigation relies on addresses.','The strings view shows the program’s messages.'],
  investigate:{kind:'static',path:'/fixtures/pe/bin/fixture-x86-release.exe'},compare:null,compareWhy:'A local static report has one header finding, so a comparison would not be meaningful.'},
 {id:'infostealer',group:'Behavioral Investigation',name:'Synthetic infostealer investigation',difficulty:'Intermediate',dataset:'Synthetic reports',
  description:'Process tree, timeline, network metadata and ATT&CK findings for an invented infostealer.',
  features:['Sandbox workspace','Process relationships','Timeline','Network metadata'],
  expected:['Two processes with a documented parent link.','HTTP metadata for a reserved .example domain, shown defanged in intelligence views.'],
  investigate:{kind:'stored',reports:()=>[dcCat('infostealer')],open:'Synthetic infostealer scenario'},compare:{reports:()=>[dcCat('infostealer'),dcCat('rat')],a:'Synthetic infostealer scenario',b:'Synthetic remote access scenario'}},
 {id:'recorded',group:'Behavioral Investigation',name:'Recorded benign session',difficulty:'Beginner',dataset:'Benign recording',
  description:'A genuine recording of the harmless GUI and console fixtures on a Windows workstation, with two dialog screenshots.',
  features:['Replay','Screenshot evidence','Image hash verification'],
  expected:['The session is labeled as a recorded benign session, not CAPE and not malware.','Two real dialog screenshots synchronize with recorder events.','Verify image hash returns the hash stored in the recording.'],
  investigate:{kind:'recorded',tab:'replay'},compare:{kind:'screens-recorded'}},
 {id:'replay',group:'Behavioral Investigation',name:'Synthetic educational replay',difficulty:'Intermediate',dataset:'Synthetic session',
  description:'A 90-second invented timeline with six illustrated frames at different resolutions.',
  features:['Playback, pause, speed','Scrubbing','Event filters','Screenshot synchronization'],
  expected:['The banner states that this is not a live session.','Frames are labeled Illustrative and carry a visible SYNTHETIC ILLUSTRATION banner.'],
  investigate:{kind:'cape',fixture:'replay-synthetic',tab:'replay',frames:[1,2,3,4,5,6].map(dcIllustration)},compare:{kind:'screens-synthetic'}},
 {id:'screens-missing',group:'Behavioral Investigation',name:'Missing and invalid screenshots',difficulty:'Advanced',dataset:'Synthetic session',
  description:'Screenshot metadata that points to a missing process, one frame without an image and one file that is not an image.',
  features:['Evidence unavailable states','Invalid image handling','Broken references'],
  expected:['The invalid file is reported as "Evidence unavailable" instead of being shown as an image.','The third documented screenshot has no image, so only the two supplied frames appear.','A process whose reported parent is missing is shown at the top level; no parent is invented.'],
  investigate:{kind:'cape',fixture:'broken-references-session',tab:'screens',frames:[{...dcIllustration(1),number:1},{src:'/fixtures/screens/invalid-image.png',illustrative:true,number:2,provenance:'Invalid image fixture · the file is not an image'}]},compare:null,compareWhy:'This demo checks error handling only.'},
 {id:'identical',group:'Advanced Comparison',name:'Identical reports and duplicated observations',difficulty:'Intermediate',dataset:'Synthetic reports',
  description:'An identical copy and a copy whose network and timeline records are repeated three times.',
  features:['Deduplication','Stable scoring'],
  expected:['The identical copy reaches the maximum similarity.','Duplicated records give the same per-category result as the identical copy.'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[12]],open:'Cmp · duplicated observations'},compare:{reports:()=>[dcCmp()[0],dcCmp()[1],dcCmp()[12]],a:'Cmp · ransomware baseline',b:'Cmp · duplicated observations'}},
 {id:'partial',group:'Advanced Comparison',name:'Partial overlap versus unrelated',difficulty:'Intermediate',dataset:'Synthetic reports',
  description:'A partial overlap and an unrelated infostealer against the same baseline.',
  features:['Ranking order','Shared versus unique findings'],
  expected:['Order: close variant, partial overlap, unrelated.','The unrelated report shares no findings with the baseline.'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[3]],open:'Cmp · ransomware partial overlap'},compare:{reports:()=>dcCmp().slice(0,5),a:'Cmp · ransomware baseline',b:'Cmp · ransomware partial overlap'}},
 {id:'common',group:'Advanced Comparison',name:'Common findings in unrelated programs',difficulty:'Advanced',dataset:'Synthetic reports',
  description:'A backup utility and a remote access tool share only generic discovery findings.',
  features:['Rarity weighting','Common technique caveat'],
  expected:['Some similarity appears, carried only by common discovery techniques.','This overlap must not be read as a family link.'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[7]],open:'Cmp · common findings: backup utility'},compare:{reports:()=>dcCmp().slice(7,9),a:'Cmp · common findings: backup utility',b:'Cmp · common findings: remote access tool'}},
 {id:'missing',group:'Advanced Comparison',name:'Missing evidence',difficulty:'Advanced',dataset:'Synthetic reports',
  description:'A static-only report compared with a complete report of the same scenario.',
  features:['Evidence coverage','Not comparable states'],
  expected:['Dynamic categories are shown as unavailable, not as a mismatch.','Coverage is reported separately from similarity.'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[9]],open:'Cmp · missing evidence: static only'},compare:{reports:()=>[dcCmp()[0],dcCmp()[9]],a:'Cmp · ransomware baseline',b:'Cmp · missing evidence: static only'}},
 {id:'contradictory',group:'Advanced Comparison',name:'Contradictory runs',difficulty:'Advanced',dataset:'Synthetic reports',
  description:'Two runs of the same sample hash disagree: one encrypts lab files, the other shows no file activity.',
  features:['Run separation','Declared assessments'],
  expected:['Both runs stay separate; neither overrides the other.','Their declared assessments differ (Critical and Low).'],
  investigate:{kind:'stored',reports:()=>[dcCmp()[10],dcCmp()[11]],open:'Cmp · contradictory run 1 (encrypts)'},compare:{reports:()=>dcCmp().slice(10,12),a:'Cmp · contradictory run 1 (encrypts)',b:'Cmp · contradictory run 2 (no file activity)'}},
 {id:'graph-small',group:'Evidence Visualization',name:'Small evidence graph',difficulty:'Beginner',dataset:'Synthetic session',
  description:'Eight processes in branches, with files, registry keys, network metadata and screenshots.',
  features:['Graph rendering','Node selection','Branch expansion'],
  expected:['Process branches follow documented parent IDs only.','Selecting a node shows its source path in the report.'],
  investigate:{kind:'cape',fixture:'graph-small',tab:'graph'},compare:{kind:'graph-pair'}},
 {id:'graph-medium',group:'Evidence Visualization',name:'Medium evidence graph',difficulty:'Intermediate',dataset:'Synthetic session',
  description:'Sixty processes, 200 files and 120 registry keys.',
  features:['Collapsed groups','Category filters','Search','Minimap'],
  expected:['Large groups start collapsed with a count.','Search finds a node and centers it.'],
  investigate:{kind:'cape',fixture:'graph-medium',tab:'graph'},compare:{kind:'graph-pair'}},
 {id:'graph-large',group:'Evidence Visualization',name:'Large evidence graph',difficulty:'Advanced',dataset:'Synthetic session',
  description:'400 processes, 1,000 files, 1,000 registry keys and 500 DNS lookups.',
  features:['Progressive loading','Pan and zoom','Bounded rendering'],
  expected:['Groups load in pages ("Load more").','The graph stays responsive while panning and zooming.'],
  investigate:{kind:'cape',fixture:'graph-large',tab:'graph'},compare:{kind:'graph-pair'}},
 {id:'events-10000',group:'Evidence Visualization',name:'10,000 recorded events',difficulty:'Advanced',dataset:'Synthetic session',
  description:'A synthetic session with 10,000 API events across six processes.',
  features:['Event bounds','Timeline paging','Replay with many events'],
  expected:['MalTrace shows the first 5,000 events and says that the list is bounded.','Paging and replay stay responsive.'],
  investigate:{kind:'cape',fixture:'events-10000',tab:'timeline'},compare:null,compareWhy:'This demo measures volume, not similarity.'},
 {id:'ioc',group:'Threat Intelligence',name:'IOC correlation with a synthetic feed',difficulty:'Intermediate',dataset:'Inert intelligence',
  description:'Six synthetic category reports and a synthetic feed. Indicators are reserved example domains and documentation IP ranges.',
  features:['Confirmed matches','Documented associations','Defanged indicators','Offline hash lookup'],
  expected:['Confirmed matches across reports are separate from feed associations.','No indicator is a link and nothing is contacted.'],
  investigate:{kind:'intel',tab:'correlations'},compare:{kind:'intel-explorer'}},
 {id:'cvss',group:'Threat Intelligence',name:'STIX bundle and CVSS 3.1 / 4.0',difficulty:'Advanced',dataset:'Inert intelligence',
  description:'A STIX 2.1 bundle and synthetic CVE records in the unassigned CVE-2099 range.',
  features:['STIX import','CVSS 3.1 and 4.0 display','Advisories and mitigations'],
  expected:['Scores, vectors and sources appear per CVSS version.','Ratings are labeled synthetic and kept separate from severity.'],
  investigate:{kind:'intel',tab:'vulns',stix:true},compare:{kind:'intel-explorer'}},
 {id:'bench-lab',group:'Benchmarking',name:'Benchmark lab',difficulty:'Intermediate',dataset:'Synthetic benchmark',
  description:'The bundled labeled synthetic dataset with precision, recall, F1, false positive rate, Top-1/Top-5 and timing.',
  features:['Measured metrics','Reproducibility','Limitations'],
  expected:['Three runs produce the same fingerprint.','Results describe synthetic data, not real-world classification accuracy.'],
  investigate:{kind:'benchmark'},compare:{reports:()=>demoBenchmark().reports.map(r=>({schema:'maltrace/v1',name:r.name,synthetic:true,findings:r.findings})),a:'Bench · ambiguous loader 1',b:null}}];

const dcFile=(name,data)=>new File([typeof data==='string'?data:JSON.stringify(data)],name,{type:'application/json'});
const dcWait=ms=>new Promise(r=>setTimeout(r,ms));
async function dcFind(selector,ms=4000){for(let t=0;t<ms;t+=50){const x=document.querySelector(selector);if(x)return x;await dcWait(50)}throw Error('The workspace did not finish loading.')}
const dcGo=async hash=>{if(location.hash!==hash){location.hash=hash;await dcWait(30)}if(typeof syncRoom==='function')syncRoom()};
function dcSay(text){dcStatus=text;const s=$('demo-status');if(s)s.textContent=text}
async function dcImportReports(list){
 // Import through the Compare importer; skip reports that are already in the library.
 const missing=list.filter(r=>!reports.some(x=>x.name===r.name&&x.synthetic===Boolean(r.synthetic)&&(x.saved||x.pendingSave)));
 if(missing.length)await $('files').onchange({target:{files:[dcFile('demo-fixtures.json',missing)],set value(v){}}});
 return list.map(r=>reports.find(x=>x.name===r.name));
}
async function dcSelect(a,b){
 const ra=reports.find(x=>x.name===a&&(x.saved||x.pendingSave))||reports.find(x=>x.name===a);if(!ra)throw Error('The demo report '+a+' was not imported.');
 return dcSelectUid(ra,b&&(reports.find(x=>x.name===b&&(x.saved||x.pendingSave))||reports.find(x=>x.name===b)));
}
async function dcSelectUid(ra,rb){
 await dcGo('#compare-title');
 const pool=$('source-pool');if(pool.value!=='mine'){pool.value='mine';pool.dispatchEvent(new Event('change'))}
 if(!ra)throw Error('The demo report was not imported.');
 $('query').value=ra.uid;$('query').dispatchEvent(new Event('change'));
 if(rb){$('reference').value=rb.uid;$('reference').dispatchEvent(new Event('change'))}
 $('compare-title')?.scrollIntoView();
}
async function dcCape(raw,fileName,{tab,frames}={}){
 await dcGo('#sandbox-title');
 const existing=reports.find(r=>r.name===raw.target.file.name&&sandboxSessions.has(r.uid));
 if(existing){sandboxCurrent=sandboxSessions.get(existing.uid);sbImportMessage='Reopened '+fileName+' from this browser session.'}
 else{
  const input=$('sandbox-import-file'),dt=new DataTransfer();dt.items.add(dcFile(fileName,raw));input.files=dt.files;await input.onchange();
  if(!sandboxCurrent||sandboxCurrent.name!==raw.target.file.name&&!String(sandboxCurrent.name).includes(raw.target.file.name))throw Error($('sandbox-import-status')?.textContent||'The session did not open.');
 }
 const s=sandboxCurrent;
 if(frames){
  s.frames=frames.map((f,i)=>{const n=f.number||i+1,doc=s.documentedShots.find(d=>d.number===n)||{};return {...doc,...f,number:n}});
  s.framesState='ready';s.framesNote='';
 }
 sbState={...sbState,tab:tab||'timeline',pid:null,page:0,frame:0,compare:[],selected:null};renderSandboxWorkspace();
 return s;
}
async function dcRecorded(tab){
 const raw=await (await fetch('/fixtures/recordings/benign-session.json')).json();
 const frames=(raw.screenshots||[]).map(d=>({number:d.number,src:'/fixtures/recordings/'+d.file,illustrative:false,sha256:d.sha256,
  provenance:'Screenshot captured by the MalTrace fixture recorder (PrintWindow of the fixture’s own dialog) · benign recording'}));
 return dcCape(raw,'benign-session.json',{tab,frames});
}
async function dcStatic(path){
 const bytes=await (await fetch(path)).blob();
 await dcGo('#expert-title');
 const input=$('inspect-file'),dt=new DataTransfer();dt.items.add(new File([bytes],path.split('/').pop(),{type:'application/octet-stream'}));input.files=dt.files;
 await input.onchange({target:input});
}
async function dcIntel(tab,stix){
 await dcImportReports(Object.keys(demoCategories).map(dcCat));
 await dcGo('#intel-workspace');
 ivState.tab='sources';renderIntelWorkspace();
 for(const [name,data] of [['synthetic-feed.json',demoFeed()],...(stix?[['synthetic-stix-bundle.json',demoStix()]]:[])]){
  const input=await dcFind('#intel-root input[aria-label="Import intelligence feed"]'),dt=new DataTransfer();dt.items.add(dcFile(name,data));input.files=dt.files;await input.onchange();
 }
 ivState.tab=tab;ivState.message='';renderIntelWorkspace();
}
async function dcRun(card,action){
 dcSay('Opening '+card.name+'…');
 try{
  const spec=action==='investigate'?card.investigate:card.compare;
  if(action==='compare'&&spec.reports){await dcImportReports(spec.reports());await dcSelect(spec.a,spec.b)}
  else if(spec.kind==='stored'){await dcImportReports(spec.reports());const r=reports.find(x=>x.name===spec.open);sandboxSource={kind:'library',uid:r.uid};await dcGo('#sandbox-title');renderSandboxWorkspace()}
  else if(spec.kind==='cape'){const all=demoFixtureFiles(),name=Object.keys(all).find(k=>k.endsWith('/'+spec.fixture+'.json')||k.endsWith('/'+spec.fixture+'-session.json'));
   await dcCape(JSON.parse(all[name]),name.split('/').pop(),spec)}
  else if(spec.kind==='recorded')await dcRecorded(spec.tab);
  else if(spec.kind==='static')await dcStatic(spec.path);
  else if(spec.kind==='intel')await dcIntel(spec.tab,spec.stix);
  else if(spec.kind==='benchmark')await dcGo('#benchmark');
  else if(spec.kind==='errors'){
   await dcGo('#compare-title');
   const files=Object.entries(demoErrors()).map(([k,v])=>dcFile(k+'.json',v.text));
   await $('files').onchange({target:{files,set value(v){}}});$('status')?.scrollIntoView({block:'center'});
  }
  else if(spec.kind==='screens-recorded'||spec.kind==='screens-synthetic'){
   // Side-by-side screenshot comparison inside the Sandbox screenshots view.
   const s=spec.kind==='screens-recorded'?await dcRecorded('screens'):await dcCape(JSON.parse(demoFixtureFiles()['replay/replay-synthetic.json']),'replay-synthetic.json',{tab:'screens',frames:[1,2,3,4,5,6].map(dcIllustration)});
   sbState={...sbState,tab:'screens',compare:[0,Math.min(1,s.frames.length-1)]};renderSandboxWorkspace();
  }
  else if(spec.kind==='graph-pair'){
   // Side-by-side graphs in Compare: both sessions are imported as reports, then compared.
   const files=demoFixtureFiles();
   // CAPE files go through the Compare importer so both are saved library reports.
   const missing=['graph-small','graph-medium'].filter(k=>!reports.some(r=>r.name===k+'.exe'&&(r.saved||r.pendingSave)));
   if(missing.length){await dcGo('#compare-title');await $('files').onchange({target:{files:missing.map(k=>dcFile(k+'.json',files['graphs/'+k+'.json'])),set value(v){}}})}
   const saved=n=>reports.filter(r=>r.name===n&&(r.saved||r.pendingSave)).pop();
   await dcSelectUid(saved('graph-small.exe'),saved('graph-medium.exe'));
   // Open the Supporting evidence disclosure and show both graphs.
   const tools=document.querySelector('#detail details.report-modules');if(tools)tools.open=true;
   const panel=await dcFind('#evidence-graph-compare');[...panel.querySelectorAll('button')].find(b=>b.textContent==='Show evidence graphs')?.click();panel.scrollIntoView({block:'start'});
  }
  else if(spec.kind==='intel-explorer'){
   await dcIntel('attack');const a=reports.find(r=>r.name==='Synthetic remote access scenario'),b=reports.find(r=>r.name==='Synthetic downloader scenario');
   ivState.a=a?.uid||'';ivState.b=b?.uid||'';ivState.tech=null;renderIntelWorkspace();
  }
  dcSay('Opened '+card.name+'.');
 }catch(err){dcSay('Could not open '+card.name+': '+err.message)}
}
function renderDemoCenter(){
 const root=$('demo-root');if(!root)return;
 const status=el('p','status',dcStatus);status.id='demo-status';status.setAttribute('role','status');
 const nav=el('nav','dc-nav');nav.setAttribute('aria-label','Demo groups');
 const groups=[];
 for(const g of dcGroups){
  const id='dc-'+g.toLowerCase().replace(/[^a-z]+/g,'-');const a=el('a','button subtle',g);a.href='#demo-center';a.onclick=e=>{e.preventDefault();$(id)?.scrollIntoView({block:'start'})};nav.append(a);
  const sec=el('section','dc-group');sec.setAttribute('aria-labelledby',id);sec.append(el('h2','',g));sec.querySelector('h2').id=id;
  const grid=el('div','dc-grid');
  for(const c of demoCards.filter(x=>x.group===g)){
   const card=el('article','dc-card');card.setAttribute('aria-labelledby','dc-card-'+c.id);
   const h=el('h3','',c.name);h.id='dc-card-'+c.id;
   const tags=el('p','dc-tags');tags.append(el('span','dc-tag','Difficulty: '+c.difficulty),el('span','dc-tag','Dataset: '+c.dataset));
   const feats=el('ul','dc-features');c.features.forEach(f=>feats.append(el('li','',f)));
   const exp=el('section','dc-expected flat-section');exp.append(el('h4','section-title','Expected observations'));const ul=el('ul');c.expected.forEach(x=>ul.append(el('li','',x)));exp.append(ul);
   const bar=el('div','toolbar dc-actions');
   const inv=el('button','button primary','Open investigation');inv.type='button';inv.onclick=()=>dcRun(c,'investigate');inv.setAttribute('aria-describedby','dc-card-'+c.id);
   const cmp=el('button','button','Open comparison');cmp.type='button';cmp.setAttribute('aria-describedby','dc-card-'+c.id);
   if(c.compare)cmp.onclick=()=>dcRun(c,'compare');else{cmp.disabled=true;cmp.title=c.compareWhy}
   bar.append(inv,cmp);
   card.append(h,tags,el('p','',c.description),el('p','dc-label','Features demonstrated'),feats,exp,bar);
   if(!c.compare)card.append(el('p','muted dc-note','Comparison not available: '+c.compareWhy));
   grid.append(card);
  }
  sec.append(grid);groups.push(sec);
 }
 root.replaceChildren(nav,status,...groups);
}
// The initial syncRoom() runs before this script loads; render if the page opened directly on the Demo Center.
if(document.body.dataset.room==='demo')renderDemoCenter();
