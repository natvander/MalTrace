'use strict';

const legacyArticles = [
 {
  id:'wannacry', name:'WannaCry', kind:'Ransomware', year:'2017', platform:'Windows',
  aliases:'WCry · WanaCrypt0r · WannaCrypt',
  summary:'Self-spreading ransomware that disrupted Windows systems, including those used by health services in England.',
  sources:[
   ['MITRE ATT&CK','WannaCry profile','https://attack.mitre.org/software/S0366/'],
   ['UK National Audit Office','Investigation into the impact on the NHS','https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/'],
   ['Microsoft MSRC','WannaCrypt guidance and security updates','https://www.microsoft.com/en-us/msrc/blog/2017/05/customer-guidance-for-wannacrypt-attacks']
  ],
  history:[['March 2017','Microsoft released a security update for the Windows vulnerability that WannaCry later exploited.',3],['12 May 2017','A global wave of infections was detected. NHS England declared a major incident.',2],['May 2017','Microsoft also made updates available for certain older versions of Windows under custom support.',3]],
  sections:[
   ['How it works','The worm component spreads through file-sharing services on vulnerable Windows systems. A separate ransomware component encrypts files and displays a ransom demand. An infected computer can become another source of infection.',1],
   ['Impact','Some NHS services in England were disrupted by infections or precautionary shutdowns. The incident showed how computer outages can interrupt clinical work even when hospitals are not specifically targeted.',2],
   ['What analysts look for','Distinguish evidence of spread, such as connections between hosts, from evidence of impact, such as changed files or ransom notes. Ordinary file-sharing traffic does not identify WannaCry. Check Windows versions, patch status, and recovery readiness.',1]
  ]
 },
 {
  id:'emotet', name:'Emotet', kind:'Trojan', year:'2014', platform:'Windows',
  aliases:'Geodo · Heodo',
  summary:'A banking Trojan that evolved into a way to deliver other malware.',
  sources:[
   ['MITRE ATT&CK','Emotet profile','https://attack.mitre.org/software/S0367/'],
   ['Europol','International operation against Emotet infrastructure','https://www.europol.europa.eu/media-press/newsroom/news/world%E2%80%99s-most-dangerous-malware-emotet-disrupted-through-global-action']
  ],
  history:[['2014','Emotet was first identified as a banking Trojan.',2],['Following years','Its infrastructure grew into a service that other operators could use to distribute malware.',2],['January 2021','Authorities from multiple countries disrupted Emotet infrastructure in a coordinated operation.',2]],
  sections:[
   ['How it works','An infection often starts with a message or document that prompts the recipient to run malicious content. Once active, a component on the victim machine communicates with operator infrastructure. Its modular design allows additional capabilities and delivery of other malware.',2],
   ['Impact','An Emotet infection can be the first stage of a longer incident. Later activity may come from a different operator or malware family, so each stage needs its own evidence.',2],
   ['What analysts look for','Build a timeline from the initial message through the processes it started, outbound connections, and any programs that appeared later. Correlate timestamps with evidence. HTTP traffic alone is too common to identify a malware family.',1]
  ]
 },
 {
  id:'notpetya', name:'NotPetya', kind:'Wiper', year:'2017', platform:'Windows',
  aliases:'ExPetr · Diskcoder.C · Nyetya',
  summary:'Destructive malware that looked like ransomware but was designed to make data and disk structures unrecoverable through ransom payment.',
  sources:[
   ['MITRE ATT&CK','NotPetya profile','https://attack.mitre.org/software/S0368/'],
   ['US Department of Justice','Indictment documenting the incident and the link to M.E.Doc','https://www.justice.gov/usdoj-media/opa/media/1103696/dl?inline']
  ],
  history:[['June 2017','A US indictment links the initial distribution to compromised updates for M.E.Doc accounting software.',2],['27 June 2017','NotPetya began spreading in an attack with global impact.',1],['October 2020','The US Department of Justice unsealed an indictment covering the NotPetya incident.',2]],
  sections:[
   ['How it works','The malware can spread within a network after a system is compromised. On affected computers, it disrupts access to data and disk structures. Its ransom note resembles those used by ransomware, but payment was not designed to provide victims with a recovery path.',1],
   ['Impact','Disruption can extend from individual computers to business operations. The case also shows how trust in a supplier’s software updates can amplify the initial impact of a compromise.',2],
   ['What analysts look for','Review update histories, cross-host activity, and evidence of disk changes. Separate the appearance of the ransom note from the evidence of damage. For recovery, check whether isolated backups can actually be restored.',1]
  ]
 },
 {
  id:'stuxnet', name:'Stuxnet', kind:'Industrial malware', year:'2010', platform:'Windows · Siemens PLC',
  aliases:'W32.Stuxnet',
  summary:'Malware that reached industrial control systems from Windows computers, creating a route to affect physical processes.',
  sources:[
   ['ENISA','Stuxnet analysis and industrial control systems','https://www.enisa.europa.eu/news/enisa-news/stuxnet-analysis'],
   ['MITRE ATT&CK for ICS','Stuxnet profile','https://attack.mitre.org/software/S0603/']
  ],
  history:[['2010','Stuxnet came to public attention and was investigated by the security community.',1],['Public analysis','Reports documented the connection between Windows infections and Siemens engineering environments.',1],['ICS documentation','MITRE mapped reported Stuxnet behavior to industrial control system techniques.',2]],
  sections:[
   ['How it works','Stuxnet looks for specific conditions in an industrial environment. In targeted environments, an infection on an engineering workstation can reach an industrial controller and change how it controls a physical process. A Windows infection alone does not prove that a controller was affected.',2],
   ['Impact','The case illustrates the difference between an IT compromise and a disruption of industrial operations. A change in controller logic can be significant even if the operator’s computer shows few symptoms.',1],
   ['What analysts look for','Compare engineering projects and controller configurations with known authorized copies. Corroborate anomalies with independent measurements or process records. Involve operators before making changes to a production system.',2]
  ]
 },
 {
  id:'mirai', name:'Mirai', kind:'Botnet', year:'2016', platform:'Embedded Linux · IoT',
  aliases:'Mirai botnet',
  summary:'A botnet that coordinates many compromised IoT devices to overwhelm services with traffic.',
  sources:[
   ['USENIX Security','Understanding the Mirai Botnet','https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis'],
   ['US Department of Justice','Criminal cases involving Mirai and DDoS attacks','https://www.justice.gov/archives/opa/pr/justice-department-announces-charges-and-guilty-pleas-three-computer-crime-cases-involving']
  ],
  history:[['2016','Mirai spread among embedded devices and was involved in major distributed denial-of-service (DDoS) attacks.',1],['2017','A USENIX study documented the botnet’s growth and emerging variants.',1],['December 2017','The US Department of Justice announced guilty pleas in cases involving Mirai.',2]],
  sections:[
   ['How it works','Mirai takes advantage of devices with weak administrative access controls. Infected devices join a botnet, a group of devices controlled together. Coordinated traffic from many devices can overwhelm the target service.',1],
   ['Impact','Small devices such as cameras and routers can contribute to large internet disruptions. The infected devices and the services receiving the traffic usually need to be investigated separately.',2],
   ['What analysts look for','Review the IoT inventory, exposed management interfaces, and outbound traffic that does not fit the device’s purpose. Use unique credentials, restrict administrative access, and follow vendor guidance on updates.',1]
  ]
 }
];

const legacyProfileIds={S0366:'wannacry',S0367:'emotet',S0368:'notpetya',S0603:'stuxnet'};
const encyclopediaId=uid=>legacyProfileIds[uid]??uid.toLowerCase();
const encyclopediaLink=(uid,label='Open Encyclopedia report')=>{
 const link=el('a','button',label);link.href='#encyclopedia/'+encyclopediaId(uid);
 return link;
};
const reportsIndex=Object.fromEntries(legacyArticles.map(x=>[x.id,x]));
const encyclopedia=attackPublicProfiles.map(([uid,name])=>{
 const report=attackProfileReports[uid], id=encyclopediaId(uid), story=reportsIndex[id];
 return {
   id,uid,name,report,story,kind:story?.kind??report.category,
   year:story?.year??null,platform:story?.platform??(report.platforms.join(' · ')||'Not listed by MITRE'),
   aliases:[...new Set([...report.aliases,...(story?.aliases.split(' · ')??[])])].join(' · '),
   summary:story?.summary??report.summary
 };
}).concat(reportsIndex.mirai);
const techniqueChecks={
 'T1082':'Review host inventory queries and the process that gathered system details.',
 'T1105':'Correlate an inbound transfer with the receiving process and the next file or process event.',
 'T1071.001':'Check network metadata for unusual web traffic and tie it to the responsible process.',
 'T1140':'Correlate decoded or unpacked artifacts with the process that produced or consumed them.',
 'T1106':'Examine recorded system API activity in process context; routine API use is common.',
 'T1057':'Look for process enumeration and confirm which executable requested it.',
 'T1083':'Review file and directory enumeration that preceded collection, modification, or impact.',
 'T1547.001':'Verify changes to startup entries and whether anything ran at the next logon.',
 'T1059.003':'Review shell process creation, ancestry, and the associated audit records.',
 'T1016':'Correlate network-configuration queries with the process timeline.',
 'T1112':'Review registry changes, then compare the modified keys with a known baseline.',
 'T1027':'Review static findings alongside runtime evidence. Obfuscation alone does not identify a family.',
 'T1685':'Verify unexpected changes in security tool settings, availability, or reporting.',
 'T1047':'Review available WMI events and correlate them with process and host activity.',
 'T1053.005':'Check task creation or modification and verify if and when the action ran.',
 'T1033':'Correlate account discovery with the identity and privileges of the initiating process.',
 'T1070.004':'Look for deletion events and corroborate them with file-system or audit data.',
 'T1204.002':'Reconstruct the user action and process tree from the original file to any resulting process.',
 'T1059.001':'Review script execution logs and process ancestry where available.',
 'T1543.003':'Correlate newly created Windows services with their registering process and executable.',
 'T1041':'Verify data access and network transfer before concluding that information left the host.',
 'T1055.012':'Inspect process and memory evidence for discrepancies between the running image and its file on disk.',
 'T1056.001':'Check evidence of input capture and assess which secrets may have been entered during exposure.',
 'T1486':'Confirm altered or unreadable files and scope the affected hosts, shares, and time window.',
 'T1012':'Correlate registry reads with the process and the configuration it was investigating.',
 'T1518.001':'Check whether the process queried installed security software and what it did next.',
 'T1555.003':'Review browser credential access evidence and scope affected accounts from the host timeline.',
 'T1135':'Review share enumeration and distinguish discovery from subsequent access.',
 'T1490':'Check whether recovery mechanisms or backups were changed, disabled, or became unavailable.',
 'T1005':'Correlate access to local files with collection or transfer events before concluding data was taken.',
 'T1113':'Check evidence of screen capture and which sessions were active at the time.',
 'T1566.001':'Compare email, attachment and endpoint records to establish the delivery and execution chain.',
 'T1566.002':'Connect the message, navigation and ensuing process or sign-in activity before attributing access.',
 'T1489':'Verify unexpected service stops and trace them back to the initiating process or session.',
 'T1018':'Correlate host discovery events with the process and any subsequent connections.',
 'T1553.002':'Verify signatures and publisher identity against a trusted source before drawing conclusions.',
 'T1574.001':'Compare the loaded library and its location with the expected dependency and process origin.',
 'T1210':'Correlate service-side events, inbound traffic and host changes before concluding exploitation occurred.',
 'T1091':'Tie removable media events to file creation or process execution across affected hosts.',
 'T0866':'Correlate remote-service activity with industrial asset logs and independent operational evidence.',
 'T0867':'Verify asset-to-asset transfers and compare them with expected engineering workflows.'
};
// Short descriptive summaries of documented behavior. Detailed procedure evidence stays at its source.
const documentedUsage={
 S0366:{
  'T1543.003':'WannaCry creates a Windows service as part of its activity.',
  'T1486':'WannaCry encrypts user files and displays a ransom demand.',
  'T1490':'WannaCry interferes with Windows recovery features.',
  'T1210':'WannaCry abuses vulnerable file-sharing services to spread between Windows hosts.',
  'T1083':'WannaCry searches for files by extension before encryption.',
  'T1016':'WannaCry inspects the local network configuration.',
  'T1018':'WannaCry looks for remote systems on the local network.',
  'T1489':'WannaCry attempts to stop services associated with applications and databases.',
  'T1564.001':'WannaCry hides some artifacts on the compromised system.',
  'T0866':'ATT&CK for ICS documents WannaCry spreading from IT to industrial networks through vulnerable services.',
  'T0867':'ATT&CK for ICS documents the ability to transfer WannaCry between systems in an industrial network.'
 }
};
const tacticChecks={
 'Initial Access':'Correlate the earliest host or network evidence with the delivery channel.',
 'Execution':'Review the initiating process, its parent, and its execution timeline.',
 'Persistence':'Compare startup and configuration changes against an authorized baseline.',
 'Privilege Escalation':'Verify which account and privileges were in use before and after the event.',
 'Defense Impairment':'Check the integrity and availability of relevant safeguards.',
 'Stealth':'Compare endpoint and network records for changes that reduced visibility.',
 'Evasion':'Compare independent telemetry before concluding that an observation was hidden.',
 'Credential Access':'Review access to secrets and scope the accounts at risk.',
 'Discovery':'Review what the process enumerated and what activity followed.',
 'Lateral Movement':'Correlate source and destination host records, identity and timestamps.',
 'Collection':'Confirm which data was accessed or gathered before estimating exposure.',
 'Command and Control':'Tie network activity to the responsible process and confirm the destination in context.',
 'Exfiltration':'Look for evidence of data leaving the environment and identify the affected data.',
 'Impact':'Verify effects using independent system, service or file integrity evidence.',
 'Resource Development':'Treat infrastructure context as supporting evidence rather than proof of endpoint compromise.',
 'Inhibit Response Function':'Check for changes to safeguards and response functions with site operators.',
 'Impair Process Control':'Correlate engineering records with independent measurements of process behavior.'
};
function encyclopediaRoute(hash){
 if(hash==='#encyclopedia')return {id:''};
 if(hash.startsWith('#encyclopedia/'))return {id:hash.slice('#encyclopedia/'.length).toLowerCase()};
 return null;
}
// V47: long profile text (background, per-technique usage, technique descriptions, detection strategies and
// mitigations) lives in attack-library.js and is loaded only when a profile is opened.
let attackLibraryLoading=null;
function loadAttackLibrary(){
 if(typeof attackProfileLibrary!=='undefined')return Promise.resolve(true);
 return attackLibraryLoading??=new Promise(resolve=>{
   const s=document.createElement('script');s.src='/attack-library.js';
   s.onload=()=>resolve(true);s.onerror=()=>{attackLibraryLoading=null;resolve(false)};document.head.append(s);
 });
}
const profileLibrary=uid=>typeof attackProfileLibrary!=='undefined'?attackProfileLibrary[uid]??null:null;
const techniqueLibrary=id=>typeof attackTechniqueLibrary!=='undefined'?attackTechniqueLibrary[id]??null:null;
// Semantic tactic colors (one hue per ATT&CK tactic, in kill-chain order).
// The order comes from the bundled ATT&CK matrices (generated), so renamed tactics follow the dataset.
const tacticOrder=typeof attackTacticOrder!=='undefined'?attackTacticOrder:[];
const tacticHue=t=>{const i=tacticOrder.indexOf(t);return i<0?210:Math.round(i*360/tacticOrder.length+8)%360};
function tacticChip(t){const c=el('span','tactic-chip',t);c.style.setProperty('--tc',tacticHue(t));return c}
const categorySourceLabel={editorial:'Curated MalTrace summary',
 'attack-description':'Derived from the wording of the ATT&CK description',unclassified:'No category stated in the bundled sources'};
function reportTable(columns){
 const wrapper=el('div','report-table');wrapper.tabIndex=0;wrapper.setAttribute('role','region');
 const table=el('table'), head=el('thead'), headings=el('tr'), body=el('tbody');
 for(const name of columns){
   const th=el('th');th.scope='col';
   const sort=el('button','th-sort',name);sort.type='button';th.append(sort);
   sort.onclick=()=>{
     const index=[...headings.children].indexOf(th), dir=th.getAttribute('aria-sort')==='ascending'?-1:1;
     for(const h of headings.children)h.removeAttribute('aria-sort');th.setAttribute('aria-sort',dir>0?'ascending':'descending');
     const rows=[...body.children].sort((a,b)=>dir*(a.children[index]?.textContent??'').localeCompare(b.children[index]?.textContent??'',undefined,{numeric:true}));
     body.append(...rows);
   };
   headings.append(th);
 }
 head.append(headings);table.append(head,body);wrapper.append(table);
 return {wrapper,body};
}
function documentedTechniqueUse(item,row){
 return documentedUsage[item.uid]?.[row.id]??'MITRE maps '+item.name+' to '+row.name+'.';
}
function publishedTechniqueUse(item,row){
 return profileLibrary(item.uid)?.uses[row.id]??null;
}
function documentedTechniqueSources(item,row,sourceNumbers){
 const sources=el('span','report-citations');
 sources.append(referenceLink('MITRE','https://attack.mitre.org/software/'+item.uid+'/#techniques'));
 appendProfileCitations(sources,row.sources,sourceNumbers);
 return sources;
}
function documentedBehaviorTree(item,sourceNumbers){
 const tree=el('div','behavior-tree');
 tree.setAttribute('role','region');
 tree.setAttribute('aria-label','Documented behavior tree');
 const rows=item.report?.techniques??[];
 const editorial=!item.report;
 tree.append(el('p','muted behavior-note',editorial
   ?'This graph groups topics from public sources. The lines do not show an execution order or process lineage.'
   :'This graph groups published techniques by domain and tactic. The lines do not show execution order or parent-child processes. A technique can appear under more than one tactic.'));
 const toolbar=el('div','toolbar behavior-toolbar');
 const domains=[...new Set(rows.map(row=>row.domain))].sort();
 const filter=el('label','field','Tree domain'), pick=el('select');
 if(!editorial){
   for(const domain of ['All domains',...domains]){
     const option=el('option','',domain);option.value=domain==='All domains'?'':domain;pick.append(option);
   }
   filter.append(pick);toolbar.append(filter);tree.append(toolbar);
 }
 const status=el('p','muted behavior-count');status.setAttribute('role','status');
 const graph=el('div','behavior-graph');
 const textView=el('details','behavior-text-view');
 const textControls=el('div','toolbar behavior-toolbar');
 const expand=el('button','button','Expand all branches'), collapse=el('button','button','Collapse all branches');
 expand.type=collapse.type='button';textControls.append(expand,collapse);
 const branches=el('ul','behavior-branches');
 textView.append(el('summary','','Text view'),textControls,branches);
 tree.append(status,graph,textView);

 function add(owner,name,kind,subtitle,data={}){
   const node={owner,name,kind,subtitle,children:[],...data};
   owner?.children.push(node);
   return node;
 }
 function addDetails(node,box){
   if(node.kind==='technique'){
     box.append(el('p','muted',documentedTechniqueUse(item,node.row)));
     const refs=el('p','behavior-node-links');
     refs.append(attackTechniqueLink(node.row.id),' · ',documentedTechniqueSources(item,node.row,sourceNumbers));
     box.append(refs);
   }else if(node.kind==='topic'){
     const p=el('p','muted',node.description);
     appendProfileCitations(p,[item.sources[node.source-1][2]],sourceNumbers);
     box.append(p);
   }else if(node.kind==='profile'){
     box.append(el('p','muted',item.summary));
     if(!editorial)box.append(referenceLink('MITRE ATT&CK profile','https://attack.mitre.org/software/'+item.uid+'/'));
   }else{
     const message=node.kind==='domain'
       ?node.subtitle+' in this ATT&CK domain. Select a tactic or technique for details.'
       :node.subtitle+' mapped to this tactic. Select a technique to see its documented use and sources.';
     box.append(el('p','muted',message));
   }
 }
 function textBranch(parent,node){
   const li=el('li',node.kind==='technique'?'behavior-leaf':'behavior-branch');
   if(node.kind==='technique'){
     li.dataset.behaviorTechnique=node.row.id;
     li.dataset.domain=node.row.domain;
     li.append(el('strong','',node.row.id+' · '+node.name));
     addDetails(node,li);
   }else{
     const box=el('details','behavior-group'), heading=el('summary');
     heading.append(el('strong','',node.name),el('span','behavior-count-pill',node.subtitle));
     box.open=node.kind==='domain';
     box.append(heading);
     if(node.children.length){
       const list=el('ul','behavior-branches');
       for(const child of node.children)textBranch(list,child);
       box.append(list);
     }else addDetails(node,box);
     li.append(box);
   }
   parent.append(li);
 }
 function draw(){
   const root=add(null,item.name,'profile',editorial?'Documented topics':item.uid+' · ATT&CK profile');
   if(editorial){
     for(const [title,description,source] of item.sections)add(root,title,'topic','Article topic',{description,source});
     status.textContent=item.sections.length+' documented topics';
   }else{
     const selected=rows.filter(row=>!pick.value||pick.value===row.domain);
     status.textContent=selected.length+' documented '+(selected.length===1?'mapping':'mappings');
     for(const domain of domains){
       const mapped=selected.filter(row=>row.domain===domain);
       if(!mapped.length)continue;
       const branch=add(root,domain,'domain',mapped.length+' '+(mapped.length===1?'mapping':'mappings'));
       const groups=new Map();
       for(const row of mapped){
         for(const tactic of new Set(row.tactics.length?row.tactics:['Tactic not listed'])){
           if(!groups.has(tactic))groups.set(tactic,[]);
           groups.get(tactic).push(row);
         }
       }
       for(const [tactic,techniques] of [...groups].sort(([a],[b])=>a.localeCompare(b))){
         const tacticNode=add(branch,tactic,'tactic',techniques.length+' '+(techniques.length===1?'technique':'techniques'));
         for(const row of [...techniques].sort((a,b)=>a.name.localeCompare(b.name)||a.id.localeCompare(b.id))){
           add(tacticNode,row.name,'technique',row.id,{row});
         }
       }
     }
   }
   graph.replaceChildren(relationshipGraph([root],{
     name:'Documented behavior graph',subject:'a node',initialFit:true,
     label:node=>node.kind==='technique'?node.subtitle+' · '+node.name:node.name,
     subLabel:node=>node.subtitle,renderSelection:addDetails
   }));
   branches.replaceChildren();
   for(const child of root.children)textBranch(branches,child);
 }
 pick.onchange=draw;
 expand.onclick=()=>branches.querySelectorAll('.behavior-group').forEach(box=>box.open=true);
 collapse.onclick=()=>branches.querySelectorAll('.behavior-group').forEach(box=>box.open=false);
 draw();
 return tree;
}
function encyclopediaTechniques(item,sourceNumbers){
 const report=item.report, count=report.techniques.length;
 const section=el('div','report-techniques');
 section.append(el('p','muted',count+' active technique and sub-technique mappings. The “Documented use” column names the behavior mapped by MITRE and adds a defensive evidence check. Open the MITRE mapping or cited research for the original procedure and variant context.'));
 const filter=el('div','toolbar encyclopedia-filters'), search=el('label','field','Search techniques');
 const input=el('input');input.type='search';input.placeholder='Technique name, ID or tactic';search.append(input);
 const domain=el('label','field','Domain'), pick=el('select');
 const domains=[...new Set(report.techniques.map(row=>row.domain))];
 for(const d of ['All domains',...domains]){
   const option=el('option','',d);option.value=d==='All domains'?'':d;pick.append(option);
 }
 domain.append(pick);filter.append(search,domain);section.append(filter);
 const status=el('p','muted');status.setAttribute('role','status');section.append(status);
 const {wrapper,body}=reportTable(['Domain','ID','Technique','Tactics','Documented use','Sources']);
 wrapper.setAttribute('aria-label','Techniques used');section.append(wrapper);
 function filterRows(){
   const tokens=input.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
   const rows=report.techniques.filter(r=>(!pick.value||r.domain===pick.value)
     &&tokens.every(t=>[r.id,r.name,...r.tactics].join(' ').toLowerCase().includes(t)));
   status.textContent=rows.length+' of '+count+' mappings'+(rows.length?'':' · No matching techniques.');
   wrapper.hidden=!rows.length;
   body.replaceChildren(...rows.map(r=>{
     const tr=el('tr');tr.dataset.domain=r.domain;tr.dataset.techniqueId=r.id;
     const id=el('td');id.append(attackTechniqueLink(r.id));
     const evidence=r.note??techniqueChecks[r.id]??tacticChecks[r.tactics[0]]??'Review the linked procedure and corroborate the behavior with sample-specific records.';
     const usage=el('td');
     usage.append(el('p','',documentedTechniqueUse(item,r)));
     const published=publishedTechniqueUse(item,r);if(published)usage.append(el('p','published-use','Published: '+published));
     usage.append(el('p','muted',evidence));
     const references=el('td');references.append(documentedTechniqueSources(item,r,sourceNumbers));
     const tactics=el('td');if(r.tactics.length)tactics.append(...r.tactics.map(tacticChip));else tactics.textContent='Not listed';
     tr.style.setProperty('--tc',tacticHue(r.tactics[0]));tr.classList.add('tactic-row');
     tr.append(el('td','',r.domain),id,el('td','',r.name),tactics,usage,references);
     return tr;
   }));
 }
 input.oninput=pick.onchange=filterRows;filterRows();return section;
}
function appendProfileCitations(node,urls,sourceNumbers){
 for(const url of urls){
   const number=sourceNumbers.get(url);
   if(!number)continue;
   const cite=referenceLink('['+number+']',url);cite.setAttribute('aria-label','Open reference '+number);
   node.append(' ',cite);
 }
}
function reportAssociations(rows,group,uid,sourceNumbers){
 const section=el('div');
 if(!rows.length){
   section.append(el('p','muted','No active '+(group?'group':'campaign')+' associations are documented in this snapshot. This does not establish absence.'));
   return section;
 }
 const {wrapper,body}=reportTable(['ID',group?'Group':'Campaign','Domain','Sources']);
 wrapper.setAttribute('aria-label',group?'Software group associations':'Software campaign associations');
 for(const row of rows){
   const id=el('td');id.append(referenceLink(row.id,'https://attack.mitre.org/'+(group?'groups':'campaigns')+'/'+row.id+'/'));
   const sources=el('td','report-citations');
   sources.append(referenceLink('MITRE','https://attack.mitre.org/software/'+uid+'/'));
   appendProfileCitations(sources,row.sources,sourceNumbers);
   const tr=el('tr');tr.append(id,el('td','',row.name),el('td','',row.domains.join(' · ')),sources);body.append(tr);
 }
 section.append(wrapper);return section;
}
function renderEncyclopedia(route,focus){
 const root=$('encyclopedia'), index=$('encyclopedia-index'), article=$('encyclopedia-article');
 root.dataset.mode=route.id?'article':'index';
 index.hidden=!!route.id;article.hidden=!route.id;
 if(!route.id){
   encyclopediaFilter();
   if(focus){window.scrollTo(0,0);$('encyclopedia-title').focus({preventScroll:true})}
   return;
 }
 const item=encyclopedia.find(x=>x.id===route.id||x.uid?.toLowerCase()===route.id);
 article.replaceChildren();
 const back=el('a','button','← Back to catalog');back.href='#encyclopedia';article.append(back);
 const heading=el('h2','',item?item.name:'Article not found');
 heading.id='encyclopedia-article-title';heading.tabIndex=-1;article.append(heading);
 if(!item)article.append(el('p','muted','Open the catalog to see the available malware reports.'));
 else{
   const report=item.report, story=item.story??(!report?item:null);
   const profileUrl=report?'https://attack.mitre.org/software/'+item.uid+'/':null;
   article.append(el('p','encyclopedia-lead',item.summary));
   const dl=el('dl','encyclopedia-facts');
   const facts=[['Category',item.kind],['Platform',item.platform],['Also known as',item.aliases||'No additional aliases listed']];
   if(item.year)facts.push(['Earliest period covered',item.year]);
   if(report)facts.push(['Classification source',categorySourceLabel[report.categorySource]??'Curated MalTrace summary'],
     ['Discovery',report.discovery?'“'+report.discovery+'” (ATT&CK description)':'Unavailable in the bundled sources'],
     ['MITRE software ID',item.uid],['Last profile update',report.modified],['Documented mappings',String(report.techniques.length)],
     ['Comparison coverage',report.coverage==='limited'?'Limited: fewer than 10 Enterprise mappings':'Standard'],
     ['ATT&CK release',attackReportSources.Enterprise.version+' · released '+(attackReportSources.Enterprise.released??'date not recorded')]);
   for(const [key,value] of facts){
     const field=el('div');field.append(el('dt','',key),el('dd','',value));dl.append(field);
   }
   article.append(dl);
   if(report)article.append(evidenceAvailability(item,report));
   const references=new Map();
   const addSource=(label,url)=>{if(!references.has(url))references.set(url,label)};
   if(report)addSource('MITRE ATT&CK® — '+item.name+' software profile',profileUrl);
   for(const [vendor,label,url] of story?.sources??[])addSource(vendor+' — '+label,url);
   const published=new Map();
   for(const [label,url,date] of report?.references??[]){addSource(label,url);if(date)published.set(url,date)}
   const sourceNumbers=new Map([...references.keys()].map((url,i)=>[url,i+1]));
   if(report){
     const actions=el('div','toolbar');
     const compare=el('button','button primary','Compare MITRE profile');compare.type='button';
     compare.onclick=()=>openPublicCompare(item.uid);
     const compareReport=el('button','button','Compare with selected report');compareReport.type='button';
     compareReport.onclick=()=>openReportReference(item.uid,true);
     actions.append(compare,compareReport,referenceLink('View official MITRE profile',profileUrl));article.append(actions);
     article.append(el('p','muted','Public intelligence report · MITRE ATT&CK Enterprise '+attackReportSources.Enterprise.version+
       (report.techniques.some(t=>t.domain==='ICS')?' and ICS '+attackReportSources.ICS.version:'')+
       '. Entries describe published mappings, which can vary by sample. MalTrace Compare uses Enterprise mappings; this report also shows ICS where available.'));
   }else article.append(el('p','muted','Background article · No comparable ATT&CK software profile bundled for this entry.'));
   const toc=el('nav','encyclopedia-toc');toc.setAttribute('aria-label','Article contents');article.append(toc);
   const sectionTitle=text=>{
     const label=el('h3','',text);label.tabIndex=-1;
     const jump=el('button','button',text);jump.type='button';
     jump.onclick=()=>{label.scrollIntoView({block:'start'});label.focus({preventScroll:true})};
     toc.append(jump);article.append(label);
   };
   sectionTitle('Documented behavior tree');
   article.append(el('p','encyclopedia-diagram-label','Educational diagram · arranged from documented public mappings. It is not a recorded execution and does not show event order.'));
   article.append(documentedBehaviorTree(item,sourceNumbers));
   if(report){
     const inspector=el('section','evidence-inspector-panel');inspector.setAttribute('aria-label','Technique evidence inspector');
     sectionTitle('ATT&CK matrix');article.append(attackMatrix(item,report,id=>selectProfileTechnique(article,item,id,inspector,sourceNumbers)));
     sectionTitle('Evidence inspector');article.append(inspector);
     article.onclick=e=>{const r=e.target.closest('tr[data-technique-id],li[data-behavior-technique]');
       if(r&&!e.target.closest('a,button,select,input'))selectProfileTechnique(article,item,r.dataset.techniqueId??r.dataset.behaviorTechnique,inspector,sourceNumbers)};
     inspector.append(el('p','muted','Select a technique in the matrix or the table to see its published usage, ATT&CK description, detection strategies, mitigations and sources.'));
   }
   sectionTitle('Background and timeline');
   if(story){
     const timeline=el('ol','encyclopedia-timeline');
     for(const [date,body,sid] of story.history){
       const row=el('li');row.append(el('strong','',date+' · '),document.createTextNode(body));
       appendProfileCitations(row,[story.sources[sid-1][2]],sourceNumbers);timeline.append(row);
     }
     article.append(timeline);
   }else{
     const summary=el('p','',report.summary);appendProfileCitations(summary,[profileUrl],sourceNumbers);article.append(summary);
     const background=el('div','profile-background');article.append(background);
     const lib=profileLibrary(item.uid);
     if(lib)background.append(el('h4','','Published background (MITRE ATT&CK description)'),el('p','',lib.background));
     else background.append(el('p','muted','Loading the published background…'));
     article.append(campaignTimeline(report));
     article.append(el('p','muted','MITRE record created '+report.created+' · last updated '+report.modified+
       ' · software record version '+(report.version??'not listed')+'. These are catalog dates, not incident dates.'));
   }
   if(story){
     for(const [key,value,sid] of story.sections){
       sectionTitle(key);const p=el('p','',value);appendProfileCitations(p,[story.sources[sid-1][2]],sourceNumbers);article.append(p);
     }
   }else{
     sectionTitle('How it works');
     const counts=new Map();
     for(const row of report.techniques)for(const tactic of row.tactics)counts.set(tactic,(counts.get(tactic)||0)+1);
     const documented=[...counts].sort(([a,an],[b,bn])=>bn-an||a.localeCompare(b)).slice(0,4);
     const areas=el('p','','The most frequently mapped behavior categories in this profile are listed below. These counts describe the public record and do not show the order of events in an incident.');
     const list=el('ul');
     for(const [tactic,number] of documented)list.append(el('li','',tactic+' · '+number+' '+(number===1?'mapping':'mappings')));
     appendProfileCitations(areas,[profileUrl],sourceNumbers);article.append(areas,list);
     sectionTitle('Impact');
     if(report.impact)article.append(el('p','',report.impact));
     else{
       const impact=report.techniques.filter(t=>t.tactics.includes('Impact')||t.tactics.includes('Inhibit Response Function')||t.tactics.includes('Impair Process Control'));
       article.append(el('p',impact.length?'':'muted',impact.length?'Documented impact techniques: '+impact.map(t=>t.id+' '+t.name).join(' · ')+'.':
         'Unavailable: no curated impact summary, and no Impact-tactic technique is mapped in this snapshot.'));
     }
     sectionTitle('What analysts look for');
     article.append(el('p',report.focus?'':'muted',report.focus||'Unavailable: no curated analyst focus for this profile. Use the detection guidance below.'));
     sectionTitle('Detection guidance');article.append(detectionGuidance(report));
     sectionTitle('Mitigations');article.append(mitigationSummary(report));
     sectionTitle('Relevant CVEs');article.append(cveList(report));
   }
   if(report){
     sectionTitle('Techniques Used');article.append(encyclopediaTechniques(item,sourceNumbers));
     sectionTitle('Groups That Use This Software');article.append(reportAssociations(report.groups,true,item.uid,sourceNumbers));
     sectionTitle('Associated Campaigns');article.append(reportAssociations(report.campaigns,false,item.uid,sourceNumbers));
   }
   // V40: explicit sections so absent material is stated rather than implied.
   sectionTitle('Indicators of compromise');
   article.append(el('p','muted','No published indicators are bundled for this entry. Public ATT&CK software profiles describe behavior, not indicators. Use the references below for indicators and check their publication dates; indicators age quickly.'));
   sectionTitle('Defensive recommendations');
   const ids=[...new Set((report?.techniques||[]).map(t=>String(t.id).toLowerCase()))].filter(id=>typeof responseGuidance!=='undefined'&&Object.hasOwn(responseGuidance,id));
   if(report?.focus)article.append(el('p','','Where to start: '+report.focus));
   for(const id of ids){
     const [label,investigate,respond]=responseGuidance[id];
     const box=el('div','encyclopedia-defense');
     box.append(el('h4','',id.toUpperCase()+' · '+label),el('p','','Investigate: '+investigate),el('p','','Respond: '+respond));
     article.append(box);
   }
   if(!ids.length&&!report?.focus)article.append(el('p','muted','No bundled guidance matches this entry. Follow your incident response plan and the mitigation pages on the ATT&CK technique references.'));
   else article.append(el('p','muted','General guidance for documented techniques; confirm what applies in your environment.'));
   sectionTitle('Screenshot evidence');
   article.append(el('p','sb-unavailable','Evidence unavailable: no documented screenshots are bundled for this entry.'));
   if(typeof encyclopediaIntelSection==='function'){sectionTitle('Intelligence from your workspace');article.append(encyclopediaIntelSection(item,report))}
   if(report){sectionTitle('Related profiles');article.append(relatedProfiles(item,report))}
   if(report){sectionTitle('Sources and review');article.append(profileReview(item,report,references,published))}
   sectionTitle('References');
   const list=el('ol','encyclopedia-refs');
   for(const [url,label] of references){
     const row=el('li');row.append(referenceLink(label,url));
     if(published.has(url))row.append(el('span','muted',' · published '+published.get(url)));
     list.append(row);
   }
   article.append(list);
   if(report&&!profileLibrary(item.uid))loadAttackLibrary().then(ok=>{
     if(ok&&encyclopediaRoute(location.hash)?.id===route.id&&article.contains(heading))renderEncyclopedia(route,false);
   });
 }
 if(focus){heading.scrollIntoView({block:'start'});heading.focus({preventScroll:true})}
}
function evidenceAvailability(item,report){
 const box=el('section','evidence-availability');box.setAttribute('aria-label','Evidence availability');
 const rows=[
   ['published','Published',report.techniques.length+' ATT&CK mappings · '+report.groups.length+' groups · '+report.campaigns.length+' campaigns · '+report.references.length+' cited references'],
   ['observed','Observed','None bundled. Profiles describe published research; compare with your own reports to add observed evidence.'],
   ['illustration','Educational illustration','The behavior graph and ATT&CK matrix are arranged from published mappings; they are not a recorded execution.'],
   ['unavailable','Unavailable','Indicators of compromise and screenshots'+(report.discovery?'':' · discovery date')+(report.cves.length?'':' · CVE references')]
 ];
 for(const [kind,label,text] of rows){const row=el('p','evidence-class evidence-'+kind);row.append(el('strong','',label+': '),document.createTextNode(text));box.append(row)}
 return box;
}
function attackMatrix(item,report,select){
 const tactics=[...new Set(report.techniques.flatMap(t=>t.tactics.length?t.tactics:['Tactic not listed']))]
   .sort((a,b)=>(tacticOrder.indexOf(a)+99)%99-(tacticOrder.indexOf(b)+99)%99||a.localeCompare(b));
 const grid=el('div','attack-matrix');grid.setAttribute('role','region');grid.setAttribute('aria-label','ATT&CK matrix for '+item.name);grid.tabIndex=0;
 for(const tactic of tactics){
   const col=el('div','attack-matrix-col');col.style.setProperty('--tc',tacticHue(tactic));
   const rows=report.techniques.filter(t=>(t.tactics.length?t.tactics:['Tactic not listed']).includes(tactic)).sort((a,b)=>a.id.localeCompare(b.id));
   col.append(el('h4','',tactic+' · '+rows.length));
   for(const t of rows){
     const b=el('button','attack-cell');b.type='button';b.dataset.techniqueId=t.id;
     b.append(el('span','mono',t.id),el('span','',t.name));b.onclick=()=>select(t.id);col.append(b);
   }
   grid.append(col);
 }
 return grid;
}
// V59: a general statement of what each ATT&CK tactic means for a defender. It describes the tactic, not this profile.
const tacticImpact={'Reconnaissance':'Information gathered before an intrusion that can shape later targeting.','Resource Development':'Infrastructure, accounts or tools prepared for later operations.',
 'Initial Access':'A first foothold on a system or network.','Execution':'Adversary-controlled code running on the system.','Persistence':'Access that survives restarts, logoffs or credential changes.',
 'Privilege Escalation':'Higher permissions than the initial foothold had.','Defense Evasion':'Activity hidden from defenders and their tools.','Stealth':'Activity hidden from defenders and their tools.',
 'Defense Impairment':'Defensive controls weakened or disabled.','Credential Access':'Account credentials exposed for reuse.','Discovery':'Knowledge of the system and network that guides next steps.',
 'Lateral Movement':'Access extended to other systems.','Collection':'Data of interest gathered for later use or theft.','Command and Control':'Remote communication with, and control of, compromised systems.',
 'Exfiltration':'Data moved out of the environment.','Impact':'Reduced availability or integrity of systems and data.',
 'Evasion':'Activity hidden from operators and safety systems.','Inhibit Response Function':'Safety and protection functions prevented from responding.','Impair Process Control':'Physical process control manipulated or disrupted.'};
function selectProfileTechnique(article,item,id,inspector,sourceNumbers){
 const row=item.report.techniques.find(t=>t.id===id);if(!row)return;
 for(const n of article.querySelectorAll('[data-technique-id],[data-behavior-technique]'))
   n.classList.toggle('tech-linked',(n.dataset.techniqueId??n.dataset.behaviorTechnique)===id);
 const lib=techniqueLibrary(id);
 inspector.replaceChildren(el('h4','',id+' · '+row.name));
 const tags=el('p','');row.tactics.forEach(t=>tags.append(tacticChip(t),' '));inspector.append(tags);
 const use=el('p','');use.append(el('strong','','Why it is listed for '+item.name+': '),document.createTextNode(publishedTechniqueUse(item,row)??documentedTechniqueUse(item,row)));inspector.append(use);
 const impacts=[...new Set(row.tactics.map(t=>tacticImpact[t]).filter(Boolean))];
 const imp=el('p','');imp.append(el('strong','','Potential impact: '),document.createTextNode(impacts.length?impacts.join(' '):'No general statement for this tactic.'),el('span','muted',' (general meaning of the tactic, not a finding about this profile)'));inspector.append(imp);
 if(lib){
   inspector.append(el('p','muted','ATT&CK technique description: '+lib.description));
   inspector.append(el('p','',lib.detection.length?'Detection strategies: '+lib.detection.map(([d,n])=>(d?d+' ':'')+n).join(' · '):'Detection strategies: none listed in this snapshot.'));
   inspector.append(el('p','',lib.mitigations.length?'Mitigations: '+lib.mitigations.map(([m,n])=>m+' '+n).join(' · '):'Mitigations: none listed in this snapshot.'));
 }else inspector.append(el('p','muted','Technique details are loading or unavailable.'));
 const src=el('p','report-citations');src.append(el('strong','','Sources: '),attackTechniqueLink(id),' · ',documentedTechniqueSources(item,row,sourceNumbers));inspector.append(src);
 inspector.scrollIntoView({block:'nearest'});
}
function campaignTimeline(report){
 const box=el('div','campaign-timeline');
 const dated=report.campaigns.filter(c=>c.firstSeen);
 if(!dated.length){box.append(el('p','muted','No dated campaigns are documented for this profile in the bundled snapshot. This does not establish that none occurred.'));return box}
 box.append(el('h4','','Documented campaigns'));
 const ol=el('ol','encyclopedia-timeline');
 for(const c of dated){
   const li=el('li');li.append(el('strong','',c.firstSeen+(c.lastSeen&&c.lastSeen!==c.firstSeen?' – '+c.lastSeen:'')+' · '),
     referenceLink(c.id+' '+c.name,'https://attack.mitre.org/campaigns/'+c.id+'/'));
   if(c.summary)li.append(el('p','muted',c.summary));ol.append(li);
 }
 box.append(ol,el('p','muted','Dates are the first and last activity documented by ATT&CK for each campaign.'));
 return box;
}
function detectionGuidance(report){
 const box=el('div');
 const by=new Map();
 for(const t of report.techniques)for(const [id,name] of techniqueLibrary(t.id)?.detection??[]){
   const k=id||name;if(!by.has(k))by.set(k,{id,name,techniques:[]});by.get(k).techniques.push(t.id);
 }
 if(!by.size){box.append(el('p','muted',typeof attackTechniqueLibrary==='undefined'?'Loading detection strategies…':'Unavailable: no detection strategies are linked to these techniques in this snapshot.'));return box}
 const {wrapper,body}=reportTable(['Detection strategy','Name','Techniques']);wrapper.setAttribute('aria-label','Detection strategies');
 for(const d of [...by.values()].sort((a,b)=>b.techniques.length-a.techniques.length||a.name.localeCompare(b.name))){
   const tr=el('tr');tr.append(el('td','mono',d.id||'—'),el('td','',d.name),el('td','mono',d.techniques.join(' · ')));body.append(tr);
 }
 box.append(el('p','muted','ATT&CK detection strategies for the documented techniques. They describe what to look for; tune them to your telemetry.'),wrapper);
 return box;
}
function mitigationSummary(report){
 const box=el('div');
 const by=new Map();
 for(const t of report.techniques)for(const [id,name] of techniqueLibrary(t.id)?.mitigations??[]){
   if(!by.has(id))by.set(id,{id,name,techniques:[]});by.get(id).techniques.push(t.id);
 }
 if(!by.size){box.append(el('p','muted',typeof attackTechniqueLibrary==='undefined'?'Loading mitigations…':'Unavailable: no mitigations are linked to these techniques in this snapshot.'));return box}
 const {wrapper,body}=reportTable(['Mitigation','Name','Techniques covered']);wrapper.setAttribute('aria-label','Mitigations');
 for(const m of [...by.values()].sort((a,b)=>b.techniques.length-a.techniques.length||a.id.localeCompare(b.id))){
   const id=el('td');id.append(referenceLink(m.id,'https://attack.mitre.org/mitigations/'+m.id+'/'));
   const tr=el('tr');tr.append(id,el('td','',m.name),el('td','',m.techniques.length+' · '+m.techniques.join(' · ')));body.append(tr);
 }
 box.append(wrapper);return box;
}
function cveList(report){
 const box=el('div');
 if(!report.cves.length){box.append(el('p','muted','No CVE identifiers appear in the bundled ATT&CK text for this profile. This does not establish that none apply.'));return box}
 const ul=el('ul');for(const id of report.cves){const li=el('li');li.append(referenceLink(id,'https://nvd.nist.gov/vuln/detail/'+id));ul.append(li)}
 box.append(ul,el('p','muted','CVE identifiers named in the ATT&CK description or technique usage text. MalTrace does not look them up.'));
 return box;
}
function encyclopediaFilter(){
 const search=$('encyclopedia-search').value.trim().toLowerCase().split(/\s+/).filter(Boolean);
 const kind=$('encyclopedia-kind').value, platform=$('encyclopedia-platform')?.value??'';
 const tq=($('encyclopedia-technique')?.value??'').trim().toLowerCase();
 const techMatch=item=>!tq||(item.report?.techniques??[]).some(t=>/^t\d/.test(tq)?t.id.toLowerCase().startsWith(tq):t.name.toLowerCase().includes(tq));
 const found=encyclopedia.filter(item=>{
   const terms=[item.name,item.uid,item.kind,item.year,item.aliases,item.platform,item.summary].join(' ').toLowerCase();
   return (!kind||item.kind===kind)&&(!platform||(item.report?.platforms??[]).includes(platform))&&techMatch(item)&&search.every(x=>terms.includes(x));
 });
 const total=found.filter(x=>x.uid).length;
 $('encyclopedia-count').textContent=total+' malware '+(total===1?'report':'reports')+
   (found.length>total?' · '+(found.length-total)+' background article':'')+
   (!found.length?' · Try a different search or clear the filters.':'');
 const cards=$('encyclopedia-cards');cards.replaceChildren();
 for(const item of found){
   const card=el('article','encyclopedia-card');card.dataset.kind=item.uid?'report':'article';
   card.append(el('p','eyebrow',item.kind+(item.uid?' · '+item.uid:item.year?' · '+item.year:'')));
   const h=el('h3'), a=el('a','',item.name);a.href='#encyclopedia/'+item.id;h.append(a);
   card.append(h,el('p','muted',item.summary),el('small','muted',item.platform+
     (item.report?' · '+item.report.techniques.length+' mappings':' · Background article')));
   cards.append(card);
 }
}
// V59: public profiles that document the most of the same Enterprise techniques (Jaccard), as a reading aid.
function relatedProfiles(item,report){
 const box=el('div');
 const mine=new Set(report.techniques.filter(t=>t.domain==='Enterprise').map(t=>t.id));
 const rows=encyclopedia.filter(x=>x.uid&&x.uid!==item.uid&&x.report).map(x=>{const other=new Set(x.report.techniques.filter(t=>t.domain==='Enterprise').map(t=>t.id));
   let shared=0;for(const t of mine)if(other.has(t))shared++;return {x,shared,j:shared/(mine.size+other.size-shared||1)}})
   .filter(r=>r.shared>=3).sort((a,b)=>b.j-a.j||b.shared-a.shared||a.x.name.localeCompare(b.x.name)).slice(0,6);
 if(!rows.length){box.append(el('p','muted','No other bundled profile documents three or more of the same Enterprise techniques.'));return box}
 const {wrapper,body}=reportTable(['Profile','Category','Shared techniques','Overlap']);wrapper.setAttribute('aria-label','Related profiles');
 for(const r of rows){const a=el('a','',r.x.name);a.href='#encyclopedia/'+encyclopediaId(r.x.uid);const td=el('td');td.append(a);
   const tr=el('tr');tr.append(td,el('td','',r.x.report.category||r.x.kind||'—'),el('td','mono',String(r.shared)),el('td','mono',Math.round(r.j*100)+'%'));body.append(tr)}
 box.append(wrapper,el('p','muted','Overlap of documented ATT&CK Enterprise techniques between public profiles (Jaccard). Common techniques make unrelated software overlap; this is a reading aid, not a relationship or attribution.'));
 return box;
}
// V59: where the profile's data comes from, how current it is, and the automated source checks it passed.
function profileReview(item,report,references,published){
 const box=el('div','profile-review');
 const q=typeof libraryQuality!=='undefined'?libraryQuality:null,qp=q?.profiles?.[item.uid];
 const dl=el('dl','detail-list');const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));dl.append(d)};
 row('ATT&CK software ID',item.uid+' · object version '+(report.version||'not stated'));
 row('Aliases',report.aliases?.length?report.aliases.join(', '):'None listed in ATT&CK');
 row('Category',(report.category||'Unclassified')+' · '+(categorySourceLabel[report.categorySource]||report.categorySource));
 row('Platforms',report.platforms?.join(', ')||'Not stated');
 row('First documented',report.discovery||'Not stated in the ATT&CK description');
 row('ATT&CK object',report.created?'created '+report.created+' · modified '+report.modified:'Dates not recorded');
 row('Source release','MITRE ATT&CK Enterprise '+attackReportSources.Enterprise.version+(attackReportSources.Enterprise.released?' · released '+attackReportSources.Enterprise.released:''));
 const dated=[...references.keys()].filter(u=>published.has(u)).length;
 row('References',references.size+' · '+dated+' with a publication date');
 row('Last reviewed',qp?q.checkedAt+' · automated source check (validator '+q.validatorVersion+'): '+qp.passed+' of '+qp.checks+' checks passed':'Not checked: run node tools/validate-library.mjs');
 box.append(dl);
 if(qp?.warnings?.length){const ul=el('ul');qp.warnings.forEach(w=>ul.append(el('li','',w)));box.append(el('p','muted','Source notes:'),ul)}
 box.append(el('p','muted','The automated check confirms identifiers, references, dates and that summaries, discovery dates and CVEs appear in the ATT&CK text they were taken from. It is not an analyst review of the underlying reporting.'));
 return box;
}
function initEncyclopedia(){
 const filter=$('encyclopedia-kind');
 for(const kind of [...new Set(encyclopedia.map(x=>x.kind))].sort()){
   const opt=el('option','',kind);opt.value=kind;filter.append(opt);
 }
 filter.onchange=encyclopediaFilter;
 // V47: platform filter beside the category filter.
 const platformLabel=el('label','field','Platform'),platform=el('select');platform.id='encyclopedia-platform';
 platform.append(Object.assign(el('option','','All platforms'),{value:''}));
 for(const p of [...new Set(encyclopedia.flatMap(x=>x.report?.platforms??[]))].sort())platform.append(Object.assign(el('option','',p),{value:p}));
 platformLabel.append(platform);filter.closest('label').after(platformLabel);platform.onchange=encyclopediaFilter;
 // V59: technique filter (ID prefix or name), e.g. T1486, T1059 or "registry run".
 const techLabel=el('label','field','Technique'),tech=el('input');tech.id='encyclopedia-technique';tech.type='search';tech.placeholder='T1486 or technique name';tech.maxLength=80;
 tech.setAttribute('list','encyclopedia-technique-list');const dlist=el('datalist');dlist.id='encyclopedia-technique-list';
 for(const [id,name] of Object.entries(typeof attackTechniqueCatalog!=='undefined'?attackTechniqueCatalog:{}).filter(([id])=>encyclopedia.some(x=>x.report?.techniques.some(t=>t.id.toLowerCase()===id))).slice(0,600))
   dlist.append(Object.assign(el('option'),{value:id.toUpperCase(),label:name}));
 techLabel.append(tech,dlist);platformLabel.after(techLabel);tech.oninput=encyclopediaFilter;
 $('encyclopedia-search').oninput=encyclopediaFilter;
 $('encyclopedia-reset').onclick=()=>{$('encyclopedia-search').value='';filter.value='';platform.value='';tech.value='';encyclopediaFilter();$('encyclopedia-search').focus()};
}
