// MalTrace Demo & Validation Suite 2.0: deterministic generator for synthetic, inert fixtures.
// Shared by the Demo Center (browser, classic script) and tools/build-demo-fixtures.mjs (Node, CommonJS).
// Every report built here is marked synthetic. Indicators use reserved example domains (RFC 2606 / 6761)
// and documentation IP ranges (RFC 5737). CVE IDs use the unassigned 2099 range and their ratings are
// labeled as synthetic. Nothing here describes an observed malware run.
const demoFixtureVersion='demo-2.0.0';
const demoNote='Synthetic MalTrace demo fixture. Invented, inert data; not an observed malware run.';
function demoRng(seed){let a=seed>>>0;return()=>{a=a+0x6D2B79F5>>>0;let t=a;t=Math.imul(t^t>>>15,t|1);t^=t+Math.imul(t^t>>>7,t|61);return((t^t>>>14)>>>0)/4294967296}}
function demoHex(text,len){let out='',h=0x811c9dc5;for(let n=0;out.length<len;n++){for(const c of text+'#'+n)h=Math.imul(h^c.charCodeAt(0),16777619)>>>0;out+=h.toString(16).padStart(8,'0')}return out.slice(0,len)}
const demoTime=(base,ms)=>{const d=new Date(Date.parse(base)+ms);return d.toISOString().replace('T',' ').replace('Z','').replace(/\.(\d{3})$/,',$1')};
const demoIso=(base,ms)=>new Date(Date.parse(base)+ms).toISOString().slice(0,19).replace('T',' ');

// ---------- maltrace/v1 synthetic investigation reports ----------
const demoF=(source,id,label,evidence,refs)=>({id,source,label,evidence,evidenceState:'observed',references:refs||[]});
const demoRec=(kind,target,port,actor,time,value)=>({kind,protocol:kind==='dns'?'DNS':kind==='http'?'HTTP':'TCP',target,port:String(port),path:'network.'+kind,actor:actor||'',time:time||'',value:value||''});
function demoReport(o){
 const sha=o.sha256===null?undefined:o.sha256||demoHex('sample:'+o.key,64);
 const r={schema:'maltrace/v1',schemaVersion:2,name:o.name,synthetic:true,demo:{synthetic:true,fixture:o.key,version:demoFixtureVersion,note:demoNote},
  findings:o.findings};
 if(sha){r.sha256=sha;r.sample={name:o.file||o.key+'.exe',hashes:{sha256:sha,md5:demoHex('md5:'+o.key,32)},size:o.size||184320,type:'Synthetic sample metadata (no such file exists)',architecture:o.arch||'x64'}}
 if(o.telemetry!==null)r.telemetry=o.telemetry;
 if(o.assessment)r.reportedAssessment={...o.assessment,source:'Synthetic fixture declaration'};
 if(o.vulnerabilities)r.vulnerabilities=o.vulnerabilities;
 r.analysis={source:'file-import',tools:[{name:'MalTrace demo fixture generator',version:demoFixtureVersion}],startedAt:'2026-12-01 09:00:00',completedAt:'2026-12-01 09:05:00'};
 return r;
}
const demoVulns=[{id:'CVE-2099-0101',ratings:{'3.1':{score:8.8,source:'Synthetic fixture rating (not a published CVE)',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H'},
  '4.0':{score:8.6,source:'Synthetic fixture rating (not a published CVE)',vector:'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'}}}];
// Category definitions: findings (ATT&CK IDs where the behavior maps to a technique), processes with
// documented parents, timeline, network records and a declared assessment. All values are invented.
const demoCategories={
 ransomware:{name:'Synthetic ransomware scenario',file:'invoice-viewer.exe',assessment:{level:'Critical',confidence:'High'},
  findings:[['static','attack-t1027','Obfuscated Files or Information','Synthetic static finding: high-entropy section .rsrc2'],
   ['static','crypto-imports','Imports cryptography functions','Synthetic import table: bcrypt.dll BCryptEncrypt'],
   ['dynamic','attack-t1486','Data Encrypted for Impact','Synthetic observation: 24 lab documents rewritten with the .locked extension'],
   ['dynamic','attack-t1490','Inhibit System Recovery','Synthetic observation: vssadmin.exe delete shadows /all /quiet'],
   ['dynamic','attack-t1083','File and Directory Discovery','Synthetic observation: FindFirstFileW over C:/Users/Demo/Documents'],
   ['dynamic','write-file','Writes files','Synthetic observation: C:/Users/Demo/Documents/README-RESTORE.txt']],
  procs:[['invoice-viewer.exe',4200,1880],['cmd.exe',4216,4200],['vssadmin.exe',4232,4216],['notepad.exe',4248,4200]],
  timeline:[['FindFirstFileW','invoice-viewer.exe','C:/Users/Demo/Documents'],['CreateFileW','invoice-viewer.exe','C:/Users/Demo/Documents/report-01.docx.locked'],
   ['CreateProcessW','invoice-viewer.exe','C:/Windows/System32/cmd.exe'],['CreateProcessW','cmd.exe','C:/Windows/System32/vssadmin.exe'],
   ['RegSetValueExW','invoice-viewer.exe','HKCU/Software/SyntheticLocker/Id'],['WriteFile','invoice-viewer.exe','C:/Users/Demo/Documents/README-RESTORE.txt']],
  net:[['dns','pay.locker-demo.example',53],['packet','198.51.100.23',443]],vulns:true},
 infostealer:{name:'Synthetic infostealer scenario',file:'font-helper.exe',assessment:{level:'High',confidence:'Medium'},
  findings:[['static','attack-t1027.002','Software Packing','Synthetic static finding: UPX-like section names'],
   ['dynamic','attack-t1555.003','Credentials from Web Browsers','Synthetic observation: read of a browser Login Data copy in the lab profile'],
   ['dynamic','attack-t1005','Data from Local System','Synthetic observation: archive staged at C:/Users/Demo/AppData/Local/Temp/st.zip'],
   ['dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetComputerNameW, GetVersionExW'],
   ['dynamic','attack-t1041','Exfiltration Over C2 Channel','Synthetic observation: HTTP POST to collector.stealer-demo.example/upload'],
   ['dynamic','attack-t1113','Screen Capture','Synthetic observation: BitBlt from the desktop device context']],
  procs:[['font-helper.exe',5100,1880],['font-helper.exe',5124,5100]],
  timeline:[['GetComputerNameW','font-helper.exe','system'],['CopyFileW','font-helper.exe','C:/Users/Demo/AppData/Local/Browser/Login Data'],
   ['CreateFileW','font-helper.exe','C:/Users/Demo/AppData/Local/Temp/st.zip'],['HttpSendRequestW','font-helper.exe','collector.stealer-demo.example/upload']],
  net:[['dns','collector.stealer-demo.example',53],['http','collector.stealer-demo.example',80],['packet','203.0.113.45',80]]},
 rat:{name:'Synthetic remote access scenario',file:'sync-agent.exe',assessment:{level:'High',confidence:'Medium'},
  findings:[['static','attack-t1071.001','Web Protocols','Synthetic static finding: WinHTTP imports and a URL template'],
   ['dynamic','attack-t1059.001','PowerShell','Synthetic observation: powershell.exe -NoProfile -EncodedCommand (inert placeholder)'],
   ['dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','Synthetic observation: HKCU/Software/Microsoft/Windows/CurrentVersion/Run/SyncAgent'],
   ['dynamic','attack-t1056.001','Keylogging','Synthetic observation: SetWindowsHookExW WH_KEYBOARD_LL'],
   ['dynamic','attack-t1105','Ingress Tool Transfer','Synthetic observation: download of plugin.dat from relay.rat-demo.example'],
   ['dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetComputerNameW']],
  procs:[['sync-agent.exe',6300,1880],['powershell.exe',6320,6300],['conhost.exe',6328,6320]],
  timeline:[['RegSetValueExW','sync-agent.exe','HKCU/Software/Microsoft/Windows/CurrentVersion/Run/SyncAgent'],['CreateProcessW','sync-agent.exe','C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe'],
   ['SetWindowsHookExW','sync-agent.exe','WH_KEYBOARD_LL'],['URLDownloadToFileW','powershell.exe','C:/Users/Demo/AppData/Roaming/SyncAgent/plugin.dat']],
  net:[['dns','relay.rat-demo.example',53],['packet','192.0.2.77',8443],['http','relay.rat-demo.example',80]]},
 downloader:{name:'Synthetic downloader scenario',file:'setup-update.exe',assessment:{level:'Medium',confidence:'Medium'},
  findings:[['static','attack-t1105','Ingress Tool Transfer','Synthetic static finding: URLDownloadToFileW import'],
   ['dynamic','attack-t1204.002','Malicious File','Synthetic observation: started from a mail attachment folder'],
   ['dynamic','attack-t1105','Ingress Tool Transfer','Synthetic observation: second-stage.bin downloaded from cdn.dl-demo.example'],
   ['dynamic','attack-t1059.003','Windows Command Shell','Synthetic observation: cmd.exe /c start second-stage.exe'],
   ['dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetVersionExW']],
  procs:[['setup-update.exe',7000,1880],['cmd.exe',7016,7000],['second-stage.exe',7032,7016]],
  timeline:[['URLDownloadToFileW','setup-update.exe','C:/Users/Demo/AppData/Local/Temp/second-stage.bin'],['MoveFileW','setup-update.exe','C:/Users/Demo/AppData/Local/Temp/second-stage.exe'],
   ['CreateProcessW','setup-update.exe','C:/Windows/System32/cmd.exe'],['CreateProcessW','cmd.exe','C:/Users/Demo/AppData/Local/Temp/second-stage.exe']],
  net:[['dns','cdn.dl-demo.example',53],['http','cdn.dl-demo.example',80],['packet','198.51.100.80',80]]},
 benign:{name:'Synthetic benign text editor',file:'quill-notes.exe',assessment:{level:'Low',confidence:'Medium'},
  findings:[['static','gui-app','Standard GUI application imports','Synthetic static finding: user32.dll CreateWindowExW, comdlg32.dll GetSaveFileNameW'],
   ['dynamic','settings-file','Writes its settings file','Synthetic observation: C:/Users/Demo/AppData/Roaming/QuillNotes/settings.ini'],
   ['dynamic','temp-file','Writes a temporary file','Synthetic observation: C:/Users/Demo/AppData/Local/Temp/quill-autosave.tmp'],
   ['dynamic','attack-t1083','File and Directory Discovery','Synthetic observation: Open dialog lists C:/Users/Demo/Documents'],
   ['dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetVersionExW at start-up']],
  procs:[['quill-notes.exe',3300,1880]],
  timeline:[['CreateFileW','quill-notes.exe','C:/Users/Demo/AppData/Roaming/QuillNotes/settings.ini'],['FindFirstFileW','quill-notes.exe','C:/Users/Demo/Documents'],
   ['CreateFileW','quill-notes.exe','C:/Users/Demo/AppData/Local/Temp/quill-autosave.tmp']],
  net:[['dns','updates.quill-demo.example',53]]},
 unclassified:{name:'Synthetic unclassified suspicious sample',file:'unknown-tool.exe',assessment:{level:'Insufficient evidence',confidence:'Low'},
  findings:[['static','attack-t1027.002','Software Packing','Synthetic static finding: packed entry section, few imports'],
   ['static','attack-t1497','Virtualization/Sandbox Evasion','Synthetic static finding: strings reference a VM vendor name'],
   ['dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetSystemInfo, then the process exited after 2 seconds']],
  procs:[['unknown-tool.exe',8800,1880]],timeline:[['GetSystemInfo','unknown-tool.exe','system']],net:null}
};
function demoCategoryReport(key,{name,variant=0,dropFindings=[],extraFindings=[],netShift=0,dupes=1,noTelemetry=false,noDynamic=false,sha256,assessment}={}){
 const c=demoCategories[key],t0='2026-12-01 09:00:00';
 let findings=c.findings.filter(f=>!dropFindings.includes(f[1])&&!(noDynamic&&f[0]==='dynamic')).concat(extraFindings)
  .map(([s,id,l,e],i)=>demoF(s,id,l,e+(variant?' (variant '+variant+')':''),[(s==='static'?'static.findings':'behavior.findings')+'['+i+']']));
 let telemetry=null;
 if(!noTelemetry&&!noDynamic){
  const recs=(c.net||[]).map(([k,t,p],i)=>demoRec(k,netShift&&k!=='dns'?t.replace(/\.(\d+)$/,(m,n)=>'.'+(Number(n)+netShift)):t,p,c.procs[0][0],demoIso(t0,2000+i*1500)));
  const tl=c.timeline.map(([api,actor,path],i)=>({time:demoIso(t0,1000+i*1200),api,actor,path,outcome:'success'}));
  telemetry={networkAvailable:c.net!==null,records:Array(dupes).fill(recs).flat(),processes:c.procs.map(([n,pid,ppid])=>({pid,ppid,name:n,path:'C:/Users/Demo/Downloads/'+n})),
   timeline:Array(dupes).fill(tl).flat()};
 }
 return demoReport({key:key+(variant?'-v'+variant:''),name:name||c.name,file:c.file,findings,telemetry,assessment:assessment||c.assessment,vulnerabilities:c.vulns?demoVulns:undefined,sha256});
}

// ---------- comparison scenarios (expected relationships documented independently of the engine) ----------
function demoComparisons(){
 const base=demoCategoryReport('ransomware',{name:'Cmp · ransomware baseline',sha256:null});
 const same={...JSON.parse(JSON.stringify(base)),name:'Cmp · ransomware identical copy'};
 const R=(o)=>demoCategoryReport(o.key,o);
 const reports=[base,same,
  R({key:'ransomware',name:'Cmp · ransomware close variant',variant:2,dropFindings:['attack-t1490'],extraFindings:[['dynamic','attack-t1489','Service Stop','Synthetic observation: net stop for a lab backup service']],netShift:1}),
  R({key:'ransomware',name:'Cmp · ransomware partial overlap',variant:3,dropFindings:['attack-t1490','crypto-imports','attack-t1027','write-file'],extraFindings:[['dynamic','attack-t1059.003','Windows Command Shell','Synthetic observation: cmd.exe /c'],['dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','Synthetic observation: Run key']]}),
  R({key:'infostealer',name:'Cmp · unrelated infostealer'}),
  R({key:'benign',name:'Cmp · benign control A'}),
  R({key:'benign',name:'Cmp · benign control B',variant:2,dropFindings:['temp-file']}),
  // Two unrelated applications whose only overlap is common, low-specificity behavior.
  demoReport({key:'common-a',name:'Cmp · common findings: backup utility',file:'backup-utility.exe',assessment:{level:'Low',confidence:'Medium'},telemetry:null,
   findings:[demoF('dynamic','attack-t1083','File and Directory Discovery','Synthetic observation: enumerates the backup source folder'),demoF('dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetVersionExW'),demoF('dynamic','write-file','Writes files','Synthetic observation: D:/Backups/set-01.bak'),demoF('static','gui-app','Standard GUI application imports','Synthetic static finding: user32.dll')]}),
  demoReport({key:'common-b',name:'Cmp · common findings: remote access tool',file:'sync-agent.exe',assessment:{level:'High',confidence:'Medium'},telemetry:null,
   findings:[demoF('dynamic','attack-t1083','File and Directory Discovery','Synthetic observation: lists the user profile'),demoF('dynamic','attack-t1082','System Information Discovery','Synthetic observation: GetComputerNameW'),demoF('dynamic','attack-t1056.001','Keylogging','Synthetic observation: keyboard hook'),demoF('dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','Synthetic observation: Run key'),demoF('dynamic','attack-t1071.001','Web Protocols','Synthetic observation: HTTP beacons')]}),
  R({key:'ransomware',name:'Cmp · missing evidence: static only',variant:4,noDynamic:true}),
  // Contradictory: two runs of the same sample hash that disagree.
  R({key:'ransomware',name:'Cmp · contradictory run 1 (encrypts)',variant:5,sha256:demoHex('contradictory',64)}),
  R({key:'ransomware',name:'Cmp · contradictory run 2 (no file activity)',variant:6,sha256:demoHex('contradictory',64),dropFindings:['attack-t1486','attack-t1490','attack-t1083','write-file'],assessment:{level:'Low',confidence:'Low'}}),
  R({key:'ransomware',name:'Cmp · duplicated observations',dupes:3,sha256:null})];
 const relations=[
  {a:0,b:1,relation:'identical',expectation:'Highest possible similarity: every finding and observation matches.'},
  {a:0,b:2,relation:'highly-similar',expectation:'Ranks below identical and above the partial overlap.'},
  {a:0,b:3,relation:'partially-similar',expectation:'Ranks below the close variant and above the unrelated report.'},
  {a:0,b:4,relation:'unrelated',expectation:'Ranks below the partial overlap; shared items are common techniques only.'},
  {a:5,b:6,relation:'benign-control',expectation:'Two benign applications are similar to each other; this does not make either suspicious.'},
  {a:7,b:8,relation:'common-findings-only',expectation:'Overlap consists of common discovery findings; it must not be read as a family link and ranks below the close variant.'},
  {a:0,b:9,relation:'missing-evidence',expectation:'Dynamic evidence is unavailable for one side; fewer categories are comparable and this is shown, not treated as a mismatch.'},
  {a:10,b:11,relation:'contradictory',expectation:'Same sample hash, two runs that disagree; both stay separate runs and neither overrides the other.'},
  {a:0,b:12,relation:'duplicated-observations',expectation:'Duplicated network and timeline records do not change the result compared with the identical copy.'}];
 const ordering=[['identical','>=','highly-similar'],['highly-similar','>','partially-similar'],['partially-similar','>','unrelated'],['highly-similar','>','common-findings-only'],['duplicated-observations','==','identical']];
 return {reports,relations,ordering};
}

// ---------- CAPE-format synthetic sessions (graphs, replay, event volume, broken references) ----------
function demoCape(key,{scenario,processes=8,files=20,keys=10,dns=6,tcp=4,http=2,calls=60,durationS=60,shots=4,branch=3,seed=1,signatures=4,broken=false}){
 const rnd=demoRng(seed),t0='2026-12-02T10:00:00.000Z',procs=[],pids=[];
 for(let i=0;i<processes;i++){
  const pid=4000+i*4,parent=i===0?1880:pids[Math.floor((i-1)/branch)];pids.push(pid);
  procs.push({process_name:i===0?key+'.exe':['worker','helper','scan','sync','util'][i%5]+'-'+i+'.exe',process_id:pid,parent_id:broken&&i===processes-1?99999:parent,
   first_seen:demoTime(t0,Math.round(i*durationS*1000/Math.max(processes*2,1))),module_path:'C:/DemoSandbox/'+key+'/bin/proc-'+i+'.exe',
   environ:{CommandLine:'"C:/DemoSandbox/'+key+'/bin/proc-'+i+'.exe" --synthetic'},calls:[]});
 }
 const apis=[['CreateFileW','filesystem'],['WriteFile','filesystem'],['RegSetValueExW','registry'],['RegOpenKeyExW','registry'],['connect','network'],['getaddrinfo','network'],['CreateProcessW','process'],['NtAllocateVirtualMemory','process'],['LdrLoadDll','system'],['GetSystemInfo','system']];
 for(let i=0;i<calls;i++){
  const p=procs[Math.floor(rnd()*procs.length)],[api,category]=apis[Math.floor(rnd()*apis.length)];
  p.calls.push({timestamp:demoTime(t0,Math.round(i*durationS*1000/Math.max(calls,1))),api,category,status:rnd()>0.08,thread_id:String(p.process_id+1)});
 }
 const r={demo:{synthetic:true,scenario,fixture:key,version:demoFixtureVersion,note:demoNote},
  info:{id:9000+seed,category:'file',duration:durationS,started:demoTime(t0,0),ended:demoTime(t0,durationS*1000),machine:{name:'demo-windows',platform:'windows'},package:'exe',version:'synthetic'},
  target:{file:{name:key+'.exe',size:204800,sha256:demoHex('cape:'+key,64),md5:demoHex('cape-md5:'+key,32),type:'Synthetic Windows sample metadata (no such file exists)'}},
  behavior:{processes:procs,summary:{created_services:signatures>2?['DemoSyntheticService']:[],
   write_files:Array.from({length:files},(_,i)=>'C:/DemoSandbox/'+key+'/out/file-'+String(i).padStart(4,'0')+'.dat'),
   write_keys:Array.from({length:keys},(_,i)=>'HKCU/Software/MalTraceDemo/'+key+'/Value'+i),executed_commands:['"C:/DemoSandbox/'+key+'/bin/proc-0.exe" --synthetic']}},
  network:{dns:Array.from({length:dns},(_,i)=>({request:'node-'+i+'.'+key+'.example',type:'A',answers:[{type:'A',data:'192.0.2.'+(i%250+1)}]})),
   tcp:Array.from({length:tcp},(_,i)=>({src:'10.0.2.15',sport:String(49152+i),dst:'198.51.100.'+(i%250+1),dport:'443',time:String(1+i)})),
   http:Array.from({length:http},(_,i)=>({method:'GET',host:'node-'+i+'.'+key+'.example',uri:'/synthetic/'+i,status_code:200}))},
  signatures:Array.from({length:signatures},(_,i)=>({name:'demo_signature_'+i,description:'Synthetic finding '+i+' recorded by the demo generator',severity:1+i%3})),
  screenshots:Array.from({length:shots},(_,i)=>{const p=procs[Math.min(procs.length-1,i)];
   return {number:i+1,timestamp:demoTime(t0,Math.round((i+0.5)*durationS*1000/Math.max(shots,1))),process_id:broken&&i===shots-1?77777:p.process_id,event:'behavior.processes['+Math.min(procs.length-1,i)+'].calls[0]',note:'Synthetic metadata for an illustrative frame'}})};
 return r;
}

// ---------- intelligence fixtures ----------
function demoFeed(){
 const ran=demoCategoryReport('ransomware'),inf=demoCategoryReport('infostealer');
 return {schema:'maltrace/intel-feed-v1',name:'MalTrace synthetic demo feed (not real intelligence)',publisher:'MalTrace demo generator',published:'2026-12-01',
  indicators:[{type:'SHA-256',value:ran.sha256,reputation:'Listed as malicious in this synthetic feed',family:'Synthetic Locker',confidence:'high',firstSeen:'2026-11-20',references:['https://example.org/synthetic/locker']},
   {type:'SHA-256',value:inf.sha256,reputation:'Listed as suspicious in this synthetic feed',family:'Agent Tesla',confidence:'medium',firstSeen:'2026-11-22',references:['https://example.org/synthetic/stealer']},
   {type:'Domain',value:'pay.locker-demo.example',family:'Synthetic Locker',confidence:'high'},
   {type:'Domain',value:'collector.stealer-demo.example',family:'Agent Tesla',confidence:'medium'},
   {type:'IP address',value:'198.51.100.23',family:'Synthetic Locker',confidence:'medium'},
   {type:'URL',value:'http://relay.rat-demo.example/gate',confidence:'low'},
   {type:'File path',value:'C:/Users/Demo/Documents/README-RESTORE.txt',family:'Synthetic Locker',confidence:'medium'},
   {type:'Registry key',value:'HKCU/Software/Microsoft/Windows/CurrentVersion/Run/SyncAgent',confidence:'low'},
   {type:'Domain',value:'unseen-only-in-feed.example',confidence:'low'},
   {type:'IP address',value:'not-an-ip',confidence:'low'}],
  families:[{name:'Synthetic Locker',aliases:['Demo Locker']},{name:'Agent Tesla',attackId:'S0331',references:['https://attack.mitre.org/software/S0331/']}],
  vulnerabilities:[{id:'CVE-2099-0101',ratings:{'3.1':{score:8.8,source:'Synthetic fixture rating (not a published CVE)',vector:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H'}},advisories:['https://example.org/synthetic/advisory-0101'],mitigations:['Synthetic guidance: apply the vendor update.'],published:'2026-11-01'},
   {id:'CVE-2099-0102',ratings:{'4.0':{score:5.3,source:'Synthetic fixture rating (not a published CVE)',vector:'CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N'}},mitigations:['Synthetic guidance: restrict local access.'],published:'2026-11-15'}]};
}
function demoStix(){
 return {type:'bundle',id:'bundle--00000000-0000-4000-8000-000000000001',objects:[
  {type:'indicator',spec_version:'2.1',id:'indicator--00000000-0000-4000-8000-000000000002',created:'2026-11-30T00:00:00.000Z',modified:'2026-11-30T00:00:00.000Z',pattern:"[domain-name:value = 'relay.rat-demo.example']",pattern_type:'stix',valid_from:'2026-11-30T00:00:00Z',confidence:70},
  {type:'indicator',spec_version:'2.1',id:'indicator--00000000-0000-4000-8000-000000000003',created:'2026-11-30T00:00:00.000Z',modified:'2026-11-30T00:00:00.000Z',pattern:"[ipv4-addr:value = '192.0.2.77']",pattern_type:'stix',valid_from:'2026-11-30T00:00:00Z',confidence:60},
  {type:'malware',spec_version:'2.1',id:'malware--00000000-0000-4000-8000-000000000004',name:'Synthetic Relay RAT',is_family:true},
  {type:'relationship',spec_version:'2.1',id:'relationship--00000000-0000-4000-8000-000000000005',relationship_type:'indicates',source_ref:'indicator--00000000-0000-4000-8000-000000000002',target_ref:'malware--00000000-0000-4000-8000-000000000004'},
  {type:'relationship',spec_version:'2.1',id:'relationship--00000000-0000-4000-8000-000000000006',relationship_type:'indicates',source_ref:'indicator--00000000-0000-4000-8000-000000000003',target_ref:'malware--00000000-0000-4000-8000-000000000004'}]};
}

// ---------- benchmark corpus (labels defined before scoring) ----------
function demoBenchmark(){
 const reports=[],add=(id,label,role,r)=>reports.push({id,label,role,name:r.name,findings:r.findings.map(f=>({id:f.id,source:f.source,label:f.label,evidence:f.evidence}))});
 for(const fam of ['ransomware','infostealer','rat','downloader'])for(let v=1;v<=4;v++){
  const c=demoCategories[fam],drop=c.findings.filter((f,i)=>(i+v)%5===0).map(f=>f[1]);
  add(fam+'-'+v,fam,v===4?'incomplete':'positive',demoCategoryReport(fam,{variant:v,dropFindings:drop,noDynamic:v===4,name:'Bench · '+fam+' '+v}));
 }
 for(let v=1;v<=4;v++)add('benign-'+v,'benign-unique','benign-control',demoCategoryReport('benign',{variant:v,name:'Bench · benign control '+v,dropFindings:v%2?['temp-file']:['attack-t1083']}));
 for(let v=1;v<=2;v++)add('ambiguous-'+v,'ambiguous','ambiguous',demoReport({key:'amb-'+v,name:'Bench · ambiguous loader '+v,telemetry:null,
  findings:[demoF('dynamic','attack-t1105','Ingress Tool Transfer','Synthetic: download'),demoF('dynamic','attack-t1547.001','Registry Run Keys / Startup Folder','Synthetic: Run key'),demoF('dynamic','attack-t1082','System Information Discovery','Synthetic: system info'),demoF('dynamic',v===1?'attack-t1486':'attack-t1555.003',v===1?'Data Encrypted for Impact':'Credentials from Web Browsers','Synthetic: mixed behavior')]}));
 return {version:'demo-benchmark-1',note:'Synthetic labeled corpus. Labels were assigned when the corpus was generated, before any scoring. Results measure agreement on invented data, not real-world classification accuracy.',
  rules:{positive:'Same family label, both reports complete.',negative:'Different family labels, or any pair involving a benign control.',ambiguous:'Pairs involving an ambiguous report are excluded from precision and recall and reported separately.',incomplete:'Variant 4 of each family is static-only; its pairs are evaluated and also reported separately.'},reports};
}

// ---------- error and edge fixtures (raw text) ----------
function demoErrors(){
 const ok=demoCategoryReport('benign',{name:'Edge · valid baseline'});
 const brokenRefs=demoCategoryReport('downloader',{name:'Edge · broken evidence references'});
 brokenRefs.telemetry.processes.push({pid:7100,ppid:99999,name:'orphan.exe',path:'C:/Users/Demo/orphan.exe'});
 brokenRefs.findings.forEach(f=>f.references=['behavior.processes[999].calls[42]']);
 const dupFind={...demoCategoryReport('benign',{name:'Edge · duplicate finding IDs'})};dupFind.findings=[...dupFind.findings,dupFind.findings[0]];
 return {
  'missing-optional-fields':{expect:'accepted',text:JSON.stringify({schema:'maltrace/v1',name:'Edge · only required fields',synthetic:true,findings:[{id:'write-file',label:'Writes files',source:'dynamic',evidence:'Synthetic observation without optional fields'}]})},
  'unsupported-schema-version':{expect:'rejected',message:'does not follow the maltrace/v1 format',text:JSON.stringify({...ok,schemaVersion:99})},
  'malformed-json':{expect:'rejected',message:'Invalid JSON',text:JSON.stringify(ok).slice(0,180)},
  'duplicate-finding-ids':{expect:'rejected',message:'Duplicate finding ID',text:JSON.stringify(dupFind)},
  'duplicate-records':{expect:'accepted',text:JSON.stringify(demoCategoryReport('infostealer',{name:'Edge · duplicated telemetry records',dupes:4,sha256:null}))},
  'broken-evidence-references':{expect:'accepted',text:JSON.stringify(brokenRefs)},
  'unsupported-format':{expect:'rejected',message:'Unsupported format',text:JSON.stringify({hello:'world'})}};
}

// ---------- catalog: every fixture with its file name ----------
function demoFixtureFiles(){
 const files={},put=(name,data)=>{files[name]=typeof data==='string'?data:JSON.stringify(data,null,/graph-(medium|large)|events-|large-library/.test(name)?0:1)};
 for(const k of Object.keys(demoCategories))put('reports/'+k+'.json',demoCategoryReport(k));
 const cmp=demoComparisons();put('comparison/scenarios.json',cmp.reports);
 put('comparison/expected-relationships.json',{version:demoFixtureVersion,note:'Expected relationships were written from the scenario design, before scoring. They are ordinal: no similarity percentages are expected or displayed.',
  reports:cmp.reports.map((r,i)=>({index:i,name:r.name})),relations:cmp.relations.map(x=>({...x,a:cmp.reports[x.a].name,b:cmp.reports[x.b].name})),ordering:cmp.ordering});
 put('graphs/graph-small.json',demoCape('graph-small',{scenario:'Small evidence graph',processes:8,files:12,keys:6,dns:4,tcp:3,http:2,calls:40,shots:3,seed:11}));
 put('graphs/graph-medium.json',demoCape('graph-medium',{scenario:'Medium evidence graph',processes:60,files:200,keys:120,dns:60,tcp:20,http:10,calls:600,shots:6,seed:12}));
 put('graphs/graph-large.json',demoCape('graph-large',{scenario:'Large evidence graph',processes:400,files:1000,keys:1000,dns:500,tcp:200,http:100,calls:4000,shots:12,branch:4,seed:13,signatures:12}));
 put('replay/replay-synthetic.json',demoCape('replay-demo',{scenario:'Synthetic educational replay',processes:5,files:10,keys:5,dns:3,tcp:2,http:1,calls:120,durationS:90,shots:6,seed:21}));
 for(const n of [100,1000,10000])put('performance/events-'+n+'.json',demoCape('events-'+n,{scenario:n+' recorded events (synthetic)',processes:6,files:20,keys:10,dns:5,tcp:5,http:2,calls:n,durationS:Math.max(60,n/20),shots:4,seed:30+String(n).length}));
 put('performance/large-library.json',Array.from({length:200},(_,i)=>demoCategoryReport(Object.keys(demoCategories)[i%6],{variant:i+1,name:'Library '+String(i+1).padStart(3,'0')+' · '+Object.keys(demoCategories)[i%6],sha256:demoHex('lib'+i,64)})));
 put('errors/broken-references-session.json',demoCape('broken-refs',{scenario:'Broken evidence references',processes:6,files:4,keys:2,dns:2,tcp:1,http:1,calls:30,shots:3,seed:41,broken:true}));
 for(const [k,v] of Object.entries(demoErrors()))put('errors/'+k+'.json',v.text);
 put('intel/synthetic-feed.json',demoFeed());put('intel/synthetic-stix-bundle.json',demoStix());
 put('benchmark/demo-benchmark-corpus.json',demoBenchmark());
 return files;
}
if(typeof module!=='undefined')module.exports={demoFixtureVersion,demoCategories,demoCategoryReport,demoComparisons,demoCape,demoFeed,demoStix,demoBenchmark,demoErrors,demoFixtureFiles,demoHex};
