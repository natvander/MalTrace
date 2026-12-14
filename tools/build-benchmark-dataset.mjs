// Builds benchmark-dataset.js: a labeled, fully synthetic report set for evaluating compare-engine.js.
// Deterministic (fixed seed). No real sample, hash, indicator or family is represented.
//   node tools/build-benchmark-dataset.mjs
import {writeFileSync} from 'node:fs';

const seed=4041;
function mulberry32(a){return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}
const rand=mulberry32(seed);
const pick=list=>list[Math.floor(rand()*list.length)];

// Real ATT&CK technique IDs (Enterprise) used only as finding vocabulary.
const T={'t1486':'Data Encrypted for Impact','t1490':'Inhibit System Recovery','t1083':'File and Directory Discovery','t1112':'Modify Registry',
 't1070.004':'File Deletion','t1562.001':'Disable or Modify Tools','t1003.001':'LSASS Memory','t1056.001':'Keylogging','t1113':'Screen Capture',
 't1041':'Exfiltration Over C2 Channel','t1005':'Data from Local System','t1560.001':'Archive via Utility','t1105':'Ingress Tool Transfer',
 't1071.001':'Web Protocols','t1059.001':'PowerShell','t1140':'Deobfuscate/Decode Files or Information','t1218.011':'Rundll32',
 't1573.001':'Symmetric Cryptography','t1547.001':'Registry Run Keys / Startup Folder','t1057':'Process Discovery','t1021.002':'SMB/Windows Admin Shares',
 't1543.003':'Windows Service','t1016':'System Network Configuration Discovery','t1082':'System Information Discovery','t1036.005':'Match Legitimate Name or Location',
 't1497.001':'System Checks','t1027':'Obfuscated Files or Information','t1012':'Query Registry'};
const C={'cap-aes-ctr':'Encrypts data with AES in CTR mode','cap-shadow-copy-delete':'References shadow copy deletion','cap-file-enum':'Enumerates files recursively',
 'imp-bcrypt':'Imports bcrypt.dll cryptography','cap-keyboard-hook':'Installs a low-level keyboard hook','cap-screenshot-gdi':'Captures the screen with GDI',
 'cap-http-client':'Sends HTTP requests','imp-wininet':'Imports wininet.dll','cap-base64':'Decodes Base64 data','cap-xor-decode':'Decodes data with a single-byte XOR',
 'cap-raw-socket':'Opens TCP sockets','cap-rc4':'Encrypts data with RC4','cap-registry-run':'Writes a Run registry value','imp-ws2_32':'Imports ws2_32.dll',
 'cap-create-service':'Creates a Windows service','cap-mutex':'Creates a named mutex','cap-anti-vm-cpuid':'Checks CPUID for a hypervisor','cap-zlib':'Compresses data with zlib',
 'cap-get-sysinfo':'Reads system information','cap-crc32':'Computes CRC32','cap-self-delete':'Deletes its own file'};
const families={
 'family-a':{name:'Synthetic family A',dyn:['t1486','t1490','t1083','t1112','t1070.004','t1562.001'],st:['cap-aes-ctr','cap-shadow-copy-delete','cap-file-enum','imp-bcrypt'],domain:'a-files.example',proc:'svc-a.exe'},
 'family-b':{name:'Synthetic family B',dyn:['t1003.001','t1056.001','t1113','t1041','t1005','t1560.001'],st:['cap-keyboard-hook','cap-screenshot-gdi','cap-http-client','imp-wininet'],domain:'b-upload.example',proc:'helper-b.exe'},
 'family-c':{name:'Synthetic family C',dyn:['t1105','t1071.001','t1059.001','t1140','t1218.011'],st:['cap-http-client','cap-base64','cap-xor-decode','imp-wininet'],domain:'c-cdn.example',proc:'update-c.exe'},
 'family-d':{name:'Synthetic family D',dyn:['t1071.001','t1573.001','t1547.001','t1057','t1113'],st:['cap-raw-socket','cap-rc4','cap-registry-run','imp-ws2_32'],domain:'d-relay.example',proc:'agent-d.exe'},
 'family-e':{name:'Synthetic family E',dyn:['t1021.002','t1543.003','t1016','t1082','t1036.005'],st:['cap-create-service','cap-mutex','cap-raw-socket','cap-self-delete'],domain:'e-net.example',proc:'spread-e.exe'},
 // Family F deliberately shares most of E's behavior: a hard case for any overlap measure.
 'family-f':{name:'Synthetic family F',dyn:['t1021.002','t1543.003','t1016','t1497.001','t1027'],st:['cap-create-service','cap-mutex','cap-anti-vm-cpuid','cap-zlib'],domain:'f-net.example',proc:'spread-f.exe'}
};
const common={dyn:['t1082','t1012','t1057','t1083','t1497.001','t1027'],st:['cap-get-sysinfo','cap-crc32','cap-zlib','cap-mutex']};
const benignVocab={dyn:['t1082','t1012','t1105','t1071.001','t1083','t1112'],st:['cap-http-client','imp-wininet','cap-zlib','cap-crc32','cap-get-sysinfo','cap-file-enum']};

const finding=(source,id)=>source==='dynamic'?{id:'attack-'+id,label:T[id]+' ('+id.toUpperCase()+')',source,evidence:'Synthetic benchmark fixture: behavioral finding '+id.toUpperCase()+'. No sample was executed.',evidenceState:'observed'}:
 {id,label:C[id],source,evidence:'Synthetic benchmark fixture: static finding '+id+'. No file was analyzed.',evidenceState:'observed'};
function build(name,dyn,st,telemetry){
 const seen=new Set(),findings=[];
 for(const id of dyn){if(!seen.has('d'+id)){seen.add('d'+id);findings.push(finding('dynamic',id))}}
 for(const id of st){if(!seen.has('s'+id)){seen.add('s'+id);findings.push(finding('static',id))}}
 return {schema:'maltrace/v1',schemaVersion:2,name,synthetic:true,findings,...(telemetry?{telemetry}:{}),analysis:{source:'file-import'}};
}
const keep=(list,p,min)=>{const out=list.filter(()=>rand()<p);for(const x of list){if(out.length>=min)break;if(!out.includes(x))out.push(x)}return out};
const reports=[];let n=0;
const familyIds=Object.keys(families);
for(const fid of familyIds){
 const f=families[fid];
 for(let v=1;v<=6;v++){
   const profile=v===5?'static-only':v===6?'behavioral-only':'both';
   let dyn=profile==='static-only'?[]:keep(f.dyn,.75,2), st=profile==='behavioral-only'?[]:keep(f.st,.75,2);
   const noise=1+Math.floor(rand()*3);
   for(let i=0;i<noise;i++){if(dyn.length&&rand()<.6)dyn.push(pick(common.dyn));else if(st.length)st.push(pick(common.st));else dyn.push(pick(common.dyn))}
   if(rand()<.35){const other=families[pick(familyIds.filter(x=>x!==fid))];if(dyn.length)dyn.push(pick(other.dyn));else st.push(pick(other.st))}
   const telemetry=profile==='static-only'?null:{networkAvailable:true,records:[{kind:'dns',protocol:'DNS',target:(rand()<.8?f.domain:'variant'+v+'.'+f.domain),port:'53',path:'',actor:f.proc,time:'',value:''}],
     processes:[{pid:4000+v,ppid:1000,name:f.proc,path:'C:\\Synthetic\\'+f.proc}],timeline:[]};
   reports.push({id:'r'+String(++n).padStart(3,'0'),label:fid,variant:v,profile,report:build(f.name+' · variant '+v,dyn,st,telemetry)});
 }
}
for(let i=1;i<=8;i++){
 const dyn=keep(benignVocab.dyn,.45,1),st=keep(benignVocab.st,.45,1);
 reports.push({id:'r'+String(++n).padStart(3,'0'),label:'benign-unique',variant:i,profile:'benign',report:build('Synthetic benign tool '+i,dyn,st,null)});
}
reports.push({id:'r'+String(++n).padStart(3,'0'),label:'benign-unique',variant:0,profile:'empty',report:build('Synthetic empty report',[],[],null)});

const dataset={schema:'maltrace/benchmark-dataset-v1',version:'synthetic-v41-1',seed,generatedBy:'tools/build-benchmark-dataset.mjs',
 description:'Labeled synthetic reports for evaluating the MalTrace comparison engine. Families, names and domains are invented; ATT\u0026CK IDs are used only as vocabulary.',
 groundTruth:'Two reports are a positive pair when they share a family label. "benign-unique" reports have no positive partner.',
 composition:{families:familyIds.length,variantsPerFamily:6,variantProfiles:'4 with static and behavioral findings, 1 static-only, 1 behavioral-only',benign:8,empty:1,total:reports.length},
 reports};
writeFileSync(new URL('../web/benchmark-dataset.js',import.meta.url),
 '// Generated by tools/build-benchmark-dataset.mjs. Synthetic data only. Do not hand-edit.\n'+
 'const benchmarkDataset='+JSON.stringify(dataset)+';\nif(typeof module!==\'undefined\')module.exports=benchmarkDataset;\n');
console.log('Wrote benchmark-dataset.js with '+reports.length+' reports.');

// V57: granularity-drift variant of the same reports. Sandboxes and report writers often name only the parent ATT&CK
// technique where another names the sub-technique (T1059 vs T1059.001). This variant rewrites 40% of the behavioral
// sub-technique findings (second fixed seed) to their parent, leaving labels and everything else unchanged. It
// exercises granularity matching; it does not make the benchmark more realistic in any other way.
const driftRand=mulberry32(5701),driftShare=0.4;
const drift={...dataset,version:'synthetic-v57-drift-1',seed:5701,derivedFrom:dataset.version,
 description:'The synthetic-v41-1 reports with 40% of behavioral ATT&CK sub-technique findings renamed to their parent technique, as different sandboxes report them. Synthetic data only.',
 reports:reports.map(r=>({...r,report:{...r.report,findings:r.report.findings.map(f=>{
   const m=/^attack-(t\d{4})\.\d{3}$/.exec(f.id);
   if(!m||driftRand()>=driftShare)return f;
   return {...f,id:'attack-'+m[1],label:f.label.replace(/\s*\(T\d{4}\.\d{3}\)$/,'')+' (reported as parent '+m[1].toUpperCase()+')'};
 })}}))};
writeFileSync(new URL('../web/benchmark-dataset-drift.js',import.meta.url),
 '// Generated by tools/build-benchmark-dataset.mjs. Synthetic data only. Do not hand-edit.\n'+
 'const benchmarkDatasetDrift='+JSON.stringify(drift)+';\nif(typeof module!==\'undefined\')module.exports=benchmarkDatasetDrift;\n');
console.log('Wrote benchmark-dataset-drift.js ('+drift.reports.reduce((n,r)=>n+r.report.findings.filter(f=>/reported as parent/.test(f.label)).length,0)+' findings renamed).');
