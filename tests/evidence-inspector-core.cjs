// V58 evidence inspector associations (eiCollect): documented links come from the finding's own source record, text
// matches are labelled as such, short or partial names never match, indicators are defanged, and nothing is invented
// when the report has no such record. Synthetic data only.
const test=require('node:test');
const assert=require('node:assert/strict');
const {eiCollect,eiMentions,eiDefang}=require('../web/evidence-inspector.js');

const session={
 processes:[{pid:4100,ppid:1,name:'demo-dropper.exe',module:'C:\\lab\\demo-dropper.exe',path:'behavior.processes[0]'},{pid:4104,ppid:4100,name:'cmd.exe',module:'',path:'behavior.processes[1]'},{pid:7,ppid:1,name:'svc',module:'',path:'behavior.processes[2]'}],
 events:[{path:'behavior.processes[0].calls[3]',api:'RegSetValueExW',pid:4100,actor:'demo-dropper.exe · PID 4100',time:'10:00:01',category:'registry',status:'Succeeded'},
  {path:'behavior.processes[1].calls[0]',api:'CreateProcessW',pid:4104,actor:'cmd.exe · PID 4104',time:'10:00:02',category:'process',status:'Succeeded'},
  {path:'behavior.processes[0].calls[9]',api:'WriteFile',pid:4100,actor:'demo-dropper.exe · PID 4100',time:'10:00:03',category:'file',status:'Failed'}],
 network:{dns:[{request:'update.example',path:'network.dns[0]'}],http:[],connections:[{protocol:'TCP',dst:'192.0.2.7',dport:'443',time:'10:00:04',path:'network.tcp[0]'}]},
 files:[{op:'Written',value:'C:\\Users\\lab\\AppData\\Roaming\\run.dat',path:'behavior.summary.write_files[0]'}],
 registry:[{op:'Written',value:'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\demo',path:'behavior.summary.write_keys[0]'}],
 frames:[{number:1,timestamp:'10:00:01,200',pid:4100,event:'behavior.processes[0].calls[3]',provenance:'synthetic'},{number:2,timestamp:'10:00:05',pid:4104,event:'behavior.processes[1].calls[0]'}]
};
const report={name:'Synthetic',telemetry:{records:[{kind:'dns',target:'update.example',port:'53',actor:'demo-dropper.exe',time:''}],timeline:[],processes:[]}};

test('documented links come only from the finding\'s own source record',()=>{
 const f={id:'attack-t1547.001',source:'dynamic',label:'Registry Run Keys',evidence:'Run key written for persistence',references:['behavior.processes[0].calls[3]','behavior.summary.write_keys[0]','https://attack.mitre.org/techniques/T1547/001/']};
 const ev=eiCollect(report,f,session);
 assert.deepEqual(ev.refs,['behavior.processes[0].calls[3]','behavior.summary.write_keys[0]']);
 assert.deepEqual(ev.urls,['https://attack.mitre.org/techniques/T1547/001/']);
 assert.deepEqual(ev.api.map(a=>[a.api,a.link]),[['RegSetValueExW','documented']]);
 assert.deepEqual(ev.processes.map(p=>[p.name,p.link]),[['demo-dropper.exe','documented']],'the process that made a documented call');
 assert.deepEqual(ev.registry.map(r=>r.link),['documented']);
 assert.deepEqual(ev.files,[],'no file record is named or referenced');
 assert.deepEqual(ev.screenshots.map(s=>s.number),[1],'only the frame documented at the linked event');
 assert.deepEqual(ev.network,[]);
});

test('text matches are labelled, bounded by word edges and ignore short names',()=>{
 const f={id:'cap-x',source:'static',label:'Contacts update.example',evidence:'cmd.exe launched; WriteFile observed; svc mentioned; writefilex is not an API',references:[]};
 const ev=eiCollect(report,f,session);
 assert.ok(ev.api.every(a=>a.link==='text match'));
 assert.deepEqual(ev.api.map(a=>a.api),['WriteFile']);
 assert.deepEqual(ev.processes.map(p=>p.name).sort(),['cmd.exe'],'"svc" is too short to match');
 assert.deepEqual([...new Set(ev.network.map(n=>n.target))],['update.example']);
 assert.ok(ev.network.every(n=>n.link==='text match'));
 assert.equal(eiMentions('xwritefile','writefile'),false);
 assert.equal(eiMentions('the writefile call','writefile'),true);
 assert.equal(eiMentions('abc','abc'),false);
});

test('without a session or matching records nothing is invented',()=>{
 const f={id:'attack-t1486',source:'dynamic',label:'Data Encrypted for Impact',evidence:'Encrypted files',references:['behavior.processes[5].calls[1]']};
 const ev=eiCollect({name:'Bare',findings:[f]},f,null);
 for(const k of ['api','processes','network','files','registry','screenshots'])assert.deepEqual(ev[k],[],k);
 assert.equal(ev.sessionAvailable,false);
});

test('indicators are defanged and lists are bounded',()=>{
 assert.equal(eiDefang('http://update.example/a.b'),'hxxp://update[.]example/a[.]b');
 assert.equal(eiDefang('https://x.example'),'hxxps://x[.]example');
 const many={...session,events:Array.from({length:60},(_,i)=>({path:'behavior.processes[0].calls['+i+']',api:'NtWriteFileEx',pid:4100,actor:'a'}))};
 const ev=eiCollect(report,{id:'x',source:'dynamic',label:'x',evidence:'NtWriteFileEx',references:[]},many);
 assert.equal(ev.api.length,20);
});
