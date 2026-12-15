'use strict';
// tools/sandbox-to-maltrace.mjs: Hybrid Analysis overview Markdown and ANY.RUN HTML report → maltrace/v1.
// Fixtures in fixtures/sandbox/ come from real reports of the benign TESTCASE program tc-behavior-x64.exe (see README there).
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('fs'),path=require('path');
const dir=path.join(__dirname,'..','fixtures','sandbox'),read=f=>fs.readFileSync(path.join(dir,f),'utf8');
const sha='cc6b0031976a6a2a7f48128dc792d82faa5bd8177c888de31c35c1b772c27d82';
let tool;
test.before(async()=>{tool=await import('../tools/sandbox-to-maltrace.mjs')});
// The same limits parseReports() enforces in web/index.html; a report that breaks one is rejected whole.
function assertImportable(r){
  assert.equal(r.schema,'maltrace/v1');assert.ok(r.name.trim()&&r.name.length<=100,r.name);
  assert.match(r.runId,/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/,'a run of its own, not merged with reports of the same hash');
  const seen=new Set();
  for(const f of r.findings){
    assert.match(f.id,/^[a-z0-9][a-z0-9._-]{0,79}$/);assert.ok(f.label.trim()&&f.label.length<=160,f.id);
    assert.ok(['static','dynamic'].includes(f.source));assert.ok(f.evidence.trim()&&f.evidence.length<=800,f.id);
    assert.ok(['observed','inferred'].includes(f.evidenceState));assert.ok(f.references.length<=8&&f.references.every(x=>x.length<=300));
    const k=f.id+'|'+f.source;assert.ok(!seen.has(k),'duplicate '+k);seen.add(k);
  }
}
const byKey=r=>Object.fromEntries(r.findings.map(f=>[f.id+'|'+f.source,f]));

test('Hybrid Analysis: every MITRE-tagged indicator becomes a finding, split by its source',()=>{
  const {report:r,summary}=tool.convertHybridAnalysisMarkdown(read('hybrid-analysis-tc-behavior.excerpt.md'),{fileName:'overview.md'});
  assertImportable(r);
  assert.equal(r.name,'tc-behavior-x64.exe · Hybrid Analysis (verdict: Malicious 71/100)');
  assert.equal(r.sha256,sha);assert.equal(r.analysis.completedAt,'2026-12-15T17:37:33Z');
  assert.deepEqual(summary,{indicators:8,withoutTechnique:1,verdict:'Malicious',score:'71/100'});
  const f=byKey(r);
  assert.deepEqual(Object.keys(f).sort(),['attack-t1012|dynamic','attack-t1027.013|static','attack-t1059.003|dynamic','attack-t1059.003|static',
    'attack-t1070.004|dynamic','attack-t1071.004|dynamic','attack-t1547.001|dynamic']);
  assert.equal(f['attack-t1547.001|dynamic'].label,'Registry Run Keys / Startup Folder');
  assert.equal(f['attack-t1547.001|dynamic'].evidenceState,'observed');
  assert.match(f['attack-t1547.001|dynamic'].evidence,/^Hybrid Analysis Suspicious: Modifies auto-execute functionality .*\(source: Registry Access\)$/);
  // A string found in the file is a static, inferred indicator; the monitored process is dynamic and observed.
  assert.equal(f['attack-t1059.003|static'].evidenceState,'inferred');assert.match(f['attack-t1059.003|static'].evidence,/source: sample\.bin/);
  assert.equal(f['attack-t1059.003|dynamic'].evidenceState,'observed');
  assert.equal(f['attack-t1027.013|static'].evidenceState,'inferred');
  assert.match(f['attack-t1071.004|dynamic'].references[0],/^overview\.md › Behavioral Indicators › Informative › General › Queries DNS server$/);
});

test('ANY.RUN: behavior activities become anyrun findings; techniques only from the transcribed matrix',()=>{
  const html=read('anyrun-tc-behavior.report.trimmed.html');
  const {report:r,summary}=tool.convertAnyRunHtml(html,{fileName:'report.html'});
  assertImportable(r);
  assert.equal(r.name,'tc-behavior-x64.exe · ANY.RUN (verdict: Suspicious activity)');
  assert.equal(r.sha256,sha);assert.equal(r.analysis.completedAt,'2026-12-15 17:21:25');
  assert.equal(summary.activities,9);assert.equal(summary.techniques,0);
  assert.equal(r.findings.filter(f=>f.id.startsWith('attack-')).length,0,'no technique is invented from the HTML');
  const f=byKey(r);
  assert.match(f['anyrun-changes-the-autorun-value-in-the-registry|dynamic'].evidence,/^ANY\.RUN behavior activity \(MALICIOUS\): Changes the autorun value in the registry · tc-behavior-x64\.exe \(PID: 5736\)$/);
  assert.match(f['anyrun-starts-cmd-exe-for-commands-execution|dynamic'].evidence,/\(SUSPICIOUS\).*cmd\.exe \(PID: 4560\)/);
  assert.ok(f['anyrun-reads-product-name|dynamic']);assert.ok(f['anyrun-manual-execution-by-a-user|dynamic']);
  const withMatrix=tool.convertAnyRunHtml(html,{attackText:read('anyrun-tc-behavior.attack-matrix.txt'),attackFile:'matrix.txt'}).report;
  assertImportable(withMatrix);
  assert.deepEqual(withMatrix.findings.filter(x=>x.id.startsWith('attack-')).map(x=>x.id),
    ['attack-t1059.003','attack-t1204.002','attack-t1547.001','attack-t1012','attack-t1082']);
  assert.match(withMatrix.findings.find(x=>x.id==='attack-t1012').evidence,/transcribed from the report UI \(matrix\.txt\)/);
});

test('the matrix transcription accepts only ATT&CK technique IDs',()=>{
  assert.deepEqual(tool.parseAttackList('# note\nt1012 Query Registry\n\nT1012 again\nT1547.001'),['T1012','T1547.001']);
  assert.throws(()=>tool.parseAttackList('Query Registry'),/Not an ATT&CK technique ID/);
  assert.throws(()=>tool.parseAttackList('T12'),/Not an ATT&CK technique ID/);
});

test('reports without the expected sections convert to an empty, still importable report',()=>{
  const ha=tool.convertHybridAnalysisMarkdown('# nothing here\n').report;assertImportable(ha);assert.equal(ha.findings.length,0);assert.equal(ha.sha256,undefined);
  const ar=tool.convertAnyRunHtml('<html><body><p>Unrelated</p></body></html>').report;assertImportable(ar);assert.equal(ar.findings.length,0);
});

test('detect() names the converter a dropped file needs, and nothing else',()=>{
  assert.equal(tool.detect(read('hybrid-analysis-tc-behavior.excerpt.md')),'hybrid-analysis');
  assert.equal(tool.detect(read('anyrun-tc-behavior.report.trimmed.html')),'anyrun');
  assert.equal(tool.detect(read('anyrun-tc-behavior.attack-matrix.txt')),'attack-list');
  for(const other of ['# Notes\nHybrid Analysis is a sandbox.','<html><body>ANY.RUN</body></html>','plain text','{"schema":"maltrace/v1"}',''])
    assert.equal(tool.detect(other),null,other);
});

test('HTML text extraction skips scripts and styles and stays linear on unclosed tags',()=>{
  assert.deepEqual(tool.htmlText('<p>A &amp; B</p><script>var x="<p>no</p>"</script><style>p{}</style><b>C&#x41;</b>'),['A & B','CA']);
  assert.deepEqual(tool.htmlText('<p>kept</p><script>never closed <p>dropped'),['kept']);
  const hostile='<script'.repeat(200000);const t0=Date.now();tool.htmlText(hostile);tool.htmlText('<'.repeat(400000));
  assert.ok(Date.now()-t0<2000,'hostile input took '+(Date.now()-t0)+' ms');
});

test('the full ANY.RUN download converts exactly like the trimmed fixture',{skip:!fs.existsSync(path.join(__dirname,'..','TESTCASE(TEMPORARY)','anyrun report','b2567881-e07e-4d58-84bc-bf26c7e65bb2.report.html'))&&'original report not present'},()=>{
  const full=fs.readFileSync(path.join(__dirname,'..','TESTCASE(TEMPORARY)','anyrun report','b2567881-e07e-4d58-84bc-bf26c7e65bb2.report.html'),'utf8');
  assert.deepEqual(tool.convertAnyRunHtml(full).report,tool.convertAnyRunHtml(read('anyrun-tc-behavior.report.trimmed.html')).report);
});

test('telemetry: processes and DNS requests from both formats, parents only from the report',()=>{
  const ha=tool.convertHybridAnalysisMarkdown(read('hybrid-analysis-tc-behavior.excerpt.md')).report;
  assert.deepEqual(ha.telemetry.processes,[{pid:4292,ppid:null,name:'tc-behavior-x64.exe',path:''},{pid:4476,ppid:null,name:'cmd.exe',path:''}]);
  assert.equal(ha.telemetry.networkAvailable,true);
  assert.deepEqual(ha.telemetry.records.map(r=>[r.kind,r.protocol,r.target]),[['dns','DNS','maltrace-test.invalid']]);
  assert.match(ha.telemetry.records[0].path,/DNS Resolutions/);
  const ar=tool.convertAnyRunHtml(read('anyrun-tc-behavior.report.trimmed.html')).report;
  const procs=Object.fromEntries(ar.telemetry.processes.map(p=>[p.pid,p]));
  assert.deepEqual(Object.keys(procs).map(Number).sort((a,b)=>a-b),[1088,4560,4664,5736,6320]);
  assert.deepEqual(procs[4560],{pid:4560,ppid:5736,name:'cmd.exe',path:'C:\\Windows\\System32\\cmd.exe'});
  assert.equal(procs[6320].ppid,5736,'conhost.exe: parent named tc-behavior-x64.exe, one process with that name');
  assert.equal(procs[5736].ppid,null,'parent explorer.exe is not among the listed processes');
  assert.equal(procs[1088].ppid,null);
  const dns=ar.telemetry.records.filter(r=>r.kind==='dns').map(r=>r.target);
  assert.ok(dns.includes('maltrace-test.invalid'));assert.ok(dns.includes('google.com'));assert.equal(new Set(dns).size,dns.length);
  for(const r of [...ha.telemetry.records,...ar.telemetry.records])for(const k of ['protocol','target','port','path','actor','time','value'])assert.equal(typeof r[k],'string',k);
  // A report without those sections has no telemetry at all, not an empty claim of none.
  assert.equal(tool.convertHybridAnalysisMarkdown('# nothing\n').report.telemetry,undefined);
});
