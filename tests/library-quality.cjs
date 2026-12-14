// V59 source-quality validation of the bundled reference library: the shipped data passes, web/library-quality.js is
// current, and each check catches the defect it is meant to catch (invalid technique IDs, broken references, duplicate
// profiles, unsupported claims, missing provenance, inconsistent metadata).
const test=require('node:test');
const assert=require('node:assert/strict');
const {readFileSync}=require('node:fs');
const {resolve}=require('node:path');
const {pathToFileURL}=require('node:url');

const load=()=>import(pathToFileURL(resolve(__dirname,'../tools/validate-library.mjs')).href);
const clone=x=>JSON.parse(JSON.stringify(x));

test('bundled library passes every check and the quality file is current',async()=>{
 const v=await load();const data=v.loadLibrary();const r=v.validateLibrary(data);
 assert.equal(r.totals.profiles,120);
 assert.deepEqual(r.errors,[]);assert.deepEqual(r.duplicates,[]);
 const q=require('../web/library-quality.js');
 assert.equal(q.validatorVersion,v.validatorVersion);assert.match(q.checkedAt,/^\d{4}-\d{2}-\d{2}$/);
 // Line endings depend on the git checkout (CRLF on Windows), so compare content only.
 const lf=t=>t.replace(/\r\n/g,'\n');
 assert.equal(lf(readFileSync(resolve(__dirname,'../web/library-quality.js'),'utf8')),v.qualityFile(r,q.checkedAt),'run node tools/validate-library.mjs');
 for(const [uid,p] of Object.entries(q.profiles)){assert.equal(p.passed,p.checks,uid);assert.ok(p.checks>=20,uid+' ran '+p.checks+' checks')}
});

test('each check catches its defect',async()=>{
 const v=await load();const base=v.loadLibrary();
 const run=mutate=>{const d={...base,reports:clone(base.reports),publicProfiles:clone(base.publicProfiles),profileLibrary:clone(base.profileLibrary)};mutate(d);return v.validateLibrary(d).errors.join('\n')};
 const uid='S0366';// WannaCry, curated
 assert.match(run(d=>{d.reports[uid].techniques[0].id='T99'}),/S0366: invalid technique ID/);
 assert.match(run(d=>{d.reports[uid].techniques[0].id='T1999'}),/missing from the bundled Enterprise catalog/);
 assert.match(run(d=>{d.reports[uid].techniques.push(clone(d.reports[uid].techniques[0]))}),/duplicate technique mapping/);
 assert.match(run(d=>{d.reports[uid].references[0][1]='http://insecure.example/x'}),/reference without a title or an https URL/);
 assert.match(run(d=>{d.reports[uid].references[0][2]='2017-13-45'}),/invalid reference publication date/);
 assert.match(run(d=>{d.reports[uid].techniques[0].sources=[99]}),/cites a reference that does not exist/);
 assert.match(run(d=>{d.reports[uid].techniques[0].sources=['https://not-in-list.example/']}),/cites a reference that does not exist/);
 assert.match(run(d=>{d.reports[uid].discovery='WannaCry was first seen in 2009.'}),/discovery sentence is not in the ATT&CK description/);
 assert.match(run(d=>{d.reports[uid].cves=['CVE-2099-0001']}),/CVE not named in the ATT&CK text/);
 assert.match(run(d=>{d.reports[uid].coverage='limited'}),/coverage label disagrees/);
 assert.match(run(d=>{d.reports[uid].categorySource='unclassified'}),/category and category source disagree/);
 assert.match(run(d=>{d.reports[uid].created='2030-01-01'}),/invalid created\/modified dates/);
 assert.match(run(d=>{d.reports[uid].platforms=['Amiga']}),/missing or unknown platform/);
 // A non-editorial profile may only carry a summary taken from its ATT&CK description.
 const derived=Object.keys(base.reports).find(k=>base.reports[k].categorySource==='attack-description');
 assert.match(run(d=>{d.reports[derived].summary='An invented claim about this malware.'}),/summary is not taken from the ATT&CK description/);
 // Duplicate profiles: a second entry with the same name, or an alias equal to another profile's name.
 assert.match(run(d=>{const p=d.publicProfiles.find(x=>x[0]===uid);d.publicProfiles.push(['S9998',p[1],p[2]]);d.reports.S9998=clone(d.reports[uid]);d.profileLibrary.S9998=d.profileLibrary[uid]}),/Duplicate profile S0366 \/ S9998 \(name/);
 const other=base.publicProfiles.find(x=>x[0]!==uid)[1];
 assert.match(run(d=>{d.reports[uid].aliases=[other]}),/Duplicate profile .*\(alias/);
 assert.match(run(d=>{delete d.profileLibrary[uid]}),/no ATT&CK background text/);
});

test('warnings record missing provenance without inventing it',async()=>{
 const v=await load();const r=v.validateLibrary(v.loadLibrary());
 assert.ok(r.warnings.some(w=>/references have no publication date in ATT&CK/.test(w)));
 assert.ok(r.warnings.every(w=>/^S\d{4}: /.test(w)));
});
