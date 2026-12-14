// V59 source-quality validator for the bundled malware reference library (generated ATT&CK data).
//   node tools/validate-library.mjs            # check and rewrite web/library-quality.js (exit 1 on errors)
//   node tools/validate-library.mjs --check    # check only; exit 1 on errors or when web/library-quality.js is stale
// Checks only what the bundled sources can prove: identifiers, references, dates, duplicates, and that every
// derived claim (summary, discovery sentence, CVE, per-technique usage) is present in the ATT&CK text it came from.
// It never adds data. The output records which checks each profile passed and the date of this automated review.
import {readFileSync,writeFileSync} from 'node:fs';
import vm from 'node:vm';

export const validatorVersion='1.0.0';
const root=new URL('../',import.meta.url);
export function loadLibrary(){
 const ctx={};vm.createContext(ctx);
 for(const f of ['web/attack-catalog.js','web/attack-reports.js','web/attack-library.js'])vm.runInContext(readFileSync(new URL(f,root),'utf8'),ctx,{filename:f});
 return vm.runInContext('({catalogVersion:attackCatalogVersion,techniqueCatalog:attackTechniqueCatalog,publicProfiles:attackPublicProfiles,sources:attackReportSources,tacticOrder:attackTacticOrder,reports:attackProfileReports,profileLibrary:attackProfileLibrary,techniqueLibrary:attackTechniqueLibrary})',ctx);
}

const DATE=/^\d{4}-\d{2}-\d{2}$/,validDate=d=>DATE.test(d)&&!Number.isNaN(Date.parse(d+'T00:00:00Z'))&&new Date(d+'T00:00:00Z').toISOString().slice(0,10)===d;
// ATT&CK citations may give only a year or a month ("2016", "2019-10").
const validCitationDate=d=>/^\d{4}$/.test(d)&&+d>=1980&&+d<=2100||/^\d{4}-(0[1-9]|1[0-2])$/.test(d)||validDate(d);
const PLATFORMS=new Set(['Windows','Linux','macOS','Android','iOS','Network Devices','ESXi','Containers','IaaS','SaaS','Office Suite','Identity Provider','PRE','Field Controller/RTU/PLC/IED','Human-Machine Interface','Engineering Workstation','Control Server','Data Historian','Safety Instrumented System/Protection Relay','Input/Output Server','None']);
const CATEGORY_SOURCES=new Set(['editorial','attack-description','unclassified']);
const norm=s=>String(s||'').normalize('NFKC').toLowerCase().replace(/[^a-z0-9]+/g,'');

// data: the object from loadLibrary(). Returns {errors,warnings,profiles:{uid:{checks,passed,failed:[...],warnings:[...]}},duplicates}.
export function validateLibrary(data){
 const errors=[],warnings=[],profiles={},duplicates=[];
 const reports=data.reports,lib=data.profileLibrary,tl=data.techniqueLibrary;
 const pub=new Map(data.publicProfiles.map(p=>[p[0],p]));
 // Duplicate profiles: same normalized name, or an alias that is another profile's name or alias.
 const names=new Map();
 for(const [uid,p] of pub){const n=norm(p[1]);if(names.has(n))duplicates.push({kind:'name',uids:[names.get(n),uid],value:p[1]});else names.set(n,uid)}
 for(const [uid,r] of Object.entries(reports))for(const a of r.aliases||[]){const n=norm(a);const other=names.get(n);if(other&&other!==uid)duplicates.push({kind:'alias',uids:[uid,other],value:a})}
 for(const d of duplicates)errors.push('Duplicate profile '+d.uids.join(' / ')+' ('+d.kind+' "'+d.value+'")');
 for(const uid of new Set([...Object.keys(reports),...pub.keys()])){
   const out={checks:0,passed:0,failed:[],warnings:[]};profiles[uid]=out;
   const check=(ok,msg)=>{out.checks++;if(ok)out.passed++;else{out.failed.push(msg);errors.push(uid+': '+msg)}};
   const warn=msg=>{out.warnings.push(msg);warnings.push(uid+': '+msg)};
   const r=reports[uid],p=pub.get(uid),L=lib[uid];
   check(/^S\d{4}$/.test(uid),'invalid ATT&CK software ID');
   check(!!r&&!!p,'profile is missing from '+(r?'the public profile list':'the report data'));
   if(!r||!p)continue;
   check(typeof p[1]==='string'&&p[1].trim().length>0,'empty name');
   check(!!L&&typeof L.background==='string'&&L.background.length>0,'no ATT&CK background text in the on-demand library');
   // Metadata.
   check(validDate(r.created)&&validDate(r.modified)&&r.created<=r.modified,'invalid created/modified dates');
   check(CATEGORY_SOURCES.has(r.categorySource),'unknown category source');
   check((r.category==='Unclassified')===(r.categorySource==='unclassified'),'category and category source disagree');
   check(Array.isArray(r.platforms)&&r.platforms.length>0&&r.platforms.every(x=>PLATFORMS.has(x)),'missing or unknown platform');
   check((r.aliases||[]).every(a=>typeof a==='string'&&a.trim()&&a.trim().toLowerCase()!==p[1].trim().toLowerCase()),'alias repeats the name or is empty');
   // Techniques.
   const ids=r.techniques.map(t=>t.id);
   check(ids.length>0&&ids.every(id=>/^T\d{4}(\.\d{3})?$/.test(id)),'invalid technique ID');
   check(new Set(ids).size===ids.length,'duplicate technique mapping');
   check(r.techniques.every(t=>t.domain==='ICS'||Object.hasOwn(data.techniqueCatalog,t.id.toLowerCase())),'technique missing from the bundled Enterprise catalog');
   check(r.techniques.every(t=>Object.hasOwn(tl,t.id)),'technique missing from the on-demand technique library');
   check(r.techniques.every(t=>Array.isArray(t.tactics)&&t.tactics.length>0),'technique without a tactic');
   const enterprise=r.techniques.filter(t=>t.domain==='Enterprise').map(t=>t.id.toLowerCase()).sort();
   check(JSON.stringify(enterprise)===JSON.stringify([...p[2]].sort()),'public profile and report data list different Enterprise techniques');
   check((r.coverage==='limited')===(enterprise.length<10),'coverage label disagrees with the number of Enterprise mappings');
   // A technique cites references by position (curated profiles) or by URL (the others); either must resolve.
   const refUrls=new Set(r.references.map(x=>x[1]));
   check(r.techniques.every(t=>(t.sources||[]).every(i=>Number.isInteger(i)?i>=0&&i<=r.references.length:typeof i==='string'&&(refUrls.has(i)||/^https:\/\/attack\.mitre\.org\//.test(i)))),'technique cites a reference that does not exist');
   // References and provenance.
   const urls=r.references.map(x=>x[1]);
   check(r.references.every(x=>typeof x[0]==='string'&&x[0].trim()&&/^https:\/\/[^\s]+$/.test(x[1])),'reference without a title or an https URL');
   check(new Set(urls).size===urls.length,'duplicate reference URL');
   check(r.references.every(x=>!x[2]||validCitationDate(x[2])),'invalid reference publication date');
   const undated=r.references.filter(x=>!x[2]).length;
   if(undated)warn(undated+' of '+r.references.length+' references have no publication date in ATT&CK');
   if(!r.references.length)warn('no external references');
   // Supported claims: derived text must appear in the source text it was derived from.
   const bg=L?.background||'',libText=JSON.stringify(L||{});
   if(r.categorySource!=='editorial')check(!r.summary||bg.includes(r.summary),'summary is not taken from the ATT&CK description');
   else check(typeof r.summary==='string'&&r.summary.length>0,'curated profile without a summary');
   check(!r.discovery||bg.includes(r.discovery),'discovery sentence is not in the ATT&CK description');
   check((r.cves||[]).every(c=>/^CVE-\d{4}-\d{4,}$/.test(c)&&libText.includes(c)),'CVE not named in the ATT&CK text');
   check(Object.keys(L?.uses||{}).every(id=>ids.includes(id)),'usage text for a technique the profile does not map');
   check((r.campaigns||[]).every(c=>(!c.first||validDate(c.first))&&(!c.last||validDate(c.last))),'invalid campaign date');
   check((r.groups||[]).every(g=>/^G\d{4}$/.test(g.id)&&g.name),'invalid group reference');
   if(r.categorySource==='unclassified')warn('no malware category stated in the bundled sources');
 }
 return {validatorVersion,attackVersion:data.sources?.Enterprise?.version,attackReleased:data.sources?.Enterprise?.released,
   totals:{profiles:Object.keys(profiles).length,errors:errors.length,warnings:warnings.length,duplicates:duplicates.length},errors,warnings,profiles,duplicates};
}

export function qualityFile(result,checkedAt){
 const slim={validatorVersion:result.validatorVersion,checkedAt,attackVersion:result.attackVersion,attackReleased:result.attackReleased,totals:result.totals,
   profiles:Object.fromEntries(Object.entries(result.profiles).map(([k,v])=>[k,{checks:v.checks,passed:v.passed,failed:v.failed,warnings:v.warnings}])),duplicates:result.duplicates};
 return '// Generated by tools/validate-library.mjs. Automated source-quality checks of the bundled library. Do not hand-edit.\n'+
   'const libraryQuality='+JSON.stringify(slim)+';\nif(typeof module!==\'undefined\')module.exports=libraryQuality;\n';
}

if(import.meta.url===new URL(process.argv[1],'file://').href||process.argv[1]?.endsWith('validate-library.mjs')){
 const result=validateLibrary(loadLibrary());
 const target=new URL('web/library-quality.js',root);
 const now=new Date(),today=new Date(now.getTime()-now.getTimezoneOffset()*60000).toISOString().slice(0,10);
 console.log('Library quality: '+result.totals.profiles+' profiles · '+result.totals.errors+' errors · '+result.totals.warnings+' warnings · '+result.totals.duplicates+' duplicates (validator '+validatorVersion+', ATT&CK '+result.attackVersion+')');
 for(const e of result.errors.slice(0,40))console.log('  error   '+e);
 if(process.argv.includes('--check')){
   let stale=false;
   try{const current=readFileSync(target,'utf8').replace(/\r\n/g,'\n');const m=/"checkedAt":"(\d{4}-\d{2}-\d{2})"/.exec(current);stale=!m||current!==qualityFile(result,m[1])}catch{stale=true}
   if(stale)console.log('  web/library-quality.js is missing or out of date: run node tools/validate-library.mjs');
   process.exitCode=result.errors.length||stale?1:0;
 }else{
   writeFileSync(target,qualityFile(result,today));
   console.log('Wrote web/library-quality.js (checked '+today+').');
   process.exitCode=result.errors.length?1:0;
 }
}
