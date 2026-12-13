'use strict';
// These views explain the existing scorer. Never feed analyst ratings back into it.
const cvssVersions=['3.1','4.0'];
let selectedCvss='4.0';
try{const pref=localStorage.getItem('maltrace.cvss.version');if(cvssVersions.includes(pref))selectedCvss=pref}catch{}
function readVulnerabilities(raw){
 if(raw===undefined)return [];
 const fail=msg=>{throw Error('Vulnerability context: '+msg)};
 if(!Array.isArray(raw)||raw.length>50)fail('expected up to 50 CVE records.');
 const seen=new Set();
 return raw.map(item=>{
   const id=typeof item?.id==='string'?item.id.toUpperCase():'';
   if(!/^CVE-\d{4}-\d{4,19}$/.test(id)||seen.has(id))fail('each record needs a unique CVE ID.');
   seen.add(id);
   if(!cmpRecord(item.ratings)||!Object.keys(item.ratings).length)fail(id+' needs at least one rating.');
   const ratings={};
   for(const [v,r] of Object.entries(item.ratings)){
     if(!cvssVersions.includes(v)||!cmpRecord(r)||!Number.isFinite(r.score)||r.score<0||r.score>10||!Number.isInteger(r.score*10))fail(id+' needs a CVSS 3.1 or 4.0 score from 0.0 to 10.0 with at most one decimal.');
     if(typeof r.source!=='string'||!r.source.trim()||r.source.length>300)fail(id+' needs a rating source (up to 300 characters).');
     if(r.vector!==undefined&&(typeof r.vector!=='string'||r.vector.length>400||!r.vector.startsWith('CVSS:'+v+'/')||!/^CVSS:[34]\.[01](?:\/[A-Z0-9]+:[A-Za-z0-9.]+)+$/.test(r.vector)))fail(id+' has a malformed vector or a different vector version.');
     ratings[v]={score:r.score,source:r.source.trim(),...(r.vector?{vector:r.vector}:{})};
   }
   return {id,ratings};
 });
}
function mergeVulnerabilities(a=[],b=[]){
 const joined=new Map(a.map(x=>[x.id,{id:x.id,ratings:{...x.ratings}}]));
 for(const {id,ratings} of b){
   const target=joined.get(id)||{id,ratings:{}};
   for(const [v,r] of Object.entries(ratings)){
     const old=target.ratings[v];
     if(old&&(old.score!==r.score||old.source!==r.source||(old.vector&&r.vector&&old.vector!==r.vector)))throw Error('Conflicting CVSS '+v+' ratings for '+id+'. Reconcile the sources before importing.');
     target.ratings[v]={...old,...r};
   }
   joined.set(id,target);
 }
 if(joined.size>50)throw Error('A report can contain up to 50 CVE records.');
 return [...joined.values()];
}
function insightsBlock(title,cls=''){
 const s=el('section','compare-block insights '+cls);s.setAttribute('aria-label',title);s.append(cmpHeading(title));return s;
}
function cvssContext(sample,reference,isProfile=false){
 const title='Vulnerability context',panel=insightsBlock(title);
 panel.append(el('p','muted','CVSS rates a documented vulnerability. Its score does not change the malware severity or similarity. A CVE entry alone does not confirm exploitation.'));
 const label=el('label','field','CVSS version'),select=el('select');
 for(const v of cvssVersions){const o=el('option','','CVSS '+v);o.value=v;select.append(o)}
 select.value=selectedCvss;label.append(select);panel.append(label);
 const area=el('div');area.setAttribute('aria-live','polite');panel.append(area);
 function update(){
   const v=select.value,cols=el('div','compare-pair');area.replaceChildren(cols);
   for(const [r,profile] of [[sample,false],[reference,isProfile]]){
     if(!r)continue;
     const side=el('div','compare-source');side.append(el('h4','',r.name));cols.append(side);
     if(profile||!r.vulnerabilities?.length){side.append(el('p','muted',profile?'This catalog profile supplies technique mappings, not vulnerability ratings.':'No CVE rating supplied with this report.'));continue}
     for(const {id,ratings} of r.vulnerabilities){
       const rating=ratings[v],entry=el('div','evidence-entry');
       entry.append(el('strong','',id+' · '+(rating?rating.score.toFixed(1)+' / 10':'Not reported for CVSS '+v)));
       if(rating){entry.append(el('p','muted','Source: '+rating.source));if(rating.vector)entry.append(el('code','evidence-path',rating.vector))}
       side.append(entry);
     }
   }
   area.append(referenceLink('Open FIRST CVSS '+v+' calculator','https://www.first.org/cvss/calculator/'+(v==='3.1'?'3-1':'4.0')));
 }
 if(compareView==='detailed'&&sample.saved&&!sample.demo){
   const editor=el('details'),summary=el('summary','','Record a published rating');
   const form=el('form','compare-review'),status=el('p','muted');status.setAttribute('role','status');
   function field(name,limit){const l=el('label','field',name),input=el('input');input.required=true;input.maxLength=limit;l.append(input);form.append(l);return input}
   const cve=field('CVE ID',28),score=field('Published score',4),source=field('Rating source',300);
   score.type='number';score.min='0';score.max='10';score.step='0.1';cve.placeholder='CVE-YYYY-NNNN';
   const save=el('button','button','Save rating');save.type='submit';
   form.append(save,status);
   form.onsubmit=e=>{
     e.preventDefault();
     try{
       const version=select.value;
       const add=readVulnerabilities([{id:cve.value.trim(),ratings:{[version]:{score:score.valueAsNumber,source:source.value}}}]);
        sample.vulnerabilities=mergeVulnerabilities(sample.vulnerabilities,add);
        sample.pendingSave=true;
        const stored=persistLibrary();form.reset();update();
       status.textContent=(add[0].id+' · CVSS '+version)+(stored?' saved.':' recorded for this session. Export the library to keep it.');
     }catch(err){status.textContent=err.message}
   };
   editor.append(summary,el('p','muted','Enter a published score for the selected version and cite its source. This entry belongs to '+sample.name+'.'),form);panel.append(editor);
 }
 select.onchange=()=>{selectedCvss=select.value;try{localStorage.setItem('maltrace.cvss.version',selectedCvss)}catch{}update()};update();return panel;
}
function proofPreview(panel,items){
 const cap=compareView==='detailed'?5:2;
 for(const item of items.slice(0,cap)){
   const box=el('details','insight-proof');box.append(el('summary','',item.label+' · '+item.tag),el('p','muted',item.math));
   for(const [name,value] of item.proof){const line=el('p','evidence-path');line.append(el('strong','',name+': '),value);box.append(line)}
   // Code excerpts supplied by either report, side by side and labeled with their owner.
   const codes=(item.code||[]).filter(([r,f])=>f?.code);
   if(codes.length&&typeof codeExcerptView==='function'){box.open=true;const pair=el('div','code-pair');for(const [r,f] of item.code){const side=el('div','code-side');side.append(el('h5','code-owner',r.name),codeExcerptView(r,f)||el('p','muted','No code excerpt in this report for this finding.'));pair.append(side)}box.append(pair)}
   panel.append(box);
 }
 if(items.length>cap)panel.append(el('p','muted','Showing '+cap+' of '+items.length+' matches. The score includes every match.'));
}
function nextCheck(query,matched,mode,gap=false){
 const findings=query.findings.filter(f=>mode==='all'||mode===f.source);
 if(gap)return 'Review process logs around login to see whether the Startup file ran. A file write alone does not show execution.';
 if(!findings.length)return 'Check whether the source report includes the selected evidence type. Switch the filter or import the missing report for this sample.';
 if(!matched.length)return 'Compare source coverage and inspect a finding recorded on only one side before ruling out a relationship.';
 const has=id=>matched.some(f=>f.id===id);
 if(has('attack-t1486'))return 'Check file-change records for evidence that files became unreadable, and identify the process responsible. A technique tag alone does not establish impact.';
 if(matched.every(f=>f.source==='static'))return 'Check a sandbox report for the same sample hash to see whether the matched capability appeared during that run.';
 return 'Inspect the source event for a shared dynamic finding. Compare the process, action and outcome before treating the behaviors as equivalent.';
}
function addNext(panel,text){const callout=el('div','insight-next');callout.append(el('strong','','Next check'),el('p','',text));panel.append(callout)}
function localWhy(query,row,mode,method,n){
 const panel=insightsBlock('Why this match?');
 panel.append(el('p','',row.score===null?'No evidence type has findings on both sides under this filter.':method==='count'?row.common.length+' shared findings. Each matching ID and evidence type counts once.':row.common.length+' shared findings out of '+row.comparable+' distinct findings in comparable evidence types. Less common findings carry more weight.'));
 panel.append(el('p','muted','Evidence status · '+row.common.filter(x=>x.a.source==='static').length+' shared static · '+row.common.filter(x=>x.a.source==='dynamic').length+' shared dynamic · '+row.queryOnly.length+' only in '+query.name+' · '+row.refOnly.length+' only in '+row.r.name+'. One-sided means unreported on the other side.'));
 const items=row.common.map(({a,b,count,weight})=>({label:a.label,tag:kind(a),math:(method==='count'?'1 shared finding':(100*weight/row.totalWeight).toFixed(1)+' percentage points of the similarity score')+' · present in '+count+' of '+n+' reference reports.',proof:[[query.name,a.evidence],[row.r.name,b.evidence]],code:[[query,a],[row.r,b]]}));
 proofPreview(panel,items);
 const gap=row.common.some(x=>x.a.id==='startup-file'&&x.a.source==='dynamic')&&row.refOnly.some(x=>x.id==='startup-execution'&&x.source==='dynamic');
 addNext(panel,nextCheck(query,row.common.map(x=>x.a),mode,gap));return panel;
}
function profileWhy(query,row,q,mode){
 const panel=insightsBlock('Why this match?'),freq=new Map();
 for(const profile of built)for(const [id] of profile.entries)freq.set(id,(freq.get(id)||0)+1);
 const shared=row.matched.flatMap(([id])=>q.get(id));
 panel.append(el('p','',row.score===null?'No mapped report technique is available under this filter.':row.matched.length+' shared / '+row.union+' distinct ATT&CK techniques. Every shared ID contributes equally; seeing it in two evidence types still counts once.'));
 const tag=fs=>new Set(fs.map(f=>f.source)).size===2?'Static and dynamic':kind(fs[0]);
 const groups=row.matched.map(([id])=>tag(q.get(id)));
 panel.append(el('p','muted','Evidence status in sample · '+groups.filter(t=>t==='Static').length+' static only · '+groups.filter(t=>t==='Dynamic').length+' dynamic only · '+groups.filter(t=>t==='Static and dynamic').length+' in both. Reference evidence is documented in the catalog, not a sandbox run.'));
 const items=row.matched.slice().sort(([a],[b])=>freq.get(a)-freq.get(b)||a.localeCompare(b)).map(([id,usage])=>({label:id.toUpperCase()+' · '+attackTechniqueCatalog[id],tag:tag(q.get(id)),math:(100/row.union).toFixed(1)+' percentage points · documented in '+freq.get(id)+' of '+built.length+' catalog profiles. Rarer techniques are listed first for review.',proof:[...q.get(id).map(f=>[query.name+' · '+kind(f),f.evidence]),[row.p.name+' · Catalog',documentedUsage[row.p.uid]?.[id.toUpperCase()]||usage]]}));
 proofPreview(panel,items);addNext(panel,nextCheck(query,shared,mode));return panel;
}
function rankSnapshot(rows,uid){
 const row=rows.find(x=>(x.r||x.p).uid===uid);
 if(row?.score==null)return {row,rank:null,ties:0};
 // Treat numerically equivalent floating point sums as tied.
 const eps=1e-12;return {row,rank:1+rows.filter(x=>x.score!=null&&x.score>row.score+eps).length,ties:rows.filter(x=>x.score!=null&&Math.abs(x.score-row.score)<eps).length};
}
function rankingDelta(query,row,rows,mode,method,isPublic){
 const panel=insightsBlock('Ranking with dynamic evidence');
 const refs=isPublic?null:mineFor(query),uid=(row.r||row.p).uid;
 const scoreRows=m=>mode===m?rows:isPublic?rankPublicProfiles(mappedProfileEvidence(query,m)):compare(query,refs,m,method);
 const a=rankSnapshot(scoreRows('static'),uid),b=rankSnapshot(scoreRows('all'),uid);
 const format=s=>isPublic?publicScore(s):method==='count'?s+' shared':pct(s);
 const cols=el('div','compare-pair');
 for(const [title,x] of [['Static only',a],['Static + dynamic',b]]){const cell=el('div','compare-source');cell.append(el('h4','',title),el('strong','',x.rank===null?'Not ranked':'#'+x.rank+(x.ties>1?' (tie)':'')+' · '+format(x.row.score)));cols.append(cell)}
 const diff=a.rank===null||b.rank===null?'No comparable rank in one or both views.':a.rank===b.rank?'Rank unchanged.':(b.rank<a.rank?'Moved up ':'Moved down ')+Math.abs(a.rank-b.rank)+' '+(Math.abs(a.rank-b.rank)===1?'place.':'places.');
 panel.append(cols,el('p','',diff+' Compared across all '+rows.length+' references, including unselected ones.'));
 const dyn=isPublic?[...mappedProfileEvidence(query,'dynamic').keys()]:query.findings.filter(f=>f.source==='dynamic');
 let detail='There are no '+(isPublic?'mapped dynamic techniques':'dynamic findings')+' in the sample.';
 if(dyn.length&&isPublic){const old=new Set(a.row.matched.map(([id])=>id)),matches=new Set(b.row.matched.map(([id])=>id));const added=dyn.filter(id=>!old.has(id)&&matches.has(id)),both=dyn.filter(id=>old.has(id));detail=added.length+' newly shared technique ID'+(added.length===1?'':'s')+(added.length?' ('+added.slice(0,4).map(x=>x.toUpperCase()).join(', ')+')':'')+'; '+both.length+' already shared statically. Repeated IDs are counted once.'}
 if(dyn.length&&!isPublic){const added=b.row.common.filter(x=>x.a.source==='dynamic');detail=added.length+' shared dynamic finding'+(added.length===1?'':'s')+(added.length?': '+added.slice(0,3).map(x=>x.a.label).join(', '):'')+'.'}
 panel.append(el('p','muted',detail));return panel;
}
