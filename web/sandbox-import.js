'use strict';
// V61 sandbox report import: converts reports that are not JSON into maltrace/v1, in the browser (Compare import) and in
// Node (tools/sandbox-to-maltrace.mjs, tests/sandbox-convert.cjs). Nothing is fetched; the input text is only parsed.
// - Hybrid Analysis: the Markdown "first-layer view" of a sample page. Every behavioral indicator with "(MITRE: T…)"
//   becomes a finding attack-t…; the indicator's source decides static or dynamic and observed or inferred.
// - ANY.RUN: the downloadable HTML report. Behavior activities become anyrun-… findings. The HTML holds no ATT&CK IDs,
//   so techniques come only from a matrix list transcribed by the analyst (one "T1234[.001] name" per line).
// The converter never invents a technique or a timestamp zone, and sandbox verdicts stay in the report name: MalTrace
// severity levels are not sandbox verdicts. All scanning is linear in the input size.

const sbxTechnique=/^T\d{4}(?:\.\d{3})?$/;
const sbxClip=(text,n)=>text.length<=n?text:text.slice(0,n-1)+'…';
const sbxSlug=text=>text.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'').slice(0,72)||'item';
const sbxUnescapeMd=text=>text.replace(/\\([\\`*_{}\[\]()#+\-.!|>~"'%:/<=])/g,'$1');
const sbxNoName=()=>null;

// Merges findings with the same ID and evidence type; evidence is joined up to the 800-character limit.
function sbxCollect(){
  const map=new Map();
  return {
    add(f){
      const key=f.id+'|'+f.source,old=map.get(key);
      if(!old){map.set(key,{...f,references:f.references.slice(0,8)});return}
      if(!old.evidence.includes(f.evidence))old.evidence=sbxClip(old.evidence+' | '+f.evidence,800);
      if(old.evidenceState!=='observed'&&f.evidenceState==='observed')old.evidenceState='observed';
      for(const r of f.references)if(old.references.length<8&&!old.references.includes(r))old.references.push(r);
    },
    list:()=>[...map.values()]
  };
}
// Each sandbox analysis is its own run of the file: a runId keeps it a separate library entry instead of being merged
// with other reports of the same SHA-256. MalTrace assigns a fresh runId on import; this one is only deterministic.
function sbxRunId(...parts){
  let h=[0x811c9dc5,0x01000193,0x9e3779b9,0x85ebca6b];
  for(const ch of parts.join('|'))for(let k=0;k<4;k++)h[k]=Math.imul(h[k]^ch.charCodeAt(0),0x01000193+k*2)>>>0;
  const x=h.map(v=>v.toString(16).padStart(8,'0')).join('');
  return x.slice(0,8)+'-'+x.slice(8,12)+'-'+x.slice(12,16)+'-'+x.slice(16,20)+'-'+x.slice(20,32);
}
function sbxReport({name,sha256,findings,tool,completedAt}){
  const r={schema:'maltrace/v1',name:sbxClip(name,100),runId:sbxRunId(tool.name,name,sha256||'',completedAt||''),findings,
    analysis:{tools:[tool],...(completedAt?{completedAt}:{})}};
  if(sha256)r.sha256=sha256;
  return r;
}
const sbxTechniqueFinding=(id,attackName,source,evidence,evidenceState,reference)=>({id:'attack-'+id.toLowerCase(),
  label:sbxClip(attackName(id)||'ATT&CK '+id,160),source,evidence:sbxClip(evidence,800),evidenceState,references:[sbxClip(reference,300)]});

// ---- Hybrid Analysis --------------------------------------------------------------------------------------------
const sbxHaStatic=/^(Static Analysis|Static Parser)$|\.(bin|exe|dll)$/i;
const sbxHaObserved=/^(API Call|Registry Access|Network Traffic|Monitored Target|Created Mutant|Loaded Module|Binary File)$/i;
function sbxConvertHybridAnalysis(markdown,{fileName='overview.md',attackName=sbxNoName}={}){
  const lines=String(markdown).replace(/\r\n?/g,'\n').split('\n');
  const field=label=>{const l=lines.find(x=>x.startsWith('- **'+label+':**'));return l?sbxUnescapeMd(l.slice(label.length+7).trim()):null};
  const verdictLine=lines.find(l=>l.startsWith('> Threat Score:'));
  const verdict=verdictLine?.match(/Verdict:\s*([^|]+)/)?.[1].trim()||null;
  const score=verdictLine?.match(/Threat Score:\s*(\d+\/100)/)?.[1]||null;
  const sha256=lines.find(l=>/^\|\s*SHA-256\s*\|/.test(l))?.match(/[a-f0-9]{64}/i)?.[0].toLowerCase()||null;
  const analyzed=field('Last Analyzed')?.match(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC$/);
  const out=sbxCollect();let severity=null,inBehavior=false,current=null,skipped=0,indicators=0;
  const flush=()=>{
    if(!current)return;
    indicators++;
    const text=sbxUnescapeMd(current.lines.join(' ').replace(/\s+/g,' ').trim());
    const ids=[...text.matchAll(/\(MITRE: (T\d{4}(?:\.\d{3})?)\)/g)].map(m=>m[1]).filter(id=>sbxTechnique.test(id));
    if(!ids.length){skipped++;current=null;return}
    const title=text.replace(/\s*\(MITRE: T[\d.]+\)\s*$/,'').match(/^\*\*(.+?)\*\* (.+?)(?: — |$)/);
    const category=title?title[1]:'',name=title?title[2]:sbxClip(text,120),source=current.source||'unknown source';
    const type=sbxHaStatic.test(source)?'static':'dynamic';
    for(const id of ids)out.add(sbxTechniqueFinding(id,attackName,type,
      'Hybrid Analysis '+(severity||'indicator')+': '+name+' (source: '+source+')',
      type==='dynamic'&&sbxHaObserved.test(source)?'observed':'inferred',
      fileName+' › Behavioral Indicators › '+(severity||'')+' › '+category+' › '+name));
    current=null;
  };
  for(const raw of lines){
    if(raw.startsWith('## ')){flush();inBehavior=raw.trim()==='## Behavioral Indicators';continue}
    if(!inBehavior)continue;
    const head=raw.match(/^### (\w+) \(\d+\)/);
    if(head){flush();severity=head[1];continue}
    if(raw.startsWith('- **')){flush();current={lines:[raw.slice(2)],source:null};continue}
    const src=raw.match(/^\s+- \*\*Source:\*\* (.+)$/);
    if(src&&current){current.source=sbxUnescapeMd(src[1].trim());continue}
    if(/^\s+- \*\*Relevance:\*\*/.test(raw))continue;
    if(current&&raw.trim())current.lines.push(raw.trim());
  }
  flush();
  const label=verdict?' (verdict: '+verdict+(score?' '+score:'')+')':'';
  return {report:sbxReport({name:(field('File Name')||'sample')+' · Hybrid Analysis'+label,sha256,findings:out.list(),
      tool:{name:'Hybrid Analysis',version:'overview export'},completedAt:analyzed?analyzed[1]+'T'+analyzed[2]+'Z':null}),
    summary:{indicators,withoutTechnique:skipped,verdict,score}};
}

// ---- ANY.RUN ------------------------------------------------------------------------------------------------------
const sbxEntities={amp:'&',lt:'<',gt:'>',quot:'"',apos:"'",nbsp:' '};
function sbxDecode(text){
  return text.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{2,6});/gi,(m,e)=>{
    if(e[0]!=='#')return sbxEntities[e.toLowerCase()]??m;
    const n=e[1]==='x'||e[1]==='X'?parseInt(e.slice(2),16):+e.slice(1);
    return n>0&&n<=0x10ffff?String.fromCodePoint(n):m;
  });
}
// Visible text lines of an HTML document. A linear scan: script and style bodies are skipped, every tag ends a line.
function sbxHtmlText(html){
  const s=String(html),low=s.toLowerCase(),out=[];let i=0,text='';
  const push=()=>{for(const l of sbxDecode(text).split('\n')){const t=l.trim();if(t)out.push(t)}text=''};
  while(i<s.length){
    const lt=s.indexOf('<',i);
    if(lt<0){text+=s.slice(i);break}
    text+=s.slice(i,lt);push();
    const gt=s.indexOf('>',lt);
    if(gt<0)break;
    const tag=low.slice(lt+1,Math.min(gt,lt+8));
    if(/^(script|style)\b/.test(tag)){
      const name=tag.startsWith('script')?'script':'style',close=low.indexOf('</'+name,gt);
      if(close<0)break;
      i=low.indexOf('>',close);if(i<0)break;i++;continue;
    }
    i=gt+1;
  }
  push();return out;
}
function sbxParseAttackList(text){
  const ids=[];
  for(const line of String(text).replace(/\r\n?/g,'\n').split('\n')){
    const t=line.trim();if(!t||t.startsWith('#'))continue;
    const id=t.split(/\s+/)[0].toUpperCase();
    if(!sbxTechnique.test(id))throw Error('Not an ATT&CK technique ID: '+sbxClip(t,60));
    if(!ids.includes(id))ids.push(id);
  }
  return ids;
}
const sbxMonths=['January','February','March','April','May','June','July','August','September','October','November','December'];
function sbxConvertAnyRun(html,{fileName='report.html',attackText=null,attackFile='attack matrix',attackName=sbxNoName}={}){
  const lines=sbxHtmlText(html);
  const after=label=>{const i=lines.indexOf(label);return i>=0?lines[i+1]??null:null};
  const name=after('File name:')||'sample',verdict=after('Verdict:'),task=after('Full analysis:');
  const sha=after('SHA256:'),sha256=sha&&/^[a-f0-9]{64}$/i.test(sha)?sha.toLowerCase():null;
  const date=after('Analysis date:')?.match(/^([A-Z][a-z]+) (\d{1,2}), (\d{4}), (\d{2}:\d{2}:\d{2})$/);
  const completedAt=date&&sbxMonths.includes(date[1])?date[3]+'-'+String(sbxMonths.indexOf(date[1])+1).padStart(2,'0')+'-'+date[2].padStart(2,'0')+' '+date[4]:null;
  const out=sbxCollect();let activities=0;
  const start=lines.indexOf('Behavior activities'),end=start<0?-1:lines.indexOf('Malware configuration',start);
  if(start>=0){
    let level=null,title=null;
    for(const l of lines.slice(start+1,end<0?undefined:end)){
      if(/^(MALICIOUS|SUSPICIOUS|INFO)$/.test(l)){level=l;title=null;continue}
      if(!level||l==='Add for printing'||l.startsWith('Find more information')||l==='full report')continue;
      if(/\(PID: \d+\)$/.test(l)&&title){
        out.add({id:'anyrun-'+sbxSlug(title),label:sbxClip(title,160),source:'dynamic',
          evidence:sbxClip('ANY.RUN behavior activity ('+level+'): '+title+' · '+l,800),evidenceState:'observed',
          references:[sbxClip(fileName+' › Behavior activities › '+level+' › '+title,300)]});
        continue;
      }
      title=l;activities++;
    }
  }
  const techniques=attackText?sbxParseAttackList(attackText):[];
  for(const id of techniques)out.add(sbxTechniqueFinding(id,attackName,'dynamic',
    'ANY.RUN ATT&CK matrix: '+id+(attackName(id)?' '+attackName(id):'')+', transcribed from the report UI ('+attackFile+')'+(task?' · '+task:''),
    'observed',attackFile));
  return {report:sbxReport({name:name+' · ANY.RUN'+(verdict?' (verdict: '+verdict+')':''),sha256,findings:out.list(),
      tool:{name:'ANY.RUN',version:'HTML report'},completedAt}),
    summary:{activities,techniques:techniques.length,verdict,task}};
}

// Which converter a dropped file needs: 'hybrid-analysis', 'anyrun', 'attack-list' or null.
function sbxDetect(text){
  const head=String(text).slice(0,4000);
  if(/Hybrid Analysis/.test(head)&&/^(> Threat Score:|## Behavioral Indicators)/m.test(String(text)))return 'hybrid-analysis';
  if(/<html/i.test(head)&&/ANY\.RUN/.test(head)&&String(text).includes('app.any.run/tasks/'))return 'anyrun';
  try{if(sbxParseAttackList(text).length)return 'attack-list'}catch{}
  return null;
}

if(typeof module!=='undefined')module.exports={sbxConvertHybridAnalysis,sbxConvertAnyRun,sbxParseAttackList,sbxHtmlText,sbxDetect};
