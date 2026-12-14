// V50 local YARA scan: runs the analyst's own rule file against one local file with a YARA or YARA-X command-line
// tool the analyst installed. Rules are never downloaded and nothing leaves the machine. The output is parsed into a
// bounded list of matched rules; a rule that does not match is not evidence that the behavior is absent.
import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {basename,join} from 'node:path';
import {tmpdir} from 'node:os';
import {AppError,runTool,sha256} from './local-services.mjs';

export const yaraRulesLimit=1024*1024;
export const yaraLimits={rules:500,meta:16,strings:20,text:200};
const clip=(value,limit=yaraLimits.text)=>String(value??'').replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g,' ').slice(0,limit);
const ident=/^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

// yr / yr.exe is the YARA-X command line; anything else is treated as classic YARA (yara, yara64).
export const yaraFlavor=file=>/^yr(?:\.exe)?$/i.test(basename(file||''))?'yara-x':'yara';

// Linear scan (no backtracking regex): each "include" token skips whitespace and comments by jumping to precomputed
// comment ends, so crafted input cannot make the check slow.
export function hasYaraInclude(text){
 const ends=(needle)=>{const out=[];for(let i=text.indexOf(needle);i>=0;i=text.indexOf(needle,i+1))out.push(i);return out};
 const closes=ends('*/'),lines=ends('\n');
 const next=(list,from)=>{let lo=0,hi=list.length;while(lo<hi){const m=(lo+hi)>>1;if(list[m]<from)lo=m+1;else hi=m}return lo<list.length?list[lo]:-1};
 const word=/[A-Za-z0-9_]/;
 for(let at=text.indexOf('include');at>=0;at=text.indexOf('include',at+7)){
   if(at>0&&word.test(text[at-1])||word.test(text[at+7]??''))continue;
   let p=at+7;
   for(;;){
     while(p<text.length&&/\s/.test(text[p]))p++;
     if(text.startsWith('/*',p)){const q=next(closes,p+2);if(q<0)break;p=q+2;continue}
     if(text.startsWith('//',p)){const q=next(lines,p);if(q<0)break;p=q+1;continue}
     if(text[p]==='"')return true;
     break;
   }
 }
 return false;
}
// Rules may not pull in other local files: an include would make the scan depend on files the analyst did not choose.
export function checkYaraRules(bytes){
  if(!bytes.length)throw new AppError(400,'Choose a YARA rule file.');
  if(bytes.length>yaraRulesLimit)throw new AppError(413,'Choose a YARA rule file up to 1 MiB.');
  const text=bytes.toString('utf8');
  if(text.includes('\u0000')||!Buffer.from(text,'utf8').equals(bytes))throw new AppError(415,'The YARA rule file must be UTF-8 text.');
  // V60: YARA allows comments and line breaks between tokens, so an include can follow a comment on the same line
  // ("/* x */ include ..."). Reject the keyword followed by a quoted path after any whitespace or comments, anywhere.
  // A rule string that merely contains such text is also rejected; that is the safe direction.
  if(hasYaraInclude(text))throw new AppError(400,'Rule files with include statements are not supported. Combine the rules into one file.');
  if(!/\brule\s+[A-Za-z_]/.test(text))throw new AppError(400,'The file contains no YARA rule.');
  return text;
}

// Classic metadata: [author="x, y",score=3,flag=true]
function parseClassicMeta(text){
  const meta={};const re=/\s*([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|[^,\]]*)\s*,?/gy;let m;
  while((m=re.exec(text))&&Object.keys(meta).length<yaraLimits.meta){
    const raw=m[2];meta[m[1]]=clip(raw.startsWith('"')?raw.slice(1,-1).replace(/\\(.)/g,'$1'):raw.trim());
    if(re.lastIndex>=text.length)break;
  }
  return meta;
}
// yara -w -m -s -e: "namespace:rule [meta] <path>" followed by "0x<offset>:$id: data" lines.
export function parseClassicYara(stdout,target){
  const matches=[];let current=null,truncated=false;
  for(const line of String(stdout).split(/\r?\n/)){
    if(!line.trim())continue;
    const hit=line.match(/^0x([0-9a-f]+):(\$[A-Za-z0-9_]*):\s?(.*)$/i);
    if(hit){
      if(!current)continue;
      if(current.strings.length<yaraLimits.strings)current.strings.push({id:hit[2],offset:'0x'+hit[1].toLowerCase(),data:clip(hit[3],120)});
      else current.moreStrings=true;
      continue;
    }
    if(!line.endsWith(' '+target))continue;
    const head=line.slice(0,-target.length-1);
    const m=head.match(/^(?:([A-Za-z_][\w.]*):)?([A-Za-z_]\w*)(?:\s+\[(.*)\])?$/);
    if(!m||!ident.test(m[2]))continue;
    if(matches.length>=yaraLimits.rules){truncated=true;current=null;continue}
    current={rule:m[2],namespace:clip(m[1]||'default',64),meta:m[3]?parseClassicMeta(m[3]):{},strings:[]};matches.push(current);
  }
  return {matches,truncated};
}
// yr scan --output-format ndjson -m -s -e: one object per scanned file, {"path":..., "rules":[{identifier, namespace, meta, ...}]}.
// Field shapes for metadata and patterns are read defensively; unknown shapes are left out rather than guessed.
export function parseYaraX(stdout){
  const matches=[];let truncated=false;
  for(const line of String(stdout).split(/\r?\n/)){
    if(!line.trim().startsWith('{'))continue;
    let row;try{row=JSON.parse(line)}catch{continue}
    for(const rule of Array.isArray(row?.rules)?row.rules:[]){
      if(!ident.test(rule?.identifier||''))continue;
      if(matches.length>=yaraLimits.rules){truncated=true;break}
      const meta={};
      const pairs=Array.isArray(rule.meta)?rule.meta.filter(p=>Array.isArray(p)&&p.length===2):rule.meta&&typeof rule.meta==='object'?Object.entries(rule.meta):[];
      for(const [k,v] of pairs.slice(0,yaraLimits.meta))if(typeof k==='string'&&ident.test(k)&&['string','number','boolean'].includes(typeof v))meta[k]=clip(v);
      const strings=[];
      for(const p of [rule.strings,rule.patterns].find(Array.isArray)||[]){
        const id=typeof p?.identifier==='string'?p.identifier:'';
        for(const m of Array.isArray(p?.matches)?p.matches:[p]){
          if(strings.length>=yaraLimits.strings)break;
          const offset=Number.isSafeInteger(m?.offset)?'0x'+m.offset.toString(16):typeof m?.offset==='string'&&/^(0x)?[0-9a-f]{1,16}$/i.test(m.offset)?m.offset.toLowerCase():'';
          if(id&&offset)strings.push({id:clip(id,64),offset,data:clip(m.data??m.match??'',120)});
        }
      }
      matches.push({rule:rule.identifier,namespace:clip(rule.namespace||'default',64),meta,strings});
    }
  }
  return {matches,truncated};
}

// Rules and sample are written to a private temporary directory and removed afterwards.
export async function scanYara(file,rulesText,sample,{env,signal,timeout,argv=null,flavor:forced=null}){
  const flavor=forced||yaraFlavor(file), dir=await mkdtemp(join(tmpdir(),'maltrace-yara-'));
  try{
    const rules=join(dir,'rules.yar'),target=join(dir,'sample.bin');
    await writeFile(rules,rulesText,{mode:0o600});await writeFile(target,sample,{mode:0o600});
    // argv is only for tests, which stand in a recorded-output script for the real tool.
    const args=argv?argv(rules,target):flavor==='yara-x'?['scan','--output-format','ndjson','-m','-s','-e','--disable-console-logs',rules,target]:['-w','-m','-s','-e',rules,target];
    let out;
    try{out=await runTool(file,args,{env,cwd:dir,signal,timeout,maxBuffer:4*1024*1024})}
    catch(error){
      if(error instanceof AppError||error?.name==='AbortError'||error?.name==='TimeoutError')throw error;
      const detail=clip(String(error?.stderr||error?.message||'').split(/\r?\n/).find(line=>/error/i.test(line))||'',200).split(dir).join('');
      throw new AppError(422,'The YARA rules could not be compiled or run.'+(detail?' '+detail.trim():''));
    }
    const parsed=flavor==='yara-x'?parseYaraX(out.stdout.toString()):parseClassicYara(out.stdout.toString(),target);
    return {flavor,rulesSha256:sha256(Buffer.from(rulesText)),sampleSha256:sha256(sample),...parsed};
  }finally{await rm(dir,{recursive:true,force:true}).catch(()=>{})}
}
