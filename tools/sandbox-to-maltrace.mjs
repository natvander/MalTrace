#!/usr/bin/env node
// Converts sandbox reports that MalTrace cannot import directly into maltrace/v1 JSON, offline.
//   node tools/sandbox-to-maltrace.mjs hybrid-analysis <overview.md> [-o out.json]
//   node tools/sandbox-to-maltrace.mjs anyrun <report.html> [--attack <matrix.txt>] [-o out.json]
// hybrid-analysis: the Markdown "first-layer view" of a Hybrid Analysis sample page. Every behavioral indicator that
//   carries "(MITRE: T…)" becomes a finding attack-t…; indicators without a technique are counted, not converted.
// anyrun: the HTML report ANY.RUN offers for download. Its behavior activities become anyrun-… findings. The HTML holds
//   no ATT&CK IDs, so techniques come only from an optional text file transcribed from the ATT&CK matrix in the UI
//   (one "T1234[.001] name" per line, "#" for comments); without it no attack-… finding is produced.
// The converter never invents a technique, a verdict mapping or a timestamp zone. Sandbox verdicts are kept in the
// report name only: MalTrace severity levels are not sandbox verdicts.
import {readFileSync, writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {basename, dirname, join} from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
let catalog = null;
export function attackName(id){
  if(!catalog){
    const src = readFileSync(join(here, '..', 'web', 'attack-catalog.js'), 'utf8');
    catalog = JSON.parse(src.match(/const attackTechniqueCatalog = (\{.*?\});/s)[1]);
  }
  return catalog[id.toLowerCase()] || null;
}

const clip = (text, n) => text.length <= n ? text : text.slice(0, n - 1) + '…';
const slug = text => text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 72) || 'item';
const unescapeMd = text => text.replace(/\\([\\`*_{}\[\]()#+\-.!|>~"'%:/<=])/g, '$1');
const techniqueId = /^T\d{4}(?:\.\d{3})?$/;

// Merge findings with the same ID and evidence type: evidence lines are joined up to the 800-character limit.
function collect(){
  const map = new Map();
  return {
    add(f){
      const key = f.id + '|' + f.source, old = map.get(key);
      if(!old){map.set(key, {...f, references: f.references.slice(0, 8)}); return;}
      if(!old.evidence.includes(f.evidence)) old.evidence = clip(old.evidence + ' | ' + f.evidence, 800);
      if(old.evidenceState !== 'observed' && f.evidenceState === 'observed') old.evidenceState = 'observed';
      for(const r of f.references) if(old.references.length < 8 && !old.references.includes(r)) old.references.push(r);
    },
    list: () => [...map.values()]
  };
}
function report({name, sha256, findings, tool, completedAt}){
  const r = {schema: 'maltrace/v1', name: clip(name, 100), findings,
    analysis: {tools: [tool], ...(completedAt ? {completedAt} : {})}};
  if(sha256) r.sha256 = sha256;
  return r;
}

// ---- Hybrid Analysis: Markdown overview -------------------------------------------------------------------------
const haStatic = /^(Static Analysis|Static Parser)$|\.(bin|exe|dll)$/i;
const haObserved = /^(API Call|Registry Access|Network Traffic|Monitored Target|Created Mutant|Loaded Module|Binary File)$/i;
export function convertHybridAnalysisMarkdown(markdown, {fileName = 'overview.md'} = {}){
  const lines = markdown.replace(/\r\n?/g, '\n').split('\n');
  const field = label => { const l = lines.find(x => x.startsWith('- **' + label + ':**')); return l ? unescapeMd(l.slice(label.length + 7).trim()) : null; };
  const verdictLine = lines.find(l => l.startsWith('> Threat Score:'));
  const verdict = verdictLine ? (verdictLine.match(/Verdict:\s*([^|]+)/)?.[1].trim()) : null;
  const score = verdictLine?.match(/Threat Score:\s*(\d+\/100)/)?.[1] || null;
  const hashRow = lines.find(l => /^\|\s*SHA-256\s*\|/.test(l));
  const sha256 = hashRow?.match(/[a-f0-9]{64}/i)?.[0].toLowerCase() || null;
  const fileNameField = field('File Name') || 'sample';
  const analyzed = field('Last Analyzed')?.match(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}) UTC$/);
  const out = collect(); let severity = null, inBehavior = false, current = null, skipped = 0, indicators = 0;
  const flush = () => {
    if(!current) return;
    indicators++;
    const text = unescapeMd(current.lines.join(' ').replace(/\s+/g, ' ').trim());
    const ids = [...text.matchAll(/\(MITRE: (T\d{4}(?:\.\d{3})?)\)/g)].map(m => m[1]).filter(id => techniqueId.test(id));
    if(!ids.length){skipped++; current = null; return;}
    const title = text.replace(/\s*\(MITRE: T[\d.]+\)\s*$/, '').match(/^\*\*(.+?)\*\* (.+?)(?: — |$)/);
    const category = title ? title[1] : '', name = title ? title[2] : clip(text, 120);
    const source = current.source || 'unknown source';
    const type = haStatic.test(source) ? 'static' : 'dynamic';
    for(const id of ids) out.add({id: 'attack-' + id.toLowerCase(), label: clip(attackName(id) || 'ATT&CK ' + id, 160), source: type,
      evidence: clip('Hybrid Analysis ' + (severity || 'indicator') + ': ' + name + ' (source: ' + source + ')', 800),
      evidenceState: type === 'dynamic' && haObserved.test(source) ? 'observed' : 'inferred',
      references: [clip(fileName + ' › Behavioral Indicators › ' + (severity || '') + ' › ' + category + ' › ' + name, 300)]});
    current = null;
  };
  for(const raw of lines){
    if(raw.startsWith('## ')){ flush(); inBehavior = raw.trim() === '## Behavioral Indicators'; continue; }
    if(!inBehavior) continue;
    const head = raw.match(/^### (\w+) \(\d+\)/);
    if(head){ flush(); severity = head[1]; continue; }
    if(raw.startsWith('- **')){ flush(); current = {lines: [raw.slice(2)], source: null}; continue; }
    const src = raw.match(/^\s+- \*\*Source:\*\* (.+)$/);
    if(src && current){ current.source = unescapeMd(src[1].trim()); continue; }
    if(/^\s+- \*\*Relevance:\*\*/.test(raw)) continue;
    if(current && raw.trim()) current.lines.push(raw.trim());
  }
  flush();
  const label = verdict ? ' (verdict: ' + verdict + (score ? ' ' + score : '') + ')' : '';
  return {report: report({name: fileNameField + ' · Hybrid Analysis' + label, sha256, findings: out.list(),
      tool: {name: 'Hybrid Analysis', version: 'overview export'}, completedAt: analyzed ? analyzed[1] + 'T' + analyzed[2] + 'Z' : null}),
    summary: {indicators, withoutTechnique: skipped, verdict, score}};
}

// ---- ANY.RUN: downloadable HTML report --------------------------------------------------------------------------
export function htmlText(html){
  return html.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, ' ').replace(/<img\b[^>]*>/gi, ' ').replace(/<[^>]+>/g, '\n')
    .replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (m, e) => e[0] === '#' ? String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : +e.slice(1))
      : ({amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' '})[e.toLowerCase()])
    .split('\n').map(l => l.trim()).filter(Boolean);
}
export function parseAttackList(text){
  const ids = [];
  for(const line of text.replace(/\r\n?/g, '\n').split('\n')){
    const t = line.trim(); if(!t || t.startsWith('#')) continue;
    const id = t.split(/\s+/)[0].toUpperCase();
    if(!techniqueId.test(id)) throw Error('Not an ATT&CK technique ID: ' + clip(t, 60));
    if(!ids.includes(id)) ids.push(id);
  }
  return ids;
}
export function convertAnyRunHtml(html, {fileName = 'report.html', attackText = null, attackFile = 'attack matrix'} = {}){
  const lines = htmlText(html);
  const after = label => { const i = lines.indexOf(label); return i >= 0 ? lines[i + 1] : null; };
  const name = after('File name:') || 'sample', verdict = after('Verdict:'), task = after('Full analysis:');
  const sha = after('SHA256:'), sha256 = sha && /^[a-f0-9]{64}$/i.test(sha) ? sha.toLowerCase() : null;
  const date = after('Analysis date:')?.match(/^([A-Z][a-z]+) (\d{1,2}), (\d{4}), (\d{2}:\d{2}:\d{2})$/);
  const months = ['January','February','March','April','May','June','July','August','September','October','November','December'];
  const completedAt = date && months.includes(date[1]) ? date[3] + '-' + String(months.indexOf(date[1]) + 1).padStart(2, '0') + '-' + date[2].padStart(2, '0') + ' ' + date[4] : null;
  const out = collect(); let activities = 0;
  const start = lines.indexOf('Behavior activities'), end = lines.indexOf('Malware configuration', start);
  if(start >= 0){
    let level = null, title = null;
    for(const l of lines.slice(start + 1, end < 0 ? undefined : end)){
      if(/^(MALICIOUS|SUSPICIOUS|INFO)$/.test(l)){ level = l; title = null; continue; }
      if(!level || l === 'Add for printing' || l.startsWith('Find more information') || l === 'full report') continue;
      if(/\(PID: \d+\)$/.test(l) && title){
        out.add({id: 'anyrun-' + slug(title), label: clip(title, 160), source: 'dynamic',
          evidence: clip('ANY.RUN behavior activity (' + level + '): ' + title + ' · ' + l, 800), evidenceState: 'observed',
          references: [clip(fileName + ' › Behavior activities › ' + level + ' › ' + title, 300)]});
        continue;
      }
      title = l; activities++;
    }
  }
  const techniques = attackText ? parseAttackList(attackText) : [];
  for(const id of techniques) out.add({id: 'attack-' + id.toLowerCase(), label: clip(attackName(id) || 'ATT&CK ' + id, 160), source: 'dynamic',
    evidence: clip('ANY.RUN ATT&CK matrix: ' + id + (attackName(id) ? ' ' + attackName(id) : '') + ', transcribed from the report UI (' + attackFile + ')' + (task ? ' · ' + task : ''), 800),
    evidenceState: 'observed', references: [clip(attackFile, 300)]});
  const label = verdict ? ' (verdict: ' + verdict + ')' : '';
  return {report: report({name: name + ' · ANY.RUN' + label, sha256, findings: out.list(),
      tool: {name: 'ANY.RUN', version: 'HTML report'}, completedAt}),
    summary: {activities, techniques: techniques.length, verdict, task}};
}

// ---- CLI ----------------------------------------------------------------------------------------------------------
if(process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]){
  const [kind, input, ...rest] = process.argv.slice(2);
  const opt = flag => { const i = rest.indexOf(flag); return i >= 0 ? rest[i + 1] : null; };
  if(!['hybrid-analysis', 'anyrun'].includes(kind) || !input){
    console.error('Usage: node tools/sandbox-to-maltrace.mjs hybrid-analysis <overview.md> [-o out.json]\n' +
      '       node tools/sandbox-to-maltrace.mjs anyrun <report.html> [--attack <matrix.txt>] [-o out.json]');
    process.exit(2);
  }
  const text = readFileSync(input, 'utf8'), attack = opt('--attack');
  const {report: r, summary} = kind === 'hybrid-analysis'
    ? convertHybridAnalysisMarkdown(text, {fileName: basename(input)})
    : convertAnyRunHtml(text, {fileName: basename(input), attackText: attack ? readFileSync(attack, 'utf8') : null, attackFile: attack ? basename(attack) : undefined});
  const json = JSON.stringify([r], null, 2) + '\n', target = opt('-o');
  if(target) writeFileSync(target, json); else process.stdout.write(json);
  const techniques = r.findings.filter(f => f.id.startsWith('attack-')).map(f => f.id.slice(7).toUpperCase() + '/' + f.source[0]);
  console.error(r.name + ': ' + r.findings.length + ' findings; ATT&CK ' + [...new Set(techniques)].join(', ') + ' · ' + JSON.stringify(summary));
}
