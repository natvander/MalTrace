#!/usr/bin/env node
// Converts sandbox reports that are not JSON into maltrace/v1 JSON, offline. The conversion itself lives in
// web/sandbox-import.js, which Compare also uses when such a file is dropped on it; this is the command-line wrapper.
//   node tools/sandbox-to-maltrace.mjs hybrid-analysis <overview.md> [-o out.json]
//   node tools/sandbox-to-maltrace.mjs anyrun <report.html> [--attack <matrix.txt>] [-o out.json]
import {readFileSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {basename, dirname, join} from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const sbx = createRequire(import.meta.url)('../web/sandbox-import.js');
let catalog = null;
export function attackName(id){
  if(!catalog){
    const src = readFileSync(join(here, '..', 'web', 'attack-catalog.js'), 'utf8');
    catalog = JSON.parse(src.match(/const attackTechniqueCatalog = (\{.*?\});/s)[1]);
  }
  return catalog[id.toLowerCase()] || null;
}
export const convertHybridAnalysisMarkdown = (markdown, options = {}) => sbx.sbxConvertHybridAnalysis(markdown, {attackName, ...options});
export const convertAnyRunHtml = (html, options = {}) => sbx.sbxConvertAnyRun(html, {attackName, ...options});
export const parseAttackList = sbx.sbxParseAttackList;
export const htmlText = sbx.sbxHtmlText;
export const detect = sbx.sbxDetect;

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
