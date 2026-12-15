'use strict';

function invSummaryModel(report,pool=[],mode='all',method='weighted',selectedReference=null){
  if(!report)return null;
  const findings=report.findings.filter(f=>mode==='all'||f.source===mode);
  const sampleAssessment=assess(report);
  const observations=findings.slice(0,8).map(f=>{
    const c=evidenceClass(report,f);
    return {title:f.label,type:f.source,classification:c.label,evidence:f.evidence,reference:f.references?.[0]||key(f)};
  });
  const ranking=pool.slice(0,5).map(row=>{
    const coverage=evidenceCoverage(report,row.r), confidence=comparisonConfidence(row,coverage);
    return {name:row.r.name,score:row.score===null?'Not comparable':method==='count'?row.score+' shared':pct(row.score),
      coverage:coverage.both+' of '+coverage.either+' types',confidence:confidence.level,reason:confidence.why};
  });
  const gaps=evidenceTypes.filter(([, , present])=>!present(report)).map(([,name])=>name);
  const conflicts=[];
  if(selectedReference&&mode!=='static'){
    for(const [a,b] of comparableSocketOutcomes(report,selectedReference))conflicts.push({
      label:'Same reported socket endpoint',left:a.kind,right:b.kind,sourceA:a.path,sourceB:b.path
    });
    for(const [a,b] of behaviorCompare(report,selectedReference,mode).differing)conflicts.push({
      label:a.api,left:a.outcome,right:b.outcome,sourceA:a.path,sourceB:b.path
    });
  }
  const recommendations=[...new Set(findings.flatMap(f=>{
    const rule=f.id.startsWith('attack-')?responseGuidance[f.id.slice(7)]:null;
    return rule?[rule[1]]:[];
  }))].slice(0,6);
  if(gaps.length)recommendations.push('Preserve the original report. Obtain the missing evidence before drawing a conclusion about behavior.');
  if(conflicts.length)recommendations.push('Review the cited records and run conditions to explain different outcomes.');
  const limitations=[
    'Similarity describes comparable findings; it does not establish attribution, code equivalence, or intent.',
    'Identical text is not evidence of equivalent behavior. Missing evidence does not establish absence.',
    'Public ATT&CK profiles document techniques, not sample code, execution or incident outcomes.'
  ];
  if(report.synthetic||report.demo)limitations.unshift('This report is synthetic and was not observed in a real investigation.');
  return {name:report.name,severity:sampleAssessment.level,severityConfidence:sampleAssessment.confidence,
    severityBasis:sampleAssessment.rule,observations,ranking,gaps,conflicts:conflicts.slice(0,8),recommendations,limitations};
}
function invSummaryPanel(report,pool,mode,method,reference){
  const result=invSummaryModel(report,pool,mode,method,reference);
  const panel=el('details','compare-block investigation-summary');panel.append(el('summary','','Investigation summary'));
  const list=(title,rows)=>{const ul=el('ul');for(const row of rows)ul.append(el('li','',row));panel.append(el('h4','',title),rows.length?ul:el('p','muted','Unavailable.'))};
  panel.append(el('p','','Severity: '+result.severity+' · rule strength: '+result.severityConfidence+' · '+result.severityBasis));
  list('Key observations and citations',result.observations.map(row=>row.title+' · '+row.classification+' · '+row.evidence+' · '+row.reference));
  list('Ranked references',result.ranking.map(row=>row.name+' · Similarity: '+row.score+' · Coverage: '+row.coverage+' · Comparison confidence: '+row.confidence));
  list('Missing information',result.gaps);
  list('Different reported outcomes in the selected pair',result.conflicts.map(row=>row.label+' · '+row.left+' / '+row.right+' · '+row.sourceA+' / '+row.sourceB));
  list('Defensive recommendations',result.recommendations);
  list('Limitations',result.limitations);
  return panel;
}
