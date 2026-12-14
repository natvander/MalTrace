'use strict';
// V42 unified evidence graph. Builds nodes and edges only from what a report records; containment under the
// report is shown as "recorded in report", never as causality. Parent/child links come only from reported PIDs.

const egCats=[['process','Processes','PROC'],['file','Files','FILE'],['registry','Registry','REG'],['network','Network','NET'],
 ['technique','ATT&CK techniques','T'],['capability','Capability findings','CAP'],['screenshot','Screenshots','IMG'],['reference','References','REF']];
const egRelLabel={observed:'Observed',documented:'Documented',inferred:'Inferred'};
const egPage=40, egMaxPerCat=2000;
let egTacticMap=null;
function attackTactics(id){
 if(!egTacticMap){egTacticMap=new Map();
   for(const r of Object.values(typeof attackProfileReports==='object'?attackProfileReports:{}))for(const t of r.techniques||[]){
     const k=String(t.id).toLowerCase();const s=egTacticMap.get(k)||new Set();(t.tactics||[]).forEach(x=>s.add(x));egTacticMap.set(k,s)}}
 return [...(egTacticMap.get(String(id).toLowerCase())||[])];
}
function egSession(r){return (typeof sandboxSessions!=='undefined'&&sandboxSessions.get(r.uid))||(typeof sandboxSessionFromStored==='function'?sandboxSessionFromStored(r):null)}

// ---------- model ----------
function egModel(r,session=egSession(r)){
 const verified=['cape-verified','local-static'].includes(r?.provenance)&&!r?.demo&&!r?.synthetic;
 const recCls=verified?'observed':'documented';
 const nodes=new Map(),edges=[],counts={};
 const root={id:'root',cat:'report',label:r?.demo?r.name:(typeof reportLabel==='function'?reportLabel(r):r.name),key:'report',source:'report',fields:[['Provenance',r?.provenance||'imported'],['Synthetic',r?.demo||r?.synthetic?'Yes':'No']]};
 nodes.set('root',root);
 for(const [cat,label] of egCats)nodes.set('g:'+cat,{id:'g:'+cat,cat:'group',group:cat,label,key:'group:'+cat,total:0});
 const add=(cat,key,label,extra={})=>{
   const id=cat+':'+key;if(nodes.has(id))return nodes.get(id);
   counts[cat]=(counts[cat]||0)+1;if(counts[cat]>egMaxPerCat)return null;
   const n={id,cat,key:cat+':'+key,label:String(label).slice(0,300),...extra};nodes.set(id,n);nodes.get('g:'+cat).total++;return n};
 const link=(from,to,cls,why,path)=>{if(from&&to&&from!==to)edges.push({from:from.id??from,to:to.id??to,cls,why,path:path||''})};
 const s=session||{processes:[],events:[],network:{connections:[],dns:[],http:[]},files:[],registry:[],frames:[]};
 // Processes: parent links only from reported parent PIDs.
 const byPid=new Map();
 for(const p of s.processes||[]){const n=add('process',p.pid??p.name+'#'+p.index,p.name+(p.pid!=null?' (PID '+p.pid+')':''),
   {name:String(p.name||'').toLowerCase(),pid:p.pid,time:p.first||'',source:p.path,fields:[['PID',p.pid??'Not reported'],['Parent PID',p.ppid??'Not reported'],['Command line',p.command||'Not reported'],['Module',p.module||'Not reported']]});
   if(n&&p.pid!=null)byPid.set(p.pid,n)}
 for(const p of s.processes||[]){const n=byPid.get(p.pid);if(!n)continue;
   const parent=p.ppid!=null?byPid.get(p.ppid):null;
   if(parent&&parent!==n)n.parent={id:parent.id,cls:recCls,why:'The report lists PID '+p.ppid+' as the parent of PID '+p.pid+'.',path:p.path};}
 const byName=new Map([...byPid.values()].map(n=>[n.name,n]));
 // Files and registry: summary-level records, no process attribution in the report.
 for(const f of s.files||[])add('file',f.value.toLowerCase(),f.value,{source:f.path,fields:[['Operation',f.op],['Path',f.value]],note:'The report records this file activity without naming the process.'});
 for(const k of s.registry||[])add('registry',k.value.toLowerCase(),k.value,{source:k.path,fields:[['Operation',k.op],['Key',k.value]],note:'The report records this registry activity without naming the process.'});
 // Network: from session and stored telemetry; attributed to a process only when the record names it.
 const net=(target,port,proto,path,actor,time)=>{const t=String(target||'').trim();if(!t)return;
   const n=add('network',(t+(port?':'+port:'')).toLowerCase(),t+(port?':'+port:''),{source:path,time:time||'',fields:[['Protocol',proto||'Not reported'],['Target',t],['Port',port||'Not reported'],['Actor',actor||'Not reported']]});
   const owner=actor&&byName.get(String(actor).toLowerCase().replace(/ · pid \d+$/,''));
   if(n&&owner&&!n.parent)n.parent={id:owner.id,cls:recCls,why:'The network record names '+actor+' as the actor.',path}};
 for(const c of s.network?.connections||[])net(c.dst,c.dport,c.protocol,c.path,null,c.time);
 for(const d of s.network?.dns||[])net(d.request,'',d.type?'DNS '+d.type:'DNS',d.path);
 for(const h of s.network?.http||[])net(h.host,'',h.method?'HTTP '+h.method:'HTTP',h.path);
 for(const rec of r?.telemetry?.records||[])net(rec.target,rec.port,rec.protocol,rec.path,rec.actor,rec.time);
 // Findings: techniques and capabilities, with their references.
 const sev=typeof assess==='function'&&r?assess(r,false):null;
 for(const f of r?.findings||[]){
   const cls=typeof evidenceClass==='function'?evidenceClass(r,f).id:'documented';
   const isTech=f.id.startsWith('attack-');
   const tid=isTech?f.id.slice(7):null,tactics=isTech?attackTactics(tid):[];
   const n=add(isTech?'technique':'capability',isTech?tid:f.source+':'+f.id,isTech?tid.toUpperCase()+' · '+f.label.replace(/\s*\(T\d+(?:\.\d+)?\)$/i,''):f.label,
     {source:f.evidence,evidence:f.evidence,evidenceClass:cls,findingSource:f.source,
      severity:Boolean(sev&&sev.source&&f.evidence===sev.source)||tactics.includes('Impact'),
      fields:[['Finding type',f.source==='static'?'Static':'Imported behavioral'],['Evidence class',cls],['Tactics',tactics.join(', ')||'Not in bundled profiles']]});
   if(!n)continue;
   const named=[...byName.values()].find(p=>p.name&&f.evidence.toLowerCase().includes(p.name));
   if(named&&!n.parent)n.parent={id:named.id,cls:'inferred',why:'The finding evidence text names '+named.label+'. This is a text match, not a recorded causal link.',path:f.evidence};
   for(const ref of f.references||[]){const rn=add('reference',ref,ref,{source:ref,fields:[['Reference',ref]]});if(rn)link(n,rn,'documented','Cited by this finding.',ref)}
 }
 // Screenshots: process link only when the screenshot metadata documents a PID.
 for(const fr of s.frames?.length?s.frames:(s.documentedShots||[])){
   const n=add('screenshot',fr.number,'Screenshot '+fr.number,{time:fr.timestamp||'',source:fr.path||fr.src||'',
     fields:[['Captured',fr.timestamp||'Not documented'],['Process',fr.pid!=null?'PID '+fr.pid:'Not documented'],['Event',fr.event||'Not documented'],['Provenance',fr.provenance||'documented metadata']]});
   const owner=fr.pid!=null?byPid.get(fr.pid):null;
   if(n&&owner)n.parent={id:owner.id,cls:'documented',why:'Screenshot metadata documents PID '+fr.pid+'.',path:fr.path||''};
 }
 // Containment: every item without a documented parent sits under its category group.
 for(const n of nodes.values()){if(n.id==='root'||n.cat==='group')continue;
   if(!n.parent)n.parent={id:'g:'+n.cat,cls:'documented',why:'Recorded in the report. No relationship to another item is recorded.',path:n.source||''}}
 for(const [cat] of egCats)link(root,nodes.get('g:'+cat),'documented','Category of recorded evidence.','');
 for(const n of nodes.values())if(n.parent)link(nodes.get(n.parent.id),n,n.parent.cls,n.parent.why,n.parent.path);
 for(const n of nodes.values())if(n.cat==='group')n.direct=[...nodes.values()].filter(x=>x.parent?.id===n.id).length;
 for(const e of edges)if(nodes.get(e.to)?.parent&&nodes.get(e.to).parent.id!==e.from)e.extra=true;
 return {report:r,nodes,edges,truncated:Object.values(counts).some(c=>c>egMaxPerCat),available:Object.fromEntries(egCats.map(([c])=>[c,nodes.get('g:'+c).total>0]))};
}

// ---------- view ----------
function egView(model,{title='Evidence graph',compact=false,onSelect=null,match=null}={}){
 const st={collapsed:new Set(),shown:new Map(),hidden:new Set(),sev:false,query:'',hit:-1,selected:null,tx:20,ty:20,k:1,layout:null};
 for(const [c] of egCats)if(model.nodes.get('g:'+c).total>12)st.collapsed.add('g:'+c);
 const wrap=el('section','eg-wrap'+(compact?' eg-compact':''));
 const bar=el('div','toolbar eg-bar');
 const search=el('input');search.type='search';search.placeholder='Search nodes';search.setAttribute('aria-label',title+': search nodes');
 const btn=(label,fn)=>{const b=el('button','button subtle',label);b.type='button';b.onclick=fn;return b};
 const status=el('span','muted eg-status');status.setAttribute('aria-live','polite');
 bar.append(search,btn('Find next',()=>find(1)),btn('Fit',fit),btn('Zoom in',()=>zoom(1.25)),btn('Zoom out',()=>zoom(.8)),
   btn('Expand all',()=>{st.collapsed.clear();draw();fit()}),btn('Collapse all',()=>{for(const [c] of egCats)st.collapsed.add('g:'+c);draw();fit()}),
   btn('Fullscreen',()=>{if(document.fullscreenElement)document.exitFullscreen();else wrap.requestFullscreen?.().catch(()=>{})}),status);
 search.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();find(1)}};search.oninput=()=>{st.query=search.value.trim().toLowerCase();st.hit=-1;draw()};
 const opts=el('details','eg-options');opts.append(el('summary','','Categories, highlighting and export'));
 const filters=el('div','eg-filters');
 for(const [c,label] of egCats){const l=el('label');const cb=el('input');cb.type='checkbox';cb.checked=true;
   cb.onchange=()=>{cb.checked?st.hidden.delete(c):st.hidden.add(c);draw()};
   l.append(cb,document.createTextNode(' '+label+' ('+model.nodes.get('g:'+c).total+')'));filters.append(l)}
 const sevL=el('label');const sev=el('input');sev.type='checkbox';sev.onchange=()=>{st.sev=sev.checked;draw()};
 sevL.append(sev,document.createTextNode(' Highlight severity evidence (the finding behind the severity rule and Impact-tactic techniques)'));
 const exp=el('div','toolbar');exp.append(btn('Export SVG',exportSvg),btn('Export JSON',exportJson));
 opts.append(filters,sevL,exp);
 const legend=el('p','muted eg-legend','Edges: solid = observed by MalTrace · dashed = documented by the report · dotted = inferred. Items under a category are only recorded in the report; that placement is not a causal link.');
 const stage=el('div','eg-stage');stage.tabIndex=0;stage.setAttribute('role','application');stage.setAttribute('aria-label',title+'. Drag to pan, scroll to zoom, arrow keys pan, plus and minus zoom.');
 const NS='http://www.w3.org/2000/svg',mk=(t,a={})=>{const n=document.createElementNS(NS,t);for(const k in a)n.setAttribute(k,a[k]);return n};
 const svg=mk('svg',{class:'eg-svg'}),g=mk('g');svg.append(g);stage.append(svg);
 const mini=mk('svg',{class:'eg-mini','aria-hidden':'true'}),miniG=mk('g'),miniView=mk('rect',{class:'eg-mini-view'});mini.append(miniG,miniView);stage.append(mini);
 const inspector=el('aside','eg-inspector');inspector.setAttribute('aria-label',title+' inspector');
 const list=el('details','eg-list');list.append(el('summary','','Show visible nodes as a list'));
 const body=el('div','eg-body');body.append(stage,inspector);
 wrap.append(bar,opts,legend,body,list);
 // layout: tree by first parent; depth columns, leaf order rows
 function layout(){
   const kids=new Map();for(const n of model.nodes.values())if(n.parent){const a=kids.get(n.parent.id)||[];a.push(n);kids.set(n.parent.id,a)}
   for(const [c] of egCats){const gid='g:'+c;if(!kids.has(gid))kids.set(gid,[])}
   kids.set('root',egCats.map(([c])=>model.nodes.get('g:'+c)));
   const pos=new Map();let row=0;const visible=[];
   const walk=(n,d)=>{
     if(n.cat!=='report'&&n.cat!=='group'&&st.hidden.has(n.cat))return;
     if(n.cat==='group'&&st.hidden.has(n.group))return;
     let ch=kids.get(n.id)||[];
     if(n.cat==='group'){const lim=st.shown.get(n.id)||egPage;n.more=Math.max(0,ch.length-lim);ch=st.collapsed.has(n.id)?[]:ch.slice(0,lim)}
     const start=row;visible.push(n);
     for(const c of ch)walk(c,d+1);
     if(n.cat==='group'&&n.more&&!st.collapsed.has(n.id)){const m={id:n.id+':more',cat:'more',group:n.id,label:'Load '+Math.min(egPage,n.more)+' more of '+n.more};visible.push(m);pos.set(m.id,{x:(d+1)*230,y:row*34});row++}
     if(row===start)row++;
     pos.set(n.id,{x:d*230,y:((start+row-1)/2)*34})};
   // a group's 'more' row is placed inside its span; keep the group centred on real children

   walk(model.nodes.get('root'),0);
   return {pos,visible,height:row*34,width:Math.max(...[...pos.values()].map(p=>p.x))+220};
 }
 const isHit=n=>st.query&&(n.label.toLowerCase().includes(st.query)||String(n.pid??'')===st.query);
 function draw(){
   st.layout=layout();const {pos,visible}=st.layout;g.replaceChildren();miniG.replaceChildren();
   const vis=new Set(visible.map(n=>n.id));
   for(const e of model.edges){if(!vis.has(e.from)||!vis.has(e.to))continue;
     const a=pos.get(e.from),b=pos.get(e.to),mx=(a.x+170+b.x)/2;
     g.append(mk('path',{d:`M${a.x+170},${a.y}C${mx},${a.y} ${mx},${b.y} ${b.x},${b.y}`,class:'eg-edge eg-'+e.cls+(e.extra?' eg-extra':'')}))}
   for(const n of visible){const p=pos.get(n.id);
     if(n.cat==='more'){const more=mk('g',{class:'eg-node eg-more',transform:`translate(${p.x},${p.y-11})`});more.append(mk('rect',{width:170,height:22,rx:6}));const mt=mk('text',{x:8,y:15});mt.textContent=n.label;more.append(mt);
       more.onclick=ev=>{ev.stopPropagation();st.shown.set(n.group,(st.shown.get(n.group)||egPage)+egPage);draw()};g.append(more);continue}
     const cls=['eg-node','eg-'+n.cat];if(n.id===st.selected)cls.push('eg-sel');if(isHit(n))cls.push('eg-hit');if(st.sev&&n.severity)cls.push('eg-sev');
     const m=match?.(n);if(m)cls.push('eg-'+m);
     const node=mk('g',{class:cls.join(' '),transform:`translate(${p.x},${p.y-13})`,'data-id':n.id});
     const tag=n.cat==='report'?'REPORT':n.cat==='group'?(st.collapsed.has(n.id)?'+':'−'):egCats.find(([c])=>c===n.cat)[2];
     let text=n.cat==='group'?n.label+' · '+(n.total?n.total+(n.direct<n.total?' ('+(n.total-n.direct)+' linked elsewhere)':''):'Evidence unavailable'):n.label;
     if(m==='shared')text='= '+text;
     node.append(mk('rect',{width:170,height:26,rx:6}));
     const t1=mk('text',{x:6,y:17,class:'eg-tag'});t1.textContent=tag;
     const t2=mk('text',{x:n.cat==='group'?20:(tag.length*6.5+12),y:17});const room=n.cat==='group'?26:24;t2.textContent=text.length>room?text.slice(0,room-1)+'…':text;
     const tt=mk('title');tt.textContent=text+(n.cat==='group'&&n.total?' (select to expand or collapse)':'');
     node.append(t1,t2,tt);node.onclick=ev=>{ev.stopPropagation();choose(n)};g.append(node);
     miniG.append(mk('rect',{x:p.x,y:p.y-6,width:170,height:12,class:'eg-mini-node'+(n.id===st.selected||isHit(n)?' on':'')}))}
   const W=st.layout.width+260,H=Math.max(st.layout.height,60)+40;mini.setAttribute('viewBox',`-10 -20 ${W} ${H}`);
   const hits=visible.filter(n=>n.cat!=='more'&&isHit(n)).length;
   status.textContent=visible.length+' nodes shown'+(st.query?' · '+hits+' match'+(hits===1?'':'es'):'')+(model.truncated?' · capped at '+egMaxPerCat+' per category':'');
   list.querySelector('ul')?.remove();const ul=el('ul');visible.filter(n=>n.cat!=='more').slice(0,400).forEach(n=>{const li=el('li');const b=el('button','link-button',(n.cat==='group'?'Category: ':'')+n.label);b.type='button';b.onclick=()=>choose(n);li.append(b);ul.append(li)});list.append(ul);
   apply();
 }
 function apply(){g.setAttribute('transform',`translate(${st.tx},${st.ty}) scale(${st.k})`);
   const r=stage.getBoundingClientRect();miniView.setAttribute('x',-st.tx/st.k);miniView.setAttribute('y',-st.ty/st.k);
   miniView.setAttribute('width',Math.max(1,r.width/st.k));miniView.setAttribute('height',Math.max(1,r.height/st.k))}
 function fit(){if(!st.layout)return;const r=stage.getBoundingClientRect();if(!r.width)return;
   const w=st.layout.width+200,h=st.layout.height+40;st.k=Math.min(1.4,Math.max(.15,Math.min(r.width/w,r.height/h)));
   st.tx=(r.width-w*st.k)/2+10;st.ty=(r.height-h*st.k)/2+24*st.k;apply()}
 function zoom(f,cx,cy){const r=stage.getBoundingClientRect();cx??=r.width/2;cy??=r.height/2;
   const k=Math.min(3,Math.max(.1,st.k*f));st.tx=cx-(cx-st.tx)*k/st.k;st.ty=cy-(cy-st.ty)*k/st.k;st.k=k;apply()}
 function center(id){const p=st.layout?.pos.get(id);if(!p)return;const r=stage.getBoundingClientRect();st.tx=r.width/2-(p.x+85)*st.k;st.ty=r.height/2-p.y*st.k;apply()}
 function reveal(n){let p=n;for(let i=0;p&&i<64;i++){if(p.cat!=='group'&&p.cat!=='report'){st.hidden.delete(p.cat)}const parent=p.parent?model.nodes.get(p.parent.id):null;
   if(parent?.cat==='group'){st.collapsed.delete(parent.id);const kids=[...model.nodes.values()].filter(x=>x.parent?.id===parent.id);const i2=kids.indexOf(p);if(i2>=(st.shown.get(parent.id)||egPage))st.shown.set(parent.id,i2+1)}p=parent}}
 function find(step){const all=[...model.nodes.values()].filter(n=>n.cat!=='group'&&isHit(n));if(!all.length){status.textContent='No node matches "'+search.value+'".';return}
   st.hit=(st.hit+step+all.length)%all.length;const n=all[st.hit];reveal(n);st.selected=n.id;draw();center(n.id);inspect(n);onSelect?.(n);status.textContent='Match '+(st.hit+1)+' of '+all.length+': '+n.label}
 function choose(n,fromSync=false){
   if(n.cat==='group'){st.collapsed.has(n.id)?st.collapsed.delete(n.id):st.collapsed.add(n.id);draw();center(n.id);return}
   st.selected=n.id;draw();inspect(n);if(!fromSync)onSelect?.(n)}
 function inspect(n){
   inspector.replaceChildren(el('h4','',n.label));
   const dl=el('dl','detail-list');const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',String(v)));dl.append(d)};
   row('Category',n.cat==='report'?'Report':egCats.find(([c])=>c===n.cat)?.[1]||n.cat);
   row('Source report',model.nodes.get('root').label);
   row('Timestamp',n.time||'Not recorded');
   if(n.source&&n.source!==n.evidence)row('Source field',n.source);
   for(const [k,v] of n.fields||[])row(k,v);
   inspector.append(dl);
   if(n.evidence)inspector.append(el('h5','','Report excerpt'),el('pre','evidence-excerpt',n.evidence));
   if(n.note)inspector.append(el('p','muted',n.note));
   const m=match?.(n);if(m)inspector.append(el('p',m==='shared'?'':'sb-unavailable',m==='shared'?'Also present in the other report.':'Not present in the other report. That can mean it was not observed there, not that it is absent.'));
   inspector.append(el('h5','','Relationships'));
   const rel=model.edges.filter(e=>e.from===n.id||e.to===n.id);const ul=el('ul');
   for(const e of rel){const other=model.nodes.get(e.from===n.id?e.to:e.from);const li=el('li');
     li.append(el('span','xc xc-'+e.cls,egRelLabel[e.cls]),document.createTextNode(' '+(e.from===n.id?'→ ':'← ')));
     const b=el('button','link-button',other.label);b.type='button';b.onclick=()=>{reveal(other);choose(other)};li.append(b,el('div','muted',e.why));ul.append(li)}
   inspector.append(rel.length?ul:el('p','muted','No relationships recorded.'));
 }
 // pointer pan, wheel zoom, keyboard
 let drag=null;
 stage.addEventListener('pointerdown',e=>{if(e.target.closest('.eg-node'))return;drag={x:e.clientX,y:e.clientY,tx:st.tx,ty:st.ty};stage.setPointerCapture(e.pointerId)});
 stage.addEventListener('pointermove',e=>{if(!drag)return;st.tx=drag.tx+e.clientX-drag.x;st.ty=drag.ty+e.clientY-drag.y;apply()});
 stage.addEventListener('pointerup',()=>{drag=null});stage.addEventListener('pointercancel',()=>{drag=null});
 stage.addEventListener('wheel',e=>{e.preventDefault();const r=stage.getBoundingClientRect();zoom(e.deltaY<0?1.15:.87,e.clientX-r.left,e.clientY-r.top)},{passive:false});
 stage.addEventListener('keydown',e=>{const d={ArrowLeft:[40,0],ArrowRight:[-40,0],ArrowUp:[0,40],ArrowDown:[0,-40]}[e.key];
   if(d){e.preventDefault();st.tx+=d[0];st.ty+=d[1];apply()}else if(e.key==='+'||e.key==='='){zoom(1.2)}else if(e.key==='-'){zoom(.83)}});
 mini.addEventListener('click',e=>{const r=mini.getBoundingClientRect(),vb=mini.viewBox.baseVal;const x=vb.x+(e.clientX-r.left)/r.width*vb.width,y=vb.y+(e.clientY-r.top)/r.height*vb.height;
   const sr=stage.getBoundingClientRect();st.tx=sr.width/2-x*st.k;st.ty=sr.height/2-y*st.k;apply()});
 document.addEventListener('fullscreenchange',()=>{if(wrap.isConnected)requestAnimationFrame(fit)});
 function exportJson(){download({schema:'maltrace/evidence-graph-v1',generatedAt:new Date().toISOString(),report:model.nodes.get('root').label,
   relationshipClasses:{observed:'observed by MalTrace',documented:'recorded by the report',inferred:'derived by MalTrace from text or mappings'},
   nodes:[...model.nodes.values()].filter(n=>n.cat!=='group').map(n=>({id:n.id,category:n.cat,label:n.label,time:n.time||null,source:n.source||null,evidenceClass:n.evidenceClass||null})),
   edges:model.edges.filter(e=>!e.from.startsWith('g:')&&!e.to.startsWith('g:')&&e.from!=='root').map(e=>({from:e.from,to:e.to,class:e.cls,why:e.why,source:e.path||null}))},'maltrace-evidence-graph.json')}
 function exportSvg(){const copy=svg.cloneNode(true);copy.setAttribute('xmlns',NS);const b=st.layout;copy.setAttribute('viewBox',`-10 -20 ${b.width+260} ${b.height+40}`);
   copy.querySelector('g').removeAttribute('transform');
   const style=document.createElementNS(NS,'style');style.textContent='text{font:12px sans-serif;fill:#eef3f8}.eg-tag{font-weight:700;fill:#adbaca}rect{fill:#131d2a;stroke:#2a3b50}.eg-edge{fill:none;stroke:#7d8ea3}.eg-documented{stroke-dasharray:6 4}.eg-inferred{stroke-dasharray:2 4}.eg-sel rect,.eg-hit rect{stroke:#7ef0ce;stroke-width:2}.eg-sev rect{stroke:#ffd59c;stroke-width:3}';
   copy.prepend(style);const url=URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(copy)],{type:'image/svg+xml'}));
   const a=el('a');a.href=url;a.download='maltrace-evidence-graph.svg';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
 inspector.append(el('p','muted','Select a node to inspect its evidence and relationships. Select a category to expand or collapse it.'));
 draw();requestAnimationFrame(fit);
 return {el:wrap,model,select:id=>{const n=model.nodes.get(id);if(n){reveal(n);choose(n,true);center(n.id)}},byKey:key=>[...model.nodes.values()].find(n=>n.key===key),fit};
}

// ---------- comparison ----------
function egComparePanel(query,ref){
 const box=el('section','compare-block');box.id='evidence-graph-compare';
 box.append(cmpHeading('Evidence graph comparison'),el('p','muted','Both reports as evidence graphs. "=" marks items present in both reports (same category and value); items without it appear only on that side. Selecting an item selects its match in the other graph.'));
 const go=el('button','button','Show evidence graphs');go.type='button';box.append(go);
 go.onclick=()=>{go.remove();
   const a=egModel(query),b=egModel(ref);
   const keysA=new Set([...a.nodes.values()].map(n=>n.key)),keysB=new Set([...b.nodes.values()].map(n=>n.key));
   const mark=other=>n=>n.cat==='report'||n.cat==='group'?null:other.has(n.key)?'shared':'unique';
   let va,vb;
   va=egView(a,{title:'Sample evidence graph',compact:true,match:mark(keysB),onSelect:n=>{const m=vb.byKey(n.key);m?vb.select(m.id):null}});
   vb=egView(b,{title:'Reference evidence graph',compact:true,match:mark(keysA),onSelect:n=>{const m=va.byKey(n.key);m?va.select(m.id):null}});
   const unavailable=egCats.filter(([c])=>a.available[c]!==b.available[c]).map(([,l])=>l);
   const grid=el('div','eg-compare');
   const side=(label,v)=>{const s=el('div');s.append(el('h4','',label),v.el);return s};
   grid.append(side(typeof reportLabel==='function'&&!query.demo?reportLabel(query):query.name,va),side(typeof reportLabel==='function'&&!ref.demo?reportLabel(ref):ref.name,vb));
   const shared=[...keysA].filter(k=>keysB.has(k)&&!k.startsWith('group:')&&k!=='report').length;
   box.append(el('p','',shared+' items in both graphs.'+(unavailable.length?' Evidence available on one side only: '+unavailable.join(', ')+'.':'')),grid);
   requestAnimationFrame(()=>{va.fit();vb.fit()});
 };
 return box;
}
