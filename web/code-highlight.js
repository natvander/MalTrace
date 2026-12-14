'use strict';
// V48 code comparison highlighting: a side-by-side Assembly / Decompiled C viewer with line-level evidence colors
// (Wireshark-style coloring rules, like the V47 tactic colors). A color comes only from an association that already
// exists: aligned identical lines, aligned lines that differ only in constants, a finding or ATT&CK technique that both
// sides document, or Ghidra's own pseudocode-to-instruction mapping. Nothing is inferred from visual similarity alone
// and no code is generated: a side without code says so.

const codeHlKey='maltrace.code.highlight.v1';
const codeHlLabels={exact:'Exact match',partial:'Partial match',related:'Related documented evidence',unique:'Unique evidence',none:'Unmatched or unavailable',blank:'Blank or comment line'};
const codeHlGlyph={exact:'=',partial:'≈',related:'↔',unique:'◆',none:'·',blank:''};
const codeHlMatched=new Set(['exact','partial','related']);
function codeHlLoad(){
 // V50: "both" (Assembly + C) is the default. Before V50 "assembly" was also stored when it was only the default, so it is
 // honored only from a V50 record (v:2); an explicit Decompiled C choice is kept.
 try{const v=JSON.parse(localStorage.getItem(codeHlKey)||'{}')||{};
   return {on:v.on!==false,filter:v.filter==='matched'?'matched':'all',tab:v.tab==='c'||v.tab==='both'?v.tab:v.tab==='assembly'&&v.v===2?'assembly':'both'}}
 catch{return {on:true,filter:'all',tab:'both'}}
}
const codeHlPrefs=codeHlLoad();
const codeHlViewers=new Set();let codeHlSeq=0;
// Saves the preferences; live=true re-applies highlighting and the line filter in every open viewer.
function codeHlStore(live){
 try{localStorage.setItem(codeHlKey,JSON.stringify({...codeHlPrefs,v:2}))}catch{}
 if(live)for(const v of [...codeHlViewers]){if(!v.root.isConnected)codeHlViewers.delete(v);else v.apply()}
}
function codeHlIcon(name){
 const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('class','ph-icon');s.setAttribute('aria-hidden','true');s.setAttribute('viewBox','0 0 256 256');
 const u=document.createElementNS('http://www.w3.org/2000/svg','use');u.setAttribute('href','#ph-'+name);s.append(u);return s;
}

// Syntax colors (always on; independent of evidence highlighting). Text is only ever set as textContent.
const codeHlAsmTok=/(;.*$)|("(?:[^"\\]|\\.)*")|(\b0x[0-9a-f]+\b|\b\d+\b)|(\b(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|[abcd][lh]|r(?:[89]|1[0-5])[dwb]?|[xy]mm\d{1,2}|[cdefgs]s)\b)/gi;
const codeHlCTok=/(\/\/.*$|\/\*.*?(?:\*\/|$))|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b(?:0x[0-9a-f]+|\d+)[ul]*\b)|(\b(?:if|else|for|while|do|return|switch|case|break|continue|goto|default|sizeof|static|const|struct|union|enum|typedef|void|int|char|short|long|unsigned|signed|float|double|bool|BOOL|BYTE|WORD|DWORD|QWORD|HANDLE|LPCWSTR|LPCSTR|LPWSTR|LPSTR|LPVOID|NULL|true|false|undefined\d*|uint|ulonglong|longlong)\b)|(\b[A-Za-z_]\w*(?=\s*\())/g;
function codeHlSyntax(text,lang,into,lead=true){
 let rest=text;
 if(lang==='asm'&&lead){
   const m=rest.match(/^(\s*)([@.$\w]+:)?(\s*)([a-z][a-z0-9.]*\b)?/i);
   if(m&&m[0]){into.append(m[1]);if(m[2])into.append(el('span','syn-label',m[2]));into.append(m[3]);if(m[4])into.append(el('span','syn-op',m[4]));rest=rest.slice(m[0].length)}
 }
 const re=lang==='asm'?codeHlAsmTok:codeHlCTok,kinds=lang==='asm'?['cm','str','num','reg']:['cm','str','num','kw','fn'];
 re.lastIndex=0;let last=0,t;
 while((t=re.exec(rest))){
   if(!t[0]){re.lastIndex++;continue}
   if(t.index>last)into.append(rest.slice(last,t.index));
   into.append(el('span','syn-'+kinds[t.slice(1).findIndex(Boolean)],t[0]));last=re.lastIndex;
 }
 if(last<rest.length)into.append(rest.slice(last));
}
// A partial or changed line marks the part that differs from its aligned counterpart.
// Comments are ignored by the matching, so only the code part is marked; the comment is shown unmarked.
const codeHlSplit=(t,lang)=>{const i=t.indexOf(lang==='asm'?';':'//');return i<0?[t,'']:[t.slice(0,i),t.slice(i)]};
function codeHlCode(full,lang,other,mark){
 const code=el('code','cv-code');
 if(!mark||typeof other!=='string'||other===full){codeHlSyntax(full,lang,code);return code}
 const [text,comment]=codeHlSplit(full,lang);other=codeHlSplit(other,lang)[0];
 const tail=text.length-text.trimEnd().length;other=other.trimEnd();
 const body=text.slice(0,text.length-tail);
 codeHlDelta(body,lang,other,code);
 if(tail||comment)codeHlSyntax(text.slice(body.length)+comment,lang,code,false);
 return code;
}
function codeHlDelta(text,lang,other,code){
 let s=0,e=0;const n=Math.min(text.length,other.length);
 while(s<n&&text[s]===other[s])s++;
 while(e<n-s&&text[text.length-e-1]===other[other.length-e-1])e++;
 codeHlSyntax(text.slice(0,s),lang,code);
 const d=text.slice(s,text.length-e);
 if(d){const mk=el('mark','code-change');codeHlSyntax(d,lang,mk,s===0);code.append(mk)}
 if(e)codeHlSyntax(text.slice(text.length-e),lang,code,false);
 return code;
}
function codeHlReveal(sc,line){
 if(!sc||!line)return;
 const top=line.offsetTop,h=line.offsetHeight;
 if(top<sc.scrollTop||top+h>sc.scrollTop+sc.clientHeight)sc.scrollTop=Math.max(0,top-sc.clientHeight/2+h/2);
}

/* spec = {label, sides:[{owner,fn,address,source,note,tag}] ×2,
           tabs:{assembly:{rows:[{a:line|null,b:line|null}],missing:{a,b}}, c:{...}}, context:Node|null, onLine(side,line,tab,api)}
   line = {n, addr, text, cls: exact|partial|related|unique|none|blank, why, other, change, mapped} */
const codeHlModes=[['both','Assembly + C','columns'],['assembly','Assembly','binary'],['c','Decompiled C','file-code']];
function codeHlViewer(spec){
 const id='cv'+(++codeHlSeq);
 const root=el('section','code-viewer');root.setAttribute('aria-label',spec.label||'Code comparison');
 const state={tab:codeHlPrefs.tab,selected:-1,cursor:-1,query:'',hit:-1};
 // flat lists every displayed row of every shown block (Assembly, then C); row indices below are positions in flat.
 let lines=[[],[]],flat=[],matches=[],hits=[],note='';
 const bar=el('div','cv-toolbar');
 const tabs=el('div','cv-tabs');tabs.setAttribute('role','tablist');tabs.setAttribute('aria-label','Code view');
 const tabBtn={};
 const setTab=k=>{state.tab=k;codeHlPrefs.tab=k;codeHlStore(false);state.selected=state.cursor=state.hit=-1;note='';detail.replaceChildren();render()};
 for(const [k,label,icon] of codeHlModes){
   const b=el('button','button subtle cv-tab');b.type='button';b.id=id+'-tab-'+k;b.setAttribute('role','tab');b.setAttribute('aria-controls',id+'-panel');
   b.append(codeHlIcon(icon),document.createTextNode(' '+label));b.onclick=()=>{if(state.tab!==k)setTab(k)};tabBtn[k]=b;tabs.append(b);
 }
 tabs.onkeydown=e=>{if(e.key!=='ArrowLeft'&&e.key!=='ArrowRight')return;e.preventDefault();
   const i=codeHlModes.findIndex(([k])=>k===state.tab),k=codeHlModes[(i+(e.key==='ArrowRight'?1:codeHlModes.length-1))%codeHlModes.length][0];setTab(k);tabBtn[k].focus()};
 const toggle=el('button','button subtle cv-toggle');toggle.type='button';
 toggle.onclick=()=>{codeHlPrefs.on=!codeHlPrefs.on;codeHlStore(true)};
 const filter=el('select','cv-filter');filter.setAttribute('aria-label','Lines to show');
 filter.append(new Option('Show all code','all'),new Option('Show matched evidence only','matched'));
 filter.onchange=()=>{codeHlPrefs.filter=filter.value;codeHlStore(true)};
 const iconBtn=(icon,label)=>{const b=el('button','button subtle cv-icon');b.type='button';b.setAttribute('aria-label',label);b.title=label;b.append(codeHlIcon(icon));return b};
 const prev=iconBtn('caret-up','Previous match'),next=iconBtn('caret-down','Next match');
 prev.onclick=()=>step(-1);next.onclick=()=>step(1);
 const search=el('input','cv-search');search.type='search';search.placeholder='Search code';search.setAttribute('aria-label','Search displayed code');
 search.oninput=()=>{state.query=search.value.trim().toLowerCase();state.hit=-1;note='';applySearch();showStatus()};
 search.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();jump(e.shiftKey?-1:1)}};
 const full=iconBtn('corners-out','Expand code viewer');
 const isFull=()=>document.fullscreenElement===root||root.classList.contains('cv-expanded');
 const updateFull=()=>{const on=isFull();full.setAttribute('aria-pressed',String(on));const t=on?'Exit full screen':'Expand code viewer';full.setAttribute('aria-label',t);full.title=t};
 full.onclick=async()=>{
   if(document.fullscreenElement===root){try{await document.exitFullscreen()}catch{}return}
   if(root.classList.contains('cv-expanded')){root.classList.remove('cv-expanded');updateFull();return}
   try{if(root.requestFullscreen){await root.requestFullscreen();return}}catch{}
   root.classList.add('cv-expanded');updateFull();
 };
 root.addEventListener('fullscreenchange',updateFull);
 root.addEventListener('keydown',e=>{if(e.key==='Escape'&&root.classList.contains('cv-expanded')){root.classList.remove('cv-expanded');updateFull();full.focus()}});
 bar.append(tabs,toggle,filter,prev,next,search,full);
 const legend=el('ul','cv-legend');legend.setAttribute('aria-label','Highlight colors');
 for(const k of ['exact','partial','related','unique','none']){const li=el('li');li.dataset.hl=k;li.append(el('span','cv-swatch',codeHlGlyph[k]),document.createTextNode(codeHlLabels[k]));legend.append(li)}
 const basis=el('p','cv-basis','Colors compare code text. A match is textual alignment, not verified equivalent behavior.');
 const status=el('p','cv-status');status.setAttribute('role','status');
 const panel=el('div','cv-blocks');panel.id=id+'-panel';panel.setAttribute('role','tabpanel');
 const detail=el('div','cv-detail');detail.setAttribute('aria-live','polite');
 root.append(bar,legend,basis,status,panel,detail);if(spec.context)root.append(spec.context);
 const blocks=()=>state.tab==='both'?['assembly','c']:[state.tab];
 const rows=()=>flat.map(f=>f.r);
 const isMatch=r=>codeHlMatched.has(r.a?.cls)||codeHlMatched.has(r.b?.cls);
 const visible=i=>!(lines[0][i]||lines[1][i])?.classList.contains('cv-hidden');

 function render(){
   for(const k in tabBtn){const on=k===state.tab;tabBtn[k].setAttribute('aria-selected',String(on));tabBtn[k].tabIndex=on?0:-1}
   panel.setAttribute('aria-labelledby',tabBtn[state.tab].id);
   panel.replaceChildren();lines=[[],[]];flat=[];
   blocks().forEach((tab,bi)=>{
     const t=spec.tabs[tab],lang=tab==='c'?'c':'asm',start=flat.length,sc2=[];
     const block=el('div','cv-block');block.dataset.tab=tab;
     if(state.tab==='both')block.append(el('h5','cv-block-title',tab==='c'?'Decompiled C':'Assembly'));
     const panes=el('div','cv-panes');
     t.rows.forEach(r=>flat.push({r,tab,sc:sc2}));
     spec.sides.forEach((s,si)=>{
       const side=si?'b':'a',pane=el('div','cv-pane code-side');pane.dataset.side=side;
       const head=el('div','cv-pane-head');head.append(el('h5','code-owner',s.owner));
       // The second block repeats only the owner: function, source and labels are already shown above it.
       if(!bi){
         const meta=el('p','cv-meta');
         if(s.fn)meta.append(el('strong','',s.fn));
         if(s.address)meta.append(document.createTextNode(' · '),el('span','mono',s.address));
         if(s.source)meta.append(document.createTextNode((s.fn||s.address?' · ':'')+s.source));
         head.append(meta);if(s.tag)head.append(s.tag.cloneNode(true));if(s.note)head.append(el('p','code-flag',s.note));
       }
       pane.append(head);
       const missing=t.missing?.[side];
       if(missing)pane.append(el('p','sb-unavailable cv-missing',missing));
       else{
         const sc=el('div','cv-scroll '+(lang==='c'?'code-c':'code-asm'));sc.tabIndex=0;
         if(t.rows.some(r=>r[side]?.addr))sc.classList.add('has-addr');
         sc.setAttribute('aria-label',s.owner+' '+(lang==='c'?'decompiled C':'assembly'));
         t.rows.forEach((row,j)=>{
           const i=start+j,L=row[side],d=el('div','cv-line');d.dataset.row=i;
           if(!L){d.classList.add('cv-gap');d.append(el('span','cv-mark'),el('span','cv-ln'),el('span','cv-addr'),el('code','cv-code'))}
           else{
             d.dataset.hl=L.cls;d.title=codeHlLabels[L.cls]+(L.why?': '+L.why:'');
             const mk=el('span','cv-mark',codeHlGlyph[L.cls]);mk.setAttribute('aria-hidden','true');
             d.append(mk,el('span','cv-ln',String(L.n)),el('span','cv-addr',L.addr||''),codeHlCode(L.text,lang,L.other,L.cls==='partial'||L.change));
             d.onclick=()=>select(i,side);
           }
           sc.append(d);lines[si][i]=d;
         });
         pane.append(sc);sc2[si]=sc;
       }
       panes.append(pane);
     });
     if(sc2[0]&&sc2[1]){
       // Rows are aligned and equally tall, so both sides scroll together line for line.
       let lock=null,timer=0;
       const link=(x,y)=>x.addEventListener('scroll',()=>{if(lock&&lock!==x)return;lock=x;y.scrollTop=x.scrollTop;clearTimeout(timer);timer=setTimeout(()=>{lock=null},90)},{passive:true});
       link(sc2[0],sc2[1]);link(sc2[1],sc2[0]);
     }
     block.append(panes);panel.append(block);
   });
   apply();
 }
 function apply(){
   const on=codeHlPrefs.on;root.classList.toggle('cv-off',!on);
   toggle.setAttribute('aria-pressed',String(on));toggle.replaceChildren(codeHlIcon('git-diff'),document.createTextNode(' Highlighting '+(on?'on':'off')));
   filter.value=codeHlPrefs.filter;filter.disabled=!on;legend.hidden=basis.hidden=!on;
   const only=on&&codeHlPrefs.filter==='matched';
   rows().forEach((r,i)=>{const hide=only&&!isMatch(r);for(const s of [0,1])lines[s][i]?.classList.toggle('cv-hidden',hide)});
   matches=rows().map((r,i)=>i).filter(i=>isMatch(rows()[i])&&visible(i));
   prev.disabled=next.disabled=!on||!matches.length;
   panel.querySelector('.cv-empty')?.remove();
   if(only&&!matches.length&&rows().length)panel.prepend(el('p','cv-empty muted','No matched evidence in this view. Choose "Show all code" to see every line.'));
   applySearch();showStatus();
 }
 function applySearch(){
   hits=[];const q=state.query;
   rows().forEach((r,i)=>{
     let any=false;
     ['a','b'].forEach((s,si)=>{const h=!!q&&!!r[s]&&visible(i)&&r[s].text.toLowerCase().includes(q);lines[si][i]?.classList.toggle('cv-hit',h);any=any||h});
     if(any)hits.push(i);
   });
 }
 function showStatus(){
   const parts=[];
   if(codeHlPrefs.on){
     const n={exact:0,partial:0,related:0,unique:0,none:0};
     for(const r of rows())for(const s of ['a','b'])if(r[s]&&r[s].cls in n)n[r[s].cls]++;
     parts.push('Lines on both sides: '+n.exact+' exact · '+n.partial+' partial · '+n.related+' related · '+n.unique+' unique · '+n.none+' unmatched');
   }else parts.push('Highlighting off: syntax colors only.');
   if(state.query)parts.push(hits.length+' matching line'+(hits.length===1?'':'s')+' for “'+search.value.trim()+'”');
   if(note)parts.push(note);
   status.textContent=parts.join(' · ');
 }
 function select(i,side){
   const r=rows()[i];if(!r)return;
   for(const s of [0,1])for(const d of lines[s])d?.classList.remove('cv-selected','code-mapped');
   for(const s of [0,1])lines[s][i]?.classList.add('cv-selected');
   state.selected=i;
   const me=side==='a'?0:1,ot=1-me,L=r[side],O=r[side==='a'?'b':'a'];
   const f=flat[i];
   codeHlReveal(f.sc[me],lines[me][i]);
   if(O)codeHlReveal(f.sc[ot],lines[ot][i]);
   detail.replaceChildren();if(!L)return;
   const p=el('p');p.append(el('strong','',spec.sides[me].owner+' line '+L.n+(L.addr?' · '+L.addr:'')));
    if(codeHlPrefs.on)p.append(document.createTextNode(' · '+codeHlLabels[L.cls]+(L.why?'. '+L.why:'')));
    detail.append(p);
    if(codeHlPrefs.on){
      const quality={exact:'Exact textual match',partial:'Partial textual match',related:'Documented association',
        unique:'No counterpart reported',none:O?'Insufficient evidence for a match':'Counterpart unavailable'};
      if(quality[L.cls])detail.append(el('p','muted',quality[L.cls]+'. Textual alignment does not establish equivalent behavior.'));
    }
   detail.append(el('p','muted',O?'Counterpart: '+spec.sides[ot].owner+' line '+O.n+(O.addr?' · '+O.addr:'')+(codeHlPrefs.on?' ('+codeHlLabels[O.cls].toLowerCase()+')':'')+', scrolled into view.':'No line-level counterpart in '+spec.sides[ot].owner+'.'));
    const extra=spec.onLine?.(side,L,f.tab,api);if(extra)detail.append(extra);
    if(L.text.trim())detail.append(invBookmark({kind:f.tab==='c'?'Decompiled C':'Assembly',
      title:[spec.sides[me].owner,spec.sides[me].fn,'line '+L.n].filter(Boolean).join(' · '),
      reference:[L.addr,spec.sides[me].fn].filter(Boolean).join(' · '),locator:[f.tab,L.n,L.addr].join(':'),
      detail:L.text,source:spec.sides[me].source,classification:spec.sides[me].note?'Synthetic':codeHlLabels[L.cls],
      route:spec.finding?'#compare-title':'#code-evidence',side,finding:spec.finding,peer:invLocation(spec.peer)},spec.query));
 }
 function step(d){
   if(!matches.length)return;
   let pos=matches.indexOf(state.cursor);
   if(pos<0){pos=state.selected<0?-1:d>0?matches.findIndex(i=>i>state.selected):matches.findLastIndex(i=>i<state.selected);if(pos<0)pos=d>0?0:matches.length-1}
   else pos=(pos+d+matches.length)%matches.length;
   const i=matches[pos],r=rows()[i];state.cursor=i;
   note='Match '+(pos+1)+' of '+matches.length;
   select(i,codeHlMatched.has(r.a?.cls)?'a':'b');showStatus();
 }
 function jump(d){
   if(!hits.length)return;
   state.hit=state.hit<0?(d>0?0:hits.length-1):(state.hit+d+hits.length)%hits.length;
   const i=hits[state.hit],r=rows()[i];const q=state.query;
   note='Result '+(state.hit+1)+' of '+hits.length;
   select(i,r.a&&r.a.text.toLowerCase().includes(q)?'a':'b');showStatus();
 }
 // Marks lines on one side whose instruction address is in the set (used by Ghidra's pseudocode mapping).
 function markAddresses(side,set){
   const si=side==='a'?0:1;let first=null;
   let sc=null;
   flat.forEach((f,i)=>{const r=f.r,on=f.tab==='assembly'&&!!r[side]&&set.has(r[side].address);lines[si][i]?.classList.toggle('code-mapped',on);if(on&&!first){first=lines[si][i];sc=f.sc[si]}});
   if(first){codeHlReveal(sc,first);first.tabIndex=-1;first.focus({preventScroll:true})}
   return !!first;
 }
  // setTab only switches when the requested code is not already on screen (Assembly + C shows both).
  const api={root,apply,setTab:k=>{if(!blocks().includes(k))setTab(k)},select,markAddresses,detail,locate(entry){
    const tab=entry.kind==='Assembly'?'assembly':'c';
    const side=entry.side||'a', rows=spec.tabs[tab]?.rows||[];
    if(entry.finding&&spec.finding!==entry.finding)return false;
    const index=rows.findIndex(row=>row[side]&&[tab,row[side].n,row[side].addr].join(':')===entry.locator&&row[side].text===entry.detail);
    if(index<0)return false;
    if(!blocks().includes(tab))setTab(tab);
    select(flat.findIndex(f=>f.tab===tab)+index,side);root.scrollIntoView({block:'center'});return true;
  }};
  codeHlViewers.add(api);
  // Wait for the caller to mount its new view before dropping references to detached listings.
  queueMicrotask(()=>{for(const viewer of codeHlViewers)if(!viewer.root.isConnected)codeHlViewers.delete(viewer)});
 render();updateFull();
  return root;
}
function codeHlLocateInvestigation(entry){
  for(const viewer of [...codeHlViewers].reverse())if(viewer.root.isConnected&&viewer.root.getClientRects().length&&viewer.locate(entry))return true;
  return false;
}

/* Ghidra Code Evidence: two functions the analyst chose by RVA, aligned by compareCode() in compare-ui.js. */
function codeHlGhidraSpec(cmp){
 const {a,b,diff,demo}=cmp;
 const asmCls={'Exact text':'exact','Similar instruction shape':'partial'};
 const asmWhy={'Exact text':'Identical instruction text at the aligned position.','Similar instruction shape':'Same instruction after normalizing register names and nearby branch targets; immediate constants are compared exactly.',
   'Changed operands':'Aligned by mnemonic only; operands differ. Not counted as a match.','Only on one side':'No aligned counterpart in the other function.'};
 const asm=diff.asm.map(({x,y,kind})=>{
   const mk=(r,o)=>r&&{n:r.line,addr:'0x'+r.address,address:r.address,text:r.text,cls:asmCls[kind]||'none',why:asmWhy[kind],other:o?.text,change:kind==='Changed operands'};
   return {a:mk(x,y),b:mk(y,x)};
 });
 const cWhy={'Exact text':'Identical pseudocode text at the aligned position.','Changed pseudocode':'Same statement after replacing numeric constants; the constants differ.','Only on one side':'No aligned counterpart in the other function.'};
 const c=diff.pse.map(({x,y,kind})=>{
   const mk=(r,o)=>r&&{n:r.line,addr:r.addresses.length?'0x'+r.addresses[0]+(r.addresses.length>1?' +'+(r.addresses.length-1):''):'',mapped:r.addresses,text:r.text,
     cls:!r.text.trim()?'blank':kind==='Exact text'?'exact':kind==='Changed pseudocode'?'partial':'none',why:!r.text.trim()?'':cWhy[kind],other:o?.text};
   return {a:mk(x,y),b:mk(y,x)};
 });
 // Related evidence through Ghidra's documented line-to-instruction mapping.
 for(const s of ['a','b']){
   const good=L=>L&&(L.cls==='exact'||L.cls==='partial');
   const asmHit=new Set(asm.filter(r=>good(r[s])).map(r=>r[s].address)),cHit=new Map();
   for(const r of c)if(good(r[s]))for(const ad of r[s].mapped)if(!cHit.has(ad))cHit.set(ad,r[s].n);
   for(const r of c){const L=r[s];if(L?.cls!=='none')continue;const hit=L.mapped.filter(ad=>asmHit.has(ad));
     if(hit.length){L.cls='related';L.why='Ghidra maps this line to matched instruction'+(hit.length>1?'s ':' ')+hit.map(x=>'0x'+x).join(', ')+'; the line itself has no aligned counterpart.'}}
   for(const r of asm){const L=r[s];if(L?.cls==='none'&&cHit.has(L.address)){L.cls='related';L.why='Ghidra maps this instruction to pseudocode line '+cHit.get(L.address)+', which has an exact or partial match. '+L.why}}
 }
 const side=(x,tag)=>({owner:tag+' · '+x.file,fn:x.name,address:'VA 0x'+x.start,
   source:demo?'Illustrative code demo':'Local Ghidra export · selected RVA '+x.raw+(x.partial?' · analysis incomplete':'')+(x.truncated?' · bounded view':''),
   note:demo?'Simulated snippet written for this demo, not decompiled from a file.':null});
 const miss=(x,k,word)=>x[k].length?null:'Code evidence unavailable: Ghidra returned no '+word+' for this function.';
 const ctx=el('dl','detail-list cv-context');
 const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));ctx.append(d)};
 row('Comparison finding','None recorded. These functions were chosen by RVA, not linked to a report finding.');
 row('ATT&CK association','No documented association for these functions.');
 row('Evidence references','None: the code comes from '+(demo?'the built-in illustrative demo.':'local Ghidra analysis of the two selected files.'));
 row('How lines are colored','Instruction alignment (exact text or normalized shape) and Ghidra\'s pseudocode-to-instruction mapping. Visual resemblance alone never colors a line.');
 return {label:'Function inspection',sides:[side(a,'A'),side(b,'B')],context:ctx,
   tabs:{assembly:{rows:asm,missing:{a:miss(a,'assembly','instructions'),b:miss(b,'assembly','instructions')}},c:{rows:c,missing:{a:miss(a,'pseudocode','pseudocode'),b:miss(b,'pseudocode','pseudocode')}}},
   onLine:(s,L,tab,api)=>{
     if(tab!=='c')return null;
     if(!L.mapped?.length)return el('p','muted','Ghidra maps no instruction to this pseudocode line.');
     const box=el('p','cv-actions'),btn=el('button','button subtle evidence-jump','Show mapped assembly');btn.type='button';
     btn.setAttribute('aria-label','Show mapped assembly for '+s.toUpperCase()+' line '+L.n);
     btn.onclick=()=>{
       const set=new Set(L.mapped),n=L.n;api.setTab('assembly');
       const ok=api.markAddresses(s,set);
       api.detail.replaceChildren(el('p','',ok?'Mapped '+s.toUpperCase()+' pseudocode line '+n+' to '+L.mapped.map(x=>'0x'+x).join(', ')+'.':'Mapped addresses are outside the displayed assembly snippet.'));
     };
     box.append(btn,el('small','muted',' VA '+L.mapped.map(x=>'0x'+x).join(', ')));return box;
   }};
}

/* Report code excerpts (finding.code) for one finding in two reports, or a report beside an ATT&CK public profile. */
function codeHlExcerptLines(text){
 return String(text||'').split('\n').map((raw,i)=>{const m=raw.match(/^\s*(?:0x)?([0-9a-f]{6,16})(?:\s+|:\s*)(?=\S)/i);return {n:i+1,addr:m?'0x'+m[1].toLowerCase():'',address:m?m[1].toLowerCase():'',text:m?raw.slice(m[0].length):raw}});
}
const codeHlNorm={asm:t=>t.replace(/;.*$/,'').replace(/\s+/g,' ').trim().toLowerCase(),c:t=>t.replace(/\/\/.*$/,'').replace(/\s+/g,' ').trim()};
const codeHlShape=t=>t.replace(/\b(?:0x[0-9a-f]+|\d+)[ul]*\b/gi,'#');
function codeHlAlign(la,lb,lang){
 const N=codeHlNorm[lang],prep=l=>{const n=N(l.text);return {l,n,s:codeHlShape(n),m:lang==='asm'?n.split(' ')[0]:null}};
 const A=la.map(prep),B=lb.map(prep);
 const kind=(x,y)=>!x.n||!y.n?0:x.n===y.n?5:x.s===y.s?4:x.m!==null&&x.m===y.m?1:0;
 const pairs=typeof alignEvidence==='function'?alignEvidence(A,B,kind):[...A.map(x=>[x,null]),...B.map(y=>[null,y])];
 const why={5:'Identical line (spacing and comments ignored) in both excerpts of this shared finding.',4:'Same line after replacing numeric constants; the constants differ.',
   1:'Aligned by mnemonic only; operands differ. Related through the shared finding, not a line match.',0:'Both reports document this finding; this line has no line-level counterpart.'};
 return pairs.map(([x,y])=>{
   const k=x&&y?kind(x,y):0,cls={5:'exact',4:'partial',1:'related',0:'related'}[k];
   const mk=(p,o)=>p&&{...p.l,cls:p.n?cls:'blank',why:p.n?why[k]:'',other:o?.l.text,change:k===1};
   return {a:mk(x,y),b:mk(y,x)};
 });
}
const codeHlSource=rep=>rep.demo||rep.synthetic?'built-in simulated report':rep.analysis?.source&&typeof reportSourceLabel==='function'?reportSourceLabel(rep.analysis.source):'report source not recorded';
function codeHlFindingSpec(q,qf,r,rf,profile){
 const name=x=>typeof xName==='function'?xName(x):x.name;
 const f=qf||rf,label=f.label,shared=!!(qf&&rf)||!!profile;
 const owners=[name(q),profile?profile.owner:name(r)];
 const sideOf=(rep,fi)=>{
   const c=fi?.code,cls=typeof evidenceClass==='function'&&fi?evidenceClass(rep,fi):null;
   return {owner:name(rep),fn:c?c.function||'Function not recorded':'',address:c?.address||'',
     source:fi?(c?c.origin:'No code excerpt in this report')+' · '+codeHlSource(rep):'',
     tag:cls&&typeof xClassTag==='function'?xClassTag(cls):null,
     note:c&&(rep.demo||rep.synthetic)?'Simulated excerpt: written for demonstration, not decompiled from a real file.':null};
 };
 const sides=[sideOf(q,qf),profile?{owner:profile.owner,fn:'',address:'',source:'MITRE ATT&CK public profile'}:sideOf(r,rf)];
 const tabs={};
 for(const [tab,key,lang,word] of [['assembly','assembly','asm','assembly'],['c','pseudocode','c','C pseudocode']]){
   const ta=qf?.code?.[key],tb=profile?null:rf?.code?.[key];
   const la=ta?codeHlExcerptLines(ta):null,lb=tb?codeHlExcerptLines(tb):null;
   const gone=(s,fi,i)=>'Code evidence unavailable: '+(profile&&i?'public ATT&CK profiles document techniques, not executable code.':fi?owners[i]+' supplies no '+word+' excerpt for this finding.':owners[i]+' has no "'+label+'" finding. Unavailable is not evidence of absence.');
   const missing={a:la?null:gone('a',qf,0),b:lb?null:gone('b',rf,1)};
   let rows;
   if(la&&lb)rows=codeHlAlign(la,lb,lang);
   else{
     const one=la||lb||[],side=la?'a':'b',other=owners[la?1:0];
     const why=profile?'The public profile documents this ATT&CK technique; that association is documented, but the profile has no code to compare.':
       shared?'Both reports document this finding; '+other+' supplies no '+word+' to compare line by line.':'Only '+owners[la?0:1]+' documents this finding.';
     rows=one.map(l=>{const blank=!codeHlNorm[lang](l.text);return {[side]:{...l,cls:blank?'blank':shared?'related':'unique',why:blank?'':why},[side==='a'?'b':'a']:null}});
   }
   tabs[tab]={rows,missing};
 }
 const ctx=el('dl','detail-list cv-context');
 const row=(k,...v)=>{const d=el('div'),dd=el('dd');dd.append(...v);d.append(el('dt','',k),dd);ctx.append(d)};
 row('Comparison finding',profile?'Technique documented by both · '+label:shared?'Shared by both reports · '+label:'Only in '+owners[qf?0:1]+' · '+label);
 const refs=(rep,fi,i)=>owners[i]+': '+(fi?.references?.length?fi.references.slice(0,4).join(' · '):fi?'no references recorded':'no finding');
 row('Evidence references',...(profile?[refs(q,qf,0)]:[refs(q,qf,0),el('br'),refs(r,rf,1)]));
 const tid=f.id?.startsWith('attack-')?f.id.slice(7):profile?.techniqueId||null;
 if(tid){const name=typeof attackTechniqueCatalog==='object'?attackTechniqueCatalog[tid.toLowerCase()]:null;
   row('ATT&CK association',typeof attackTechniqueLink==='function'?attackTechniqueLink(tid.toLowerCase()):tid.toUpperCase(),document.createTextNode((name?' · '+name:'')+' · from the finding ID, '+(typeof xRefVersion==='function'?xRefVersion():'MITRE ATT&CK')+' bundled'))}
 else row('ATT&CK association','None documented for this finding.');
 const prov=(rep,fi,i)=>owners[i]+': '+codeHlSource(rep)+(rep.provenance?' · '+rep.provenance:'')+(fi?.code?' · '+fi.code.origin:'');
 row('Report provenance',...(profile?[prov(q,qf,0),el('br'),profile.owner+': MITRE ATT&CK public profile']:[prov(q,qf,0),el('br'),prov(r,rf,1)]));
  return {label:'Code comparison for '+label,sides,tabs,context:ctx,query:q,peer:profile?null:r,finding:key(f)};
}
const codeHlFindingViewer=(q,qf,r,rf,profile)=>codeHlViewer(codeHlFindingSpec(q,qf,r,rf,profile));

/* V53: a matched function pair from two saved Ghidra code indexes (code-index-library.js). Indexes store assembly only,
   so the C tab says so instead of showing anything. Lines are aligned with the same rules as report excerpts. */
function codeHlIndexPairViewer(qi,ri,pair,qLabel,rLabel){
 const lines=f=>f.instructions.map((ins,i)=>({n:i+1,addr:'0x'+ins.address.replace(/^0x/i,'').toLowerCase(),address:ins.address.replace(/^0x/i,'').toLowerCase(),text:ins.text}));
 const why={exact:'Identical instruction text at the aligned position in both indexed functions.',partial:'Same instruction after replacing numeric constants; the constants differ.',
   related:'Aligned by mnemonic only; operands differ. Not counted as a line match.',none:'No aligned counterpart in the other indexed function.'};
 const rows=codeHlAlign(lines(pair.a),lines(pair.b),'asm').map(r=>{
   for(const k of ['a','b'])if(r[k]&&r[k].cls!=='blank'){if(!(r.a&&r.b))r[k].cls='none';r[k].why=why[r[k].cls]}
   return r;
 });
 const side=(idx,f,owner)=>({owner,fn:f.name,address:'RVA 0x'+f.rva,source:'Saved Ghidra code index · '+idx.name+' · indexed '+idx.indexedAt.slice(0,10)+(idx.partial?' · partial index':'')+(f.truncated?' · first 96 instructions':'')});
 const ctx=el('dl','detail-list cv-context');
 const row=(k,v)=>{const d=el('div');d.append(el('dt','',k),el('dd','',v));ctx.append(d)};
 row('Comparison finding','None: these functions were paired by indexed-assembly similarity ('+Math.round(pair.score*100)+'% instruction-shape overlap), not by a report finding.');
 row('How lines are colored','Instruction text aligned in order. Exact and constant-only differences are textual matches; they do not verify equivalent behavior.');
 const c='Code evidence unavailable: saved code indexes store assembly only. Use Inspect functions to decompile this function with Ghidra.';
 return codeHlViewer({label:'Indexed function pair',sides:[side(qi,pair.a,qLabel),side(ri,pair.b,rLabel)],context:ctx,
   tabs:{assembly:{rows,missing:{a:null,b:null}},c:{rows:[],missing:{a:c,b:c}}}});
}
