// CAPE retains its own browser login and remote console. MalTrace never passes API credentials to the view.
let sandboxConfig={live:false,embed:false};
let liveConsole=null, galleryVersion=0;
function closeLiveConsole(){
 $('sandbox-console-frame').replaceChildren();
 $('sandbox-console-toggle').textContent='Show in MalTrace';
 $('sandbox-console-toggle').setAttribute('aria-expanded','false');
}
function updateLiveConsole(url,embed){
 const panel=$('sandbox-console');
 if(!url){
   closeLiveConsole();liveConsole=null;
   $('sandbox-console-link').removeAttribute('href');panel.hidden=true;return;
 }
 let candidate;
 try{candidate=new URL(url);if(!['http:','https:'].includes(candidate.protocol)||candidate.origin===location.origin||
   candidate.username||candidate.password||candidate.search||candidate.hash||
   !/^\/submit\/remote_session\/\d+\/$/.test(candidate.pathname))return updateLiveConsole(null);}
 catch{return updateLiveConsole(null)}
 if(liveConsole===candidate.href&&!panel.hidden)return;
 closeLiveConsole();liveConsole=candidate.href;
 $('sandbox-console-link').href=liveConsole;
 $('sandbox-console-toggle').hidden=!(sandboxConfig.embed&&embed);
 panel.hidden=false;
}
function wireSandboxMedia(){
 $('sandbox-console-toggle').onclick=()=>{
   if(!liveConsole||$('sandbox-console-toggle').hidden)return;
   const root=$('sandbox-console-frame');
   if(root.firstChild){closeLiveConsole();$('sandbox-console-toggle').focus();return}
   const frame=el('iframe','sandbox-frame');
   frame.title='CAPE live console';
   frame.setAttribute('sandbox','allow-scripts allow-same-origin');
   frame.referrerPolicy='no-referrer';
   frame.src=liveConsole;
   root.append(frame);
   $('sandbox-console-toggle').textContent='Hide embedded console';
   $('sandbox-console-toggle').setAttribute('aria-expanded','true');
 };
}
function resetSandboxMedia(){
 galleryVersion++;
 updateLiveConsole(null);
 $('sandbox-gallery').hidden=true;
 $('sandbox-gallery-status').textContent='';
 $('sandbox-gallery-grid').replaceChildren();
 const dialog=$('sandbox-image-dialog');
 if(dialog.open)dialog.close();
 $('sandbox-image-full').removeAttribute('src');
}
function renderScreenshotFrames(frames,path,demo,limited=false){
 $('sandbox-gallery').hidden=false;
 const grid=$('sandbox-gallery-grid');grid.replaceChildren();
 $('sandbox-gallery-status').textContent=(demo?'Illustrative frames. No VM ran.':'Captured by CAPE during this task; no link to individual process events is assumed.')+
   (limited?' Only frames that fit the gallery limits are shown.':'');
 const pageSize=4;
 const tiles=el('div','sandbox-grid');grid.append(tiles);
 let page=0,prev,next,counter;
 if(frames.length>pageSize){
   const bar=el('div','toolbar');
   prev=el('button','button subtle','Previous screenshots');prev.type='button';
   next=el('button','button subtle','Next screenshots');next.type='button';
   counter=el('span','muted');counter.setAttribute('aria-live','polite');
   prev.onclick=()=>{page--;draw();if(prev.disabled)next.focus()};
   next.onclick=()=>{page++;draw();if(next.disabled)prev.focus()};
   bar.append(prev,next,counter);grid.append(bar);
 }
 function draw(){
   const start=page*pageSize;
   tiles.replaceChildren();
 for(let i=start;i<Math.min(start+pageSize,frames.length);i++){
   const frame=frames[i];
   const label=(demo?'Demo frame ':'Screenshot ')+frame.number;
   const btn=el('button','button sandbox-thumb');btn.type='button';
   btn.setAttribute('aria-label','Open '+label);
   const img=el('img');img.alt='';img.loading='lazy';img.decoding='async';
   const src=path(i);img.src=src;
   btn.append(img,el('span','',label));
   btn.onclick=()=>{
     $('sandbox-image-full').alt=label;
     $('sandbox-image-full').src=src;
     $('sandbox-image-title').textContent=label;
     if(!$('sandbox-image-dialog').open)$('sandbox-image-dialog').showModal();
   };
   img.onerror=()=>{img.remove();btn.disabled=true;btn.lastElementChild.textContent=label+' is unavailable';};
   tiles.append(btn);
 }
   if(prev){
     prev.disabled=start===0;next.disabled=start+pageSize>=frames.length;
     counter.textContent=(start+1)+'–'+Math.min(start+pageSize,frames.length)+' of '+frames.length;
   }
 }
 draw();

}
function showDemoScreenshots(){
 resetSandboxMedia();
 renderScreenshotFrames([{number:1},{number:2}],i=>'/demo/sandbox-frame-'+(i+1)+'.png',true);
}
async function loadSandboxScreenshots(key){
 const revision=++galleryVersion;
 const path='/api/analysis/'+encodeURIComponent(key)+'/screenshots';
 $('sandbox-gallery').hidden=false;
 $('sandbox-gallery-status').textContent='Fetching screenshots from CAPE…';
 try{
   const gallery=await api(path,undefined,22000);
   if(revision!==galleryVersion)return;
   if(!gallery.frames?.length){
     $('sandbox-gallery-status').textContent=gallery.limited?'No captured frames fit the gallery limits.':'No screenshots were captured for this run.';
     return;
   }
   renderScreenshotFrames(gallery.frames,i=>path+'/'+i,false,gallery.limited);
 }catch(err){
   if(revision===galleryVersion)$('sandbox-gallery-status').textContent='Screenshots unavailable. '+err.message;
 }
}
