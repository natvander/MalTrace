// Renders the educational illustration frames for the synthetic replay demo (dev tool; needs Playwright).
// Every image carries a visible "SYNTHETIC ILLUSTRATION" banner: these are drawings, not captures of any machine.
//   NODE_PATH=<playwright node_modules> node tools/render-demo-screens.cjs
// Also writes invalid-image.png (text bytes with a .png name) for the invalid-image test.
const {chromium}=require('playwright');
const {writeFileSync,mkdirSync}=require('node:fs');
const {join}=require('node:path');
const out=join(__dirname,'..','fixtures','screens');
const frames=[
 [1,1280,720,'Synthetic sample window opens','An invented installer dialog appears. No program ran.'],
 [2,1280,720,'Illustrated file activity','Drawing of files in C:/DemoSandbox/replay-demo/out being written.'],
 [3,1920,1080,'Illustrated registry change','Drawing of a value under HKCU/Software/MalTraceDemo.'],
 [4,800,600,'Illustrated network lookup','Drawing of a DNS lookup for node-0.replay-demo.example.'],
 [5,390,844,'Portrait-resolution frame','The same illustration style at a phone-sized resolution.'],
 [6,1024,768,'Illustrated process exit','Drawing of the invented process tree closing.']];
(async()=>{
 mkdirSync(out,{recursive:true});
 const b=await chromium.launch(process.env.CHROME_PATH?{executablePath:process.env.CHROME_PATH}:{});
 for(const [n,w,h,title,body] of frames){
  const p=await b.newPage({viewport:{width:w,height:h}});
  await p.setContent(`<body style="margin:0;font:16px Segoe UI,Arial,sans-serif;background:#1f2a36;color:#e8eef5;height:100vh;display:flex;flex-direction:column">
  <div style="background:#b3261e;color:#fff;font-weight:700;padding:10px 16px;letter-spacing:.04em">SYNTHETIC ILLUSTRATION · not captured from any machine · frame ${n}</div>
  <div style="flex:1;display:flex;align-items:center;justify-content:center;padding:16px">
   <div style="background:#f3f5f8;color:#1b2430;border-radius:8px;box-shadow:0 8px 30px #0008;max-width:560px;width:100%">
    <div style="background:#dfe5ec;padding:8px 12px;border-radius:8px 8px 0 0;font-weight:600">Demo window · replay-demo.exe (invented)</div>
    <div style="padding:20px"><h1 style="font-size:22px;margin:0 0 10px">${title}</h1><p style="margin:0 0 16px">${body}</p>
    <div style="height:10px;background:#c9d3de;border-radius:5px"><div style="height:10px;width:${n*16}%;background:#3a7bd5;border-radius:5px"></div></div></div></div></div>
  <div style="padding:8px 16px;font-size:13px;color:#a9b6c4">${w} × ${h} · MalTrace demo fixture · educational drawing</div></body>`);
  await p.screenshot({path:join(out,`illustration-${n}.png`)});await p.close();
 }
 await b.close();
 writeFileSync(join(out,'invalid-image.png'),'This file is not a PNG image. It tests MalTrace handling of invalid image input.\n');
 console.log('Rendered '+frames.length+' illustrations and invalid-image.png in fixtures/screens');
})();
