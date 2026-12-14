const {test}=require('node:test');
const assert=require('node:assert/strict');
const ready=import('../web/auto-match.mjs');
const row=(i,text)=>({address:(4096+i).toString(16),text});
const seq=s=>s.split('|').map((t,i)=>row(i,t));
const a=seq('PUSH RBP|MOV RBP,RSP|MOV EAX,0x04|ADD EAX,0x02|CMP EAX,0x09|POP RBP|RET');
const unrelated=seq('XOR EAX,EAX|SHL EAX,1|ROL EAX,8|DEC ECX|AND EDX,1|ADC EDX,7|RET');
const f=(name,instructions,rva='1000',extra={})=>({name,rva,instructions,...extra});
const idx=(name,functions,machine='x64')=>({name,machine,functions});
test('ranks matching code first and excludes recognized runtime-only references',async()=>{
 const {rankFunctions}=await ready;
 const input=idx('sample',[f('work',a),f('__security_init_cookie',unrelated,'2000')]);
 const result=rankFunctions(input,[idx('control',[f('other',unrelated)]),idx('runtime',[f('__security_init_cookie',unrelated)]),idx('match',[f('renamed',a)])]);
 assert.deepEqual(result.map(r=>[r.ref.name,r.score]),[['match',1],['control',0],['runtime',null]]);
 assert.equal(result[0].pairs[0].a.rva,'1000');
});
test('a repeated reference does not cover multiple query functions',async()=>{
 const {rankFunctions}=await ready;
 const [x]=rankFunctions(idx('a',[f('first',a),f('second',a,'2000')]),[idx('b',[f('only',a)])]);
 assert.equal(x.pairs.length,1);assert.equal(x.score,.5);
});
test('different architectures, short and truncated functions remain incomparable',async()=>{
 const {rankFunctions}=await ready;
 const results=rankFunctions(idx('sample',[f('work',a)]),[idx('x86',[f('work',a)],'x86'),idx('short',[f('small',a.slice(0,4))]),idx('partial',[f('partial',a,'1000',{truncated:true})])]);
 assert.ok(results.every(x=>x.score===null));
});
test('V53: MinGW-w64 runtime names are excluded on x64 and x86, program functions are kept',async()=>{
 const {rankFunctions}=await ready;
 const runtime=['__tmainCRTStartup','___tmainCRTStartup','WinMainCRTStartup','mainCRTStartup','__mingw_SEH_signal_dispatcher','___mingw_printf','__gcc_register_frame',
   '___gcc_register_frame','__do_global_dtors','___do_global_ctors','__main','___main','___chkstk_ms','_pei386_runtime_relocator','__pei386_runtime_relocator',
   'mark_section_writable','_fpreset','___pformat_cvt','___Balloc_D2A','___gdtoa','dtoa_lock','__getmainargs','___getmainargs','__setargv','__matherr',
   '___report_error','__XcptFilter','__lock_file','__p___initenv','__p__environ','__initterm_e'];
 const kept=['main','_main','work','classify','FUN_140001000','status_text','printf_helper'];
 const [r]=rankFunctions(idx('s',[...runtime,...kept].map((n,i)=>f(n,a,(0x1000+i*16).toString(16)))),[idx('ref',[f('only',a)])]);
 assert.equal(r.coverage.excluded,runtime.length);
 assert.equal(r.coverage.sample,kept.length);
});
test('V53: pairs between unnamed (stripped) functions are counted, not hidden',async()=>{
 const {rankFunctions}=await ready;
 const [r]=rankFunctions(idx('s',[f('FUN_140001010',a),f('work',unrelated,'2000')]),[idx('ref',[f('FUN_140001040',a),f('other',unrelated,'2000')])]);
 assert.equal(r.pairs.length,2);assert.equal(r.unnamedPairs,1);
 const [n]=rankFunctions(idx('s',[f('work',a)]),[idx('ref',[f('FUN_1',a)])]);
 assert.equal(n.unnamedPairs,0,'one named side is not an unnamed pair');
});
