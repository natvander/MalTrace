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
