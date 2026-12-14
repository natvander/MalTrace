const {test}=require('node:test');
const assert=require('node:assert/strict');
const {deflateRawSync,crc32}=require('node:zlib');
const ready=import('../server/sandbox-artifacts.mjs');
const png=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+WfioAAAAASUVORK5CYII=','base64');
function zip(files){
 const local=[],central=[];let offset=0,total=0;
 for(const [name,data,method=0] of files){
  const n=Buffer.from(name), packed=method===8?deflateRawSync(data):data;
  const a=Buffer.alloc(30), b=Buffer.alloc(46);
  a.writeUInt32LE(0x04034b50);b.writeUInt32LE(0x02014b50);a.writeUInt16LE(20,4);b.writeUInt16LE(20,6);
  a.writeUInt16LE(method,8);b.writeUInt16LE(method,10);
  a.writeUInt32LE(crc32(data),14);b.writeUInt32LE(crc32(data),16);
  a.writeUInt32LE(packed.length,18);b.writeUInt32LE(packed.length,20);
  a.writeUInt32LE(data.length,22);b.writeUInt32LE(data.length,24);
  a.writeUInt16LE(n.length,26);b.writeUInt16LE(n.length,28);b.writeUInt32LE(offset,42);
  local.push(a,n,packed);central.push(b,n);offset+=a.length+n.length+packed.length;total+=b.length+n.length;
 }
 const tail=Buffer.alloc(22);tail.writeUInt32LE(0x06054b50);tail.writeUInt16LE(files.length,8);tail.writeUInt16LE(files.length,10);
 tail.writeUInt32LE(total,12);tail.writeUInt32LE(offset,16);return Buffer.concat([...local,...central,tail]);
}
module.exports={zip,png};
if(require.main===module){
 test('keeps numbered CAPE raster images in order and skips irrelevant entries',async()=>{
  const {readScreenshots}=await ready;
  const out=readScreenshots(zip([['shots/0010.PNG',png,8],['report.html',Buffer.from('<p>report</p>')],['shots/0002.png',png],['../0001.png',png],['0003.jpg',Buffer.from('<svg/>')]]));
  assert.deepEqual(out.frames.map(x=>[x.number,x.mime]),[[2,'image/png'],[10,'image/png']]);
  assert.deepEqual(out.frames[0].bytes,png);
 });
 test('caps media and rejects a malformed archive',async()=>{
  const {readScreenshots}=await ready;
  const large=Buffer.concat([png,Buffer.alloc(3*1024*1024)]);
  const out=readScreenshots(zip([['0001.png',large,8],...Array.from({length:27},(_,i)=>[String(i+2)+'.png',png])]));
  assert.equal(out.frames.length,24);assert.equal(out.limited,true);
  assert.throws(()=>readScreenshots(Buffer.from('broken archive')),/archive/i);
 });
}
