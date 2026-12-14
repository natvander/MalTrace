import {crc32,inflateRawSync} from 'node:zlib';

export const screenshotArchiveLimit=24*1024*1024;
const frameLimit=2*1024*1024, galleryLimit=12*1024*1024, maxFrames=24;
const pngMagic=Buffer.from('89504e470d0a1a0a','hex');
function dimensions(bytes,mime){
 if(mime==='image/png'){
   if(bytes.length<33||!bytes.subarray(0,8).equals(pngMagic)||bytes.toString('ascii',12,16)!=='IHDR')return;
   return [bytes.readUInt32BE(16),bytes.readUInt32BE(20)];
 }
 if(bytes.length<12||bytes.readUInt16BE(0)!==0xffd8)return;
 for(let i=2;i+4<bytes.length;){
   if(bytes[i++]!==255)return;
   while(i<bytes.length&&bytes[i]===255)i++;
   const tag=bytes[i++];
   if(i+2>bytes.length||tag===0xda||tag===0xd9)return;
   const size=bytes.readUInt16BE(i);
   if(size<2||i+size>bytes.length)return;
   if([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf].includes(tag)&&size>=8)
     return [bytes.readUInt16BE(i+5),bytes.readUInt16BE(i+3)];
   i+=size;
 }
}
export function readScreenshots(archive){
 const invalid=()=>{throw Error('Invalid CAPE screenshot archive.')};
 if(!Buffer.isBuffer(archive)||archive.length<22||archive.length>screenshotArchiveLimit)invalid();
 // ZIP end-of-central-directory, including archives with a comment.
 let tail=-1;
 for(let i=archive.length-22;i>=Math.max(0,archive.length-65557);i--){
   if(archive.readUInt32LE(i)===0x06054b50&&i+22+archive.readUInt16LE(i+20)===archive.length){tail=i;break}
 }
 if(tail<0||archive.readUInt32LE(tail+4)!==0)invalid();
 const count=archive.readUInt16LE(tail+10),size=archive.readUInt32LE(tail+12),start=archive.readUInt32LE(tail+16);
 if(count>8192||archive.readUInt16LE(tail+8)!==count||start+size!==tail)invalid();
 const entries=[];
 for(let i=0,p=start;i<count;i++){
   if(p+46>tail||archive.readUInt32LE(p)!==0x02014b50)invalid();
   const n=archive.readUInt16LE(p+28),end=p+46+n+archive.readUInt16LE(p+30)+archive.readUInt16LE(p+32);
   if(end>tail)invalid();
   const name=archive.toString('utf8',p+46,p+46+n), m=name.match(/^(?:shots\/)?(\d{1,6})\.(jpe?g|png)$/i);
   if(m)entries.push({name,number:Number(m[1]),mime:m[2].toLowerCase()==='png'?'image/png':'image/jpeg',
     flags:archive.readUInt16LE(p+8),method:archive.readUInt16LE(p+10),crc:archive.readUInt32LE(p+16),
     packed:archive.readUInt32LE(p+20),length:archive.readUInt32LE(p+24),offset:archive.readUInt32LE(p+42)});
   p=end;
   if(i===count-1&&p!==tail)invalid();
 }
 if(count===0&&size!==0)invalid();
 entries.sort((a,b)=>a.number-b.number||a.name.localeCompare(b.name));
 const frames=[],seen=new Set();let used=0,limited=false;
 for(const e of entries){
   if(frames.length===maxFrames){limited=true;break}
   if(seen.has(e.number))continue;
   if(!e.length||e.length>frameLimit||used+e.length>galleryLimit){limited=true;continue}
   if(e.flags&1||![0,8].includes(e.method)||e.offset+30>start||archive.readUInt32LE(e.offset)!==0x04034b50)continue;
   const o=e.offset,n=archive.readUInt16LE(o+26),p=o+30+n+archive.readUInt16LE(o+28);
   if(p+e.packed>start||archive.readUInt16LE(o+8)!==e.method||archive.toString('utf8',o+30,o+30+n)!==e.name)continue;
   try{
     if(e.method===0&&e.packed!==e.length)continue;
     const packed=archive.subarray(p,p+e.packed);
     const bytes=e.method===0?Buffer.from(packed):inflateRawSync(packed,{maxOutputLength:e.length});
     if(bytes.length!==e.length||crc32(bytes)!==e.crc)continue;
     const [width,height]=dimensions(bytes,e.mime)||[];
     if(!width||!height||width>8192||height>8192||width*height>12000000){limited=true;continue}
     frames.push({number:e.number,mime:e.mime,bytes});seen.add(e.number);used+=bytes.length;
   }catch{}
 }
 return {frames,limited,rejected:entries.length>0&&frames.length===0&&!limited};
}
