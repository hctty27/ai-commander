import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {deflateSync} from 'node:zlib';
const upstream=path.resolve(process.argv[2]);
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-palette-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
const h=new PdfFileHandler();
const {unpdfPackage}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/extract-images.js')).href);
const {closePdfDocument}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/utils.js')).href);
const stream=(d,b)=>Buffer.concat([Buffer.from(`<< /Length ${b.length} ${d} >>\nstream\n`),b,Buffer.from('\nendstream')]);
const text=s=>stream('',Buffer.from(s));
function pdf(objects){
 let parts=[Buffer.from('%PDF-1.5\n%\x81\x81\x81\x81\n','latin1')],off=parts[0].length,offsets=[0];
 for(let i=0;i<objects.length;i++){offsets.push(off);let obj=Buffer.concat([Buffer.from(`${i+1} 0 obj\n`),Buffer.isBuffer(objects[i])?objects[i]:Buffer.from(objects[i]),Buffer.from('\nendobj\n')]);parts.push(obj);off+=obj.length;}
 parts.push(Buffer.from(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`+offsets.slice(1).map(x=>String(x).padStart(10,'0')+' 00000 n \n').join('')+`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${off}\n%%EOF\n`));return Buffer.concat(parts);
}
const row=(w,bits,indices)=>{let r=Buffer.alloc(Math.ceil(w*bits/8));for(let x=0;x<w;x++){let k=indices[Math.min(indices.length-1,Math.floor(x*indices.length/w))],i=x*bits;r[i>>3]|=k<<(8-bits-(i%8));}return r;};
const pixels=(w,h,bits,indices)=>Buffer.concat(Array.from({length:h},()=>row(w,bits,indices)));
const img=(w,h,bits,base,pal,hi,b,extra='')=>stream(`/Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace [/Indexed /${base} ${hi} ${pal}] /BitsPerComponent ${bits} ${extra}`,b);
function fixture(mode='good'){
 const rgb='e61e2d1ed750234bd2f0c81e';const gray='204080c0';
 return pdf([
 '<< /Type /Catalog /Pages 2 0 R >>',
 '<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 420 420] >>',
 '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /A 8 0 R /B 9 0 R /C 10 0 R >> >> /Contents 6 0 R >>',
 '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /D 11 0 R /E 12 0 R /F 13 0 R /A 8 0 R /G 15 0 R >> >> /Contents 7 0 R >>',
 '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
 text('BT /F1 12 Tf 30 350 Td (Palette page one) Tj ET\nq 100 0 0 50 20 100 cm /A Do Q\nq 100 0 0 50 130 100 cm /B Do Q\nq 100 0 0 50 240 100 cm /C Do Q'),
 text('BT /F1 12 Tf 30 350 Td (Palette page two) Tj ET\nq 100 0 0 50 20 100 cm /D Do Q\nq 100 0 0 50 130 100 cm /E Do Q\nq 100 0 0 50 240 100 cm /F Do Q\nq 100 0 0 50 20 200 cm /A Do Q\nq 100 0 0 50 130 200 cm /G Do Q'),
 img(65,24,8,'DeviceRGB',mode==='short'?'<e61e2d>':`<${rgb}>`,3,pixels(65,24,8,mode==='index'?[0,1,2,4]:[0,1,2,3]),mode==='mask'?'/Mask [0 0]':''),
 img(67,23,4,'DeviceRGB','14 0 R',3,deflateSync(pixels(67,23,4,[0,1,2,3])),'/Filter /FlateDecode'),
 img(67,25,2,'DeviceGray',`<${gray}>`,3,pixels(67,25,2,[0,1,2,3])),
 img(65,26,1,'DeviceRGB','<2350c8e61e2d>',1,deflateSync(pixels(65,26,1,[0,1])),'/Filter /FlateDecode'),
 img(64,28,8,'DeviceRGB',`<${rgb}>`,3,deflateSync(Buffer.concat(Array.from({length:28},()=>{let r=row(64,8,[3,2,1,0]);for(let i=r.length-1;i>0;i--)r[i]=(r[i]-r[i-1])&255;return r;}))),'/Filter /FlateDecode /Decode [0 255] /DecodeParms << /Predictor 2 /Colors 1 /Columns 64 /BitsPerComponent 8 >>'),
 img(65,29,4,'DeviceGray',`<${gray}>`,3,pixels(65,29,4,[0,1,2,3])),
 stream('/Filter /FlateDecode',deflateSync(mode==='expansion'?Buffer.alloc(1024*1024,0x42):Buffer.from(rgb,'hex'))),
 img(67,31,4,'DeviceRGB',`<${rgb}>`,3,deflateSync(Buffer.concat(Array.from({length:31},()=>{let r=row(67,4,[0,1,2,3]);for(let i=r.length-1;i>0;i--)r[i]=(r[i]-r[i-1])&255;return Buffer.concat([Buffer.from([1]),r]);}))),'/Filter /FlateDecode /DecodeParms << /Predictor 15 /Colors 1 /Columns 67 /BitsPerComponent 4 >>')
 ]);
}
async function inspect(f,args){
 const r=await h.read(f,args);
 assert.equal(r.metadata.isPdf,true,JSON.stringify(r));
 const pages=[];
 for(const p of r.metadata.pages){
 const images=[];
 for(const im of p.images){
  const {data,info}=await sharp(Buffer.from(im.data,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
  const means=[0,0,0,0];for(let i=0;i<data.length;i++)means[i%4]+=data[i];
  images.push({mime:im.mimeType,width:info.width,height:info.height,means:means.map(v=>Math.round(v/(info.width*info.height))),pixels:data.toString('base64')});
 }
 pages.push({page:p.pageNumber,text:p.text.trim(),images});
 }
 return pages;
}
async function verifyRawPixels(bytes){
 const {getDocumentProxy,extractImages}=await unpdfPackage.load();
 const doc=await getDocumentProxy(new Uint8Array(bytes));
 const rgb=[[230,30,45],[30,215,80],[35,75,210],[240,200,30]],gray=[[32,32,32],[64,64,64],[128,128,128],[192,192,192]],two=[[35,80,200],[230,30,45]];
 const expected=[[[65,24,rgb],[67,23,rgb],[67,25,gray]],[[65,26,two],[64,28,[...rgb].reverse()],[65,29,gray],[65,24,rgb],[67,31,rgb]]];
 try{
  for(let p=0;p<expected.length;p++){
   const raw=await extractImages(doc,p+1);assert.equal(raw.length,expected[p].length);
   for(let i=0;i<raw.length;i++){
    const im=raw[i],[w,h,pal]=expected[p][i];assert.equal(im.width,w);assert.equal(im.height,h);
    for(let y=0;y<h;y++)for(let x=0;x<w;x++){
     const pix=im.data.subarray((y*w+x)*im.channels,(y*w+x+1)*im.channels),c=pal[Math.floor(x*pal.length/w)];
     assert.deepEqual(im.channels===1?[pix[0],pix[0],pix[0]]:[...pix.slice(0,3)],c,`page ${p+1} image ${i} x${x} y${y}`);
     if(im.channels===4)assert.equal(pix[3],255);
    }
   }
  }
  console.log('PASS actual frozen PDF.js raw palette pixels EXACT match known synthetic bands in all 8 image occurrences');
 }finally{await closePdfDocument(doc);}
}
const f=path.join(temp,'palette.pdf');
try {
 const fixturePath=new URL('./pdf_palette_fixture.json',import.meta.url);
 const generate=process.argv.includes('--generate-fixture');
 const recorded=generate?null:JSON.parse(await fs.readFile(fixturePath,'utf8'));
 const data=generate?fixture():Buffer.from(recorded.initial,'base64');await fs.writeFile(f,data);
 await verifyRawPixels(data);
 const cases=[];
 for(const args of [{},{offset:1,length:1},{offset:0,length:1}]){
 const pages=await inspect(f,args);cases.push({args,expected:pages});
 }
 const summary=cases.map(c=>({...c,expected:c.expected.map(p=>({...p,images:p.images.map(({pixels,...im})=>im)}))}));
 const bad=Object.fromEntries(['short','index','mask','expansion'].map(mode=>[mode,fixture(mode).toString('base64')]));
 const res={initial:data.toString('base64'),cases:summary,bad};
 if(generate)await fs.writeFile(fixturePath,JSON.stringify(res,null,2)+'\n');
 else {assert.equal(res.initial,recorded.initial);assert.deepEqual(summary,recorded.cases);assert.deepEqual(bad,recorded.bad);}
 console.log('PASS actual frozen PDF.js indexed palette image dimensions, page/paint order and decoded WebP summary');
 const native=process.argv[3];
 if(native && native!=='--generate-fixture'){
  let maxMean=0,maxAlpha=0;
  for(const [i,c] of cases.entries()){
   const actual=JSON.parse(await fs.readFile(path.join(native,`palette-${i}.json`),'utf8'));
   assert.equal(actual.isError??false,false);
   let idx=1;
   for(const p of c.expected){
    for(const im of p.images){
     const block=actual.content[idx++];
     assert.equal(block.type,'image');assert.equal(block.mimeType,im.mime);
     const {data:got,info}=await sharp(Buffer.from(block.data,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
     const expected=Buffer.from(im.pixels,'base64');
     assert.equal(info.width,im.width);assert.equal(info.height,im.height);assert.equal(got.length,expected.length);
     let sum=0,alpha=0;
     for(let j=0;j<got.length;j++){const d=Math.abs(got[j]-expected[j]);if(j%4===3)alpha=Math.max(alpha,d);else sum+=d;}
     const mean=sum/(im.width*im.height*3);maxMean=Math.max(maxMean,mean);maxAlpha=Math.max(maxAlpha,alpha);
     assert(mean<16,`palette pixel mean deviation ${mean}`);assert(alpha<3,`palette alpha deviation ${alpha}`);
    }
    const block=actual.content[idx++];assert.equal(block.type,'text');assert.equal(block.text.trim(),`<!-- Page: ${p.page} -->\n${p.text}`);
   }
   assert.equal(idx,actual.content.length);
  }
  console.log(`PASS actual Rust MCP decoded image pixel comparison maxMean=${maxMean.toFixed(3)} maxAlpha=${maxAlpha}`);
 }

}finally{await fs.rm(temp,{recursive:true,force:true});}
