import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {deflateSync} from 'node:zlib';
const upstream=path.resolve(process.argv[2]);const require=createRequire(path.join(upstream,'package.json'));const sharp=require('sharp');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-packedgray-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
const {unpdfPackage}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/extract-images.js')).href);
const {closePdfDocument}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/utils.js')).href);
const h=new PdfFileHandler();
const stream=(d,b)=>Buffer.concat([Buffer.from(`<< /Length ${b.length} ${d} >>\nstream\n`),b,Buffer.from('\nendstream')]);
const text=s=>stream('',Buffer.from(s));
function pdf(objects){let parts=[Buffer.from('%PDF-1.5\n%\x81\x81\x81\x81\n','latin1')],off=parts[0].length,offsets=[0];for(let i=0;i<objects.length;i++){offsets.push(off);let obj=Buffer.concat([Buffer.from(`${i+1} 0 obj\n`),Buffer.isBuffer(objects[i])?objects[i]:Buffer.from(objects[i]),Buffer.from('\nendobj\n')]);parts.push(obj);off+=obj.length;}parts.push(Buffer.from(`xref\n0 ${offsets.length}\n0000000000 65535 f \n`+offsets.slice(1).map(x=>String(x).padStart(10,'0')+' 00000 n \n').join('')+`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${off}\n%%EOF\n`));return Buffer.concat(parts);}
function row(w,bits,values){const r=Buffer.alloc(Math.ceil(w*bits/8));for(let x=0;x<w;x++){const k=values[Math.floor(x*values.length/w)],i=x*bits;r[i>>3]|=k<<(8-bits-(i%8));}return r;}
const packed=(w,h,bits,v)=>Buffer.concat(Array.from({length:h},()=>row(w,bits,v)));
function predictor(w,h,bits,v){return Buffer.concat(Array.from({length:h},()=>{const r=row(w,bits,v);for(let i=r.length-1;i>0;i--)r[i]=(r[i]-r[i-1])&255;return Buffer.concat([Buffer.from([1]),r]);}));}
const img=(w,h,bits,b,extra='')=>stream(`/Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /DeviceGray /BitsPerComponent ${bits} ${extra}`,b);
const one=[0,1],two=[0,1,2,3],four=[0,3,6,9,12,15];
function fixture(mode='good'){
 let data=packed(65,21,mode==='mono'?1:2,mode==='mono'?one:two);if(mode==='short')data=data.subarray(0,data.length-1);
 const extra=mode==='decode'?'/Decode [0.2 0.8]':mode==='mask'?'/Mask [0 0]':'';
 const b=mode==='expansion'?Buffer.alloc(1024*1024,0x42):packed(67,23,2,two);
 return pdf([
 '<< /Type /Catalog /Pages 2 0 R >>',
 '<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 /MediaBox [0 0 420 420] >>',
 '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /A 8 0 R /B 9 0 R /C 10 0 R >> >> /Contents 6 0 R >>',
 '<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /D 11 0 R /E 12 0 R /F 13 0 R /A 8 0 R >> >> /Contents 7 0 R >>',
 '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
 text('BT /F1 12 Tf 30 350 Td (Packed gray page one) Tj ET\nq 100 0 0 50 20 100 cm /A Do Q\nq 100 0 0 50 130 100 cm /B Do Q\nq 100 0 0 50 240 100 cm /C Do Q'),
 text('BT /F1 12 Tf 30 350 Td (Packed gray page two) Tj ET\nq 100 0 0 50 20 100 cm /D Do Q\nq 100 0 0 50 130 100 cm /E Do Q\nq 100 0 0 50 240 100 cm /F Do Q\nq 100 0 0 50 20 200 cm /A Do Q'),
 img(65,21,mode==='mono'?1:2,data,extra),
 img(67,23,2,deflateSync(b),'/Filter /FlateDecode'),
 img(65,25,4,packed(65,25,4,four),'/Decode [0 1]'),
 img(67,26,mode==='mono'?1:4,deflateSync(packed(67,26,mode==='mono'?1:4,mode==='mono'?one:four)),'/Filter /FlateDecode /Decode [1 0]'),
 img(65,28,2,deflateSync(predictor(65,28,2,two)),`/Filter /FlateDecode /Decode [1 0] /DecodeParms << /Predictor 15 /Colors 1 /Columns ${mode==='geometry'?64:65} /BitsPerComponent 2 >>`),
 img(69,29,4,deflateSync(predictor(69,29,4,four)),'/Filter /FlateDecode /Decode [1 0] /DecodeParms << /Predictor 15 /Colors 1 /Columns 69 /BitsPerComponent 4 >>'),
 ]);
}
async function inspectRaw(data){const {getDocumentProxy,extractImages}=await unpdfPackage.load(),doc=await getDocumentProxy(new Uint8Array(data));try{let p=[];for(let i=1;i<=doc.numPages;i++){const images=await extractImages(doc,i);p.push(images.map(im=>({width:im.width,height:im.height,channels:im.channels,first:[...im.data.slice(0,im.channels)],last:[...im.data.slice(-im.channels)],raw:Buffer.from(im.data).toString('base64')})));}return p;}finally{await closePdfDocument(doc);}}
const f=path.join(temp,'gray.pdf');
function rawSummary(raw){return raw.map(p=>p.map(({raw,...im})=>im));}
function verifyRaw(raw){
 const a=two.map(v=>v*85),b=four.map(v=>v*17);
 const rev=v=>v.map(x=>255-x);
 const expected=[[[65,21,a],[67,23,a],[65,25,b]],[[67,26,rev(b)],[65,28,rev(a)],[69,29,rev(b)],[65,21,a]]];
 assert.equal(raw.length,expected.length);
 for(let p=0;p<expected.length;p++){
  assert.equal(raw[p].length,expected[p].length);
  for(let i=0;i<raw[p].length;i++){
   const im=raw[p][i],[w,h,values]=expected[p][i],pixels=Buffer.from(im.raw,'base64');
   assert.equal(im.width,w);assert.equal(im.height,h);
   for(let y=0;y<h;y++)for(let x=0;x<w;x++){
    const pix=pixels.subarray((y*w+x)*im.channels,(y*w+x+1)*im.channels),v=values[Math.floor(x*values.length/w)];
    assert.deepEqual(im.channels===1?[pix[0],pix[0],pix[0]]:[...pix.slice(0,3)],[v,v,v],`page ${p+1} image ${i} row ${y} col ${x}`);
    if(im.channels===4)assert.equal(pix[3],255);
   }
  }
 }
}
async function decoded(bytes){
 const {data,info}=await sharp(Buffer.from(bytes,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
 return {data,width:info.width,height:info.height};
}
try{
 const fixturePath=new URL('./pdf_packed_gray_fixture.json',import.meta.url);
 const generate=process.argv.includes('--generate-fixture');
 const recorded=generate?null:JSON.parse(await fs.readFile(fixturePath,'utf8'));
 const data=generate?fixture():Buffer.from(recorded.initial,'base64');await fs.writeFile(f,data);
 const raw=await inspectRaw(data);verifyRaw(raw);
 console.log('PASS original packed gray pre-WebP raw values EXACT in every pixel, seven paint occurrences');
 const cases=[];
 for(const args of [{},{offset:1,length:1},{offset:0,length:1}]){
  const result=await h.read(f,args);assert.equal(result.metadata.isPdf,true,JSON.stringify(result));
  const pages=result.metadata.pages.map(p=>({page:p.pageNumber,text:p.text.trim(),images:p.images.map(im=>({mime:im.mimeType,data:im.data}))}));
  cases.push({args,expected:pages});
 }
 const summary=[];
 for(const c of cases){const pages=[];for(const p of c.expected){const images=[];for(const im of p.images){const d=await decoded(im.data);images.push({mime:im.mime,width:d.width,height:d.height});}pages.push({page:p.page,text:p.text,images});}summary.push({args:c.args,expected:pages});}
 const bad=Object.fromEntries(['short','decode','mask','expansion','geometry','mono'].map(m=>[m,fixture(m).toString('base64')]));
 const mono=await inspectRaw(Buffer.from(bad.mono,'base64'));assert.deepEqual(mono.map(p=>p.length),[2,2]);
 console.log('PASS original 1-bit direct Gray omitted by unpdf (2/2 other images remain each page)');
 let named;
 if(generate){
  const n=JSON.parse(await fs.readFile(path.resolve('named/reference.json'),'utf8'));
  named={initial:n.initial,raw:rawSummary(n.raw)};
 }else named=recorded.named;
 const namedActual=await inspectRaw(Buffer.from(named.initial,'base64'));
 assert.deepEqual(rawSummary(namedActual),named.raw);
 console.log('PASS original named-resource fallback diagnostic: unresolved names return wrong grayscale samples, not actual mapped colors');
 const out={initial:data.toString('base64'),cases:summary,bad,named};
 if(generate)await fs.writeFile(fixturePath,JSON.stringify(out,null,2)+'\n');
 else assert.deepEqual(out,recorded);
 if(process.argv[3] && process.argv[3]!=='--generate-fixture'){
  let maxMean=0,maxAlpha=0;
  for(const [i,c] of cases.entries()){
   const actual=JSON.parse(await fs.readFile(path.join(process.argv[3],`gray-${i}.json`),'utf8'));
   assert.equal(actual.isError??false,false);
   let idx=1;
   for(const p of c.expected){
    for(const im of p.images){
     const native=actual.content[idx++];assert.equal(native.type,'image');assert.equal(native.mimeType,im.mime);
     const a=await decoded(native.data),b=await decoded(im.data);assert.equal(a.width,b.width);assert.equal(a.height,b.height);
     let sum=0,alpha=0;for(let j=0;j<a.data.length;j++){const diff=Math.abs(a.data[j]-b.data[j]);if(j%4===3)alpha=Math.max(alpha,diff);else sum+=diff;}
     const mean=sum/(a.width*a.height*3);maxMean=Math.max(maxMean,mean);maxAlpha=Math.max(maxAlpha,alpha);
     assert(mean<16,`packed gray RGB mean deviation ${mean}`);assert(alpha<3,`alpha max deviation ${alpha}`);
    }
    const t=actual.content[idx++];assert.equal(t.type,'text');assert.equal(t.text.trim(),`<!-- Page: ${p.page} -->\n${p.text}`);
   }
   assert.equal(idx,actual.content.length);
  }
  console.log(`PASS actual Rust MCP decoded WebP maxMean=${maxMean.toFixed(3)}, maxAlpha=${maxAlpha}`);
 }
}finally{await fs.rm(temp,{recursive:true,force:true});}
