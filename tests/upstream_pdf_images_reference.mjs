// Real v0.3.9 PDF handler, pdf.js/unpdf and sharp WebP reference.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {deflateSync} from 'node:zlib';
const upstream=path.resolve(process.argv[2]);
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-images-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./pdf_images_fixture.json',import.meta.url));
const generate=process.argv.includes('--generate-fixture');
const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
const handler=new PdfFileHandler();
const stream=(dict,data)=>Buffer.concat([Buffer.from(`<< /Length ${data.length} ${dict} >>\nstream\n`),data,Buffer.from('\nendstream')]);
const text=(s)=>stream('',Buffer.from(s));
const solid=(w,h,color)=>Buffer.concat(Array.from({length:w*h},()=>Buffer.from(color)));
const img=(w,h,cs,bytes,extra='')=>stream(`/Type /XObject /Subtype /Image /Width ${w} /Height ${h} /ColorSpace /${cs} /BitsPerComponent 8 ${extra}`,bytes);
function makePdf(objects){
 let out=[Buffer.from('%PDF-1.5\n%\x81\x81\x81\x81\n','latin1')],offset=out[0].length;
 const offsets=[0];
 for(let i=0;i<objects.length;i++){
  offsets.push(offset);const obj=Buffer.concat([Buffer.from(`${i+1} 0 obj\n`),Buffer.isBuffer(objects[i])?objects[i]:Buffer.from(objects[i]),Buffer.from('\nendobj\n')]);out.push(obj);offset+=obj.length;
 }
 const xref=`xref\n0 ${offsets.length}\n0000000000 65535 f \n`+offsets.slice(1).map(x=>String(x).padStart(10,'0')+' 00000 n \n').join('')+`trailer\n<< /Size ${offsets.length} /Root 1 0 R >>\nstartxref\n${offset}\n%%EOF\n`;
 out.push(Buffer.from(xref));return Buffer.concat(out);
}
async function makeFixture(){
 const width=44,height=27;
 const rows=[];
 // PNG Sub predictor, row marker plus differences.
 for(let y=0;y<height;y++){const line=Buffer.alloc(width+1);line[0]=1;line[1]=110+y;for(let x=2;x<line.length;x++)line[x]=1;rows.push(line);}
 const jpeg=await sharp(solid(48,26,[35,75,210]),{raw:{width:48,height:26,channels:3}}).jpeg({quality:95}).toBuffer();
 const mask=Buffer.from(Array.from({length:42*30},(_,i)=>Math.floor((i%42)*255/41)));
 return makePdf([
  '<< /Type /Catalog /Pages 2 0 R >>',
  '<< /Type /Pages /Kids [3 0 R] /Count 4 /MediaBox [0 0 500 700] >>',
  '<< /Type /Pages /Parent 2 0 R /Kids [4 0 R 5 0 R 6 0 R 20 0 R] /Count 4 /Resources << /Font << /F1 7 0 R >> /XObject << /A 11 0 R /B 12 0 R /F 13 0 R /Unused 18 0 R >> >> >>',
  '<< /Type /Page /Parent 3 0 R /Contents 8 0 R >>',
  '<< /Type /Page /Parent 3 0 R /Contents 9 0 R /Resources << /Font << /F1 7 0 R >> /XObject << /J 15 0 R /S 16 0 R /Large 19 0 R >> >> >>',
  '<< /Type /Page /Parent 3 0 R /Contents 10 0 R >>',
  '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
  text('BT /F1 12 Tf 30 550 Td (Images first page) Tj ET\nq 60 0 0 50 10 100 cm /A Do Q\nq 65 0 0 55 100 100 cm /B Do Q\nq 60 0 0 50 200 100 cm /A Do Q\nq 1 0 0 1 300 100 cm /F Do Q'),
  text('BT /F1 12 Tf 30 550 Td (Images second page) Tj ET\nq 75 0 0 40 10 100 cm /J Do Q\nq 70 0 0 60 100 100 cm /S Do Q\nq 300 0 0 30 10 200 cm /Large Do Q'),
  text('BT /F1 12 Tf 30 550 Td (Text only third page) Tj ET'),
  img(32,24,'DeviceRGB',deflateSync(solid(32,24,[235,30,45])),'/Filter /FlateDecode'),
  img(width,height,'DeviceGray',deflateSync(Buffer.concat(rows)),`/Filter /FlateDecode /DecodeParms << /Predictor 15 /Columns ${width} /Colors 1 /BitsPerComponent 8 >>`),
  stream('/Type /XObject /Subtype /Form /FormType 1 /BBox [0 0 80 60] /Resources << /XObject << /C 14 0 R >> >>',Buffer.from('q 55 0 0 40 0 0 cm /C Do Q')),
  img(37,29,'DeviceRGB',solid(37,29,[30,215,80])),
  img(48,26,'DeviceRGB',jpeg,'/Filter /DCTDecode'),
  img(42,30,'DeviceRGB',deflateSync(solid(42,30,[230,180,30])),'/Filter /FlateDecode /SMask 17 0 R'),
  img(42,30,'DeviceGray',deflateSync(mask),'/Filter /FlateDecode'),
  img(31,21,'DeviceRGB',solid(31,21,[200,200,200])),
  img(1300,20,'DeviceRGB',deflateSync(solid(1300,20,[60,150,190])),'/Filter /FlateDecode'),
  '<< /Type /Page /Parent 3 0 R /Contents 21 0 R /Resources << /XObject << /A 11 0 R >> >> >>',
  text('q 300 0 0 240 0 0 cm /A Do Q'),
 ]);
}
async function decodeImage(data){
 const {data:pixels,info}=await sharp(Buffer.from(data,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
 const means=[0,0,0,0];for(let i=0;i<pixels.length;i++)means[i%4]+=pixels[i];
 return {width:info.width,height:info.height,means:means.map(v=>Math.round(v/(info.width*info.height))),pixels};
}
async function inspect(pdf,options={}){
 const r=await handler.read(pdf,options);assert.equal(r.metadata.isPdf,true,JSON.stringify(r));
 const pages=[];
 for(const p of r.metadata.pages){
  const images=[];
  for(const img of p.images){const d=await decodeImage(img.data);images.push({mime:img.mimeType,...d});}
  pages.push({page:p.pageNumber,text:p.text.trim(),images});
 }
 return pages;
}
const summary=pages=>pages.map(p=>({page:p.page,text:p.text,images:p.images.map(({pixels,...img})=>img)}));
try{
 const old=generate?null:JSON.parse(await fs.readFile(fixture,'utf8'));
 const pdf=path.join(temp,'images.pdf');
 const bytes=generate?await makeFixture():Buffer.from(old.initial,'base64');
 await fs.writeFile(pdf,bytes);
 const cases=[];
 for(const args of [{},{offset:1,length:1},{offset:2,length:1},{offset:-1},{length:0}]){
  const pages=await inspect(pdf,args);cases.push({args,expected:summary(pages)});
 }
 const res={initial:bytes.toString('base64'),cases};
 if(generate)await fs.writeFile(fixture,JSON.stringify(res,null,2)+'\n');else assert.deepEqual(res,old);
 console.log(JSON.stringify(cases.map(c=>c.expected)));
 if(process.argv[3]&&process.argv[3]!=='--generate-fixture'){
  const base=process.argv[3];
  for(const [i,c] of cases.entries()){
   const actual=JSON.parse(await fs.readFile(path.join(base,`pdf-images-${i}.json`),'utf8'));
   const expected=await inspect(pdf,c.args);
   assert.equal(actual.isError??false,false);
   let idx=1;
   for(const p of expected){
    for(const original of p.images){
     const block=actual.content[idx++];
     assert.equal(block.type,'image');assert.equal(block.mimeType,original.mime);
     const got=await decodeImage(block.data);
     assert.equal(got.width,original.width);assert.equal(got.height,original.height);
     let sum=0,alpha=0;
     for(let j=0;j<got.pixels.length;j++){
       const diff=Math.abs(got.pixels[j]-original.pixels[j]);
       if(j%4===3)alpha=Math.max(alpha,diff);else sum+=diff;
     }
     assert(sum/(got.width*got.height*3)<16,`pixel mean deviation ${sum/(got.width*got.height*3)}`);
     assert(alpha<3,`alpha deviation ${alpha}`);
    }
    const block=actual.content[idx++];assert.equal(block.type,'text');
    assert.equal(block.text.trim(),`<!-- Page: ${p.page} -->\n${p.text}`.trim());
   }
   assert.equal(idx,actual.content.length);
  }
  console.log('PASS actual upstream WebP and Rust MCP image/page order and decoded pixel comparison');
 }
}finally{await fs.rm(temp,{recursive:true,force:true});}
