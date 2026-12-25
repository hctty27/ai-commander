// First-gate actual frozen DesktopCommanderMCP v0.3.9 raw and WebP oracle.
// Usage:
//   node tests/upstream_pdf_explicit_mask_reference.mjs UPSTREAM FIXTURE_DIR ORACLE_DIR
//   node tests/upstream_pdf_explicit_mask_reference.mjs UPSTREAM FIXTURE_DIR ORACLE_DIR CANDIDATE_DIR
// The first invocation must succeed before building/testing the candidate.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';

const upstream=path.resolve(process.argv[2]);
const fixtures=path.resolve(process.argv[3]);
const oracle=path.resolve(process.argv[4]);
const candidate=process.argv[5] ? path.resolve(process.argv[5]) : null;
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-explicit-mask-oracle-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';

const expected=JSON.parse(await fs.readFile(path.join(fixtures,'expected.json'),'utf8'));
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');

function rgba(img) {
 const count=img.width*img.height;
 assert([1,3,4].includes(img.channels));
 assert.equal(img.data.length,count*img.channels);
 const raw=Buffer.alloc(count*4);
 for(let i=0;i<count;i++) {
  const x=i*img.channels, y=i*4;
  raw[y]=img.data[x];
  raw[y+1]=img.data[x+(img.channels===1?0:1)];
  raw[y+2]=img.data[x+(img.channels===1?0:2)];
  raw[y+3]=img.channels===4?img.data[x+3]:255;
 }
 return raw;
}

async function decoded(data) {
 const {data:pixels,info}=await sharp(Buffer.from(data,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
 assert.equal(info.channels,4);
 return {pixels,width:info.width,height:info.height};
}

function alphaCheck(actual,want) {
 assert.equal(actual.length,want.length);
 let max=0;
 for(let i=3;i<actual.length;i+=4) {
  max=Math.max(max,Math.abs(actual[i]-want[i]));
 }
 assert(max<3,'decoded alpha deviation from independent binary mask '+max);
 return max;
}

const cases=[
 [{},expected],
 [{offset:1,length:1},expected.slice(1)],
 [{offset:0,length:1},expected.slice(0,1)],
];

try {
 if(!candidate) {
  const {unpdfPackage}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/extract-images.js')).href);
  const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
  const {getDocumentProxy,extractImages}=await unpdfPackage.load();
  const pdf=path.join(fixtures,'good.pdf');
  const bytes=await fs.readFile(pdf);
  const doc=await getDocumentProxy(new Uint8Array(bytes));
  try {
   assert.equal(doc.numPages,2);
   for(const page of expected) {
    const imgs=await extractImages(doc,page.page);
    assert.equal(imgs.length,page.images.length,'raw paint order/count page '+page.page);
    for(const [i,want] of page.images.entries()) {
     const actual=imgs[i];
     assert.equal(actual.width,want.width);
     assert.equal(actual.height,want.height);
     if(want.masked) assert.equal(actual.channels,4);
     assert.deepEqual(rgba(actual),Buffer.from(want.raw,'base64'),
       'exact independent raw RGBA INCLUDING hidden RGB page '+page.page+' '+want.name);
     console.log('PASS frozen raw exact RGBA page',page.page,want.name);
    }
   }
  } finally {
   await doc.loadingTask.destroy();
  }
  await fs.mkdir(oracle,{recursive:true});
  const handler=new PdfFileHandler();
  for(const [i,[args,wants]] of cases.entries()) {
   const result=await handler.read(pdf,args);
   assert.equal(result.metadata.isPdf,true,'original PDF handler');
   assert.equal(result.metadata.pages.length,wants.length);
   const output=[];
   for(const [j,page] of wants.entries()) {
    const actual=result.metadata.pages[j];
    assert.equal(actual.pageNumber,page.page);
    assert.equal(actual.text.trim(),page.text);
    assert.equal(actual.images.length,page.images.length);
    for(const [k,want] of page.images.entries()) {
     const image=actual.images[k];
     assert.equal(image.mimeType,want.mime);
     const got=await decoded(image.data);
     assert.equal(got.width,want.width);
     assert.equal(got.height,want.height);
     alphaCheck(got.pixels,Buffer.from(want.raw,'base64'));
     output.push(image.data);
    }
   }
   await fs.writeFile(path.join(oracle,'case-'+i+'.json'),JSON.stringify(output));
   console.log('PASS frozen handler image and page order case',i);
  }
  // Not part of the supported candidate: record actual original behavior
  // when /SMask /None coexists with /Mask, without assuming what it does.
  let noneDoc;
  try {
   noneDoc=await getDocumentProxy(new Uint8Array(await fs.readFile(path.join(fixtures,'none_conflict.pdf'))));
   const none=await extractImages(noneDoc,1);
   const a=none.find(im=>im.width===65&&im.height===24);
   const observed=a?rgba(a):null;
   const wanted=Buffer.from(expected[0].images[0].raw,'base64');
   console.log('Frozen SMask None conflict observation',
     !observed?'omitted':observed.equals(wanted)?'applied explicit mask':
       observed.every((v,i)=>i%4!==3||v===255)?'all opaque':'other');
  } catch(e) {
   console.log('Frozen SMask None conflict observation: error',String(e));
  } finally {
   if(noneDoc) await noneDoc.loadingTask.destroy();
  }
 } else {
  let painted=0,maxRGB=0,maxVisible=0,maxAlpha=0;
  for(const [i,[,wants]] of cases.entries()) {
   const original=JSON.parse(await fs.readFile(path.join(oracle,'case-'+i+'.json'),'utf8'));
   const result=JSON.parse(await fs.readFile(path.join(candidate,'case-'+i+'.json'),'utf8'));
   assert.equal(result.isError??false,false);
   let index=1,imageIndex=0;
   for(const page of wants) {
    for(const want of page.images) {
     const block=result.content[index++];
     assert.equal(block.type,'image');
     assert.equal(block.mimeType,want.mime);
     const after=await decoded(block.data);
     const before=await decoded(original[imageIndex++]);
     assert.equal(before.width,want.width);
     assert.equal(before.height,want.height);
     assert.equal(after.width,want.width);
     assert.equal(after.height,want.height);
     const raw=Buffer.from(want.raw,'base64');
     maxAlpha=Math.max(maxAlpha,alphaCheck(after.pixels,raw));
     let sum=0,visible=0,visibleSamples=0,alpha=0;
     for(let j=0;j<after.pixels.length;j++) {
      const diff=Math.abs(after.pixels[j]-before.pixels[j]);
      if(j%4===3) alpha=Math.max(alpha,diff);
      else {
       sum+=diff;
       if(raw[j-j%4+3]===255) {
        visible+=diff;visibleSamples++;
       }
      }
     }
     const rgb=sum/(want.width*want.height*3);
     const visibleRgb=visibleSamples?visible/visibleSamples:0;
     assert(rgb<16,'post-WebP all RGB mean deviation '+rgb);
     assert(alpha<3,'post-WebP alpha deviation '+alpha);
     maxRGB=Math.max(maxRGB,rgb);
     maxVisible=Math.max(maxVisible,visibleRgb);
     maxAlpha=Math.max(maxAlpha,alpha);
     painted++;
    }
    const text=result.content[index++];
    assert.equal(text.type,'text');
    assert.equal(text.text.trim(),'\x3c!-- Page: '+page.page+' -->\n'+page.text);
   }
   assert.equal(index,result.content.length);
   assert.equal(imageIndex,original.length);
  }
  console.log('PASS actual native MCP and frozen original decoded WebP',
    {painted,maxRGB,maxVisible,maxAlpha});
 }
} finally {
 await fs.rm(temp,{recursive:true,force:true});
}
