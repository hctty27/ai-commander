// Stable frozen original color-key acceptance reference.
// The original full-reader concurrency bug remains separate evidence; never
// use its possibly corrupted all-page output as a candidate acceptance oracle.
// node tests/upstream_pdf_color_key_stable_reference.mjs UPSTREAM FIXTURE_DIR ORACLE_DIR [CANDIDATE_DIR]
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';

const upstream=path.resolve(process.argv[2]);
const fixtures=path.resolve(process.argv[3]);
const oracle=path.resolve(process.argv[4]);
const candidate=process.argv[5] ? path.resolve(process.argv[5]) : null;
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-color-key-stable-oracle-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const expected=JSON.parse(await fs.readFile(path.join(fixtures,'expected.json'),'utf8'));
assert.deepEqual(expected.map(x=>x.name),['normal','flate_control','zero']);
assert.deepEqual(expected[0].pages,expected[1].pages);
const SHAS={
 normal:'7178eb0c83a57a25d49b880baaaadda88eef2f87b450ad3d9b584a5003d6c1ed',
 flate_control:'a10583d50e06c8a5a97bb56938781182ace8ac8fb8e0ef629c94702df6400732',
 zero:'603dc3a10ec7d2acfb9f98c793d78c181a4a17b426159d7aac6e7f853bcf7403',
};
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');
assert.equal(sharp.versions.sharp,'0.35.5');

function sha(bytes) {return createHash('sha256').update(bytes).digest('hex');}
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
function alphaDeviation(actual,want) {
 assert.equal(actual.length,want.length);
 let max=0,count=0;
 for(let i=3;i<actual.length;i+=4) {
  const diff=Math.abs(actual[i]-want[i]);
  if(diff) count++;
  max=Math.max(max,diff);
 }
 return {max,count};
}
function alphaCheck(actual,want) {
 const {max}=alphaDeviation(actual,want);
 assert(max<3,'decoded alpha deviation from independent binary mask '+max);
 return max;
}
function differences(after,before,want) {
 assert.equal(after.length,before.length);
 const raw=Buffer.from(want.raw,'base64');
 assert.equal(after.length,raw.length);
 let sum=0,visible=0,visibleSamples=0,alpha=0;
 for(let j=0;j<after.length;j++) {
  const diff=Math.abs(after[j]-before[j]);
  if(j%4===3) alpha=Math.max(alpha,diff);
  else {
   sum+=diff;
   if(raw[j-j%4+3]===255) {visible+=diff;visibleSamples++;}
  }
 }
 return {rgb:sum/(want.width*want.height*3),visibleRgb:visibleSamples?visible/visibleSamples:0,alpha};
}
function cases(pages) {
 return [[{},pages],[{offset:1,length:1},pages.slice(1)],[{offset:0,length:1},pages.slice(0,1)]];
}
function shape(image,want) {
 assert.equal(image.width,want.width);
 assert.equal(image.height,want.height);
}
function handlerPages(result,pages) {
 assert.equal(result.metadata.isPdf,true,'actual frozen PDF handler');
 assert.equal(result.metadata.pages.length,pages.length);
 for(const [i,page] of pages.entries()) {
  const actual=result.metadata.pages[i];
  assert.equal(actual.pageNumber,page.page);
  assert.equal(actual.text.trim(),page.text);
  assert.equal(actual.images.length,page.images.length);
 }
 return result.metadata.pages;
}

try {
 if(!candidate) {
  const {unpdfPackage}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/extract-images.js')).href);
  const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
  const {getDocumentProxy,extractImages,getResolvedPDFJS}=await unpdfPackage.load();
  const pdfjs=await getResolvedPDFJS();
  assert.equal(pdfjs.version,'6.4.299');
  console.log('LOCKED_ORIGINAL_DECODERS',JSON.stringify({pdfjs:pdfjs.version,sharp:sharp.versions.sharp}));
  await fs.mkdir(oracle,{recursive:true});
  const handler=new PdfFileHandler();
  for(const record of expected) {
   const pdf=path.join(fixtures,record.name+'.pdf');
   const bytes=await fs.readFile(pdf);
   assert.equal(sha(bytes),SHAS[record.name]);
   assert.equal(record.sha256,SHAS[record.name]);
   assert.deepEqual(bytes,Buffer.from(record.initial,'base64'));
   const doc=await getDocumentProxy(new Uint8Array(bytes));
   try {
    assert.equal(doc.numPages,2);
    for(const page of record.pages) {
     const imgs=await extractImages(doc,page.page);
     assert.equal(imgs.length,page.images.length,'raw paint order/count '+record.name+' page '+page.page);
     for(const [i,want] of page.images.entries()) {
      const actual=imgs[i];
      shape(actual,want);
      if(want.rgba) assert.equal(actual.channels,4);
      assert.deepEqual(rgba(actual),Buffer.from(want.raw,'base64'),
        'exact independent raw RGBA INCLUDING hidden RGB '+record.name+' page '+page.page+' '+want.name);
      console.log('PASS frozen sequential raw exact RGBA',record.name,'page',page.page,want.name);
     }
    }
   } finally {
    await doc.loadingTask.destroy();
   }
   // Each actual handler call reads just one selected image page from
   // fresh file bytes. Build every canonical comparison from these real
   // per-page WebPs, never from the concurrently decoded all-page call.
   const stable=new Map();
   for(const page of record.pages) {
    const result=await handler.read(pdf,{offset:page.page-1,length:1});
    const [actual]=handlerPages(result,[page]);
    const output=[];
    for(const [k,want] of page.images.entries()) {
     const image=actual.images[k];
     assert.equal(image.mimeType,want.mime);
     const got=await decoded(image.data);
     shape(got,want);
     alphaCheck(got.pixels,Buffer.from(want.raw,'base64'));
     output.push(image.data);
    }
    stable.set(page.page,output);
    console.log('PASS frozen stable per-page handler image and page order',record.name,'page',page.page);
   }
   for(const [i,[,pages]] of cases(record.pages).entries()) {
    const output=pages.flatMap(page=>stable.get(page.page));
    await fs.writeFile(path.join(oracle,record.name+'-'+i+'.json'),JSON.stringify(output));
    console.log('PASS canonical stable per-page WebP window',record.name,'case',i);
   }
   // Observe the actual full original handler once, independently of
   // reference construction. Only the precise documented mutation signature
   // is permitted if reproduced; nondeterministic non-reproduction is fine.
   const full=handlerPages(await handler.read(pdf,{}),record.pages);
   let knownBugObserved=false;
   for(const [i,page] of record.pages.entries()) {
    for(const [k,want] of page.images.entries()) {
     const image=full[i].images[k];
     assert.equal(image.mimeType,want.mime);
     const got=await decoded(image.data);
     const before=await decoded(stable.get(page.page)[k]);
     shape(got,want);shape(before,want);
     const raw=Buffer.from(want.raw,'base64');
     const alpha=alphaDeviation(got.pixels,raw);
     if(record.name==='normal' && page.page===2 && want.name==='A' && alpha.max>=3) {
      // CI51748946149's actual original diagnostic proved this exact
      // second-page raw A repeated XObject was decoded from already
      // inverse-mapped samples. This is observation, not equivalence.
      assert.equal(alpha.max,255);
      assert.equal(alpha.count,624);
      const corrupted=Buffer.from(raw);
      for(let j=0;j<corrupted.length;j+=4) {
       corrupted[j]=255-corrupted[j];
       corrupted[j+2]=255-corrupted[j+2];
       corrupted[j+3]=255;
       assert.equal(got.pixels[j+3],255);
      }
      const signature=differences(got.pixels,corrupted,want);
      assert(signature.rgb<16,'unexpected RGB signature of old original concurrency bug '+signature.rgb);
      knownBugObserved=true;
      console.log('OBSERVED known original all-page mutation bug',JSON.stringify({
       fixture:record.name,page:page.page,name:want.name,alphaMismatch:alpha.count,maxAlpha:alpha.max,
       firstExpected:[...raw.subarray(0,4)],firstActual:[...got.pixels.subarray(0,4)],corruptedRgbMean:signature.rgb,
       usedAsAcceptanceOracle:false,
      }));
     } else {
      alphaCheck(got.pixels,raw);
      const diff=differences(got.pixels,before.pixels,want);
      assert(diff.rgb<16,'unexpected frozen full/per-page RGB divergence '+record.name+' '+page.page+' '+want.name+' '+diff.rgb);
      assert(diff.alpha<3,'unexpected frozen full/per-page alpha divergence');
     }
    }
   }
   console.log('PASS actual original full-reader observation',JSON.stringify({
    fixture:record.name,knownBugObserved,usedAsAcceptanceOracle:false,
   }));
   assert.equal(sha(await fs.readFile(pdf)),record.sha256,'original reads leave synthetic source intact');
  }
 } else {
  let painted=0,maxRGB=0,maxVisible=0,maxAlpha=0;
  for(const record of expected) {
   for(const [i,[,wants]] of cases(record.pages).entries()) {
    const outputName=record.name+'-'+i+'.json';
    const original=JSON.parse(await fs.readFile(path.join(oracle,outputName),'utf8'));
    const result=JSON.parse(await fs.readFile(path.join(candidate,outputName),'utf8'));
    assert.equal(result.isError??false,false);
    let index=1,imageIndex=0;
    for(const page of wants) {
     for(const want of page.images) {
      const block=result.content[index++];
      assert.equal(block.type,'image');
      assert.equal(block.mimeType,want.mime);
      const after=await decoded(block.data);
      const before=await decoded(original[imageIndex++]);
      shape(before,want);shape(after,want);
      maxAlpha=Math.max(maxAlpha,alphaCheck(after.pixels,Buffer.from(want.raw,'base64')));
      const diff=differences(after.pixels,before.pixels,want);
      assert(diff.rgb<16,'post-WebP all RGB mean deviation '+record.name+' '+want.name+' '+diff.rgb);
      assert(diff.alpha<3,'post-WebP alpha deviation '+diff.alpha);
      maxRGB=Math.max(maxRGB,diff.rgb);
      maxVisible=Math.max(maxVisible,diff.visibleRgb);
      maxAlpha=Math.max(maxAlpha,diff.alpha);
      painted++;
     }
     const text=result.content[index++];
     assert.equal(text.type,'text');
     assert.equal(text.text.trim(),'\x3c!-- Page: '+page.page+' -->\n'+page.text);
    }
    assert.equal(index,result.content.length);
    assert.equal(imageIndex,original.length);
   }
  }
  assert.equal(painted,38);
  console.log('PASS actual native MCP and stable original per-page decoded color-key WebP',
    {painted,maxRGB,maxVisible,maxAlpha,buggyAllPageOutputUsed:false});
 }
} finally {
 await fs.rm(temp,{recursive:true,force:true});
}
