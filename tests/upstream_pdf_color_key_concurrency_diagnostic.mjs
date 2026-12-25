// Original-only forensic diagnostic. This is NOT a candidate acceptance test.
// Execute each small synthetic comparison once. Record every mismatching
// pixel group and document-buffer mutation without changing the old oracle.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {fileURLToPath,pathToFileURL} from 'node:url';

const upstream=path.resolve(process.argv[2]);
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-color-key-original-diagnostic-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const records=JSON.parse(await fs.readFile(fileURLToPath(new URL('./pdf_color_key_concurrency_fixture.json',import.meta.url)),'utf8'));
assert.deepEqual(records.map(x=>x.name),['normal','flate_control']);
assert.deepEqual(records[0].pages,records[1].pages);
const SHAS={
 normal:'7178eb0c83a57a25d49b880baaaadda88eef2f87b450ad3d9b584a5003d6c1ed',
 flate_control:'a10583d50e06c8a5a97bb56938781182ace8ac8fb8e0ef629c94702df6400732',
};
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');
assert.equal(sharp.versions.sharp,'0.35.5');
const {unpdfPackage,extractImagesFromPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/extract-images.js')).href);
const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
const {getDocumentProxy,extractImages,getResolvedPDFJS}=await unpdfPackage.load();
const pdfjs=await getResolvedPDFJS();
assert.equal(pdfjs.version,'6.4.299');
console.log('LOCKED_ORIGINAL_DECODERS',JSON.stringify({pdfjs:pdfjs.version,sharp:sharp.versions.sharp}));
const imageRows=[],bufferRows=[],caseErrors=[];

function sha(bytes) {return createHash('sha256').update(bytes).digest('hex');}
function emit(kind,row) {console.log(kind,JSON.stringify(row));}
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
function histogram(values) {
 const hist={};
 for(const v of values) hist[v]=(hist[v]??0)+1;
 return hist;
}
function measures(actual,want) {
 const expected=Buffer.from(want.raw,'base64');
 assert.equal(actual.length,want.width*want.height*4);
 assert.equal(actual.length,expected.length);
 let differentBytes=0,differentPixels=0,alphaMismatch=0,maxAlpha=0,rgbMax=0,rgbSum=0,visibleSum=0,visibleCount=0,first=null,firstAlpha=null;
 const alphaBefore=[],alphaAfter=[];
 for(let i=0;i<actual.length;i+=4) {
  let pixelDiff=false;
  for(let ch=0;ch<4;ch++) {
   const dist=Math.abs(actual[i+ch]-expected[i+ch]);
   if(dist) {differentBytes++;pixelDiff=true;}
   if(ch===3) {
    alphaBefore.push(expected[i+ch]);alphaAfter.push(actual[i+ch]);
    maxAlpha=Math.max(maxAlpha,dist);
    if(dist) {
     alphaMismatch++;
     if(!firstAlpha) firstAlpha={x:(i/4)%want.width,y:Math.floor(i/4/want.width),expected:[...expected.subarray(i,i+4)],actual:[...actual.subarray(i,i+4)]};
    }
   } else {
    rgbMax=Math.max(rgbMax,dist);rgbSum+=dist;
    if(expected[i+3]===255) {visibleCount++;visibleSum+=dist;}
   }
  }
  if(pixelDiff) {
   differentPixels++;
   if(!first) first={x:(i/4)%want.width,y:Math.floor(i/4/want.width),expected:[...expected.subarray(i,i+4)],actual:[...actual.subarray(i,i+4)]};
  }
 }
 return {expectedSha:sha(expected),actualSha:sha(actual),differentBytes,differentPixels,alphaMismatch,maxAlpha,rgbMax,rgbMean:rgbSum/(want.width*want.height*3),visibleRgbMean:visibleCount?visibleSum/visibleCount:0,expectedAlpha:histogram(alphaBefore),actualAlpha:histogram(alphaAfter),first,firstAlpha};
}
function observeImage(record,mode,page,index,want,pixels,extra={}) {
 const row={fixture:record.name,mode,page,index,name:want.name,width:want.width,height:want.height,...extra,...measures(pixels,want)};
 imageRows.push(row);
 emit('IMAGE',row);
 return row;
}
async function decoded(data) {
 const {data:pixels,info}=await sharp(data).ensureAlpha().raw().toBuffer({resolveWithObject:true});
 assert.equal(info.channels,4);
 return {pixels,width:info.width,height:info.height};
}
function assertShape(img,want) {
 assert.equal(img.width,want.width,'width '+want.name);
 assert.equal(img.height,want.height,'height '+want.name);
}
function streamRegion(bytes,oid) {
 const marker=Buffer.from(oid+' 0 obj\n');
 const head=bytes.indexOf(marker);
 assert(head>=0 && head===bytes.lastIndexOf(marker),'synthetic XObject marker');
 const sep=Buffer.from('\nstream\n');
 const headerEnd=bytes.indexOf(sep,head);
 assert(headerEnd>head);
 const header=bytes.subarray(head,headerEnd).toString('ascii');
 const length=Number(header.match(/\/Length (\d+)/)?.[1]);
 const start=headerEnd+sep.length;
 assert(Number.isInteger(length)&&length>0&&start+length<=bytes.length);
 return {start,end:start+length,filtered:header.includes('/Filter /FlateDecode')};
}
async function bufferSnapshot(record,doc,mode,when,bytes,region,mappedRGB) {
 const actual=Buffer.from(await doc.getData());
 assert.equal(actual.length,bytes.length,'loaded document length');
 let changed=0,outsideA=0,first=null;
 for(let i=0;i<bytes.length;i++) {
  if(bytes[i]!==actual[i]) {
   changed++;
   if(i<region.start||i>=region.end) outsideA++;
   if(first===null) first=i;
  }
 }
 const sample=actual.subarray(region.start,region.end);
 const row={fixture:record.name,mode,when,expectedPdfSha:sha(bytes),actualPdfSha:sha(actual),changedBytes:changed,
  changedOutsideA:outsideA,firstChangedOffset:first,AOffset:region.start,ALength:region.end-region.start,
  AStoredSha:sha(sample),AOriginalStoredSha:sha(bytes.subarray(region.start,region.end)),
  AEqualsExpectedMappedRGB:!region.filtered&&sample.equals(mappedRGB)};
 bufferRows.push(row);
 emit('BUFFER',row);
 if(when==='before') assert.equal(changed,0,'fresh document source');
}
async function rawCase(record,bytes,region,mappedRGB,parallel) {
 const mode=parallel?'parallel-raw':'sequential-raw';
 const doc=await getDocumentProxy(new Uint8Array(bytes));
 try {
  assert.equal(doc.numPages,2);
  await bufferSnapshot(record,doc,mode,'before',bytes,region,mappedRGB);
  const observe=async(page,imgs)=>{
   assert.equal(imgs.length,page.images.length,mode+' '+page.page+' image count');
   for(const [index,want] of page.images.entries()) {
    const img=imgs[index];
    assertShape(img,want);
    const pixels=rgba(img);
    observeImage(record,mode,page.page,index,want,pixels,{channels:img.channels,key:img.key});
    if(!parallel) {
     // Exact same unmodified raw data and encoder options as frozen
     // extract-images.ts; the synthetic dimensions never require resize.
     const webp=await sharp(Buffer.from(img.data),{raw:{width:img.width,height:img.height,channels:img.channels}})
       .webp({quality:85}).toBuffer();
     const after=await decoded(webp);
     assertShape(after,want);
     observeImage(record,'sequential-direct-sharp',page.page,index,want,after.pixels,{channels:img.channels,key:img.key});
    }
   }
  };
  if(parallel) {
   // Exactly one same-document concurrent extraction, matching the old
   // production batch. No retry or loop to artificially induce a race.
   const result=await Promise.all(record.pages.map(page=>extractImages(doc,page.page)));
   for(const [j,page] of record.pages.entries()) await observe(page,result[j]);
   await bufferSnapshot(record,doc,mode,'after-batch',bytes,region,mappedRGB);
  } else {
   for(const page of record.pages) {
    await observe(page,await extractImages(doc,page.page));
    await bufferSnapshot(record,doc,mode,'after-page-'+page.page,bytes,region,mappedRGB);
   }
  }
 } finally {
  await doc.loadingTask.destroy();
 }
}
async function compareWebp(record,mode,pages,imagesForPage) {
 for(const page of pages) {
  const imgs=imagesForPage(page.page);
  assert(Array.isArray(imgs),'images missing '+page.page);
  assert.equal(imgs.length,page.images.length,mode+' '+page.page+' image count');
  for(const [i,want] of page.images.entries()) {
   const img=imgs[i];
   assertShape(img,want);
   assert.equal(img.mimeType,'image/webp');
   const got=await decoded(Buffer.from(img.data,'base64'));
   assertShape(got,want);
   observeImage(record,mode,page.page,i,want,got.pixels,{originalSize:img.originalSize,objId:img.objId});
  }
 }
}
async function originalExtractor(record,bytes,pages) {
 const mode='extractor-'+(pages.length===2?'batch':'page-'+pages[0].page);
 const result=await extractImagesFromPdf(new Uint8Array(bytes),pages.map(p=>p.page),{format:'webp',quality:85});
 await compareWebp(record,mode,pages,p=>result[p]);
}
async function originalHandler(record,pdf,pages) {
 const mode='handler-'+(pages.length===2?'all':'page-'+pages[0].page);
 const result=await new PdfFileHandler().read(pdf,pages.length===2?{}:{offset:pages[0].page-1,length:1});
 assert.equal(result.metadata.isPdf,true,mode+' actual handler error');
 assert.equal(result.metadata.pages.length,pages.length);
 for(const [i,p] of pages.entries()) {
  const got=result.metadata.pages[i];
  assert.equal(got.pageNumber,p.page);
  assert.equal(got.text.trim(),p.text);
 }
 await compareWebp(record,mode,pages,p=>result.metadata.pages.find(x=>x.pageNumber===p)?.images);
}
async function compareCase(fixture,mode,fn) {
 try {await fn();}
 catch(e) {
  const row={fixture,mode,error:String(e),stack:e?.stack};
  caseErrors.push(row);
  emit('CASE_ERROR',row);
 }
}

try {
 for(const record of records) {
  const bytes=Buffer.from(record.initial,'base64');
  assert.equal(sha(bytes),record.sha256);
  assert.equal(record.sha256,SHAS[record.name]);
  const pdf=path.join(temp,record.name+'.pdf');
  await fs.writeFile(pdf,bytes);
  const region=streamRegion(bytes,8);
  assert.equal(region.filtered,record.name==='flate_control');
  const a=record.pages[0].images.find(x=>x.name==='A');
  const mappedRGB=Buffer.from(Buffer.from(a.raw,'base64').filter((_,i)=>i%4!==3));
  assert.equal(mappedRGB.length,65*24*3);
  // Two raw cases, one batch and one singleton per page for each of the
  // actual extractor and handler, each with a fresh PDF document.
  await compareCase(record.name,'sequential-raw/direct-sharp',()=>rawCase(record,bytes,region,mappedRGB,false));
  await compareCase(record.name,'parallel-raw',()=>rawCase(record,bytes,region,mappedRGB,true));
  for(const pages of [[record.pages[0]],[record.pages[1]],record.pages]) {
   await compareCase(record.name,'extractor-'+pages.map(p=>p.page).join(','),()=>originalExtractor(record,bytes,pages));
  }
  for(const pages of [[record.pages[0]],[record.pages[1]],record.pages]) {
   await compareCase(record.name,'handler-'+pages.map(p=>p.page).join(','),()=>originalHandler(record,pdf,pages));
  }
  assert.equal(sha(await fs.readFile(pdf)),record.sha256,'synthetic file bytes on disk unchanged');
 }
 const summary={originalOnly:true,notCandidateParityEvidence:true,
  rawRows:imageRows.filter(r=>r.mode.endsWith('-raw')).length,
  webpRows:imageRows.filter(r=>!r.mode.endsWith('-raw')).length,
  rawDifferences:imageRows.filter(r=>r.mode.endsWith('-raw')&&r.differentBytes).map(r=>({fixture:r.fixture,mode:r.mode,page:r.page,name:r.name,key:r.key,differentBytes:r.differentBytes,maxAlpha:r.maxAlpha,first:r.first,firstAlpha:r.firstAlpha})),
  webpAlphaDifferences:imageRows.filter(r=>!r.mode.endsWith('-raw')&&r.maxAlpha>=3).map(r=>({fixture:r.fixture,mode:r.mode,page:r.page,name:r.name,maxAlpha:r.maxAlpha,firstAlpha:r.firstAlpha})),
  mutations:bufferRows.filter(r=>r.changedBytes>0),
  caseErrors};
 emit('DIAGNOSTIC_SUMMARY',summary);
 // A diagnostic is successful only when all fixed comparisons ran. Pixel
 // differences are observations, never a substitute for the failed parity gate.
 assert.equal(caseErrors.length,0,'incomplete diagnostic comparisons');
 assert.equal(imageRows.length,84,'expected one comparison per fixed image/case');
 assert.equal(bufferRows.length,10,'expected fixed document snapshots');
 console.log('ORIGINAL_ONLY_DIAGNOSTIC_COMPLETE - not a parity gate');
} finally {
 await fs.rm(temp,{recursive:true,force:true});
}
