// Actual frozen v0.3.9 PDF page operations/metadata compared to synthetic nested pages.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
const upstream=path.resolve(process.argv[2]);
const require=createRequire(path.join(upstream,'package.json'));
const {PDFDocument, PDFName, PDFNumber, StandardFonts}=require('pdf-lib');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-ref-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./pdf_page_fixture.json',import.meta.url));
const generate=process.argv.includes('--generate-fixture');
const {editPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/manipulations.js')).href);
const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
const h=new PdfFileHandler(),name=PDFName.of;
async function nested(labels, size, crop, rotate, title){
 const doc=await PDFDocument.create();doc.setTitle(title);doc.setAuthor('Test Author');
 const font=await doc.embedFont(StandardFonts.Helvetica);
 const pages=labels.map(label=>{const p=doc.addPage(size);p.drawText(label,{x:80,y:160,font,size:14});return p;});
 // Each page uses the same font key after normalization; inherit resources from
 // a branch while keeping individual page contents and explicit size overrides.
 const root=doc.catalog.Pages(),ctx=doc.context,rootRef=doc.catalog.get(name('Pages'));
 const branch=ctx.obj({Type:'Pages',Parent:rootRef,Kids:pages.map(p=>p.ref),Count:pages.length,MediaBox:[0,0,...size],CropBox:crop,Rotate:rotate});
 const branchRef=ctx.register(branch);
 root.set(name('Kids'),ctx.obj([branchRef]));root.set(name('Count'),PDFNumber.of(pages.length));
 // Keep each page's own distinct font-resource key, but move resource dict up
 // for the first page to verify inheritance.
 branch.set(name('Resources'),pages[0].node.get(name('Resources')));
 pages.forEach((p,i)=>{p.node.set(name('Parent'),branchRef);p.node.delete(name('MediaBox'));if(i===0)p.node.delete(name('Resources'));});
 return Buffer.from(await doc.save({useObjectStreams:false}));
}
async function snapshot(file){
 const d=await PDFDocument.load(await fs.readFile(file));const r=await h.read(file);
 assert.equal(r.metadata?.isPdf,true,JSON.stringify(r));
 return {title:d.getTitle(),author:d.getAuthor(),pages:r.metadata.pages.map(p=>p.text.trim()),geometry:d.getPages().map(p=>({size:p.getSize(),crop:p.getCropBox(),rotate:p.getRotation().angle}))};
}
try{
 const old=generate?null:JSON.parse(await fs.readFile(fixture,'utf8'));
 const main=path.join(temp,'main.pdf'),source=path.join(temp,'source.pdf');
 const mainBytes=generate?await nested(['Alpha','Beta','Gamma'],[500,700],[12,14,475,675],90,'Destination'):Buffer.from(old.main,'base64');
 const sourceBytes=generate?await nested(['Delta','Epsilon'],[320,440],[0,0,320,440],0,'Source'):Buffer.from(old.source,'base64');
 await fs.writeFile(main,mainBytes);await fs.writeFile(source,sourceBytes);
 const original=await snapshot(main);
 const cases=[];
 for(const ops of [
  [{type:'delete',pageIndexes:[-1,0,0]}],
  [{type:'insert',pageIndex:-1,sourcePdfPath:'source.pdf'}],
  [{type:'delete',pageIndexes:[1]},{type:'insert',pageIndex:2,sourcePdfPath:'source.pdf'},{type:'delete',pageIndexes:[-2]}],
 ]){
  const actual=ops.map(o=>({...o,...(o.sourcePdfPath?{sourcePdfPath:source}:{})}));
  const out=path.join(temp,'out.pdf');await fs.writeFile(out,await editPdf(main,actual));
  cases.push({ops,expected:await snapshot(out)});
 }
 const result={main:mainBytes.toString('base64'),source:sourceBytes.toString('base64'),original,cases};
 if(generate)await fs.writeFile(fixture,JSON.stringify(result,null,2)+'\n');else assert.deepEqual(result,old);
 // Optionally verify Rust MCP output using the same real upstream parser/geometry.
 if(process.argv[3] && process.argv[3]!=='--generate-fixture'){
  for(const [i,c] of cases.entries()) assert.deepEqual(await snapshot(path.join(process.argv[3],`pdf-case-${i}.pdf`)),c.expected);
 }
 console.log('PASS frozen PDF reference: nested inherited pages, negative indices, duplicate deletion, multi-page import, title/author, order and geometry');
}finally{await fs.rm(temp,{recursive:true,force:true});}
