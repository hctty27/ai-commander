// Actual frozen original Markdown-to-PDF (Chromium) and PDF.js extraction.
// Only synthetic, explicitly allowed asset files in an isolated temporary folder.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
const upstream=path.resolve(process.argv[2]),native=path.resolve(process.argv[3]);
const require=createRequire(path.join(upstream,'package.json'));
const sharp=require('sharp');
const {PDFDocument}=require('pdf-lib');
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-md-img-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
 const base=path.join(tmp,'pdf assets');await fs.mkdir(base);
 const assets=JSON.parse(await fs.readFile(new URL('./pdf_markdown_assets.json',import.meta.url)));
 await fs.writeFile(path.join(base,'red alpha.png'),Buffer.from(assets.alpha_png,'base64'));
 await fs.writeFile(path.join(base,'blue.jpg'),Buffer.from(assets.blue_jpeg,'base64'));
 if(process.env.AIC_REFERENCE_CHROME){
   const dir=path.join(tmp,'.claude-server-commander','puppeteer-cache','chrome','local','chrome-linux64');
   await fs.mkdir(dir,{recursive:true});await fs.symlink(process.env.AIC_REFERENCE_CHROME,path.join(dir,'chrome'));
 }
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {parseMarkdownToPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/markdown.js')).href);
 const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
 const {editPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/manipulations.js')).href);
 const h=new PdfFileHandler();
 const md='Before image\n\n![Alpha](red%20alpha.png)\n\nBetween images\n\n![Blue](blue.jpg)\n\nAfter image\n\n<div class="page-break"></div>\n\nSecond page\n\n![Blue again][blue]\n\n[blue]: blue.jpg';
 const opts={basedir:base,pdf_options:{printBackground:false}};
 const original=path.join(tmp,'generated.pdf');await fs.writeFile(original,await parseMarkdownToPdf(md,opts));
 async function snapshot(file){
    const r=await h.read(file);assert.equal(r.metadata?.isPdf,true);
    const pages=[];
    for(const p of r.metadata.pages){
      const pics=[];
      for(const img of p.images){
        assert.equal(img.mimeType,'image/webp');
        const {data,info}=await sharp(Buffer.from(img.data,'base64')).ensureAlpha().raw().toBuffer({resolveWithObject:true});
        pics.push({w:info.width,h:info.height,data});
      }
      pages.push({text:p.text,pics});
    }
    return pages;
 }
 function compare(a,b){
    assert.equal(a.length,b.length);
    for(let p=0;p<a.length;p++){
      assert.equal(a[p].pics.length,b[p].pics.length,JSON.stringify({p,a:a[p].pics.length,b:b[p].pics.length}));
      for(let i=0;i<a[p].pics.length;i++){
        const x=a[p].pics[i],y=b[p].pics[i];assert.deepEqual([x.w,x.h],[y.w,y.h]);
        let alphaError=0,rgbError=0,n=0;
        for(let j=0;j<x.data.length;j+=4){alphaError+=Math.abs(x.data[j+3]-y.data[j+3]);if(x.data[j+3]>64&&y.data[j+3]>64){for(let k=0;k<3;k++){rgbError+=Math.abs(x.data[j+k]-y.data[j+k]);n++;}}}
        assert.ok(alphaError/(x.w*x.h)<8,JSON.stringify({p,i,alphaError}));
        assert.ok(rgbError/Math.max(n,1)<22,JSON.stringify({p,i,rgbError,n}));
      }
    }
 }
 const a=await snapshot(original),b=await snapshot(path.join(native,'markdown-images.pdf'));compare(a,b);
 for(const pages of [a,b]){assert.equal(pages.length,2);assert.ok(pages[0].text.includes('Before image')&&pages[0].text.includes('Between images')&&pages[0].text.includes('After image')&&pages[1].text.includes('Second page'));}
 const selected=path.join(tmp,'selected.pdf');await fs.writeFile(selected,await parseMarkdownToPdf(md,{...opts,pdf_options:{pageRanges:'2'}}));compare(await snapshot(selected),await snapshot(path.join(native,'markdown-img-selected.pdf')));
 const doc=await PDFDocument.load(await fs.readFile(path.join(native,'markdown-img-selected.pdf')));
 // Only the selected image is embedded, not merely hidden on omitted pages.
 const {PDFName,PDFDict}=require('pdf-lib');
 const resources=doc.getPage(0).node.Resources();const xd=doc.context.lookup(resources.get(PDFName.of('XObject')),PDFDict);
 assert.equal(xd.keys().length,1);
 const input=path.join(tmp,'source.pdf');const src=await PDFDocument.create();src.addPage([595.28,841.89]);await fs.writeFile(input,await src.save());
 const i=path.join(tmp,'insert.pdf');await fs.writeFile(i,await editPdf(input,[{type:'insert',pageIndex:1,markdown:'Inserted image\n\n![Alpha](red%20alpha.png)'}],opts));
 compare((await snapshot(i)).slice(1,2),(await snapshot(path.join(native,'markdown-img-insert.pdf'))).slice(1,2));
 await fs.copyFile(original,path.join(native,'markdown-images-original.pdf'));
 console.log('PASS actual original Chromium local PNG/JPEG images, alpha/pixel comparison, order, selected-only resources and insertion');
}finally{await fs.rm(tmp,{recursive:true,force:true});}
