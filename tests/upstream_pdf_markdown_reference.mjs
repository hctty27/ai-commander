// Run against the actual frozen upstream with a working Chromium installation.
// Optional AIC_REFERENCE_CHROME points to a test-only extracted Chromium binary.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
const upstream=path.resolve(process.argv[2]);
const rust=path.resolve(process.argv[3]);
const require=createRequire(path.join(upstream,'package.json'));
const {PDFDocument}=require('pdf-lib');
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-md-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
 if(process.env.AIC_REFERENCE_CHROME){
   const dir=path.join(tmp,'.claude-server-commander','puppeteer-cache','chrome','local','chrome-linux64');
   await fs.mkdir(dir,{recursive:true});await fs.symlink(process.env.AIC_REFERENCE_CHROME,path.join(dir,'chrome'));
 }
 const {parseMarkdownToPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/markdown.js')).href);
 const {editPdf}=await import(pathToFileURL(path.join(upstream,'dist/tools/pdf/manipulations.js')).href);
 const {PdfFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/pdf.js')).href);
 const h=new PdfFileHandler();
 const markdown='# Heading\n\n**Bold** and *italic* with `code`.\n\n- First\n- Second\n\n| A | B |\n|---|---|\n| One | Two |';
 const options={pdf_options:{format:'letter',landscape:true,margin:{top:'12mm',bottom:'14mm',left:'15mm',right:'16mm'}}};
 const original=path.join(tmp,'rich.pdf');await fs.writeFile(original,await parseMarkdownToPdf(markdown,options));
 const original_doc=await PDFDocument.load(await fs.readFile(original));
 const rust_doc=await PDFDocument.load(await fs.readFile(path.join(rust,'rich.pdf')));
 assert.equal(original_doc.getPageCount(),1);assert.equal(rust_doc.getPageCount(),1);
 const sameSize=(a,b)=>{for(const dim of ['width','height'])assert.ok(Math.abs(a[dim]-b[dim])<1.5,JSON.stringify({a,b}));};
 sameSize(original_doc.getPage(0).getSize(),rust_doc.getPage(0).getSize());
 for(const file of [original,path.join(rust,'rich.pdf')]){
    const result=await h.read(file);assert.equal(result.metadata?.isPdf,true);
    const text=result.metadata.pages.map(p=>p.text).join(' ');
    for(const phrase of ['Heading','Bold','italic','code','First','Second','One','Two'])assert.ok(text.includes(phrase),text);
    // The original reader reconstructs Markdown emphasis from rendered fonts.
    assert.ok(!text.includes('| A | B |'),text);
 }
 const fixture=JSON.parse(await fs.readFile(new URL('./pdf_page_fixture.json',import.meta.url)));
 const main=path.join(tmp,'main.pdf');await fs.writeFile(main,Buffer.from(fixture.main,'base64'));
 const insert=path.join(tmp,'insert.pdf');await fs.writeFile(insert,await editPdf(main,[{type:'insert',pageIndex:1,markdown:'Layout marker',pdfOptions:{height:'8in'}}],{pdf_options:{width:'6in'}}));
 const a=await PDFDocument.load(await fs.readFile(insert));const b=await PDFDocument.load(await fs.readFile(path.join(rust,'layout-insert.pdf')));
 assert.equal(a.getPageCount(),4);assert.equal(b.getPageCount(),4);
 for(let i=0;i<4;i++)sameSize(a.getPage(i).getSize(),b.getPage(i).getSize());
 const text=(await h.read(insert)).metadata.pages.map(p=>p.text.trim());assert.deepEqual(text,['Alpha','Layout marker','Beta','Gamma']);
 assert.deepEqual((await h.read(path.join(rust,'layout-insert.pdf'))).metadata.pages.map(p=>p.text.trim()),text);
 if(process.env.AIC_TEST_CJK==='1'){
   const unicode='# 中文标题\n\n你好 Rust，繁體字。**重点内容**，*斜体*。\n\n别名：㶷𤈎，不不。\n\n| 项目 | 内容 |\n|---|---|\n| 城市 | 深圳 |\n\n<div class="page-break"></div>\n\n第二页内容';
   const file=path.join(tmp,'unicode-original.pdf');await fs.writeFile(file,await parseMarkdownToPdf(unicode,{document_title:'中文文档'}));
   const generated=path.join(rust,'unicode.pdf');
   const ud=await PDFDocument.load(await fs.readFile(generated));assert.equal(ud.getTitle(),'中文文档');
   const od=await PDFDocument.load(await fs.readFile(file));assert.equal(ud.getPageCount(),od.getPageCount());
   for(const name of [file,generated]){
     const result=await h.read(name);assert.equal(result.metadata?.isPdf,true);
     const text=result.metadata.pages.map(p=>p.text).join(' ');
     // Chromium's original PDF can select compatibility radicals. Normalize for
     // comparison; distinguishable aliased scalars are verified separately against
     // native ToUnicode and Poppler, not falsely claimed for the original.
     for(const phrase of ['中文标题','你好 Rust','繁體字','重点内容','斜体','城市','深圳','第二页内容'])assert.ok(text.normalize('NFKC').replaceAll('⻚','页').includes(phrase),JSON.stringify({name,text}));
   }
   await fs.copyFile(file,path.join(rust,'unicode-original.pdf'));
   console.log('PASS actual frozen Chromium and native CJK text/pagination through upstream PDF.js reader');
 }
 console.log('PASS actual frozen Markdown/Chromium reference: letter landscape, formatted content and table text, first-page layout and scoped insert dimensions/order (not pixel-perfect CSS parity)');
}finally{await fs.rm(tmp,{recursive:true,force:true});}
