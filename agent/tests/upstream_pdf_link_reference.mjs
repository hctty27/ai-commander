// Actual frozen DesktopCommanderMCP v0.3.9 Chromium output; no link is followed.
// Usage: node upstream_pdf_link_reference.mjs /compiled/upstream [native.pdf]
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';

const upstream=path.resolve(process.argv[2]);
const fixture=JSON.parse(await fs.readFile(new URL('./pdf_link_fixture.json',import.meta.url),'utf8'));
const native=process.argv[3] ? path.resolve(process.argv[3]) : null;
const require=createRequire(path.join(upstream,'package.json'));
const {PDFDocument,PDFName,PDFDict,PDFArray,PDFString,PDFHexString}=require('pdf-lib');
const home=await fs.mkdtemp(path.join(os.tmpdir(),'aic-upstream-pdf-home-'));
const work=path.join(home,'synthetic');
await fs.mkdir(work);
process.env.HOME=home;
process.env.USERPROFILE=home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(work);
const fromUpstream=p=>import(pathToFileURL(path.join(upstream,'dist',p)).href);
function poppler(file){
    const output=execFileSync('pdfinfo',['-url',file],{encoding:'utf8',timeout:10000});
    const result={};
    for(const line of output.split('\n')){
        const m=line.match(/^\s*(\d+)\s+Annotation\s+(.+?)\s*$/);
        if(m)(result[m[1]]??=[]).push(m[2]);
    }
    return result;
}
const normalise=m=>Object.fromEntries(Object.entries(m).map(([p,urls])=>[p,[...new Set(urls)].sort()]));
async function rawAnnotations(file){
    const doc=await PDFDocument.load(await fs.readFile(file));
    const result=[];
    for(const [i,page] of doc.getPages().entries()){
        const arr=page.node.lookupMaybe(PDFName.of('Annots'),PDFArray);
        if(!arr) continue;
        for(let j=0;j<arr.size();j++){
            const a=arr.lookup(j,PDFDict);
            const type=a.lookupMaybe(PDFName.of('Subtype'),PDFName)?.asString();
            const action=a.lookupMaybe(PDFName.of('A'),PDFDict);
            const actionType=action?.lookupMaybe(PDFName.of('S'),PDFName)?.asString();
            const uri=action?.lookupMaybe(PDFName.of('URI'),PDFString,PDFHexString)?.decodeText();
            const dest=a.get(PDFName.of('Dest'))?.toString();
            const rect=a.lookupMaybe(PDFName.of('Rect'),PDFArray)?.asRectangle();
            result.push({page:i+1,type,actionType,uri,dest,rect});
        }
    }
    return result;
}
try{
    const {configManager}=await fromUpstream('config-manager.js');
    await configManager.setValue('allowedDirectories',[work]);
    const {parseMarkdownToPdf}=await fromUpstream('tools/pdf/markdown.js');
    const {editPdf}=await fromUpstream('tools/pdf/manipulations.js');
    const render=async(name,md,options=fixture.options)=>{
        const file=path.join(work,name);
        await fs.writeFile(file,await parseMarkdownToPdf(md,{...options,basedir:work}));
        return file;
    };
    const original=await render('original.pdf',fixture.markdown);
    const observed=poppler(original);
    console.log('Original actual Chromium annotation URI pages:',JSON.stringify(observed));
    console.log('Original actual Chromium raw annotation rectangles:',JSON.stringify(await rawAnnotations(original)));
    const selected=await render('selected.pdf',fixture.markdown,{pdf_options:{...fixture.options.pdf_options,pageRanges:'2'}});
    console.log('Original pageRanges 2:',JSON.stringify(poppler(selected)));
    const inserted=path.join(work,'inserted.pdf');
    await fs.writeFile(inserted,await editPdf(original,[{type:'insert',pageIndex:1,markdown:fixture.insert}],{basedir:work}));
    console.log('Original actual inserted Markdown PDF:',JSON.stringify(poppler(inserted)));
    const unusual=await render('unusual.pdf',fixture.unsupported);
    console.log('Original unusual/relative/internal/action annotation probe:',JSON.stringify(await rawAnnotations(unusual)));
    const extra=await render('extra.pdf','[telephone](tel:+15550123456) [custom](custom:example) [unicode](https://example.invalid/中文)');
    console.log('Original extra URI schemes/Unicode probe:',JSON.stringify(await rawAnnotations(extra)));
    if(process.env.AIC_UPSTREAM_PDF_OUTPUT){
        const out=process.env.AIC_UPSTREAM_PDF_OUTPUT;
        await fs.mkdir(out,{recursive:true});
        for(const file of [original,selected,inserted,unusual,extra])
            await fs.copyFile(file,path.join(out,path.basename(file)));
        await fs.writeFile(path.join(out,'annotation-report.json'),JSON.stringify({
            original:await rawAnnotations(original),
            selected:await rawAnnotations(selected),
            inserted:await rawAnnotations(inserted),
            unusual:await rawAnnotations(unusual),
            extra:await rawAnnotations(extra)
        },null,2));
    }
    assert.deepEqual(normalise(observed),normalise(fixture.expected));
    assert.equal(observed['1'].filter(u=>u==='https://example.invalid/doc?x=1&y=2').length,3);
    assert.deepEqual(normalise(poppler(selected)),normalise({'1':fixture.expected['2']}));
    assert.deepEqual(normalise(poppler(inserted)),normalise({'1':fixture.expected['1'],'2':['https://example.invalid/inserted'],'3':fixture.expected['2']}));
    if(native){
        const links=poppler(native);
        assert.deepEqual(normalise(links),normalise(observed));
        assert.equal(links['1'].filter(u=>u==='https://example.invalid/doc?x=1&y=2').length,3);
        const annotations=await rawAnnotations(native);
        assert(annotations.every(a=>a.type==='/Link' && a.actionType==='/URI'
            && a.rect.width>0 && a.rect.height>0));
        console.log('Native actual PDF annotation raw geometry:',JSON.stringify(annotations));
    }
    console.log('PASS exact frozen DesktopCommanderMCP Chromium Markdown PDF ordinary URI links');
}finally{
    process.chdir(os.tmpdir());
    await fs.rm(home,{recursive:true,force:true});
}
