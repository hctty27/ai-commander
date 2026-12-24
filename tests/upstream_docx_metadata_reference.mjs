// Actual frozen DesktopCommanderMCP v0.3.9 DOCX getInfo and raw read.
// node tests/upstream_docx_metadata_reference.mjs /compiled/upstream
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const upstream=path.resolve(process.argv[2]);
const home=await fs.mkdtemp(path.join(os.tmpdir(),'aic-docx-meta-reference-'));
process.env.HOME=home;
process.env.USERPROFILE=home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
    const {DocxFileHandler,pizzipPackage}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/docx.js')).href);
    const fixture=JSON.parse(await fs.readFile(new URL('./docx_metadata_fixture.json',import.meta.url),'utf8'));
    const handler=new DocxFileHandler();
    const PizZip=pizzipPackage.load();
    const zip=new PizZip();
    for(const [name,data] of Object.entries(fixture.parts)) zip.file(name,data);
    const file=path.join(home,'metadata.docx');
    await fs.writeFile(file,zip.generate({type:'nodebuffer',compression:'DEFLATE'}));
    const meta=await handler.getInfo(file);
    console.log('ACTUAL original DOCX metadata',JSON.stringify(meta.metadata));
    assert.equal(meta.fileType,'docx');
    assert.deepEqual(meta.metadata,fixture.expected);
    const raw=[];
    for(const params of fixture.rawCases){
        const result=await handler.read(file,params);
        assert.equal(result.metadata.isDocx,true);
        raw.push({params,content:result.content,metadata:result.metadata});
    }
    console.log('ACTUAL original DOCX raw cases',JSON.stringify(raw));
    const recorded=JSON.parse(await fs.readFile(new URL('./docx_metadata_reference.json',import.meta.url),'utf8'));
    assert.deepEqual(meta.metadata,recorded.metadata);
    assert.deepEqual(raw,recorded.raw);
    const malformed=path.join(home,'malformed.docx');
    await fs.writeFile(malformed,Buffer.from('not a zip'));
    const bad=await handler.getInfo(malformed);
    assert.deepEqual(bad.metadata,recorded.bad);
    console.log('ACTUAL original malformed DOCX metadata',JSON.stringify(bad.metadata));
    // PizZip's object API replaces names on write; supply a Python-zipfile
    // fixture with two central-directory entries to test actual loading.
    if(process.argv[3]){
        const duplicate=path.resolve(process.argv[3]);
        const info=await handler.getInfo(duplicate);
        assert.deepEqual(info.metadata,fixture.duplicateExpected);
        assert((await handler.read(duplicate)).content.includes('duplicate last wins'));
        console.log('ACTUAL original duplicate-name DOCX metadata',JSON.stringify(info.metadata));
    }
    if(process.env.AIC_DOCX_REFERENCE_OUTPUT){
        const out=process.env.AIC_DOCX_REFERENCE_OUTPUT;
        await fs.mkdir(out,{recursive:true});
        await fs.copyFile(file,path.join(out,'upstream-meta.docx'));
        await fs.writeFile(path.join(out,'upstream-meta-reference.json'),JSON.stringify({metadata:meta.metadata,raw,bad:bad.metadata},null,2));
    }
    console.log('PASS actual frozen original DOCX metadata and pagination reference');
} finally {await fs.rm(home,{recursive:true,force:true});}
