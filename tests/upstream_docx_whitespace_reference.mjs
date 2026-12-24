// Frozen Desktop Commander v0.3.9 real DOCX handler, synthetic OOXML.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [upstream, output] = process.argv.slice(2);
assert(upstream && output, 'Usage: node tests/upstream_docx_whitespace_reference.mjs /compiled/upstream /reference.json');
const temp = await fs.mkdtemp(path.join(os.tmpdir(), 'aic-docx-space-'));
process.env.HOME = temp; process.env.USERPROFILE = temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY = '1';
try {
    const {DocxFileHandler, pizzipPackage} = await import(pathToFileURL(path.join(path.resolve(upstream), 'dist/utils/files/docx.js')).href);
    const PizZip = pizzipPackage.load(), handler = new DocxFileHandler();
    const NS = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main';
    const para = text => '<w:p><w:r><w:t xml:space="preserve">'+text+'</w:t></w:r></w:p>';
    const plain = text => '<w:p><w:r><w:t>'+text+'</w:t></w:r></w:p>';
    const cell = text => '<w:tc>'+para(text)+'</w:tc>';
    const main = '\uFEFF<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="'+NS+'"><w:body>'+plain('中文')+para('\uFEFF')+para('\u0085')+
      '<w:tbl><w:tr>'+cell('\uFEFFtrim me\uFEFF')+cell('\u0085keep me\u0085')+'</w:tr></w:tbl><w:sectPr/></w:body></w:document>';
    const parts = {'word/document.xml': main, 'word/header2.xml':'<w:hdr xmlns:w="'+NS+'">'+para('\uFEFF')+'</w:hdr>',
       'word/footer4.xml':'<w:ftr xmlns:w="'+NS+'">'+para('\u0085')+'</w:ftr>',
       'word/styles.xml':'<w:styles xmlns:w="'+NS+'"/>', 'word/media/fixture.bin':'synthetic untouched'};
    const file=path.join(temp,'fixture.docx'), zip=new PizZip();
    for(const [name, body] of Object.entries(parts)) zip.file(name, Buffer.from(body, 'utf8'));
    await fs.writeFile(file,zip.generate({type:'nodebuffer',compression:'DEFLATE'}));
    const raw=(await handler.read(file,{offset:1,length:1000})).content;
    const outline=(await handler.read(file)).content;
    const metadata=(await handler.getInfo(file)).metadata;
    const old='<w:r>\n        <w:t>中文</w:t>';
    const replacement='<w:r>\n        <w:t>修改\n\u0085tail</w:t>';
    assert(raw.includes(old), 'original raw indentation');
    assert(outline.includes('[1] w:p (empty)'), 'BOM-only is whitespace');
    assert(outline.includes('<w:t xml:space="preserve">\u0085</w:t>'), 'NEL-only is text');
    assert(outline.includes('row0: [trim me | \u0085keep me\u0085]'), 'BOM trim and NEL keep at table edges');
    assert(outline.includes('header2.xml: (no text content)'), 'BOM-only header');
    assert(outline.includes('footer4.xml: "\u0085"'), 'NEL-only footer');
    const edited=await handler.editRange(file,'', {old_string:old,new_string:replacement,expected_replacements:1});
    assert(edited.success && edited.editsApplied===1,JSON.stringify(edited));
    const after=new PizZip(await fs.readFile(file));
    const afterParts=Object.fromEntries(Object.keys(parts).map(name=>[name,after.file(name).asNodeBuffer().toString('utf8')]));
    assert(afterParts['word/document.xml'].includes('<w:t>修改\u0085tail</w:t>'), 'original compaction keeps leading NEL');
    assert(!afterParts['word/document.xml'].startsWith('\uFEFF'), 'original compact strips BOM');
    for(const name of Object.keys(parts).filter(n=>n!=='word/document.xml')) assert.equal(afterParts[name],parts[name],name);
    const afterOutline=(await handler.read(file)).content;
    const noBom=new PizZip();
    for(const [name,body] of Object.entries(parts)) noBom.file(name,Buffer.from(name==='word/document.xml'?body.slice(1):body,'utf8'));
    const noBomFile=path.join(temp,'no-bom.docx');
    await fs.writeFile(noBomFile,noBom.generate({type:'nodebuffer',compression:'DEFLATE'}));
    const noBomOutline=(await handler.read(noBomFile)).content;
    const result={parts,raw,outline,metadata,old,replacement,afterParts,afterOutline,noBomOutline};
    await fs.writeFile(output,JSON.stringify(result,null,2)+'\n');
    console.log('PASS frozen original DOCX BOM raw, outline NEL/BOM, multiline XML edit, exact ZIP members');
} finally { await fs.rm(temp,{recursive:true,force:true}); }
