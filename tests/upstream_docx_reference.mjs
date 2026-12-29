// Differential fixture for DesktopCommanderMCP v0.3.9,
// f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4. Use its real compiled DOCX handler.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const upstream=process.argv[2];
assert(upstream, 'Usage: node tests/upstream_docx_reference.mjs /path/to/compiled/upstream');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-docx-reference-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
    const {DocxFileHandler,pizzipPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/docx.js')).href);
    const PizZip=pizzipPackage.load();
    const handler=new DocxFileHandler();
    const doc=path.join(temp,'edit.docx');
    const ns='http://schemas.openxmlformats.org/wordprocessingml/2006/main';
    const main=`<w:document xmlns:w="${ns}"><w:body><w:p><w:r><w:t>你好 &amp; world</w:t></w:r></w:p><w:p><w:r><w:t>same</w:t></w:r></w:p><w:p><w:r><w:t>same</w:t></w:r></w:p></w:body></w:document>`;
    const header=v=>`<w:hdr xmlns:w="${ns}"><w:p><w:r><w:t>${v}</w:t></w:r></w:p></w:hdr>`;
    const footer=`<w:ftr xmlns:w="${ns}"><w:p><w:r><w:t>footer label</w:t></w:r></w:p></w:ftr>`;
    const parts={'word/document.xml':Buffer.from(main),'word/header10.xml':Buffer.from(header('header label')),'word/header2.xml':Buffer.from(header('header label')),'word/footer1.xml':Buffer.from(footer),'word/media/image.bin':Buffer.from([0,255,...Buffer.from('fixture')]),'word/styles.xml':Buffer.from('<styles/>')};
    const zip=new PizZip();
    for(const [name,bytes] of Object.entries(parts)) zip.file(name,bytes);
    await fs.writeFile(doc,zip.generate({type:'nodebuffer',compression:'DEFLATE'}));
    const contents=async()=>{const z=new PizZip(await fs.readFile(doc));return Object.fromEntries(Object.keys(parts).map(n=>[n,z.file(n).asNodeBuffer()]));};
    const mark=(title)=>console.log('PASS',title);
    const edit=(old_string,new_string,expected_replacements=1)=>handler.editRange(doc,'',{old_string,new_string,expected_replacements});
    const raw=await handler.read(doc,{offset:1,length:4});
    assert.equal(raw.content,'[DOCX XML: lines 1-4 of 19 (14 remaining)]\n  <w:body>\n    <w:p>\n      <w:r>\n        <w:t>你好 &amp; world</w:t>');mark('raw XML pagination');
    assert((await edit('        <w:t>你好 &amp; world</w:t>','        <w:t>你好 Rust</w:t>')).success);
    assert.equal((await contents())['word/document.xml'].toString(),main.replace('你好 &amp; world','你好 Rust'));mark('exact XML edit');
    for(const k of Object.keys(parts).filter(k=>k!=='word/document.xml'))assert.deepEqual((await contents())[k],parts[k]);mark('unchanged package parts');
    const before=await fs.readFile(doc);
    const mismatch=await edit('same','bad');
    assert(!mismatch.success && mismatch.errors[0].error.includes('found 2'));
    assert.deepEqual(await fs.readFile(doc),before);mark('ambiguous count refusal');
    assert((await edit('same','different',2)).success);
    assert.equal(((await contents())['word/document.xml'].toString().match(/different/g)||[]).length,2);mark('multiple replacements');
    assert((await edit('header label','header changed')).success);
    assert((await contents())['word/header2.xml'].includes('header changed'));
    assert.deepEqual((await contents())['word/header10.xml'],parts['word/header10.xml']);mark('numbered header fallback');
    assert((await edit('footer label','footer changed')).success);
    assert((await contents())['word/footer1.xml'].includes('footer changed'));mark('footer fallback');
    const missing=await fs.readFile(doc);assert(!(await edit('missing fixture','bad')).success);
    assert.deepEqual(await fs.readFile(doc),missing);mark('missing search refusal');
} finally {await fs.rm(temp,{recursive:true,force:true});}
