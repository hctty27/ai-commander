// Original v0.3.9 (f293ae3f...) real DOCX handler reference fixture.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];
assert(upstream,'Usage: node tests/upstream_docx_outline_reference.mjs /path/to/compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-docx-outline-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./docx_outline_fixture.json',import.meta.url));
try{
    const {DocxFileHandler,pizzipPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/docx.js')).href);
    const PizZip=pizzipPackage.load(), handler=new DocxFileHandler();
    const ns='http://schemas.openxmlformats.org/wordprocessingml/2006/main';
    const cell=t=>`<w:tc><w:p><w:r><w:t>${t}</w:t></w:r></w:p></w:tc>`;
    const body='<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>你好 &amp; world</w:t></w:r></w:p><w:p/><w:p><w:r><w:drawing/></w:r></w:p>'+
       `<w:tbl><w:tblPr><w:tblStyle w:val="Grid"/></w:tblPr><w:tr>${cell('A')}${cell('B')}</w:tr><w:tr>${cell('长'.repeat(65))}${cell('')}</w:tr></w:tbl>`+
       '<w:sdt><w:sdtContent><w:p><w:r><w:t>control</w:t></w:r></w:p></w:sdtContent></w:sdt><mc:AlternateContent/><w:custom/><w:sectPr/>';
    const parts={'word/document.xml':`<w:document xmlns:w="${ns}" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"><w:body>${body}</w:body></w:document>`,
      'word/header2.xml':`<w:hdr xmlns:w="${ns}"><w:p><w:r><w:t>Header &amp; text</w:t></w:r></w:p></w:hdr>`,
      'word/footer4.xml':`<w:ftr xmlns:w="${ns}"><w:p/></w:ftr>`};
    const zip=new PizZip();for(const [n,s] of Object.entries(parts))zip.file(n,s);
    const file=path.join(temp,'outline.docx');
    await fs.writeFile(file,zip.generate({type:'nodebuffer',compression:'DEFLATE'}));
    const outline=(await handler.read(file)).content;
    const createdInput='# 中文标题\n## Subtitle\n### Three\n#### Four\n##### Five\n###### Six\n\n  whitespace & < > " \'  \n尾部';
    const createdFile=path.join(temp,'create.docx');
    await handler.write(createdFile,createdInput,'rewrite');
    const created=new PizZip(await fs.readFile(createdFile));
    const createdParts=Object.fromEntries(Object.entries(created.files).filter(([,f])=>!f.dir).map(([n,f])=>[n,f.asText()]));
    const createdOutline=(await handler.read(createdFile)).content;
    let refused=false;
    const before=await fs.readFile(createdFile);
    try {await handler.write(createdFile,'extra','append');} catch(e){refused=String(e).includes('DOCX append not supported');}
    assert(refused);assert.deepEqual(await fs.readFile(createdFile),before);
    const result={parts,outline,createdInput,createdParts,createdOutline};
    if(process.argv.includes('--generate-fixture'))await fs.writeFile(fixture,JSON.stringify(result,null,2)+'\n');
    else assert.deepEqual(result,JSON.parse(await fs.readFile(fixture,'utf8')));
    console.log('PASS actual upstream outline and five generated package members; append refused');
}finally{await fs.rm(temp,{recursive:true,force:true});}
