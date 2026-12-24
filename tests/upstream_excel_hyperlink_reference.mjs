// Differential against actual frozen DesktopCommanderMCP v0.3.9 and ExcelJS 4.4.0.
// node tests/upstream_excel_hyperlink_reference.mjs /compiled/upstream [native-after-append.xlsx]
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
const upstream=path.resolve(process.argv[2]);
const require=createRequire(path.join(upstream,'package.json'));
const PizZip=require('pizzip');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-link-reference-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
    const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/excel.js')).href);
    const fixture=JSON.parse(await fs.readFile(new URL('./xlsx_hyperlink_fixture.json',import.meta.url),'utf8'));
    const handler=new ExcelFileHandler(), ExcelJS=exceljsPackage.load();
    const file=path.join(temp,'hyperlinks.xlsx');
    const values=async (file,range)=>JSON.parse((await handler.read(file,{range,length:1000})).content.split('\n\n').at(-1));
    const readSheet=async file=>{
        const wb=new ExcelJS.Workbook();
        await wb.xlsx.readFile(file);
        return wb.getWorksheet('Sheet1');
    };
    const verifyObjects=async(file,expected)=>{
        const sheet=await readSheet(file);
        for(const [addr,raw] of Object.entries(expected)){
            if(typeof raw==='object' && raw?.hyperlink){
                const value=sheet.getCell(addr).value;
                assert.equal(value.text,raw.text);
                assert.equal(value.hyperlink,raw.hyperlink);
            } else assert.deepEqual(sheet.getCell(addr).value,raw);
        }
    };
    const decode=s=>s.replace(/&amp;|&quot;|&apos;|&lt;|&gt;|&#x[\da-f]+;|&#\d+;/gi,e=>{
        if(e.startsWith('&#x'))return String.fromCodePoint(parseInt(e.slice(3,-1),16));
        if(e.startsWith('&#'))return String.fromCodePoint(Number(e.slice(2,-1)));
        return {'&amp;':'&','&quot;':'"','&apos;':"'",'&lt;':'<','&gt;':'>'}[e];
    });
    const attrs=tag=>Object.fromEntries([...tag.matchAll(/([\w:]+)="([^"]*)"/g)].map(x=>[x[1],decode(x[2])]));
    const rawLinks=async file=>{
        const z=new PizZip(await fs.readFile(file));
        const sheet=z.file('xl/worksheets/sheet1.xml').asText();
        const rels=z.file('xl/worksheets/_rels/sheet1.xml.rels').asText();
        const map=new Map([...rels.matchAll(/<Relationship\s[^>]*>/g)].map(x=>{const a=attrs(x[0]);return[a.Id,a];}));
        return Object.fromEntries([...sheet.matchAll(/<hyperlink\s[^>]*>/g)].map(x=>{const a=attrs(x[0]);return[a.ref,{...a,relationship:map.get(a['r:id'])}];}));
    };
    const verifyRaw=async (file,expected,checkTooltip)=>{
        const links=await rawLinks(file);
        assert.deepEqual(Object.keys(links).sort(),Object.keys(expected).sort());
        for(const [addr,value] of Object.entries(expected)){
            const actual=links[addr];
            assert.equal(actual.relationship.Target,value.hyperlink);
            assert.equal(actual.relationship.TargetMode,'External');
            assert(actual.relationship.Type.endsWith('/hyperlink'));
            assert.equal(actual.location,/^[^!]+![a-zA-Z]+[\d]+$/.test(value.hyperlink)?value.hyperlink:undefined);
            if(checkTooltip) assert.equal(actual.tooltip,value.tooltip);
        }
    };
    const first=fixture.rewrite.Sheet1[0], a=fixture.append[0], e=fixture.edit[0];
    const initial={A1:first[0],B1:first[1],D1:first[3]};
    const appended={...initial,A2:a[0],B2:a[1]};
    await handler.write(file,JSON.stringify(fixture.rewrite),'rewrite');
    assert.deepEqual(await values(file,'Sheet1!A1:D1'),fixture.initial_read);
    await verifyObjects(file,{...initial,C1:first[2]});
    await verifyRaw(file,initial,true);
    await handler.write(file,JSON.stringify(fixture.append),'append');
    assert.deepEqual(await values(file,'Sheet1!A2:B2'),fixture.append_read);
    await verifyObjects(file,appended);
    await verifyRaw(file,appended,false);
    await handler.editRange(file,'Sheet1!A1:C1',fixture.edit);
    assert.deepEqual(await values(file,'Sheet1!A1:D1'),fixture.edit_read);
    await verifyObjects(file,{A1:e[0],B1:e[1],C1:e[2],D1:first[3],A2:a[0],B2:a[1]});
    await handler.editRange(file,'Sheet1!B1',fixture.rich_edit);
    assert.deepEqual(await values(file,'Sheet1!A1:D1'),fixture.rich_read);
    await handler.editRange(file,'Sheet1',fixture.whole);
    assert.deepEqual(await values(file,'Sheet1!A1:A1'),[['Whole link']]);
    await verifyObjects(file,{A1:fixture.whole[0][0]});
    if(process.argv[3]){
        const native=path.resolve(process.argv[3]);
        await verifyObjects(native,appended);
        await verifyRaw(native,appended,true);
        assert.deepEqual(await values(native,'Sheet1!A1:D1'),fixture.initial_read);
        assert.deepEqual(await values(native,'Sheet1!A2:B2'),fixture.append_read);
    }
    console.log('PASS upstream XLSX hyperlink object read/write, edit, append, location and targets');
} finally { await fs.rm(temp,{recursive:true,force:true}); }
