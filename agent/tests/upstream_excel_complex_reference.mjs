// Differential against real frozen DesktopCommanderMCP v0.3.9 ExcelFileHandler.
// Run: node tests/upstream_excel_complex_reference.mjs /compiled/upstream [native.xlsx]
// All files are synthetic; no formula evaluation, network or real user data.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const upstream=process.argv[2];
assert(upstream,'Supply the compiled frozen upstream checkout');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-complex-reference-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
    const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/excel.js')).href);
    const fixture=JSON.parse(await fs.readFile(new URL('./excel_complex_fixture.json',import.meta.url),'utf8'));
    const handler=new ExcelFileHandler(), ExcelJS=exceljsPackage.load();
    const file=path.join(temp,'complex-cells.xlsx');
    const values=async (file,range)=>JSON.parse((await handler.read(file,{range,length:1000})).content.split('\n\n').at(-1));
    const verifyObjects=async file=>{
        const wb=new ExcelJS.Workbook();
        await wb.xlsx.readFile(file);
        const s=wb.getWorksheet('Sheet1');
        assert.deepEqual(s.getCell('A1').value,{formula:'SUM(20,22)',result:42});
        assert.deepEqual(s.getCell('B1').value,{formula:'"cached"',result:'cached & 内容'});
        assert.deepEqual(s.getCell('C1').value,{formula:'1=0'});
        assert.equal(s.getCell('C1').result,false);
        assert.deepEqual(s.getCell('D1').value,{formula:'1/0',result:{error:'#DIV/0!'}});
        assert.deepEqual(s.getCell('F1').value,{error:'#N/A'});
        const runs=s.getCell('E1').value.richText;
        assert.equal(runs.map(r=>r.text).join(''),'Rich  内容');
        assert.equal(runs.length,2);
        assert.equal(runs[0].font.bold,true);
        assert.equal(runs[0].font.italic,true);
        assert.equal(runs[0].font.name,'Calibri');
        assert.equal(runs[0].font.size,12);
        assert.equal(runs[0].font.color.argb,'FF336699');
        assert.deepEqual(s.getCell('H1').value,{formula:'1+1'});
        assert.equal(s.getCell('H1').result,0);
        assert.deepEqual(s.getCell('I1').value,{formula:'SUM(Table1[Count])',result:3});
        assert.deepEqual(s.getCell('J1').value,{formula:'"a|[b]"',result:'a|[b]'});
        assert.equal(s.getCell('K1').value,false);
        assert.equal(s.getCell('L1').value,0);
        assert.deepEqual(s.getCell('M1').value,{formula:'""'});
    };
    await handler.write(file,JSON.stringify(fixture.rewrite),'rewrite');
    assert.deepEqual(await values(file,'A1:M1'),fixture.read);
    await verifyObjects(file);
    await handler.write(file,JSON.stringify(fixture.append),'append');
    assert.deepEqual(await values(file,'A2:B2'),fixture.append_read);
    assert.deepEqual(await values(file,'A1:M1'),fixture.read);
    await handler.editRange(file,'Sheet1!A3:B3',[[fixture.rewrite[0][3],fixture.rewrite[0][4]]]);
    assert.deepEqual(await values(file,'A3:B3'),[[{error:'#DIV/0!'},'Rich  内容']]);
    if (process.argv[3]) {
        const native=path.resolve(process.argv[3]);
        await verifyObjects(native);
        assert.deepEqual(await values(native,'A1:M1'),fixture.read);
        assert.deepEqual(await values(native,'A2:B2'),fixture.append_read);
    }
    console.log('PASS upstream complex formula, error and styled richText values');
} finally {
    await fs.rm(temp,{recursive:true,force:true});
}
