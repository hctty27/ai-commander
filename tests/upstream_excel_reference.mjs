// Frozen v0.3.9 ExcelJS handler differential. Synthetic workbook, never user data.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];
assert(upstream,'Usage: node tests/upstream_excel_reference.mjs /path/to/compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-reference-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./excel_range_fixture.json',import.meta.url));
try{
    const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/excel.js')).href);
    const ExcelJS=exceljsPackage.load(),h=new ExcelFileHandler();
    const workbook=new ExcelJS.Workbook(),s=workbook.addWorksheet('My Sheet'),other=workbook.addWorksheet('Other');
    s.getCell('A1').value='anchor';s.getCell('B2').value='old';s.getCell('B2').font={bold:true,color:{argb:'FF336699'}};
    s.getCell('C2').value=123;s.getCell('D2').value={formula:'3*3',result:9};s.getCell('E2').value=false;
    s.getCell('B3').value='remove';s.getCell('C3').value='change';
    s.getCell('A6').value='do not touch';s.mergeCells('A7:B7');s.getCell('A7').value='merged';
    other.getCell('A1').value='Other sheet';other.getCell('B2').value={formula:'4+5',result:9};
    const file=path.join(temp,'sample.xlsx');
    await workbook.xlsx.writeFile(file);
    const initial=(await fs.readFile(file)).toString('base64');
    const edits=[
        {range:"'My Sheet'!B2:C3",content:[['新 & <',true],[null,'=SUM(C2,1)']]},
        {range:"My Sheet!E5:D4",content:[[42,false],['anchor row',null]]},
        {range:"My Sheet!G9",content:[[7,'new'],[false,null]]}
    ];
    for(const e of edits)assert((await h.editRange(file,e.range,e.content)).success);
    const before=await fs.readFile(file);
    let refused=false;
    try{await h.editRange(file,'My Sheet!A1:A1',[[1,2]]);}catch(e){refused=String(e).includes('nothing was written');}
    assert(refused);assert.deepEqual(await fs.readFile(file),before);
    const read=new ExcelJS.Workbook();await read.xlsx.readFile(file);
    const sh=read.getWorksheet('My Sheet'),ot=read.getWorksheet('Other');
    const addresses=['A1','B2','C2','D2','E2','B3','C3','D4','E4','D5','E5','A6','A7','G9','H9','G10','H10'];
    const actual=Object.fromEntries(addresses.map(a=>[a,sh.getCell(a).value]));
    const expected={cells:actual,other:{A1:ot.getCell('A1').value,B2:ot.getCell('B2').value},bold:sh.getCell('B2').font.bold};
    if(process.argv.includes('--generate-fixture'))await fs.writeFile(fixture,JSON.stringify({initial,edits,expected},null,2)+'\n');
    else {
       const frozen=JSON.parse(await fs.readFile(fixture,'utf8'));
       await fs.writeFile(file,Buffer.from(frozen.initial,'base64'));
       for(const e of frozen.edits)assert((await h.editRange(file,e.range,e.content)).success);
       const comp=new ExcelJS.Workbook();await comp.xlsx.readFile(file);
       const cs=comp.getWorksheet('My Sheet'),co=comp.getWorksheet('Other');
       assert.deepEqual({cells:Object.fromEntries(addresses.map(a=>[a,cs.getCell(a).value])),other:{A1:co.getCell('A1').value,B2:co.getCell('B2').value},bold:cs.getCell('B2').font.bold},frozen.expected);
    }
    if(process.env.AIC_EXCEL_TEST_EXPORT) {
        const frozen=JSON.parse(await fs.readFile(fixture,'utf8'));
        const rust=new ExcelJS.Workbook();await rust.xlsx.readFile(process.env.AIC_EXCEL_TEST_EXPORT);
        const rs=rust.getWorksheet('My Sheet'),ro=rust.getWorksheet('Other');
        assert.deepEqual({cells:Object.fromEntries(addresses.map(a=>[a,rs.getCell(a).value])),other:{A1:ro.getCell('A1').value,B2:ro.getCell('B2').value},bold:rs.getCell('B2').font.bold},frozen.expected);
        console.log('PASS actual Rust output reloaded by original ExcelJS: identical values/formulas/style');
    }
    console.log('PASS original Excel range/anchor/reversed range, typed cells, formulas, untouched sheets and style; overflow refused');
}finally{await fs.rm(temp,{recursive:true,force:true});}
