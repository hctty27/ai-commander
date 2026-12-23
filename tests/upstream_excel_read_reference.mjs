// Actual frozen v0.3.9 ExcelJS read/info reference fixture.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];assert(upstream,'Usage: node tests/upstream_excel_read_reference.mjs /compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-read-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./excel_read_fixture.json',import.meta.url));
try{
 const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/excel.js')).href);
 const ExcelJS=exceljsPackage.load(),h=new ExcelFileHandler(),book=new ExcelJS.Workbook();
 const s=book.addWorksheet('My Sheet'),other=book.addWorksheet('2024'),empty=book.addWorksheet('Empty'),long=book.addWorksheet('Long');
 s.getCell('B2').value='你好';s.getCell('D2').value=true;s.getCell('C3').value=42;
 s.getCell('B4').value={formula:'1+2',result:3};s.getCell('C4').value={formula:'SUM(C3,1)'};
 s.getCell('D4').value=new Date('2026-12-23T12:34:56.789Z');s.getCell('D4').numFmt='yyyy-mm-dd hh:mm:ss.000';
 s.getCell('B5').value={richText:[{text:'rich '},{text:'内容'}]};s.getCell('D5').value={error:'#DIV/0!'};
 s.getCell('B7').value='Merged';s.mergeCells('B7:C7');s.getCell('F12').font={bold:true};
 other.getCell('A2').value='year';empty.getCell('D10').font={italic:true};long.getCell('A1002').value='tail';
 const file=path.join(temp,'fixture.xlsx');await book.xlsx.writeFile(file);
 const generate=process.argv.includes('--generate-fixture');
 const data=generate?(await fs.readFile(file)).toString('base64'):JSON.parse(await fs.readFile(fixture,'utf8')).initial;
 await fs.writeFile(file,Buffer.from(data,'base64'));
 const requests=[
  {},{sheet:'0',offset:1,length:2},{range:"'My Sheet'!C2:B4"},{range:'B3',offset:-2,length:1},
  {range:'D4:D5'},{range:'B7:C7'},{range:'Z1'},{range:'A20'},{offset:99,length:3},
  {offset:-2},{length:0},{sheet:'2024'},{range:'2024!A1:A3'},{sheet:'1',range:"'My Sheet'!A1:A2"},
  {sheet:'Empty'},{sheet:'2',range:'A1:B2'},{sheet:'Long'},{sheet:'Long',offset:-2}
 ];
 const cases=[];
 for(const args of requests){const r=await h.read(file,{length:1000,...args});cases.push({args,expected:r.content.replace(file,'<FILE>')});}
 const info=await h.getInfo(file);
 const result={initial:data,cases,sheets:info.metadata.sheets};
 if(generate)await fs.writeFile(fixture,JSON.stringify(result,null,2)+'\n');
 else assert.deepEqual(result,JSON.parse(await fs.readFile(fixture,'utf8')));
 console.log('PASS original ExcelJS read and metadata fixture: '+cases.length+' exact results');
}finally{await fs.rm(temp,{recursive:true,force:true});}
