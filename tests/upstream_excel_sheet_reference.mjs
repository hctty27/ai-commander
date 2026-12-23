// Actual frozen v0.3.9 ExcelJS handler; whole-sheet and new-sheet fixtures.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];assert(upstream,'Usage: node tests/upstream_excel_sheet_reference.mjs /path/to/compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-sheet-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./excel_sheet_fixture.json',import.meta.url));
try{
 const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/excel.js')).href);
 const ExcelJS=exceljsPackage.load(),h=new ExcelFileHandler();
 const source=new ExcelJS.Workbook(),s=source.addWorksheet('Existing'),o=source.addWorksheet('Other'),clear=source.addWorksheet('Clear');
 s.getCell('A1').value='old';s.getCell('B2').value='old styled';s.getCell('B2').font={bold:true,color:{argb:'FF336699'}};s.getCell('D4').value={formula:'2*5',result:10};s.getCell('E5').value='must clear';s.getCell('E5').font={italic:true};
 o.getCell('A1').value='Other unchanged';o.getCell('B2').value={formula:'4+5',result:9};
 clear.getCell('C3').value='clear me';clear.getCell('C3').font={italic:true};
 const file=path.join(temp,'sample.xlsx');await source.xlsx.writeFile(file);
 const generated=(await fs.readFile(file)).toString('base64');
 const edits=[{range:'Existing',content:[['new & text',true],[42,'=A2+1']]},{range:"'新增 & 表'!B2:C3",content:[['新',5],[false,'=C2*2']]},{range:'Blank',content:[]},{range:'Clear',content:[]}];
 const snapshot=book=>{
   const entries={Existing:['A1','B1','A2','B2','D4','E5'],Other:['A1','B2'],Clear:['C3'],'新增 & 表':['B2','C2','B3','C3'],Blank:['A1']};
   return {names:book.worksheets.map(s=>s.name),cells:Object.fromEntries(Object.entries(entries).map(([n,as])=>[n,Object.fromEntries(as.map(a=>[a,book.getWorksheet(n).getCell(a).value]))])),styles:{bold:book.getWorksheet('Existing').getCell('B2').font.bold,clearItalic:book.getWorksheet('Existing').getCell('E5').font.italic,blankItalic:book.getWorksheet('Clear').getCell('C3').font.italic}};
 };
 let initial=generated;
 if(!process.argv.includes('--generate-fixture'))initial=JSON.parse(await fs.readFile(fixture,'utf8')).initial;
 await fs.writeFile(file,Buffer.from(initial,'base64'));
 for(const e of edits)assert((await h.editRange(file,e.range,e.content)).success);
 const ref=new ExcelJS.Workbook();await ref.xlsx.readFile(file);const expected=snapshot(ref);
 if(process.argv.includes('--generate-fixture'))await fs.writeFile(fixture,JSON.stringify({initial,edits,expected},null,2)+'\n');
 else assert.deepEqual(expected,JSON.parse(await fs.readFile(fixture,'utf8')).expected);
 if(process.env.AIC_EXCEL_SHEET_EXPORT){const rust=new ExcelJS.Workbook();await rust.xlsx.readFile(process.env.AIC_EXCEL_SHEET_EXPORT);assert.deepEqual(snapshot(rust),expected);console.log('PASS original ExcelJS reload of Rust result: whole sheet clear, styled blank, new sheet and other sheet match');}
 console.log('PASS original whole sheet, new worksheet and empty sheet rewrite fixture');
}finally{await fs.rm(temp,{recursive:true,force:true});}
