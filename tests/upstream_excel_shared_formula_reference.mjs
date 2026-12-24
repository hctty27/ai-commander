// Actual frozen ExcelJS/Workbook and original DesktopCommanderMCP read/edit oracle.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
const [upstream,fixturePath,action='verify']=process.argv.slice(2);
assert(upstream&&fixturePath);
const root=path.resolve(upstream);
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-shared-formulas-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
 const require=createRequire(path.join(root,'package.json'));
 const ExcelJS=require('exceljs');
 const {ExcelFileHandler}=await import(pathToFileURL(path.join(root,'dist/utils/files/excel.js')).href);
 const h=new ExcelFileHandler();
 const file=path.join(temp,'fixture.xlsx');
 const spec=[
  {sheet:'Shared Rect',range:'B2:D4'},
  {sheet:'Shared Rect',range:'B2:D4',offset:1,length:1},
  {sheet:'Shared Rect',range:'B2:D4',offset:-1,length:1},
  {range:"'Shared Rect'!C3"},
  {sheet:'Shared Rect',range:'F2:F4'},
  {sheet:'Shared Rect',range:'B6:D6'},
  {sheet:'Shared Rect',range:'A8:H8'},
  {sheet:'Shared Rect',range:'A1:A1'},
  {sheet:'Unrelated',range:'A1:B1'},
 ];
 let fixture;
 if(action==='generate'){
   const wb=new ExcelJS.Workbook();wb.creator='Synthetic reference';wb.created=new Date('2020-01-01T00:00:00Z');wb.modified=wb.created;
   const ws=wb.addWorksheet('Shared Rect');
   ws.getCell('A1').value='outside shared rectangles';
   ws.getCell('A1').font={bold:true};
   ws.fillFormula('B2:D4','A2*2',[[42,0,false],[0,undefined,{error:'#N/A'}],[false,'中文',12.5]]);
   ws.fillFormula('F2:F4','A2+3',[3,0,false]);
   ws.fillFormula('B6:D6','A6+1',[1,0,false]);
   ws.getCell('A8').value=0; ws.getCell('B8').value=false;ws.getCell('C8').value='literal cache';
   ws.getCell('D8').value={formula:'1-1',result:0};
   ws.getCell('E8').value={formula:'1=0',result:false};
   ws.getCell('F8').value={formula:'1+2'};
   ws.getCell('G8').value={formula:'NA()',result:{error:'#N/A'}};
   ws.getCell('H8').value={formula:'"ok"',result:'ok'};
   const other=wb.addWorksheet('Unrelated');other.getCell('A1').value='untouched';other.getCell('B1').value=11;
   await wb.xlsx.writeFile(file);
   fixture={initial:(await fs.readFile(file)).toString('base64'),cases:spec};
   const unicodeBook=new ExcelJS.Workbook();
   await unicodeBook.xlsx.readFile(file);
   unicodeBook.getWorksheet('Shared Rect').fillFormula('F2:F4','IF("中文"="中文",A2+3,0)',[3,0,false]);
   const unicodePath=path.join(temp,'unicode.xlsx');
   await unicodeBook.xlsx.writeFile(unicodePath);
   fixture.unicodeInitial=(await fs.readFile(unicodePath)).toString('base64');
 }else{
   fixture=JSON.parse(await fs.readFile(fixturePath,'utf8'));
   await fs.writeFile(file,Buffer.from(fixture.initial,'base64'));
 }
 const readCases=async f=> Promise.all(spec.map(async params=>{
    const result=await h.read(f,params);
    return result.content.replace(f,'<FILE>');
 }));
 const original=await readCases(file);
 const unicodePath=path.join(temp,'unicode.xlsx');
 await fs.writeFile(unicodePath,Buffer.from(fixture.unicodeInitial,'base64'));
 assert.deepEqual(await readCases(unicodePath),original);
 const data=original.map(x=>JSON.parse(x.split('\n\n').at(-1)));
 assert.deepEqual(data[0],[[42,'[object Object]','[object Object]'],['[object Object]','[object Object]',{error:'#N/A'}],['[object Object]','中文',12.5]]);
 assert.deepEqual(data[4],[[3],['[object Object]'],['[object Object]']]);
 assert.deepEqual(data[5],[[1,'[object Object]','[object Object]']]);
 assert.deepEqual(data[6],[[0,false,'literal cache','[object Object]','[object Object]','[object Object]',{error:'#N/A'},'ok']]);
 // A synthetic .xlsm filename containing the same ordinary OOXML workbook,
 // not a VBA macro or proof of macro mutation support.
 const xlsm=path.join(temp,'fixture.xlsm');await fs.copyFile(file,xlsm);
 assert.deepEqual(await readCases(xlsm),original);
 // Existing ordinary cell edit near complex formulas: must retain read results.
 const result=await h.editRange(file,"'Shared Rect'!A1",[['changed neighbor']]);
 assert(result.success&&result.editsApplied===1,JSON.stringify(result));
 const after=await readCases(file);
 assert.deepEqual(after.slice(0,7),original.slice(0,7));
 assert.deepEqual(JSON.parse(after[7].split('\n\n').at(-1)),[['changed neighbor']]);
 assert.equal(after[8],original[8]);
 if(action==='generate'){fixture.original=original;fixture.after=after;await fs.writeFile(fixturePath,JSON.stringify(fixture,null,2)+'\n');}
 else{assert.deepEqual(fixture.cases,spec);assert.deepEqual(fixture.original,original);assert.deepEqual(fixture.after,after);}
 console.log('PASS actual frozen ExcelJS rectangular/vertical/horizontal shared formula typed caches, XLSX/XLSM and neighboring edit');
} finally { await fs.rm(temp,{recursive:true,force:true}); }
