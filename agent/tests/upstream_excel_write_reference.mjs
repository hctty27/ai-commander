// Actual v0.3.9 ExcelJS file-handler write rewrite/append differential.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];assert(upstream,'Usage: node tests/upstream_excel_write_reference.mjs /compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-write-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./excel_write_fixture.json',import.meta.url));
try{
 const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/utils/files/excel.js')).href);
 const ExcelJS=exceljsPackage.load(),h=new ExcelFileHandler();
 const workbook=new ExcelJS.Workbook(),first=workbook.addWorksheet('First'),other=workbook.addWorksheet('Else');
 first.getCell('A1').value='initial';first.getCell('A4').value='last';first.getCell('C10').font={italic:true};other.getCell('B2').value='untouched';
 const p=path.join(temp,'initial.xlsx');await workbook.xlsx.writeFile(p);
 const generated=(await fs.readFile(p)).toString('base64');
 const generate=process.argv.includes('--generate-fixture');
 const initial=generate?generated:JSON.parse(await fs.readFile(fixture,'utf8')).initial;
 const steps=[
    {file:'multi.xlsx',mode:'rewrite',content:'{"Zeta":[["start",3]],"Sheet1":[["主",true],["=1+2",null]],"Alpha":[["last"]]}'},
    {file:'multi.xlsx',mode:'append',content:'[[4,"append default Sheet1"]]'},
    {file:'multi.xlsx',mode:'append',content:'{"Zeta":[["append Zeta"]],"New":[[false,"=2*3"]],"Sheet1":[["new fourth"]]}'},
    {file:'existing.xlsx',mode:'append',content:'[["appended to First",42]]'},
    {file:'missing.xlsx',mode:'append',content:'[["fallback",false],["=2+3",null]]'},
    {file:'rewrite.xlsx',mode:'rewrite',content:'[[7,"rewrite replaces all old sheets"]]'},
    {file:'empty.xlsx',mode:'rewrite',content:'[]'}
 ];
 await fs.writeFile(path.join(temp,'existing.xlsx'),Buffer.from(initial,'base64'));
 await fs.writeFile(path.join(temp,'rewrite.xlsx'),Buffer.from(initial,'base64'));
 for(const op of steps){
    if(op.file==='missing.xlsx'){
      let refused=false;try{await h.write(path.join(temp,op.file),op.content,op.mode);}catch(e){refused=String(e).includes('File not found');}
      assert(refused,'frozen upstream ExcelJS currently throws missing-file append despite intended fallback');
      await h.write(path.join(temp,op.file),op.content,'rewrite');
    }else await h.write(path.join(temp,op.file),op.content,op.mode);
 }
 const addresses={
    'multi.xlsx':{Zeta:['A1','B1','A2'],Sheet1:['A1','B1','A2','B2','A3','B3','A4'],Alpha:['A1'],New:['A1','B1']},
    'existing.xlsx':{First:['A1','A4','A5','B5','C10'],Else:['B2']},
    'missing.xlsx':{Sheet1:['A1','B1','A2','B2']},
    'rewrite.xlsx':{Sheet1:['A1','B1']},
    'empty.xlsx':{Sheet1:['A1']}
 };
 const snapshot=async(file,dir)=>{
    const book=new ExcelJS.Workbook();await book.xlsx.readFile(path.join(dir,file));
    const result={names:book.worksheets.map(s=>s.name),cells:Object.fromEntries(Object.entries(addresses[file]).map(([name,as])=>[name,Object.fromEntries(as.map(a=>[a,book.getWorksheet(name).getCell(a).value]))]))};
    if(file==='existing.xlsx')result.styledBlank=book.getWorksheet('First').getCell('C10').font.italic;
    return result;
 };
 const expected={};for(const file of Object.keys(addresses))expected[file]=await snapshot(file,temp);
 const result={initial,steps,expected};
 if(generate)await fs.writeFile(fixture,JSON.stringify(result,null,2)+'\n');
 else assert.deepEqual(result,JSON.parse(await fs.readFile(fixture,'utf8')));
 if(process.env.AIC_EXCEL_WRITE_EXPORT){for(const file of Object.keys(addresses))assert.deepEqual(await snapshot(file,process.env.AIC_EXCEL_WRITE_EXPORT),expected[file]);console.log('PASS original ExcelJS reload of Rust write output, all five workbooks match values/formulas/order/styles');}
 console.log('PASS original multi-sheet rewrite, append to Sheet1 or first sheet, create named sheet, missing-file append upstream bug documented (rewrite reference for intended fallback), replace workbook and empty array');
}finally{await fs.rm(temp,{recursive:true,force:true});}
