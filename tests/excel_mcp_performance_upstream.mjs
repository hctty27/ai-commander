// Generate ordinary workbook fixtures using exact frozen ExcelJS only.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [root, upstream, mode] = process.argv.slice(2);
assert(root && upstream && mode==='seed');
const get = relative => import(pathToFileURL(path.resolve(upstream,'dist',relative)).href);
for (const method of ['log','debug','info','warn','error']) {
  console[method] = (...args) => process.stderr.write(args.map(String).join(' ')+'\n');
}
if (mode === 'seed') {
  const {exceljsPackage}=await get('utils/files/excel.js');
  const ExcelJS=exceljsPackage.load();
  for (const [name,rows,cols,sheets,sparse] of [
    ['small',20,5,1,false],['dense',350,16,1,false],
    ['sparse',900,20,1,true],['multi',150,10,5,false],['scale12',150,10,12,false],
  ]) {
    const book=new ExcelJS.Workbook();
    for (let s=0;s<sheets;s++) {
      const sheet=book.addWorksheet('Data '+(s+1));
      for (let r=1;r<=rows;r++) for(let c=1;c<=cols;c++) {
        if (sparse && r!==rows && c!==1 && ((r+c)%17!==0)) continue;
        sheet.getCell(r,c).value=(r+c)%3===0?'cell-'+s+'-'+r+'-'+c:r*100+c;
      }
    }
    await book.xlsx.writeFile(path.join(root,name+'.xlsx'));
  }
}
process.exit(0);
