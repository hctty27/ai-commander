// Genuine frozen DesktopCommanderMCP v0.3.9 + its pinned ExcelJS.
// node upstream_excel_merged_reference.mjs /compiled/upstream [reference-output.json]
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';

const upstream=path.resolve(process.argv[2]);
const output=process.argv[3]?path.resolve(process.argv[3]):null;
const fixture=JSON.parse(await fs.readFile(new URL('./excel_merged_fixture.json',import.meta.url),'utf8'));
const require=createRequire(path.join(upstream,'package.json'));
const PizZip=require('pizzip');
const home=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-merged-oracle-'));
process.env.HOME=home;
process.env.USERPROFILE=home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
    const {ExcelFileHandler,exceljsPackage}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/excel.js')).href);
    const ExcelJS=exceljsPackage.load(),handler=new ExcelFileHandler();
    const wb=new ExcelJS.Workbook(),sheet=wb.addWorksheet('Sheet1');
    sheet.mergeCells('A1:B2');sheet.getCell('A1').value=fixture.master;
    sheet.getCell('A1').font={bold:true,name:'Calibri',color:{argb:'FF336699'}};
    sheet.getCell('B2').style={fill:{type:'pattern',pattern:'solid',fgColor:{argb:'FFCCDD99'}}};
    sheet.getCell('C1').value=fixture.unrelated[0];sheet.getCell('C1').font={italic:true};
    sheet.getCell('C2').value=fixture.unrelated[1];
    sheet.mergeCells('D4:E4');sheet.getCell('D4').value=fixture.second;
    wb.addWorksheet('Untouched').getCell('A1').value='Other worksheet unchanged';
    const initial=Buffer.from(await wb.xlsx.writeBuffer());
    const cases=[];
    const inspect=async(file)=>{
        const loaded=new ExcelJS.Workbook();await loaded.xlsx.readFile(file);
        const ws=loaded.getWorksheet('Sheet1');
        const read=await handler.read(file,{range:fixture.readRange,length:1000});
        const zip=new PizZip(await fs.readFile(file));
        const xml=zip.file('xl/worksheets/sheet1.xml').asText();
        const values=JSON.parse(read.content.split('\n\n').at(-1));
        const keys=['A1','B1','A2','B2','C1','C2','D4','E4','A5','B5'];
        const cells=Object.fromEntries(keys.map(addr=>{const c=ws.getCell(addr);return[addr,{value:c.value,master:c.master.address,merged:c.isMerged}]}));
        const meta=await handler.getInfo(file);
        return {values,cells,merges:ws.model.merges,sheets:meta.metadata.sheets,other:loaded.getWorksheet('Untouched').getCell('A1').value,
            linkRefs:[...xml.matchAll(/<hyperlink\s[^>]*ref="([^"]+)"/g)].map(m=>m[1]),
            styles:{A1:ws.getCell('A1').style,B2:ws.getCell('B2').style,C1:ws.getCell('C1').style}};
    };
    for(const c of fixture.cases){
        const file=path.join(home,c.name+'.xlsx');await fs.writeFile(file,initial);
        let result,error=null;
        try{
            for(const before of c.before??[])await handler.editRange(file,before.range,before.content);
            if(c.append)await handler.write(file,JSON.stringify(c.append),'append');
            else result=await handler.editRange(file,c.range,c.content);
        }catch(e){error=String(e.message||e);}
        if(c.error){
            assert(error,c.name);
            assert.deepEqual(await fs.readFile(file),initial);
            cases.push({name:c.name,error,unchanged:true});
            console.log(c.name,error);
            continue;
        }
        assert.equal(error,null,c.name+': '+error);
        if(result)assert.equal(result.success,true);
        const got=await inspect(file);
        assert.deepEqual(got.merges,fixture.mergeRanges,c.name);
        assert.equal(got.other,'Other worksheet unchanged');
        cases.push({name:c.name,...got});
        console.log(c.name,JSON.stringify({values:got.values,master:got.cells.A1,child:got.cells.B2,merge:got.merges,linkRefs:got.linkRefs}));
    }
    const malformedZip=new PizZip(initial);
    const malformedPath='xl/worksheets/sheet1.xml';
    const malformedXml=malformedZip.file(malformedPath).asText().replace('ref="D4:E4"','ref="B2:C3"');
    malformedZip.file(malformedPath,malformedXml);
    const bad=malformedZip.generate({type:'nodebuffer',compression:'DEFLATE'});
    const badFile=path.join(home,'overlap.xlsx');await fs.writeFile(badFile,bad);
    let overlapError=null;
    try{await handler.editRange(badFile,'Sheet1!A1',[['bad overlap']]);}catch(e){overlapError=String(e.message||e);}
    assert(overlapError);
    assert.deepEqual(await fs.readFile(badFile),bad);
    console.log('Original overlapping merge refusal:',overlapError);
    const blank=[];
    for(const range of fixture.blankRanges){
        const empty=new ExcelJS.Workbook(),ws=empty.addWorksheet('Sheet1');
        ws.mergeCells(range);
        const bytes=Buffer.from(await empty.xlsx.writeBuffer());
        const file=path.join(home,'blank-'+range.replace(':','_')+'.xlsx');
        await fs.writeFile(file,bytes);
        const info=await handler.getInfo(file);
        blank.push({range,initial:bytes.toString('base64'),sheets:info.metadata.sheets});
        console.log('Original blank merge',range,JSON.stringify(info.metadata.sheets));
    }
    if(output)await fs.writeFile(output,JSON.stringify({initial:initial.toString('base64'),cases,blank,overlap:{initial:bad.toString('base64'),error:overlapError}},null,2)+'\n');
    if(process.argv[4]){
        const native=path.resolve(process.argv[4]);
        for(const c of cases.filter(x=>!x.error)){
            const actual=await inspect(path.join(native,c.name+'.xlsx'));
            const {name,...expected}=c;
            assert.deepEqual(actual,expected,name);
        }
        console.log('PASS native merged workbooks reopened by actual ExcelJS: values, merge definitions, cells, styles, metadata and links');
    }
    console.log('PASS actual frozen original XLSX merged operations');
}finally{await fs.rm(home,{recursive:true,force:true});}
