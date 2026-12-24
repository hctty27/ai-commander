// Actual frozen upstream ExcelJS handler reads the recorded synthetic workbooks.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const upstream=path.resolve(process.argv[2]);
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-excel-dates-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
    const {ExcelFileHandler}=await import(pathToFileURL(path.join(upstream,'dist/utils/files/excel.js')).href);
    const h=new ExcelFileHandler();
    const fixture=JSON.parse(await fs.readFile(new URL('./excel_date_fixture.json',import.meta.url),'utf8'));
    for(const c of fixture) {
        const f=path.join(temp,c.date1904?'1904.xlsx':'1900.xlsx');
        await fs.writeFile(f,Buffer.from(c.initial,'base64'));
        const read=async range=>JSON.parse((await h.read(f,{range,length:1})).content.split('\n\n').at(-1));
        assert.deepEqual(await read('Dates!A1:X1'),c.read);
        assert.deepEqual(await read('Dates!J1:P1'),[c.read[0].slice(9,16)]);
        assert.deepEqual(await read('Other!A1:A1'),[['unchanged']]);
        assert.deepEqual(await fs.readFile(f),Buffer.from(c.initial,'base64'));
    }
    console.log('PASS actual ExcelJS date/duration, cached numeric formula results, both epochs and unaffected workbook bytes');
} finally {await fs.rm(temp,{recursive:true,force:true});}
