// Original-first Office numeric search baseline. No expected differences are presumed.
// Synthetic workbook; no external production data, credentials or network.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), driver=path.resolve(process.argv[3]), candidate=path.resolve(process.argv[4]), evidence=path.resolve(process.argv[5]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-office-number-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.env.TZ='UTC';
const norm=v=>JSON.parse(JSON.stringify(v).replaceAll(tmp,'ROOT'));
const sha=b=>createHash('sha256').update(b).digest('hex');
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {handleStartSearch,handleGetMoreSearchResults,handleStopSearch}=await import(pathToFileURL(path.join(upstream,'dist/handlers/search-handlers.js')).href);
 const require=createRequire(path.join(upstream,'package.json')), ExcelJS=require('exceljs');
 const root=path.join(tmp,'files');await fs.mkdir(root);const wb=new ExcelJS.Workbook();
 const sheet=wb.addWorksheet('Samples');
 sheet.addRows([
  ['sensor alpha',1e-7,'volts'],['sensor beta',-1e-8,'volts'],
  ['sensor normal',1e-6,'volts'],['large alpha',1e21,'units'],['large beta',-1e22,'units'],
  ['large ordinary',1e20,'units'],['fraction',1234.56789,'units'],['ordinary integer',42,'units'],
  ['tiny formula',{formula:'1/10000000',result:1e-7},'calculated'],
  ['large formula',{formula:'10^21',result:1e21},'calculated'],
  ['formula zero',{formula:'1-1',result:0},'calculated'],
  ['literal exponent','1e-7','text'],['literal decimal','0.0000001','text'],
  ['ordinary string','Needle','plain'],['literal regex','a.b','plain'],['different','axb','plain'],
  ['date',new Date('2025-01-02T03:04:05Z'),'time'],
 ]);
 const second=wb.addWorksheet('Second');second.addRows([['sensor second',2.5e-9,'volts'],['ordinary second',0.25,'volts']]);
 const workbook=path.join(root,'numbers.xlsx');await wb.xlsx.writeFile(workbook);
 const corrupt=path.join(root,'broken.xlsx'), ordinary=path.join(root,'ordinary.txt');
 await fs.writeFile(corrupt,Buffer.from([0,1,2,3]));await fs.writeFile(ordinary,'ordinary number 1e-7\n');
 const capWorkbook=path.join(root,'row-cap.xlsx');
 const capBook=new ExcelJS.Workbook();capBook.addWorksheet('LongRow').addRow(Array(450).fill(1e-300));await capBook.xlsx.writeFile(capWorkbook);
 const files=[workbook,corrupt,ordinary,capWorkbook], snapshots={};
 for(const f of files){const st=await fs.stat(f);snapshots[f]={sha256:sha(await fs.readFile(f)),ino:st.ino,mode:st.mode,mtime:st.mtimeMs,size:st.size};}
 const cases=[
  ...['1e-7','sensor alpha 1e-7 volts','sensor beta -1e-8 volts','sensor normal 0.000001 volts',
     'large alpha 1e+21 units','large beta -1e+22 units','large ordinary 100000000000000000000 units',
     'fraction 1234.56789 units','ordinary integer 42 units','tiny formula 1e-7 calculated',
     'large formula 1e+21 calculated','formula zero 0 calculated','0.0000001','literal exponent 1e-7 text',
     'literal decimal 0.0000001 text','Needle','needle','sensor second 2.5e-9 volts',
     'ordinary second 0.25 volts','missing needle','a.b','axb'].map(pattern=>({path:workbook,pattern})),
  {path:workbook,pattern:'needle',ignoreCase:false},{path:workbook,pattern:'a.b',literalSearch:false},
  {path:workbook,pattern:'1E-7',ignoreCase:false},{path:workbook,pattern:'1E-7',ignoreCase:true},
  {path:corrupt,pattern:'1e-7'},{path:ordinary,pattern:'1e-7'},
  {path:capWorkbook,pattern:'never-match-cap-control'},
 ].map(a=>({searchType:'content',contextLines:0,...a}));
 const original=[];
 for(const a of cases){
   const start=await handleStartSearch(a), id=start.structuredContent?.sessionId;
   assert.ok(id,JSON.stringify(start));let page;
   for(let t=0;t<400;t++){
    page=await handleGetMoreSearchResults({sessionId:id,offset:0,length:100});
    if(page.structuredContent?.isComplete)break;await new Promise(r=>setTimeout(r,10));
   }
   assert.equal(page.structuredContent?.isComplete,true,JSON.stringify({a,page}));
   original.push({start,page,stop:await handleStopSearch({sessionId:id})});
 }
 const native=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
 assert.equal(native.status,0,native.stderr);const actual=JSON.parse(native.stdout);
 assert.equal(actual.length,cases.length);
 const replacement=spawnSync(candidate,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
 assert.equal(replacement.status,0,replacement.stderr);const changed=JSON.parse(replacement.stdout);
 assert.equal(changed.length,cases.length);
 const corrected=new Set([0,1,2,4,5,9,10,12,17,25]);
 const rows=p=>p?.content?.[0]?.text?.split('\n').filter(x=>x.startsWith('📄 '))??[];
 const stats=p=>{let s=p.structuredContent;return s&&{isComplete:s.isComplete,outcome:s.outcome,totalResults:s.totalResults,totalMatches:s.totalMatches,returnedCount:s.returnedCount,hasMoreResults:s.hasMoreResults}};
 const differences=[];
 for(let i=0;i<cases.length;i++){
   assert.equal(actual[i].page?.structuredContent?.isComplete,true,JSON.stringify(actual[i]));
   const o=norm({rows:rows(original[i].page),stats:stats(original[i].page)});
   const n=norm({rows:rows(actual[i].page),stats:stats(actual[i].page)});
   if(JSON.stringify(o)!==JSON.stringify(n))differences.push({i,args:norm(cases[i]),original:o,native:n});
   assert.equal(changed[i].page?.structuredContent?.isComplete,true,JSON.stringify(changed[i]));
   const c=norm({rows:rows(changed[i].page),stats:stats(changed[i].page)});
   if(corrected.has(i)){assert.notDeepEqual(o,n,`missing baseline discrepancy ${i}`);assert.deepEqual(c,o,`scientific correction ${i}`);}
   else {assert.deepEqual(c,n,`unchanged native control ${i}`);if(i===28)assert.equal(n.stats.outcome,'partial','legacy row cap must remain enforced');else if(i===11)assert.notDeepEqual(c,o,'must retain native formula zero instead of original falsy drop');else assert.deepEqual(n,o,`baseline control ${i}`);}
   console.log('PASS actual '+(corrected.has(i)?'original-corrected':'old-native control'),i,JSON.stringify(norm(cases[i])),JSON.stringify({original:o,native:n,candidate:c}));
 }
 for(const f of files){const st=await fs.stat(f);assert.deepEqual({sha256:sha(await fs.readFile(f)),ino:st.ino,mode:st.mode,mtime:st.mtimeMs,size:st.size},snapshots[f]);}
 await fs.mkdir(evidence,{recursive:true});
 for(const [name,value] of Object.entries({'cases':norm(cases),'original-wires':norm(original),'native-wires':norm(actual),'candidate-wires':norm(changed),'differences':differences,'fixtures-sha256':Object.fromEntries(files.map(f=>[path.basename(f),snapshots[f].sha256]))})){
   await fs.writeFile(path.join(evidence,name+'.json'),JSON.stringify(value,null,2)+'\n');
 }
 // Save real generated workbook so later comparisons can replay exact bytes despite ZIP timestamps.
 await fs.copyFile(workbook,path.join(evidence,'numbers.xlsx'));
 await fs.copyFile(capWorkbook,path.join(evidence,'row-cap.xlsx'));
 assert.equal(differences.filter(x=>x.i<28).length,11);
 console.log('PASS all',cases.length,'actual cases; 10 original corrections, 19 old-native controls (including intentional formula zero and legacy row limit), 4 immutable files');
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
