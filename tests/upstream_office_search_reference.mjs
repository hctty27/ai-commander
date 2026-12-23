// Differential search against actual frozen Desktop Commander handlers and
// ExcelJS/PizZip using only synthetic authorized documents.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), driver=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-office-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {handleStartSearch,handleGetMoreSearchResults}=await import(pathToFileURL(path.join(upstream,'dist/handlers/search-handlers.js')).href);
 const root=path.join(tmp,'files');await fs.mkdir(root);
 for(const d of ['.git','node_modules','.hidden-dir','ignored-dir','skip','sub'])await fs.mkdir(path.join(root,d));
 const fixture=JSON.parse(await fs.readFile(new URL('./office_search_fixture.json',import.meta.url)));
 const x=Buffer.from(fixture.xlsx,'base64'),d=Buffer.from(fixture.docx,'base64');
 for(const f of ['sales.xlsx','.hidden.xlsx','ignored-dir/sales.xlsx','node_modules/sales.xlsx','.hidden-dir/sales.xlsx','skip/sales.xlsx','sub/sales.XLSM'])await fs.writeFile(path.join(root,f),x);
 for(const f of ['memo.docx','sub/memo.DOCX'])await fs.writeFile(path.join(root,f),d);
 await fs.writeFile(path.join(root,'.gitignore'),'ignored-dir/\n');
 await fs.writeFile(path.join(root,'broken.xlsx'),Buffer.from([0,1,2,3]));
 await fs.writeFile(path.join(root,'broken.docx'),Buffer.from([0,1,2,3]));
 await fs.writeFile(path.join(root,'note.txt'),'Needle ordinary\n');
 const cases=[
  {pattern:'Needle',path:path.join(root,'sales.xlsx')},
  {pattern:'Needle Code',path:path.join(root,'sales.xlsx')},
  {pattern:'RichNeedle 42',path:path.join(root,'sales.xlsx')},
  {pattern:'Link Needle',path:path.join(root,'sales.xlsx')},
  {pattern:'中文关键词',path:path.join(root,'sales.xlsx')},
  {pattern:'needle',ignoreCase:false,path:path.join(root,'sales.xlsx')},
  {pattern:'a.b',literalSearch:false,path:path.join(root,'sales.xlsx')},
  {pattern:'Needle',path:path.join(root,'memo.docx')},
  {pattern:'&amp;',path:path.join(root,'memo.docx')},
  {pattern:'中文关键词',path:path.join(root,'memo.docx')},
  {pattern:'Needle',filePattern:'*.xlsx|*.xlsm|!broken.xlsx|!skip/'},
  {pattern:'Needle',filePattern:'*.xlsx|*.xlsm|!broken.xlsx|!skip/',includeHidden:true},
  {pattern:'Needle',filePattern:'sub/*.docx|sub/*.xlsm'},
  {pattern:'Needle',filePattern:'*.docx|!broken.docx'},
  {pattern:'Needle',filePattern:'*.xlsx|!broken.xlsx|!*.docx',maxResults:1},
  {pattern:'Needle',filePattern:'*.xlsx|*.docx|!*.xlsx|!*.docx'},
  {pattern:'Needle'},
  {pattern:'Needle',filePattern:'*.txt',path:path.join(root,'memo.docx')},
  {pattern:'Needle',path:path.join(root,'broken.docx')},
  {pattern:'Needle',path:path.join(root,'broken.xlsx')},
 ].map(a=>({path:root,searchType:'content',contextLines:0,...a}));
 const native=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:45000,maxBuffer:4*1024*1024});
 assert.equal(native.status,0,native.stderr);const actual=JSON.parse(native.stdout);
 const rows=(p)=>p?.content?.[0]?.text?.split('\n').filter(x=>x.startsWith('📄 '))??[];
 const stats=(p)=>{const s=p.structuredContent;return s&&{isComplete:s.isComplete,outcome:s.outcome,totalResults:s.totalResults,totalMatches:s.totalMatches,returnedCount:s.returnedCount,hasMoreResults:s.hasMoreResults}};
 for(let i=0;i<cases.length;i++){
  const a=cases[i];let start=await handleStartSearch(a),id=start.structuredContent?.sessionId;
  assert.ok(id,JSON.stringify(start));let page;
  for(let t=0;t<400;t++){page=await handleGetMoreSearchResults({sessionId:id,offset:0,length:100});if(page.structuredContent?.isComplete)break;await new Promise(r=>setTimeout(r,10))}
  const b=actual[i];
  assert.deepEqual(stats(b.page),stats(page),JSON.stringify({a,native:b.page,original:page}));
  // Multiple sources may return in different order. Under a global max, any
  // one of the exact real matching rows is allowed; same-file tests compare all.
  if(a.maxResults){assert.equal(rows(b.page).length,1);assert.match(rows(b.page)[0],/Needle/i)}
  else assert.deepEqual(rows(b.page).sort(),rows(page).sort(),JSON.stringify({a,native:b.page,original:page}));
  if(a.path!==root){assert.deepEqual(rows(b.page),rows(page))}
  console.log("PASS upstream Office search",JSON.stringify(a).replaceAll(root,'ROOT'));
 }
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
