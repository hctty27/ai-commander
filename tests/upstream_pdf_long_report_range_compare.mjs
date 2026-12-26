// Original-first exact differential for bounded longer reports.
// node tests/upstream_pdf_long_report_range_baseline.mjs FROZEN_UPSTREAM OLD_EXAMPLE CANDIDATE_EXAMPLE EVIDENCE
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
assert.equal(process.argv.length,6);
const [upstream,oldDriver,newDriver,evidence]=process.argv.slice(2).map(x=>path.resolve(x));
assert.notEqual(oldDriver,newDriver);
await fs.mkdir(evidence,{recursive:true});
const lab=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-long-report-'));
const root=path.join(lab,'allowed');await fs.mkdir(root);
process.env.HOME=lab;process.env.USERPROFILE=lab;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const line=(text,y,size=12,font='F1',x=72)=>({text,y,size,font,x});
const paragraph=[line('The server records each accepted request.',644),line('All records are retained for thirty days.',628),line('The operator can inspect the daily totals.',612),line('Failures are counted separately.',596)];
const heading= [line('Service overview',710,24,'F2'), line('Current status',670,16,'F2'), ...paragraph,
 line('Next steps',548,16,'F2'),line('Review the report before the weekly meeting.',522),line('Archive the completed tasks in the project folder.',506)];
const checklist=[line('Deployment checklist',710,24,'F2'),line('Before deployment',670,16,'F2'),
 line('Verify the current configuration.',644),
 line('1. Inspect the service logs.',612,12,'F1',86),line('2. Confirm the database is ready.',596,12,'F1',86),line('3. Run the smoke tests.',580,12,'F1',86),
 line('After deployment',536,16,'F2'),line('Check the public endpoint.',510),line('Record the result in the release notes.',494)];
// Uniform-font, identical-size bold-only and mixed-size regular-only
// controls distinguish actual heading transformations from font-size guesses.
const allNormal=heading.map(v=>({...v,font:'F1',size:12}));
const boldOnly=heading.map(v=>({...v,size:12}));
const sizeOnly=heading.map(v=>({...v,font:'F1'}));
function pdf(pages, options={}){
 const objects=['',''];const add=s=>{objects.push(s);return objects.length;};
 const regular=add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
 const bold=add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
 const kids=[];
 for(const [pageIndex,rows] of pages.entries()){
  let stream=rows.map(r=>{assert.match(r.text,/^[\x20-\x7e]+$/);return 'BT /'+r.font+' '+r.size+' Tf 1 0 0 1 '+r.x+' '+r.y+' Tm ('+r.text.replace(/[\\()]/g,'\\$&')+') Tj ET';}).join('\n')+'\n';
  if(options.malformedLast && pageIndex===pages.length-1) stream='BT /F1 12 Tf 1 0 0 1 72 710 Tm (unclosed string Tj ET\n';
  const cid=add('<< /Length '+Buffer.byteLength(stream)+' >>\nstream\n'+stream+'endstream');
  kids.push(add('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] '+(options.inheritedResources?'':'/Resources << /Font << /F1 '+regular+' 0 R /F2 '+bold+' 0 R >> >> ')+'/Contents '+cid+' 0 R >>'));
 }
 objects[0]='<< /Type /Catalog /Pages 2 0 R >>';
 objects[1]='<< /Type /Pages /Kids ['+kids.map(x=>x+' 0 R').join(' ')+'] /Count '+kids.length+(options.inheritedRotate?' /Rotate 90':'')+(options.inheritedResources?' /Resources << /Font << /F1 '+regular+' 0 R /F2 '+bold+' 0 R >> >>':'')+' >>';
 let body='%PDF-1.4\n';const offsets=[0];
 for(let i=0;i<objects.length;i++){offsets.push(Buffer.byteLength(body));body+=(i+1)+' 0 obj\n'+objects[i]+'\nendobj\n';}
 const xref=Buffer.byteLength(body);
 body+='xref\n0 '+offsets.length+'\n0000000000 65535 f \n'+offsets.slice(1).map(v=>String(v).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size '+offsets.length+' /Root 1 0 R >>\nstartxref\n'+xref+'\n%%EOF\n';
 return Buffer.from(body);
}
// Use distinct page text, avoiding accidental equality from duplicated pages.
const pageRows=(rows,index)=>rows.map((v,i)=>i===0?{...v,text:v.text+' '+(index+1)}:v);
const repeat=(count,rowsAt)=>Array.from({length:count},(_,i)=>pageRows(rowsAt(i),i));
const alternating=i=>i%2===0?heading:checklist;
const fixtures={
 'four-page-control.pdf':{pages:repeat(4,alternating),ordinary:true},
 'five-page-report.pdf':{pages:repeat(5,alternating),ordinary:true},
 'twelve-page-report.pdf':{pages:repeat(12,alternating),ordinary:true},
 'twenty-page-report.pdf':{pages:repeat(20,alternating),ordinary:true},
 'mixed-inventory-long.pdf':{pages:repeat(12,i=>i>=3&&i<=6?alternating(i):allNormal),ordinary:true},
 'inherited-rotate-long.pdf':{pages:repeat(5,alternating),options:{inheritedRotate:true}},
 'inherited-resources-long.pdf':{pages:repeat(5,alternating),options:{inheritedResources:true}},
 'malformed-unselected-long.pdf':{pages:repeat(5,alternating),options:{malformedLast:true}}
};
const hashes={};
const cases=[];
try{
 for(const [name,{pages,options,ordinary}] of Object.entries(fixtures)){
  const bytes=pdf(pages,options);const filename=path.join(root,name);
  assert.ok(bytes.length<64*1024);
  await fs.writeFile(filename,bytes);hashes[name]=sha(bytes);
  const n=pages.length, middle=Math.floor(n/2);
  // Keep selected ranges <=4 except separate observed full-range control.
  const selections=ordinary ? [
   ['first',{offset:0,length:1},[1]],
   ['middle',{offset:middle,length:1},[middle+1]],
   ['tail',{offset:-1,length:1},[n]],
   ['first-two',{offset:0,length:2},[1,2]],
   ['middle-four',{offset:Math.max(0,middle-2),length:4},Array.from({length:4},(_,i)=>Math.max(0,middle-2)+i+1)],
   ['last-three',{offset:-3,length:3},[n-2,n-1,n]],
   ['zero',{offset:0,length:0},[]],
   ['past',{offset:n+1,length:1},[]],
   ['full',{},pages.map((_,i)=>i+1)]
  ] : [
   ['first',{offset:0,length:1},[1]],
   ['first-two',{offset:0,length:2},[1,2]]
  ];
  // Mixed document: the middle range contains homogeneous report profiles,
  // whereas a neighboring selected range crosses size-profile boundaries.
  if(name==='mixed-inventory-long.pdf'){
   selections.push(['homogeneous-middle',{offset:3,length:4},[4,5,6,7]]);
   selections.push(['mixed-selected',{offset:2,length:2},[3,4]]);
  }
  for(const [kind,opts,selected] of selections) cases.push({label:name+':'+kind,name:'read_file',args:{path:filename,...opts},selected,total:n,ordinary:!!ordinary});
 }
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[root]);
 const {handleReadFile}=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')).href);
 const original=[];
 for(const c of cases){try{original.push(await handleReadFile(c.args));}catch(e){original.push({thrown:String(e)});}}
 const normalize=w=>JSON.parse(JSON.stringify(w).replaceAll(root,'<ROOT>'));
 const labeled=(values)=>cases.map((c,i)=>({label:c.label,selected:c.selected,wire:normalize(values[i])}));
 await fs.writeFile(path.join(evidence,'original-wires.json'),JSON.stringify(labeled(original),null,2));
 console.log('PASS original-first actual public handler captures',original.length);
 const native=(driver)=> {
  const r=spawnSync(driver,[root],{input:JSON.stringify(cases.map(({name,args})=>({name,args}))),encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024});
  assert.equal(r.status,0,r.stderr);
  const values=JSON.parse(r.stdout);assert.equal(values.length,cases.length);return values;
 };
 const old=native(oldDriver),candidate=native(newDriver);
 await fs.writeFile(path.join(evidence,'native-wires.json'),JSON.stringify(labeled(old),null,2));
 await fs.writeFile(path.join(evidence,'candidate-wires.json'),JSON.stringify(labeled(candidate),null,2));
 // Exact qualifying labels from actual original-first CI52012785129, not
 // predictions from the product. All other wires (including uniform mixed
 // inventory, full >4, and malformed/inherited controls) must be unchanged.
 const qualify=new Set([
  ...['five','twelve','twenty'].flatMap(name=>['first','middle','tail','first-two','middle-four','last-three'].map(kind=>name+'-page-report.pdf:'+kind)),
  'mixed-inventory-long.pdf:middle','mixed-inventory-long.pdf:homogeneous-middle'
 ]);
 let changed=0,controls=0;
 for(let i=0;i<cases.length;i++){
  const c=cases[i];
  if(qualify.has(c.label)){
   assert.notDeepEqual(old[i],original[i],c.label+' must retain actual baseline discrepancy');
   assert.deepEqual(candidate[i],original[i],c.label+' exact frozen reference');
   changed++;
  }else{
   assert.deepEqual(candidate[i],old[i],c.label+' unchanged fallback');
   controls++;
  }
  console.log(JSON.stringify({kind:'layout',label:c.label,qualifying:qualify.has(c.label),sameOriginal:isDeepStrictEqual(candidate[i],original[i]),original:normalize(original[i]),old:normalize(old[i]),candidate:normalize(candidate[i])}));
 }
 assert.equal(changed,20);assert.equal(controls,33);
 console.log('PASS exact original public selected-range responses',changed);
 console.log('PASS exact old-native fallback and unchanged controls',controls);
 for(const [name,digest] of Object.entries(hashes)) assert.equal(sha(await fs.readFile(path.join(root,name))),digest);
 console.log('PASS immutable synthetic PDFs',Object.keys(hashes).length);
 console.log('PASS complete actual PDF public cases',cases.length);
 await fs.writeFile(path.join(evidence,'fixtures-sha256.json'),JSON.stringify(hashes,null,2));
}finally{await fs.rm(lab,{recursive:true,force:true});}
