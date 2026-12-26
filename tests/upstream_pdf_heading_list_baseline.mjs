// Original-first synthetic PDF structure baseline; no product code changes.
// node tests/upstream_pdf_heading_list_baseline.mjs FROZEN_UPSTREAM NATIVE_EXAMPLE EVIDENCE
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
assert.equal(process.argv.length,5);
const [upstream,driver,evidence]=process.argv.slice(2).map(x=>path.resolve(x));
await fs.mkdir(evidence,{recursive:true});
const lab=await fs.mkdtemp(path.join(os.tmpdir(),'aic-pdf-layout-'));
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
function pdf(pages){
 const objects=['',''];const add=s=>{objects.push(s);return objects.length;};
 const regular=add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
 const bold=add('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
 const kids=[];
 for(const rows of pages){
  const stream=rows.map(r=>{assert.match(r.text,/^[\x20-\x7e]+$/);return 'BT /'+r.font+' '+r.size+' Tf 1 0 0 1 '+r.x+' '+r.y+' Tm ('+r.text.replace(/[\\()]/g,'\\$&')+') Tj ET';}).join('\n')+'\n';
  const cid=add('<< /Length '+Buffer.byteLength(stream)+' >>\nstream\n'+stream+'endstream');
  kids.push(add('<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 '+regular+' 0 R /F2 '+bold+' 0 R >> >> /Contents '+cid+' 0 R >>'));
 }
 objects[0]='<< /Type /Catalog /Pages 2 0 R >>';
 objects[1]='<< /Type /Pages /Kids ['+kids.map(x=>x+' 0 R').join(' ')+'] /Count '+kids.length+' >>';
 let body='%PDF-1.4\n';const offsets=[0];
 for(let i=0;i<objects.length;i++){offsets.push(Buffer.byteLength(body));body+=(i+1)+' 0 obj\n'+objects[i]+'\nendobj\n';}
 const xref=Buffer.byteLength(body);
 body+='xref\n0 '+offsets.length+'\n0000000000 65535 f \n'+offsets.slice(1).map(v=>String(v).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size '+offsets.length+' /Root 1 0 R >>\nstartxref\n'+xref+'\n%%EOF\n';
 return Buffer.from(body);
}
const fixtures={'heading-report.pdf':[heading],'deployment-checklist.pdf':[checklist],'uniform-control.pdf':[allNormal],'bold-only-control.pdf':[boldOnly],'size-only-control.pdf':[sizeOnly],'two-page-report.pdf':[heading,checklist]};
const hashes={};
const cases=[];
try{
 for(const [name,pages] of Object.entries(fixtures)){
  const bytes=pdf(pages);const filename=path.join(root,name);
  assert.ok(bytes.length<8192);
  await fs.writeFile(filename,bytes);hashes[name]=sha(bytes);
  for(const [kind,opts,selected] of [['full',{},pages.map((_,i)=>i+1)],['first',{offset:0,length:1},[1]],['tail',{offset:-1,length:1},[pages.length]],['zero',{offset:0,length:0},[]],['past',{offset:pages.length+1,length:1},[]]]){
    cases.push({label:name+':'+kind,name:'read_file',args:{path:filename,...opts},selected,total:pages.length});
  }
 }
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[root]);
 const {handleReadFile}=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')).href);
 const original=[];
 for(const c of cases)original.push(await handleReadFile(c.args));
 const normalize=w=>JSON.parse(JSON.stringify(w).replaceAll(root,'<ROOT>'));
 const labeled=(values)=>cases.map((c,i)=>({label:c.label,selected:c.selected,wire:normalize(values[i])}));
 await fs.writeFile(path.join(evidence,'original-wires.json'),JSON.stringify(labeled(original),null,2));
 console.log('PASS original-first actual public handler captures',original.length);
 const r=spawnSync(driver,[root],{input:JSON.stringify(cases.map(({name,args})=>({name,args}))),encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024});
 assert.equal(r.status,0,r.stderr);
 const native=JSON.parse(r.stdout);
 assert.equal(native.length,cases.length);
 await fs.writeFile(path.join(evidence,'native-wires.json'),JSON.stringify(labeled(native),null,2));
 let differences=0;
 function validate(c,w){
  assert.notEqual(w.isError,true,JSON.stringify(w));
  assert.ok(Array.isArray(w.content));
  const texts=w.content.map(x=>{assert.equal(x.type,'text');return x.text;});
  assert.ok(texts[0].includes('('+c.total+' pages)'),JSON.stringify(w));
  assert.deepEqual(texts.slice(1).map(t=>Number(t.match(/^<!-- Page: (\d+) -->\n/)?.[1])),c.selected);
  assert.equal(texts.length,c.selected.length+1);
  return texts.slice(1);
 }
 for(let i=0;i<cases.length;i++){
  const c=cases[i],orig=validate(c,original[i]),actual=validate(c,native[i]);
  const same=isDeepStrictEqual(original[i],native[i]);if(!same)differences++;
  console.log(JSON.stringify({kind:'layout',label:c.label,same,original:orig,native:actual}));
 }
 for(const [name,digest] of Object.entries(hashes)) assert.equal(sha(await fs.readFile(path.join(root,name))),digest);
 console.log('PASS immutable synthetic PDFs',Object.keys(hashes).length);
 console.log('PASS actual PDF public pagination and text-only shape',cases.length,'differences observed',differences);
 await fs.writeFile(path.join(evidence,'fixtures-sha256.json'),JSON.stringify(hashes,null,2));
}finally{await fs.rm(lab,{recursive:true,force:true});}
