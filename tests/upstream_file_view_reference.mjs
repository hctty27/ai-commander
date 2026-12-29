// Direct comparison with frozen original using only synthetic local fixtures.
// node tests/upstream_file_view_reference.mjs /path/to/upstream target/debug/examples/file_view_reference
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]),driver=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-view-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
 const root=path.join(tmp,'files');await fs.mkdir(root);await fs.mkdir(path.join(root,'nested'));
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[root]);
 const h=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')).href);
 const files={'plain.txt':'one\r\ntwo\rthree\n\n四','empty.txt':'','utf16.txt':Buffer.concat([Buffer.from([255,254]),Buffer.from('你好\r\n世界','utf16le')]),'binary.bin':Buffer.from([0,10,8,0,255]),'sample.svg':'<svg xmlns="http://www.w3.org/2000/svg"></svg>','pixel.png':Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/b9sAAAAASUVORK5CYII=','base64'),'nested/a.txt':'nested\n','code.rs':'fn main() {}\n'};
 for(const [f,v] of Object.entries(files)){await fs.writeFile(path.join(root,f),v);await fs.chmod(path.join(root,f),0o640)}
 const excel=JSON.parse(await fs.readFile(new URL('./excel_read_fixture.json',import.meta.url),'utf8'));await fs.writeFile(path.join(root,'sheet.xlsx'),Buffer.from(excel.initial,'base64'));
 const pdf=JSON.parse(await fs.readFile(new URL('./pdf_page_fixture.json',import.meta.url),'utf8'));
 if(typeof pdf.main==='string') await fs.writeFile(path.join(root,'pages.pdf'),Buffer.from(pdf.main,'base64'));
 await fs.writeFile(path.join(root,'large.txt'),'first\n'+'0123456789\n'.repeat(1000000)+'last\n');
 const many=path.join(root,'many');await fs.mkdir(many);
 for(let i=0;i<104;i++)await fs.writeFile(path.join(many,String(i).padStart(3,'0')+'.txt'),'x');
 const docx=JSON.parse(await fs.readFile(new URL('./office_search_fixture.json',import.meta.url),'utf8'));
 if(typeof docx.docx==='string')await fs.writeFile(path.join(root,'doc.docx'),Buffer.from(docx.docx,'base64'));
 const cases=[];
 const add=(name,p,extra={})=>cases.push({name,args:{path:path.join(root,p),...extra}});
 for(const f of ['plain.txt','empty.txt','utf16.txt','binary.bin','sample.svg','pixel.png','code.rs']){
  add('read_file',f);add('get_file_info',f);
 }
 for(const a of [{offset:1,length:2},{offset:-2,length:0},{length:0},{offset:20,length:2},{origin:'ui'}])add('read_file','plain.txt',a);
 for(const f of ['sample.svg','pixel.png','code.rs'])add('read_file',f,{origin:'ui'});
 add('get_file_info','large.txt');add('read_file','large.txt',{length:1});add('read_file','large.txt',{offset:-1,length:0});if(typeof docx.docx==='string')add('get_file_info','doc.docx');add('get_file_info','sheet.xlsx');if(typeof pdf.main==='string')add('get_file_info','pages.pdf');
 for(const d of [0,1,2])add('list_directory','',{depth:d});
 add('list_directory','missing');add('list_directory','plain.txt');add('list_directory','nested',{origin:'ui'});add('get_file_info','nested');add('read_file','nested');add('read_file','nested',{origin:'ui'});
 cases.push({name:'read_multiple_files',args:{paths:['plain.txt','pixel.png','empty.txt'].map(f=>path.join(root,f))}});
 const handlers={read_file:h.handleReadFile,get_file_info:h.handleGetFileInfo,list_directory:h.handleListDirectory,read_multiple_files:h.handleReadMultipleFiles};
 const native=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024});assert.equal(native.status,0,native.stderr);const actual=JSON.parse(native.stdout);
 for(let i=0;i<cases.length;i++){
  const c=cases[i],b=await handlers[c.name](c.args),a=actual[i];
  const normalize=(v)=>{const r=structuredClone(v);if(c.name==='get_file_info'&&!v.isError){r.content[0].text=r.content[0].text.replace(/^(created|modified|accessed): ("[^"]+")$/gm,(_,key,val)=>{assert.ok(Number.isFinite(Date.parse(JSON.parse(val))));return key+': <timestamp>'});}return r;};
  if(c.name==='get_file_info'&&!a.isError&&!b.isError){for(const key of ['created','modified']){const time=v=>Date.parse(JSON.parse(v.content[0].text.match(new RegExp('^'+key+': (.+)$','m'))[1]));assert.ok(Math.abs(time(a)-time(b))<=1,key+' timestamp mismatch');}}
  if(c.name==='get_file_info'&&c.args.path.endsWith('/pages.pdf')){assert.match(a.content[0].text,/title: Destination\nauthor: Test Author/);a.content[0].text=a.content[0].text.replace(/\ntitle: Destination\nauthor: Test Author/,'');} // original metadata-only parser omits document-info strings; native preserves verified PDF title and author.
  assert.deepEqual(normalize(a),normalize(b),JSON.stringify(c).replaceAll(root,'ROOT'));
  console.log('PASS upstream file view',JSON.stringify(c).replaceAll(root,'ROOT'));
 }
}finally{await fs.rm(tmp,{recursive:true,force:true});}
process.exit(0);
