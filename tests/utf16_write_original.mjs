// Isolated literal original-first UTF-16 write compatibility fixture.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
const frozen=path.resolve(process.argv[2]);
const fixture=JSON.parse(await fs.readFile(new URL('./utf16_write_cases.json',import.meta.url),'utf8'));
const root=await fs.mkdtemp(path.join(os.tmpdir(),'aic-utf16-original-'));
const home=await fs.mkdtemp(path.join(os.tmpdir(),'aic-utf16-home-'));
process.env.HOME=home;process.env.USERPROFILE=home;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
function input(c) {
 const text=c.repeat?'a'.repeat(c.repeat):c.initial;
 return c.raw?Buffer.from(c.raw,'hex'):c.enc==='utf16'?Buffer.concat([Buffer.from([255,254]),Buffer.from(text,'utf16le')]):c.enc==='utf8bom'?Buffer.concat([Buffer.from([239,187,191]),Buffer.from(text,'utf8')]):Buffer.from(text,'utf8');
}
try {
 const {configManager}=await import(pathToFileURL(path.join(frozen,'dist/config-manager.js')).href);await configManager.setValue('allowedDirectories',[root]);
 const h=await import(pathToFileURL(path.join(frozen,'dist/handlers/filesystem-handlers.js')).href);
 const {handleEditBlock}=await import(pathToFileURL(path.join(frozen,'dist/tools/edit.js')).href);
 for(const c of fixture){
  const f=path.join(root,c.name+'.txt'),before=input(c);await fs.writeFile(f,before,{mode:0o640});
  let read=await h.handleReadFile({path:f,length:1});
  if(c.name==='utf16-append'||c.name==='utf16-edit'||c.name==='utf16-rewrite')assert(read.content[0].text.endsWith('测试'));
  let result;try{
    result=c.op==='edit'?await handleEditBlock({file_path:f,old_string:c.old,new_string:c.content,expected_replacements:c.expected??1}):await h.handleWriteFile({path:f,mode:c.op,content:c.content});
  }catch(e){result={isError:true,content:[{text:String(e)}]}}
  const after=await fs.readFile(f);
  if(c.name==='utf16-append')assert(after.equals(Buffer.concat([before,Buffer.from(c.content,'utf8')])),'frozen original UTF16 append corruption not reproduced');
  if(c.name==='utf16-edit')assert(after.equals(before),'original UTF16 normal edit unexpectedly succeeded');
  if(c.name==='utf16-rewrite')assert(after.equals(Buffer.from(c.content,'utf8')),'frozen original UTF16 rewrite transcoding not reproduced');
  if(c.name==='utf8-append')assert(after.equals(Buffer.concat([before,Buffer.from(c.content)])));
  if(c.name==='utf8-edit')assert(after.equals(Buffer.from(c.initial.replace(c.old,c.content))));
  if(c.name==='utf8-rewrite')assert(after.equals(Buffer.from(c.content)));
  console.log('ORIGINAL_ACTUAL',JSON.stringify({name:c.name,before:before.length,after:after.length,sha:digest(after),short_hex:after.length<100?after.toString('hex'):undefined,changed:!after.equals(before),error:!!result?.isError,text:result?.content?.[0]?.text?.slice(0,220)}));
 }
 console.log('PASS original actual handler fixture');
} finally {await fs.rm(root,{recursive:true,force:true});await fs.rm(home,{recursive:true,force:true});}
