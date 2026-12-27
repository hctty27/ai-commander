// Real frozen upstream process handlers, controlled harmless synthetic fixtures.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), out=path.resolve(process.argv[3]);
const rows=JSON.parse(await fs.readFile(path.resolve(process.argv[4]),'utf8'));
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-interact-original-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.SHELL='/bin/sh';
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.chdir(tmp);
const result=[];
const timed=async(fn)=>{const start=performance.now();const r=await fn();return {r,ms:performance.now()-start};};
try{
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {startProcess,forceTerminate,interactWithProcess,readProcessOutput}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
 for(const row of rows){
  const cap=row.id==='cap';
  const start=await timed(()=>startProcess({command:row.command,shell:'sh',timeout_ms:cap?5000:100,verbose_timing:cap},3000,false));
  assert.ok(start.r.structuredContent?.pid,JSON.stringify(start.r));
  const pid=start.r.structuredContent.pid;
  try{
   const interaction=await timed(()=>interactWithProcess({pid,input:row.input,wait_for_prompt:row.wait,timeout_ms:row.timeout,verbose_timing:true},3000));
   const read=await timed(()=>readProcessOutput({pid,timeout_ms:cap?5000:500,offset:0,length:100,verbose_timing:true},3000));
   result.push({id:row.id,start,interaction,read});
  }finally{await forceTerminate({pid});}
 }
 await fs.writeFile(out,JSON.stringify(result,null,2));
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
