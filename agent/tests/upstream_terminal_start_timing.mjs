// Frozen original start_process verbose timing, harmless synthetic commands.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), out=path.resolve(process.argv[3]);
const rows=JSON.parse(await fs.readFile(path.resolve(process.argv[4]),'utf8'));
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-timing-original-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.chdir(tmp);
const result=[];
try{
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {startProcess,forceTerminate}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
 for(const row of rows){
  const r=await startProcess({command:row.command,timeout_ms:row.timeout_ms,shell:'/bin/sh',verbose_timing:true},2000,false);
  assert.ok(r.structuredContent?.pid,JSON.stringify(r));
  assert.match(r.content[0].text,/📊 Timing Information:/);
  result.push({id:row.id,response:r});
  if(r.structuredContent.status!=='finished')await forceTerminate({pid:r.structuredContent.pid});
 }
 await fs.writeFile(out,JSON.stringify(result,null,2));
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
