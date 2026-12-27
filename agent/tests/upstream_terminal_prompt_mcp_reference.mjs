// Actual frozen original handlers on harmless synthetic processes.
// Receives the compiled pinned upstream directory and emits JSON results.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const upstream=path.resolve(process.argv[2]);
const output=path.resolve(process.argv[3]);
const fixturePath=path.resolve(process.argv[4]);
const fixtures=JSON.parse(await fs.readFile(fixturePath,'utf8'));
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-prompt-reference-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
const results=[];
const active=[];
try{
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {startProcess,readProcessOutput,interactWithProcess,forceTerminate}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
 for(const row of fixtures){
  const start=await startProcess({command:row.command,shell:'/bin/sh',timeout_ms:row.startTimeout},2000,false);
  const pid=start.structuredContent?.pid;
  if(!pid)throw Error(JSON.stringify(start));active.push(pid);
  const interact=await interactWithProcess({pid,input:row.input,timeout_ms:row.interactTimeout},2000);
  const read=await readProcessOutput({pid,offset:0,length:20,timeout_ms:0},2000);
  const terminate=await forceTerminate({pid});active.pop();
  results.push({id:row.id,start,interact,read,terminate});
 }
 await fs.writeFile(output,JSON.stringify(results,null,2));
}finally{
 if(active.length){
  const {forceTerminate}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
  for(const pid of active)await forceTerminate({pid});
 }
 await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(0);
