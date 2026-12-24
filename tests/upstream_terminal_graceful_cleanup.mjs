
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), fixture=JSON.parse(await fs.readFile(path.resolve(process.argv[3]), 'utf8'));
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-upstream-grace-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {startProcess,forceTerminate}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
 const start=await startProcess({command:fixture.graceful,shell:'/bin/sh',timeout_ms:100},2000,false);
 const pid=start.structuredContent?.pid;assert.ok(pid,JSON.stringify(start));
 let ready=false;for(let i=0;i<50;i++){try{ready=(await fs.readFile('graceful.ready','utf8'))==='ready';if(ready)break;}catch{}await sleep(20);}
 assert.ok(ready,'child TERM handler not ready');
 const began=Date.now();
 const end=await forceTerminate({pid});
 const elapsed=Date.now()-began;
 assert.ok(!end.isError,JSON.stringify(end));
 assert.match(end.content[0].text,/Successfully initiated termination/);
 assert.equal(await fs.readFile('graceful.done','utf8'),'cleaned','original child gets time to complete its TERM handler');
 console.log(JSON.stringify({originalGracefulCleanup:true,elapsedMs:elapsed,termination:end.content[0].text.replace(/session \d+/,'session N')}));
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
