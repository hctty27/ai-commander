// Actual frozen original v0.3.9 ordinary same-volume move and temporary share lock.
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
const upstream=path.resolve(process.argv[2]),base=path.resolve(process.argv[3]),root=path.join(base,'Allowed');
const home=await fs.mkdtemp(path.join(base,'original-move-'));
process.env.HOME=home;process.env.USERPROFILE=home;process.env.APPDATA=home;process.env.LOCALAPPDATA=home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.env.DC_REMOTE_DEVICE='true';process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
const quiet=console.error;console.error=()=>{};
try{
 const load=relative=>import(pathToFileURL(path.join(upstream,'dist',relative)).href);
 const {configManager}=await load('config-manager.js');
 await configManager.setValue('allowedDirectories',[root]);await configManager.setValue('telemetryEnabled',false);
 const h=await load('handlers/filesystem-handlers.js');
 const move=async(from,to)=>h.handleMoveFile({source:path.join(root,from),destination:path.join(root,to)});
 for(const [from,to] of [['original-file.txt','Moved/original-file.txt'],['original-dir','original-dir-new']]){
   const result=await move(from,to);assert.ok(!result.isError && result.content[0].text.startsWith('Successfully moved '),JSON.stringify(result));
 }
 const begin=performance.now();await fs.writeFile(path.join(base,'original-lock-start'),'start');
 const result=await move('original-locked.txt','original-locked-new.txt');
 const elapsed=performance.now()-begin;
 assert.ok(!result.isError && result.content[0].text.startsWith('Successfully moved '),JSON.stringify(result));
 assert.ok(elapsed>=300 && elapsed<6000,'actual frozen rename did not wait for controlled lock release: '+elapsed);
 console.log('PASS actual original ordinary file and nonempty directory move; transient share lock released, elapsed_ms='+elapsed.toFixed(2));
}finally{console.error=quiet;await fs.rm(home,{recursive:true,force:true})}
process.exit(0);
