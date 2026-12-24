// Actual frozen original read_multiple_files handler, synthetic line protocol.
import assert from 'node:assert/strict';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';
import {performance} from 'node:perf_hooks';
const [upstream,rootArg]=process.argv.slice(2);
const repo=path.resolve(upstream), root=path.resolve(rootArg);
const load=rel=>import(pathToFileURL(path.join(repo,'dist',rel)).href);
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';
process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
console.log=(...a)=>console.error(...a);
const {configManager}=await load('config-manager.js');
await configManager.setValue('allowedDirectories',[root]);
await configManager.setValue('fileReadLineLimit',1000);
await configManager.setValue('telemetryEnabled',false);
const {handleReadMultipleFiles}=await load('handlers/filesystem-handlers.js');
process.stdout.write('AIC_BATCH_PROTO '+JSON.stringify({ready:true})+'\n');
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  const c=JSON.parse(line);assert.equal(c.name,'read_multiple_files');
  for(const p of c.args.paths)assert(path.resolve(p).startsWith(root+path.sep));
  const start=performance.now();let result;
  try{result=await handleReadMultipleFiles(c.args);}
  catch(e){result={isError:true,content:[{type:'text',text:String(e?.message??e)}]};}
  const ns=Math.round((performance.now()-start)*1e6);
  process.stdout.write('AIC_BATCH_PROTO '+JSON.stringify({result,service_ns:ns})+'\n');
}
process.exit(0);
