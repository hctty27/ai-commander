// Exact frozen original local public handlers; no proprietary relay.
import assert from 'node:assert/strict';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';
import {performance} from 'node:perf_hooks';
const [upstreamArg,rootArg]=process.argv.slice(2);
const repo=path.resolve(upstreamArg), root=path.resolve(rootArg);
assert.equal(path.basename(root),'Allowed');
assert.ok(path.basename(path.dirname(root)).startsWith('aic-win-file-bench-'));
const sentinel=path.join(path.dirname(root),'outside-sentinel.txt');
const load=rel=>import(pathToFileURL(path.join(repo,'dist',rel)).href);
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';
process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
console.log=(...a)=>console.error(...a);
const {configManager}=await load('config-manager.js');
await configManager.setValue('allowedDirectories',[root]);
await configManager.setValue('fileReadLineLimit',1000);
await configManager.setValue('telemetryEnabled',false);
const h=await load('handlers/filesystem-handlers.js');
const handlers={read_file:h.handleReadFile,read_multiple_files:h.handleReadMultipleFiles,
                list_directory:h.handleListDirectory,get_file_info:h.handleGetFileInfo};
process.stdout.write('AIC_WIN_BENCH '+JSON.stringify({ready:true})+'\n');
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  const {name,args}=JSON.parse(line);assert.ok(Object.hasOwn(handlers,name));
  for(const p of name==='read_multiple_files'?args.paths:[args.path]){
    assert.ok(path.isAbsolute(p)&&!p.split(/[\\/]/).includes('..'));
    assert.ok(p===sentinel||p===root||p.startsWith(root+path.sep));
  }
  const start=performance.now();let result;
  try{result=await handlers[name](args);}
  catch(e){result={isError:true,content:[{type:'text',text:String(e?.message??e)}]};}
  const service_ns=Math.round((performance.now()-start)*1e6);
  process.stdout.write('AIC_WIN_BENCH '+JSON.stringify({result,service_ns})+'\n');
}
process.exit(0);
