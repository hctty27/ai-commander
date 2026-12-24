// Exact frozen upstream handler. Neither hosted relay nor user account used.
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
const [root, upstream] = process.argv.slice(2);
if (!root || !upstream) throw Error('Usage: node performance_batch_upstream.mjs ROOT UPSTREAM');
for (const method of ['log','debug','info','warn','error']) {
  console[method] = (...args) => process.stderr.write(args.map(x=>String(x)).join(' ')+'\n');
}
const get = (relative) => import(pathToFileURL(path.resolve(upstream,'dist',relative)).href);
const {configManager} = await get('config-manager.js');
await configManager.setValue('allowedDirectories',[root]);
const {handleReadMultipleFiles} = await get('handlers/filesystem-handlers.js');
const emit = (value) => process.stdout.write(JSON.stringify(value)+'\n');
emit({ready:true});
for await (const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})) {
  const {name,args} = JSON.parse(line);
  if (name!=='read_multiple_files') throw Error('Unsupported benchmark tool');
  const t = performance.now();
  const result = await handleReadMultipleFiles(args);
  emit({result,service_ns:Math.round((performance.now()-t)*1e6)});
}
process.exit(0);
