// Original frozen upstream handlers and the original remote device's local
// stdio MCP integration, without connecting to any vendor server.
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
const [root, upstream, mode] = process.argv.slice(2);
if (!root || !upstream || !['handlers','wrapper'].includes(mode)) throw Error('Usage: node performance_upstream.mjs ROOT UPSTREAM handlers|wrapper');
const emit = (value) => process.stdout.write(JSON.stringify(value)+'\n');
// Keep stdout strictly JSON lines even when the original wrapper logs diagnostics.
for (const method of ['log','debug','info','warn','error']) {
  console[method] = (...args) => process.stderr.write(args.map(x=>String(x)).join(' ')+'\n');
}
const get = (relative) => import(pathToFileURL(path.resolve(upstream,'dist',relative)).href);
const {configManager} = await get('config-manager.js');
// Parent starts us with an isolated HOME and telemetry disabled. Scope the
// original to the same synthetic tree rather than relying on its default.
await configManager.setValue('allowedDirectories',[root]);
let invoke, cleanup;
if (mode === 'handlers') {
  const f = await get('handlers/filesystem-handlers.js');
  const s = await get('handlers/search-handlers.js');
  const p = await get('tools/improved-process-tools.js');
  const handlers = {
    read_file: f.handleReadFile,
    list_directory: f.handleListDirectory,
    start_search: s.handleStartSearch,
    get_more_search_results: s.handleGetMoreSearchResults,
    stop_search: s.handleStopSearch,
    start_process: p.startProcess,
    read_process_output: p.readProcessOutput,
  };
  invoke = (name,args) => handlers[name](args);
  cleanup = async()=>{};
} else {
  const {DesktopCommanderIntegration} = await get('remote-device/desktop-commander-integration.js');
  const device = new DesktopCommanderIntegration();
  await device.initialize();
  invoke = (name,args) => device.callClientTool(name,args);
  cleanup = () => device.shutdown();
}
emit({ready:true});
try {
  for await (const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})) {
    const {name,args} = JSON.parse(line);
    if (!['read_file','list_directory','start_search','get_more_search_results','stop_search','start_process','read_process_output'].includes(name)) throw Error('Unsupported benchmark tool');
    const t = performance.now();
    const result = await invoke(name,args);
    emit({result,service_ns:Math.round((performance.now()-t)*1e6)});
  }
} finally {
  await cleanup();
}
process.exit(0);
