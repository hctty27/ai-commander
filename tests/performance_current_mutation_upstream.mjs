// Exact frozen public handlers; synthetic file paths only, no wrapper/relay.
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
import fs from 'node:fs/promises';
import { performance } from 'node:perf_hooks';
const [root,upstream]=process.argv.slice(2);
if(!root||!upstream||path.basename(root)!=='fixture'||!path.basename(path.dirname(root)).startsWith('aic-perf-extra-')||await fs.realpath(root)!==root) throw Error('disposable benchmark root required');
for(const method of ['log','debug','info','warn','error']){
  console[method]=(...args)=>process.stderr.write(args.map(String).join(' ')+'\n');
}
const emit=(v)=>process.stdout.write(JSON.stringify(v)+'\n');
const get=(relative)=>import(pathToFileURL(path.resolve(upstream,'dist',relative)).href);
const {configManager}=await get('config-manager.js');
await configManager.setValue('allowedDirectories',[root]);
await configManager.setValue('telemetryEnabled',false);
const f=await get('handlers/filesystem-handlers.js');
const e=await get('handlers/edit-search-handlers.js');
const handlers={read_file:f.handleReadFile,write_file:f.handleWriteFile,edit_block:e.handleEditBlock};
emit({ready:true});
for await(const line of readline.createInterface({input:process.stdin,crlfDelay:Infinity})){
  if(Buffer.byteLength(line)>32768) throw Error('fixture request too large');
  const {name,args}=JSON.parse(line);
  if(!Object.hasOwn(handlers,name)||!args||typeof args!=='object') throw Error('unsupported synthetic operation');
  let file,key,keys;
  if(name==='write_file'){
    file=args.mode==='rewrite'?'rewrite.txt':args.mode==='append'?'append.txt':null;
    key='path';keys=['path','mode','content'];
  }else if(name==='edit_block'){
    file='edit.txt';key='file_path';keys=['file_path','old_string','new_string'];
  }else{
    file='dense.xlsx';key='path';keys=['path','sheet','range'];
  }
  if(!file||args[key]!==path.join(root,file)||Object.keys(args).some(k=>!keys.includes(k))) throw Error('outside exact synthetic fixture');
  const t=performance.now();
  const result=await handlers[name](args);
  emit({result,service_ns:Math.round((performance.now()-t)*1e6)});
}
process.exit(0);
