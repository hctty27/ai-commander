// Frozen original filesystem operation oracle; only disposable synthetic cases.
import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,casesFile]=process.argv.slice(2);
const load=name=>import(pathToFileURL(path.join(upstream,'dist',name)));
const {configManager}=await load('config-manager.js');
const f=await load('tools/filesystem.js');
const {handleEditBlock}=await load('tools/edit.js');
await configManager.setValue('telemetryEnabled',false);
await configManager.setValue('allowedDirectories',[]);
const cases=JSON.parse(await fs.readFile(casesFile,'utf8'));
const out=[];
for(const c of cases){
  const a=c.args;
  try{
    let result;
    switch(c.name){
      case 'read_file':result=await f.readFileInternal(a.path);break;
      case 'write_file':result=await f.writeFile(a.path,a.content,a.mode);break;
      case 'get_file_info':result=await f.getFileInfo(a.path);break;
      case 'list_directory':result=await f.listDirectory(a.path);if(result.some(x=>x.startsWith('[DENIED]'))) {out.push({id:c.id,ok:false,result});continue;}break;
      case 'create_directory':result=await f.createDirectory(a.path);break;
      case 'move_file':result=await f.moveFile(a.source,a.destination);break;
      case 'edit_block':result=await handleEditBlock(a);if(result?.isError)throw new Error('original edit refused');break;
      default:throw new Error('unsupported fixture operation');
    }
    out.push({id:c.id,ok:true,result:result??null});
  }catch(e){out.push({id:c.id,ok:false,error:String(e?.message??e)});}
}
console.log(JSON.stringify(out));
process.exit(0);
