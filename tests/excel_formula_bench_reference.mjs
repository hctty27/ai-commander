// Synthetic ExcelJS fixtures and actual frozen read_file handler protocol.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';
import {performance} from 'node:perf_hooks';
const [upstream,rootArg,mode]=process.argv.slice(2);
const repo=path.resolve(upstream), root=path.resolve(rootArg);
const load=rel=>import(pathToFileURL(path.join(repo,'dist',rel)).href);
const require=createRequire(path.join(repo,'package.json'));
const ExcelJS=require('exceljs');
if(mode==='generate'){
  await fs.mkdir(root,{recursive:true});
  const make=()=>{const w=new ExcelJS.Workbook();w.creator='Synthetic formula performance fixture';w.created=new Date('2020-01-01T00:00:00Z');w.modified=w.created;return w;};
  for(const shared of [true,false]){
    const wb=make(), ws=wb.addWorksheet(shared?'Vertical':'Ordinary');
    ws.getRow(1).values=['Input',...Array.from({length:8},(_,i)=>'Value '+(i+1))];
    for(let r=2;r<=3601;r++){
      ws.getCell(r,1).value=r;
      if(!shared)for(let c=2;c<=9;c++) ws.getCell(r,c).value=r*2+c-1;
    }
    if(shared)for(let c=2;c<=9;c++){
      const col=String.fromCharCode(64+c), k=c-1;
      const results=Array.from({length:3600},(_,i)=>(i+2)*2+k);
      ws.fillFormula(col+'2:'+col+'3601','A2*2+'+k,results);
    }
    await wb.xlsx.writeFile(path.join(root,shared?'vertical.xlsx':'ordinary.xlsx'));
  }
  const wb=make(), ws=wb.addWorksheet('Horizontal');
  ws.getRow(1).values=['Input',...Array.from({length:24},(_,i)=>'Value '+(i+1))];
  for(let r=2;r<=641;r++){
    ws.getCell(r,1).value=r;
    ws.fillFormula('B'+r+':Y'+r,'A'+r+'+1',Array.from({length:24},(_,i)=>r+i+1));
  }
  await wb.xlsx.writeFile(path.join(root,'horizontal.xlsx'));
  for(const name of ['vertical.xlsx','ordinary.xlsx','horizontal.xlsx']){
    const st=await fs.stat(path.join(root,name));assert(st.size>0 && st.size<=1024*1024,name+' archive bound');
    console.log('SYNTHETIC',name,st.size);
  }
  process.exit(0);
}
assert.equal(mode,'serve');
// Only synthetic local fixture, no vendor auth, remote requests or telemetry.
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';
process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
// Do not mix human diagnostics with line protocol. Keep stderr diagnostics
// available to harness; benchmark service and wall boundaries separate.
console.log=(...a)=>console.error(...a);
const {configManager}=await load('config-manager.js');
await configManager.setValue('allowedDirectories',[root]);
await configManager.setValue('telemetryEnabled',false);
const {handleReadFile}=await load('handlers/filesystem-handlers.js');
process.stdout.write(JSON.stringify({ready:true})+'\n');
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
  const call=JSON.parse(line);assert.equal(call.name,'read_file');
  assert(path.resolve(call.args.path).startsWith(root+path.sep));
  const start=performance.now();
  let result;
  try { result=await handleReadFile(call.args); }
  catch(e){result={isError:true,content:[{type:'text',text:String(e?.message??e)}]};}
  const ns=Math.round((performance.now()-start)*1e6);
  process.stdout.write(JSON.stringify({result,service_ns:ns})+'\n');
}

process.exit(0);
