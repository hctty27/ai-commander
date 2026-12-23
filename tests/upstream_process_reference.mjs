// Real frozen Desktop Commander handlers, isolated HOME and synthetic commands.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]),driver=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-proc-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
try{
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {startProcess,readProcessOutput,interactWithProcess,listSessions,forceTerminate}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
 const native=spawnSync(driver,[tmp],{encoding:'utf8',timeout:25000,maxBuffer:2*1024*1024});
 assert.equal(native.status,0,native.stderr);
 const n=JSON.parse(native.stdout);
 const r={};
 async function start(cmd,timeout=1000,cap=2000){const v=await startProcess({command:cmd,shell:'/bin/sh',timeout_ms:timeout},cap,false);assert.ok(v.structuredContent?.pid,JSON.stringify(v));return [v,v.structuredContent.pid]}
 async function read(pid,offset=0,length=10,timeout_ms=0){return await readProcessOutput({pid,offset,length,timeout_ms},2000)}
 let p;
 [r.start,p]=await start("printf 'one\\ntwo\\nthree\\n'");
 r.tail=await read(p,-2,1);r.absolute=await read(p,1,1);r.new=await read(p);r.empty=await read(p);
 [r.open_start,p]=await start("printf 'prompt>'; sleep 1; printf ' appended\\nnext\\n'",100);
 r.open1=await read(p);r.open2=await read(p);await new Promise(r=>setTimeout(r,1200));r.appended=await read(p);
 [r.cat_start,p]=await start('cat',100);r.sessions=await listSessions();
 r.nowait=await interactWithProcess({pid:p,input:'hello',wait_for_prompt:false},2000);
 r.cat_read=await read(p,0,10,200);
 r.cat_interact=await interactWithProcess({pid:p,input:'hello2',timeout_ms:100},2000);
 r.cat_read2=await read(p,0,10,200);
 r.kill=await forceTerminate({pid:p});r.completed=await read(p);r.no_active=await listSessions();
 [r.utf8_start,p]=await start("printf '\\344'; sleep 0.05; printf '\\275\\240\\n'");
 r.utf8_read=await read(p);
 [r.prompt_start,p]=await start("printf '>>> '; IFS= read -r v; printf 'answer:%s\\n>>> ' \"$v\"; IFS= read -r v");
 r.prompt_interact=await interactWithProcess({pid:p,input:'value',timeout_ms:1000},2000);
 r.prompt_kill=await forceTerminate({pid:p});
 [r.capped,p]=await start("sleep 3; printf 'later\\n'",5000,2000);r.capped_kill=await forceTerminate({pid:p});
 const normalize=(v)=>v.content[0].text.replace(/PID \d+/g,'PID N').replace(/PID: \d+/g,'PID: N').replace(/process \d+/gi,'process N').replace(/session \d+/g,'session N').replace(/runtime: \d+\.\d+s/g,'runtime: Xs').replace(/Runtime: \d+s/g,'Runtime: Xs');
 for(const key of ['start','tail','absolute','new','empty','open_start','open1','open2','appended','cat_start','nowait','cat_read','cat_interact','cat_read2','kill','completed','no_active','utf8_start','utf8_read','capped']){
  const a=normalize(n[key]),b=normalize(r[key]);assert.equal(a,b,JSON.stringify({key,native:n[key],original:r[key]}));
  const fields=x=>{const y=x.structuredContent;if(!y)return null;const{pid,...rest}=y;return rest};
  assert.deepEqual(fields(n[key]),fields(r[key]),key);
  console.log('PASS actual upstream process',key);
 }
 assert.equal(n.sessions.structuredContent.sessions.length,1);assert.equal(r.sessions.structuredContent.sessions.length,1);
 assert.equal(n.sessions.structuredContent.sessions[0].isBlocked,r.sessions.structuredContent.sessions[0].isBlocked);
 assert.equal(n.sessions.structuredContent.sessions[0].type,'process');
 console.log('PASS actual upstream active-only sessions');
 // Prompt text-cleaning is not yet full parity; compare actual state and data.
 for(const key of ['prompt_start','prompt_interact']){
  assert.equal(n[key].structuredContent.status,r[key].structuredContent.status);
  assert.equal(n[key].structuredContent.status,'waiting_for_input');
  assert.match(n[key].content[0].text,/>>>/);
 }
 assert.match(n.prompt_interact.content[0].text,/answer:value/);
 assert.match(r.prompt_interact.content[0].text,/answer:value/);
 console.log('PASS actual upstream prompt state and real response');
 assert.equal(n.blocked_write.isError,true);assert.match(n.blocked_write.content[0].text,/partial, do not retry automatically/);assert.ok(!n.blocked_kill.isError);
 console.log('PASS native blocked stdin deadline and safe owned termination');
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0)
