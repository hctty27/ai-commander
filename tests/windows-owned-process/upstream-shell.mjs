// Actual frozen shell argument adapter and the original UTF-8 stream behavior.
// This is not a remote MCP or command-policy proof. All scripts are fixed and
// harmless, use only the ephemeral Windows runner, and have bounded output.
import {spawn} from 'node:child_process';
import {StringDecoder} from 'node:string_decoder';
import {pathToFileURL} from 'node:url';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const {getDefaultShell,getShellSpawnArgs}=await import(pathToFileURL(path.join(upstream,'src/utils/shell.ts')).href);
const root=fs.mkdtempSync(path.join(os.tmpdir(),'aic-shell-fixture-'));
const sys=process.env.SystemRoot;
const base=path.join(sys,'System32');
const cmd=path.join(base,'cmd.exe');
const powershell=path.join(base,'WindowsPowerShell','v1.0','powershell.exe');
const env={APPDATA:root,COMSPEC:cmd,HOME:root,LOCALAPPDATA:root,PATH:base,PATHEXT:'.COM;.EXE;.BAT;.CMD',
  PROGRAMDATA:root,SYSTEMDRIVE:path.parse(sys).root.replace(/\\$/,''),SYSTEMROOT:sys,TEMP:root,TMP:root,USERPROFILE:root,WINDIR:sys};
async function run(shell,command,marker,strict){
  const cfg=getShellSpawnArgs(shell,command);
  console.log('FROZEN adapter',path.basename(shell),JSON.stringify({args:cfg.args,useShellOption:cfg.useShellOption,windowsVerbatim:cfg.windowsVerbatim??false}));
  const child=spawn(cfg.executable,cfg.args,{cwd:root,env,shell:cfg.useShellOption,
    windowsHide:true,windowsVerbatimArguments:cfg.windowsVerbatim??false});
  const done=new Promise((resolve,reject)=>{
    let total=0,stdout=[],stderr=[],text='',err='';
    const outDecoder=new StringDecoder('utf8'),errDecoder=new StringDecoder('utf8');
    const timeout=setTimeout(()=>{child.kill();reject(Error('fixed shell fixture deadline'));},8000);
    function read(stream,target,decoder,textFn){
      stream.on('data',b=>{total+=b.length;if(total>65536){child.kill();reject(Error('fixture output cap exceeded'));return;}
        target.push(b);textFn(decoder.write(b));});
    }
    read(child.stdout,stdout,outDecoder,s=>text+=s);
    read(child.stderr,stderr,errDecoder,s=>err+=s);
    child.on('error',e=>{clearTimeout(timeout);reject(e);});
    child.on('close',code=>{
      clearTimeout(timeout);text+=outDecoder.end();err+=errDecoder.end();
      resolve({code,stdout_hex:Buffer.concat(stdout).toString('hex'),stderr_hex:Buffer.concat(stderr).toString('hex'),text,err});
    });
  });
  child.stdin.end();
  const r=await done;
  assert.equal(r.code,0);
  assert(r.text.includes(marker));
  if(strict) assert(r.text.includes('你好'));
  console.log('FROZEN shell output',JSON.stringify(r));
}
try{
  console.log('FROZEN default shell',getDefaultShell());
  await run(cmd,'echo AIC_CMD_你好','AIC_CMD_',false);
  await run(powershell,"[Console]::WriteLine('AIC_PS_DEFAULT_你好')",'AIC_PS_DEFAULT_',false);
  await run(powershell,"$b=[Text.Encoding]::UTF8.GetBytes('AIC_PS_UTF8_你好'+[Environment]::NewLine); [Console]::OpenStandardOutput().Write($b,0,$b.Length)",'AIC_PS_UTF8_',true);
  console.log('PASS frozen shell adapter and original UTF-8 stream-decoder fixtures');
}finally{fs.rmSync(root,{recursive:true,force:true});}
