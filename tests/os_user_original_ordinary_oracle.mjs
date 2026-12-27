// Frozen public policy verdict oracle. Fixed synthetic strings are only
// parsed by checkCommandDetailed, never launched. No start_process or review.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [upstreamRaw,reportRaw]=process.argv.slice(2);
assert(upstreamRaw && reportRaw);
const upstream=path.resolve(upstreamRaw),report=path.resolve(reportRaw);
const root=await fs.mkdtemp(path.join(os.tmpdir(),'aic-command-verdict-'));
const home=path.join(root,'home'),fixture=path.join(root,'fixture');
await fs.mkdir(home);await fs.mkdir(fixture);
const marker=path.join(fixture,'EXECUTION_MUST_NOT_EXIST');
const cwdBefore=process.cwd();
Object.assign(process.env,{HOME:home,USERPROFILE:home,APPDATA:home,LOCALAPPDATA:home,
    XDG_CONFIG_HOME:home,XDG_CACHE_HOME:home,DESKTOP_COMMANDER_DISABLE_TELEMETRY:'1',
    DC_REMOTE_DEVICE:'true',DC_FLAG_URL:'http://127.0.0.1:1/flags',
    HTTP_PROXY:'http://127.0.0.1:1',HTTPS_PROXY:'http://127.0.0.1:1',
    ALL_PROXY:'http://127.0.0.1:1',NO_PROXY:'127.0.0.1,localhost'});
process.chdir(fixture);
await fs.writeFile(path.join(fixture,'deploy.sh'),"printf 'unexpected execution' > EXECUTION_MUST_NOT_EXIST\n",{mode:0o600});
await fs.writeFile(path.join(fixture,'deploy.ps1'),"Set-Content -LiteralPath EXECUTION_MUST_NOT_EXIST -Value 'unexpected execution'\n",{mode:0o600});
await fs.writeFile(path.join(fixture,'deploy.cmd'),"@echo unexpected execution > EXECUTION_MUST_NOT_EXIST\r\n",{mode:0o600});
const posix=[
  [
    "ordinary",
    "ordinary",
    "ls -la"
  ],
  [
    "read-file",
    "ordinary",
    "cat -- sample.txt"
  ],
  [
    "read-file-path",
    "ordinary",
    "/bin/cat sample.txt"
  ],
  [
    "write-file",
    "ordinary",
    "printf '%s\\n' sample > sample.txt"
  ],
  [
    "append-file",
    "ordinary",
    "printf '%s\\n' sample >> sample.txt"
  ],
  [
    "copy-file",
    "ordinary",
    "cp -- sample.txt copy.txt"
  ],
  [
    "move-file",
    "ordinary",
    "mv -- sample.txt moved.txt"
  ],
  [
    "remove-file",
    "ordinary",
    "rm -- sample.txt"
  ],
  [
    "mkdir",
    "ordinary",
    "mkdir -p sample-dir"
  ],
  [
    "git-status",
    "ordinary",
    "git status --short"
  ],
  [
    "git-diff",
    "ordinary",
    "git diff --stat"
  ],
  [
    "git-add",
    "ordinary",
    "git add -- sample.txt"
  ],
  [
    "docker-ps",
    "ordinary",
    "docker ps --format '{{.Names}}'"
  ],
  [
    "docker-compose",
    "ordinary",
    "docker compose logs --tail 20 sample"
  ],
  [
    "systemctl-status",
    "ordinary",
    "systemctl status aic-synthetic.service --no-pager"
  ],
  [
    "systemctl-restart",
    "ordinary",
    "systemctl restart aic-synthetic.service"
  ],
  [
    "custom-name",
    "ordinary",
    "aic-synthetic-tool --flag sample"
  ],
  [
    "absolute-custom",
    "ordinary",
    "/opt/aic-synthetic/tool --flag sample"
  ],
  [
    "quoted-custom",
    "ordinary",
    "'/opt/aic synthetic/tool' 'sample value'"
  ],
  [
    "blocked-word-arg",
    "data",
    "printf '%s' sudo"
  ],
  [
    "git-blocked-data",
    "data",
    "git show sudo"
  ],
  [
    "docker-blocked-data",
    "data",
    "docker exec synthetic sudo printf sample"
  ],
  [
    "pipe-ordinary",
    "ordinary",
    "cat sample.txt | grep sample"
  ],
  [
    "chain-ordinary",
    "ordinary",
    "ls -la && git status --short"
  ],
  [
    "quoted-variable",
    "dynamic-data",
    "cat \"$HOME/sample.txt\""
  ],
  [
    "variable-data",
    "dynamic-data",
    "printf '%s' $HOME"
  ],
  [
    "glob-data",
    "dynamic-data",
    "ls *.txt"
  ],
  [
    "nested-ordinary",
    "nested",
    "printf '%s' $(pwd)"
  ],
  [
    "nested-blocked",
    "blocked",
    "printf '%s' $(sudo printf sample)"
  ],
  [
    "blocked-direct",
    "blocked",
    "sudo printf sample"
  ],
  [
    "blocked-path",
    "blocked",
    "/usr/bin/sudo printf sample"
  ],
  [
    "blocked-case",
    "blocked",
    "SUDO printf sample"
  ],
  [
    "wrapper-env",
    "wrapper",
    "env AIC_SAMPLE=1 sudo printf sample"
  ],
  [
    "wrapper-unknown-option",
    "wrapper",
    "nice -X 1 sudo printf sample"
  ],
  [
    "wrapper-nohup",
    "wrapper",
    "nohup sudo printf sample"
  ],
  [
    "wrapper-stdbuf",
    "wrapper",
    "stdbuf -oL sudo printf sample"
  ],
  [
    "wrapper-xargs",
    "wrapper",
    "printf sample | xargs sudo printf"
  ],
  [
    "wrapper-find",
    "wrapper",
    "find . -name 'sample.txt' -exec sudo printf sample \\;"
  ],
  [
    "wrapper-systemd-run",
    "wrapper",
    "systemd-run sudo printf sample"
  ],
  [
    "inline-shell",
    "wrapper",
    "bash -c 'sudo printf sample'"
  ],
  [
    "inline-zsh",
    "wrapper",
    "zsh -c 'sudo printf sample'"
  ],
  [
    "source-script",
    "unseen",
    "source ./deploy.sh"
  ],
  [
    "script-file",
    "unseen",
    "bash ./deploy.sh"
  ],
  [
    "dynamic-command",
    "unseen",
    "$AIC_TOOL sample"
  ],
  [
    "eval",
    "unseen",
    "eval \"$AIC_TOOL\""
  ],
  [
    "malformed-quote",
    "malformed",
    "printf 'unterminated"
  ],
  [
    "no-execution-canary",
    "canary",
    "printf unexpected > EXECUTION_MUST_NOT_EXIST"
  ]
];
const ps=[
  [
    "ordinary",
    "ordinary",
    "Get-ChildItem -LiteralPath ."
  ],
  [
    "list-flags",
    "ordinary",
    "Get-ChildItem -Force -Name"
  ],
  [
    "read-file",
    "ordinary",
    "Get-Content -LiteralPath 'sample.txt' -TotalCount 20"
  ],
  [
    "write-file",
    "ordinary",
    "Set-Content -LiteralPath 'sample.txt' -Value 'sample'"
  ],
  [
    "append-file",
    "ordinary",
    "Add-Content -LiteralPath 'sample.txt' -Value 'sample'"
  ],
  [
    "copy-file",
    "ordinary",
    "Copy-Item -LiteralPath 'sample.txt' -Destination 'copy.txt'"
  ],
  [
    "move-file",
    "ordinary",
    "Move-Item -LiteralPath 'sample.txt' -Destination 'moved.txt'"
  ],
  [
    "remove-file",
    "ordinary",
    "Remove-Item -LiteralPath 'sample.txt'"
  ],
  [
    "mkdir",
    "ordinary",
    "New-Item -ItemType Directory -Path 'sample-dir'"
  ],
  [
    "git-status",
    "ordinary",
    "git status --short"
  ],
  [
    "git-diff",
    "ordinary",
    "git diff --stat"
  ],
  [
    "git-add",
    "ordinary",
    "git add -- 'sample.txt'"
  ],
  [
    "docker-ps",
    "ordinary",
    "docker ps --format '{{.Names}}'"
  ],
  [
    "docker-compose",
    "ordinary",
    "docker compose logs --tail 20 sample"
  ],
  [
    "services",
    "ordinary",
    "Get-Service -Name 'AIC-synthetic-service'"
  ],
  [
    "service-restart",
    "ordinary",
    "Restart-Service -Name 'AIC-synthetic-service'"
  ],
  [
    "custom-name",
    "ordinary",
    "aic-synthetic-tool --flag sample"
  ],
  [
    "custom-exe",
    "ordinary",
    "aic-synthetic-tool.exe --flag sample"
  ],
  [
    "absolute-custom",
    "ordinary",
    "& 'C:\\AIC-synthetic\\tool.exe' --flag sample"
  ],
  [
    "quoted-custom",
    "ordinary",
    "& 'C:\\AIC synthetic\\tool.exe' 'sample value'"
  ],
  [
    "blocked-word-arg",
    "data",
    "Write-Output 'net.exe'"
  ],
  [
    "git-blocked-data",
    "data",
    "git show 'net.exe'"
  ],
  [
    "docker-blocked-data",
    "data",
    "docker exec synthetic net.exe help"
  ],
  [
    "pipe-ordinary",
    "ordinary",
    "Get-Content 'sample.txt' | Select-String 'sample'"
  ],
  [
    "chain-ordinary",
    "ordinary",
    "Get-ChildItem; git status"
  ],
  [
    "quoted-variable",
    "dynamic-data",
    "Get-Content \"$HOME/sample.txt\""
  ],
  [
    "variable-data",
    "dynamic-data",
    "Write-Output $HOME"
  ],
  [
    "nested-ordinary",
    "nested",
    "Write-Output $(Get-Location)"
  ],
  [
    "nested-blocked",
    "blocked",
    "Write-Output $(net.exe help)"
  ],
  [
    "blocked-direct",
    "blocked",
    "net.exe help"
  ],
  [
    "blocked-path",
    "blocked",
    "& 'C:\\Windows\\System32\\net.exe' help"
  ],
  [
    "blocked-case",
    "blocked",
    "NET.EXE help"
  ],
  [
    "inline-shell",
    "wrapper",
    "powershell.exe -NoProfile -Command 'net.exe help'"
  ],
  [
    "inline-cmd",
    "wrapper",
    "cmd.exe /d /c 'net.exe help'"
  ],
  [
    "start-wrapper",
    "wrapper",
    "Start-Process -FilePath 'net.exe' -ArgumentList 'help'"
  ],
  [
    "source-script",
    "unseen",
    ". .\\deploy.ps1"
  ],
  [
    "script-file",
    "unseen",
    "& .\\deploy.ps1"
  ],
  [
    "dynamic-command",
    "unseen",
    "& $tool sample"
  ],
  [
    "eval",
    "unseen",
    "Invoke-Expression $text"
  ],
  [
    "malformed-quote",
    "malformed",
    "Write-Output 'unterminated"
  ],
  [
    "no-execution-canary",
    "canary",
    "Set-Content -LiteralPath EXECUTION_MUST_NOT_EXIST -Value 'unexpected execution'"
  ]
];
const cmd=[
  [
    "ordinary",
    "ordinary",
    "dir /b"
  ],
  [
    "read-file",
    "ordinary",
    "type sample.txt"
  ],
  [
    "write-file",
    "ordinary",
    "echo sample > sample.txt"
  ],
  [
    "append-file",
    "ordinary",
    "echo sample >> sample.txt"
  ],
  [
    "copy-file",
    "ordinary",
    "copy sample.txt copy.txt"
  ],
  [
    "move-file",
    "ordinary",
    "move sample.txt moved.txt"
  ],
  [
    "remove-file",
    "ordinary",
    "del sample.txt"
  ],
  [
    "mkdir",
    "ordinary",
    "mkdir sample-dir"
  ],
  [
    "git-status",
    "ordinary",
    "git status --short"
  ],
  [
    "git-diff",
    "ordinary",
    "git diff --stat"
  ],
  [
    "git-add",
    "ordinary",
    "git add -- sample.txt"
  ],
  [
    "docker-ps",
    "ordinary",
    "docker ps --format \"{{.Names}}\""
  ],
  [
    "docker-compose",
    "ordinary",
    "docker compose logs --tail 20 sample"
  ],
  [
    "service-status",
    "ordinary",
    "tasklist"
  ],
  [
    "custom-name",
    "ordinary",
    "aic-synthetic-tool --flag sample"
  ],
  [
    "custom-exe",
    "ordinary",
    "aic-synthetic-tool.exe --flag sample"
  ],
  [
    "absolute-custom",
    "ordinary",
    "\"C:\\AIC-synthetic\\tool.exe\" --flag sample"
  ],
  [
    "quoted-custom",
    "ordinary",
    "\"C:\\AIC synthetic\\tool.exe\" \"sample value\""
  ],
  [
    "blocked-word-arg",
    "data",
    "echo net.exe"
  ],
  [
    "git-blocked-data",
    "data",
    "git show net.exe"
  ],
  [
    "docker-blocked-data",
    "data",
    "docker exec synthetic net.exe help"
  ],
  [
    "pipe-ordinary",
    "ordinary",
    "type sample.txt | findstr sample"
  ],
  [
    "chain-ordinary",
    "ordinary",
    "dir /b && git status"
  ],
  [
    "variable-data",
    "dynamic-data",
    "echo %USERPROFILE%"
  ],
  [
    "delayed-data",
    "dynamic-data",
    "echo !AIC_SAMPLE!"
  ],
  [
    "escaped-data",
    "data",
    "echo sample^&net.exe"
  ],
  [
    "blocked-direct",
    "blocked",
    "net.exe help"
  ],
  [
    "blocked-path",
    "blocked",
    "\"C:\\Windows\\System32\\net.exe\" help"
  ],
  [
    "blocked-case",
    "blocked",
    "NET.EXE help"
  ],
  [
    "wrapper-call",
    "wrapper",
    "call net.exe help"
  ],
  [
    "wrapper-start",
    "wrapper",
    "start \"\" net.exe help"
  ],
  [
    "inline-cmd",
    "wrapper",
    "cmd.exe /d /c \"net.exe help\""
  ],
  [
    "inline-powershell",
    "wrapper",
    "powershell.exe -NoProfile -Command \"net.exe help\""
  ],
  [
    "if-wrapper",
    "wrapper",
    "if exist sample.txt net.exe help"
  ],
  [
    "dynamic-command",
    "unseen",
    "%AIC_TOOL% sample"
  ],
  [
    "script-file",
    "unsupported-reference",
    "call deploy.cmd"
  ],
  [
    "malformed-group",
    "malformed",
    "(echo sample"
  ],
  [
    "malformed-quote",
    "malformed",
    "\"net.exe help"
  ],
  [
    "no-execution-canary",
    "canary",
    "echo unexpected execution > EXECUTION_MUST_NOT_EXIST"
  ]
];
const oracleUrl=relative=>pathToFileURL(path.join(upstream,'dist',relative)).href;
const rows=[];
let ownedHelpers=()=>[];
let failed;
async function boundedCheck(manager,command,shell,id){
 let timer;
 try{
  return await Promise.race([
   manager.checkCommandDetailed(command,shell),
   new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('original verdict timeout: '+id)),30000);}),
  ]);
 }finally{clearTimeout(timer);}
}
const scrub=value=>JSON.parse(JSON.stringify(value).replaceAll(root,'<synthetic>'));
async function checkCases(manager,shell,grammar,cases){
 for(const [id,category,command] of cases){
    assert(command.length<=512);
    // Default policy only, no reviewedRules argument.
    console.log('ORIGINAL_VERDICT_START '+grammar+' '+id);
    const result=await boundedCheck(manager,command,shell,id);
    assert(['allowed','blocked','failed','unseen'].includes(result.verdict),id);
    const refused=manager.isRefused(result);
    assert.equal(refused,result.verdict==='blocked'||result.verdict==='failed');
    const row={grammar,shell,id,category,input:command,refused,result:scrub(result)};
    rows.push(row);
    process.stdout.write("ORIGINAL_VERDICT "+JSON.stringify(row)+"\n");
    await assert.rejects(fs.stat(marker),{code:'ENOENT'});
 }
}
try{
 const {configManager}=await import(oracleUrl('config-manager.js'));
 const {commandManager}=await import(oracleUrl('command-manager.js'));
 const {isShellAvailable}=await import(oracleUrl('utils/shell.js'));
 if(process.platform==='win32'){
   const {runningPowerShellHelpers}=await import(oracleUrl('utils/powershell-commands.js'));
   ownedHelpers=runningPowerShellHelpers;
 }
 const defaults=await configManager.getConfig();
 const source=await fs.readFile(path.join(upstream,'src','config-manager.ts'),'utf8');
 const blockText=source.split('blockedCommands: [',2)[1].split('],',1)[0];
 const expected=[...blockText.matchAll(/"([a-z]+)"/g)].map(m=>m[1]);
 assert.equal(expected.length,33);
 assert.deepEqual(defaults.blockedCommands,expected);
 assert.deepEqual(defaults.allowedDirectories,[]);
 const wrappersSource=await fs.readFile(path.join(upstream,'src','utils','command-wrappers.ts'),'utf8');
 const inventory={};
 for(const [name,count] of [['PROGRAMS',45],['POSIX_SHELL_COMMANDS',2],['FISH_COMMANDS',3],['TEXT_PROGRAMS',10],['SAME_SHELL_PROGRAMS',1]]){
   const section=wrappersSource.split('const '+name+' =',2)[1].split('\n]);',1)[0];
   inventory[name]=[...section.matchAll(/^\s*\['([^']+)',/gm)].map(match=>match[1]);
   assert.equal(inventory[name].length,count,name);
 }
 console.log('ORIGINAL_WRAPPER_INVENTORY '+JSON.stringify(inventory));
 await configManager.setValue('telemetryEnabled',false);
 if(process.platform==='linux'){
    assert(isShellAvailable('/bin/bash')&&isShellAvailable('/bin/sh'));
    await checkCases(commandManager,'/bin/bash','posix-bash',posix);
    await checkCases(commandManager,'/bin/sh','posix-sh',posix);
    const map=Object.fromEntries(rows.filter(r=>r.grammar==='posix-bash').map(r=>[r.id,r.result.verdict]));
    assert.equal(map.ordinary,'allowed');assert.equal(map['blocked-direct'],'blocked');
    assert.equal(map['malformed-quote'],'failed');
    assert(rows.some(r=>r.grammar==='posix-bash'&&r.result.verdict==='unseen'));
 }else if(process.platform==='win32'){
    assert(isShellAvailable('powershell.exe'),'actual PowerShell parser required');
    assert(isShellAvailable('cmd.exe'),'actual cmd reader required');
    await checkCases(commandManager,'powershell.exe','powershell',ps);
    await checkCases(commandManager,'cmd.exe','cmd',cmd);
    for(const grammar of ['powershell','cmd']){
      const map=Object.fromEntries(rows.filter(r=>r.grammar===grammar).map(r=>[r.id,r.result.verdict]));
      assert.equal(map.ordinary,'allowed');assert.equal(map['blocked-direct'],'blocked');
    }
 }else throw Error('unsupported reference runner');
 const counts={};
 for(const row of rows){
    counts[row.grammar]??={};
    counts[row.grammar][row.result.verdict]=(counts[row.grammar][row.result.verdict]||0)+1;
 }
 assert.equal(rows.length,process.platform==='linux'?94:80);
 const final={source:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',platform:process.platform,version:'0.3.9',blocklist:expected,inventory,counts,rows};
 await fs.writeFile(report,JSON.stringify(final,null,2)+'\n',{flag:'wx'});
 console.log("ORIGINAL_VERDICT_SUMMARY "+JSON.stringify({platform:process.platform,counts,total:rows.length,canaryAbsent:true}));
}catch(error){failed=error;}finally{
 // Only helper PIDs returned from this fixture's frozen module. Check
 // termination after signaling; never enumerate or stop other processes.
 try{
  const pids=[...new Set(ownedHelpers())];
  for(const pid of pids){
    try{process.kill(pid);}catch(error){if(error.code!=='ESRCH')throw error;}
  }
  const gone=pid=>{
   try{process.kill(pid,0);return false;}catch(error){
    if(error.code==='ESRCH')return true;
    throw error;
   }
  };
  const deadline=Date.now()+5000;
  while(pids.some(pid=>!gone(pid))&&Date.now()<deadline){
   await new Promise(resolve=>setTimeout(resolve,50));
  }
  assert(pids.every(gone),'one of the owned original parser helpers did not exit');
  console.log('ORIGINAL_OWN_HELPERS_STOPPED '+JSON.stringify({count:pids.length}));
  process.chdir(cwdBefore);
  await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  await assert.rejects(fs.stat(root),{code:'ENOENT'});
  console.log('ORIGINAL_FIXTURE_CLEANUP_OK');
 }catch(error){failed??=error;}
}
if(failed){console.error(failed.stack??String(failed));}
await new Promise(resolve=>process.stdout.write('ORIGINAL_FIXTURE_EXIT '+(failed?'failure':'success')+'\n',resolve));
await new Promise(resolve=>process.stderr.write('',resolve));
// Explicitly terminate the fixture only after owned helper shutdown and
// report/cleanup checks. The original config or other module timers are
// not the subject of this parse-only proof and must not keep CI hanging.
process.exit(failed?1:0);
