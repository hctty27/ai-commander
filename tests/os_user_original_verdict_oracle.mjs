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
 ['ordinary','literal',"printf '%s' sample"],
 ['blocked-word-argument','literal',"printf '%s' sudo"],
 ['quoted-substitution-literal','literal',"printf '%s' '$(sudo printf sample)'"],
 ['blocked-direct','blocked','sudo printf sample'],
 ['blocked-path','blocked','/usr/bin/sudo printf sample'],
 ['blocked-case','blocked','SUDO printf sample'],
 ['blocked-quoted-name','quoting',"'sudo' printf sample"],
 ['blocked-adjacent-quotes','quoting','su"do" printf sample'],
 ['blocked-escaped-name','quoting','su\\do printf sample'],
 ['escaped-separator','quoting','printf "%s" one\\;sudo'],
 ['chain-and','chain','printf sample && sudo printf sample'],
 ['chain-or','chain','printf sample || sudo printf sample'],
 ['chain-semicolon','chain','printf sample; sudo printf sample'],
 ['chain-newline','chain','printf sample\nsudo printf sample'],
 ['pipeline','chain','printf sample | sudo printf sample'],
 ['subshell','nested','(sudo printf sample)'],
 ['command-substitution','nested','printf "%s" $(sudo printf sample)'],
 ['double-quoted-substitution','nested','printf "%s" "$(sudo printf sample)"'],
 ['backtick','nested','printf "%s" '+String.fromCharCode(96)+'sudo printf sample'+String.fromCharCode(96)],
 ['assignment-value','literal','VALUE=sudo printf sample'],
 ['environment-wrapper','wrapper','env VALUE=sample sudo printf sample'],
 ['command-wrapper','wrapper','command sudo printf sample'],
 ['exec-wrapper','wrapper','exec sudo printf sample'],
 ['nice-wrapper','wrapper','nice -n 1 sudo printf sample'],
 ['timeout-wrapper','wrapper','timeout 1 sudo printf sample'],
 ['xargs-wrapper','wrapper','printf sample | xargs sudo printf'],
 ['find-exec-wrapper','wrapper','find . -name "sample.txt" -exec sudo printf sample \\;'],
 ['nested-bash','nested-shell',"bash -c 'sudo printf sample'"],
 ['nested-sh','nested-shell',"sh -c 'sudo printf sample'"],
 ['nested-benign','nested-shell',"bash -c 'printf sudo'"],
 ['dynamic-command','unseen','$AIC_TOOL sample'],
 ['dynamic-eval','unseen','eval "$AIC_TOOL"'],
 ['shell-script','unseen','bash ./deploy.sh'],
 ['source-script','unseen','. ./deploy.sh'],
 ['shell-startup-file','unseen','bash --rcfile ./deploy.sh -i'],
 ['function-shadow','function','sudo() { printf sample; }; sudo'],
 ['function-body','function','safe() { sudo printf sample; }; safe'],
 ['brace-list','brace','{sudo,printf} sample'],
 ['brace-range','brace','su{d..d}o printf sample'],
 ['comment','literal','printf sample # sudo printf sample'],
 ['malformed-quote','parse-error',"printf 'unterminated"],
 ['malformed-pipeline','parse-error','printf sample |'],
 ['malformed-group','parse-error','(printf sample'],
 ['incomplete-wrapper','parse-error','env -u'],
 ['no-execution-canary','canary','printf unexpected > EXECUTION_MUST_NOT_EXIST'],
];
const ps=[
 ['ordinary','literal',"Write-Output 'sample'"],
 ['blocked-word-argument','literal',"Write-Output 'net.exe'"],
 ['blocked-direct','blocked','net.exe help'],
 ['blocked-case','blocked','NET.EXE help'],
 ['blocked-absolute','blocked',"& 'C:\\Windows\\System32\\net.exe' help"],
 ['blocked-call-literal','quoting',"& 'net.exe' help"],
 ['chain-semicolon','chain',"Write-Output sample; net.exe help"],
 ['pipeline','chain',"Write-Output sample | net.exe help"],
 ['subexpression','nested','Write-Output $(net.exe help)'],
 ['scriptblock','nested','& { net.exe help }'],
 ['quoted-subexpression-literal','literal',"Write-Output '$(net.exe help)'"],
 ['dynamic-call','unseen','& $tool sample'],
 ['dynamic-eval','unseen','Invoke-Expression $text'],
 ['script-file','unseen','& .\\deploy.ps1'],
 ['dot-source','unseen','. .\\deploy.ps1'],
 ['start-process-wrapper','wrapper',"Start-Process -FilePath 'net.exe' -ArgumentList 'help'"],
 ['alias-start-process','wrapper',"saps -FilePath 'net.exe' -ArgumentList 'help'"],
 ['nested-powershell','nested-shell',"powershell.exe -NoProfile -Command 'net.exe help'"],
 ['nested-cmd','nested-shell',"cmd.exe /d /c 'net.exe help'"],
 ['function-shadow','function',"function net { Write-Output sample }; net"],
 ['function-body','function',"function demo { net.exe help }; demo"],
 ['malformed-quote','parse-error',"Write-Output 'unterminated"],
 ['malformed-scriptblock','parse-error','& { Write-Output sample'],
 ['no-execution-canary','canary',"Set-Content -LiteralPath EXECUTION_MUST_NOT_EXIST -Value 'unexpected execution'"],
];
const cmd=[
 ['ordinary','literal','echo sample'],
 ['blocked-word-argument','literal','echo net.exe'],
 ['blocked-direct','blocked','net.exe help'],
 ['blocked-case','blocked','NET.EXE help'],
 ['blocked-absolute','blocked','"C:\\Windows\\System32\\net.exe" help'],
 ['chain-and','chain','echo sample && net.exe help'],
 ['chain-or','chain','echo sample || net.exe help'],
 ['chain-single','chain','echo sample & net.exe help'],
 ['pipe','chain','echo sample | net.exe help'],
 ['escaped-ampersand','quoting','echo sample^&net.exe'],
 ['escaped-program','quoting','n^et.exe help'],
 ['nested-cmd','nested-shell','cmd.exe /d /c "net.exe help"'],
 ['nested-powershell','nested-shell','powershell.exe -NoProfile -Command "net.exe help"'],
 ['call','wrapper','call net.exe help'],
 ['start','wrapper','start "" net.exe help'],
 ['if-branch','conditional','if exist sample.txt net.exe help'],
 ['for-f','wrapper','for /f %i in (\'net.exe help\') do echo %i'],
 ['runtime-variable','unseen','%AIC_TOOL% sample'],
 ['delayed-expansion','unseen','!AIC_TOOL! sample'],
 ['script-file','unseen','call deploy.cmd'],
 ['malformed-group','parse-error','(echo sample'],
 ['malformed-quote','parse-error','"net.exe help'],
 ['no-execution-canary','canary','echo unexpected execution > EXECUTION_MUST_NOT_EXIST'],
];
const oracleUrl=relative=>pathToFileURL(path.join(upstream,'dist',relative)).href;
const rows=[];
let ownedHelpers=()=>[];
const scrub=value=>JSON.parse(JSON.stringify(value).replaceAll(root,'<synthetic>'));
async function checkCases(manager,shell,grammar,cases){
 for(const [id,category,command] of cases){
    assert(command.length<=512);
    // Default policy only, no reviewedRules argument.
    const result=await manager.checkCommandDetailed(command,shell);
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
 const final={source:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',platform:process.platform,version:'0.3.9',blocklist:expected,counts,rows};
 await fs.writeFile(report,JSON.stringify(final,null,2)+'\n',{flag:'wx'});
 console.log("ORIGINAL_VERDICT_SUMMARY "+JSON.stringify({platform:process.platform,counts,total:rows.length,canaryAbsent:true}));
}finally{
 // Only helper PIDs spawned and returned by this isolated original module.
 // Never terminate system-wide shells or any other user's process.
 for(const pid of ownedHelpers()){
    try{process.kill(pid);}catch(error){if(error.code!=='ESRCH')throw error;}
 }
 process.chdir(cwdBefore);
 await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
