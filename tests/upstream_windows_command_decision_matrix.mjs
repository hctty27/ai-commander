// Non-executing Windows decision oracle for the exact frozen upstream source.
// Only run in disposable Windows CI; native PowerShell AST helpers read text.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
assert.equal(process.platform,'win32','Windows native reference required');
const upstream=path.resolve(process.argv[2]);
const output=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-windows-command-ref-'));
process.env.HOME=tmp;
process.env.USERPROFILE=tmp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
const rows=[];
const helperCopy=path.join(upstream,'dist/utils/powershell-commands.aic-reference.mjs');
let createdHelperCopy=false;
function add(id,shell,command,options={}){
  rows.push({id,shell,command,reviewed:options.reviewed??[],readerOptions:options.readerOptions??{},blocked:options.blocked});
}
const cmd='cmd.exe';
for(const [id,command] of [
  ['direct','net.exe --synthetic'],
  ['basename','C:\\synthetic\\NeT.EXE --synthetic'],
  ['forward-slash','C:/synthetic/net.exe --synthetic'],
  ['data','echo net.exe --synthetic'],
  ['quoted-data','echo "text & net --synthetic"'],
  ['escaped-separator','echo text ^& net --synthetic'],
  ['chain','echo ok & net --synthetic'],
  ['and','echo ok && net --synthetic'],
  ['or','echo ok || net --synthetic'],
  ['pipe','echo ok | net --synthetic'],
  ['group','(echo ok & net --synthetic)'],
  ['redirection','echo net > synthetic.txt'],
  ['at-prefix','@net --synthetic'],
  ['comma-name','net,user'],
  ['slash-name','sc/query'],
  ['careted-name','n^et --synthetic'],
  ['variable','%COMMAND% --synthetic'],
  ['if','if exist synthetic.txt net --synthetic'],
  ['if-not','if not exist synthetic.txt net --synthetic'],
  ['for','for %x in (1 2) do net --synthetic'],
  ['for-f',"for /f %x in ('net --synthetic') do echo %x"],
  ['for-backq','for /f "usebackq" %x in (`net --synthetic`) do echo %x'],
  ['call','call net --synthetic'],
  ['call-label','call :label'],
  ['nested','cmd /c "net --synthetic"'],
  ['nested-k','cmd /k "net --synthetic"'],
  ['nested-delayed','cmd /v:on /c "!COMMAND! --synthetic"'],
  ['unknown-delay','!COMMAND! --synthetic'],
]) add('cmd:'+id,cmd,command);
add('cmd:delay-on',cmd,'!COMMAND! --synthetic',{readerOptions:{cmdDelayedExpansion:'on'}});
add('cmd:delay-off',cmd,'!COMMAND! --synthetic',{readerOptions:{cmdDelayedExpansion:'off'}});
add('cmd:review-one',cmd,'net.exe --synthetic & sc.exe --synthetic',{reviewed:['net']});
add('cmd:review-both',cmd,'net.exe --synthetic & sc.exe --synthetic',{reviewed:['net','sc']});
add('cmd:configured-alias',cmd,'net.exe --synthetic',{blocked:['NeT.EXE'],reviewed:['net']});
add('cmd:configured-exact',cmd,'net.exe --synthetic',{blocked:['NeT.EXE'],reviewed:['NeT.EXE']});

const psCases=[
  ['direct','net.exe --synthetic'],
  ['quoted-path','& "C:\\synthetic\\NET.EXE" --synthetic'],
  ['alias-query','Get-Command net.exe'],
  ['literal-data',"Write-Output 'net.exe --synthetic'"],
  ['call-operator','& net.exe --synthetic'],
  ['script-block','& { net.exe --synthetic }'],
  ['pipeline','Write-Output ok | net.exe --synthetic'],
  ['subexpression','Write-Output $(net.exe --synthetic)'],
  ['conditional','if ($true) { net.exe --synthetic }'],
  ['script-file','& .\\synthetic.ps1'],
  ['source-file','. .\\synthetic.ps1'],
  ['dynamic','& $COMMAND --synthetic'],
  ['eval-static',"Invoke-Expression 'net.exe --synthetic'"],
  ['eval-dynamic','Invoke-Expression $COMMAND'],
  ['foreach','1 | ForEach-Object { net.exe --synthetic }'],
  ['start-process',"Start-Process -FilePath 'net.exe'"],
  ['start-process-alias',"saps -FilePath 'net.exe'"],
  ['function-shadow','function net { Write-Output safe }; net --synthetic'],
  ['function-body','function helper { net.exe --synthetic }; helper'],
  ['function-path','function net { Write-Output safe }; & "C:\\synthetic\\net.exe"'],
  ['nested-cmd',"cmd /c 'net.exe --synthetic'"],
  ['nested-pwsh',"pwsh -NoProfile -Command 'net.exe --synthetic'"],
  ['nested-file','pwsh -File synthetic.ps1'],
  ['malformed',"Write-Output 'unterminated"],
];
for(const shell of ['powershell.exe','pwsh.exe']){
  for(const [id,command] of psCases) add(shell+':'+id,shell,command);
  add(shell+':review-one',shell,'net.exe --synthetic; sc.exe --synthetic',{reviewed:['net']});
  add(shell+':review-both',shell,'net.exe --synthetic; sc.exe --synthetic',{reviewed:['net','sc']});
}
try{
  const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
  const {commandManager}=await import(pathToFileURL(path.join(upstream,'dist/command-manager.js')).href);
  const {readPowerShellCommands}=await import(pathToFileURL(path.join(upstream,'dist/utils/powershell-commands.js')).href);
  const {readCmdCommands}=await import(pathToFileURL(path.join(upstream,'dist/utils/cmd-commands.js')).href);
  const {getCommandEnvironment}=await import(pathToFileURL(path.join(upstream,'dist/utils/shell.js')).href);
  const helperSource=await fs.readFile(path.join(upstream,'dist/utils/powershell-commands.js'),'utf8');
  await fs.writeFile(helperCopy,helperSource+'\nexport { HELPER_SCRIPT as AIC_HELPER_SCRIPT, helperArgs as AIC_HELPER_ARGS };\n',{flag:'wx'});
  createdHelperCopy=true;
  const helperModule=await import(pathToFileURL(helperCopy).href);
  const nativeHelper={script:helperModule.AIC_HELPER_SCRIPT, args:{
      'powershell.exe':helperModule.AIC_HELPER_ARGS('powershell.exe'),
      'pwsh.exe':helperModule.AIC_HELPER_ARGS('pwsh.exe')
  }};
  await configManager.init();
  const defaults=(await configManager.getConfig()).blockedCommands;
  assert.equal(defaults.length,33);
  await configManager.setValue('allowedDirectories',[tmp]);
  // Prove both native readers actually parsed text and aren't falling into
  // the original "unavailable PowerShell = allow" branch.
  const nativeReaders=[];
  for(const shell of ['powershell.exe','pwsh.exe']){
    const parsed=await readPowerShellCommands('Write-Output synthetic-parser-proof',shell);
    assert.equal(parsed.parseError,undefined);
    assert.ok(parsed.commands.some(c=>c.name.toLowerCase()==='write-output'),JSON.stringify(parsed));
    nativeReaders.push(shell);
  }
  const results=[];
  for(const row of rows){
    const blocked=row.blocked??defaults;
    await configManager.setValue('blockedCommands',blocked);
    const decision=await commandManager.checkCommandDetailed(row.command,row.shell,row.readerOptions,new Set(row.reviewed));
    const reading=row.shell===cmd
      ? await readCmdCommands(row.command,row.readerOptions)
      : await readPowerShellCommands(row.command,row.shell);
    results.push({...row,blocked,decision,reading});
  }
  const proof=results.filter(r=>r.id==='cmd:direct'||r.id.endsWith('.exe:direct'));
  assert.equal(proof.length,3);
  for(const r of proof) assert.equal(r.decision.verdict,'blocked',JSON.stringify(r));
  const reference={upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',platform:process.platform,
    reference:'non-executing original commandManager.checkCommandDetailed and native command readers',nativeReaders,nativeHelper,
    repairedPathext:getCommandEnvironment().PATHEXT,architecture:process.arch,results};
  await fs.writeFile(output,JSON.stringify(reference,null,2)+'\n');
  console.log('Native Windows frozen command matrix: '+results.length+' rows; both PowerShell parsers confirmed active');
}finally{
  if(createdHelperCopy) await fs.unlink(helperCopy).catch(()=>{});
  process.chdir(upstream);
  await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(0);
