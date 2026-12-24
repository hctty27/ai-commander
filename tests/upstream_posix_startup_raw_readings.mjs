// Frozen actual POSIX command reading and checkOnce stage reference.
// All inputs are synthetic and inspected only; no candidate is run.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const oraclePath=path.resolve(process.argv[3]);
const out=path.resolve(process.argv[4]);
const previous=JSON.parse(await fs.readFile(oraclePath,'utf8'));
assert.equal(previous.upstream,'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4');
const originalRows=previous.results.filter(r=>!r.platform).map(({decision,expected,...row})=>({...row,priorDecision:decision}));
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-posix-raw-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
try{
  const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
  const {commandManager}=await import(pathToFileURL(path.join(upstream,'dist/command-manager.js')).href);
  const {withStartedPrograms}=await import(pathToFileURL(path.join(upstream,'dist/utils/command-wrappers.js')).href);
  const {sameShellTexts,shellRuns}=await import(pathToFileURL(path.join(upstream,'dist/utils/inline-shells.js')).href);
  await configManager.init();await configManager.setValue('allowedDirectories',[tmp]);
  const defaults=(await configManager.getConfig()).blockedCommands;
  // Test order where an earlier shell text would otherwise hide a later
  // directly found blocked executable; dynamic vanishing and wrappers too.
  const additional=[
    ['startup:interactive',"bash --rcfile synthetic.rc -i"],
    ['startup:noninteractive',"bash --rcfile synthetic.rc"],
    ['startup:login',"bash --rcfile synthetic.rc -il"],
    ['startup:login-long',"bash --rcfile synthetic.rc -i --login"],
    ['startup:disabled',"bash --rcfile synthetic.rc -i --norc"],
    ['startup:empty',"bash --rcfile '' -i"],
    ['startup:command',"bash --init-file synthetic.rc -ic 'printf ok'"],
    ['startup:script',"bash --init-file synthetic.rc -i synthetic.sh"],
    ['startup:plus-i',"bash --rcfile synthetic.rc -i +i"],
    ['startup:late-option',"bash synthetic.sh --rcfile synthetic.rc -i"],
    ['startup:dynamic',"bash --init-file \"$RC\" -i"],
    ['startup:dynamic-roles',"bash --init-file \"$RC\" -i \"$SCRIPT\""],
    ['startup:grouped-values',"bash -oO errexit extglob synthetic.sh"],
    ['startup:value-dynamic-unquoted',"bash -o $OPTION synthetic.sh"],
    ['startup:value-dynamic-quoted',"bash -o \"$OPTION\" synthetic.sh"],
    ['startup:value-dynamic-quoted-array',"bash -o \"$@\" synthetic.sh"],
    ['startup:option-value-only',"bash -o \"$OPTION\""],
    ['startup:sh-quoted-value',"sh -o \"$OPTION\" synthetic.sh"],
    ['startup:known-beside-startup',"bash --init-file synthetic.rc -ic 'printf ok'; dd"],
    ['startup:nested-block',"bash --init-file synthetic.rc -ic 'dd'"],
  ].map(([id,command,shell='/bin/sh'])=>({id,command,shell,blocked:defaults,reviewed:[]}));
  const rows=[...originalRows,...additional];
  const results=[];
  for(const row of rows){
    await configManager.setValue('blockedCommands',row.blocked);
    const options={cmdDelayedExpansion:'unknown'};
    const reviewed=new Set(row.reviewed);
    const decision=await commandManager.checkCommandDetailed(row.command,row.shell,options,reviewed);
    const reading=await commandManager.readCommands(row.command,row.shell,options);
    let direct=[],running=[],stages=[],stageError;
    if(reading.parseError===undefined){
      try{
        direct=commandManager.withoutOwnFunctionCalls(reading,'posix');
        running=withStartedPrograms(direct,row.shell);
        stages=running.map(found=>({
          found,sameShell:sameShellTexts(found,'posix'),nestedShell:shellRuns(found,'posix'),
          unseen:commandManager.findUnseen([found],'posix')
        }));
      }catch(e){stageError=String(e);}
    }
    if(row.priorDecision) assert.deepEqual(decision,row.priorDecision,row.id);
    results.push({...row,decision,reading,direct,running,stages,...(stageError?{stageError}:{})});
  }
  const reference={upstream:previous.upstream,platform:process.platform,priorRows:originalRows.length,
    reference:'actual non-executing POSIX original reader/known program expansion/checkOnce stages',results};
  await fs.writeFile(out,JSON.stringify(reference,null,2)+'\n');
  console.log('Frozen POSIX raw decisions: '+results.length+' rows, '+originalRows.length+' existing decisions unchanged');
}finally{
  process.chdir(upstream);await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(0);
