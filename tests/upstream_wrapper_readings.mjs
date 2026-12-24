// Data-only extraction of the pinned upstream's *actual* private option maps.
// The upstream module is copied beside the built original to preserve relative
// imports; only a test export is appended. No terminal process is run.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const output=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-wrapper-ref-'));
process.env.HOME=tmp;
process.env.USERPROFILE=tmp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
const original=path.join(upstream,'dist/utils/command-wrappers.js');
const copy=path.join(upstream,'dist/utils/command-wrappers.aic-reference.mjs');
const names=['PROGRAMS','POSIX_SHELL_COMMANDS','FISH_COMMANDS','BASH_OPTIONS','FISH_OPTIONS','TEXT_PROGRAMS','SAME_SHELL_PROGRAMS','CMD_START_VALUE_SWITCHES'];
let created=false;
try {
  const source=await fs.readFile(original,'utf8');
  await fs.writeFile(copy,source+'\nexport const AIC_REFERENCE_TABLES = {'+names.join(',')+'};\n',{flag:'wx'});
  created=true;
  const wrapped=await import(pathToFileURL(copy).href);
  const tables=wrapped.AIC_REFERENCE_TABLES;
  assert.ok(tables.PROGRAMS instanceof Map && tables.TEXT_PROGRAMS instanceof Map);
  // Preserve sharing of option table objects, required for original tmux
  // subcommand alias resolution; JSON object equality is not identity.
  let next=0;
  const seen=new WeakMap();
  function encode(v){
    if(v===null || typeof v==='string'||typeof v==='number'||typeof v==='boolean') return v;
    assert.equal(typeof v,'object');
    if(seen.has(v)) return {$ref:seen.get(v)};
    const id=++next; seen.set(v,id);
    if(v instanceof Map) return {$id:id,$map:[...v].map(([k,val])=>[encode(k),encode(val)])};
    if(v instanceof Set) return {$id:id,$set:[...v].map(encode)};
    if(Array.isArray(v)) return {$id:id,$array:v.map(encode)};
    return {$id:id,$object:Object.fromEntries(Object.entries(v).map(([k,val])=>[k,encode(val)]))};
  }
  const cases=[
    ['plain',['printf','ok']],
    ['env-chain',['env','X=y','nohup','timeout','1','nice','-n','1','dd']],
    ['env-short-argument',['env','-u','dd','printf','ok']],
    ['env-long-equals',['env','--unset=dd','printf','ok']],
    ['env-split',['env','-S','timeout 1 dd']],
    ['env-split-escaped',['env','-S',String.raw`echo one\_two`]],
    ['env-unknown-option',['env','--unlisted','dd','printf','ok']],
    ['env-runtime-option',['env',null,'dd','printf','ok']],
    ['sudo-abbreviated',['sudo','--us','synthetic','dd']],
    ['sudo-grouped',['sudo','-nu','synthetic','dd']],
    ['timeout-attached',['timeout','-sTERM','5','dd']],
    ['timeout-unknown',['timeout','--synthetic','5','dd']],
    ['nice-attached',['nice','-n2','dd']],
    ['nice-traditional',['nice','-2','dd']],
    ['command-query',['command','-v','dd']],
    ['command-p',['command','-p','dd']],
    ['exec-alias',['exec','-a','dd','printf','ok']],
    ['busybox-list',['busybox','--list','dd']],
    ['busybox-applet',['busybox','dd']],
    ['find-exec',['find','.','-exec','dd','{}',';']],
    ['find-data',['find','.','-name','dd']],
    ['find-value-before-exec',['find','.','-name','synthetic','-exec','dd','{}','+']],
    ['xargs-group',['xargs','-0n1','dd']],
    ['xargs-long',['xargs','--max-args=1','dd']],
    ['tmux-new-alias',['tmux','new','-d','dd']],
    ['tmux-prefix-ambiguous',['tmux','n','dd']],
    ['tmux-prefix-unambiguous',['tmux','new-s','dd']],
    ['psexec-remote',['psexec','\\\\synthetic-server','dd']],
    ['runuser-u',['runuser','-u','synthetic','dd']],
    ['chroot-root',['chroot','/tmp/synthetic','dd']],
    ['start-stop-daemon-exec',['start-stop-daemon','--start','--exec','dd']],
    ['start-stop-daemon-stop',['start-stop-daemon','--stop','--exec','dd']],
    ['wsl-native',['wsl','-e','dd']],
    ['parallel-no-text',['parallel',':::','dd','printf ok']],
    ['doas',['doas','-u','synthetic','dd']],
    ['pkexec',['pkexec','--user','synthetic','dd']],
    ['setsid',['setsid','-w','dd']],
    ['stdbuf',['stdbuf','-oL','dd']],
    ['strace',['strace','-e','trace=none','dd']],
    ['fish-and',['and','dd'],'fish'],
  ];
  const results=cases.map(([id,words,shell='/bin/sh'])=>{
    const written=words.map((word,i)=>word??('$DYNAMIC_'+i));
    const found={name:words[0],words,written,wordTexts:written,start:0,nameAtRunTime:false};
    return {id,shell,found,started:wrapped.withStartedPrograms([found],shell)};
  });
  const shellModes=[
    ['bash-c',['bash','-lc','echo ok']],
    ['bash-c-e',['bash','-c','-e','echo ok']],
    ['bash-s',['bash','-s','--','dd']],
    ['bash-option-value',['bash','-euo','pipefail','synthetic.sh']],
    ['bash-unknown',['bash','--synthetic','dd']],
    ['bash-dynamic',['bash',null,'dd']],
    ['fish-c',['fish','-C','echo init','-c','echo ok']],
  ].map(([id,words])=>({id,words,readings:wrapped.shellOptionReadings(words[0],words)}));
  const result={upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',platform:process.platform,
    tables:encode(tables),programCount:tables.PROGRAMS.size,textProgramCount:tables.TEXT_PROGRAMS.size,results,shellModes};
  await fs.writeFile(output,JSON.stringify(result,null,2)+'\n');
  console.log('Frozen wrapper tables: '+result.programCount+' programs, '+result.textProgramCount+' text programs; '+results.length+' wrapper readings, '+shellModes.length+' shell reading modes');
} finally {
  if(created) await fs.unlink(copy).catch(()=>{});
  await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(0);
