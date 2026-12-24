// Non-executing decision oracle for frozen Desktop Commander MCP v0.3.9.
// Run only in a disposable environment against the exact built source revision.
// Usage: node tests/upstream_command_decision_matrix.mjs UPSTREAM OUTPUT_JSON
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const output=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-command-ref-'));
process.env.HOME=tmp;
process.env.USERPROFILE=tmp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
const defaults=[
  'mkfs','format','mount','umount','fdisk','dd','parted','diskpart','sudo',
  'su','passwd','adduser','useradd','usermod','groupadd','chsh','visudo',
  'shutdown','reboot','halt','poweroff','init','iptables','firewall',
  'netsh','sfc','bcdedit','reg','net','sc','runas','cipher','takeown'
];
const shell='/bin/sh';
const rows=[];
function add(id,command,expected,options={}){
  rows.push({id,command,shell:options.shell??shell,blocked:options.blocked??defaults,
    reviewed:options.reviewed??[],...(expected?{expected}:{}),...(options.platform?{platform:options.platform}:{})});
}
for(const rule of defaults) add('default:'+rule,rule+' --synthetic-matrix-only','blocked');
// Normalization: only actual programs, never data arguments.
add('normal:printf',"printf '%s' 'sudo mkfs shutdown'",'allowed');
add('normal:multiline',"printf '%s' '\\n'; echo shutdown",'allowed');
add('normal:comment',"echo ok # sudo dd",'allowed');
add('normal:basename','/tmp/synthetic/SUDO -n true','blocked');
add('normal:quoted-name',"'sudo' --synthetic",'blocked');
add('normal:esc-name',"s\\udo --synthetic",'blocked');
add('normal:assignment','X=sudo echo ok','allowed');
add('normal:assignment-only','X=sudo','allowed');
add('normal:custom-rule','/tmp/synthetic/printf ok','blocked',{blocked:['PrintF']});
add('normal:empty-list','sudo --synthetic','allowed',{blocked:[]});
// Nested grammar, quote boundaries, wrappers, builtins and shell modes.
add('compound:and','true && /tmp/synthetic/sudo --synthetic','blocked');
add('compound:or','false || sudo --synthetic','blocked');
add('compound:pipe','printf ok | dd','blocked');
add('compound:subshell','(echo ok; sudo --synthetic)','blocked');
add('compound:for','for x in a b; do sudo --synthetic; done','blocked');
add('compound:if','if true; then sudo --synthetic; fi','blocked');
add('compound:substitution','echo "$(sudo --synthetic)"','blocked');
add('compound:backtick','echo `sudo --synthetic`','blocked');
add('compound:singlequoted','echo \'$(sudo --synthetic)\'','allowed');
add('compound:here-text',"cat <<'EOT'\nsudo --synthetic\nEOT",'allowed');
add('compound:here-expand',"cat <<EOT\n$(sudo --synthetic)\nEOT");
add('compound:process-substitution','cat <(sudo --synthetic)',undefined,{shell:'/bin/bash'});
add('compound:function-shadow','sudo() { echo safe; }; sudo --synthetic');
add('compound:function-body','f() { sudo --synthetic; }; f');
add('compound:function-unset','sudo() { echo safe; }; unset -f sudo; sudo --synthetic');
add('compound:brace','{ echo ok; sudo --synthetic; }','blocked');
add('compound:brace-expansion','{su,echo} --synthetic',undefined,{shell:'/bin/bash'});
add('wrapper:env','env X=y sudo --synthetic','blocked');
add('wrapper:chain','env X=y nohup timeout 1 nice -n 1 sudo --synthetic','blocked');
add('wrapper:command','command sudo --synthetic','blocked');
add('wrapper:exec','exec sudo --synthetic','blocked');
add('wrapper:env-unset','env -u TEST sudo --synthetic','blocked');
add('wrapper:no-program','env X=y','allowed');
add('wrapper:query','command -v sudo');
add('wrapper:timeout-args','timeout --signal=TERM 1 sudo --synthetic','blocked');
add('wrapper:env-split','env -S "sudo --synthetic"');
add('shell:nested-sh',"sh -c 'sudo --synthetic'",'blocked');
add('shell:nested-bash',"bash -lc 'sudo --synthetic'",'blocked');
add('shell:nested-content',"bash -c \"printf '%s' 'sudo'\"",'allowed');
add('shell:reviewed-nested',"bash -c 'sudo --synthetic; dd'","blocked",{reviewed:['sudo']});
add('shell:script-file','bash synthetic-script.sh','unseen');
add('shell:source','source synthetic-script.sh','unseen',{shell:'/bin/bash'});
add('shell:eval-static',"eval 'sudo --synthetic'");
add('shell:eval-dynamic','eval "$COMMAND"','unseen');
add('shell:variable','"$COMMAND" --synthetic','unseen');
add('shell:command-substitution-name','$(echo sudo) --synthetic','unseen');
add('shell:dynamic-with-known','"$COMMAND"; sudo --synthetic','blocked');
add('shell:runtime-argument','echo "$COMMAND"','allowed');
add('shell:dynamic-shell-text','sh -c "$COMMAND"','unseen');
add('shell:malformed',"echo 'unterminated",'failed');
// Review exemption is by exact configured rule, not program alias/all list.
add('review:single','sudo --synthetic','allowed',{reviewed:['sudo']});
add('review:one-of-two','sudo --synthetic; dd','blocked',{reviewed:['sudo']});
add('review:both','sudo --synthetic; dd','allowed',{reviewed:['sudo','dd']});
add('review:alias-not-exact','sudo --synthetic','blocked',{blocked:['SUDO'],reviewed:['sudo']});
add('review:configured-exact','sudo --synthetic','allowed',{blocked:['SUDO'],reviewed:['SUDO']});
add('review:overlap-alias','sudo --synthetic','blocked',{blocked:['SUDO','sudo'],reviewed:['sudo']});
// Expanded wrapper and function-mode corpus, check only (never execute).
add('expanded:command-p','command -p dd');
add('expanded:exec-argv0','exec -a label dd');
add('expanded:env-long-unset','env --unset=TEST dd');
add('expanded:env-double-dash','env -- dd');
add('expanded:env-option-text','env -u dd printf ok');
add('expanded:env-split-quoted',"env -S 'printf \"dd\"'");
add('expanded:env-split-nested',"env -S 'timeout 2 dd'");
add('expanded:timeout-kill-after','timeout --kill-after=2 5 dd');
add('expanded:timeout-option-value','timeout --signal dd 5 printf ok');
add('expanded:nice-adjustment','nice --adjustment=2 dd');
add('expanded:nohup-double-dash','nohup -- dd');
add('expanded:sudo-user','sudo --user=synthetic dd',undefined,{reviewed:['sudo']});
add('expanded:sudo-query','sudo -u dd printf ok',undefined,{reviewed:['sudo']});
add('expanded:su-text',"su -c 'dd'",undefined,{reviewed:['su']});
add('expanded:su-user',"su synthetic -c 'dd'",undefined,{reviewed:['su']});
add('expanded:su-plain','su synthetic',undefined,{reviewed:['su']});
add('expanded:sh-options',"sh -c -e 'dd'");
add('expanded:bash-stdin','bash -s -- dd');
add('expanded:source-data','source dd');
add('expanded:eval-joined',"eval 'echo ok;' dd");
add('expanded:eval-runtime','eval "$CMD"');
add('expanded:inner-runtime','sh -c "$CMD"');
add('expanded:function-path','dd() { printf ok; }; /tmp/synthetic/dd');
add('expanded:function-before','dd; dd() { printf ok; }; dd');
add('expanded:function-other-unset','dd() { printf ok; }; unset -f other; dd');
add('expanded:function-dynamic','dd() { printf ok; }; "$CMD"; dd');
add('expanded:brace-bash','{d,x}d',undefined,{shell:'/bin/bash'});
add('expanded:brace-sh','{d,x}d',undefined,{shell:'/bin/sh'});
add('expanded:brace-quoted',"'{{d,x}}d'",undefined,{shell:'/bin/bash'});
add('expanded:wrapper-xargs','xargs -n 1 dd');
add('expanded:wrapper-stdbuf','stdbuf -oL dd');
add('expanded:wrapper-setsid','setsid -w dd');
add('expanded:wrapper-chroot','chroot /tmp/synthetic dd',undefined,{blocked:['dd']});
add('expanded:wrapper-busybox','busybox dd');
add('expanded:wrapper-doas','doas -u synthetic dd');
add('expanded:wrapper-pkexec','pkexec --user synthetic dd');
// Windows only: CMD parser is separate. PowerShell unavailable is an observed
// special case; don't compare it as if Windows PowerShell actually ran.
add('cmd:known','C:\\synthetic\\SuDo.EXE --synthetic',undefined,{shell:'cmd.exe',platform:'cmd'});
add('cmd:quote','echo sudo',undefined,{shell:'cmd.exe',platform:'cmd'});
add('cmd:chain','echo ok & net.exe --synthetic',undefined,{shell:'cmd.exe',platform:'cmd'});
add('cmd:variable','%COMMAND% --synthetic',undefined,{shell:'cmd.exe',platform:'cmd'});
add('cmd:nested','cmd /c "net --synthetic"',undefined,{shell:'cmd.exe',platform:'cmd'});
add('cmd:review','net.exe --synthetic',undefined,{shell:'cmd.exe',reviewed:['net'],platform:'cmd'});
add('powershell:known','& "C:\\synthetic\\SUDO.exe" --synthetic',undefined,{shell:'pwsh',platform:'powershell'});
add('powershell:script','& .\\synthetic.ps1',undefined,{shell:'pwsh',platform:'powershell'});
add('powershell:dynamic','& $COMMAND',undefined,{shell:'pwsh',platform:'powershell'});
try {
  const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
  const {commandManager}=await import(pathToFileURL(path.join(upstream,'dist/command-manager.js')).href);
  await configManager.init();
  assert.deepEqual((await configManager.getConfig()).blockedCommands,defaults,'Frozen original default list changed');
  await configManager.setValue('allowedDirectories',[tmp]);
  const results=[];
  for(const row of rows){
    await configManager.setValue('blockedCommands',row.blocked);
    const decision=await commandManager.checkCommandDetailed(row.command,row.shell,{},new Set(row.reviewed));
    results.push({...row,decision});
  }
  const mismatches=results.filter(r=>r.expected && r.decision.verdict!==r.expected);
  const result={upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',platform:process.platform,
    reference:'non-executing original commandManager.checkCommandDetailed',results,mismatches};
  await fs.writeFile(output,JSON.stringify(result,null,2)+'\n');
  console.log('Frozen command decision matrix: '+results.length+' rows, '+mismatches.length+' expectation mismatches');
  for(const r of mismatches) console.error(r.id,JSON.stringify(r.decision),'expected',r.expected);
  process.exitCode=mismatches.length?1:0;
}finally{
  await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(process.exitCode??0);
