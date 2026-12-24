import {writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
if(!process.argv[2])throw Error('usage: node reference.mjs COMPILED_UPSTREAM_ROOT OUTPUT_JSON');
const {shellScriptFiles}=await import(pathToFileURL(resolve(process.argv[2],'dist/utils/shell-script-files.js')).href);
const rows=[
['bash:script','bash',['synthetic.sh','arg']],
['bash:plus-o','bash',['+o','errexit','synthetic.sh']],
['bash:grouped-values','bash',['-oO','errexit','extglob','synthetic.sh']],
['bash:command','bash',['-lc','echo synthetic']],
['bash:stdin','bash',['-s','synthetic.sh']],
['bash:command-long','bash',['--command','echo synthetic']],
['bash:rc-interactive','bash',['--rcfile','synthetic.rc','-i']],
['bash:rc-non-interactive','bash',['--rcfile','synthetic.rc']],
['bash:rc-login','bash',['--rcfile','synthetic.rc','-il']],
['bash:rc-login-long','bash',['--rcfile','synthetic.rc','-i','--login']],
['bash:rc-norc','bash',['--rcfile','synthetic.rc','-i','--norc']],
['bash:rc-empty','bash',['--rcfile','','-i']],
['bash:rc-command','bash',['--init-file','synthetic.rc','-ic','echo synthetic']],
['bash:rc-file','bash',['--init-file','synthetic.rc','-i','synthetic.sh']],
['bash:rc-plus-i','bash',['--rcfile','synthetic.rc','-i','+i']],
['bash:rc-option-after-positional','bash',['synthetic.sh','--rcfile','synthetic.rc','-i']],
['bash:rc-dynamic','bash',['--init-file',null,'-i'],['--init-file','$RC','-i']],
['bash:rc-dynamic-and-script','bash',['--init-file',null,'-i',null],['--init-file','$RC','-i','$SCRIPT']],
['bash:option-dynamic-unquoted','bash',['-o',null,'synthetic.sh'],['-o','$OPTION','synthetic.sh']],
['bash:option-dynamic-quoted','bash',['-o',null,'synthetic.sh'],['-o','"$OPTION"','synthetic.sh']],
['bash:option-dynamic-braces','bash',['-O',null,'synthetic.sh'],['-O','"${OPTION}"','synthetic.sh']],
['bash:option-dynamic-quoted-array','bash',['-o',null,'synthetic.sh'],['-o','"$@"','synthetic.sh']],
['bash:option-value-only','bash',['-o',null],['-o','"$OPTION"']],
['bash:dynamic-before-command','bash',[null,'-c','echo synthetic'],['$MODE','-c','echo synthetic']],
['sh:quoted-value','sh',['-o',null,'synthetic.sh'],['-o','"$OPTION"','synthetic.sh']],
['zsh:startup','zsh',['--rcfile','synthetic.rc','-i']],
['fish:command','fish',['-C','echo synthetic','-c','echo synthetic']],
['fish:script','fish',['synthetic.fish']],
['pwsh:file','pwsh',['-File','synthetic.ps1']],
['pwsh:version','pwsh',['-Version','7']],
['powershell:version','powershell',['-Version','5','synthetic.ps1']],
['pwsh:workingdirectory','pwsh',['-wd','synthetic','synthetic.ps1']],
['powershell:encoded','powershell',['-ec','not-executed']],
['unknown:ordinary','ordinary',['synthetic.sh']],
];
const result=rows.map(([id,program,args,written])=>({id,program,args,written:written??args,files:shellScriptFiles(program,args,{written:written??args})}));
writeFileSync(process.argv[3],JSON.stringify({upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',results:result}));
console.log('Synthetic source shell script file readings:',result.length);
