// Frozen original PowerShell host option and same-shell parser readings, data only.
import {writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
if (!process.argv[2]) throw new Error('usage: node tests/upstream_powershell_host_options.mjs COMPILED_UPSTREAM_ROOT OUTPUT_JSON');
const {shellRuns,sameShellTexts}=await import(pathToFileURL(resolve(process.argv[2],'dist/utils/inline-shells.js')).href);
const B=(x)=>Buffer.from(x,'utf16le').toString('base64');
const rows=[
['pwsh:command','pwsh',['-Command','Write-Output ok']],
['pwsh:abbrev','pwsh',['-c','Write-Output ok']],
['pwsh:double-dash','pwsh',['--command','Write-Output ok']],
['pwsh:slash','pwsh',['/c','Write-Output ok']],
['pwsh:unicode-dash','pwsh',['—Command','Write-Output ok']],
['powershell:unicode-dash','powershell',['—Command','Write-Output ok']],
['pwsh:command-stdin','pwsh',['-Command','-']],
['pwsh:file-stdin','pwsh',['-File','-']],
['pwsh:file','pwsh',['-File','synthetic.ps1']],
['pwsh:positional','pwsh',['synthetic.ps1','arg']],
['powershell:positional-script','powershell',['synthetic.ps1','arg']],
['powershell:positional-command','powershell',['Write-Output','ok']],
['pwsh:encoded','pwsh',['-EncodedCommand',B('Write-Output ok')]],
['pwsh:ec','pwsh',['-ec',B('Write-Output ok')]],
['pwsh:encoded-invalid','pwsh',['-ec','%%%']],
['pwsh:encoded-dynamic','pwsh',['-ec',null],['-ec','$ENCODED']],
['pwsh:file-dynamic','pwsh',['-File',null],['-File','$FILE']],
['pwsh:text-dynamic','pwsh',['-Command',null],['-Command','$TEXT']],
['pwsh:command-with-args','pwsh',['-CommandWithArgs','Write-Output ok','arg']],
['pwsh:cwa','pwsh',['-cwa','Write-Output ok','arg']],
['pwsh:value-switch','pwsh',['-wd','/synthetic','-c','Write-Output ok']],
['pwsh:ambiguous-value','pwsh',['-wd','/c','Write-Output ok']],
['pwsh:ambiguous-input-switch','pwsh',['-i','-c','Write-Output ok']],
['powershell:ambiguous-input-switch','powershell',['-i','-c','Write-Output ok']],
['pwsh:dynamic-option','pwsh',[null,'Write-Output','ok'],['$MODE','Write-Output','ok']],
['pwsh:dynamic-modes','pwsh',[null,'-File','synthetic.ps1'],['$MODE','-File','synthetic.ps1']],
['pwsh:unknown-argument','pwsh',['-not-a-parameter','synthetic.ps1']],
['pwsh:empty','pwsh',[]],
['invoke:explicit','Invoke-Expression',['-Command','Write-Output ok']],
['invoke:colon','Invoke-Expression',['-c:Write-Output ok']],
['invoke:dynamic','Invoke-Expression',[null],['$TEXT']],
['invoke:pipeline','Invoke-Expression',[]],
['invoke:unicode-parameter','Invoke-Expression',['—Command','Write-Output ok']],
['invoke:quoted-colon','Invoke-Expression',['-Command:Write-Output ok']],
];
const output=rows.map(([id,name,args,texts])=>{
 const words=[name,...args], wordTexts=[name,...(texts??args)], written=wordTexts;
 const found={name,words,wordTexts,written,start:0,nameAtRunTime:false};
 return {id,found,run:shellRuns(found,'powershell'),same:sameShellTexts(found,'powershell')};
});
writeFileSync(process.argv[3]??'upstream-powershell-host-options.json',JSON.stringify({upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',results:output}));
console.log('PowerShell host options original vectors:',output.length);
