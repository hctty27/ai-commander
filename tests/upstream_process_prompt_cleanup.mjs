// Frozen original pure prompt and echo cleanup reference, synthetic data only.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {writeFileSync} from 'node:fs';
const {cleanProcessOutput,analyzeProcessState}=await import(pathToFileURL(resolve(process.argv[2],'dist/utils/process-detection.js')).href);
const rows=[
['cat:answer','value\n','value',false],
['cat:echo-prefixed','value\nanswer:value\n','value',false],
['python:prompt','answer:value\n>>> ','value',true],
['python:echo','value\nanswer:value\n>>> ','value',true],
['python:empty','value\n>>> ','value',true],
['python:continuation','value\n... ','value',true],
['python:continuation-chain','value\n>>> ... ','value',true],
['node:multi','1\n> 2\n> ','1\n2',true],
['node:multi-echo','1\nanswer:1\n> 2\nanswer:2\n> ','1\n2',true],
['node:genuine-answer','10\n> ','10',true],
['node:partial-echo','1\n> ','1\n2',true],
['node:blank-line','1\n> \n> ','1\n\n',true],
['node:terminal-newline','1\n> 2\n> ','1\n2\n',true],
['node:prompt-like-data','> quoted\n+ added\n> ','value',true],
['node:prompt-like-nonterminal','collecting ... \n','value',true],
['powershell:prompt','PS C:\\synthetic> ','value',true],
['powershell:multi-echo','value\nanswer\nPS C:\\synthetic> value2\nanswer2\nPS C:\\synthetic> ','value\nvalue2',true],
['powershell:nested','[DBG]: PS C:\\synthetic>> ','value',true],
['cmd:prompt','C:\\synthetic>','value',true],
['cmd:multi-echo','one\nanswer\nC:\\synthetic>two\nanswer2\nC:\\synthetic>','one\ntwo',true],
['psql:prompt','result\npostgres=# ','query',true],
['julia:prompt','result\njulia> ','value',true],
['julia:spaces','       ','value',true],
['shell:prompt','result\nuser@host dir % ','value',true],
['shell:no-prompt','   value\n','value',false],
['shell:stderr-like','Error: continuing\n','value',false],
['shell:real-multi','value\n  indented\n','value',false],
['unicode:answer','测试\n>>> ','测试',true],
['unicode:bom','\ufeff内容\u00a0\n','x',false],
['unicode:nel','\u0085text\u0085','x',false],
['empty:output','','value',false],
['empty:input','\n>>> ','',true],
['literal:gt-no-space','a >','value',false],
['literal:table','a | b | ','value',false],
['literal:ctrl','abc\r\n>>> ','abc',true],
];
const results=rows.map(([id,output,input,readAtPrompt])=>{
 const state=analyzeProcessState(output);
 return {id,output,input,readAtPrompt,cleaned:cleanProcessOutput(output,input,readAtPrompt),
    waiting:state.isWaitingForInput,prompt:state.detectedPrompt??null};
});
writeFileSync(process.argv[3],JSON.stringify({upstream:'f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4',results},null,2)+'\n');
console.log('Original prompt-cleaning/state fixture:',results.length);
