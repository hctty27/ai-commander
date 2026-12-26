// Read-only differential baseline for ordinary large log reads.
// node tests/upstream_large_text_window_reference.mjs FROZEN_UPSTREAM NATIVE_EXAMPLE
// Run separately from normal tests; no user data, files only in mkdtemp.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {spawnSync,spawn} from 'node:child_process';
import {pathToFileURL} from 'node:url';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import {isDeepStrictEqual} from 'node:util';
import crypto from 'node:crypto';
const upstream=path.resolve(process.argv[2]),driver=path.resolve(process.argv[3]);
const evidence=process.argv[4]?path.resolve(process.argv[4]):null;
if(evidence)await fs.mkdir(evidence,{recursive:true});
const lab=await fs.mkdtemp(path.join(os.tmpdir(),'aic-log-window-'));
const root=path.join(lab,'allowed');await fs.mkdir(root);
process.env.HOME=lab;process.env.USERPROFILE=lab;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const CAP=10*1024*1024;
const b=(s)=>Buffer.from(s,'utf8');
const sha=(v)=>crypto.createHash('sha256').update(v).digest('hex');
const mk=(head,bodySize,tail)=>Buffer.concat([b(head),Buffer.alloc(bodySize,0x78),b(tail)]);
const rows=(size)=>Buffer.from('0123456789 abcdef\r\n'.repeat(Math.ceil(size/19)),'utf8').subarray(0,size);
const files=new Map();
const put=async(name,data)=>{const p=path.join(root,name); await fs.writeFile(p,data); files.set(name,{data,sha:sha(data)});};
const caseOf=(name,offset,length)=>({name:'read_file',args:{path:path.join(root,name),offset,length}});
const text=(v)=>v.content?.[0]?.text;
const failed=(v)=>v.isError===true;
const native=(cases)=>{const r=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:60000,maxBuffer:8*1024*1024});assert.equal(r.status,0,r.stderr);return JSON.parse(r.stdout);};
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[root]);
 const {handleReadFile}=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')).href);
 // Dense line file, near the precise metadata/scan threshold.
 for(const delta of [-1,0,1]) await put('dense-'+delta+'.log',rows(CAP+delta));
 await put('sparse.log',mk('front\r\n',CAP+65536,'\r\nlast\r\n'));
 // CRLF split at both 8KiB and 64KiB boundaries. Requested second line is tiny.
 for(const n of [8192,65536]) await put('boundary-'+n+'.log',Buffer.concat([b('A'),Buffer.alloc(n-2,97),b('\r\nB\rC\n'),rows(CAP),b('\r\ntail\r\n')]));
 const logs=Buffer.concat([b('front\r\n'),rows(CAP+131072),b('\r\nlast\r\n')]);
 await put('normal.log',logs);
 const corrupt=Buffer.from(logs);corrupt.set([0,255,0xc0,0x80],65539);await put('after-sample-invalid.log',corrupt);
 const early=Buffer.from(logs);early[10]=0;await put('inside-sample-binary.log',early);
 const u16=Buffer.concat([Buffer.from([255,254]),Buffer.from('head\r\n'+('甲乙丙\r\n'.repeat(Math.ceil((CAP+8192)/10)))+'尾\r\n','utf16le'),Buffer.from([0xff])]);
 await put('utf16-odd.log',u16);
 const eq=[
  ...[-1,0,1].flatMap(n=>[caseOf('dense-'+n+'.log',0,1),caseOf('dense-'+n+'.log',2,3),caseOf('dense-'+n+'.log',-1,1),caseOf('dense-'+n+'.log',-4,1)]),
  caseOf('sparse.log',0,1),
  caseOf('normal.log',0,1),caseOf('normal.log',2,3),caseOf('normal.log',-1,1),caseOf('normal.log',-8,1),
  caseOf('after-sample-invalid.log',0,1),caseOf('after-sample-invalid.log',-1,1),
  caseOf('inside-sample-binary.log',0,1),
  caseOf('utf16-odd.log',0,1),caseOf('utf16-odd.log',-1,1),caseOf('utf16-odd.log',-3,1),
  ...[8192,65536].flatMap(n=>[caseOf('boundary-'+n+'.log',0,1),caseOf('boundary-'+n+'.log',1,3),caseOf('boundary-'+n+'.log',-1,1)])
 ];
 // Cap controls: native must refuse these instead of returning partial data.
 const refusals=[
  {c:caseOf('sparse.log',0,2),reason:'text scan limit reached before requested range'},
  {c:caseOf('normal.log',2000000,1),reason:'text scan limit reached before requested range'},
  {c:caseOf('sparse.log',-3,1),reason:'tail scan limit reached before requested lines'},
  {c:caseOf('normal.log',0,10001),reason:'text pagination argument exceeds bound'}
 ];
 // Collect and publish frozen reference observations before running any
 // native differential call. Never infer goldens from a modified product.
 const originals=[];
 for(const c of eq){
   let ref;try{ref=await handleReadFile(c.args)}catch(e){ref={thrown:String(e)}}
   originals.push(ref);
 }
 const labeled=(cases,results)=>cases.map((c,i)=>({case:{path:path.basename(c.args.path),offset:c.args.offset,length:c.args.length},wire:results[i]}));
 if(evidence)await fs.writeFile(path.join(evidence,'original-wires.json'),JSON.stringify(labeled(eq,originals),null,2));
 console.log('PASS frozen original wire snapshots captured first',originals.length);
 const nativeCases=[...eq,...refusals.map(x=>x.c)];
 const stable=native(nativeCases);
 if(evidence)await fs.writeFile(path.join(evidence,'native-wires.json'),JSON.stringify(labeled(nativeCases,stable),null,2));
 for(let i=0;i<eq.length;i++){
   const c=eq[i],actual=stable[i],ref=originals[i];
   const same=isDeepStrictEqual(actual,ref);
   console.log(JSON.stringify({kind:'wire',label:path.basename(c.args.path)+':'+c.args.offset+':'+c.args.length,same,nativeError:failed(actual),nativeHash:sha(JSON.stringify(actual)),originalHash:sha(JSON.stringify(ref)),nativeHead:text(actual)?.slice(0,150),originalHead:text(ref)?.slice(0,150)}));
   // This is baseline evidence, not a claim of equivalence where an untested
   // frozen original has different behavior. Exact focused goldens can be
   // selected after this run; all native response hashes remain recorded.
 }
 for(let i=0;i<refusals.length;i++){
  const {c,reason}=refusals[i],a=stable[eq.length+i]; assert.ok(failed(a),JSON.stringify(a));assert.ok(text(a).includes(reason),JSON.stringify(a));
  console.log('PASS bounded native refusal',path.basename(c.args.path),c.args.offset,c.args.length,reason);
 }
 // Positive and negative hot-path timing within each implementation only.
 // Each native sample is a bounded batch in a fresh executable process;
 // includes startup/JSON work. Original is directly called in this Node
 // process, so DO NOT infer a cross-language speedup from these numbers.
 const bench=[caseOf('normal.log',0,1),caseOf('normal.log',-1,1),caseOf('utf16-odd.log',0,1),caseOf('utf16-odd.log',-1,1)];
 for(const c of bench){
   const N=8;const nativeSamples=[],originalSamples=[];
   native([c]);await handleReadFile(c.args);
   for(let trial=0;trial<3;trial++){
     let t=performance.now();const values=native(Array(N).fill(c));nativeSamples.push((performance.now()-t)/N);
     assert.ok(values.every(v=>JSON.stringify(v)===JSON.stringify(values[0])));
     t=performance.now();for(let i=0;i<N;i++) await handleReadFile(c.args);
     originalSamples.push((performance.now()-t)/N);
   }
   console.log(JSON.stringify({kind:'timing',label:path.basename(c.args.path)+':'+c.args.offset,nativeBatchMsPerCall:nativeSamples,originalDirectMsPerCall:originalSamples}));
 }
 // Concurrent inode replacement, within synthetic authorized directory only.
 // A held inode can remain valid after rename: do not require an error for
 // every race. Only accept coherent A/B page or an explicit error.
 const race=path.join(root,'race.log');
 const a=Buffer.concat([b('AAAA\n'),rows(CAP+8192),b('tailA\n')]);
 const z=Buffer.concat([b('BBBB\n'),rows(CAP+16384),b('tailB\n')]);
 await fs.writeFile(race,a);
 const c=caseOf('race.log',0,1);
 const child=spawn(driver,[root],{stdio:['pipe','pipe','pipe']});
 let stdout='',stderr='';child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
 child.stdout.on('data',x=>{stdout+=x});child.stderr.on('data',x=>{stderr+=x});
 child.stdin.end(JSON.stringify(Array(24).fill(c)));
 const exit=new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',resolve);});
 const raceTimer=setTimeout(()=>child.kill(),60000);
 try {
  for(let i=0;i<12;i++){const tmp=path.join(root,'race.swap');await fs.writeFile(tmp,i%2?a:z);await fs.rename(tmp,race);}
  assert.equal(await exit,0,stderr);const v=JSON.parse(stdout);assert.equal(v.length,24);
  for(const r of v) assert.ok(failed(r)||['[Reading 1 lines from start]\n\nAAAA','[Reading 1 lines from start]\n\nBBBB'].includes(text(r)),JSON.stringify(r));
  console.log('PASS concurrent authorized inode replacement coherent or refused',v.filter(failed).length,'refusals');
 } finally { clearTimeout(raceTimer);if(child.exitCode===null){child.kill();await exit.catch(()=>{});} }
 // In-place size changes have no deterministic schedule. Preserve the
 // existing size recheck, classify outcomes without pretending overlap is
 // guaranteed, and keep the first returned line immutable and tiny.
 const growth=path.join(root,'growth.log');await fs.writeFile(growth,a);
 const g=caseOf('growth.log',0,1);
 const mut=spawn(driver,[root],{stdio:['pipe','pipe','pipe']});
 let gout='',gerr='';mut.stdout.setEncoding('utf8');mut.stderr.setEncoding('utf8');
 mut.stdout.on('data',x=>{gout+=x});mut.stderr.on('data',x=>{gerr+=x});
 mut.stdin.end(JSON.stringify(Array(24).fill(g)));
 const gexit=new Promise((resolve,reject)=>{mut.once('error',reject);mut.once('close',resolve);});
 const growthTimer=setTimeout(()=>mut.kill(),60000);
 try{
  for(let i=0;i<32;i++){await fs.appendFile(growth,Buffer.alloc(4096,97));await fs.truncate(growth,a.length);}
  assert.equal(await gexit,0,gerr);
  const v=JSON.parse(gout);assert.equal(v.length,24);
  for(const r of v) assert.ok(failed(r)||text(r)==='[Reading 1 lines from start]\n\nAAAA',JSON.stringify(r));
  console.log('PASS concurrent in-place size change coherent or refused',v.filter(failed).length,'refusals (timing dependent)');
 } finally {clearTimeout(growthTimer);if(mut.exitCode===null){mut.kill();await gexit.catch(()=>{});}}
 for(const [n,rec] of files) assert.equal(sha(await fs.readFile(path.join(root,n))),rec.sha,n+' modified by read');
 console.log('PASS synthetic immutable input files',files.size);
} finally {await fs.rm(lab,{recursive:true,force:true});}
