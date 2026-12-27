// Actual frozen original and exact50/candidate native Windows file metadata, standard fixture only.
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const [upstreamArg,baseArg,sid]=process.argv.slice(2);
const upstream=path.resolve(upstreamArg),base=path.resolve(baseArg),root=path.join(base,'Allowed');
const report=path.join(base,'standard-report.txt');
const emit=async text=>{await fs.appendFile(report,text+'\n','utf8');};
const ps=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
function run(exe,args,input){
  const p=spawnSync(exe,args,{cwd:base,input,encoding:'utf8',timeout:30000,maxBuffer:1024*1024,windowsHide:true});
  assert.equal(p.error,undefined,String(p.error));
  assert.equal(p.status,0,(p.stderr||'').slice(0,1000));
  return p.stdout;
}
const helper=path.join(base,'timestamp-fixtures.ps1');
function fixtures(check=false){
  return JSON.parse(run(ps,['-NoProfile','-NonInteractive','-File',helper,'-Base',base,'-ExpectedSid',sid,...(check?['-Check']:[])]));
}
let home;
try{
  const expected=fixtures();
  assert.equal(expected.length,16);
  await emit('PASS actual fresh standard account token, 16 exact NTFS 100ns fixture timestamps');
  home=await fs.mkdtemp(path.join(base,'original-home-'));
  process.env.HOME=home;process.env.USERPROFILE=home;process.env.APPDATA=home;process.env.LOCALAPPDATA=home;
  process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.env.DO_NOT_TRACK='1';
  process.env.DC_REMOTE_DEVICE='true';process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
  const load=rel=>import(pathToFileURL(path.join(upstream,'dist',rel)).href);
  const {configManager}=await load('config-manager.js');
  await configManager.setValue('allowedDirectories',[root]);
  await configManager.setValue('telemetryEnabled',false);
  const {handleGetFileInfo}=await load('handlers/filesystem-handlers.js');
  const snapshot=async p=>{
    const b=await fs.lstat(p,{bigint:true}),f=await fs.lstat(p);
    return {dev:String(b.dev),ino:String(b.ino),size:String(b.size),mode:String(b.mode),
      ns:[b.birthtimeNs,b.mtimeNs,b.atimeNs].map(String),
      floats:[f.birthtimeMs,f.mtimeMs,f.atimeMs],
      dates:[f.birthtime,f.mtime,f.atime].map(d=>d.toISOString())};
  };
  const fields=['created','modified','accessed'];
  const wireDates=w=>fields.map(k=>JSON.parse(w.content[0].text.match(new RegExp('^'+k+': (.+)$','m'))[1]));
  const requests=expected.map(x=>({name:'get_file_info',args:{path:x.path}}));
  const outside=path.join(base,'outside.txt');
  requests.push({name:'get_file_info',args:{path:outside}});
  const original=[];
  let count={created:0,modified:0,accessed:0};
  for(const x of expected){
    const before=await snapshot(x.path);
    assert.deepEqual(before.ns,x.ns);
    const floatFromTicks=before.ns.map(ns=>{
      const n=BigInt(ns);
      assert(n>=0n);
      return Number(n/1000000000n)*1000+Number(n%1000000000n)/1000000;
    });
    assert.deepEqual(before.floats,floatFromTicks);
    const rounded=before.floats.map(n=>new Date(Math.round(n)).toISOString());
    assert.deepEqual(rounded,before.dates);
    const w=await handleGetFileInfo({path:x.path});
    assert(!w.isError);
    assert.deepEqual(wireDates(w),rounded);
    assert.deepEqual(await snapshot(x.path),before);
    original.push({w,before,rounded});
  }
  const denied=await handleGetFileInfo({path:outside}).catch(()=>({isError:true}));
  assert(denied.isError && !JSON.stringify(denied).includes('SYNTHETIC_OUTSIDE_TOKEN'));
  const old=JSON.parse(run(path.join(base,'file_view_reference.exe'),[root],JSON.stringify(requests)));
  const candidate=JSON.parse(run(path.join(base,'file_view_candidate.exe'),[root],JSON.stringify(requests)));
  assert.equal(old.length,requests.length);
  assert.equal(candidate.length,requests.length);
  for(let i=0;i<expected.length;i++){
    const {w,before,rounded}=original[i],x=expected[i],n=old[i];
    const truncated=x.ns.map(n=>new Date(Number(BigInt(n)/1000000n)).toISOString());
    assert.deepEqual(wireDates(n),truncated);
    const reconstructed=structuredClone(w);
    for(let k=0;k<3;k++)if(rounded[k]!==truncated[k]){
      count[fields[k]]++;
      const from='\n'+fields[k]+': '+JSON.stringify(rounded[k])+'\n';
      const to='\n'+fields[k]+': '+JSON.stringify(truncated[k])+'\n';
      assert.equal(reconstructed.content[0].text.split(from).length,2);
      reconstructed.content[0].text=reconstructed.content[0].text.replace(from,to);
    }
    assert.deepEqual(n,reconstructed);
    assert.deepEqual(candidate[i],w);
    assert.deepEqual(await snapshot(x.path),before);
    await emit('PASS exact candidate full wire and old attribution '+path.basename(x.path)+' '+JSON.stringify({ns:x.ns,rounded,truncated}));
  }
  assert(count.created>0 && count.modified>0 && count.accessed>0,JSON.stringify(count));
  assert(old.at(-1).isError && !JSON.stringify(old.at(-1)).includes('SYNTHETIC_OUTSIDE_TOKEN'));
  assert.deepEqual(candidate.at(-1),old.at(-1));
  // Cross-check the actual filesystem dates again via the independent native API
  // before hashing fixture bytes (reads might legitimately advance access time).
  assert.deepEqual(fixtures(true),expected);
  for(const x of expected)assert.equal(await fs.readFile(x.path,'ascii'),'alpha\nbeta\n');
  assert.equal(await fs.readFile(outside,'ascii'),'SYNTHETIC_OUTSIDE_TOKEN');
  await emit('PASS actual mismatch counts '+JSON.stringify(count)+'; outside refusal and unchanged source');
}catch(err){await emit('FAIL '+String(err).slice(0,4000));process.exitCode=1;}
finally{if(home)await fs.rm(home,{recursive:true,force:true});}
process.exit(process.exitCode||0);
