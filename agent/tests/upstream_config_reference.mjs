// Actual frozen original config handler and real file read/write behavior.
// Synthetic local roots only; no service credentials or telemetry.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]),driver=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-config-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try{
 const root=path.join(tmp,'files');await fs.mkdir(root);await fs.writeFile(path.join(root,'data.txt'),'one\ntwo\nthree');
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[root]);
 await configManager.setValue('telemetryEnabled',false);
 const {getConfig,setConfigValue}=await import(pathToFileURL(path.join(upstream,'dist/tools/config.js')).href);
 const h=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')).href);
 const config=()=>({name:'get_config',args:{}});
 const set=(key,value)=>({name:'set_config_value',args:{key,value}});
 const read=()=>({name:'read_file',args:{path:path.join(root,'data.txt')}});
 const write=(v)=>({name:'write_file',args:{path:path.join(root,'write.txt'),mode:'rewrite',content:v}});
 const cases=[config(),set('fileReadLineLimit','1'),config(),read(),set('fileReadLineLimit',null),read(),
  set('fileReadLineLimit','not numeric'),set('fileReadLineLimit',true),config(),
  set('fileWriteLineLimit','1'),config(),write('a\nb'),write('one'),set('fileWriteLineLimit',null),config(),write('x\r\ny\r'),{name:'write_file',args:{path:path.join(root,'write.txt'),content:'must not overwrite'}}];
 const native=spawnSync(driver,[root,"--allow-write"],{input:JSON.stringify(cases),encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024});
 assert.equal(native.status,0,native.stderr);const a=JSON.parse(native.stdout);
 const handlers={get_config:getConfig,set_config_value:setConfigValue,read_file:h.handleReadFile,write_file:h.handleWriteFile};
 // Driver defaults to read-only; set actual local write permission explicitly in reference driver.
 for(let i=0;i<cases.length;i++){
   const c=cases[i],b=await handlers[c.name](c.args),n=a[i];
   if(c.name==='get_config'){
    const bn=b.structuredContent,an=n.structuredContent;assert.ok(bn&&an,JSON.stringify({b,n}));
    assert.deepEqual(an.entries.map(x=>[x.key,x.valueType]),bn.entries.map(x=>[x.key,x.valueType]));
    for(const k of ['fileReadLineLimit','fileWriteLineLimit','allowedDirectories','telemetryEnabled']){const expect=bn.config[k]??({fileReadLineLimit:1000,fileWriteLineLimit:50}[k]);assert.deepEqual(an.config[k],expect,k);}
    assert.ok(an.entries.filter(x=>x.editable).every(x=>['fileReadLineLimit','fileWriteLineLimit'].includes(x.key)));
    assert.equal(an.config.defaultShell,'/bin/sh');
    assert.deepEqual(JSON.parse(n.content[0].text.split('Current configuration:\n')[1]),an.config);
   }else if(c.name==='set_config_value'){
     assert.equal(Boolean(n.isError),Boolean(b.isError),JSON.stringify({c,n,b}));
     if(!n.isError)assert.equal(n.content[0].text.split('\n\nUpdated configuration:')[0],b.content[0].text.split('\n\nUpdated configuration:')[0]);
   }else if(c.name==='write_file'&&!('mode' in c.args)){
    assert.equal(n.isError,true);assert.equal(b.isError,true);
    assert.equal(n.content[0].text,b.content[0].text.replace(/^Error: /,''));
    assert.equal(await fs.readFile(c.args.path,'utf8'),'x\r\ny\r');
   }else assert.deepEqual(n,b,JSON.stringify(c).replaceAll(root,'ROOT'));
   console.log('PASS upstream config',JSON.stringify(c).replaceAll(root,'ROOT'));
 }
}finally{await fs.rm(tmp,{recursive:true,force:true});}
process.exit(0);
