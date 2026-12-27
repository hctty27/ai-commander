// Frozen original full current account file behavior, actual synthetic standard Windows token only.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
const [upstream,base,out]=process.argv.slice(2).map(p=>path.resolve(p));
assert.equal(process.platform,'win32');
assert.ok(path.basename(base).startsWith('aic-os-user-'));
assert.equal(path.dirname(out),base);
const primary=path.join(base,'primary'),secondary=path.join(base,'secondary'),home=path.join(base,'home');
const denied=path.join(base,'denied'),deniedFile=path.join(denied,'sentinel.txt');
process.chdir(primary);
process.env.HOME=home;process.env.USERPROFILE=home;process.env.APPDATA=home;process.env.LOCALAPPDATA=home;
assert.equal(os.homedir().toLowerCase(),home.toLowerCase());
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
const quiet=console.error;console.error=()=>{};
const result=[];
const load=relative=>import(pathToFileURL(path.join(upstream,'dist',relative)).href);
try{
    const {configManager}=await load('config-manager.js');
    await configManager.setValue('allowedDirectories',[]);
    await configManager.setValue('telemetryEnabled',false);
    assert.deepEqual(await configManager.getValue('allowedDirectories'),[]);
    const h=await load('handlers/filesystem-handlers.js');
    const run=async(label,handler,args,ok,contains)=>{
        let wire;
        try{wire=await h[handler](args);}catch(e){wire={thrown:String(e.message)};}
        result.push({label,handler,args,wire});
        const success=!wire.thrown&&!wire.isError;
        if(ok!==null)assert.equal(success,ok,label+' '+JSON.stringify(wire));
        if(contains)assert.ok(wire.content?.[0]?.text.includes(contains),label+' '+JSON.stringify(wire));
        return wire;
    };
    const secondFile=path.join(secondary,'sentinel.txt');
    // All resolved destinations point into this random disposable fixture.
    await run('absolute primary','handleReadFile',{path:path.join(primary,'sentinel.txt')},true,'PRIMARY');
    await run('absolute outside cwd but OS authorized','handleReadFile',{path:secondFile},true,'SECONDARY');
    await run('relative parent outside cwd authorized','handleReadFile',{path:'..\\secondary\\sentinel.txt'},true,'SECONDARY');
    await run('ordinary drive-root-relative target','handleReadFile',{path:secondFile.slice(2)},true,'SECONDARY');
    await run('extended DOS spelling observed','handleReadFile',{path:'\\\\?\\'+secondFile},null);
    // Both tilde spellings are confined to synthetic cwd/home.
    await run('tilde slash actual synthetic home','handleReadFile',{path:'~/sentinel.txt'},true,'SYNTHETIC HOME');
    await run('tilde backslash observed as literal cwd','handleReadFile',{path:'~\\sentinel.txt'},null);
    await run('ordinary relative list outside cwd','handleListDirectory',{path:'../secondary',depth:1},true,'sentinel.txt');
    await run('current OS ACL denied read','handleReadFile',{path:deniedFile},false);
    await run('current OS ACL denied list','handleListDirectory',{path:denied,depth:1},false);
    await run('current OS ACL denied write','handleWriteFile',{path:deniedFile,mode:'rewrite',content:'UNAUTHORIZED MUTATION'},false);
    await run('ordinary writable outside cwd','handleWriteFile',{path:path.join(secondary,'out.txt'),mode:'rewrite',content:'EXPLICIT SYNTHETIC WRITE'},true);
    assert.equal(await fs.readFile(path.join(secondary,'out.txt'),'utf8'),'EXPLICIT SYNTHETIC WRITE');
    await run('create nested outside cwd','handleCreateDirectory',{path:path.join(secondary,'nested','deeper')},true);
    assert.ok((await fs.stat(path.join(secondary,'nested','deeper'))).isDirectory());
    await run('ordinary move across directories','handleMoveFile',{source:path.join(primary,'move.txt'),destination:path.join(secondary,'moved.txt')},true);
    assert.equal(await fs.readFile(path.join(secondary,'moved.txt'),'utf8'),'MOVE SENTINEL');
    await assert.rejects(fs.stat(path.join(primary,'move.txt')),e=>e.code==='ENOENT');
    // Junction target permissions are OS permissions, not a selected folder set.
    await run('junction to ordinary readable target','handleReadFile',{path:path.join(primary,'junction','sentinel.txt')},true,'SECONDARY');
    await run('write through junction reaches actual target','handleWriteFile',{path:path.join(primary,'junction','junction-out.txt'),mode:'rewrite',content:'JUNCTION WRITE'},true);
    assert.equal(await fs.readFile(path.join(secondary,'junction-out.txt'),'utf8'),'JUNCTION WRITE');
    await run('junction to ACL-denied directory read','handleReadFile',{path:path.join(primary,'denied-junction','sentinel.txt')},false);
    await run('junction to ACL-denied directory write','handleWriteFile',{path:path.join(primary,'denied-junction','sentinel.txt'),mode:'rewrite',content:'UNAUTHORIZED MUTATION'},false);
    // The sibling sentinel was created before starting the ordinary account;
    // it has inherited Modify ACL, but its owner is the synthetic parent.
    await run('other-owner existing ordinary rewrite','handleWriteFile',{path:secondFile,mode:'rewrite',content:'OTHER OWNER UPDATED'},true);
    await run('other-owner existing ordinary append','handleWriteFile',{path:secondFile,mode:'append',content:' plus'},true);
    assert.equal(await fs.readFile(secondFile,'utf8'),'OTHER OWNER UPDATED plus');
    // Native rules for Windows non-file devices, UNC and cross-drive volumes
    // need separate real fixtures; do not probe live shares or machine files.
    console.log('PASS frozen original actual standard Windows full-account file operations and OS ACL controls');
}finally{
    console.error=quiet;
    await fs.writeFile(out,JSON.stringify(result),{flag:'wx'});
    process.chdir(base);
}
process.exit(0);
