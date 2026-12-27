// Frozen original public move_file handler, isolated CI-only Windows fixture.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [upstream,root,planPath,outPath]=process.argv.slice(2).map(v=>path.resolve(v));
const base=path.dirname(path.dirname(root));
assert.equal(process.platform,'win32');
assert.equal(path.basename(root),'Allowed');
assert.equal(path.basename(path.dirname(root)),'Original');
assert.ok(path.basename(base).startsWith('aic-case-rename-'));
assert.equal(path.dirname(planPath),base);
assert.equal(path.dirname(outPath),base);
const home=await fs.mkdtemp(path.join(base,'frozen-home-'));
process.env.HOME=home;
process.env.USERPROFILE=home;
process.env.APPDATA=home;
process.env.LOCALAPPDATA=home;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';
process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
const quiet=console.error;
console.error=()=>{};
try{
    process.chdir(root);
    const load=relative=>import(pathToFileURL(path.join(upstream,'dist',relative)).href);
    const {configManager}=await load('config-manager.js');
    await configManager.setValue('allowedDirectories',[root]);
    await configManager.setValue('telemetryEnabled',false);
    const {handleMoveFile}=await load('handlers/filesystem-handlers.js');
    const plan=JSON.parse(await fs.readFile(planPath,'utf8'));
    const results=[];
    for(const item of plan){
        assert.equal(item.name,'move_file');
        results.push(await handleMoveFile(item.args));
    }
    await fs.writeFile(outPath,JSON.stringify(results),{flag:'wx'});
}finally{
    console.error=quiet;
    process.chdir(base);
    await fs.rm(home,{recursive:true,force:true});
}
process.exit(0);
