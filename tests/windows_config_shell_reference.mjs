// Actual frozen v0.3.9 getConfig on the disposable native Windows standard
// account. Print only the relevant synthetic metadata, never profile details.
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]),base=path.resolve(process.argv[3]);
const home=await fs.mkdtemp(path.join(base,'original-config-'));
process.env.HOME=home;process.env.USERPROFILE=home;process.env.APPDATA=home;
process.env.LOCALAPPDATA=home;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
const quiet=console.error;console.error=()=>{};
try {
    const load=relative=>import(pathToFileURL(path.join(upstream,'dist',relative)).href);
    const {configManager}=await load('config-manager.js');
    await configManager.setValue('allowedDirectories',[path.join(base,'Allowed')]);
    await configManager.setValue('telemetryEnabled',false);
    const {getConfig}=await load('tools/config.js');
    const {getDefaultShell}=await load('utils/shell.js');
    const result=await getConfig();
    assert.ok(result.structuredContent);
    const c=result.structuredContent.config;
    const actual={defaultShell:c.defaultShell,systemShell:c.systemInfo.defaultShell,platformName:c.systemInfo.platformName,
        availableShells:result.structuredContent.uiHints.availableShells,actual:getDefaultShell()};
    assert.equal(actual.defaultShell,'powershell.exe');
    assert.equal(actual.systemShell,actual.actual);
    assert.equal(actual.actual,'powershell.exe');
    assert.equal(actual.platformName,'Windows');
    assert.ok(actual.availableShells.includes('powershell.exe'));
    console.log('PASS actual frozen original '+JSON.stringify(actual));
} finally {
    console.error=quiet;
    await fs.rm(home,{recursive:true,force:true});
}
process.exit(0);
