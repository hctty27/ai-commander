// Actual frozen v0.3.9 ordinary DOS absolute paths on disposable Windows user.
import fs from 'node:fs/promises';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]),base=path.resolve(process.argv[3]);
const root=path.join(base,'Allowed');
const home=await fs.mkdtemp(path.join(base,'original-path-'));
process.env.HOME=home;process.env.USERPROFILE=home;process.env.APPDATA=home;
process.env.LOCALAPPDATA=home;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.env.DC_REMOTE_DEVICE='true';process.env.DC_FLAG_URL='http://127.0.0.1:1/flags';
const quiet=console.error;console.error=()=>{};
try {
    const load=relative=>import(pathToFileURL(path.join(upstream,'dist',relative)).href);
    const {configManager}=await load('config-manager.js');
    await configManager.setValue('allowedDirectories',[root]);
    await configManager.setValue('telemetryEnabled',false);
    const h=await load('handlers/filesystem-handlers.js');
    const file=path.join(root,'fixture.txt'), dir=path.join(root,'Nested');
    const read=await h.handleReadFile({path:file});
    assert.ok(!read.isError && read.content[0].text.includes('SYNTHETIC WINDOWS FOREGROUND'));
    const unicode=await h.handleReadFile({path:path.join(root,'Mixed space 年.txt')});
    assert.ok(!unicode.isError && unicode.content[0].text.includes('SYNTHETIC UNICODE PATH'));
    const list=await h.handleListDirectory({path:dir,depth:1});
    assert.equal(list.content[0].text,'[FILE] nested.txt');
    const info=await h.handleGetFileInfo({path:file});
    assert.ok(!info.isError && info.content[0].text.includes('size: 28') && info.content[0].text.includes('isFile: true'));
    const out=path.join(root,'original-absolute.txt');
    const write=await h.handleWriteFile({path:out,mode:'rewrite',content:'ORIGINAL ABSOLUTE'});
    assert.ok(!write.isError, JSON.stringify(write));
    assert.equal(await fs.readFile(out,'utf8'),'ORIGINAL ABSOLUTE');
    const denied=await h.handleReadFile({path:path.join(base,'Allowed-other','outside.txt')}).catch(e=>({isError:true}));
    assert.ok(denied.isError);
    console.log('PASS frozen actual ordinary absolute read/list/info/write plus outside path denied');
} finally {
    console.error=quiet;
    await fs.rm(home,{recursive:true,force:true});
}
process.exit(0);
