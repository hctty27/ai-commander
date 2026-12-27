// Optional differential reference: run with a compiled, frozen DesktopCommanderMCP
// 0.3.9 checkout, f293ae3fe2ad17ddee5fa2fdfe0c13caf8834ba4.
// All data, config and logs are synthetic, in a disposable HOME. No telemetry.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';

const upstream=process.argv[2];
assert(upstream, 'Usage: node tests/upstream_edit_reference.mjs /path/to/compiled/upstream');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-reference-'));
process.env.HOME=temp;
process.env.USERPROFILE=temp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
    const config=path.join(temp,'.claude-server-commander');
    await fs.mkdir(config);
    await fs.writeFile(path.join(config,'config.json'),JSON.stringify({allowedDirectories:[temp],telemetryEnabled:false,fileWriteLineLimit:50}));
    const {performSearchReplace}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/tools/edit.js')).href);
    const file=path.join(temp,'fixture.txt');
    async function run(label,original,search,replace,count,expected,match) {
        await fs.writeFile(file,original);
        await fs.chmod(file,0o640);
        const result=await performSearchReplace(file,{search,replace},count);
        assert.equal(await fs.readFile(file,'utf8'),expected,label);
        assert.match(result.content[0].text,match,label);
        assert.equal((await fs.stat(file)).mode & 0o777,0o640,label);
        console.log('PASS',label);
    }
    await run('CRLF & CJK input','before\r\n你好 world\r\nafter\r\n','你好 world\n','你好 Rust\n',1,'before\r\n你好 Rust\r\nafter\r\n',/^\[Reading 4 lines from start \(total: 4 lines, 0 remaining\)\]\n\nbefore\r\n你好 Rust\r\nafter\r\n$/);
    await run('nonoverlapping occurrences','aaa aaa','aa','X',2,'Xa Xa',/Xa Xa/);
    await run('ambiguous count no change','hello hello','hello','WRONG',1,'hello hello',/Expected 1 occurrences but found 2/);
    await run('fuzzy diff no change','hello world','hello wurld','WRONG',1,'hello world',/91% similarity[\s\S]*\{-u-\}\{\+o\+\}/);
    await run('CJK fuzzy no change','你好世界','你好世间','WRONG',1,'你好世界',/75% similarity[\s\S]*\{-间-\}\{\+界\+\}/);
    await run('below threshold','abc','ZZZZZZ','WRONG',1,'abc',/below the 70% threshold/);
    await run('deletion','abc','b','',1,'ac',/\n\nac$/);
} finally {
    await fs.rm(temp,{recursive:true,force:true});
}
