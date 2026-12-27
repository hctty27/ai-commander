// Frozen original remote review helper, isolated HOME and synthetic data.
// Run against an already-built v0.3.9 source checkout only. This is not a test
// against the vendor's proprietary hosted relay or a real account.
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-review-ref-'));
process.env.HOME=tmp;
process.env.USERPROFILE=tmp;
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
process.chdir(tmp);
try{
  const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
  await configManager.setValue('allowedDirectories',[tmp]);
  await configManager.setValue('blockedCommands',['printf']);
  const {startProcess,startRemoteReviewedProcess}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
  const proof=path.join(tmp,'review-count.txt');
  const args={command:"printf 'one\\n' >> review-count.txt; printf 'review proof\\n'",shell:'/bin/sh',timeout_ms:1000};
  const denied=await startProcess(args,2000,false);
  assert.equal(denied.isError,true);
  assert.equal(denied.structuredContent.blocked,true);
  await assert.rejects(fs.readFile(proof),{code:'ENOENT'});
  console.log('PASS original normal blocked command does not run');
  // This helper is what the frozen device invokes AFTER the remote owner has
  // approved a one-time call. The hosted dashboard is outside this fixture.
  const once=await startRemoteReviewedProcess(args);
  assert.ok(!once.isError,JSON.stringify(once));
  assert.match(once.content[0].text,/review proof/);
  assert.equal(await fs.readFile(proof,'utf8'),'one\n');
  console.log('PASS original owner-reviewed execution succeeds');
  const stillDenied=await startProcess(args,2000,false);
  assert.equal(stillDenied.isError,true);
  assert.equal(await fs.readFile(proof,'utf8'),'one\n');
  assert.deepEqual((await configManager.getConfig()).blockedCommands,['printf']);
  console.log('PASS original reviewed command remains normally blocked');
}finally{
  await fs.rm(tmp,{recursive:true,force:true});
}
process.exit(0);
