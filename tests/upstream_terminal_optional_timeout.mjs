import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-original-optional-timeout-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.chdir(tmp);
try {
  const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
  await configManager.setValue('allowedDirectories',[tmp]);
  const {startProcess}=await import(pathToFileURL(path.join(upstream,'dist/tools/improved-process-tools.js')).href);
  const command="printf 'synthetic original timeout reference\\n'";
  const omitted=await startProcess({command,shell:'/bin/sh'},2000,false);
  const explicit=await startProcess({command,shell:'/bin/sh',timeout_ms:1000},2000,false);
  console.log(JSON.stringify({omitted,explicit},null,2));
  assert.match(omitted.content[0].text,/Invalid arguments for start_process/);
  assert.equal(explicit.structuredContent.status,'finished');
  assert.match(explicit.content[0].text,/synthetic original timeout reference/);
} finally { await fs.rm(tmp,{recursive:true,force:true}); }
process.exit(0);
