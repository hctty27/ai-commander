// Actual frozen DesktopCommanderMCP writeFile/readFile on synthetic valid standard RGB555/BGRX BI_BITFIELDS files.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {pathToFileURL} from "node:url";
const [source,fixture]=process.argv.slice(2);
assert(source&&fixture,"Usage: node upstream_bmp_standard_bitfields_reference.mjs compiled-upstream fixture.json");
const upstream=path.resolve(source);
const data=JSON.parse(await fs.readFile(fixture,"utf8"));
const root=await fs.mkdtemp(path.join(os.tmpdir(),"aic-bmp-standard-bitfields-reference-"));
process.env.HOME=root;process.env.USERPROFILE=root;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY="1";
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,"dist/config-manager.js")));
 await configManager.setValue("allowedDirectories",[root]);
 const {writeFile,readFile}=await import(pathToFileURL(path.join(upstream,"dist/tools/filesystem.js")));
 for(const [name,v] of Object.entries(data)){
  const file=path.join(root,name);
  const expected=Buffer.from(v.data,"base64");
  await writeFile(file,v.data,"rewrite");
  assert.deepEqual(await fs.readFile(file),expected,name);
  const read=await readFile(file);
  assert.equal(read.mimeType,"image/bmp");
  assert.equal(read.content,v.data,name);
  let refused=false;
  try{await writeFile(file,v.data,"append");}catch(e){refused=true;assert.match(String(e),/Image append not supported/);}
  assert(refused&&Buffer.compare(await fs.readFile(file),expected)===0,name);
  console.log("PASS actual original standard RGB555/BGRX BI_BITFIELDS raw write/read/append refusal "+name);
 }
}finally{await fs.rm(root,{recursive:true,force:true});}
process.exit(0);
