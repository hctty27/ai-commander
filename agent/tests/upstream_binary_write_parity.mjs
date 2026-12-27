import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,root,casesFile,out]=process.argv.slice(2);
const {handleWriteFile}=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')));
const cases=JSON.parse(await fs.readFile(casesFile,'utf8'));
const responses={};
for(const [name,[content,mode]] of Object.entries(cases)){
  responses[name]=await handleWriteFile({path:path.join(root,name),content,mode});
}
await fs.writeFile(out,JSON.stringify(responses));
process.exit(0);
