import fs from "node:fs/promises";
import path from "node:path";
import {pathToFileURL} from "node:url";
const [upstream, root] = process.argv.slice(2);
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY="1";
process.env.HOME=process.env.USERPROFILE;
process.chdir(root);
const {configManager}=await import(pathToFileURL(path.join(upstream,"dist","config-manager.js")));
await configManager.setValue("allowedDirectories",[root]);
const {writeFile,getFileInfo}=await import(pathToFileURL(path.join(upstream,"dist","tools","filesystem.js")));
const {performSearchReplace}=await import(pathToFileURL(path.join(upstream,"dist","tools","edit.js")));
await writeFile(path.join(root,"original-rewrite.txt"),"replacement\n","rewrite");
await writeFile(path.join(root,"original-append.txt"),"+append\n","append");
const result=await performSearchReplace(path.join(root,"original-edit.txt"),{search:"before",replace:"after"},1);
if(result.isError)throw new Error("original edit failed: "+JSON.stringify(result));
await writeFile(path.join(root,"original-inherited-rewrite.txt"),"replacement\n","rewrite");
await writeFile(path.join(root,"original-inherited-append.txt"),"+append\n","append");
const inheritedEdit=await performSearchReplace(path.join(root,"original-inherited-edit.txt"),{search:"before",replace:"after"},1);
if(inheritedEdit.isError)throw new Error("original inherited edit failed");
await writeFile(path.join(root,"original-new.txt"),"new file\n","rewrite");
for(const name of ["original-denied.txt","original-readonly.txt"]) {
    let refused=false;
    try { await writeFile(path.join(root,name),"never write","rewrite"); } catch { refused=true; }
    if(!refused) throw new Error("original unexpected source permission write: "+name);
}
const info=await getFileInfo(root);
await fs.writeFile(path.join(root,"original-dir-info.json"),JSON.stringify(info));
for(const name of ["original-rewrite.txt","original-append.txt","original-edit.txt"]){console.log(name,JSON.stringify(await fs.readFile(path.join(root,name),"utf8")))}
console.log("PASS frozen actual upstream operations");
process.exit(0);
