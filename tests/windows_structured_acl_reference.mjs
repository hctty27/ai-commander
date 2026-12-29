// Synthetic, disposable native Windows baseline only. Actual frozen handlers.
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import path from "node:path";
import {pathToFileURL} from "node:url";
const [upstream, root, phase] = process.argv.slice(2);
assert(root && phase && path.basename(root)==='Allowed' && path.basename(path.dirname(root)).startsWith('aic-structured-acl-candidate-'),'disposable synthetic fixture only');
process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY="1";
process.env.HOME=process.env.USERPROFILE;
process.chdir(root);
const {configManager}=await import(pathToFileURL(path.join(upstream,"dist","config-manager.js")));
await configManager.setValue("allowedDirectories",[root]);
const {DocxFileHandler}=await import(pathToFileURL(path.join(upstream,"dist","utils","files","docx.js")));
const {ExcelFileHandler}=await import(pathToFileURL(path.join(upstream,"dist","utils","files","excel.js")));
const d=new DocxFileHandler(), x=new ExcelFileHandler();
const plan=[["docx-protected-rewrite.docx","rewrite"],["docx-protected-edit.docx","edit"],["docx-inherited-rewrite.docx","rewrite"],["docx-inherited-edit.docx","edit"],["xlsx-protected-rewrite.xlsx","rewrite"],["xlsx-protected-append.xlsx","append"],["xlsx-protected-edit.xlsx","edit"],["xlsx-inherited-rewrite.xlsx","rewrite"],["xlsx-inherited-append.xlsx","append"],["xlsx-inherited-edit.xlsx","edit"],["docx-denied.docx","edit"],["docx-readonly.docx","edit"],["docx-hardlink.docx","edit"],["xlsx-denied.xlsx","edit"],["xlsx-readonly.xlsx","edit"],["xlsx-hardlink.xlsx","edit"],["xlsx-unsupported-edit.xlsm","edit"],["docx-new.docx","rewrite"],["xlsx-new.xlsx","rewrite"]];
const initial=JSON.stringify({Data:[["before",1]],Other:[["untouched",11]]});
const replacement=JSON.stringify({Data:[["replacement",2]],Other:[["untouched",11]]});
const append=JSON.stringify({Data:[["appended",2]]});
const target=(prefix,name)=>path.join(root,prefix+"-"+name);
const handler=(name)=>name.startsWith("docx")?d:x;
async function action(file,name,operation) {
 if(operation==="edit") {
   const res= name.startsWith("docx")
     ? await d.editRange(file,"",{old_string:"before",new_string:"after",expected_replacements:1})
     : await x.editRange(file,"Data!A1:A1",[["after"]]);
   if(!res.success) throw new Error("original handler declined");
 } else {
   await handler(name).write(file,name.startsWith("docx")?"replacement\nunchanged":operation==="append"?append:replacement,operation);
 }
}
if(phase==="seed"){
 await d.write(path.join(root,"seed.docx"),"before\nunchanged","rewrite");
 await x.write(path.join(root,"seed.xlsx"),initial,"rewrite");
} else if(phase==="original") {
 for(const [name,op] of plan){
  if(name.includes("-hardlink."))continue;
  let success=true;
  try {await action(target("original",name),name,op);} catch {success=false;}
  assert.equal(success,!name.includes("-denied.")&&!name.includes("-readonly."),name);
  console.log("PASS original operation "+name+" "+(success?"success":"permission refusal"));
 }
} else if(phase==="compare"){
 // Re-read with actual frozen original. File path is the only replaced text.
 for(const [name] of plan){
   if(name.includes("-denied.")||name.includes("-readonly.")||name.includes("-hardlink.")||name.endsWith(".xlsm"))continue;
   const a=target("original",name), b=target("native",name);
   const ha=handler(name);
   const va=(await ha.read(a)).content.replace(a,"<FILE>");
   const vb=(await ha.read(b)).content.replace(b,"<FILE>");
   assert.equal(vb,va,"native original semantic output "+name);
   console.log("PASS frozen original re-read matches native "+name);
 }
} else throw new Error("unknown phase");
process.exit(0);
