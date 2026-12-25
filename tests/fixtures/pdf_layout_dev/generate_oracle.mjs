// Frozen original @opendocsg/pdf2md 0.3.6 actual parse, not Rust output.
// Execute against synthetic output only, in an isolated no-external-resource
// environment using the exact digest-verified reference packages.
import fs from "node:fs/promises";
import path from "node:path";
import {createRequire} from "node:module";
import {pathToFileURL} from "node:url";
import assert from "node:assert/strict";
const [rootArg,refArg,historicalArg]=process.argv.slice(2);
assert(rootArg&&refArg&&historicalArg,"usage: node generate_oracle.mjs GENERATED_DIR REFERENCE_DIR HISTORICAL_TYPED_IR");
const root=path.resolve(rootArg),ref=path.resolve(refArg);
const require=createRequire(pathToFileURL(path.join(ref,"pdf2md/lib/pdf2md.js")));
const {parse}=require("./util/pdf");
const {getDocumentProxy,getResolvedPDFJS}=require("unpdf");
const versions=await Promise.all(["pdf2md","unpdf","enumify"].map(async name=>JSON.parse(await fs.readFile(path.join(ref,name,"package.json"),"utf8")).version));
assert.deepEqual(versions,["0.3.6","1.9.1","1.0.4"]);
const api=await getResolvedPDFJS();assert.equal(api.version,"6.4.299");assert.equal(api.build,"d0991a0d5");
const historical=JSON.parse(await fs.readFile(historicalArg,"utf8"));
const positives=new Set(["english.pdf","chinese.pdf","mixed.pdf","runs.pdf","producer.pdf"]);
const all=await fs.readdir(path.join(root,"eligible"));
assert.equal(all.filter(n=>n.endsWith(".pdf")).length,8);
const expected={};
async function rawOracle(file, noFonts){
 const pdf=await getDocumentProxy(new Uint8Array(await fs.readFile(file)),{verbosity:0,fontExtraProperties:true,...(noFonts?{useSystemFonts:false}:{}),useWorkerFetch:false});
 try {
  const pages=[],fonts={},map=new Map(),ftable=[];
  for(let i=1;i<=pdf.numPages;i++){
   const p=await pdf.getPage(i);await p.getOperatorList();
   const {items}=await p.getTextContent(),v=p.getViewport({scale:1});
   pages.push(items.map(it=>{
    const tx=api.Util.transform(v.transform,it.transform),h=Math.sqrt(tx[2]**2+tx[3]**2);
    const f=it.fontName;
    if(f?.startsWith("g_d")){
     const obj=(pdf.transport||pdf._transport).commonObjs.get(f);
     fonts[f]={name:obj.name,bold:!!obj.bold,italic:!!obj.italic,systemFont:!!obj.systemFontInfo};
    }
    return {...it,rounded:{x:Math.round(it.transform[4]),y:Math.round(it.transform[5]),width:Math.round(it.width),height:Math.round(it.height/h<=1?it.height:it.height/h)}};
   }));
  }
  for(const page of pages)for(const item of page){
   if(!map.has(item.fontName)){map.set(item.fontName,map.size);ftable.push(fonts[item.fontName]??null);}
   item.fontName=map.get(item.fontName);
  }
  assert(ftable.every(f=>f&&!f.systemFont),"embedded font only");
  return {pages,fonts:ftable};
 }finally{await pdf.loadingTask.destroy();}
}
for (const name of all.filter(n=>n.endsWith(".pdf")).sort()){
 const file=path.join(root,"eligible",name);
 assert.deepEqual(await rawOracle(file,false),await rawOracle(file,true),name+" no external font fallback");
 const native=await parse(await fs.readFile(file));
 try{
  const map=new Map(),fonts=[];
  const pages=native.pages.map(p=>({index:p.index,runs:p.items.map(it=>{
   if(!map.has(it.font)){map.set(it.font,map.size);const fo=native.fonts.map.get(it.font);assert(fo&&!fo.systemFontInfo);fonts.push({name:fo.name});}
   return {x:it.x,y:it.y,width:it.width,height:it.height,font:map.get(it.font),text:it.text};
  })}));
  expected[name]={fonts,pages};
  if(positives.has(name))assert.deepEqual(expected[name],historical[name],name+" established positive IR");
 }finally{await native.pdfDocument.loadingTask.destroy();}
}
assert.equal(Object.entries(expected).filter(([n])=>positives.has(n)).reduce((n,[,p])=>n+p.pages.length,0),9);
await fs.writeFile(path.join(root,"typed-ir-original.json"),JSON.stringify(expected,null,2)+"\n");
let lines=["PDF.js "+api.version+" "+api.build];
for(const name of ["space_rows.pdf","space_switch.pdf","space_kerning.pdf"]){
 const file=path.join(root,"space-oracle",name),before=await rawOracle(file,false),after=await rawOracle(file,true);
 assert.deepEqual(before,after,name+" embedded-only");assert.equal(before.pages.length,2);
 lines.push("ORACLE "+name+" "+JSON.stringify(before));lines.push("NO_EXTERNAL_FALLBACK_EQ true "+JSON.stringify(before.fonts));
}
await fs.writeFile(path.join(root,"space-oracle/raw-oracle.log"),lines.join("\n")+"\n");
console.log("actual frozen original parse: 5 positives / 9 pages exact prior IR, 3 negative whitespace files / 6 pages actual PDF.js raw item oracle");
