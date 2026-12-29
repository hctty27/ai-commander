// Test-only actual frozen PDF parser/control probe. Never touches user data.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
const upstream=path.resolve(process.argv[2]);
const specs=JSON.parse(process.argv[3]);
if(!Array.isArray(specs)||specs.length!==24)throw Error("expected 24 synthetic fixtures");
const load=name=>import(pathToFileURL(path.join(upstream,"dist",name)).href);
await load("bootstrap.js");
const {configManager}=await load("config-manager.js");
const {pdf2mdPackage}=await load("tools/pdf/lib/pdf2md.js");
const {unpdfPackage}=await load("tools/pdf/extract-images.js");
await configManager.loadConfig();
for(const pkg of [pdf2mdPackage,unpdfPackage]){
    await pkg.preload();
    if(!pkg.loaded)throw Error("frozen PDF load failed "+pkg.name+" "+pkg.error);
}
const {parse,makeTransformations,transform}=pdf2mdPackage.load();
const moduleRoot=path.join(upstream,"node_modules","@opendocsg","pdf2md");
const unpdfReq=createRequire(path.join(moduleRoot,"package.json"));
const {getResolvedPDFJS}=unpdfReq("unpdf");
const versions={
    converter:JSON.parse(await readFile(path.join(moduleRoot,"package.json"),"utf8")).version,
    unpdf:JSON.parse(await readFile(path.join(upstream,"node_modules","unpdf","package.json"),"utf8")).version,
    pdfjs:(await getResolvedPDFJS()).version,
};
function snapshot(items){
    return items.map(item=>{
        const v={};
        for(const k of ["x","y","width","height","font","text"])
            if(typeof item[k]==="string"||typeof item[k]==="number")v[k]=Number.isNaN(item[k])?"NaN":item[k];
        return v;
    });
}
async function run(bytes,numbers){
    let parsed;
    try{
        parsed=await parse(new Uint8Array(bytes));
        if(numbers.some(i=>i<1||i>parsed.pdfDocument.numPages))throw Error("range out of bounds");
        const pages=parsed.pages.filter((_,i)=>numbers.includes(i+1));
        const raw=pages.map(p=>({index:p.index,items:snapshot(p.items)}));
        const fonts=Array.from(parsed.fonts.map.entries()).map(([id,f])=>({id,name:f.name??null,bold:f.bold??null,italic:f.italic??null}));
        const output=transform(pages,makeTransformations(parsed.fonts.map));
        return {raw,fonts,bodies:output.pages.map(p=>p.items.join("\n")+"\n")};
    }catch(e){return {error:String(e)}}finally{
        if(parsed?.pdfDocument){
            try{if(typeof parsed.pdfDocument.cleanup==="function")await parsed.pdfDocument.cleanup(false);}catch{}
            await parsed.pdfDocument.loadingTask.destroy();
        }
    }
}
const fixtures=[];
for(const spec of specs){
    const bytes=await readFile(spec.path);
    if(bytes.length>65536||!path.basename(spec.path).endsWith(".pdf"))throw Error("synthetic fixture bound");
    const sel={};
    for(const [key,numbers] of Object.entries(spec.selections)){
        if(!Array.isArray(numbers)||numbers.length<1||numbers.length>3)throw Error("synthetic range bound");
        sel[key]=await run(bytes,numbers);
    }
    fixtures.push({name:path.basename(spec.path),sha256:createHash("sha256").update(bytes).digest("hex"),selections:sel});
}
await new Promise(resolve=>process.stdout.write("AIC_PDF_BLANK "+JSON.stringify({versions,fixtures})+"\n",resolve));
process.exit(0);
