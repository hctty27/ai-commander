// Frozen actual converter diagnostic stages for synthetic fixtures only.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
const upstream=path.resolve(process.argv[2]);
const specs=JSON.parse(process.argv[3]);
if(!Array.isArray(specs)||specs.length!==35) throw Error("expected 35 generated split-paragraph fixtures");
const load=name=>import(pathToFileURL(path.join(upstream,"dist",name)).href);
await load("bootstrap.js");
const {configManager}=await load("config-manager.js");
const {pdf2mdPackage}=await load("tools/pdf/lib/pdf2md.js");
const {unpdfPackage}=await load("tools/pdf/extract-images.js");
await configManager.loadConfig();
for(const pkg of [pdf2mdPackage,unpdfPackage]){
    await pkg.preload();
    if(!pkg.loaded) throw Error("frozen PDF load failed: "+pkg.name+" "+pkg.error);
}
const {parse,makeTransformations,transform}=pdf2mdPackage.load();
const req=createRequire(path.join(upstream,"package.json"));
const moduleRoot=path.join(upstream,"node_modules","@opendocsg","pdf2md");
const parseResultClass=req(path.join(moduleRoot,"lib","models","ParseResult.js"));
const unpdfReq=createRequire(path.join(moduleRoot,"package.json"));
const {getResolvedPDFJS}=unpdfReq("unpdf");
const converter=JSON.parse(await readFile(path.join(moduleRoot,"package.json"),"utf8")).version;
const unpdf=JSON.parse(await readFile(path.join(upstream,"node_modules","unpdf","package.json"),"utf8")).version;
const versions={converter,unpdf,pdfjs:(await getResolvedPDFJS()).version};
const stagesExpected=["CalculateGlobalStats","CompactLines","RemoveRepetitiveElements","VerticalToHorizontal",
    "DetectTOC","DetectHeaders","DetectListItems","GatherBlocks","DetectCodeQuoteBlocks","DetectListLevels",
    "ToTextBlocks","ToMarkdown"];
function snapshot(item){
    if(typeof item==="string")return item;
    // Never flatten by .trim() or normalize. Record exact strings and
    // layout inputs/outputs; avoid traversing arbitrary circular enums.
    const v={};
    for(const k of ["x","y","width","height","font","text","category","level","listLevel","string"]){
        if(typeof item[k]==="string"||typeof item[k]==="number")v[k]=item[k];
    }
    for(const k of ["type","format","annotation"]){
        if(item[k]!=null)v[k]=typeof item[k]==="object"?item[k].name??null:item[k];
    }
    if(Array.isArray(item.words))v.words=item.words.map(snapshot);
    if(Array.isArray(item.items))v.items=item.items.map(snapshot);
    return v;
}
function pagesView(pages){return pages.map(p=>({index:p.index,items:p.items.map(snapshot)}));}
function globalsView(g={}){
    const v={};
    for(const k of ["mostUsedHeight","mostUsedFont","mostUsedDistance","maxHeight","maxHeightFont","tocPages","headlineTypeToHeightRange"]){
        const x=g[k];if(x!==undefined)v[k]=Number.isNaN(x)?"NaN":x;
    }
    if(g.fontToFormats instanceof Map)v.fontToFormats=Array.from(g.fontToFormats.entries());
    return v;
}
async function close(doc){
    try{if(typeof doc.cleanup==="function")await doc.cleanup(false);}catch{}
    await doc.loadingTask.destroy();
}
async function parsedDoc(bytes,numbers){
    const parsed=await parse(new Uint8Array(bytes));
    if(numbers.some(i=>i<1||i>parsed.pdfDocument.numPages))throw Error("fixture page outside synthetic range");
    return {parsed,pages:parsed.pages.filter((_,i)=>numbers.includes(i+1))};
}
async function runSelection(bytes,numbers){
    // Actual dependency utility is the oracle. Separately replay the
    // same stage APIs solely for diagnostics; exact final page strings
    // must equal the real utility, then Python compares public MCP wire.
    const a=await parsedDoc(bytes,numbers);
    let out;
    try {
        const raw=pagesView(a.pages);
        const transformed=transform(a.pages,makeTransformations(a.parsed.fonts.map));
        out={raw,bodies:transformed.pages.map(p=>p.items.join("\n")+"\n")};
    } finally {await close(a.parsed.pdfDocument);}
    const b=await parsedDoc(bytes,numbers);
    try {
        const transformations=makeTransformations(b.parsed.fonts.map);
        if(JSON.stringify(transformations.map(t=>t.constructor.name))!==JSON.stringify(stagesExpected))
            throw Error("frozen stage order changed");
        let result=new parseResultClass({pages:b.pages});
        let last;
        const stages=[];
        for(const t of transformations){
            if(last)result=last.completeTransform(result);
            result=t.transform(result);
            stages.push({stage:t.constructor.name,pages:pagesView(result.pages),globals:globalsView(result.globals)});
            last=t;
        }
        const replay=result.pages.map(p=>p.items.join("\n")+"\n");
        if(JSON.stringify(replay)!==JSON.stringify(out.bodies))throw Error("stage diagnostic replay diverged");
        out.stages=stages;
        return out;
    } finally {await close(b.parsed.pdfDocument);}
}
const fixtures=[];
for(const spec of specs){
    const bytes=await readFile(spec.path);
    if(bytes.length>65536||!path.basename(spec.path).endsWith(".pdf"))throw Error("synthetic fixture bound");
    const full=spec.selections.full;
    if(!Array.isArray(full)||full.length<1||full.length>3||full.some((n,i)=>n!==i+1))throw Error("synthetic full range");
    const result={name:path.basename(spec.path),pages:full.length,sha256:createHash("sha256").update(bytes).digest("hex"),selections:{}};
    for(const [key,numbers] of Object.entries(spec.selections)){
        if(!Array.isArray(numbers)||numbers.length<1||numbers.length>3)throw Error("synthetic range bound");
        result.selections[key]=await runSelection(bytes,numbers);
    }
    fixtures.push(result);
}
await new Promise(resolve=>process.stdout.write("AIC_PDF_MARKDOWN "+JSON.stringify({versions,fixtures})+"\n",resolve));
process.exit(0);
