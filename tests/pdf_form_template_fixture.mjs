// Generate two actual pdf-lib embedded templates using the frozen
// upstream's installed PDF-lib 1.17.1. Only synthetic text/geometry.
import path from "node:path";
import { createRequire } from "node:module";
import { writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
const upstream=path.resolve(process.argv[2]), root=path.resolve(process.argv[3]);
const require=createRequire(path.join(upstream,"package.json"));
const {PDFDocument,StandardFonts,PDFRawStream,PDFDict,decodePDFRawStream}=require("pdf-lib");
const specimens=[
    {name:"embedded-invoice.pdf", x:12,y:14,scale:.95, rows:[
        ["Service invoice",72,710,18,true],
        ["Invoice reference: SAMPLE-203",72,675,12,false],
        ["Date: 27 December 2026",72,657,12,false],
        ["Item: local template verification",72,621,12,false],
        ["Amount due: 1234 dollars",72,585,12,true],
    ]},
    {name:"embedded-maintenance.pdf",x:24,y:20,scale:.8,rows:[
        ["Maintenance report",84,705,18,true],
        ["Job identifier: R-482",84,669,12,false],
        ["Site: local test rack",84,651,12,false],
        ["Inspection: wiring and fan",84,615,12,false],
        ["Result: all checks clear",84,579,12,true],
    ]},
];
for(const specimen of specimens){
    const source=await PDFDocument.create({updateMetadata:false});
    const f=await source.embedFont(StandardFonts.Helvetica);
    const bold=await source.embedFont(StandardFonts.HelveticaBold);
    const page=source.addPage([612,792]);
    for(const [label,x,y,size,strong] of specimen.rows){
        page.drawText(label,{x,y,size,font:strong?bold:f});
    }
    await source.save({useObjectStreams:false});
    const target=await PDFDocument.create({updateMetadata:false});
    const embedded=await target.embedPage(page);
    const p=target.addPage([612,792]);
    p.drawPage(embedded,{x:specimen.x,y:specimen.y,xScale:specimen.scale,yScale:specimen.scale});
    const bytes=await target.save({useObjectStreams:false});
    if(bytes.length>65536)throw Error("embedded template fixture byte limit");
    const {name}=specimen;
    await writeFile(path.join(root,name),bytes,{mode:0o640});
    console.log("PDF_LIB_FIXTURE "+JSON.stringify({name,sha256:createHash("sha256").update(bytes).digest("hex"),version:require("pdf-lib/package.json").version}));
    const loaded=await PDFDocument.load(bytes,{updateMetadata:false});
    for(const [ref, object] of loaded.context.enumerateIndirectObjects()){
        if(object instanceof PDFRawStream){
            const decoded=decodePDFRawStream(object).decode();
            if(decoded.length>8192) throw Error("synthetic stream diagnostic limit");
            console.log("PDF_LIB_STREAM "+JSON.stringify({name,ref:String(ref),dictionary:String(object.dict),operations:Buffer.from(decoded).toString("ascii")}));
        }else if(object instanceof PDFDict){
            const dictionary=String(object);
            if(dictionary.length>8192)throw Error("synthetic dictionary diagnostic limit");
            console.log("PDF_LIB_DICT "+JSON.stringify({name,ref:String(ref),dictionary}));
        }
    }
}
