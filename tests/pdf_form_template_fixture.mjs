// Generate an actual common PDF-lib embedded-page template fixture.
// Only synthetic input, no external files/fonts/network.
import path from "node:path";
import { createRequire } from "node:module";
import { writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
const upstream=path.resolve(process.argv[2]), root=path.resolve(process.argv[3]);
const require=createRequire(path.join(upstream,"package.json"));
const {PDFDocument,StandardFonts,PDFRawStream,decodePDFRawStream}=require("pdf-lib");
const source=await PDFDocument.create({updateMetadata:false});
const f=await source.embedFont(StandardFonts.Helvetica);
const bold=await source.embedFont(StandardFonts.HelveticaBold);
const page=source.addPage([612,792]);
page.drawText("Service invoice", {x:72,y:710,size:18,font:bold});
page.drawText("Invoice reference: SAMPLE-203", {x:72,y:675,size:12,font:f});
page.drawText("Date: 27 December 2026", {x:72,y:657,size:12,font:f});
page.drawText("Item: local template verification", {x:72,y:621,size:12,font:f});
page.drawText("Amount due: 1234 dollars", {x:72,y:585,size:12,font:bold});
await source.save({useObjectStreams:false});
const target=await PDFDocument.create({updateMetadata:false});
const embedded=await target.embedPage(page);
const p=target.addPage([612,792]);
p.drawPage(embedded,{x:12,y:14,xScale:.95,yScale:.95});
const bytes=await target.save({useObjectStreams:false});
if(bytes.length>65536)throw Error("embedded template fixture byte limit");
const name="embedded-invoice.pdf";
await writeFile(path.join(root,name),bytes,{mode:0o640});
console.log("PDF_LIB_FIXTURE "+JSON.stringify({name,sha256:createHash("sha256").update(bytes).digest("hex"),version:require("pdf-lib/package.json").version}));

const loaded=await PDFDocument.load(bytes,{updateMetadata:false});
for(const [ref, object] of loaded.context.enumerateIndirectObjects()){
    if(object instanceof PDFRawStream){
        const decoded=decodePDFRawStream(object).decode();
        if(decoded.length>8192) throw Error("synthetic stream diagnostic limit");
        console.log("PDF_LIB_STREAM "+JSON.stringify({ref:String(ref),dictionary:String(object.dict),operations:Buffer.from(decoded).toString("ascii")}));
    }
}
