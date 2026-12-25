import fs from 'node:fs/promises';
import {getDocumentProxy,getResolvedPDFJS} from '../unpdf/dist/index.mjs';
const api=await getResolvedPDFJS();
console.log('PDF.js',api.version,api.build);
const paths=process.argv.slice(2);
for(const path of paths){
 const data=new Uint8Array(await fs.readFile(path));
 const runs=[];
 for(const noFonts of [false,true]){
  const pdf=await getDocumentProxy(data.slice(),{verbosity:0,fontExtraProperties:true,...(noFonts?{useSystemFonts:false}:{}),useWorkerFetch:false});
  try{
   const pages=[];
   const fonts={};
   for(let n=1;n<=pdf.numPages;n++){
    const p=await pdf.getPage(n);
    await p.getOperatorList();
    const t=await p.getTextContent();
    const v=p.getViewport({scale:1});
    const items=t.items.map(it=>{
      const tx=api.Util.transform(v.transform,it.transform);
      const height=Math.sqrt(tx[2]*tx[2]+tx[3]*tx[3]);let f=it.fontName;
      if(f?.startsWith('g_d')){
       const tr=pdf.transport||pdf._transport;
       const obj=tr.commonObjs.get(f);
       fonts[f]={name:obj.name,bold:!!obj.bold,italic:!!obj.italic,systemFont:!!obj.systemFontInfo};
      }
      return {...it,rounded:{x:Math.round(it.transform[4]),y:Math.round(it.transform[5]),width:Math.round(it.width),height:Math.round(it.height/height<=1?it.height:it.height/height)}};
    });
    pages.push(items)
   }
   // PDF.js document-specific font ID prefix is not meaningful across loads;
   // compare actual equality partition and first-occurrence order.
   const map=new Map; const ftable=[];
   for(const page of pages)for(const it of page){
     if(!map.has(it.fontName)){map.set(it.fontName,map.size);ftable.push(fonts[it.fontName]??null)}
     it.fontName=map.get(it.fontName)
   }
   runs.push({pages,fonts:ftable});
  }finally{await pdf.loadingTask.destroy()}
 }
 console.log('ORACLE',path,JSON.stringify(runs[0]));
 console.log('NO_EXTERNAL_FALLBACK_EQ',JSON.stringify(runs[0])===JSON.stringify(runs[1]),JSON.stringify(runs[0].fonts));
}
