// Actual published ExcelJS 4.4.0 bundle, with SHA256 verified here.
// Bundle was recovered from the frozen npm lock SHA512:
// XctvKaEMaj1Ii9oDOqbW/6e1gXknSY4g/aLCDicOXqBE4M0nRWkUu0PTp++UPNzoFY12BNHMfs/VadKIS6llvg==
// Usage: node tests/excel_escape_reference.cjs bundle.cjs fixture.xlsx output.json [column_count]
// This invokes Workbook.xlsx.load, then exact frozen original worksheet value
// conversion, not the full DesktopCommanderMCP FileHandler wrapper.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const [bundle,fixture,output,columns="19"]=process.argv.slice(2);
assert.equal(createHash('sha256').update(fs.readFileSync(bundle)).digest('hex'),'7e49da68588e250dbb8bba190d2caa8ab3787cc0284bda1d8b2f805c4df742c9');
const ExcelJS=require(path.resolve(bundle));
(async()=>{
 const book=new ExcelJS.Workbook();await book.xlsx.load(fs.readFileSync(fixture));
 const s=book.getWorksheet('Escapes'),values=[];
 for(let c=1;c<=Number(columns);c++){
  const raw=s.getCell(1,c).value;let value=null;
  if(raw!=null){
   if(typeof raw==='object'){
    if('result' in raw)value=raw.result??null;
    else if('richText' in raw)value=raw.richText.map(rt=>rt.text).join('');
    else if('text' in raw)value=raw.text;
    else if(raw instanceof Date)value=raw.toISOString();
    else value=String(raw);
   }else value=raw;
  }
  console.log(s.getCell(1,c).address,JSON.stringify(raw),'->',JSON.stringify(value));
  values.push(value);
 }
 fs.writeFileSync(output,JSON.stringify(values)+"\n");
})().catch(e=>{console.error(e);process.exitCode=1});
