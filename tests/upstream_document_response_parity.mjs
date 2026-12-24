import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,root,out,xfile]=process.argv.slice(2);
const {handleEditBlock}=await import(pathToFileURL(path.join(upstream,'dist/tools/edit.js')));
const xref=JSON.parse(await fs.readFile(xfile,'utf8'));
const all={};
for(const origin of ['ui','llm']){
  const file=ext=>path.join(root,origin+'.'+ext);
  all[origin+'-docx']=await handleEditBlock({file_path:file('docx'),old_string:'old XML',new_string:'new XML',origin});
  all[origin+'-xlsx']=await handleEditBlock({file_path:file('xlsx'),...xref.edits[0],origin});
  all[origin+'-pdf']=await handleEditBlock({file_path:file('pdf'),range:'pages',content:[{type:'delete',pageIndexes:[1]}],options:{outputPath:path.join(root,origin+'-out.pdf')},origin});
  all[origin+'-inplace']=await handleEditBlock({file_path:path.join(root,origin+'-inplace.pdf'),range:'pages',content:[{type:'delete',pageIndexes:[1]}],origin});
}
await fs.writeFile(out,JSON.stringify(all));
process.exit(0);
