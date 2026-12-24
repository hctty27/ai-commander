import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,root,out]=process.argv.slice(2);
const load=name=>import(pathToFileURL(path.join(upstream,'dist',name)));
const {handleStartSearch,handleGetMoreSearchResults}=await load('handlers/search-handlers.js');
const {searchManager}=await load('search-manager.js');
const cases={
  le:['你好😀',1],be:['你好😀',1],
  'malformed-le':['needle',1],'malformed-be':['needle',1],
  'bom-only':['needle',0],binary:['needle',0],
  'without-bom':['needle',0],normal:['needle',1],
};
const answers={};
try{
  for(const [key,[pattern,contextLines]] of Object.entries(cases)){
    const start=await handleStartSearch({path:path.join(root,key+'.txt'),pattern,searchType:'content',literalSearch:true,contextLines,earlyTermination:false});
    if(start.isError)throw Error(JSON.stringify(start));
    const sessionId=start.structuredContent.sessionId;
    await searchManager.waitForCompletion(sessionId);
    answers[key]=await handleGetMoreSearchResults({sessionId,offset:0,length:10});
  }
  await fs.writeFile(out,JSON.stringify(answers));
}finally{searchManager.dispose()}
process.exit(0);
