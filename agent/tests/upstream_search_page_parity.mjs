import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,root,out]=process.argv.slice(2);
const load=name=>import(pathToFileURL(path.join(upstream,'dist',name)));
const {handleStartSearch,handleGetMoreSearchResults}=await load('handlers/search-handlers.js');
const {searchManager}=await load('search-manager.js');
const cases={
  normal:['needle',1,[[0,2],[2,3],[-2,1],[9,1]]],
  unicode:['😀'.repeat(60),0,[[0,1]]],
  empty:['absent-marker',0,[[0,1]]],
};
const answers={};
try{
  for(const [key,[pattern,contextLines,pages]] of Object.entries(cases)){
    const start=await handleStartSearch({path:path.join(root,'fixture.txt'),pattern,searchType:'content',literalSearch:true,contextLines,earlyTermination:false});
    if(start.isError)throw Error(JSON.stringify(start));
    const sessionId=start.structuredContent.sessionId;
    await searchManager.waitForCompletion(sessionId);
    for(let i=0;i<pages.length;i++){
      const [offset,length]=pages[i];
      answers[key+i]=await handleGetMoreSearchResults({sessionId,offset,length});
    }
  }
  await fs.writeFile(out,JSON.stringify(answers));
}finally{searchManager.dispose()}
process.exit(0);
