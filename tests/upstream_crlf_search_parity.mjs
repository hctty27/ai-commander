import path from 'node:path';
import fs from 'node:fs/promises';
import {pathToFileURL} from 'node:url';
const [upstream,root,out,casesJson]=process.argv.slice(2);
const load=name=>import(pathToFileURL(path.join(upstream,'dist',name)));
const {handleStartSearch,handleGetMoreSearchResults}=await load('handlers/search-handlers.js');
const {searchManager}=await load('search-manager.js');
const cases=JSON.parse(casesJson);
const answers={};
try{
  for(const [key,[pattern,contextLines,literalSearch,maxResults]] of Object.entries(cases)){
    const start=await handleStartSearch({path:path.join(root,key+'.txt'),pattern,searchType:'content',literalSearch,contextLines,earlyTermination:false,...(maxResults===undefined?{}:{maxResults})});
    if(start.isError)throw Error(JSON.stringify(start));
    const sessionId=start.structuredContent.sessionId;
    await searchManager.waitForCompletion(sessionId);
    answers[key]=await handleGetMoreSearchResults({sessionId,offset:0,length:10});
  }
  const early=await handleStartSearch({path:root,pattern:'crlf-literal.txt',searchType:'files',earlyTermination:true});
  if(early.isError)throw Error(JSON.stringify(early));
  await searchManager.waitForCompletion(early.structuredContent.sessionId);
  answers.early=await handleGetMoreSearchResults({sessionId:early.structuredContent.sessionId,offset:0,length:10});
  await fs.writeFile(out,JSON.stringify(answers));
}finally{searchManager.dispose()}
process.exit(0);
