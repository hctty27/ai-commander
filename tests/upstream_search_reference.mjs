// Actual frozen Desktop Commander search handler vs capability-restricted Rust implementation.
// Usage: node tests/upstream_search_reference.mjs /path/to/upstream target/debug/examples/search_reference
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), driver=path.resolve(process.argv[3]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-search-ref-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {handleStartSearch,handleGetMoreSearchResults,handleStopSearch}=await import(pathToFileURL(path.join(upstream,'dist/handlers/search-handlers.js')).href);
 const root=path.join(tmp,'files');await fs.mkdir(root);await fs.mkdir(path.join(root,'.git'));await fs.mkdir(path.join(root,'src'));await fs.mkdir(path.join(root,'.hidden-dir'));await fs.mkdir(path.join(root,'ignored-dir'));
 for(const [f,v] of Object.entries({'A.ts':'before\n first NEEDLE here\n  needle two\n next \nlast\n','src/a.ts':'needle\n','src/blocked.ts':'needle\n','.hidden-dir/a.ts':'needle\n','ignored-dir/a.ts':'needle\n','note.txt':'needle\n','.hidden.txt':'needle\n','ignored.ts':'needle\n','.gitignore':'ignored.ts\nignored-dir/\nsrc/blocked.ts\n','x[1].txt':'needle\n','otherA.ts':'needle\n','literal.txt':'a.b and axb\n','long.txt':'x'.repeat(150)+'\n'}))await fs.writeFile(path.join(root,f),v);
 const cases=[
  {pattern:'*.ts'},
  {pattern:'A.ts',earlyTermination:false},
  {pattern:'A.ts',ignoreCase:false,earlyTermination:false},
  {pattern:'*.ts',filePattern:'src/*.ts|!ignored.ts'},
  {pattern:'A',filePattern:'*.ts'},
  {pattern:'x[1].txt',literalSearch:true},
  {pattern:'needle',searchType:'content',contextLines:1,filePattern:'*.ts|*.txt|!ignored.ts'},
  {pattern:'needle',searchType:'content',contextLines:1,maxResults:1,path:path.join(root,'A.ts')},
  {pattern:'needle',searchType:'content',contextLines:1,path:path.join(root,'A.ts')},
  {pattern:'*',includeHidden:true},
  {pattern:'needle',searchType:'content',contextLines:0},
  {pattern:'needle',searchType:'content',contextLines:0,ignoreCase:false},
  {pattern:'a.b',searchType:'content',literalSearch:true,contextLines:0,path:path.join(root,'literal.txt')},
  {pattern:'a.b',searchType:'content',literalSearch:false,contextLines:0,path:path.join(root,'literal.txt')},
  {pattern:'x+',searchType:'content',contextLines:0,path:path.join(root,'long.txt')},
  {pattern:'not-present',searchType:'content',contextLines:0},
  {pattern:'.hidden-dir/*.ts'},
  {pattern:'ignored-dir/*.ts'},
  {pattern:'needle',searchType:'content',contextLines:0,path:path.join(root,'src')},
  {pattern:'wrong-name',path:path.join(root,'A.ts')},
  {pattern:'needle',searchType:'content',contextLines:0,path:path.join(root,'A.ts'),filePattern:'*.txt'},
  {pattern:'[',searchType:'content'},
 ].map(a=>({path:root,...a}));
 const native=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024});
 assert.equal(native.status,0,native.stderr);const actual=JSON.parse(native.stdout);
 const rows=(p)=>p?.content?.[0]?.text?.split('\n').filter(x=>x.startsWith('📄 ')||x.startsWith('📁 ')||x.startsWith('   '))??[];
 const stats=(p)=>{const s=p.structuredContent;return s&&{isComplete:s.isComplete,outcome:s.outcome,totalResults:s.totalResults,totalMatches:s.totalMatches,returnedCount:s.returnedCount,hasMoreResults:s.hasMoreResults}};
 for(let i=0;i<cases.length;i++){
  const a=cases[i],start=await handleStartSearch(a),id=start.structuredContent?.sessionId;
  if(a.pattern==='['){assert.ok(actual[i].start.isError||actual[i].page?.isError);let failure=start;if(id&&!start.isError){for(let t=0;t<100;t++){failure=await handleGetMoreSearchResults({sessionId:id,offset:0,length:10});if(failure.isError)break;await new Promise(r=>setTimeout(r,10))}}assert.ok(failure.isError);console.log('PASS upstream invalid regex failure');continue}
  assert.ok(id,JSON.stringify(start));let p;
  for(let t=0;t<300;t++){p=await handleGetMoreSearchResults({sessionId:id,offset:0,length:100});if(p.structuredContent?.isComplete)break;await new Promise(r=>setTimeout(r,10))}
  const b=actual[i];
  assert.deepEqual(stats(b.page),stats(p),JSON.stringify({a,native:b.page,original:p}));
  assert.deepEqual(rows(b.page).sort(),rows(p).sort(),JSON.stringify({a,native:b.page,original:p}));
  const tail=await handleGetMoreSearchResults({sessionId:id,offset:-3,length:1});
  assert.deepEqual(stats(b.tail),stats(tail),JSON.stringify({a,tail,native:b.tail}));
  assert.deepEqual(rows(b.tail),rows(b.page).slice(-3)); // tail uses actual native order
  const second=await handleGetMoreSearchResults({sessionId:id,offset:1,length:2});
  assert.deepEqual(stats(b.second),stats(second));
  assert.deepEqual(rows(b.second),rows(b.page).slice(1,3));
  if(a.path!==root&&!a.path.endsWith('/src')){assert.deepEqual(rows(b.page),rows(p));assert.deepEqual(rows(b.tail),rows(tail));assert.deepEqual(rows(b.second),rows(second))}
  const stop=await handleStopSearch({sessionId:id});assert.match(stop.content[0].text,/terminated successfully/);assert.match(b.stop.content[0].text,/terminated successfully/);
  console.log('PASS upstream search',JSON.stringify(a).replaceAll(root,'ROOT'));
 }
}finally{await fs.rm(tmp,{recursive:true,force:true});}
process.exit(0);
