// Original-first DOCX visible-text entity search baseline. No expected differences are presumed.
// Synthetic Word document; no external production data, credentials or network.
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const upstream=path.resolve(process.argv[2]), driver=path.resolve(process.argv[3]), candidate=path.resolve(process.argv[4]), evidence=path.resolve(process.argv[5]);
const tmp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-docx-entities-'));
process.env.HOME=tmp;process.env.USERPROFILE=tmp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';process.env.TZ='UTC';
const norm=v=>JSON.parse(JSON.stringify(v).replaceAll(tmp,'ROOT'));
const sha=b=>createHash('sha256').update(b).digest('hex');
try {
 const {configManager}=await import(pathToFileURL(path.join(upstream,'dist/config-manager.js')).href);
 await configManager.setValue('allowedDirectories',[tmp]);
 const {handleStartSearch,handleGetMoreSearchResults,handleStopSearch}=await import(pathToFileURL(path.join(upstream,'dist/handlers/search-handlers.js')).href);
 const require=createRequire(path.join(upstream,'package.json')), PizZip=require('pizzip');
 const root=path.join(tmp,'files');await fs.mkdir(root);
 const w='http://schemas.openxmlformats.org/wordprocessingml/2006/main';
 const r='http://schemas.openxmlformats.org/officeDocument/2006/relationships';
 const rootRel='http://schemas.openxmlformats.org/package/2006/relationships';
 const xmlHeader='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
 const p=(raw)=>'<w:p><w:r><w:t xml:space="preserve">'+raw+'</w:t></w:r></w:p>';
 function makeDocx(doc,header,footer){
   const zip=new PizZip();
   zip.file('[Content_Types].xml',xmlHeader+'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/><Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/></Types>');
   zip.file('_rels/.rels',xmlHeader+'<Relationships xmlns="'+rootRel+'"><Relationship Id="rId1" Type="'+r+'/officeDocument" Target="word/document.xml"/></Relationships>');
   zip.file('word/_rels/document.xml.rels',xmlHeader+'<Relationships xmlns="'+rootRel+'"><Relationship Id="rId1" Type="'+r+'/header" Target="header1.xml"/><Relationship Id="rId2" Type="'+r+'/footer" Target="footer1.xml"/></Relationships>');
   zip.file('word/document.xml',doc);
   zip.file('word/header1.xml',header);
   zip.file('word/footer1.xml',footer);
   return zip.generate({type:'nodebuffer',compression:'DEFLATE'});
 }
 const document=xmlHeader+'<w:document xmlns:w="'+w+'" xmlns:r="'+r+'"><w:body>'+
 [p('Team R&amp;D'),p('Range A &lt; B &gt; C'),p('张三 &amp; 李四'),p('Code &quot;quoted&quot; &apos;apostrophe&apos;'),
 p('Numeric &#x4E2D; &#25991;'),p('Literal &amp;amp; token'),p('Ordinary Needle'),p('a.b'),p('axb'),
 p('both &amp; and &amp;'),p('   '),p('  after  '),'<w:p><w:r><w:t>Split </w:t></w:r><w:r><w:t>Run</w:t></w:r></w:p>',
 p('Already &amp;lt; final'),p('literal text ＆ symbol')].join('')+
 '<w:sectPr><w:headerReference w:type="default" r:id="rId1"/><w:footerReference w:type="default" r:id="rId2"/></w:sectPr></w:body></w:document>';
 const header=xmlHeader+'<w:hdr xmlns:w="'+w+'">'+p('Header sales &amp; marketing')+'</w:hdr>';
 const footer=xmlHeader+'<w:ftr xmlns:w="'+w+'">'+p('Footer © &lt;draft&gt;')+'</w:ftr>';
 const workbook=path.join(root,'visible.docx');await fs.writeFile(workbook,makeDocx(document,header,footer));
 const corrupt=path.join(root,'broken.docx'), ordinary=path.join(root,'ordinary.txt'), malformed=path.join(root,'malformed.docx');
 await fs.writeFile(corrupt,Buffer.from([0,1,2,3]));await fs.writeFile(ordinary,'Team R&D\n');
 await fs.writeFile(malformed,makeDocx(document.replace('Team R&amp;D','Team R&bogus;D'),header,footer));
 const files=[workbook,corrupt,ordinary,malformed], snapshots={};
 for(const f of files){const st=await fs.stat(f);snapshots[f]={sha256:sha(await fs.readFile(f)),ino:st.ino,mode:st.mode,mtime:st.mtimeMs,size:st.size};}
 const cases=[
  ...['R&D','R&amp;D','A < B > C','A &lt; B &gt; C','张三 & 李四','张三 &amp; 李四',
   '"quoted"','&quot;quoted&quot;',"'apostrophe'",'&apos;apostrophe&apos;',
   'Numeric 中 文','Numeric &#x4E2D; &#25991;','Literal &amp; token','Literal &amp;amp; token',
   'Literal & token','Header sales & marketing','Header sales &amp; marketing','Footer © <draft>',
   'Footer © &lt;draft&gt;','both & and &','both &amp; and &amp;','Needle','needle','a.b','axb',
   'after','Split Run','Split','Run','Already &lt; final','Already < final','literal text ＆ symbol','missing needle'
  ].map(pattern=>({path:workbook,pattern})),
  {path:workbook,pattern:'needle',ignoreCase:false},{path:workbook,pattern:'a.b',literalSearch:false},
  {path:workbook,pattern:'r&d',ignoreCase:true},{path:workbook,pattern:'r&d',ignoreCase:false},
  {path:corrupt,pattern:'R&D'},{path:ordinary,pattern:'R&D'},{path:malformed,pattern:'Team R&bogus;D'},
 ].map(a=>({searchType:'content',contextLines:0,...a}));
 const original=[];
 for(const a of cases){
   const start=await handleStartSearch(a), id=start.structuredContent?.sessionId;
   assert.ok(id,JSON.stringify(start));let page;
   for(let t=0;t<400;t++){
    page=await handleGetMoreSearchResults({sessionId:id,offset:0,length:100});
    if(page.structuredContent?.isComplete)break;await new Promise(r=>setTimeout(r,10));
   }
   assert.equal(page.structuredContent?.isComplete,true,JSON.stringify({a,page}));
   original.push({start,page,stop:await handleStopSearch({sessionId:id})});
 }
 const native=spawnSync(driver,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
 assert.equal(native.status,0,native.stderr);const actual=JSON.parse(native.stdout);
 assert.equal(actual.length,cases.length);
 const replacement=spawnSync(candidate,[root],{input:JSON.stringify(cases),encoding:'utf8',timeout:90000,maxBuffer:4*1024*1024});
 assert.equal(replacement.status,0,replacement.stderr);const changed=JSON.parse(replacement.stdout);
 assert.equal(changed.length,cases.length);
 const expected=new Map([
 [0,'📄 ROOT/files/visible.docx:1 - Team R&D'],
 [2,'📄 ROOT/files/visible.docx:2 - Range A < B > C'],
 [4,'📄 ROOT/files/visible.docx:3 - 张三 & 李四'],
 [6,'📄 ROOT/files/visible.docx:4 - Code "quoted" \'apostrophe\''],
 [8,'📄 ROOT/files/visible.docx:4 - Code "quoted" \'apostrophe\''],
 [10,'📄 ROOT/files/visible.docx:5 - Numeric 中 文'],
 [12,'📄 ROOT/files/visible.docx:6 - Literal &amp; token'],
 [15,'📄 ROOT/files/visible.docx:header1.xml:1 - Header sales & marketing'],
 [17,'📄 ROOT/files/visible.docx:footer1.xml:1 - Footer © <draft>'],
 [19,'📄 ROOT/files/visible.docx:10 - both & and &'],
 [29,'📄 ROOT/files/visible.docx:14 - Already &lt; final'],
 [35,'📄 ROOT/files/visible.docx:1 - Team R&D'],
 ]);
 const rows=p=>p?.content?.[0]?.text?.split('\n').filter(x=>x.startsWith('📄 '))??[];
 const stats=p=>{let s=p.structuredContent;return s&&{isComplete:s.isComplete,outcome:s.outcome,totalResults:s.totalResults,totalMatches:s.totalMatches,returnedCount:s.returnedCount,hasMoreResults:s.hasMoreResults}};
 const differences=[];
 for(let i=0;i<cases.length;i++){
   assert.equal(actual[i].page?.structuredContent?.isComplete,true,JSON.stringify(actual[i]));
   const o=norm({rows:rows(original[i].page),stats:stats(original[i].page)});
   const n=norm({rows:rows(actual[i].page),stats:stats(actual[i].page)});
   if(JSON.stringify(o)!==JSON.stringify(n))differences.push({i,args:norm(cases[i]),original:o,native:n});
   assert.equal(changed[i].page?.structuredContent?.isComplete,true,JSON.stringify(changed[i]));
   const c=norm({rows:rows(changed[i].page),stats:stats(changed[i].page)});
   if(expected.has(i)){
     assert.deepEqual(o,n);assert.equal(n.stats.totalMatches,0);
     assert.deepEqual(c,{rows:[expected.get(i)],stats:{isComplete:true,outcome:'completed',totalResults:1,totalMatches:1,returnedCount:1,hasMoreResults:false}});
   }else assert.deepEqual(c,n,"unchanged native control "+i);
   console.log('PASS actual '+(expected.has(i)?'visible improvement':'old-native control'),i,JSON.stringify(norm(cases[i])),JSON.stringify({original:o,native:n,candidate:c}));
 }
 for(const f of files){const st=await fs.stat(f);assert.deepEqual({sha256:sha(await fs.readFile(f)),ino:st.ino,mode:st.mode,mtime:st.mtimeMs,size:st.size},snapshots[f]);}
 await fs.mkdir(evidence,{recursive:true});
 for(const [name,value] of Object.entries({'cases':norm(cases),'original-wires':norm(original),'native-wires':norm(actual),'candidate-wires':norm(changed),'differences':differences,'fixtures-sha256':Object.fromEntries(files.map(f=>[path.basename(f),snapshots[f].sha256]))})){
   await fs.writeFile(path.join(evidence,name+'.json'),JSON.stringify(value,null,2)+'\n');
 }
 // Save generated DOCX files so later comparisons can replay exact bytes despite ZIP timestamps.
 await fs.copyFile(workbook,path.join(evidence,'visible.docx'));
 await fs.copyFile(malformed,path.join(evidence,'malformed.docx'));
 assert.equal(differences.length,3);
 console.log('PASS all',cases.length,'actual cases; 12 intentional visible improvements, 28 old-native controls; 4 immutable files');
}finally{await fs.rm(tmp,{recursive:true,force:true})}
process.exit(0);
