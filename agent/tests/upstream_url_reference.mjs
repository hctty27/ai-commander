// Original v0.3.9 URL read reference: synthetic local HTTP server only.
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import http from 'node:http';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
const upstream=process.argv[2];assert(upstream,'Usage: node tests/upstream_url_reference.mjs /compiled/upstream [--generate-fixture]');
const temp=await fs.mkdtemp(path.join(os.tmpdir(),'aic-url-reference-'));
process.env.HOME=temp;process.env.USERPROFILE=temp;process.env.DESKTOP_COMMANDER_DISABLE_TELEMETRY='1';
const fixture=fileURLToPath(new URL('./url_read_fixture.json',import.meta.url));
const routes={
 '/text':{mime:'text/plain; charset=utf-8',body:Buffer.from('\ufeff你好\r\nhello\n')},
 '/html':{mime:'text/html',body:Buffer.from('<html><p>fixture</p></html>')},
 '/json':{mime:'application/json',body:Buffer.from('{"a":1,"b":"你好"}')},
 '/svg':{mime:'image/svg+xml',body:Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>')},
 '/png':{mime:'image/png',body:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/b9sAAAAASUVORK5CYII=','base64')},
};
const server=http.createServer((req,res)=>{
 if(req.url==='/redirect'){res.writeHead(302,{Location:'/text'});res.end();return;}
 if(req.url==='/missing'){res.writeHead(404);res.end();return;}
 const route=routes[req.url];if(!route){res.writeHead(404);res.end();return;}
 res.writeHead(200,{'Content-Type':route.mime,'Content-Length':route.body.length});res.end(route.body);
});
try{
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const base='http://127.0.0.1:'+server.address().port;
 const {readFileFromUrl}=await import(pathToFileURL(path.join(path.resolve(upstream),'dist/tools/filesystem.js')).href);
 const cases=[];
 for(const route of [...Object.keys(routes),'/redirect']){
  const r=await readFileFromUrl(base+route);
  const f=routes[route]??routes['/text'];
  cases.push({route,mime:f.mime,body:f.body.toString('base64'),expected:r.content,isImage:r.metadata?.isImage??false});
 }
 let refused=false;try{await readFileFromUrl(base+'/missing');}catch(e){refused=String(e).includes('404');}
 assert(refused);
 if(process.argv.includes('--generate-fixture'))await fs.writeFile(fixture,JSON.stringify({cases},null,2)+'\n');
 else assert.deepEqual({cases},JSON.parse(await fs.readFile(fixture,'utf8')));
 console.log('PASS actual upstream 6 URL text/image/redirect cases and HTTP failure');
}finally{await new Promise(resolve=>server.close(resolve));await fs.rm(temp,{recursive:true,force:true});}
