import path from 'node:path';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
const [mode,upstream,...args]=process.argv.slice(2);
if(mode==='fixture'){
  const require=createRequire(path.join(upstream,'package.json'));
  const sharp=require('sharp');
  const src=()=>sharp({create:{width:2,height:2,channels:3,background:{r:20,g:120,b:200}}});
  const jpeg=await src().jpeg().toBuffer();
  const progressive=await src().jpeg({progressive:true}).toBuffer();
  const webp=await src().webp({lossless:true}).toBuffer();
  const lossy=await src().webp({quality:80}).toBuffer();
  const gif=await src().gif().toBuffer();
  const chunk=(type,b)=>{
    const n=Buffer.alloc(4);n.writeUInt32LE(b.length);
    return Buffer.concat([Buffer.from(type),n,b,b.length%2?Buffer.alloc(1):Buffer.alloc(0)]);
  };
  const vp8l=webp.subarray(12);
  if(vp8l.toString('ascii',0,4)!=='VP8L')throw Error('expected still lossless WebP chunk');
  const vp8x=Buffer.alloc(10);vp8x[0]=2;vp8x[4]=1;vp8x[7]=1;
  const anim=Buffer.alloc(6);
  const frame=Buffer.alloc(16);frame[6]=1;frame[9]=1;frame[12]=50;
  const payload=Buffer.concat([Buffer.from('WEBP'),chunk('VP8X',vp8x),chunk('ANIM',anim),chunk('ANMF',Buffer.concat([frame,vp8l])),chunk('ANMF',Buffer.concat([frame,vp8l]))]);
  const len=Buffer.alloc(4);len.writeUInt32LE(payload.length);
  const animated=Buffer.concat([Buffer.from('RIFF'),len,payload]);
  const result=Object.fromEntries(Object.entries({jpeg,progressive,webp,lossy,gif,animated}).map(([key,val])=>[key,val.toString('base64')]));
  await fs.writeFile(args[0],JSON.stringify(result));
  console.log('IMAGE_FIXTURE '+JSON.stringify(result));
}else{
  const [root,casesFile,out]=args;
  const {handleWriteFile}=await import(pathToFileURL(path.join(upstream,'dist/handlers/filesystem-handlers.js')));
  const cases=JSON.parse(await fs.readFile(casesFile,'utf8'));
  const responses={};
  for(const [name,[content,mode]] of Object.entries(cases)){
    const arg={path:path.join(root,name),content};
    if(mode!==null)arg.mode=mode;
    responses[name]=await handleWriteFile(arg);
  }
  await fs.writeFile(out,JSON.stringify(responses));
  process.exit(0);
}
