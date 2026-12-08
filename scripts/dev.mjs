import http from 'node:http';
import { readFile } from 'node:fs/promises';
import time from '../api/time.js';
import config from '../api/config.js';
import signup from '../api/signup.js';
const routes={'/api/time':time,'/api/config':config,'/api/signup':signup};
const files={'/':'index.html','/index.html':'index.html','/styles.css':'public/styles.css','/app.js':'public/app.js'};
const headers=JSON.parse(await readFile('vercel.json','utf8')).headers[0].headers;
const server=http.createServer(async(req,res)=>{
  for(const {key,value} of headers) res.setHeader(key,value.replace('; upgrade-insecure-requests',''));
  res.status=code=>{res.statusCode=code;return res;};
  res.json=value=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(value));};
  const path=new URL(req.url,'http://localhost').pathname;
  if(routes[path]){
    const chunks=[];let size=0;
    for await(const chunk of req){size+=chunk.length;if(size>4096)return res.status(413).json({error:'Request too large'});chunks.push(chunk);}
    req.body=Buffer.concat(chunks).toString();
    return routes[path](req,res);
  }
  if(path==='/portfolio.html'){res.writeHead(302,{Location:'/'});return res.end();}
  if(!files[path] || !['GET','HEAD'].includes(req.method)){res.statusCode=404;return res.end('Not found');}
  res.setHeader('Content-Type',path.endsWith('.css')?'text/css':path.endsWith('.js')?'application/javascript':'text/html');
  res.end(req.method==='HEAD'?'':await readFile(files[path]));
});
server.listen(4173,'127.0.0.1',()=>console.log('Preview: http://127.0.0.1:4173 — delivery stays disabled until production services are configured.'));
