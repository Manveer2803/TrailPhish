const net=require('node:net');
function domain(value, allowUnderscore=false){
 if(typeof value!=='string')return null;
 const d=value.trim().toLowerCase().replace(/\.$/,'');
 if(d.length>253||!d.includes('.')||net.isIP(d))return null;
 const labels=d.split('.');
 const re=allowUnderscore?/^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i:/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
 if(labels.some(l=>!re.test(l))||!/[a-z]/i.test(labels.at(-1)))return null;
 return d;
}
function selector(value){
 if(typeof value!=='string')return null;
 const s=value.trim().toLowerCase();return s.length<=100&&s.split('.').every(l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l))?s:null;
}
function safeIndicator(kind,value){
 if(typeof value!=='string')return null;
 const v=value.trim().toLowerCase();
 if(kind==='domain')return domain(v);
 if(kind==='ip')return net.isIP(v)?v:null;
 if(kind==='hash')return /^[a-f0-9]{64}$/.test(v)?v:null;
 return null;
}
function send(res,status,body){res.setHeader('Cache-Control','no-store');res.setHeader('Content-Type','application/json; charset=utf-8');return res.status(status).json(body)}
module.exports={domain,selector,safeIndicator,send};
