require('./public/analyzer.js');
const assert = require('node:assert/strict');
(async()=>{
 const high=await TrailPhish.analyze('From: a@example.test\r\nReply-To: b@other.test\r\nSubject: Action required\r\nAuthentication-Results: mx.example.test; spf=fail; dkim=pass; dmarc=fail\r\nContent-Type: multipart/mixed; boundary="abc"\r\n\r\n--abc\r\nContent-Type: text/plain\r\n\r\nhttp://192.0.2.42/login\r\n--abc\r\nContent-Type: application/octet-stream; name="sample.pdf.exe"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename="sample.pdf.exe"\r\n\r\nSGVsbG8=\r\n--abc--');
 assert(high.score>=65); assert.equal(high.auth.dmarc.status,'fail'); assert.equal(high.links.length,1); assert.equal(high.attachments.length,1); assert.equal(high.attachments[0].hash,'185f8db32271fe25f561a6fc938b2e264306ec304eda518007d1764826381969');
 const clean=await TrailPhish.analyze('From: a@example.test\nSubject: Hello\nAuthentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n\nHello!');
 assert.equal(clean.score,0);
 const conflict=await TrailPhish.analyze('From: a@example.test\nAuthentication-Results: mx; spf=pass\nAuthentication-Results: other; spf=fail');
 assert.equal(conflict.auth.spf.status,'conflicting');
 console.log('TrailPhish analyzer checks passed.');
})().catch(e=>{console.error(e);process.exit(1)});
(async()=>{
 const {domain,selector,safeIndicator}=require('./lib/validate.cjs');
 assert.equal(domain('EXAMPLE.COM.'),'example.com');assert.equal(domain('https://example.com'),null);assert.equal(domain('127.0.0.1'),null);assert.equal(selector('selector1'),'selector1');assert.equal(selector('bad/selector'),null);
 assert.equal(safeIndicator('hash','A'.repeat(64)),'a'.repeat(64));assert.equal(safeIndicator('ip','192.0.2.1'),'192.0.2.1');assert.equal(safeIndicator('domain','abc@example.com'),null);
 const dns=require('./api/dns.js'),rep=require('./api/reputation.js');
 function response(){return {code:0,data:null,setHeader(){},status(n){this.code=n;return this},json(v){this.data=v;return this}}}
 const real=global.fetch;let calls=[];
 try{
  global.fetch=async(url,opts)=>{
   calls.push(String(url)); const u=new URL(url);
   if(u.hostname==='dns.google')return {ok:true,json:async()=>({Status:0,AD:true,Answer:[{name:u.searchParams.get('name'),type:16,TTL:60,data:'"v=spf1 -all"'}]})};
   if(u.hostname==='www.virustotal.com')return {ok:true,json:async()=>({data:{attributes:{last_analysis_stats:{malicious:1,harmless:50}}}})};
   throw Error('Unexpected host');
  };
  let r=response();await dns({method:'POST',body:{domain:'https://evil.example'}},r);assert.equal(r.code,400);assert.equal(calls.length,0);
  r=response();await dns({method:'POST',body:{domain:'example.com',selector:'selector1'}},r);assert.equal(r.code,200);assert.equal(calls.length,6);assert.equal(r.data.results[0].records.length,1);
  delete process.env.VIRUSTOTAL_API_KEY;delete process.env.TRAILPHISH_ANALYST_TOKEN;
  r=response();await rep({method:'POST',body:{},headers:{}},r);assert.equal(r.code,503);
  process.env.VIRUSTOTAL_API_KEY='mock';process.env.TRAILPHISH_ANALYST_TOKEN='mock-analyst-token-24-characters';
  r=response();await rep({method:'POST',body:{kind:'domain',indicator:'example.com',consent:true},headers:{}},r);assert.equal(r.code,401);assert.equal(calls.length,6);
  r=response();await rep({method:'POST',body:{kind:'domain',indicator:'example.com'},headers:{'x-analyst-token':process.env.TRAILPHISH_ANALYST_TOKEN}},r);assert.equal(r.code,400);assert.equal(calls.length,6);
  r=response();await rep({method:'POST',body:{kind:'domain',indicator:'example.com',consent:true},headers:{'x-analyst-token':process.env.TRAILPHISH_ANALYST_TOKEN}},r);assert.equal(r.code,200);assert.equal(r.data.stats.malicious,1);assert.equal(calls.length,7);
  console.log('DNS and reputation endpoint mocked tests passed.');
 }finally{global.fetch=real;delete process.env.VIRUSTOTAL_API_KEY;delete process.env.TRAILPHISH_ANALYST_TOKEN}
})().catch(e=>{console.error(e);process.exit(1)});
