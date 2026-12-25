require('./analyzer.js');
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
