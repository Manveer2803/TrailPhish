/* TrailPhish: untrusted email is analyzed as text, never rendered or fetched. */
const MAX=12*1024*1024;
const decodeUtf8 = b => new TextDecoder().decode(b);
function bytes(s){return new TextEncoder().encode(s)}
function b64(s){try{return Uint8Array.from(atob(s.replace(/\s/g,'')),c=>c.charCodeAt(0))}catch{return null}}
function qp(s){s=s.replace(/=\r?\n/g,'');const out=[];for(let i=0;i<s.length;i++){if(s[i]==='='&&/^[0-9a-f]{2}$/i.test(s.slice(i+1,i+3))){out.push(parseInt(s.slice(i+1,i+3),16));i+=2}else out.push(...bytes(s[i]))}return Uint8Array.from(out)}
function decodeHeader(s=''){return s.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi,(_,charset,kind,part)=>{const data=kind.toLowerCase()==='b'?b64(part):qp(part.replace(/_/g,' '));try{return data?new TextDecoder(charset).decode(data):part}catch{return data?decodeUtf8(data):part}})}
function splitMail(s){const m=/\r?\n\r?\n/.exec(s);return m?[s.slice(0,m.index),s.slice(m.index+m[0].length)]:[s,'']}
function headers(s){const arr=[];s.replace(/\r\n/g,'\n').split('\n').forEach(line=>{if(/^\s/.test(line)&&arr.length){arr[arr.length-1].value+=' '+line.trim();return}const m=/^([^:\s]+):\s*(.*)$/.exec(line);if(m)arr.push({name:m[1],value:m[2]})});return arr}
const field=(h,n)=>h.find(x=>x.name.toLowerCase()===n)?.value||'';
const fields=(h,n)=>h.filter(x=>x.name.toLowerCase()===n).map(x=>x.value);
function param(s,n){const m=new RegExp('(?:^|;)\\s*'+n+'\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))','i').exec(s);return m?(m[1]??m[2]):''}
function filename(s,n){const enc=param(s,n+'\\*');if(enc){try{return decodeURIComponent(enc.replace(/^[^']*'[^']*'/,''))}catch{return enc}}return decodeHeader(param(s,n))}
const addr=s=>{const m=s.match(/<([^<>]+@[^<>]+)>/)||s.match(/([\w.!#$%&'*+/=?^_`{|}~-]+@[\w.-]+)/);return m?m[1].trim().toLowerCase():''};
const domain=s=>addr(s).split('@')[1]||'';
const defang=s=>s.replace(/^https:/i,'hxxps:').replace(/^http:/i,'hxxp:').replace(/\./g,'[.]');
const htmlEntities=s=>s.replace(/&(?:amp|lt|gt|quot|apos|#39|#x[0-9a-f]+|#\d+);/gi,q=>{const named={'&amp;':'&','&lt;':'<','&gt;':'>','&quot;':'"','&apos;':"'",'&#39;':"'"};if(named[q.toLowerCase()]!==undefined)return named[q.toLowerCase()];try{return String.fromCodePoint(q[2].toLowerCase()==='x'?parseInt(q.slice(3,-1),16):parseInt(q.slice(2,-1),10))}catch{return q}});
const extDanger=new Set(['exe','scr','bat','cmd','com','msi','js','jse','vbs','vbe','ps1','hta','lnk','iso','img','dll','chm','wsf']);
const extMacro=new Set(['docm','xlsm','pptm','xlam','dotm','xlsb']);
const archives=new Set(['zip','rar','7z','gz','tar']);
async function sha256(b){if(!b||!globalThis.crypto?.subtle)return null;const hash=await crypto.subtle.digest('SHA-256',b);return Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('')}
function authResult(h,mechanism){
 const reports=fields(h,'authentication-results');
 let matches=reports.flatMap(s=>Array.from(s.matchAll(new RegExp('(?:^|[;\\s])'+mechanism+'\\s*=\\s*([a-z]+)','gi')),m=>m[1].toLowerCase()));
 let evidence=reports;
 if(mechanism==='spf'&&!matches.length){const spf=fields(h,'received-spf');matches=spf.map(s=>s.trim().match(/^([a-z]+)/i)?.[1]?.toLowerCase()).filter(Boolean);evidence=spf;}
 return {status:matches.length?[...new Set(matches)].length>1?'conflicting':matches[0]:'unknown',evidence:evidence.join('\n'),source:reports.length?'Authentication-Results':evidence.length?'Received-SPF':'Not reported'};
}
function splitMultipart(body,boundary){const lines=body.replace(/\r\n/g,'\n').split('\n');let current=null;const parts=[];for(const line of lines){if(line.trimEnd()==='--'+boundary||line.trimEnd()==='--'+boundary+'--'){if(current!==null)parts.push(current.join('\n'));current=line.trimEnd().endsWith('--')&&line.trimEnd()==='--'+boundary+'--'?null:[];if(line.trimEnd()==='--'+boundary+'--')break;}else if(current!==null)current.push(line)}if(current?.length)parts.push(current.join('\n'));return parts}
async function walk(h,body,data,depth=0){
 if(depth>15||data.parts++>200){data.warnings.push('MIME parsing limit reached; some parts omitted.');return}
 const content=field(h,'content-type')||'text/plain', type=content.split(';')[0].trim().toLowerCase(), disp=field(h,'content-disposition'), encoding=field(h,'content-transfer-encoding').toLowerCase().trim();
 const boundary=param(content,'boundary');
 if(type.startsWith('multipart/')&&boundary){const parts=splitMultipart(body,boundary);if(!parts.length)data.warnings.push('Multipart boundary could not be parsed.');for(const part of parts){const [p,b]=splitMail(part);await walk(headers(p),b,data,depth+1)}return}
 const name=filename(disp,'filename')||filename(content,'name');
 const isAttachment=!!name||/^attachment\b/i.test(disp)||(!type.startsWith('text/')&&type!=='message/rfc822');
 const decoded=encoding==='base64'?b64(body):encoding==='quoted-printable'?qp(body):bytes(body);
 if(!decoded){data.warnings.push('A MIME part had invalid base64 encoding.');}
 if(isAttachment||type==='message/rfc822'){
   const fname=name||'(unnamed attachment)', ext=fname.toLowerCase().split('.').pop();const reasons=[];
   if(extDanger.has(ext))reasons.push('Executable or script extension');
   if(extMacro.has(ext))reasons.push('Macro-capable Office format');
   if(archives.has(ext))reasons.push('Archive; contents not inspected');
   if(/\.(pdf|docx?|xlsx?|jpg|png|txt)\.[^.]+$/i.test(fname))reasons.push('Double extension');
   if(/[\u202a-\u202e\u2066-\u2069]/.test(fname))reasons.push('Bidirectional control character');
   if(decoded?.[0]===0x4d&&decoded?.[1]===0x5a)reasons.push('Windows executable file signature');
   data.attachments.push({name:fname,type,encoding:encoding||'unspecified',size:decoded?.length??null,hash:encoding==='base64'||encoding==='quoted-printable'?await sha256(decoded):null,reasons,status:reasons.some(r=>/Executable|signature|Double|Bidirectional/i.test(r))?'high':reasons.length?'review':'unknown'});
   return;
 }
 if(type.startsWith('text/')&&decoded){
  let contentText;try{contentText=new TextDecoder(param(content,'charset')||'utf-8').decode(decoded)}catch{contentText=decodeUtf8(decoded)}
  data.texts.push({type,text:contentText})
 }
}
const shorteners=new Set(['bit.ly','tinyurl.com','t.co','ow.ly','is.gd','cutt.ly','rb.gy','rebrand.ly']);
const suspiciousWords=/\b(verify your|urgent|immediately|password expires?|account suspended|wire transfer|gift cards?|payment required|reset your password|confirm your identity|action required)\b/gi;
function collectLinks(texts){
 const found=new Map();
 for(const {type,text} of texts){
  const decoded=type==='text/html'?htmlEntities(text):text;
  const links=[...decoded.matchAll(/https?:\/\/[^\s<>"'`]+/gi)].map(m=>m[0].replace(/[.,;!?)\]]+$/,''));
  if(type==='text/html'){for(const m of decoded.matchAll(/\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))/gi)){const v=m[1]??m[2]??m[3];if(/^https?:\/\//i.test(v))links.push(v)}}
  for(const value of links){if(found.size>=500)break;try{const u=new URL(value);if(!['http:','https:'].includes(u.protocol))continue;const host=u.hostname.toLowerCase(),reasons=[];
    if(u.protocol==='http:')reasons.push('Unencrypted HTTP');
    if(u.username||u.password)reasons.push('URL contains user information');
    if(/^\d{1,3}(\.\d{1,3}){3}$/.test(host)||host.startsWith('['))reasons.push('IP address used as hostname');
    if(host.includes('xn--'))reasons.push('Internationalized (punycode) domain');
    if(shorteners.has(host))reasons.push('URL shortening service');
    if(host.split('.').length>5)reasons.push('Deeply nested subdomains');
    if(value.length>180)reasons.push('Unusually long URL');
    if(!found.has(u.href))found.set(u.href,{url:defang(value),host:defang(host),reasons,status:reasons.some(r=>/user information|IP address/.test(r))?'high':reasons.length?'review':'unknown'});
  }catch{}}
 }
 return [...found.values()];
}
async function analyze(raw){
 if(typeof raw!=='string'||!raw.trim())throw Error('Paste email headers or upload an .eml message.');
 if(bytes(raw).length>MAX)throw Error('Email exceeds the 12 MB analysis limit.');
 const [head,body]=splitMail(raw);const h=headers(head);if(!h.length)throw Error('No valid email headers found. Use an RFC-style message or pasted internet headers.');
 const data={attachments:[],texts:[],warnings:[],parts:0};
 await walk(h,body,data);
 const auth=Object.fromEntries(['spf','dkim','dmarc'].map(k=>[k,authResult(h,k)]));
 const sender=decodeHeader(field(h,'from')),reply=decodeHeader(field(h,'reply-to')),ret=field(h,'return-path'),subject=decodeHeader(field(h,'subject'))||'(no subject)';
 const findings=[];const add=(level,title,detail,points)=>findings.push({level,title,detail,points});
 for(const [k,a] of Object.entries(auth)){
  if(['fail','softfail','permerror'].includes(a.status))add(k==='dmarc'?'high':'review',k.toUpperCase()+' reported '+a.status,'Reported by the message; not independently verified.',k==='dmarc'?25:k==='spf'?15:12);
  else if(a.status==='conflicting')add('review',k.toUpperCase()+' reports conflict','Review which receiving mail server added the trusted result.',12);
  else if(a.status!=='pass')add('info',k.toUpperCase()+' not confirmed','No passing authentication result available. Status: '+a.status+'.',0);
 }
 if(domain(sender)&&domain(reply)&&domain(sender)!==domain(reply))add('review','Reply-To differs from From',domain(sender)+' vs '+domain(reply),15);
 if(domain(sender)&&domain(ret)&&domain(sender)!==domain(ret))add('info','Return-Path differs from From','May be legitimate for delegated mail services; investigate alignment if relevant.',0);
 const links=collectLinks(data.texts);
 for(const l of links.filter(l=>l.reasons.length).slice(0,10))add(l.status==='high'?'high':'review','URL indicator: '+l.host,l.reasons.join('; '),l.status==='high'?20:7);
 for(const a of data.attachments.filter(a=>a.reasons.length).slice(0,10))add(a.status==='high'?'high':'review','Attachment indicator: '+a.name,a.reasons.join('; '),a.status==='high'?25:10);
 const phraseText=subject+' '+data.texts.map(t=>t.text.replace(/<[^>]*>/g,' ')).join(' ');
 const phrases=[...new Set((phraseText.match(suspiciousWords)||[]).map(x=>x.toLowerCase()))];
 if(phrases.length)add('review','Social-engineering language',phrases.join(', '),Math.min(15,phrases.length*5));
 if(!sender)add('info','Missing From header','Sender identity cannot be established.',0);
 const score=Math.min(100,findings.reduce((s,f)=>s+f.points,0));
 const risk=score>=65?'High':score>=30?'Elevated':score>0?'Review':'No scored indicators';
 return {score,risk,findings:findings.sort((a,b)=>b.points-a.points),auth,headers:h,received:fields(h,'received'),links,attachments:data.attachments,subject,from:sender||'(not supplied)',to:decodeHeader(field(h,'to'))||'(not supplied)',reply:reply||'(not supplied)',returnPath:ret||'(not supplied)',date:field(h,'date')||'(not supplied)',messageId:field(h,'message-id')||'(not supplied)',warnings:[...new Set(data.warnings)],analyzedAt:new Date().toISOString(),textParts:data.texts.length,raw};
}
globalThis.TrailPhish={analyze,defang,MAX};
