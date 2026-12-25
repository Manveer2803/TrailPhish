const $=s=>document.querySelector(s), $$=s=>[...document.querySelectorAll(s)];
let current=null,source='paste',fileText='',pendingFile=null,tab='overview';
const sample=`From: "Example IT Help Desk" <support@example.test>
To: analyst@example.test
Reply-To: ticket@accounts.example.invalid
Return-Path: <bounce@mailer.example.invalid>
Subject: Action required: verify your account
Date: Fri, 25 Dec 2026 09:15:00 -0700
Message-ID: <sample-001@example.test>
Authentication-Results: gateway.example.test; spf=fail smtp.mailfrom=mailer.example.invalid; dkim=fail header.d=example.test; dmarc=fail header.from=example.test
Received: from mailer.example.invalid (192.0.2.42) by gateway.example.test with ESMTP
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="trailphish-demo"

--trailphish-demo
Content-Type: text/plain; charset=UTF-8

Your account is suspended. Please verify your identity immediately.
For this fictional example, visit http://192.0.2.42/verify (reserved documentation address).
--trailphish-demo
Content-Type: application/octet-stream; name="account-review.pdf.exe"
Content-Disposition: attachment; filename="account-review.pdf.exe"
Content-Transfer-Encoding: base64

SW5lcnQgZGVtbyBmaWxlLiBOb3QgYW4gZXhlY3V0YWJsZS4=
--trailphish-demo--
`;
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const cls=v=>['pass','good'].includes(v)?'good':['fail','high'].includes(v)?'high':['review','softfail','permerror','conflicting','Elevated'].includes(v)?'review':'neutral';
const badge=(v)=>`<span class="pill ${cls(v)}">${esc(v==='unknown'?'Unknown':v[0].toUpperCase()+v.slice(1))}</span>`;
const statusLabel=v=>v==='unknown'?'No scored indicator':v==='review'?'Review':v==='high'?'High':'Unknown';
function selectSource(s){source=s;$$('.source').forEach(b=>b.classList.toggle('active',b.dataset.source===s));$('#pastePane').hidden=s!=='paste';$('#filePane').hidden=s!=='file';$('#error').hidden=true;}
$$('.source').forEach(b=>b.addEventListener('click',()=>selectSource(b.dataset.source)));
function page(p){$$('.page').forEach(e=>e.hidden=e.id!==p);$$('.nav').forEach(e=>e.classList.toggle('active',e.dataset.page===p));$('#crumb').textContent=({guide:'Analyst guide',workbench:'Investigation',dashboard:'Dashboard',dns:'Domain intelligence',reputation:'Reputation lookup'})[p]||'Workspace'}
$$('.nav').forEach(b=>b.addEventListener('click',()=>page(b.dataset.page)));
function showError(s){$('#error').hidden=false;$('#error').textContent=s;}
function toast(s){$('#toast').textContent=s;$('#toast').hidden=false;clearTimeout(toast.t);toast.t=setTimeout(()=>$('#toast').hidden=true,2800)}
function clearCase(){current=null;$('#raw').value='';fileText='';pendingFile=null;$('#file').value='';$('#fileName').textContent='';$('#results').hidden=true;$('#empty').hidden=false;$('#error').hidden=true;selectSource('paste');page('workbench');}
$('#newCase').addEventListener('click',()=>{clearCase();$('#raw').focus()});
$('#toggleSample').addEventListener('click',()=>{selectSource('paste');$('#raw').value=sample;toast('Fictional example loaded. Select Analyze email.');});
async function loadFile(f){if(!f)return;if(f.size>TrailPhish.MAX){fileText='';showError('File exceeds 12 MB.');return;}if(!/\.(eml|txt)$/i.test(f.name)){fileText='';showError('Choose an .eml or .txt message.');return;}$('#error').hidden=true;try{fileText=await f.text();$('#fileName').textContent=f.name+' · '+formatSize(f.size)}catch{showError('Could not read this file.');fileText=''}}
$('#file').addEventListener('change',e=>{pendingFile=loadFile(e.target.files[0])});
const drop=$('#drop');['dragover','dragenter'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('drag')}));['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('drag')}));drop.addEventListener('drop',e=>{pendingFile=loadFile(e.dataTransfer.files[0])});
function formatSize(n){if(n==null)return 'Unknown';return n<1024?n+' B':n<1024*1024?(n/1024).toFixed(1)+' KB':(n/(1024*1024)).toFixed(1)+' MB'}
$('#analyze').addEventListener('click',async()=>{const b=$('#analyze');b.disabled=true;b.textContent='Analyzing…';$('#error').hidden=true;
 try{if(source==='file'&&pendingFile)await pendingFile;current=await TrailPhish.analyze(source==='paste'?$('#raw').value:fileText);render();window.trailPhishSession?.recordCase(current.score);$('#results').scrollIntoView({behavior:'smooth',block:'start'})}
 catch(e){current=null;$('#results').hidden=true;$('#empty').hidden=false;showError(e.message||'Analysis failed.')}
 finally{b.disabled=false;b.innerHTML='Analyze email <span aria-hidden="true">⌕</span>'}});
function render(){const a=current;$('#results').hidden=false;$('#empty').hidden=true;$('#subject').textContent=a.subject;$('#resultMeta').textContent=a.from+' · '+new Date(a.analyzedAt).toLocaleString();
 const risk=a.score>=65?'high':a.score>0?'review':'neutral';
 $('#metrics').innerHTML=`<div class="metric"><div class="metric-label">Heuristic score</div><div class="metric-value ${risk}">${a.score}<span style="font-size:14px;color:#8291a4"> / 100</span></div><div class="bar ${risk}"><i style="width:${a.score}%"></i></div><small>${esc(a.risk)}</small></div>`+Object.entries(a.auth).map(([k,v])=>`<div class="metric"><div class="metric-label">${k.toUpperCase()}</div><div class="metric-value ${cls(v.status)}">${esc(v.status[0].toUpperCase()+v.status.slice(1))}</div><small>Reported status</small></div>`).join('');
 $('#urlCount').textContent=a.links.length;$('#attachCount').textContent=a.attachments.length;switchTab('overview');
}
function switchTab(t){tab=t;$$('#analysisTabs button').forEach(b=>b.classList.toggle('active',b.dataset.tab===t));if(!current)return;const a=current,detail=$('#detail');
 if(t==='overview'){detail.innerHTML=`<div class="over-grid"><div><h3>Key findings</h3><p class="section-note">${a.findings.length} finding(s), ordered by scoring impact.</p>${a.findings.length?a.findings.map(f=>`<div class="finding">${badge(f.level)}<div><strong>${esc(f.title)}</strong><p>${esc(f.detail)}${f.points?' · +'+f.points+' points':''}</p></div></div>`).join(''):'<p class="section-note">No scored signals identified. This does not establish safety.</p>'}${a.warnings.map(w=>`<p class="notice">${esc(w)}</p>`).join('')}</div><div><h3>Message details</h3><dl class="kv">${[['From',a.from],['To',a.to],['Reply-To',a.reply],['Return-Path',a.returnPath],['Date',a.date],['Message-ID',a.messageId]].map(([k,v])=>`<dt>${k}</dt><dd>${esc(v)}</dd>`).join('')}</dl><h3>Authentication</h3><div class="authrows">${Object.entries(a.auth).map(([k,v])=>`<div class="authrow"><div><strong>${k.toUpperCase()}</strong><small>${esc(v.source)}</small></div>${badge(v.status)}</div>`).join('')}</div></div></div>`;}
 else if(t==='headers'){detail.innerHTML=`<h3>Authentication evidence</h3><p class="section-note">Untrusted message-reported values. Verify against your receiving gateway.</p>${Object.entries(a.auth).map(([k,v])=>`<div class="authrow"><strong>${k.toUpperCase()}</strong>${badge(v.status)}</div><pre>${esc(v.evidence||'No result found.')}</pre>`).join('')}<h3>Received headers</h3><p class="section-note">Displayed in message order, as reported in the source.</p>${a.received.length?a.received.map(v=>`<pre>${esc(v)}</pre>`).join(''):'<p class="section-note">No Received headers supplied.</p>'}<h3>Parsed headers</h3><div class="table-wrap"><table><thead><tr><th>Field</th><th>Value</th></tr></thead><tbody>${a.headers.map(h=>`<tr><td>${esc(h.name)}</td><td><code>${esc(h.value)}</code></td></tr>`).join('')}</tbody></table></div>`;}
 else if(t==='urls'){detail.innerHTML=`<h3>Extracted URLs</h3><p class="section-note">Links are defanged and non-clickable. No reputation lookup or network access is performed.</p>${a.links.length?`<div class="table-wrap"><table><thead><tr><th>Indicator</th><th>URL (defanged)</th><th>Observations</th></tr></thead><tbody>${a.links.map(l=>`<tr><td>${badge(l.status==='unknown'?'neutral':l.status)}</td><td><code>${esc(l.url)}</code></td><td>${esc(l.reasons.join('; ')||'No scored URL heuristics.')}</td></tr>`).join('')}</tbody></table></div>`:'<p class="section-note">No HTTP(S) links extracted. Paste the full original message to include its body.</p>'}`;}
 else if(t==='attachments'){detail.innerHTML=`<h3>Attachment metadata</h3><p class="section-note">SHA-256 is computed for successfully decoded base64 and quoted-printable MIME contents. No attachment is opened, extracted from an archive or executed.</p>${a.attachments.length?`<div class="table-wrap"><table><thead><tr><th>Indicator</th><th>Filename / type</th><th>Size / SHA-256</th><th>Observations</th></tr></thead><tbody>${a.attachments.map(x=>`<tr><td>${badge(x.status==='unknown'?'neutral':x.status)}</td><td><strong>${esc(x.name)}</strong><br>${esc(x.type)}</td><td>${formatSize(x.size)}<br><code>${esc(x.hash||'Hash unavailable')}</code></td><td>${esc(x.reasons.join('; ')||'No scored metadata heuristics.')}</td></tr>`).join('')}</tbody></table></div>`:'<p class="section-note">No MIME attachments found.</p>'}`;}
 else {detail.innerHTML='<h3>Original message source</h3><p class="section-note">Rendered as plain text only. Do not click or copy suspicious URLs into a browser.</p><pre></pre>';detail.querySelector('pre').textContent=a.raw;}
}
$$('#analysisTabs button').forEach(b=>b.addEventListener('click',()=>switchTab(b.dataset.tab)));
$('#copy').addEventListener('click',async()=>{if(!current)return;const a=current;const summary=['TrailPhish investigation',a.subject,'From: '+a.from,'Risk: '+a.risk+' ('+a.score+'/100 heuristic score)',...Object.entries(a.auth).map(([k,v])=>k.toUpperCase()+': '+v.status+' (reported)'),...a.findings.map(f=>f.level.toUpperCase()+': '+f.title+' — '+f.detail),'URLs: '+a.links.length+'; Attachments: '+a.attachments.length,'Limitations: no independent authentication, live reputation, or malware scanning.'].join('\n');try{await navigator.clipboard.writeText(summary);toast('Summary copied.')}catch{toast('Clipboard not available. Export JSON instead.')}});
$('#export').addEventListener('click',()=>{if(!current)return;const {raw,...report}=current;const blob=new Blob([JSON.stringify({...report,disclaimer:'Heuristic triage only. Header results are unverified; no live reputation or malware scan. Report may contain confidential header details.'},null,2)],{type:'application/json'});const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download='trailphish-report.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);toast('JSON report downloaded.');});
