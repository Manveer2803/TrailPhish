(function(){
 const stat={cases:0,high:0,dns:0,rep:0};
 const sync=()=>{for(const [k,id] of Object.entries({cases:'statCases',high:'statHigh',dns:'statDns',rep:'statRep'}))document.getElementById(id).textContent=stat[k]};
 window.trailPhishSession={recordCase(score){stat.cases++;if(score>=65)stat.high++;sync()}};
 document.querySelectorAll('[data-go]').forEach(b=>b.addEventListener('click',()=>{page(b.dataset.go);window.scrollTo(0,0)}));
 const themeButton=document.getElementById('themeToggle');
 const theme=dark=>{document.documentElement.classList.toggle('dark',dark);themeButton.textContent=dark?'Light mode':'Dark mode';themeButton.setAttribute('aria-pressed',String(dark));};
 themeButton.addEventListener('click',()=>theme(!document.documentElement.classList.contains('dark')));
 async function post(path,body,headers={}){
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',...headers},body:JSON.stringify(body),cache:'no-store'});
  const data=await r.json().catch(()=>({error:'Server returned an unexpected response.'}));
  if(!r.ok)throw Error(data.error||'Lookup failed.');return data;
 }
 const d=document.getElementById('dnsCheck'), ds=document.getElementById('dnsStatus'), dr=document.getElementById('dnsResults');
 d.addEventListener('click',async()=>{
  d.disabled=true;ds.textContent='Querying DNS…';dr.hidden=true;
  try{
   const result=await post('/api/dns',{domain:document.getElementById('dnsDomain').value.trim(),selector:document.getElementById('dnsSelector').value.trim()});
   stat.dns++;sync();ds.textContent='Lookup completed.';
   dr.innerHTML='<h2>'+esc(result.domain)+'</h2><p class="section-note">'+esc(result.resolver)+' · '+esc(new Date(result.queriedAt).toLocaleString())+'</p>'+result.results.map(r=>'<div class="dns-record"><div class="dns-head"><div><strong>'+esc(r.label)+'</strong><small>'+esc(r.name)+'</small></div><span class="pill '+(r.state==='found'?'good':r.state==='error'?'high':'neutral')+'">'+esc(r.state)+'</span></div>'+r.records.map(x=>'<pre>'+esc(x.value)+'\nTTL: '+esc(x.ttl)+' seconds</pre>').join('')+(r.error?'<p class="section-note">'+esc(r.error)+'</p>':'')+'</div>').join('')+'<p class="notice">Record presence is not message authentication. DMARC lookup checks the exact queried domain; organizational-domain fallback and cryptographic DKIM verification are not performed.</p>';dr.hidden=false;
  }catch(e){ds.textContent=e.message}finally{d.disabled=false}
 });
 const k=document.getElementById('repKind'),i=document.getElementById('repIndicator'),rb=document.getElementById('repCheck'),rs=document.getElementById('repStatus'),rr=document.getElementById('repResults');
 k.addEventListener('change',()=>{i.placeholder=({domain:'example.com',ip:'192.0.2.1',hash:'64 hexadecimal characters'})[k.value]});
 rb.addEventListener('click',async()=>{
  if(!document.getElementById('repConsent').checked){rs.textContent='Please confirm authorization first.';return}
  rb.disabled=true;rs.textContent='Checking reputation…';rr.hidden=true;
  try{
   const token=document.getElementById('analystToken').value;
   const a=await post('/api/reputation',{kind:k.value,indicator:i.value.trim(),consent:true},{'X-Analyst-Token':token});
   stat.rep++;sync();rs.textContent='Lookup completed.';
   const st=a.stats||{};
   rr.innerHTML='<h2>'+esc(a.indicator)+'</h2>'+(a.found?'<p class="section-note">VirusTotal report · '+esc(a.lastAnalysis?new Date(a.lastAnalysis).toLocaleString():'Analysis date unknown')+'</p><div class="metrics rep-metrics">'+[['Malicious',st.malicious,'high'],['Suspicious',st.suspicious,'review'],['Harmless',st.harmless,'good'],['Undetected',st.undetected,'neutral']].map(([n,v,c])=>'<div class="metric"><div class="metric-label">'+n+'</div><div class="metric-value '+c+'">'+esc(v??'—')+'</div></div>').join('')+'</div><dl class="kv">'+[['Reputation',a.reputation],['ASN',a.asn],['AS owner',a.asOwner],['Network',a.network],['Country',a.country]].filter(([,v])=>v!==null).map(([n,v])=>'<dt>'+n+'</dt><dd>'+esc(v)+'</dd>').join('')+'</dl><p class="notice">Undetected is not proof of safety. Reputation may be stale or incomplete.</p>':'<p class="notice">No matching provider report was found. This does not mean the indicator is safe.</p>');rr.hidden=false;
  }catch(e){rs.textContent=e.message}finally{rb.disabled=false}
 });
})();
