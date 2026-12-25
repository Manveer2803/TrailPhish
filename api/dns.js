const {domain,selector,send}=require('../lib/validate.cjs');
module.exports=async(req,res)=>{
 if(req.method!=='POST')return send(res,405,{error:'Use POST.'});
 const d=domain(req.body?.domain),rawSelector=req.body?.selector,sel=rawSelector?selector(rawSelector):null;
 if(!d||rawSelector&&!sel)return send(res,400,{error:'Provide a valid ASCII domain and optional DKIM selector (no URL, spaces or email address).'});
 const requests=[{label:'SPF',name:d,type:'TXT',num:16},{label:'DMARC',name:'_dmarc.'+d,type:'TXT',num:16},{label:'MX',name:d,type:'MX',num:15},{label:'A',name:d,type:'A',num:1},{label:'AAAA',name:d,type:'AAAA',num:28}];
 if(sel)requests.push({label:'DKIM',name:sel+'._domainkey.'+d,type:'TXT',num:16});
 if(requests.some(r=>r.name.length>253))return send(res,400,{error:'DNS query name is too long.'});
 const results=await Promise.all(requests.map(async q=>{
   try{
    const u=new URL('https://dns.google/resolve');u.searchParams.set('name',q.name);u.searchParams.set('type',q.type);u.searchParams.set('edns_client_subnet','0.0.0.0/0');
    const response=await fetch(u,{headers:{Accept:'application/dns-json'},redirect:'error',signal:AbortSignal.timeout(8000)});
    if(!response.ok)return {...q,state:'error',records:[],error:'Resolver returned HTTP '+response.status};
    const data=await response.json(),status=data.Status;
    let records=(Array.isArray(data.Answer)?data.Answer:[]).filter(a=>a.type===q.num).map(a=>({name:String(a.name),ttl:a.TTL,value:String(a.data)}));
    if(q.label==='SPF')records=records.filter(a=>/^"?v=spf1(?:\s|["]|$)/i.test(a.value));
    if(q.label==='DMARC')records=records.filter(a=>/^"?v=DMARC1(?:\s*;|["]|$)/i.test(a.value));
    return {...q,state:status===0?(records.length?'found':'not-found'):status===3?'nxdomain':'error',dnsStatus:status,authenticatedData:!!data.AD,records};
   }catch{return {...q,state:'error',records:[],error:'DNS lookup unavailable or timed out.'}}
 }));
 return send(res,200,{domain:d,queriedAt:new Date().toISOString(),resolver:'Google Public DNS over HTTPS',results});
};
