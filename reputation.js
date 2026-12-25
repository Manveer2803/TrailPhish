const {timingSafeEqual,createHash}=require('node:crypto');
const {safeIndicator,send}=require('../lib/validate.cjs');
const digest=s=>createHash('sha256').update(s).digest();
module.exports=async(req,res)=>{
 if(req.method!=='POST')return send(res,405,{error:'Use POST.'});
 const key=process.env.VIRUSTOTAL_API_KEY,token=process.env.TRAILPHISH_ANALYST_TOKEN;
 if(!key||!token||token.length<24)return send(res,503,{error:'Private reputation integration is not configured. DNS and email analysis remain available.'});
 const supplied=req.headers['x-analyst-token'];
 if(typeof supplied!=='string'||supplied.length>256||!timingSafeEqual(digest(supplied),digest(token)))return send(res,401,{error:'Analyst access token is required.'});
 const kind=req.body?.kind,value=safeIndicator(kind,req.body?.indicator);
 if(!value)return send(res,400,{error:'Enter a valid domain, IPv4/IPv6 address or SHA-256 hash.'});
 if(req.body?.consent!==true)return send(res,400,{error:'Confirm that this indicator is authorized for sharing with VirusTotal.'});
 const paths={domain:'domains',ip:'ip_addresses',hash:'files'};
 try{
   const r=await fetch('https://www.virustotal.com/api/v3/'+paths[kind]+'/'+encodeURIComponent(value),{headers:{'x-apikey':key,Accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(10000)});
   if(r.status===404)return send(res,200,{indicator:value,kind,found:false});
   if(r.status===429)return send(res,429,{error:'VirusTotal request quota reached. Try again later.'});
   if(!r.ok)return send(res,502,{error:'VirusTotal returned HTTP '+r.status+'. Check configuration and account permissions.'});
   const j=await r.json(),a=j.data?.attributes||{};
   return send(res,200,{indicator:value,kind,found:true,stats:a.last_analysis_stats||null,reputation:a.reputation??null,network:a.network??null,asn:a.asn??null,asOwner:a.as_owner??null,country:a.country??null,lastAnalysis:a.last_analysis_date?new Date(a.last_analysis_date*1000).toISOString():null});
 }catch{return send(res,502,{error:'Reputation provider temporarily unavailable.'})}
};
