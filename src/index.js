import { DurableObject } from 'cloudflare:workers';
import { parseLink,classify,decide,SIGNAL_LABELS,POLICY_VERSION } from './gatekeeper-policy.mjs';
import { Ledger,RESERVE } from './ledger.mjs';
const MODEL='@cf/meta/llama-3.3-70b-instruct-fp8-fast';
const ACTION='qr_investigate';
const enc=new TextEncoder();
const json=(body,status=200)=>Response.json(body,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
async function hmac(secret,value){const key=await crypto.subtle.importKey('raw',enc.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(value))),b=>b.toString(16).padStart(2,'0')).join('');}
async function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length>256||b.length<32||b.length>256)return false;const x=await crypto.subtle.digest('SHA-256',enc.encode(a)),y=await crypto.subtle.digest('SHA-256',enc.encode(b));const xx=new Uint8Array(x),yy=new Uint8Array(y);let diff=0;for(let i=0;i<xx.length;i++)diff|=xx[i]^yy[i];return diff===0;}
async function jsonFetch(url,options={},ms=4500){const response=await fetch(url,{...options,redirect:'error',signal:AbortSignal.timeout(ms)});if(!response.ok)throw Error('Provider unavailable');return response.json();}
async function dnsLookup(host){try{
  const answers=await Promise.all(['A','AAAA'].map(type=>jsonFetch('https://cloudflare-dns.com/dns-query?'+new URLSearchParams({name:host,type}),{headers:{accept:'application/dns-json'}})));
  if(answers.some(x=>x.Status===0&&Array.isArray(x.Answer)&&x.Answer.some(a=>a.type===1||a.type===28)))return 'record';
  if(answers.every(x=>x.Status===3))return 'nxdomain';
  return 'unconfirmed';
}catch{return 'unavailable';}}
async function reputationLookup(url,env){if(!env.GOOGLE_WEB_RISK_API_KEY)return 'not_configured';try{
  const params=new URLSearchParams({uri:url.href,key:env.GOOGLE_WEB_RISK_API_KEY});
  for(const type of ['MALWARE','SOCIAL_ENGINEERING','UNWANTED_SOFTWARE'])params.append('threatTypes',type);
  const data=await jsonFetch('https://webrisk.googleapis.com/v1/uris:search?'+params);
  if(Array.isArray(data?.threat?.threatTypes)&&data.threat.threatTypes.length)return 'match';
  return data&&typeof data==='object'&&!Array.isArray(data)&&Object.keys(data).length===0?'no_match':'unavailable';
}catch{return 'unavailable';}}
const DNS={record:'DNS address record found; ownership not verified',nxdomain:'DNS reports that this name does not exist',unconfirmed:'No address record confirmed',unavailable:'DNS lookup unavailable',not_checked:'Not checked'};
const REP={match:'Threat match reported by Google Web Risk',no_match:'No listed threat found; not proof of safety',not_configured:'Not checked; no reputation provider configured',unavailable:'Reputation lookup unavailable',not_checked:'Not checked'};
const VERDICTS={recognised:'Recognised homepage; no AI required.',private:'Private-looking link; online investigation declined.',blocked_pattern:'Encoded control characters detected. Do not open.',threat:'Known threat reported. Do not open.',dns_missing:'DNS name does not exist; check the address.',no_match:'No listed threat found; legitimacy unverified.',insufficient:'Limited evidence; legitimacy unverified.',ai_candidate:'Caution: URL risk signals found.'};
const REASONS={recognised:'Exact HTTPS homepage match. This does not certify content or rule out compromise.',private:'Avoid submitting login, payment, invitation, or token-bearing links to online services. Verify using the official app or site.',blocked_pattern:'The URL contains encoded control characters. Avoid opening it.',threat:'A threat database reported this URL. Use a known official channel instead.',dns_missing:'DNS did not resolve this name. Check the spelling independently.',no_match:'No concrete risk signals warrant AI reasoning. A reputation miss is not a safety guarantee.',insufficient:'There is no concrete evidence for AI to interpret. Verify the site independently.',ai_candidate:'The URL contains risk indicators; verify the destination before entering information.'};
function evidence(parsed,flags,dns,rep){return [{label:'Domain',value:parsed.host},{label:'URL scheme',value:parsed.url.protocol==='https:'?'HTTPS specified; certificate not tested':'HTTP; unencrypted scheme'},{label:'URL signals',value:flags.signals.map(x=>SIGNAL_LABELS[x]).join('; ')||'No configured URL risk signals found'},{label:'DNS',value:DNS[dns]},{label:'Threat reputation',value:REP[rep]},{label:'Not inspected',value:'Website content, actual redirects, certificates, domain age'}];}
function baseReport(parsed,flags,dns,rep,decision){return {verdict:VERDICTS[decision],knownThreat:decision==='threat'||decision==='blocked_pattern',evidence:evidence(parsed,flags,dns,rep),explanation:REASONS[decision],aiStatus:'skipped',aiAvailable:false,aiCalled:false,reservedNeurons:0,checkedAt:new Date().toISOString(),source:'fresh',decision};}
const SYSTEM='Explain QR URL risk evidence to ordinary users. The input contains only fixed risk codes. Use only supplied evidence. Never claim a site is safe, secure, legitimate or verified. Never invent page content, redirects, certificate validity, registration age or ownership. HTTPS in a URL does not prove TLS validity. A reputation miss is not proof of safety. Distinguish unknown from negative findings. Recommend independent verification before credentials or payment. Plain text, at most 85 words, no links or scores.';
async function explain(env,flags,dns,rep){
  // Raw URL, raw host, path, query, user text and QR image are NEVER sent to the model.
  const messages=[{role:'system',content:SYSTEM},{role:'user',content:JSON.stringify({signals:flags.signals.map(k=>SIGNAL_LABELS[k]),dns:DNS[dns],reputation:REP[rep]})}];
  if(enc.encode(JSON.stringify(messages)).length>1600)throw Error('Prompt size limit');
  const result=await env.AI.run(MODEL,{messages,max_tokens:220,temperature:0.1});
  if(typeof result?.response!=='string'||!result.response.trim())throw Error('No AI response');
  return result.response.trim().slice(0,1200);
}
async function boundedBody(req){const reader=req.body?.getReader();if(!reader)throw Error('Missing body');const chunks=[];let size=0;while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>10000){await reader.cancel();throw Error('Request too large');}chunks.push(value);}const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength;}return JSON.parse(new TextDecoder().decode(bytes));}
function validateIdentity(body){return body&&typeof body.token==='string'&&body.token.length>0&&body.token.length<=2048&&typeof body.hostname==='string'&&/^[a-z0-9.-]{1,253}$/.test(body.hostname)&&typeof body.ipKey==='string'&&/^[a-f0-9]{64}$/.test(body.ipKey)&&typeof body.sessionKey==='string'&&/^[a-f0-9]{64}$/.test(body.sessionKey);}
export default {async fetch(req,env){
  if(new URL(req.url).pathname!=='/investigate'||req.method!=='POST')return json({error:'Not found'},404);
  if(!env.GATEWAY_SECRET||!env.TURNSTILE_SECRET_KEY||!env.AI||!env.GATEKEEPER)return json({error:'Gateway not configured.'},503);
  if(!await equal(req.headers.get('Authorization')||'','Bearer '+env.GATEWAY_SECRET))return json({error:'Forbidden'},403);
  let body,parsed,flags;
  try{body=await boundedBody(req);if(!validateIdentity(body))throw Error('Invalid input');parsed=parseLink(body.url);flags=classify(parsed);}catch{return json({error:'Invalid or blocked investigation request.'},400);}
  // No online providers, no AI, and no Turnstile validation needed for early local results.
  const early=decide(flags,'not_checked','not_checked');
  if(['recognised','private','blocked_pattern'].includes(early))return json(baseReport(parsed,flags,'not_checked','not_checked',early));
  try{
    const v=await jsonFetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:env.TURNSTILE_SECRET_KEY,response:body.token})});
    if(!v.success||v.action!==ACTION||String(v.hostname||'').toLowerCase()!==body.hostname)return json({error:'Verification failed or expired.'},403);
  }catch{return json({error:'Verification unavailable.'},503);}
  // Only the internal Durable Object binding can access the quota and AI call path.
  const stub=env.GATEKEEPER.get(env.GATEKEEPER.idFromName('scanme-global-v1'));
  try{return await stub.fetch('https://gatekeeper.internal/investigate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:body.url,ipKey:body.ipKey,sessionKey:body.sessionKey})});}
  catch{return json({error:'Investigation unavailable. Local scanning still works.'},503);}
}};
export class Gatekeeper extends DurableObject {
  constructor(ctx,env){super(ctx,env);this.ledger=new Ledger(ctx.storage);this.env=env;}
  async fetch(req){
    let body,parsed,flags;
    try{body=await req.json();parsed=parseLink(body.url);flags=classify(parsed);}catch{return json({error:'Invalid address.'},400);}
    const early=decide(flags,'not_checked','not_checked');
    if(['recognised','private','blocked_pattern'].includes(early))return json(baseReport(parsed,flags,'not_checked','not_checked',early));
    const key=await hmac(this.env.GATEWAY_SECRET,POLICY_VERSION+'|'+(this.env.GOOGLE_WEB_RISK_API_KEY?'rep-on':'rep-off')+'|'+parsed.url.href);
    const owner=crypto.randomUUID();
    const admitted=this.ledger.admit(body.ipKey,body.sessionKey,key,owner);
    if(admitted==='ip_limit')return json({error:'Hourly investigation limit reached. Try again later.'},429);
    if(admitted==='online_limit')return json({error:'Daily online investigation limit reached. Local scanning still works.'},429);
    if(admitted==='busy')return json({error:'An identical or concurrent investigation is running. Try again shortly.'},409);
    try{
      if(flags.cacheable){const cached=this.ledger.getReport(key);if(cached){cached.evidence.unshift({label:'Domain',value:parsed.host});return json({...cached,source:'cache',aiCalled:false,reservedNeurons:0});}}
      const [dns,rep]=await Promise.all([dnsLookup(parsed.host),reputationLookup(parsed.url,this.env)]);
      const decision=decide(flags,dns,rep);
      const report=baseReport(parsed,flags,dns,rep,decision);
      if(decision==='ai_candidate'){
        const reserved=this.ledger.reserve(body.sessionKey);
        if(reserved!=='ok'){
          report.aiStatus=reserved;report.explanation=reserved==='session_limit'?'Your daily AI allowance is used. Review the evidence and verify independently.':'SCANme’s daily AI budget is reserved. Review the evidence and try after 8 AM Singapore time.';
        }else{
          report.aiCalled=true;report.reservedNeurons=RESERVE;
          try{report.explanation=await explain(this.env,flags,dns,rep);report.aiStatus='completed';report.aiAvailable=true;}
          catch{report.aiStatus='unavailable';report.explanation='AI is unavailable. Review the deterministic evidence above; no safety conclusion is possible.';}
        }
      }
      // Do not cache outages, quota skips, deep links, queries, or raw domains/paths.
      if(flags.cacheable&&dns==='record'&&['match','no_match'].includes(rep)&&(decision!=='ai_candidate'||report.aiAvailable)){
        const {evidence:items,...rest}=report;
        this.ledger.putReport(key,{...rest,evidence:items.filter(x=>x.label!=='Domain')},rep==='match'?300000:1800000);
      }else if(flags.cacheable&&dns==='record'&&rep==='not_configured'&&(decision!=='ai_candidate'||report.aiAvailable)){
        const {evidence:items,...rest}=report;
        this.ledger.putReport(key,{...rest,evidence:items.filter(x=>x.label!=='Domain')},300000);
      }
      return json(report);
    }finally{this.ledger.release(body.sessionKey,key,owner);}
  }
}
