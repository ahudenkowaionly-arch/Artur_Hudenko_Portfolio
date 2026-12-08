import { createHmac, randomUUID } from 'node:crypto';
import { isIP } from 'node:net';
import { Resolver } from 'node:dns/promises';
export const RECIPIENT = 'arthurhudenkobeenhere@gmail.com';
export const MAX_BODY = 4096;
export const REQUIRED = ['TURNSTILE_SITE_KEY','TURNSTILE_SECRET_KEY','RESEND_API_KEY','EMAIL_FROM','UPSTASH_REDIS_REST_URL','UPSTASH_REDIS_REST_TOKEN','SIGNUP_HASH_SECRET','ALLOWED_ORIGINS','EMAILABLE_API_KEY'];
function providerEnvironment(env) {
  // Vercel's Upstash integration installs the KV_* names automatically.
  return {...env,
    UPSTASH_REDIS_REST_URL:env.UPSTASH_REDIS_REST_URL || env.KV_REST_API_URL,
    UPSTASH_REDIS_REST_TOKEN:env.UPSTASH_REDIS_REST_TOKEN || env.KV_REST_API_TOKEN
  };
}
export function configured(env) {
  env=providerEnvironment(env);
  return REQUIRED.every(key => typeof env[key]==='string' && env[key].trim()) && env.SIGNUP_HASH_SECRET.length>=32 &&
    /^https:\/\/[^/]+\.upstash\.io\/?$/.test(env.UPSTASH_REDIS_REST_URL) &&
    !/[\r\n]/.test(env.EMAIL_FROM) && origins(env).length>0 &&
    env.EMAILABLE_API_KEY.startsWith('live_') &&
    !env.TURNSTILE_SITE_KEY.startsWith('1x000000') && !env.TURNSTILE_SITE_KEY.startsWith('2x000000') && !env.TURNSTILE_SITE_KEY.startsWith('3x000000');
}
export function origins(env) {
  return (env.ALLOWED_ORIGINS || '').split(',').map(s=>s.trim()).filter(s=>{
    try {const u=new URL(s); return u.protocol==='https:' && u.origin===s;} catch {return false;}
  });
}
export function emailAddress(value) {
  if (typeof value!=='string' || value.length>254 || /[^\x21-\x7e]/.test(value)) return null;
  const parts=value.split('@');
  if(parts.length!==2) return null;
  const [local,domain]=parts;
  if (!local || local.length>64 || local.startsWith('.') || local.endsWith('.') || local.includes('..')) return null;
  if (!/^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)) return null;
  const labels=domain.split('.');
  if(labels.length<2 || !labels.every(s=>/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(s)) || !/^[a-zA-Z]{2,63}$/.test(labels.at(-1))) return null;
  return `${local}@${domain.toLowerCase()}`;
}
export function canonicalEmail(email) {
  let [local, domain]=email.toLowerCase().split('@');
  if (domain==='googlemail.com') domain='gmail.com';
  if (domain==='gmail.com') local=local.split('+')[0].replaceAll('.','');
  return `${local}@${domain}`;
}
export async function hasMailDomain(email, {resolver=new Resolver({timeout:1500,tries:1})}={}) {
  const domain=email.split('@')[1];
  const timer=setTimeout(()=>resolver.cancel(),4000);
  try {
    let records=[];
    try { records=await resolver.resolveMx(domain); }
    catch(error) {
      if(error.code==='ENOTFOUND') return false;
      if(error.code!=='ENODATA') throw error;
    }
    // Null MX explicitly declares that this domain does not accept email.
    if(records.length) return records.every(record=>record.exchange && record.exchange!=='.');
    // SMTP permits an address-record fallback when there is no MX record.
    const addresses=await Promise.allSettled([resolver.resolve4(domain),resolver.resolve6(domain)]);
    if(addresses.some(result=>result.status==='fulfilled' && result.value.length>0)) return true;
    const unavailable=addresses.find(result=>result.status==='rejected' && !['ENODATA','ENOTFOUND'].includes(result.reason.code));
    if(unavailable) throw unavailable.reason;
    return false;
  } finally {clearTimeout(timer);}
}
export function hash(value, env) {return createHmac('sha256',env.SIGNUP_HASH_SECRET).update(value).digest('hex');}
export function trustedIP(req, env) {
  // Vercel overwrites this header. Never trust client-controlled X-Forwarded-For.
  if (env.VERCEL!=='1') return null;
  const value=req.headers['x-vercel-forwarded-for'];
  return typeof value==='string' && isIP(value) ? value : null;
}
async function remote(url, options) {
  const response=await fetch(url,{...options,signal:AbortSignal.timeout(6500)});
  const body=await response.json();
  if(!response.ok || body.error) throw new Error('Upstream request failed');
  return body;
}
export async function verifyMailbox(email, env) {
  // Server-only key in a header, never a URL or a browser response.
  const url=new URL('https://api.emailable.com/v1/verify');
  url.search=new URLSearchParams({email,smtp:'true',accept_all:'true',timeout:'5'}).toString();
  const response=await fetch(url.toString(),{headers:{Authorization:`Bearer ${env.EMAILABLE_API_KEY}`},signal:AbortSignal.timeout(6500),redirect:'error'});
  if(response.status!==200) throw new Error('Mailbox verification unavailable');
  const result=await response.json();
  if(typeof result.email!=='string' || result.email.toLowerCase()!==email.toLowerCase() || !['deliverable','undeliverable','risky','unknown'].includes(result.state)) throw new Error('Invalid verification response');
  if(result.state==='undeliverable' || result.disposable===true) return 'undeliverable';
  if(result.state==='deliverable' && result.accept_all!==true) return 'deliverable';
  // Catch-all/risky/unknown is not proof of an invalid address: allow a retry.
  return 'unknown';
}
export function services(env) {
  env=providerEnvironment(env);
  async function redis(command) {
    const body=await remote(env.UPSTASH_REDIS_REST_URL,{method:'POST',headers:{Authorization:`Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`,'Content-Type':'application/json'},body:JSON.stringify(command)});
    return body.result;
  }
  return {
    hasMailDomain,
    async mailbox(email) {
      const key=`invitation:mailbox:v1:${hash(email.toLowerCase(),env)}`;
      const cached=await redis(['GET',key]);
      if(cached==='deliverable' || cached==='undeliverable') return cached;
      const result=await verifyMailbox(email,env);
      if(result!=='unknown') await redis(['SET',key,result,'EX',result==='deliverable'?'86400':'3600']);
      return result;
    },
    async limit(key, maximum, seconds) {
      const script="local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n";
      return Number(await redis(['EVAL',script,'1',key,String(seconds)]))<=maximum;
    },
    async verify(token, ip, hostname) {
      const result=await remote('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:env.TURNSTILE_SECRET_KEY,response:token,remoteip:ip})});
      return result.success===true && result.action==='invitation' && result.hostname===hostname;
    },
    async claim(key, now) {
      const lock=randomUUID(), id=randomUUID();
      // One transaction: concurrent submissions cannot create multiple sends.
      const script=`local old=redis.call('GET',KEYS[1]);
      if old then local r=cjson.decode(old); if r.status=='sent' then return {'sent'} end;
        if tonumber(ARGV[1])-r.created>82800000 then return {'uncertain'} end end;
      if not redis.call('SET',KEYS[2],ARGV[2],'NX','EX',60) then return {'busy'} end;
      if not old then old=cjson.encode({status='pending',id=ARGV[3],created=tonumber(ARGV[1])}); redis.call('SET',KEYS[1],old,'EX',31536000) end;
      return {'send',cjson.decode(old).id}`;
      const [state, requestId]=await redis(['EVAL',script,'2',key,`${key}:lock`,String(now),lock,id]);
      return {state,requestId,lock};
    },
    async complete(key, claim) {
      const script="if redis.call('GET',KEYS[2])~=ARGV[1] then return 0 end; redis.call('SET',KEYS[1],ARGV[2],'EX',31536000); redis.call('DEL',KEYS[2]); return 1";
      const value=JSON.stringify({status:'sent'});
      if(Number(await redis(['EVAL',script,'2',key,`${key}:lock`,claim.lock,value]))!==1) throw new Error('Completion lock expired');
    },
    async unlock(key, claim) {
      await redis(['EVAL',"if redis.call('GET',KEYS[1])==ARGV[1] then return redis.call('DEL',KEYS[1]) end; return 0",'1',`${key}:lock`,claim.lock]);
    },
    async send(email, requestId) {
      const body=await remote('https://api.resend.com/emails',{method:'POST',headers:{Authorization:`Bearer ${env.RESEND_API_KEY}`,'Content-Type':'application/json','Idempotency-Key':`invitation-${requestId}`},body:JSON.stringify({from:env.EMAIL_FROM,to:[RECIPIENT],subject:'Early invitation — For Those Who Been Here',text:`Email: ${email}\n\nThis person requested an early invitation to For Those Who Been Here via arthurhudenko.com.\n\nNo marketing subscription or automatic reply was created.`})});
      if(typeof body.id!=='string' || !body.id) throw new Error('Delivery not accepted');
    }
  };
}
export function createSignup({env=process.env, deps=services(env), now=Date.now}={}) {
  return async function signup(req,res) {
    res.setHeader('Cache-Control','no-store');
    const fail=(status,error)=>res.status(status).json({error});
    if(req.method!=='POST') {res.setHeader('Allow','POST');return fail(405,'Method not allowed');}
    if(!configured(env)) return fail(503,'Temporarily unavailable');
    const origin=req.headers.origin;
    if(typeof origin!=='string' || !origins(env).includes(origin)) return fail(403,'Request not allowed');
    if(req.headers['sec-fetch-site'] && req.headers['sec-fetch-site']!=='same-origin') return fail(403,'Request not allowed');
    if(!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type']||'')) return fail(415,'JSON required');
    if(Number(req.headers['content-length'])>MAX_BODY) return fail(413,'Request too large');
    const ip=trustedIP(req,env);
    if(!ip) return fail(503,'Temporarily unavailable');
    let body=req.body;
    try { if(typeof body==='string') {if(Buffer.byteLength(body)>MAX_BODY)return fail(413,'Request too large');body=JSON.parse(body);} }
    catch {return fail(400,'Invalid request');}
    if(!body || Array.isArray(body) || typeof body!=='object') return fail(400,'Invalid request');
    if(Buffer.byteLength(JSON.stringify(body))>MAX_BODY) return fail(413,'Request too large');
    if(Object.keys(body).some(k=>!['email','token','website'].includes(k))) return fail(400,'Invalid request');
    if(typeof body.website!=='string') return fail(400,'Invalid request');
    if(body.website) return res.status(200).json({ok:true}); // Quietly drop honeypot submissions.
    const email=emailAddress(body.email);
    if(!email || typeof body.token!=='string' || body.token.length<1 || body.token.length>2048) return fail(400,'Invalid request');
    const ipKey=hash(`ip:${ip}`,env), emailKey=`invitation:email:${hash(canonicalEmail(email),env)}`;
    try {
      // Shared, persistent quotas apply across server instances, browsers, and restarts.
      if(!await deps.limit(`invitation:ip:${ipKey}:short`,5,600) || !await deps.limit(`invitation:ip:${ipKey}:day`,20,86400) || !await deps.limit('invitation:attempts',500,86400)) {
        res.setHeader('Retry-After','600'); return fail(429,'Too many requests');
      }
      if(!await deps.verify(body.token,ip,new URL(origin).hostname)) return fail(403,'Verification failed');
      // This cap limits inbox flooding even when attackers rotate IPs and pass verification.
      if(!await deps.limit('invitation:verified:hour',20,3600) || !await deps.limit('invitation:verified:day',100,86400)) {
        res.setHeader('Retry-After','3600'); return fail(429,'Too many requests');
      }
      if(!await deps.hasMailDomain(email)) return fail(422,'Email domain cannot receive mail');
      const mailbox=await deps.mailbox(email);
      if(mailbox==='undeliverable') return fail(422,'Email address cannot receive mail');
      if(mailbox!=='deliverable') return fail(409,'Email address could not be verified');
      const claim=await deps.claim(emailKey,now());
      if(claim.state==='sent') return res.status(200).json({ok:true});
      if(claim.state!=='send') return fail(503,'Please try again later');
      try {
        await deps.send(email,claim.requestId);
        await deps.complete(emailKey,claim);
      } finally {await deps.unlock(emailKey,claim);}
      return res.status(200).json({ok:true});
    } catch {
      // Do not log addresses, IPs, tokens, upstream bodies or credentials.
      return fail(503,'Temporarily unavailable');
    }
  };
}
