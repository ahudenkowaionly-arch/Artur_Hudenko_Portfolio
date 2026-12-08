import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSignup, canonicalEmail, emailAddress, hasMailDomain, services, RECIPIENT, configured } from '../lib/security.js';
const env={VERCEL:'1',TURNSTILE_SITE_KEY:'real-public-site-key',TURNSTILE_SECRET_KEY:'test-secret',RESEND_API_KEY:'test-resend',EMAIL_FROM:'Invitations <invites@example.com>',UPSTASH_REDIS_REST_URL:'https://test.upstash.io',UPSTASH_REDIS_REST_TOKEN:'test-redis',SIGNUP_HASH_SECRET:'test-only-secret-at-least-32-characters-long',ALLOWED_ORIGINS:'https://arthurhudenko.com'};
function fixture(overrides={}) {
  let deliveries=0, verifications=0;const counts=new Map(), records=new Map(), locks=new Set();
  const deps={
    async hasMailDomain(){return true;},
    async limit(key,max){const n=(counts.get(key)||0)+1;counts.set(key,n);return n<=max;},
    async verify(){verifications++;return true;},
    async claim(key){if(records.get(key)==='sent')return {state:'sent'};if(locks.has(key))return {state:'busy'};locks.add(key);return {state:'send',requestId:key,lock:'test'};},
    async send(){deliveries++;},async complete(key){records.set(key,'sent');},async unlock(key){locks.delete(key);},...overrides
  };
  const handler=createSignup({env,deps});
  async function request(options={}) {
    const req={method:'POST',headers:{origin:'https://arthurhudenko.com','content-type':'application/json','sec-fetch-site':'same-origin','x-vercel-forwarded-for':'203.0.113.10',...options.headers},body:{email:'guest@example.com',token:'valid-token',website:'',...options.body}};
    if(options.method)req.method=options.method;
    if(Object.hasOwn(options,'raw'))req.body=options.raw;
    const result={headers:{},statusCode:200,setHeader(k,v){this.headers[k]=v;},status(code){this.statusCode=code;return this;},json(value){this.body=value;return this;}};
    await handler(req,result);return result;
  }
  return {request,deps,counts,records,get deliveries(){return deliveries;},get verifications(){return verifications;}};
}
test('valid submission sends once and returns success',async()=>{const f=fixture();assert.equal((await f.request()).statusCode,200);assert.equal(f.deliveries,1);});
test('duplicate submissions do not send twice',async()=>{const f=fixture();await f.request();assert.equal((await f.request()).statusCode,200);assert.equal(f.deliveries,1);});
test('Gmail dots, plus aliases, casing and googlemail share a duplicate key',async()=>{const f=fixture();await f.request({body:{email:'Guest.Name+first@googlemail.com'}});await f.request({body:{email:'guestname+second@gmail.com'}});assert.equal(f.deliveries,1);assert.equal(canonicalEmail('Guest.Name+test@GMAIL.COM'),'guestname@gmail.com');});
test('simultaneous submissions cannot create duplicate sends',async()=>{const f=fixture({send:async()=>{await new Promise(r=>setTimeout(r,10));}});const results=await Promise.all([f.request(),f.request()]);assert.deepEqual(results.map(x=>x.statusCode).sort(),[200,503]);assert.equal(f.records.size,1);});
for(const method of ['GET','PUT','DELETE','OPTIONS'])test(`rejects ${method}`,async()=>{const f=fixture();assert.equal((await f.request({method})).statusCode,405);assert.equal(f.deliveries,0);});
for(const origin of ['https://evil.example','null','https://arthurhudenko.com.evil.example',undefined])test(`rejects untrusted origin ${origin}`,async()=>{const f=fixture();assert.equal((await f.request({headers:{origin}})).statusCode,403);assert.equal(f.verifications,0);});
test('rejects cross-site requests despite an allowed origin header',async()=>{assert.equal((await fixture().request({headers:{'sec-fetch-site':'cross-site'}})).statusCode,403);});
test('rejects form-urlencoded payload',async()=>{assert.equal((await fixture().request({headers:{'content-type':'application/x-www-form-urlencoded'}})).statusCode,415);});
test('rejects body over size limit without upstream calls',async()=>{const f=fixture();assert.equal((await f.request({raw:'x'.repeat(4097)})).statusCode,413);assert.equal(f.verifications,0);});
test('rejects oversized declared length',async()=>{assert.equal((await fixture().request({headers:{'content-length':'999999'}})).statusCode,413);});
for(const raw of ['{',null,[],42,'"string"'])test(`rejects malformed payload ${JSON.stringify(raw)}`,async()=>{assert.equal((await fixture().request({raw})).statusCode,400);});
test('rejects arbitrary recipient and HTML fields',async()=>{const f=fixture();assert.equal((await f.request({body:{to:'victim@example.com',html:'<script>alert(1)</script>'}})).statusCode,400);assert.equal(f.deliveries,0);});
test('honeypot quietly drops bots',async()=>{const f=fixture();assert.equal((await f.request({body:{website:'spam.example'}})).statusCode,200);assert.equal(f.deliveries,0);assert.equal(f.verifications,0);});
for(const email of ['a@example.com\r\nBcc: victim@example.com','<script>@example.com','a@@example.com','a@-bad.com','a@bad-.com','a@b','a..b@example.com','.a@example.com','a.@example.com','a'.repeat(65)+'@example.com','a b@example.com','а@example.com'])test(`rejects invalid or injected email ${JSON.stringify(email)}`,async()=>{const f=fixture();assert.equal((await f.request({body:{email}})).statusCode,400);assert.equal(f.deliveries,0);assert.equal(emailAddress(email),null);});
test('accepts normal plus addresses without stripping stored address',()=>{assert.equal(emailAddress('name+book@Example.com'),'name+book@example.com');});
test('failed bot verification cannot send mail',async()=>{const f=fixture({verify:async()=>false});assert.equal((await f.request()).statusCode,403);assert.equal(f.deliveries,0);});
test('verification outage fails closed',async()=>{const f=fixture({verify:async()=>{throw new Error('offline');}});assert.equal((await f.request()).statusCode,503);assert.equal(f.deliveries,0);});
test('database outage fails closed',async()=>{const f=fixture({limit:async()=>{throw new Error('offline');}});assert.equal((await f.request()).statusCode,503);assert.equal(f.deliveries,0);});
test('provider failure never reports success',async()=>{const f=fixture({send:async()=>{throw new Error('provider rejected');}});assert.equal((await f.request()).statusCode,503);assert.equal(f.records.size,0);});
test('unresolved old delivery never resends automatically',async()=>{const f=fixture({claim:async()=>({state:'uncertain'})});assert.equal((await f.request()).statusCode,503);assert.equal(f.deliveries,0);});
test('IP rate limit persists between requests',async()=>{const f=fixture();for(let i=0;i<5;i++)await f.request();const result=await f.request();assert.equal(result.statusCode,429);assert.equal(result.headers['Retry-After'],'600');assert.equal(f.deliveries,1);});
test('global cap limits verified submissions across distinct IPs and emails',async()=>{const f=fixture();for(let i=0;i<20;i++)assert.equal((await f.request({headers:{'x-vercel-forwarded-for':`203.0.113.${i+1}`},body:{email:`guest${i}@example.com`}})).statusCode,200);assert.equal((await f.request({headers:{'x-vercel-forwarded-for':'203.0.113.99'},body:{email:'extra@example.com'}})).statusCode,429);assert.equal(f.deliveries,20);});
test('spoofed forwarded headers cannot replace trusted platform IP',async()=>{const f=fixture();assert.equal((await f.request({headers:{'x-vercel-forwarded-for':undefined,'x-forwarded-for':'203.0.113.20'}})).statusCode,503);});
test('rejects malformed platform IP',async()=>{assert.equal((await fixture().request({headers:{'x-vercel-forwarded-for':'203.0.113.1, 203.0.113.2'}})).statusCode,503);});
test('no raw addresses or IPs in storage keys',async()=>{const f=fixture();await f.request();const text=JSON.stringify([...f.counts.keys(),...f.records.keys()]);assert.ok(!text.includes('guest@example.com'));assert.ok(!text.includes('203.0.113.10'));});
test('missing dependencies and public test keys cannot activate production',()=>{assert.equal(configured(env),true);for(const key of Object.keys(env).filter(k=>k!=='VERCEL'))assert.equal(configured({...env,[key]:''}),false,key);assert.equal(configured({...env,TURNSTILE_SITE_KEY:'1x00000000000000000000AA'}),false);});
test('mail adapter fixes recipient and uses text plus provider idempotency',async()=>{const original=globalThis.fetch;let request;globalThis.fetch=async(url,options)=>{request={url,...options};return {ok:true,json:async()=>({id:'email-id'})};};try{await services(env).send('guest@example.com','stable-id');const payload=JSON.parse(request.body);assert.deepEqual(payload.to,[RECIPIENT]);assert.equal(RECIPIENT,'arthurhudenkobeenhere@gmail.com');assert.equal(payload.html,undefined);assert.equal(request.headers['Idempotency-Key'],'invitation-stable-id');assert.equal(payload.text.includes('guest@example.com'),true);}finally{globalThis.fetch=original;}});
test('bot verification requires matching hostname and action',async()=>{const original=globalThis.fetch;try{for(const data of [{success:true,hostname:'evil.example',action:'invitation'},{success:true,hostname:'arthurhudenko.com',action:'other'},{success:false,hostname:'arthurhudenko.com',action:'invitation'}]){globalThis.fetch=async()=>({ok:true,json:async()=>data});assert.equal(await services(env).verify('token','203.0.113.10','arthurhudenko.com'),false);}}finally{globalThis.fetch=original;}});
test('Vercel integration credentials activate the Redis adapter without copying secrets',async()=>{
  const integrationEnv={...env,UPSTASH_REDIS_REST_URL:undefined,UPSTASH_REDIS_REST_TOKEN:undefined,KV_REST_API_URL:'https://integration.upstash.io',KV_REST_API_TOKEN:'integration-write-token'};
  assert.equal(configured(integrationEnv),true);
  assert.equal(configured({...integrationEnv,KV_REST_API_TOKEN:undefined,KV_REST_API_READ_ONLY_TOKEN:'read-only'}),false);
  assert.equal(configured({...integrationEnv,KV_REST_API_URL:'https://evil.example'}),false);
  const original=globalThis.fetch;let request;
  globalThis.fetch=async(url,options)=>{request={url,...options};return {ok:true,json:async()=>({result:1})};};
  try {
    assert.equal(await services(integrationEnv).limit('test-limit',5,600),true);
    assert.equal(request.url,'https://integration.upstash.io');
    assert.equal(request.headers.Authorization,'Bearer integration-write-token');
    await services({...integrationEnv,UPSTASH_REDIS_REST_URL:env.UPSTASH_REDIS_REST_URL,UPSTASH_REDIS_REST_TOKEN:env.UPSTASH_REDIS_REST_TOKEN}).limit('test-limit',5,600);
    assert.equal(request.url,env.UPSTASH_REDIS_REST_URL);
    assert.equal(request.headers.Authorization,`Bearer ${env.UPSTASH_REDIS_REST_TOKEN}`);
  } finally {globalThis.fetch=original;}
});
test('London clock observes winter GMT and summer BST',()=>{const f=new Intl.DateTimeFormat('en-GB',{timeZone:'Europe/London',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});assert.equal(f.format(new Date('2026-12-08T12:00:00Z')),'12:00');assert.equal(f.format(new Date('2026-07-08T12:00:00Z')),'13:00');});
function dnsFailure(code){return async()=>{throw Object.assign(new Error('DNS lookup failed'),{code});};}
function dnsFixture(overrides={}){return {resolveMx:async()=>[{priority:10,exchange:'mail.example.com'}],resolve4:dnsFailure('ENODATA'),resolve6:dnsFailure('ENODATA'),cancel(){},...overrides};}
test('mail domain accepts MX records and queries only the domain',async()=>{
  let queried;const resolver=dnsFixture({resolveMx:async domain=>{queried=domain;return [{priority:10,exchange:'mail.example.com'}];}});
  assert.equal(await hasMailDomain('private+name@example.com',{resolver}),true);assert.equal(queried,'example.com');
});
for(const exchange of ['','.'])test(`null MX rejects mail even with an address record (${JSON.stringify(exchange)})`,async()=>{
  const resolver=dnsFixture({resolveMx:async()=>[{priority:0,exchange}],resolve4:async()=>['192.0.2.1']});assert.equal(await hasMailDomain('a@example.com',{resolver}),false);
});
test('nonexistent mail domain is rejected',async()=>{assert.equal(await hasMailDomain('a@missing.invalid',{resolver:dnsFixture({resolveMx:dnsFailure('ENOTFOUND')})}),false);});
for(const type of ['resolve4','resolve6'])test(`implicit MX supports ${type} fallback`,async()=>{
  assert.equal(await hasMailDomain('a@example.com',{resolver:dnsFixture({resolveMx:dnsFailure('ENODATA'),[type]:async()=>[type==='resolve4'?'192.0.2.1':'2001:db8::1']})}),true);
});
test('domain without MX or address records is rejected',async()=>{assert.equal(await hasMailDomain('a@example.com',{resolver:dnsFixture({resolveMx:async()=>[]})}),false);});
for(const code of ['ETIMEOUT','ESERVFAIL','ECANCELLED'])test(`temporary MX failure is retriable (${code})`,async()=>{await assert.rejects(hasMailDomain('a@example.com',{resolver:dnsFixture({resolveMx:dnsFailure(code)})}),{code});});
test('temporary address lookup failure is not mistaken for an invalid domain',async()=>{await assert.rejects(hasMailDomain('a@example.com',{resolver:dnsFixture({resolveMx:dnsFailure('ENODATA'),resolve4:dnsFailure('ETIMEOUT')})}),{code:'ETIMEOUT'});});
test('an available IPv6 route is accepted when IPv4 lookup fails',async()=>{assert.equal(await hasMailDomain('a@example.com',{resolver:dnsFixture({resolveMx:dnsFailure('ENODATA'),resolve4:dnsFailure('ETIMEOUT'),resolve6:async()=>['2001:db8::1']})}),true);});
test('invalid mail domain cannot reserve an address or send a notification',async()=>{const f=fixture({hasMailDomain:async()=>false,claim:async()=>{assert.fail('Must not claim invalid addresses');}});assert.equal((await f.request()).statusCode,422);assert.equal(f.deliveries,0);});
test('DNS outage fails closed without claiming the email',async()=>{const f=fixture({hasMailDomain:dnsFailure('ETIMEOUT'),claim:async()=>{assert.fail('Must not claim on DNS failure');}});assert.equal((await f.request()).statusCode,503);assert.equal(f.deliveries,0);});
test('mail domain lookup only runs after bot verification',async()=>{const f=fixture({verify:async()=>false,hasMailDomain:async()=>{assert.fail('Must verify first');}});assert.equal((await f.request()).statusCode,403);});
