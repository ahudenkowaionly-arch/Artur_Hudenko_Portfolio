import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createSignup, canonicalEmail, emailAddress, hasMailDomain, verifyMailbox, services, RECIPIENT, configured } from '../lib/security.js';
const env={EMAILABLE_API_KEY:'live_test-only',VERCEL:'1',TURNSTILE_SITE_KEY:'real-public-site-key',TURNSTILE_SECRET_KEY:'test-secret',RESEND_API_KEY:'test-resend',EMAIL_FROM:'Invitations <invites@example.com>',UPSTASH_REDIS_REST_URL:'https://test.upstash.io',UPSTASH_REDIS_REST_TOKEN:'test-redis',SIGNUP_HASH_SECRET:'test-only-secret-at-least-32-characters-long',ALLOWED_ORIGINS:'https://arthurhudenko.com'};
function fixture(overrides={}) {
  let deliveries=0, verifications=0;const counts=new Map(), records=new Map(), locks=new Set();
  const deps={
    async hasMailDomain(){return true;},
    async mailbox(){return 'deliverable';},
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

test('Emailable test keys and absent keys cannot activate signups',()=>{
  for(const key of ['',undefined,'test_simulated','not-a-live-key']) assert.equal(configured({...env,EMAILABLE_API_KEY:key}),false);
});
test('mailbox adapter sends only the email with server-side credentials and SMTP checks',async()=>{
  const original=globalThis.fetch;let request;
  globalThis.fetch=async(url,options)=>{request={url,...options};return {status:200,json:async()=>({email:'guest@example.com',state:'deliverable',accept_all:false,disposable:false})};};
  try {
    assert.equal(await verifyMailbox('guest@example.com',env),'deliverable');
    const url=new URL(request.url);
    assert.equal(url.origin,'https://api.emailable.com');assert.equal(url.pathname,'/v1/verify');
    assert.equal(url.searchParams.get('email'),'guest@example.com');
    assert.equal(url.searchParams.get('smtp'),'true');assert.equal(url.searchParams.get('accept_all'),'true');
    assert.equal(url.searchParams.get('timeout'),'5');assert.equal(url.searchParams.size,4);
    assert.equal(request.headers.Authorization,`Bearer ${env.EMAILABLE_API_KEY}`);
    assert.equal(request.url.includes(env.EMAILABLE_API_KEY),false);assert.equal(request.redirect,'error');
  } finally {globalThis.fetch=original;}
});
for(const [result,expected] of [
  [{state:'undeliverable'},'undeliverable'],
  [{state:'deliverable',disposable:true},'undeliverable'],
  [{state:'deliverable',accept_all:true},'unknown'],
  [{state:'risky'},'unknown'],
  [{state:'unknown'},'unknown']
])test(`mailbox verdict ${JSON.stringify(result)} becomes ${expected}`,async()=>{
  const original=globalThis.fetch;
  globalThis.fetch=async()=>({status:200,json:async()=>({email:'guest@example.com',...result})});
  try {assert.equal(await verifyMailbox('guest@example.com',env),expected);} finally {globalThis.fetch=original;}
});
for(const status of [249,401,402,429,500])test(`mailbox provider status ${status} never permits signup`,async()=>{
  const original=globalThis.fetch;
  globalThis.fetch=async()=>({status,json:async()=>({email:'guest@example.com',state:'deliverable'})});
  try {await assert.rejects(verifyMailbox('guest@example.com',env));} finally {globalThis.fetch=original;}
});
for(const result of [{},{email:'another@example.com',state:'deliverable'},{email:'guest@example.com',state:'unexpected'}])test(`malformed mailbox verdict fails closed: ${JSON.stringify(result)}`,async()=>{
  const original=globalThis.fetch;globalThis.fetch=async()=>({status:200,json:async()=>result});
  try {await assert.rejects(verifyMailbox('guest@example.com',env));} finally {globalThis.fetch=original;}
});
test('mailbox cache avoids repeat charges and contains no raw addresses',async()=>{
  const original=globalThis.fetch;const records=new Map();let checks=0;const commands=[];
  globalThis.fetch=async(url,options)=>{
    if(String(url).startsWith('https://api.emailable.com/')) {checks++;return {status:200,json:async()=>({email:'guest@example.com',state:'deliverable'})};}
    const command=JSON.parse(options.body);commands.push(command);
    if(command[0]==='SET') records.set(command[1],command[2]);
    return {ok:true,json:async()=>({result:command[0]==='GET'?(records.get(command[1])||null):'OK'})};
  };
  try {
    const adapter=services(env);assert.equal(await adapter.mailbox('guest@example.com'),'deliverable');assert.equal(await adapter.mailbox('guest@example.com'),'deliverable');
    assert.equal(checks,1);assert.equal(JSON.stringify(commands).includes('guest@example.com'),false);
    assert.deepEqual(commands.find(c=>c[0]==='SET').slice(2),['deliverable','EX','86400']);
  } finally {globalThis.fetch=original;}
});
test('uncertain mailbox verdicts are retriable and not cached',async()=>{
  const original=globalThis.fetch;let writes=0;
  globalThis.fetch=async(url,options)=>{
    if(String(url).startsWith('https://api.emailable.com/')) return {status:200,json:async()=>({email:'guest@example.com',state:'unknown'})};
    if(JSON.parse(options.body)[0]==='SET') writes++;
    return {ok:true,json:async()=>({result:null})};
  };
  try {assert.equal(await services(env).mailbox('guest@example.com'),'unknown');assert.equal(writes,0);} finally {globalThis.fetch=original;}
});
for(const [verdict,status] of [['undeliverable',422],['unknown',409],['unexpected',409]])test(`mailbox ${verdict} does not claim, notify or report success`,async()=>{
  const f=fixture({mailbox:async()=>verdict,claim:async()=>assert.fail('Must verify the inbox first')});
  const result=await f.request();assert.equal(result.statusCode,status);assert.equal(f.deliveries,0);assert.equal(result.body.ok,undefined);
});
test('mailbox provider outage never falls back to domain-only acceptance',async()=>{
  const f=fixture({mailbox:async()=>{throw Error('Unavailable');},claim:async()=>assert.fail('Must not claim on outage')});
  assert.equal((await f.request()).statusCode,503);assert.equal(f.deliveries,0);
});
test('mailbox credits cannot be consumed before bot and domain checks',async()=>{
  for(const overrides of [{verify:async()=>false},{hasMailDomain:async()=>false}]) {
    const f=fixture({...overrides,mailbox:async()=>assert.fail('Must not spend credits')});
    assert.notEqual((await f.request()).statusCode,200);
  }
});
