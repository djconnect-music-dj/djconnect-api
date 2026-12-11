/** Real RS256 edge verifier + staged SQLite/P-256 RPC fixture. No network/provider. */
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {build} from 'esbuild';
import {createHash} from 'node:crypto';
const compiled=await build({entryPoints:['src/watch-lifecycle/shared-watch-machine-ingress.ts'],
 write:false,bundle:true,platform:'node',format:'esm',target:'es2024'});
const mod=await import('data:text/javascript;base64,'+Buffer.from(compiled.outputFiles[0].contents).toString('base64'));
const sha=value=>createHash('sha256').update(value).digest('hex');
const sort=value=>Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0));
const enc=value=>Buffer.from(JSON.stringify(value)).toString('base64url');

test('only a reviewed central Access identity can submit an exact action, then distinct HA proofs are independently checked',async()=>{
 const access=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',hash:'SHA-256',modulusLength:2048,
  publicExponent:Uint8Array.of(1,0,1)},false,['sign','verify']);
 const issuer='https://test-bridge.cloudflareaccess.com',audience='a'.repeat(64),bridgeServiceIdentity='d'.repeat(32)+'.access';
 const endpoint='https://watch-moments.example.invalid'+mod.watchMachinePath;
 const token=async(claims={},header={})=>{
  const now=Math.floor(Date.now()/1000);
  const input=enc({alg:'RS256',kid:'current-key',typ:'JWT',...header})+'.'+enc({iss:issuer,aud:[audience],
   common_name:bridgeServiceIdentity,type:'app',sub:'',iat:now,exp:now+60,...claims});
  return input+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',access.privateKey,Buffer.from(input))).toString('base64url');
 };
 const accessToken=await token();
 const pk=async()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
 const a=await pk(),b=await pk(),schemas=new DatabaseSync(':memory:');
 try{
  schemas.exec('CREATE TABLE admitted (installation TEXT PRIMARY KEY, credential TEXT, generation INTEGER, realm TEXT, owner TEXT); CREATE TABLE sent(proof TEXT PRIMARY KEY)');
  const owners={a:{installation:'ha-A',credential:'token-A',generation:3,realm:'sandbox',owner:'owner-A',key:a},
   b:{installation:'ha-B',credential:'token-B',generation:4,realm:'production',owner:'owner-B',key:b}};
  for(const x of Object.values(owners))schemas.prepare('INSERT INTO admitted VALUES(?,?,?,?,?)').run(x.installation,x.credential,x.generation,x.realm,x.owner);
  const proof=async(x,action,wire,signer=x.key)=>{
   const at=Date.now();
   const claims=sort({version:1,installation:x.installation,credential_id:x.credential,machine_generation:x.generation,
    action,request_sha256:sha(wire),issued_at_ms:at,submit_before_ms:at+30_000});
   const bytes=Buffer.from(JSON.stringify(['DJC-WATCH-MOMENTS-CORE-MACHINE-PROOF-V1',
    'synthetic-stage', 'watch_moment_alert',claims]));
   return 'v1.'+enc(claims)+'.'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},signer.privateKey,bytes)).toString('base64url');
  };
  let forwards=0,sends=0,mode='normal',last;
  const call=async(method,p,action,wire)=>{
   ++forwards;last={method,p,action,wire};
   // Staged proof ownership/replay fixture is independent of HTTPS; shipped
   // named RPC/DO has its own Workerd suites, and is not mocked in those suites.
   const [,body,signature]=p.split('.');
   const claims=JSON.parse(Buffer.from(body,'base64url'));
   const state=schemas.prepare('SELECT * FROM admitted WHERE installation=? AND credential=? AND generation=?')
    .get(claims.installation,claims.credential_id,claims.machine_generation);
   const owner=Object.values(owners).find(o=>o.installation===claims.installation);
   const wireObject=JSON.parse(wire);
   const bytes=Buffer.from(JSON.stringify(['DJC-WATCH-MOMENTS-CORE-MACHINE-PROOF-V1','synthetic-stage','watch_moment_alert',claims]));
   if(!state||claims.action!==action||claims.request_sha256!==sha(wire)||claims.submit_before_ms<=Date.now()||
    (wireObject&&typeof wireObject==='object'&&(wireObject.realm!==state.realm||wireObject.owner!==state.owner))||
    !await crypto.subtle.verify(
     {name:'ECDSA',hash:'SHA-256'},owner.key.publicKey,Buffer.from(signature,'base64url'),bytes))return Response.json({}, {status:403});
   if(mode==='throw')throw Error('not relayed');
   if(mode==='redirect')return new Response(null,{status:307,headers:{location:'https://example.invalid'}});
   if(mode==='oversize')return Response.json({body:'a'.repeat(37_000)});
   if(action==='publication_dispatch'){
    if(schemas.prepare('INSERT OR IGNORE INTO sent VALUES (?)').run(p).changes!==1)return Response.json({}, {status:403});
    ++sends;
   }
   return Response.json({accepted:true},{status:action==='publication_dispatch'?202:200,
    headers:{'set-cookie':'not-forwarded=1','x-upstream-private':'redact'}});
  };
  const rpc={watchOwnerSnapshot:(p,w)=>call('snapshot',p,'owner_snapshot',w),
   watchEnrollment:(p,a,w)=>call('enrollment',p,a,w),watchPublication:(p,a,w)=>call('publication',p,a,w)};
  const policy={endpoint,issuer,audience,bridgeServiceIdentity,
   resolveVerificationKey:async kid=>kid==='current-key'?access.publicKey:null};
  const ingress=mod.createSharedWatchMachineIngress(policy,rpc);
  const req=(data,bearer=accessToken,options={})=>new Request(options.url??endpoint,{method:options.method??'POST',
   body:options.method==='OPTIONS'||options.method==='GET'?undefined:options.raw??JSON.stringify(data),
   headers:{'content-type':'application/json','cf-access-jwt-assertion':bearer,...options.headers}});
  const bodyFor=async(x,action,changes={},signer=x.key)=>{
   const value=action==='native_challenge'?null:action==='pre_key_scope'?Buffer.alloc(32,42).toString('base64url'):
    sort({owner:x.owner,realm:x.realm,...changes});
   const wire=JSON.stringify(value);
   return {version:1,action,proof:await proof(x,action,wire,signer),wire};
  };
  const base=await bodyFor(owners.a,'owner_snapshot');
  assert.equal((await mod.default.fetch(req(base),{})).status,404);
  assert.equal((await mod.createSharedWatchMachineIngress(policy)(req(base))).status,404);
  assert.equal((await ingress(req(base,accessToken,{method:'OPTIONS'}))).status,404);
  assert.equal((await ingress(req(base,accessToken,{url:endpoint+'?fallback=1'}))).status,404);
  for(const headers of [{origin:'https://example.invalid'},{cookie:'unwanted=x'},{authorization:'Bearer forbidden'},
   {'content-encoding':'gzip'},{'sec-fetch-site':'same-origin'},{'content-type':'text/plain'},{'content-length':'36865'}])
    assert.equal((await ingress(req(base,accessToken,{headers}))).status,403);
  const now=Math.floor(Date.now()/1000);
  for(const jwt of ['',await token({aud:['b'.repeat(64)]}),await token({iss:'https://other.cloudflareaccess.com'}),
   await token({common_name:'unprovisioned-ha'}),await token({iat:now-31,exp:now+30}),await token({type:'user'}),await token({nbf:now+10}),
   await token({}, {alg:'none'}),await token({}, {kid:'untrusted-key'}),accessToken.replace(/\.[^.]+$/,'.AA')])
    assert.equal((await ingress(req(base,jwt))).status,403);
  for(const malformed of [{...base,owner:'foreign'},{...base,action:'create_owner'},{...base,wire:'{"realm":"sandbox","realm":"prod"}'},
   {...base,wire:'{"owner":"'+'x'.repeat(260)+'"}'},{...base,proof:'v1.valid.short'},{...base,wire:'x'.repeat(37_000)},
   {...base,action:'pre_key_scope',wire:'{}'},{...base,action:'pre_key_scope',wire:'"short"'},
   {...base,action:'native_challenge',wire:'{}'},{...base,action:'native_challenge',wire:' null'}])
    assert.equal((await ingress(req(malformed))).status,403);
  assert.equal((await ingress(req(base,accessToken,{raw:'{"version":1,"version":1}'}))).status,403);
  assert.equal(forwards,0);
  for(const x of Object.values(owners)){
   for(const action of ['owner_snapshot',...mod.watchMachineEnrollmentActions,...mod.watchMachinePublicationActions]){
    const input=await bodyFor(x,action);
    const ok=await ingress(req(input));
    assert.equal(ok.status,action==='publication_dispatch'?202:200);
    assert.deepEqual(await ok.json(),{accepted:true});
    assert.equal(ok.headers.get('set-cookie'),null);
    assert.equal(ok.headers.get('access-control-allow-origin'),null);
    assert.equal(ok.headers.get('x-upstream-private'),null);
    assert.deepEqual(last,{method:action==='owner_snapshot'?'snapshot':action.startsWith('publication_')?'publication':'enrollment',
     p:input.proof,action,wire:input.wire});
    if(action==='publication_dispatch')assert.equal((await ingress(req(input))).status,403);
   }
  }
  for(const foreign of [await bodyFor(owners.a,'publication_dispatch',{realm:'production'}),
   await bodyFor(owners.a,'publication_dispatch',{owner:owners.b.owner}),await bodyFor(owners.a,'publication_dispatch',{},b),
   await bodyFor({...owners.a,generation:2},'publication_dispatch')])
   assert.equal((await ingress(req(foreign))).status,403);
  assert.equal(sends,2);
  for(const failure of ['throw','redirect','oversize']){
   mode=failure;assert.equal((await ingress(req(base))).status,503);
  }
  assert.equal(sends,2);
 }finally{schemas.close();}
});
