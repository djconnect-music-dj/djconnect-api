import {env,runInDurableObject} from "cloudflare:test";
import {expect,it,vi} from "vitest";
import base from "../../../migrations/0001_initial.sql?raw";
import install from "../../../migrations/0002_install_tokens.sql?raw";
import marker from "../../../migrations/0039_protected_watch_registration_writes.sql?raw";
import {issueInstallToken} from "../../../src/repositories/installTokens";
import {sha256Hex} from "../../../src/crypto";
import {buildApnsPayload} from "../../../src/apns";
import {watchRestoreActorName,watchDispatchScopeBinding} from "../../../src/watch-lifecycle/dispatch-identity";
import {createSharedWatchAskDJEgress,watchAskDJEgressSigningBytes} from "../../../src/watch-lifecycle/shared-watch-ask-dj-egress";
import {openSharedWatchProviderOrder} from "../../../src/watch-lifecycle/shared-watch-provider-order";
import {canonical} from "../../../src/surface-push/wire";

it("requires a separate signed native Ask role, then commits token rejection to the same Moments actor",async()=>{
 const schema=async(text:string)=>{
  for (const statement of text.replace(/^\s*--[^\n]*$/gm,"").trim().split(/(?<=;)\s*(?=CREATE (?:TABLE|INDEX|TRIGGER))/))
   if(statement.trim())await env.DB.prepare(statement.replace(/CREATE (TABLE|INDEX|TRIGGER) (?!IF NOT EXISTS)/,"CREATE $1 IF NOT EXISTS ")).run();
 };
 await schema(base);
 for(const field of ["moment_owner_hash TEXT","moment_opt_in_id TEXT","moment_opt_in_at_ms INTEGER"])
  await env.DB.prepare("ALTER TABLE registrations ADD COLUMN "+field).run();
 await schema(install);
 await schema(marker);
 const ns=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const create=()=>crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
 const [ask,moments]=await Promise.all([create(),create()]);
 const hash=async(k:CryptoKey)=>{const der=await crypto.subtle.exportKey("spki",k) as ArrayBuffer;
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",der)),v=>v.toString(16).padStart(2,"0")).join("");};
 const scope={installation:"separate-ask-egress-install",receiver:"watch-receiver",incarnation:"pair-1",epoch:1,key_fingerprint:"b".repeat(64)};
 const credential=await issueInstallToken(env.DB,{ha_install_id:scope.installation});
 const token="a".repeat(64), tokenSha256=await sha256Hex(token), nonce="fixture-native-nonce", nonceSha256=await sha256Hex(nonce);
 const owner="c".repeat(64), device="djconnect-watchos-AB1234CD5678", registration="fixture-ask-reg", realm="sandbox" as const;
 await env.DB.prepare(`INSERT INTO registrations (id,ha_install_id,ha_user_hash,device_id,client_type,apns_token_hash,apns_token_nonce,
  apns_environment,topic,app_bundle_id,categories_json) VALUES (?,?,?,?,'watchos',?,?,'sandbox','dev.djconnect.ios.watch','dev.djconnect.ios.watch','["ask_dj"]')`)
  .bind(registration,scope.installation,owner,device,tokenSha256,nonce).run();
 await env.DB.prepare("INSERT INTO protected_watch_registrations (installation,device,scope,registration,nonce,token_hash) VALUES (?,?,?,?,?,?)")
  .bind(scope.installation,device,watchDispatchScopeBinding(scope),registration,nonce,tokenSha256).run();
 const body=JSON.stringify(buildApnsPayload({event_type:"ask_dj_response"}));
 const grant={version:1,audience:"djconnect-native-watch-ask-dj-egress-v1",role:"watch_ask_dj_alert",scope,credential:credential.id,
  machineGeneration:1,pairBinding:"d".repeat(64),pairGeneration:"01234567-89ab-4cde-8f01-234567890123",
  owner,device,registration,tokenSha256,nonceSha256,realm,operation:"once",payloadSha256:await sha256Hex(body),expiresMs:Date.now()+9000};
 const sign=async(g:unknown,key=ask.privateKey)=>new Uint8Array(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,watchAskDJEgressSigningBytes(g)));
 const url="https://api.sandbox.push.apple.com/3/device/"+token;
 const initBase={method:"POST",redirect:"manual" as const,body,headers:{
  "apns-topic":"dev.djconnect.ios.watch","apns-push-type":"alert"}};
 const stub=ns.get(ns.idFromName((await watchRestoreActorName(scope))!));
 await runInDurableObject(stub,async(_instance,actor)=>{
  const init={...initBase,signal:new AbortController().signal};

  let exclusive=false;
  const provider=vi.fn(async()=>new Response(null,{status:200}));
  const ports={actor,namespace:ns,db:env.DB,issuer:ask.publicKey,excludedIssuerFingerprints:[await hash(moments.publicKey)],
   capture(){return exclusive?()=>{}:null;},provider};
  const egress=createSharedWatchAskDJEgress(ports);
  await expect(createSharedWatchAskDJEgress()(canonical(grant),await sign(grant),url,init)).rejects.toThrow();
  await expect(egress(canonical(grant),await sign(grant),url,init)).rejects.toThrow(); // unmigrated legacy access
  exclusive=true;
  const otherRole={...grant,role:"watch_moment_alert"};
  await expect(egress(canonical(otherRole),await sign(otherRole),url,init)).rejects.toThrow();
  await expect(egress(canonical(grant),await sign(grant,moments.privateKey),url,init)).rejects.toThrow();
  await expect(egress(canonical(grant),await sign(grant),url,{...init,body:body.replace("ask_dj_response","dj_moment_published")})).rejects.toThrow();
  expect(provider).not.toHaveBeenCalled();
  expect((await egress(canonical(grant),await sign(grant),url,init)).status).toBe(200);
  await expect(egress(canonical(grant),await sign(grant),url,init)).rejects.toThrow();
  expect(provider).toHaveBeenCalledOnce();
  const momentsOrder=(await openSharedWatchProviderOrder(actor,ns,{scope,registration,tokenSha256,nonceSha256,realm}))!;
  momentsOrder.assertUnblocked();
  provider.mockResolvedValueOnce(new Response(null,{status:410}));
  const rejected={...grant,operation:"second"};
  expect((await egress(canonical(rejected),await sign(rejected),url,init)).status).toBe(410);
  expect(()=>momentsOrder.assertUnblocked()).toThrow();
  await expect(momentsOrder.wrap(provider,()=>{})(url,init)).rejects.toThrow();
  expect(provider).toHaveBeenCalledTimes(2);
 });
});
