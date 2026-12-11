import {env,runInDurableObject} from "cloudflare:test";
import {expect,it} from "vitest";
import {sha256Hex} from "../../../src/crypto";
import {canonical} from "../../../src/surface-push/wire";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {createWatchIndependentCoreAckVerifier} from "../../../src/watch-lifecycle/shared-watch-core-ack-verifier";
import {createWatchCoreAckAnchorOperator} from "../../../src/watch-lifecycle/shared-watch-core-ack-anchor-operator";

const algorithm={name:"ECDSA",namedCurve:"P-256"};
const b64=(buffer:ArrayBuffer)=>btoa(String.fromCharCode(...new Uint8Array(buffer))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
const frame=(purpose:string,kid:string,body:string)=>new TextEncoder().encode(canonical([purpose,kid,body]));
async function fixtureKey(kid:string){
 const key=await crypto.subtle.generateKey(algorithm,true,["sign","verify"]);
 const {x,y}=await crypto.subtle.exportKey("jwk",key.publicKey);
 const publicKey={kty:"EC",crv:"P-256",x:x!,y:y!} as const;
 return {key,pin:{kid,publicKey,fingerprintSha256:await sha256Hex(canonical(publicKey))}};
}

it("reads Core witness only after an independently signed exact operator anchor and permanently rejects after same-actor withdrawal",async()=>{
 const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const scope={installation:"operator-anchor-fixture",receiver:"operator-anchor-watch",incarnation:"pair-incarnation",
  epoch:3,key_fingerprint:"a".repeat(64)};
 const selection={scope,owner_hash:"b".repeat(64),device:"djconnect-watchos-ABCDEF123456",credential:"operator-anchor-credential",
  machine_generation:7,core_pair:{pair_binding:"c".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",
   profile_binding:"d".repeat(32)}};
 const start=Date.now();
 const actorName=(await watchRestoreActorName(scope))!;
 const [operator,core,foreign]=await Promise.all([fixtureKey("operator"),fixtureKey("core"),fixtureKey("foreign")]);
 const make=async(action:string,revision:number,selected=selection,signer=operator,extra={})=>{
  const body=canonical({v:1,action,revision,issued_ms:start,expires_ms:start+20_000,selection:selected,
   core_kid:core.pin.kid,core_fingerprint:core.pin.fingerprintSha256,...extra});
  return {kid:operator.pin.kid,body,signature:b64(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},
   signer.key.privateKey,frame("DJC-WATCH-CORE-ACK-ANCHOR-OPERATOR-V1",operator.pin.kid,body)))};
 };
 await runInDurableObject(namespace.get(namespace.idFromName(actorName)),async(_unused,state)=>{
  const sql=state.storage.sql, signal=new AbortController().signal;
  sql.exec("CREATE TABLE fixture_independent_permission (scope TEXT PRIMARY KEY, allow_install INTEGER, allow_withdraw INTEGER)");
  sql.exec("INSERT INTO fixture_independent_permission VALUES (?,1,1)",canonical(selection));
  const ports={actor:state,namespace,operator:operator.pin,coreSigner:core.pin,
   assertCurrent(candidate:unknown,action:"install"|"withdraw"){
    const live=sql.exec<{allow_install:number;allow_withdraw:number}>(
     "SELECT allow_install,allow_withdraw FROM fixture_independent_permission WHERE scope=?",canonical(candidate)).toArray()[0];
    if(!live||live[action==="install"?"allow_install":"allow_withdraw"]!==1)throw Error("independently withdrawn");
   }};
  const apply=createWatchCoreAckAnchorOperator(ports);
  const witness=createWatchIndependentCoreAckVerifier(ports,core.pin);
  const intent={operation:"claim",receipt:"receipt"};
  const body=canonical({v:1,...intent,receipt_sha256:"e".repeat(64),nonce_sha256:"f".repeat(64),
   ...selection,issued_ms:start,submit_before_ms:start+20_000});
  const proof={kid:core.pin.kid,body,signature:b64(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},core.key.privateKey,
   frame("DJC-WATCH-CORE-ORDINARY-ACK-WITNESS-V1",core.pin.kid,body)))};
  expect(await witness(proof,intent,signal)).toBeNull();
  const valid=await make("install",1);
  expect(await createWatchCoreAckAnchorOperator()(valid,signal)).toBe("denied");
  expect(await apply({...valid,publicKey:operator.pin.publicKey},signal)).toBe("denied");
  expect(await apply({...valid,body:" "+valid.body},signal)).toBe("denied");
  expect(await apply(await make("install",1,selection,core),signal)).toBe("denied");
  expect(await apply(await make("install",1,selection,foreign),signal)).toBe("denied");
  expect(await apply(await make("install",1,{...selection,scope:{...scope,receiver:"foreign-watch"}}),signal)).toBe("denied");
  expect(await apply(await make("install",1,{...selection,owner_hash:"9".repeat(64)}),signal)).toBe("denied");
  expect(await apply(await make("install",1,selection,operator,{expires_ms:start}),signal)).toBe("denied");
  expect(await apply(await make("install",2),signal)).toBe("denied");
  expect(await createWatchCoreAckAnchorOperator({...ports,assertCurrent:async()=>{}})(valid,signal)).toBe("denied");
  expect(await createWatchCoreAckAnchorOperator({...ports,operator:{...operator.pin,
   fingerprintSha256:"9".repeat(64)}})(valid,signal)).toBe("denied");
  expect(await createWatchCoreAckAnchorOperator({...ports,coreSigner:{...operator.pin,kid:core.pin.kid}})(valid,signal)).toBe("denied");
  expect(sql.exec("SELECT name FROM sqlite_master WHERE name='watch_core_ack_anchor_v1'").toArray()).toHaveLength(0);
  expect(await apply(valid,signal)).toBe("installed");
  expect(await apply(valid,signal)).toBe("denied");
  const checked=await witness(proof,intent,signal);
  expect(checked).not.toBeNull();
  expect(checked!.assertCurrent).not.toThrow();
  expect(await apply(await make("withdraw",3),signal)).toBe("denied");
  sql.exec("UPDATE fixture_independent_permission SET allow_install=0");
  expect(await apply(await make("withdraw",2),signal)).toBe("withdrawn");
  expect(checked!.assertCurrent).toThrow();
  expect(await witness(proof,intent,signal)).toBeNull();
  sql.exec("UPDATE fixture_independent_permission SET allow_install=1");
  expect(await apply(await make("install",1),signal)).toBe("denied");
  expect(await apply(await make("withdraw",2),signal)).toBe("denied");
  expect(sql.exec("SELECT revision,state FROM watch_core_ack_anchor_v1").one()).toEqual({revision:2,state:"withdrawn"});
 });
});

it("a lost operator selection after durable reservation leaves a closed non-adoptable slot", async()=>{
 const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const selection={scope:{installation:"operator-anchor-race",receiver:"operator-anchor-watch",incarnation:"pair-incarnation",
  epoch:3,key_fingerprint:"a".repeat(64)},owner_hash:"b".repeat(64),device:"djconnect-watchos-ABCDEF123456",
  credential:"operator-anchor-credential",machine_generation:7,core_pair:{pair_binding:"c".repeat(64),
   pair_generation:"01234567-89ab-4cde-8f01-234567890123",profile_binding:"d".repeat(32)}};
 const [operator,core]=await Promise.all([fixtureKey("operator"),fixtureKey("core")]);
 const name=(await watchRestoreActorName(selection.scope))!;
 await runInDurableObject(namespace.get(namespace.idFromName(name)),async(_unused,state)=>{
  const at=Date.now(),signal=new AbortController().signal;
  const make=async(action:string,revision:number)=>{
   const body=canonical({v:1,action,revision,issued_ms:at,expires_ms:at+20_000,selection,
    core_kid:core.pin.kid,core_fingerprint:core.pin.fingerprintSha256});
   return {kid:operator.pin.kid,body,signature:b64(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},
    operator.key.privateKey,frame("DJC-WATCH-CORE-ACK-ANCHOR-OPERATOR-V1",operator.pin.kid,body)))};
  };
  let calls=0;
  const ports={actor:state,namespace,operator:operator.pin,coreSigner:core.pin,
   assertCurrent(){if(++calls===3)throw Error("fixture loses independent selection after reservation");}};
  const input=await make("install",1);
  expect(await createWatchCoreAckAnchorOperator(ports)(input,signal)).toBe("outcome_unknown");
  expect(state.storage.sql.exec("SELECT revision,state FROM watch_core_ack_anchor_v1").one()).toEqual({revision:1,state:"withdrawn"});
  const reviewed=createWatchCoreAckAnchorOperator({...ports,assertCurrent(){}});
  expect(await reviewed(input,signal)).toBe("denied");
  expect(await reviewed(await make("withdraw",2),signal)).toBe("withdrawn");
  expect(state.storage.sql.exec("SELECT revision,state FROM watch_core_ack_anchor_v1").one()).toEqual({revision:2,state:"withdrawn"});
  expect(await reviewed(input,signal)).toBe("denied");
 });
});
