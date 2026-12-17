import {env,runInDurableObject} from "cloudflare:test";
import {expect,it} from "vitest";
import {canonical} from "../../../src/surface-push/wire";
import {sha256Hex} from "../../../src/crypto";
import {watchRestoreActorName} from "../../../src/watch-lifecycle/dispatch-identity";
import {createWatchCoreAckTrustSelector} from "../../../src/watch-lifecycle/shared-watch-core-ack-trust-selection";
import {createWatchCoreAckAnchorOperator} from "../../../src/watch-lifecycle/shared-watch-core-ack-anchor-operator";

const reviewPurpose="DJC-WATCH-CORE-ACK-OPERATOR-TRUST-PACKAGE-V1";
const cursorPurpose="DJC-WATCH-CORE-ACK-NONROLLBACK-CURSOR-V1";
const controlPurpose="DJC-WATCH-CORE-ACK-ANCHOR-OPERATOR-V1";
const base64=(raw:ArrayBuffer)=>btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
async function makeKey(kid:string){
 const key=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign","verify"]);
 const {x,y}=await crypto.subtle.exportKey("jwk",key.publicKey);
 const publicKey={kty:"EC",crv:"P-256",x:x!,y:y!} as const;
 return {pin:{kid,fingerprintSha256:await sha256Hex(canonical(publicKey)),publicKey},async sign(purpose:string,value:unknown){
  const body=canonical(value),raw=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key.privateKey,
   new TextEncoder().encode(canonical([purpose,kid,body])));
  return {kid,body,signature:base64(raw)};
 }};
}

it("joins only independently challenged current nonrollback selection to the exact operator inside real actor SQLite",async()=>{
 const namespace=(env as unknown as {ACTOR:DurableObjectNamespace}).ACTOR;
 const scope={installation:"trust-selection-fixture",receiver:"trust-selection-watch",incarnation:"pair-trial",
  epoch:3,key_fingerprint:"a".repeat(64)};
 const selection={scope,owner_hash:"b".repeat(64),device:"djconnect-watchos-ABCDEF123456",credential:"fixture-credential",
  machine_generation:7,core_pair:{pair_binding:"c".repeat(64),pair_generation:"01234567-89ab-4cde-8f01-234567890123",
   profile_binding:"d".repeat(32)}};
 const [reviewRoot,cursorRoot,operator,core]=await Promise.all(["review","cursor","operator","core"].map(makeKey));
 const name=(await watchRestoreActorName(scope))!;
 await runInDurableObject(namespace.get(namespace.idFromName(name)),async(_unused,state)=>{
  const at=Date.now(),signal=new AbortController().signal;
  const policy={v:1,package_id:"exact-fixture-package",relay_source:"a".repeat(40),core_source:"b".repeat(40),
   selection,operator:operator.pin,core_signer:core.pin,issued_ms:at,expires_ms:at+10_000};
  const verifiedPackage=await reviewRoot.sign(reviewPurpose,policy);
  const pkg=await sha256Hex(verifiedPackage.body),selectionHash=await sha256Hex(canonical(selection));
  const sql=state.storage.sql;
  sql.exec("CREATE TABLE fixture_witnessed_head (pkg TEXT, selection TEXT, restore_epoch TEXT, revision INTEGER, head_sha256 TEXT, state TEXT)");
  const fresh={restore_epoch:"a".repeat(64),revision:6,head_sha256:"6".repeat(64),state:"eligible"};
  let authoritative=fresh,mode="",calls=0;
  let previousProof:Awaited<ReturnType<typeof cursorRoot.sign>>|undefined;
  const setLocal=(value:typeof fresh)=>{
   sql.exec("DELETE FROM fixture_witnessed_head");
   sql.exec("INSERT INTO fixture_witnessed_head VALUES (?,?,?,?,?,?)",pkg,selectionHash,value.restore_epoch,
    value.revision,value.head_sha256,value.state);
  };
  setLocal(fresh);
  const pick=createWatchCoreAckTrustSelector({actor:state,namespace,relaySource:policy.relay_source,coreSource:policy.core_source,
   reviewRoot:reviewRoot.pin,cursorRoot:cursorRoot.pin,
   async readIndependentCursor(request){
    calls++;
    expect(request.actor_name).toBe(name);
    expect(request.package_sha256).toBe(pkg);
    expect(request.selection_sha256).toBe(selectionHash);
    const now=Date.now();
    const frame={v:1,...request,cursor:authoritative,issued_ms:now,expires_ms:now+5_000};
    if(mode==="replay")return previousProof;
    if(mode==="wrong-purpose")return cursorRoot.sign(reviewPurpose,frame);
    if(mode==="review-is-not-cursor")return reviewRoot.sign(cursorPurpose,frame);
    if(mode==="expired")return cursorRoot.sign(cursorPurpose,{...frame,expires_ms:now});
    previousProof=await cursorRoot.sign(cursorPurpose,frame);
    return previousProof;
   },
   readActorCursor(p,s){
    return sql.exec("SELECT restore_epoch,revision,head_sha256,state FROM fixture_witnessed_head WHERE pkg=? AND selection=?",p,s).toArray()[0];
   }});
  expect(await createWatchCoreAckTrustSelector()(verifiedPackage,signal)).toBeNull();
  expect(await pick(await operator.sign(reviewPurpose,policy),signal)).toBeNull();
  expect(await pick(await reviewRoot.sign(reviewPurpose,{...policy,operator:reviewRoot.pin}),signal)).toBeNull();
  expect(await pick(await reviewRoot.sign(reviewPurpose,{...policy,relay_source:"f".repeat(40)}),signal)).toBeNull();
  expect(calls).toBe(0);
  const selected=await pick(verifiedPackage,signal);
  expect(selected).not.toBeNull();
  expect(selected!.assertCurrent(selection,"install")).toBeUndefined();
  expect(()=>selected!.assertCurrent({...selection,credential:"other"},"install")).toThrow();
  for(const denial of ["replay","wrong-purpose","review-is-not-cursor","expired"]){
   mode=denial;expect(await pick(verifiedPackage,signal)).toBeNull();
  }
  mode="";
  const old={...fresh,revision:5,head_sha256:"5".repeat(64)};
  setLocal(old); // Simulate older actor snapshot, independent witness remains at 6.
  expect(()=>selected!.assertCurrent(selection,"install")).toThrow();
  expect(await pick(verifiedPackage,signal)).toBeNull();
  setLocal(fresh);
  const use=(picked:NonNullable<typeof selected>)=>createWatchCoreAckAnchorOperator({actor:state,namespace,...picked});
  const command=(action:string,revision:number)=>operator.sign(controlPurpose,{v:1,action,revision,issued_ms:at,expires_ms:at+10_000,
   selection,core_kid:core.pin.kid,core_fingerprint:core.pin.fingerprintSha256});
  expect(await use(selected!)(await command("install",1),signal)).toBe("installed");
  authoritative={...fresh,revision:7,head_sha256:"7".repeat(64),state:"withdraw_only"};
  setLocal(authoritative);
  expect(()=>selected!.assertCurrent(selection,"install")).toThrow();
  const withdraw=await pick(verifiedPackage,signal);
  expect(withdraw).not.toBeNull();
  expect(()=>withdraw!.assertCurrent(selection,"install")).toThrow();
  expect(await use(withdraw!)(await command("withdraw",2),signal)).toBe("withdrawn");
  authoritative={...authoritative,revision:8,head_sha256:"8".repeat(64),state:"retired"};
  setLocal(authoritative);
  expect(await pick(verifiedPackage,signal)).toBeNull();
  expect(()=>withdraw!.assertCurrent(selection,"withdraw")).toThrow();
 });
});
