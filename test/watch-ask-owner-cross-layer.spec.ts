import {expect,it} from "vitest";
import fixture from "./watch-ask-owner-cross-layer.fixture.json";
import {base64Encode,base64Url} from "../src/crypto";
import {verifyWatchAskOwnerProof,watchAskOwnerStatusSigningBytes,WATCH_ASK_OWNER_AUDIENCE,WATCH_ASK_OWNER_ROLE,
 type WatchAskStatusScope,type WatchAskStatusEnvelope,type CurrentWatchAskOwner} from "../src/native-push/watch-ask-owner-proof";
const algorithm={name:"ECDSA",namedCurve:"P-256"}, timing={name:"ECDSA",hash:"SHA-256"};
type Row = {scenario:string;current_scope:WatchAskStatusScope|null;request_scope:WatchAskStatusScope|null;
 envelope:Omit<WatchAskStatusEnvelope,"signature">|null;transcript_b64url:string|null;nonce:string;expect_current:boolean;at:number};

it("replays Swift explicit-choice and Python durable-state facts through the real Relay P-256 reader, never implicitly granting",async()=>{
 const rows=fixture.rows as Row[];
 const key=await crypto.subtle.generateKey(algorithm,true,["sign","verify"]);
 const spki=await crypto.subtle.exportKey("spki",key.publicKey);
 const fingerprint=new Uint8Array(await crypto.subtle.digest("SHA-256",spki)).toHex();
 const observed=new Map<string,boolean>();
 let previouslyVerified:Awaited<ReturnType<typeof verifyWatchAskOwnerProof>>=null;
 let current:WatchAskStatusScope|null=null;
 for(const row of rows){
  current=row.current_scope;
  if(!row.envelope||!row.request_scope){
   observed.set(row.scenario,false);
   continue;
  }
  const bytes=watchAskOwnerStatusSigningBytes(row.envelope);
  expect(base64Url(new Uint8Array(bytes).buffer),row.scenario).toBe(row.transcript_b64url);
  const proof={...row.envelope,signature:base64Url(await crypto.subtle.sign(timing,key.privateKey,bytes))};
  const capture=async (selected:WatchAskStatusScope):Promise<CurrentWatchAskOwner|null>=>{
   const scope=current;
   if(!scope)return null;
   // Modeled protected authority. This never grants to user-supplied key or
   // owner proof; its current facts came from the Python model, not the proof.
   return {role:WATCH_ASK_OWNER_ROLE,scope,issuer_generation:7,public_spki_b64:base64Encode(spki),
    public_spki_sha256:fingerprint,expires_at_ms:30_000,assertCurrent(){
     if(!current||current!==scope||selected.pair_generation!==scope.pair_generation)throw Error("fixture_revoked");
    }};
  };
  const lease=await verifyWatchAskOwnerProof({scope:row.request_scope,challengeNonce:row.nonce,
   proof,signal:new AbortController().signal,authority:{capture},now:()=>row.at});
  observed.set(row.scenario,lease!==null);
  expect(lease!==null,row.scenario).toBe(row.expect_current);
  if(row.scenario==="explicit_on")previouslyVerified=lease;
  if(row.scenario==="explicit_off")expect(()=>previouslyVerified?.assertCurrent()).toThrow();
 }
 expect(observed.get("legacy_recheck")).toBe(false);
 expect(observed.get("explicit_on")).toBe(true);
 expect(observed.get("explicit_off")).toBe(false);
 expect(observed.get("stale_challenge_after_off")).toBe(false);
 expect(observed.get("stale_after_repair")).toBe(false);
 expect(observed.get("fresh_after_repair")).toBe(true);
 expect(observed.get("old_challenge_after_repair")).toBe(false);
});
