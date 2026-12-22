// Run with Node and a JSON object containing only Apple's public common
// issuer_b64 and signer_b64 on stdin. No device evidence or enrollment.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {refreshAppleReceiptCertificateStatus,NativeReceiptStatusUnavailable} from '../coordinator/host-app-wake-receiving/native-apple-evidence.mjs';
import {RequestWindow} from '../coordinator/host-app-wake-receiving/request-window.ts';
const publicChain=JSON.parse(readFileSync(0,'utf8'));
assert.deepEqual(Object.keys(publicChain).sort(),['issuer_b64','signer_b64']);
const captured=new Map();
async function verify(fetcher){
 const window=new RequestWindow(Date.now,AbortSignal.timeout(6000));
 try{return await refreshAppleReceiptCertificateStatus(publicChain,window,fetcher);}
 finally{window.close();}
}
const first=await verify(async(url,init)=>{
 const response=await fetch(url,init);
 captured.set(init.method,response.clone());
 return response;
});
assert.ok(first.expiresAt>Date.now());
for(const [mode,expected] of [['gateway',2],['network',2],['retry-after',1],['denied',1],['corrupt',1],['persistent',2]]){
 let posts=0;
 const operation=verify(async(_,init)=>{
  if(init.method==='POST'){
   posts++;
   if(mode==='retry-after')return new Response(null,{status:503,headers:{'retry-after':'30'}});
   if(mode==='denied')return new Response(null,{status:403});
   if(mode==='corrupt')return new Response('invalid',{headers:{'content-type':'application/ocsp-response'}});
   if(mode==='network'&&posts===1)throw new TypeError('network');
   if(mode==='persistent'||posts===1)return new Response(null,{status:503});
  }
  return captured.get(init.method).clone();
 });
 if(mode==='gateway'||mode==='network')assert.ok((await operation).expiresAt>Date.now());
 else await assert.rejects(operation,NativeReceiptStatusUnavailable);
 assert.equal(posts,expected);
 console.log(mode,'passed');
}
