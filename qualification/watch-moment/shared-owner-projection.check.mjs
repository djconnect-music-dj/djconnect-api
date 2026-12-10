/** Exact shipped SQL, actual in-memory SQLite, independent synthetic source ports, no network. */
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {test} from 'node:test';
import {readFile} from 'node:fs/promises';
import {build} from 'esbuild';
const compiled=await build({entryPoints:['src/watch-lifecycle/shared-watch-owner-projection.ts'],
 write:false,bundle:true,platform:'node',format:'esm',target:'es2024'});
const {createSharedWatchOwnerProjection}=await import('data:text/javascript;base64,'+
 Buffer.from(compiled.outputFiles[0].contents).toString('base64'));
const migration=async name=>readFile(new URL('../../migrations/'+name,import.meta.url),'utf8');

test('private Watch owner activation and ordered revocation use exact protected evidence and atomic registry fences',async()=>{
 const sql=new DatabaseSync(':memory:');
 try{
  for(const name of ['0002_install_tokens.sql','0012_watch_lifecycle.sql','0042_shared_watch_moment_owners.sql'])
   sql.exec(await migration(name));
  const db={prepare(code){return {bind(...args){return {async run(){
   const result=sql.prepare(code).run(...args);return {meta:{changes:Number(result.changes)}};
  }}}}}};
  const H=c=>c.repeat(64), now=Date.now();
  const a={credential_id:'install-token-A',installation:'ha-A',machine_generation:10,receiver:'receiver-A',
   incarnation:'first',epoch:7,key_fingerprint:H('f'),pair_binding:H('1'),pair_generation:'f51a8427-1707-40f2-ade6-8a01c53768a5',
   profile_binding:'2'.repeat(32),ha_user_hash:H('a'),device_id:'djconnect-watchos-AbCdEf123456',realm:'sandbox',
   signed_build:'41123',release_receipt_sha256:H('b'),expires_ms:now+50_000};
  const b={...a,credential_id:'install-token-B',installation:'ha-B',receiver:'receiver-B',epoch:4,
   key_fingerprint:H('e'),ha_user_hash:H('c'),device_id:'djconnect-watchos-AbCdEf123457',
   signed_build:'41124',realm:'production',release_receipt_sha256:H('d')};
  const pref={revision:3,operation:'preference-3',body_hash:H('3')};
  for(const o of [a,b]){
   sql.prepare('INSERT INTO install_tokens(id,ha_install_id,ha_user_hash,token_hash,token_prefix) VALUES(?,?,?,?,?)')
    .run(o.credential_id,o.installation,o.ha_user_hash,o.credential_id,'synthetic');
   sql.prepare('INSERT INTO watch_lifecycle_issuer VALUES(?,?,?,?,?,?)')
    .run(o.installation,o.epoch,o.key_fingerprint,'watch-lifecycle',1,'synthetic-not-an-authorization');
   sql.prepare(`INSERT INTO watch_lifecycle_preference
    (installation,receiver,incarnation,epoch,revision,enabled,sealed,retired,operation,body_hash)
    VALUES(?,?,?,?,?,1,0,0,?,?)`).run(o.installation,o.receiver,o.incarnation,o.epoch,pref.revision,pref.operation,pref.body_hash);
  }
  assert.equal(createSharedWatchOwnerProjection(db),null);
  const proof=new WeakMap(),sets=new Map([a,b].map(o=>[o.release_receipt_sha256,o]));
  let latch=false,releaseCurrent=true,proofCurrent=true;
  const project=createSharedWatchOwnerProjection(db,{
    admit:async wire=>proof.get(wire)??null,
    readRelease:async digest=>{
     const o=sets.get(digest);if(!o)return null;
     return {role:'watch_moment_alert',release:{platform:'watchos',bundle_id:'dev.djconnect.ios.watch',team_id:'ZEML4LPXH4',
      signed_build:o.signed_build,distribution:o.realm==='sandbox'?'development':'testflight',
      apns_environment:o.realm,protected_release_receipt_sha256:digest},expiresAtMs:now+60_000,
      assertCurrent(){if(!releaseCurrent)throw Error('release retired');}};
    },
    async withOwnerTransition(intent,signal,commit){
     if(intent.action!=='activate'&&!latch)throw Error('same-actor negative not latched');
     return commit(()=>{if(!proofCurrent)throw Error('owner authority stale');});
    },
  });
  const invoke=(owner,action='activate',preference=action==='activate'?pref:null)=>{
   const wire={};proof.set(wire,{owner,action,preference});
   return project(wire,new AbortController().signal);
  };
  const preference=(installation,flags)=>sql.prepare(`UPDATE watch_lifecycle_preference SET ${flags} WHERE installation=?`).run(installation);
  const rows=()=>sql.prepare('SELECT installation,machine_generation,retired FROM shared_watch_moment_owners_v1 ORDER BY installation,machine_generation')
    .all().map(row=>[row.installation,row.machine_generation,row.retired]);
  assert.equal(await project({owner:a},new AbortController().signal),false);
  assert.equal(await invoke({...a,installation:b.installation,receiver:b.receiver,epoch:b.epoch,key_fingerprint:b.key_fingerprint}),false);
  assert.equal(await invoke({...a,ha_user_hash:b.ha_user_hash}),false);
  assert.equal(await invoke({...a,pair_generation:'other-surface-generation'}),false);
  assert.equal(await invoke({...a,realm:'production'}),false);
  assert.equal(await invoke({...a,expires_ms:now-1}),false);
  assert.equal(await invoke({...a,expires_ms:now+70_000}),false);
  assert.equal(await invoke(a,'activate',{...pref,body_hash:H('9')}),false);
  releaseCurrent=false;assert.equal(await invoke(a),false);releaseCurrent=true;
  proofCurrent=false;assert.equal(await invoke(a),false);proofCurrent=true;
  preference(a.installation,'enabled=0');assert.equal(await invoke(a),false);
  preference(a.installation,'enabled=1,sealed=1');assert.equal(await invoke(a),false);
  preference(a.installation,'sealed=0,retired=1');assert.equal(await invoke(a),false);
  preference(a.installation,'retired=0');
  // Competition for the same credential cannot produce two active owners.
  const activated=await Promise.all([invoke(a),invoke(a)]);
  assert.deepEqual(activated.sort(),[false,true]);
  assert.equal(await invoke(b),true);
  assert.equal(await invoke({...a,machine_generation:11}),false);
  assert.deepEqual(rows(),[['ha-A',10,0],['ha-B',10,0]]);
  assert.equal(await invoke(a,'off'),false);
  latch=true;
  assert.equal(await invoke({...a,pair_binding:b.profile_binding},'off'),false);
  preference(a.installation,'enabled=0');
  assert.equal(await invoke(a,'off'),true);
  assert.equal(await invoke({...a,machine_generation:11}),false);
  preference(a.installation,'enabled=1');
  assert.equal(await invoke(a),false); // No resurrection of a generation.
  const a2={...a,machine_generation:11};
  assert.equal(await invoke(a2),true);
  assert.equal(await invoke(a,'retire'),false);
  sql.prepare('UPDATE install_tokens SET disabled=1 WHERE id=?').run(a.credential_id);
  assert.equal(await invoke(a2,'retire'),true);
  assert.equal(await invoke({...a,machine_generation:12}),false);
  assert.deepEqual(rows(),[['ha-A',10,1],['ha-A',11,1],['ha-B',10,0]]);
 }finally{sql.close();}
});
