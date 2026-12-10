/** Closed production adapter verification, without real Cloudflare identities or fetch. */
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {readFile} from 'node:fs/promises';
import {build} from 'esbuild';
const original=globalThis.fetch;
globalThis.fetch=()=>{throw Error('network forbidden');};
try{
 const compiled=await build({entryPoints:['src/watch-lifecycle/shared-watch-reviewed-assembly.ts'],
  write:false,bundle:true,platform:'node',format:'esm',target:'es2024',
  banner:{js:'import {createRequire} from "node:module"; const require=createRequire(process.cwd()+"/package.json");'},plugins:[{
   name:'closed-test-platform-classes',setup(p){
    p.onResolve({filter:/^cloudflare:workers$/},()=>({path:'platform',namespace:'closed-test-platform'}));
    p.onLoad({filter:/.*/,namespace:'closed-test-platform'},()=>({contents:
     'class Base { constructor(ctx,env){this.ctx=ctx;this.env=env;} }; export class WorkerEntrypoint extends Base{} export class DurableObject extends Base{}'}));
   },
  }]});
 const runtime=await import('data:text/javascript;base64,'+Buffer.from(compiled.outputFiles[0].contents).toString('base64'));
 test('production defaults never expose a usable public route, actor, projector or release intake',async()=>{
  const fake={DB:new Proxy({}, {get(){throw Error('DB access forbidden');}})};
  const closed=runtime.createReviewedWatchProductionAssembly();
  assert.equal(closed.releaseIntake(fake),null);
  assert.equal(closed.ownerProjection(fake),null);
  assert.equal((await runtime.default.fetch()).status,404);
  assert.equal((await new runtime.WatchMomentRpc({},fake).watchEnrollment('potential','native_challenge','null')).status,403);
  assert.equal((await new runtime.WatchMomentRpc({},fake).watchPublication('potential','publication_dispatch','{}')).status,403);
  assert.equal((await new runtime.WatchMomentRpc({},fake).watchOwnerSnapshot('potential','{}')).status,403);
  assert.equal((await new runtime.WatchMomentOwner({},fake).fetch()).status,404);
  let producerCalled=false;
  const cut=runtime.createReviewedWatchProductionAssembly({
   selectOperatorPlane:()=>null,
   selectRuntime:()=>{producerCalled=true;throw Error('partial assembly cannot admit');},
   releaseIssuer:{verify(){throw Error('not provisioned');}},
  });
  assert.equal(cut.ownerProjection(fake),null);
  assert.equal((await new cut.WatchMomentRpc({},fake).watchPublication('potential','publication_dispatch','{}')).status,403);
  assert.equal(producerCalled,false);
 });
 test('production manifest records prerequisites only and no installed bindings or activated host',async()=>{
  const dir=new URL('../../deployment/watch-lifecycle/',import.meta.url);
  const object=async name=>JSON.parse(await readFile(new URL(name,dir),'utf8'));
  const manifest=await object('watch-machine-assembly-plan-v1.json');
  assert.equal(manifest.activation_allowed,false);
  assert.equal(manifest.release_scope,'ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE');
  assert.equal(manifest.access.authorize_per_ha,false);
  for(const field of ['issuer','audience','bridge_service_identity','endpoint'])assert.equal(manifest.access[field],null);
  assert.ok(manifest.evidence_required.includes('same_actor_ordered_on_off_retirement_and_encrypted_registration_change'));
  for(const part of ['edge','authority','broker']){
   const cfg=await object(`watch-machine-${part}.closed.jsonc`);
   assert.equal(cfg.workers_dev,false);
   assert.equal(cfg.preview_urls,false);
   assert.deepEqual(cfg.routes,[]);
   for(const field of ['vars','secrets','services','durable_objects','migrations','d1_databases'])
    assert.equal(Object.hasOwn(cfg,field),false,field);
  }
 });
}finally{globalThis.fetch=original;}
