/** Mount the exact compiled bytes in closed local Workerd, not a rollout proof. */
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {readFile} from "node:fs/promises";
import {createRequire} from "node:module";
import {isAbsolute,join,resolve} from "node:path";

const [repo, modulesDirectory, expectedSource, extra] = process.argv.slice(2);
assert(isAbsolute(repo) && isAbsolute(modulesDirectory) && /^[a-f0-9]{40}$/.test(expectedSource) && !extra);
const modulesRoot=resolve(modulesDirectory);
const lock=JSON.parse(await readFile(join(repo,"package-lock.json"),"utf8"));
const require=createRequire(createRequire(join(repo,"package.json")).resolve("wrangler"));
assert.equal(require("miniflare/package.json").version,lock.packages["node_modules/wrangler/node_modules/miniflare"].version);
const {Miniflare,convertV4MiniflareOptions,Log,LogLevel}=require("miniflare");
const report=JSON.parse(await readFile(join(modulesRoot,"local-compile-measurement.json"),"utf8"));
const hash = data => createHash("sha256").update(data).digest("hex");
const names=["relay-api","watch-machine-authority","watch-machine-broker","watch-machine-edge"];
assert.equal(report.kind,"untrusted_local_fresh_compile_measurement_v1");
assert.equal(report.source_sha,expectedSource);
assert.equal(report.package_lock_sha256,hash(await readFile(join(repo,"package-lock.json"))));
assert.deepEqual(Object.keys(report.module_sha256).sort(),names.map(name=>name+".mjs"));
let outboundAttempts=0;
const workers=[], checked={};
for(const name of names) {
  const file=name+".mjs", path=join(modulesRoot,file), bytes=await readFile(path), contents=bytes.toString("utf8");
  assert.deepEqual(Buffer.from(contents),bytes);
  assert.equal(hash(bytes),report.module_sha256[file]);
  checked[name]=[];
  workers.push({
    name, modulesRoot, modules:[{type:"ESModule",path,contents}],
    compatibilityDate:"2026-06-20",compatibilityFlags:["nodejs_compat"],
    ...(name==="watch-machine-authority" && {
      durableObjects:{WATCH_MOMENTS_OWNER:{className:"WatchMomentOwner",useSQLite:true}}
    }),
    outboundService:()=>{outboundAttempts++; return new Response(null,{status:503});},
  });
}
const probeSource = `export default {async fetch(_request, env) {
  async function check(target) {
    const responses = await Promise.all([
      target.watchEnrollment("offline-fixture", "native_challenge", "null"),
      target.watchPublication("offline-fixture", "publication_dispatch", "{}"),
      target.watchOwnerSnapshot("offline-fixture", "{}"),
    ]);
    return await Promise.all(responses.map(async response => {
      await response.body?.cancel();
      return response.status;
    }));
  }
  const owner = env.OWNER.get(env.OWNER.idFromName("offline-closed-fixture"));
  return Response.json({rpc:await check(env.AUTHORITY), actor:await check(owner)});
}};`;
workers.push({
  name:"closed-private-binding-probe", modulesRoot,
  modules:[{type:"ESModule",path:join(modulesRoot,"probe.mjs"),contents:probeSource}],
  compatibilityDate:"2026-06-20",
  serviceBindings:{AUTHORITY:{name:"watch-machine-authority",entrypoint:"WatchMomentRpc"}},
  durableObjects:{OWNER:{className:"WatchMomentOwner",scriptName:"watch-machine-authority",useSQLite:true}},
  outboundService:()=>{outboundAttempts++; return new Response(null,{status:503});},
});
const runtime=new Miniflare({
  ...convertV4MiniflareOptions({workers,log:new Log(LogLevel.NONE),d1Persist:false,durableObjectsPersist:false}),
  host:"127.0.0.1",port:0,enableDevRegistry:false,
});
try {
  assert.equal((await runtime.ready).hostname,"127.0.0.1");
  for(const name of names) {
    const worker=await runtime.getWorker(name);
    for(const [method,path] of [
      ["GET","/__closed_compiled_fixture__"],
      ["POST","/v1/watch/moments/machine"],
      ["POST","/v1/push/native/installation/issuer/enrol"],
    ]) {
      const result=await worker.fetch("https://closed-check.invalid"+path,
        {method,body:method==="POST"?"{}":undefined});
      if(name==="relay-api") {
        assert.ok([400,401,403,404,405,503].includes(result.status),`${name} ${path}: ${result.status}`);
      } else {
        assert.equal(result.status,404,`${name} ${path} must not expose an unbound route`);
        assert.equal(result.headers.get("cache-control"),"no-store");
      }
      checked[name].push(result.status);
      await result.body?.cancel();
    }
  }
  const probe=await runtime.getWorker("closed-private-binding-probe");
  const privateRoute=await probe.fetch("https://closed-check.invalid/");
  assert.equal(privateRoute.status,200);
  const observed=await privateRoute.json();
  assert.deepEqual(observed,{rpc:[403,403,403],actor:[403,403,403]});
  assert.equal(outboundAttempts,0);
  console.log(JSON.stringify({kind:"local_exact_compiled_closed_smoke_v1",source_sha:expectedSource,
    checked,private_bindings:observed,outbound_attempts:outboundAttempts,production_eligible:false,activation_allowed:false}));
} finally { await runtime.dispose(); }
