/** Produces closed preparation only. No Cloudflare call, migration or activation. */
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdir,readFile,realpath,writeFile} from 'node:fs/promises';
import {dirname,isAbsolute,join,relative,resolve,sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {build,version} from 'esbuild';
const root=await realpath(fileURLToPath(new URL('../..',import.meta.url)));
const sha=raw=>createHash('sha256').update(raw).digest('hex');
const args=process.argv.slice(2);
if(args.length!==3||!isAbsolute(args[0])||!/^[a-f0-9]{40}$/.test(args[1])||(args[2]!=='local'&&!/^[1-9][0-9]{0,20}$/.test(args[2])))
 throw Error('absolute output, immutable source and Final workflow run required');
const output=resolve(args[0]),parent=await realpath(dirname(output));
if(dirname(output)!==parent||relative(root,output)===''||!relative(root,output).startsWith('..'+sep))
 throw Error('output must be fresh, external and not symlink redirected');
const env=Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('GIT_')));
Object.assign(env,{GIT_NO_LAZY_FETCH:'1',GIT_OPTIONAL_LOCKS:'0',GIT_TERMINAL_PROMPT:'0',GIT_NO_REPLACE_OBJECTS:'1'});
function git(...cmd) {
 const result=spawnSync('git',cmd,{cwd:root,env,encoding:'utf8',timeout:10_000});
 if(result.status!==0)throw Error('invalid source provenance');
 return result.stdout.trim();
}
if(git('rev-parse','HEAD')!==args[1]||git('status','--porcelain','--untracked-files=normal')!=='')
 throw Error('source must exactly match a clean full SHA');
const read=path=>readFile(join(root,path));
const prefix='deployment/watch-lifecycle/';
const planRaw=await read(prefix+'watch-machine-assembly-plan-v1.json');
const plan=JSON.parse(planRaw);
if(plan.schema_version!==1||plan.activation_allowed!==false||
 plan.status!=='BLOCKED_PENDING_PROTECTED_RESOURCE_READBACK'||
 plan.release_scope!=='ALL_FIVE_APPLE_PUSH_CHANNELS_ONE_RELEASE'||
 JSON.stringify(plan.access)!==JSON.stringify({issuer:null,audience:null,bridge_service_identity:null,endpoint:null,
  http_path:'/v1/watch/moments/machine',authorize_per_ha:false}))throw Error('plan is not the fixed closed shape');
const dependencies=JSON.parse(await read('package-lock.json')).packages;
if(version!==dependencies['node_modules/esbuild'].version)throw Error('bundler version drift');
const outputs={};
const inputs={};
for(const [part,entry] of [['edge','shared-watch-machine-ingress'],['authority','shared-watch-reviewed-assembly'],
 ['broker','shared-watch-broker-reviewed']]){
 const file='watch-machine-'+part+'.mjs',configName='watch-machine-'+part+'.closed.jsonc';
 const raw=await read(prefix+configName),config=JSON.parse(raw);
 const expect={name:'djc-watch-machine-'+part+'-candidate',main:'./'+file,compatibility_date:'2026-06-20',
  compatibility_flags:['nodejs_compat'],workers_dev:false,preview_urls:false,send_metrics:false,routes:[]};
 if(JSON.stringify(config)!==JSON.stringify(expect))throw Error('configuration is not deny-only');
 // The locked CBOR adapter uses two CommonJS builtins. Compile those through
 // explicit supported nodejs_compat imports, not a generic dynamic require.
 const javascript=part!=='edge'?[
  'import streamBuiltin from "node:stream";',
  'import bufferBuiltin from "node:buffer";',
  'const require = (name) => { if(name==="stream") return streamBuiltin; if(name==="buffer") return bufferBuiltin; throw Error("unreviewed_node_builtin"); };',
 ].join('\n'):'';
 const bundle=await build({absWorkingDir:root,entryPoints:['src/watch-lifecycle/'+entry+'.ts'],platform:'browser',format:'esm',
  bundle:true,target:'es2024',external:['cloudflare:workers','stream','buffer','node:stream','node:buffer'],
  write:false,metafile:true,outfile:file,banner:{js:javascript}});
 const externals=new Set(Object.values(bundle.metafile.outputs).flatMap(out=>out.imports).map(out=>out.path));
 const expected=new Set(part==='edge'?[]:['cloudflare:workers','stream','buffer','node:stream','node:buffer']);
 if([...externals].some(name=>!expected.has(name)))throw Error('unreviewed artifact external dependency');
 for(const path of Object.keys(bundle.metafile.inputs).sort()){
  if(path.includes('..')||isAbsolute(path))throw Error('bundle input outside exact source');
  inputs[path]=sha(await read(path));
 }
 outputs[file]=bundle.outputFiles[0].contents;
 outputs[configName]=raw;
}
outputs['watch-machine-assembly-plan-v1.json']=planRaw;
for(const path of ['LICENSE','THIRD_PARTY_NOTICES.md','docs/rendezvous/THIRD_PARTY_LICENSES_V1.md'])
 outputs[path.split('/').at(-1)]=await read(path);
const proof={schema_version:1,kind:'shared_watch_machine_preparation_artifact',source_sha:args[1],
 final_run_id:args[2]==='local'?null:args[2],protected_final_verified_by:'canonical_workflow_only_not_this_local_builder',
 activation_allowed:false,real_provider_egress:false,live_resources_changed:false,
 inputs_sha256:inputs,outputs_sha256:Object.fromEntries(Object.entries(outputs).sort(([a],[b])=>a.localeCompare(b))
   .map(([name,value])=>[name,sha(value)]))};
await mkdir(output,{mode:0o700});
for(const [name,value] of Object.entries(outputs))await writeFile(join(output,name),value,{mode:0o600});
await writeFile(join(output,'artifact-proof.json'),JSON.stringify(proof,null,2)+'\n',{mode:0o600});
