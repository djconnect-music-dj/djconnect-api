// API-owned local server experiment. No product endpoint, native target or activation.
import {createHash,randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {mkdtemp,readFile,writeFile,chmod,rm} from 'node:fs/promises';
import {resolve,join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {need,ROUTES} from './local-native-files.mjs';
import {statusOnlyOutbound,allowedStatusRequest} from './local-native-egress.mjs';
import {stage40381,check40381Graph,registrationRecoverController} from './private-profile-40381.mjs';

export const repo=resolve(dirname(fileURLToPath(import.meta.url)),'../..');
const sha=v=>createHash('sha256').update(v).digest('hex');
const toolFiles=['qualification/rendezvous/local-native-files.mjs','qualification/rendezvous/local-native-egress.mjs','qualification/rendezvous/local-native-runtime.mjs','qualification/rendezvous/run-local-native.mjs','qualification/rendezvous/private-profile-40381.mjs','qualification/rendezvous/run-local-native-40381.mjs'];
export function gitRead(args){
 const env=Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('GIT_')));
 Object.assign(env,{GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0',GIT_OPTIONAL_LOCKS:'0',GIT_NO_REPLACE_OBJECTS:'1'});
 return spawnSync('git',args,{cwd:repo,env,encoding:'utf8',timeout:10000});
}
export async function checkSourcePins(pins,base){
 for(const [p,h] of Object.entries(pins)){need(!p.includes('..')&&!p.startsWith('/'));need(sha(await readFile(join(base,p)))===h);}
}
const nativeDeltaPath='docs/rendezvous/installation-native-widget-source-delta-v1.json';
const nativeDeltaPin='6b3ffda494c1eb530919793555861437bb9d0030330f932803f31349eab79c42';
const nativeChanges=["coordinator/host-app-wake-receiving/native-assertion.ts", "src/index.ts", "src/surface-push/composition.ts", "src/surface-push/handler.ts", "src/surface-push/store.ts"],nativeAdditions=["coordinator/host-app-wake-receiving/native-assertion-crypto.ts", "migrations/0014_native_installation_publisher.sql", "migrations/0015_native_installation_surface_roles.sql", "migrations/0016_native_installation_apple_key.sql", "migrations/0017_native_installation_role_challenges.sql", "src/native-push/first-key-apple.ts", "src/native-push/first-key-service.ts", "src/native-push/first-key-wire.ts", "src/native-push/installation-dispatch.ts", "src/native-push/installation-first-key.ts", "src/native-push/installation-policy.ts", "src/native-push/installation-publisher.ts", "src/native-push/installation-reauthorization.ts", "src/native-push/installation-surface-dispatch.ts", "src/native-push/installation-surface-enrol.ts"];
const nativeReferenceChanges=['coordinator/host-app-wake-receiving/runtime/source-inputs.json'];
const nativeReferenceAdditions=['docs/native-push/NATIVE_INSTALLATION_PUBLISHER_V1.md'];
const sameKeys=(value,keys)=>JSON.stringify(Object.keys(value).sort())===JSON.stringify([...keys].sort());
const mapHash=value=>sha(Buffer.from(JSON.stringify(Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0)))));
export function validateNativeWidgetLayer(raw){
 need(sha(raw)===nativeDeltaPin);const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','qualified_product_source','baseline_source_map_sha256','effective_source_map_sha256',
  'changes','additions','reference_changes','reference_additions','prior_bytes_b64','map_additions_are_compiled_inputs_not_claimed_git_additions',
  'legacy_public_activation_allowed','device_acceptance','production_effect_authorized'])&&d.schema_version===1&&
  d.scope==='EXACT_INSTALLATION_NATIVE_WIDGET_SOURCE_NOT_DEVICE_ACCEPTANCE'&&d.base_source==='878a6701894d3044c29df3f85fcd3a17a4cffe71'&&
  d.qualified_product_source==='0434553364bad3916ab21372cc7bef57f34f0e04'&&d.map_additions_are_compiled_inputs_not_claimed_git_additions===true&&
  d.legacy_public_activation_allowed===false&&d.device_acceptance===false&&d.production_effect_authorized===false&&
  sameKeys(d.changes,nativeChanges)&&sameKeys(d.additions,nativeAdditions)&&sameKeys(d.reference_changes,nativeReferenceChanges)&&
  sameKeys(d.reference_additions,nativeReferenceAdditions)&&sameKeys(d.prior_bytes_b64,[...nativeChanges,...nativeReferenceChanges]));
 for(const[name,c]of Object.entries({...d.changes,...d.reference_changes})){
  const old=Buffer.from(d.prior_bytes_b64[name],'base64');need(sameKeys(c,['before','after'])&&c.before!==c.after&&
   old.toString('base64')===d.prior_bytes_b64[name]&&sha(old)===c.before);
 }
 return d;
}
async function nativeLayer(){return validateNativeWidgetLayer(await readFile(join(repo,nativeDeltaPath)));}
const counterDeltaPath='docs/rendezvous/native-widget-counter-integrity-source-delta-v1.json';
const counterDeltaPin='b05b708ea760dedf25c56ed008f2e7d9ac6d7844b7924d3ce902266b30234fb2';
const counterChanges=['coordinator/host-app-wake-receiving/native-assertion-crypto.ts','src/native-push/installation-reauthorization.ts'];
export function validateNativeCounterLayer(raw){
 need(sha(raw)===counterDeltaPin);const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','qualified_product_source','baseline_source_map_sha256','effective_source_map_sha256',
  'changes','reference_changes','prior_bytes_b64','legacy_public_activation_allowed','device_acceptance','production_effect_authorized'])&&
  d.schema_version===1&&d.scope==='EXACT_NATIVE_WIDGET_COUNTER_INTEGRITY_NOT_AUTHORITY'&&
  d.base_source==='a926c936881bdbf80d12f464ab3eef9aadcfac56'&&d.qualified_product_source==='d9df1610584960a7843361e9f8e5533b07bf85be'&&
  d.legacy_public_activation_allowed===false&&d.device_acceptance===false&&d.production_effect_authorized===false&&
  sameKeys(d.changes,counterChanges)&&sameKeys(d.reference_changes,nativeReferenceChanges)&&sameKeys(d.prior_bytes_b64,[...counterChanges,...nativeReferenceChanges]));
 for(const[name,c]of Object.entries({...d.changes,...d.reference_changes})){
  const old=Buffer.from(d.prior_bytes_b64[name],'base64');need(sameKeys(c,['before','after'])&&c.before!==c.after&&
   old.toString('base64')===d.prior_bytes_b64[name]&&sha(old)===c.before);
 }
 return d;
}
async function counterLayer(){return validateNativeCounterLayer(await readFile(join(repo,counterDeltaPath)));}
const ackDeltaPath='docs/rendezvous/native-ack-key-bounds-source-delta-v1.json';
const ackDeltaPin='68ced5635e8010c94203c09711b3ab16f6cac15e6dea4c6ed07518f17a669ea5';
const ackChanges=['src/native-push/first-key-apple.ts','src/native-push/first-key-service.ts'];
export function validateNativeAckLayer(raw){
 need(sha(raw)===ackDeltaPin);const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','qualified_product_source','baseline_source_map_sha256','effective_source_map_sha256',
  'changes','reference_changes','prior_bytes_b64','legacy_public_activation_allowed','device_acceptance','production_effect_authorized'])&&
  d.schema_version===1&&d.scope==='EXACT_PRODUCTION_NATIVE_ACK_KEY_BOUNDS_NOT_AUTHORITY'&&
  d.base_source==='dc82bbea402114a7e3b6bbea148b4fc90b0a9a6b'&&d.qualified_product_source==='3c2151e3b0e0dd29f33178b0061b576b8da9fd89'&&
  d.legacy_public_activation_allowed===false&&d.device_acceptance===false&&d.production_effect_authorized===false&&
  sameKeys(d.changes,ackChanges)&&sameKeys(d.reference_changes,nativeReferenceAdditions)&&sameKeys(d.prior_bytes_b64,[...ackChanges,...nativeReferenceAdditions]));
 for(const[name,c]of Object.entries({...d.changes,...d.reference_changes})){
  const old=Buffer.from(d.prior_bytes_b64[name],'base64');need(sameKeys(c,['before','after'])&&c.before!==c.after&&
   old.toString('base64')===d.prior_bytes_b64[name]&&sha(old)===c.before);
 }
 return d;
}
async function ackLayer(){return validateNativeAckLayer(await readFile(join(repo,ackDeltaPath)));}
const uniqueDeltaPath='docs/rendezvous/native-apple-identity-uniqueness-source-delta-v1.json';
const uniqueDeltaPin='4df2a69f62d2ee0d69ad318bbefc4117b965c8c10ef2c5aca21e9ae3449a08c6';
const uniqueChanges=['src/native-push/first-key-service.ts'],uniqueAdditions=['migrations/0018_native_installation_unique_apple_identity.sql'];
export function validateNativeUniqueLayer(raw){
 need(sha(raw)===uniqueDeltaPin);const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','qualified_product_source','baseline_source_map_sha256','effective_source_map_sha256',
  'changes','additions','reference_changes','prior_bytes_b64','legacy_public_activation_allowed','device_acceptance','production_effect_authorized'])&&
  d.schema_version===1&&d.scope==='EXACT_REGISTERED_APPLE_KEY_UNIQUENESS_NOT_AUTHORITY'&&
  d.base_source==='0e70921a4d96f24466c8eeabf22af05d2e4e5b10'&&d.qualified_product_source==='6d28012f2dc67bf46f327ff0a699f1dcce38d3d6'&&
  d.legacy_public_activation_allowed===false&&d.device_acceptance===false&&d.production_effect_authorized===false&&
  sameKeys(d.changes,uniqueChanges)&&sameKeys(d.additions,uniqueAdditions)&&sameKeys(d.reference_changes,nativeReferenceAdditions)&&sameKeys(d.prior_bytes_b64,[...uniqueChanges,...nativeReferenceAdditions]));
 for(const[name,c]of Object.entries({...d.changes,...d.reference_changes})){
  const old=Buffer.from(d.prior_bytes_b64[name],'base64');need(sameKeys(c,['before','after'])&&c.before!==c.after&&
   old.toString('base64')===d.prior_bytes_b64[name]&&sha(old)===c.before);
 }
 return d;
}
async function uniqueLayer(){return validateNativeUniqueLayer(await readFile(join(repo,uniqueDeltaPath)));}
const policy40533DeltaPath='docs/rendezvous/native-ios40533-policy-source-delta-v1.json';
const policy40533DeltaPin='75b7035dd6288326ae5518eff579cc921fb56eb6ff5484a75bc124c575b3bbfa';
const policy40533Changes=['src/native-push/installation-policy.ts','src/native-push/installation-first-key.ts','src/native-push/first-key-service.ts'];
const policy40533References=['docs/native-push/signed-ios-40533-policy-evidence.json'];
export function validateNativePolicy40533Layer(raw){
 need(sha(raw)===policy40533DeltaPin);const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','qualified_product_source','baseline_source_map_sha256','effective_source_map_sha256',
  'changes','reference_changes','reference_additions','prior_bytes_b64','legacy_public_activation_allowed','device_acceptance','production_effect_authorized'])&&
  d.schema_version===1&&d.scope==='EXACT_SELECTED_SIGNED_IOS40533_POLICY_NOT_NATIVE_ACCEPTANCE'&&
  d.base_source==='c9da97d27123afa2d04098d19e3f30e1afc37d30'&&d.qualified_product_source==='9938907422fdf3f9c25d750b706c9eada9f2d360'&&
  d.legacy_public_activation_allowed===false&&d.device_acceptance===false&&d.production_effect_authorized===false&&
  sameKeys(d.changes,policy40533Changes)&&sameKeys(d.reference_changes,nativeReferenceAdditions)&&sameKeys(d.reference_additions,policy40533References)&&
  sameKeys(d.prior_bytes_b64,[...policy40533Changes,...nativeReferenceAdditions]));
 for(const[name,c]of Object.entries({...d.changes,...d.reference_changes})){
  const old=Buffer.from(d.prior_bytes_b64[name],'base64');need(sameKeys(c,['before','after'])&&c.before!==c.after&&
   old.toString('base64')===d.prior_bytes_b64[name]&&sha(old)===c.before);
 }
 return d;
}
async function policy40533Layer(){return validateNativePolicy40533Layer(await readFile(join(repo,policy40533DeltaPath)));}
export async function nativePolicy40533Previous(name,raw){
 if(![...policy40533Changes,...nativeReferenceAdditions].includes(name))return raw;
 const d=await policy40533Layer(),c=d.changes[name]||d.reference_changes[name];need(sha(raw)===c.after);
 return Buffer.from(d.prior_bytes_b64[name],'base64');
}
export async function nativeUniquePrevious(name,raw){
 raw=await nativePolicy40533Previous(name,raw);
 if(![...uniqueChanges,...nativeReferenceAdditions].includes(name))return raw;
 const d=await uniqueLayer(),c=d.changes[name]||d.reference_changes[name];need(sha(raw)===c.after);
 return Buffer.from(d.prior_bytes_b64[name],'base64');
}
export async function nativeAckPrevious(name,raw){
 raw=await nativeUniquePrevious(name,raw);
 if(![...ackChanges,...nativeReferenceAdditions].includes(name))return raw;
 const d=await ackLayer(),c=d.changes[name]||d.reference_changes[name];need(sha(raw)===c.after);
 return Buffer.from(d.prior_bytes_b64[name],'base64');
}
export async function nativeCounterPrevious(name,raw){
 raw=await nativeAckPrevious(name,raw);
 if(![...counterChanges,...nativeReferenceChanges].includes(name))return raw;
 const d=await counterLayer(),c=d.changes[name]||d.reference_changes[name];need(sha(raw)===c.after);
 return Buffer.from(d.prior_bytes_b64[name],'base64');
}
export async function nativeWidgetPrevious(name,raw){
 raw=await nativeCounterPrevious(name,raw);
 if(![...nativeChanges,...nativeReferenceChanges].includes(name))return raw;
 const d=await nativeLayer(),c=d.changes[name]||d.reference_changes[name];need(sha(raw)===c.after);
 return Buffer.from(d.prior_bytes_b64[name],'base64');
}
const wrangler4164Path='docs/rendezvous/wrangler-4164-toolchain-source-delta-v1.json';
const wrangler4164Pin='097e0869b700c8ee85967bbbe452c305bb0e036755b8430f1afae38d4ea66ef8';
const wrangler4164Provenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v8.json';

export function validateWrangler4164Layer(raw){
 need(sha(raw)===wrangler4164Pin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1&&delta.scope==='EXACT_WRANGLER_4164_TOOLCHAIN_REFRESH_NOT_ACTIVATION'&&
  delta.public_activation_allowed===false&&delta.base_source==='4ace9ae7d9224411212ae1138b96fd75914cadde'&&
  sameKeys(delta.reference_additions,[wrangler4164Provenance]));
 return delta;
}

export function wrangler4164Previous(name,raw,delta){
 const change=delta.changes[name]||delta.reference_changes[name];
 if(!change)return raw;
 need(sameKeys(change,['before','after','revert'])&&sha(raw)===change.after&&change.before!==change.after&&
  Array.isArray(change.revert)&&change.revert.length>0);
 let previousOffset=raw.length+1;
 for(const edit of change.revert.toReversed()){
  const {offset,remove,restore}=edit;
  need(sameKeys(edit,['offset','remove','restore'])&&Number.isSafeInteger(offset)&&Number.isSafeInteger(remove)&&
   typeof restore==='string'&&offset>=0&&offset<previousOffset&&remove>=0&&offset+remove<=Math.min(previousOffset,raw.length));
  raw=Buffer.concat([raw.subarray(0,offset),Buffer.from(restore),raw.subarray(offset+remove)]);
  previousOffset=offset;
 }
 need(sha(raw)===change.before);
 return raw;
}

const supportedBuildsPath = 'docs/rendezvous/native-ios-supported-builds-source-delta-v1.json';
const supportedBuildsPin = '339f2a15b852309d6ca9d255f911908f79662e17584dbcc6ffd4afa3ea4ff4dc';

async function supportedBuildsLayer() {
 const raw = await readFile(join(repo, supportedBuildsPath));
 need(sha(raw) === supportedBuildsPin);
 const delta = JSON.parse(raw);
 need(delta.schema_version === 1 && delta.scope === 'IOS_SUPPORTED_BUILDS_SOURCE_ONLY' &&
      delta.production_effect_authorized === false);
 return delta;
}

const applePushRoutingPath = 'docs/rendezvous/apple-push-routing-source-delta-v1.json';
const applePushRoutingPin = '6a503fe0936a659429ba77944bf24aef939ba267a1048421af50ef3ded700c77';
async function applePushRoutingLayer() {
 const raw = await readFile(join(repo,applePushRoutingPath));
 need(sha(raw) === applePushRoutingPin);
 const delta = JSON.parse(raw);
 need(delta.schema_version === 1 && delta.scope === 'APPLE_PUSH_ROUTING_SOURCE_ONLY' &&
      delta.production_effect_authorized === false);
 return delta;
}

async function applePushRoutingPrevious(name, raw) {
 const change = (await applePushRoutingLayer()).changes[name];
 if (!change) return raw;
 const previous = Buffer.from(change.previous_bytes_b64,'base64');
 need(sha(raw) === change.after && sha(previous) === change.before);
 return previous;
}

export async function supportedBuildsPrevious(name, raw) {
 raw = await applePushRoutingPrevious(name, raw);
 const delta = await supportedBuildsLayer();
 const change = delta.changes[name] ?? delta.reference_changes[name];
 if (!change) return raw;
 const previous = Buffer.from(change.previous_bytes_b64, 'base64');
 need(sha(raw) === change.after && sha(previous) === change.before);
 return previous;
}

const widgetAdmissionPath = "docs/rendezvous/native-widget-continuous-admission-source-delta-v1.json";
const widgetAdmissionPin = "db0b03fa5ddb43d796cae00672683d8e48430acd250b27fbf96e23132f4b2c54";
async function widgetAdmissionLayer() {
 const raw=await readFile(join(repo,widgetAdmissionPath));
 need(sha(raw)===widgetAdmissionPin);
 const layer=JSON.parse(raw);
 need(layer.schema_version===1 && layer.scope==="NATIVE_WIDGET_CONTINUOUS_ADMISSION_SOURCE_ONLY" &&
      layer.base_source==="a2683b003a0617bea9bd11091dc04afc6439344c" && layer.production_effect_authorized===false);
 return layer;
}

const alertRotationPath = "docs/rendezvous/alert-token-rotation-source-delta-v1.json";
const alertRotationPin = "06504c0e5f7a6b329642c19bac1b63f11954100474861be7caa1b54af635acc1";
async function alertRotationLayer() {
 const raw=await readFile(join(repo,alertRotationPath));
 need(sha(raw)===alertRotationPin);
 const layer=JSON.parse(raw);
 need(layer.schema_version===1 && layer.scope==="ATOMIC_ALERT_TOKEN_ROTATION_SOURCE_ONLY" &&
      layer.base_source==="a565bc5b104afc1b392674367e828f2285d44015" && layer.production_effect_authorized===false);
 return layer;
}

const macWidgetPath = "docs/rendezvous/native-macos-widget-source-delta-v1.json";
const macWidgetPin = "d70681cb959081a7199a939be067a84911010d6c4f587cfe235a75fbb18396d4";
async function macWidgetLayer() {
 const raw=await readFile(join(repo,macWidgetPath));
 need(sha(raw)===macWidgetPin);
 const layer=JSON.parse(raw);
 need(layer.schema_version===1 && layer.scope==="NATIVE_MACOS_WIDGET_SOURCE_ONLY" &&
      layer.base_source==="46ff0abc24c75bdf2a617fe1310d9f4efa08904d" && layer.production_effect_authorized===false);
 return layer;
}

const appleMomentPlatformPath = "docs/rendezvous/apple-moment-platform-source-delta-v1.json";
const appleMomentPlatformPin = "3ecb955933cb44834b3eecfe174d22c4990d9b3a7ff9913f80bc769fd95419f8";
const appleMomentPlatformReference = "qualification/watch-moment/source-manifest.json";
async function appleMomentPlatformLayer() {
 const raw=await readFile(join(repo,appleMomentPlatformPath));
 need(sha(raw)===appleMomentPlatformPin);
 const layer=JSON.parse(raw);
 need(layer.schema_version===1 && layer.scope==="APPLE_MOMENT_PLATFORM_SOURCE_ONLY" &&
      layer.base_source==="286456cef6a3c7398a9d2c41645ae65f350b4015" && layer.production_effect_authorized===false &&
      Object.keys(layer.reference_changes).join(",")===appleMomentPlatformReference);
 return layer;
}
async function appleMomentPlatformPrevious(name,raw) {
 if (name!==appleMomentPlatformReference) return raw;
 const change=(await appleMomentPlatformLayer()).reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,"base64");
 need(sha(raw)===change.after && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

const npmDependencyPath='docs/rendezvous/npm-dependency-source-delta-v1.json';
const npmDependencyPin='75cf6e40b52bfb8b3a306bf59227e804f0df14d28a6e6928c212b40f99c52afd';
const npmDependencyProvenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v9.json';

async function npmDependencyLayer() {
 const raw=await readFile(join(repo,npmDependencyPath));
 need(sha(raw)===npmDependencyPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1&&delta.scope==='EXACT_NPM_DEPENDENCY_REFRESH_NOT_ACTIVATION'&&
      delta.base_source==='68dfa865f57e02f55f0078e1ab327131c87dd849'&&delta.public_activation_allowed===false);
 return delta;
}

const privateAskDJReplyPath='docs/rendezvous/ask-dj-private-reply-source-delta-v1.json';
const privateAskDJReplyPin='c5a283c928d5c297d0447560c2e033127f6b49e609d0dae3a0e766ab7c2c9e51';

async function privateAskDJReplyLayer() {
 const raw=await readFile(join(repo,privateAskDJReplyPath));
 need(sha(raw)===privateAskDJReplyPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1&&delta.scope==='PRIVATE_ASK_DJ_REPLY_TRANSPORT_SOURCE_ONLY'&&
      delta.base_source==='5a5a974c202a807c37ad897eac995ba68acda598'&&delta.public_activation_allowed===false&&
      Object.keys(delta.changes).sort().join(',')==='src/apns.ts,src/handlers/push.ts,src/services/pushDelivery.ts'&&
      Object.keys(delta.reference_changes).join(',')==='qualification/watch-moment/source-manifest.json');
 return delta;
}

async function privateAskDJReplyPrevious(name,raw,layer) {
 const delta=layer ?? await privateAskDJReplyLayer();
 const change=delta.changes[name] ?? delta.reference_changes[name];
 if (!change) return raw;
 const previous=Buffer.from(change.previous_bytes_b64,"base64");
 need(Object.keys(change).sort().join(',')==='after,before,previous_bytes_b64'&&
      sha(raw)===change.after&&sha(previous)===change.before&&change.before!==change.after);
 return previous;
}

async function macWidgetPrevious(name,raw) {
 raw=wrangler4164Previous(name,await privateAskDJReplyPrevious(name,await appleMomentPlatformPrevious(name,raw)),await npmDependencyLayer());
 const layer=await macWidgetLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 if (!change) return raw;
 const previous=Buffer.from(change.previous_bytes_b64,"base64");
 need(sha(raw)===change.after && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function alertRotationPrevious(name,raw) {
 raw=await macWidgetPrevious(name,raw);
 if (name!=="src/repositories/registrations.ts" && name!=="coordinator/host-app-wake-receiving/runtime/source-inputs.json") return raw;
 const layer=await alertRotationLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,"base64");
 need(sha(raw)===change.after && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

export async function widgetAdmissionPrevious(name,raw) {
 raw=await alertRotationPrevious(name,raw);
 const layer=await widgetAdmissionLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 if (!change) return raw;
 const previous=Buffer.from(change.previous_bytes_b64,"base64");
 need(sha(raw)===change.after && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

const watchWidgetInstallationPath='docs/rendezvous/watch-widget-installation-source-delta-v1.json';
const watchWidgetInstallationPin='a79de4bb84740bd29f9139264bc3c3d6e81a360641ff793f02519fc0f3d746a2';
const watchWidgetInstallationSources=["src/native-push/installation-first-key.ts", "src/native-push/installation-policy.ts", "src/native-push/installation-reauthorization.ts", "src/native-push/installation-surface-enrol.ts"];

async function watchWidgetInstallationLayer(){
 const raw=await readFile(join(repo,watchWidgetInstallationPath));
 need(sha(raw)===watchWidgetInstallationPin);
 const d=JSON.parse(raw);
 need(sameKeys(d,['schema_version','scope','base_source','candidate','changes',
    'baseline_source_map_sha256','effective_source_map_sha256','production_effect_authorized']) &&
    d.schema_version===1 && d.scope==='EXACT_WATCH_WIDGET_INSTALLATION_SOURCE_ONLY' &&
    d.base_source==='f4a25141f6aa8f47f538d8da42d9ff7a6fc57e00' &&
    d.candidate==='d840aca3bcef81cf82d249285cce557d78a61e51' &&
    d.baseline_source_map_sha256==='9be544b5cda88e3184023a885d7f41945cfe34258179e5d5cce0974359fc5cb7' &&
    d.effective_source_map_sha256==='fb33ac76060c19d540ab4c7f2b7d7c0dcfaa770bc55956c509ba52efd16ba109' &&
    d.production_effect_authorized===false && sameKeys(d.changes,watchWidgetInstallationSources));
 return d;
}

const applePushDeliveryPath='docs/rendezvous/apple-push-delivery-wiring-source-delta-v1.json';
const applePushDeliveryPin='61b77d4da1371751786c7cc94228f10d99a99957707ced36d348afce32708346';

async function applePushDeliveryLayer(){
 const raw=await readFile(join(repo,applePushDeliveryPath));
 need(sha(raw)===applePushDeliveryPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_APPLE_PUSH_DELIVERY_WIRING_SOURCE_ONLY' &&
      delta.base_source==='9d03f8f051c30b787e7f15c7cb34b97e50763e4d' && delta.production_effect_authorized===false);
 return delta;
}

const ordinaryPushRevocationPath='docs/rendezvous/ordinary-push-revocation-source-delta-v1.json';
const ordinaryPushRevocationPin='b754ccfde00ade285a6f3def064fd0969860e0be3db6e4446bb7a5463eb7a142';

async function ordinaryPushRevocationLayer(){
 const raw=await readFile(join(repo,ordinaryPushRevocationPath));
 need(sha(raw)===ordinaryPushRevocationPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_PUSH_REVOCATION_SOURCE_ONLY' &&
      delta.base_source==='30c75a09a0c3d8038a54af13cd94a62f3a25f117' && delta.production_effect_authorized===false);
 return delta;
}

const ordinaryPushCapabilityPath='docs/rendezvous/ordinary-push-receipt-capability-source-delta-v1.json';
const ordinaryPushCapabilityPin='80de025779229233007cc6f53a25de37661449686655331a888c30b27992c677';

async function ordinaryPushCapabilityLayer(){
 const raw=await readFile(join(repo,ordinaryPushCapabilityPath));
 need(sha(raw)===ordinaryPushCapabilityPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_PUSH_RECEIPT_COMPATIBILITY_SOURCE_ONLY' &&
      delta.base_source==='aaa42b426defef9806ea9aa5a0fd74c2efa21ab2' && delta.production_effect_authorized===false);
 return delta;
}

const foundationPushLocalePath='docs/rendezvous/foundation-push-locale-source-delta-v1.json';
const foundationPushLocalePin='b5b2d6e6e64afbb2747b1e3bf6da3d0c2e536a4725640fb98996adebc32e850d';
const hostWakeIntentDispatchPath='docs/rendezvous/host-wake-intent-dispatch-source-delta-v1.json';
const hostWakeIntentDispatchPin='990db5eed5cd333bf67487e604d0942559dc372c4baec07ea76ab83afe25f326';
const hostWakeIntentDispatchSource='src/host-wake-receiving/dispatch.ts';

async function hostWakeIntentDispatchLayer(){
 const raw=await readFile(join(repo,hostWakeIntentDispatchPath));
 need(sha(raw)===hostWakeIntentDispatchPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_HOST_WAKE_INTENT_DISPATCH_SOURCE_ONLY' &&
      delta.base_source==='b2c2411ca4d9bb6a2ceb896a532fc427780df932' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[hostWakeIntentDispatchSource]));
 return delta;
}

const widgetTestFlightPath='docs/rendezvous/native-widget-testflight-source-delta-v1.json';
const widgetTestFlightPin='9f41e67de2b0e886d4d14028ea14dc572f9daf90423c53149c8390db22120a77';

async function widgetTestFlightLayer(){
 const raw=await readFile(join(repo,widgetTestFlightPath));
 need(sha(raw)===widgetTestFlightPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_NATIVE_WIDGET_TESTFLIGHT_SOURCE_ONLY' &&
      delta.base_source==='b9903ba35314d2dd8a14e2910f6bfc156ffdf0c7' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,watchWidgetInstallationSources));
 return delta;
}

const liveActivityRelayPath='docs/rendezvous/live-activity-relay-authority-source-delta-v1.json';
const liveActivityRelayPin='0caca20eba2f644bec2ee50b2c57fff070006fbdc390aebb8e9975153fad60a5';
const liveActivityRelaySource='src/surface-push/handler.ts';

async function liveActivityRelayLayer(){
 const raw=await readFile(join(repo,liveActivityRelayPath));
 need(sha(raw)===liveActivityRelayPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_LIVE_ACTIVITY_RELAY_AUTHORITY_SOURCE_ONLY' &&
      delta.base_source==='e1572d3d822db10bf84ca5dc730cf2fc1f595bfd' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[liveActivityRelaySource]));
 return delta;
}

const askDJCredentialFencePath='docs/rendezvous/ask-dj-install-credential-fence-source-delta-v1.json';
const askDJCredentialFencePin='7860257a8b459676de6d07110b0abad259a1f349b0849a02b1f6edb8b8aaff31';
const askDJCredentialFenceSources=['src/handlers/push.ts','src/services/pushDelivery.ts'];

async function askDJCredentialFenceLayer(){
 const raw=await readFile(join(repo,askDJCredentialFencePath));
 need(sha(raw)===askDJCredentialFencePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ASK_DJ_INSTALL_CREDENTIAL_FENCE_SOURCE_ONLY' &&
      delta.base_source==='3ef84225736e5eac9d60e4e001733ec1128b3c6f' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,askDJCredentialFenceSources));
 return delta;
}

const dispatchConsentPath='docs/rendezvous/host-wake-dispatch-consent-source-delta-v1.json';
const dispatchConsentPin='b072cb9d3c44fea45b7d4b3e7ec3772401a1efc4ba5e3a28a8f03a5c85a9edff';
const dispatchConsentSources=['coordinator/host-app-wake-receiving/source-backend.ts','coordinator/host-app-wake-receiving/target-transport.ts'];
const dispatchConsentReferences=['coordinator/host-app-wake-receiving/runtime/source-inputs.json'];

async function dispatchConsentLayer(){
 const raw=await readFile(join(repo,dispatchConsentPath));
 need(sha(raw)===dispatchConsentPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_HOST_WAKE_DISPATCH_CONSENT_SOURCE_ONLY' &&
      delta.base_source==='05bd9c4bd88e113271cf8f44951326f5f949a038' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,dispatchConsentSources) && sameKeys(delta.reference_changes,dispatchConsentReferences));
 return delta;
}

const neutralPairedRuntimePath='docs/rendezvous/neutral-paired-runtime-source-delta-v1.json';
const neutralPairedRuntimePin='9a729397b291f4cb3cf255adb60ff93c77f00d83079f1f1824e321eb20e01089';
const neutralPairedRuntimeSource='src/native-push/installation-dispatch.ts';
const neutralPairedRuntimeAdditions=['src/native-push/paired-transport.ts','src/host-wake-receiving/ordinary-distribution.ts'];
const neutralPairedRuntimeReferences=['migrations/0026_ordinary_host_wake_distributions.sql','migrations/0027_native_paired_transport.sql'];

async function neutralPairedRuntimeLayer(){
 const raw=await readFile(join(repo,neutralPairedRuntimePath));
 need(sha(raw)===neutralPairedRuntimePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_NEUTRAL_PAIRED_RUNTIME_SOURCE_ONLY' &&
      delta.base_source==='2bd421bac7284025750dbcad79d388cab972d1f7' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[neutralPairedRuntimeSource]) && sameKeys(delta.source_additions,neutralPairedRuntimeAdditions) &&
      sameKeys(delta.reference_additions,neutralPairedRuntimeReferences));
 return delta;
}

const ordinaryActivityKitRuntimePath='docs/rendezvous/ordinary-activitykit-runtime-source-delta-v1.json';
const ordinaryActivityKitRuntimePin='d9180fb4c4737e8a9fa2fd1bc941feab8cab96b17cac4d07be0053cbacd1f66c';
const ordinaryActivityKitRuntimeSource='src/index.ts';
const ordinaryActivityKitRuntimeAdditions=['src/live-activity/ordinary-runtime.ts','src/live-activity/ordinary-target.ts',
 'src/live-activity/ordinary-end.ts','src/live-activity/ordinary-target-wire.ts','src/surface-push/rich-activity-fragments.ts'];
const ordinaryActivityKitRuntimeReferences=['migrations/0028_ordinary_activity_targets.sql'];

async function ordinaryActivityKitRuntimeLayer(){
 const raw=await readFile(join(repo,ordinaryActivityKitRuntimePath));
 need(sha(raw)===ordinaryActivityKitRuntimePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ACTIVITYKIT_RUNTIME_SOURCE_ONLY' &&
      delta.base_source==='bfb816377c11281f5aa6a93521f56ad21c6fe9ff' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[ordinaryActivityKitRuntimeSource]) && sameKeys(delta.source_additions,ordinaryActivityKitRuntimeAdditions) &&
      sameKeys(delta.reference_additions,ordinaryActivityKitRuntimeReferences));
 return delta;
}

async function readBeforeOrdinaryActivityKitRuntime(name,raw){
 raw=await readBeforeOrdinaryHostWakeRuntime(name,raw);
 if(name!==ordinaryActivityKitRuntimeSource) return raw;
 return wrangler4164Previous(name,raw,await ordinaryActivityKitRuntimeLayer());
}

const ordinaryHostWakeRuntimePath='docs/rendezvous/ordinary-host-wake-runtime-source-delta-v1.json';
const ordinaryHostWakeRuntimePin='54d5ad81ce56ce7d8c203fc543acf3e4751f858192a08eadffec9b37da3f1779';
const ordinaryHostWakeRuntimeSource='src/host-wake-receiving/dispatch.ts';
const ordinaryHostWakeRuntimeAdditions=['src/host-wake-receiving/ordinary-issuer.ts', 'src/host-wake-receiving/ordinary-native-role.ts', 'src/host-wake-receiving/ordinary-paired-witness.ts', 'src/host-wake-receiving/ordinary-runtime.ts', 'src/host-wake-receiving/ordinary-target.ts', 'src/host-wake-receiving/ordinary-wake.ts'];
const ordinaryHostWakeRuntimeReferences=['migrations/0029_ordinary_host_wake.sql'];

async function ordinaryHostWakeRuntimeLayer(){
 const raw=await readFile(join(repo,ordinaryHostWakeRuntimePath));
 need(sha(raw)===ordinaryHostWakeRuntimePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_HOST_WAKE_RUNTIME_SOURCE_ONLY' &&
      delta.base_source==='a53191ab237fe38081f25df307d9f9638f15a477' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[ordinaryHostWakeRuntimeSource]) && sameKeys(delta.source_additions,ordinaryHostWakeRuntimeAdditions) &&
      sameKeys(delta.reference_additions,ordinaryHostWakeRuntimeReferences));
 return delta;
}

async function readBeforeOrdinaryHostWakeRuntime(name,raw){
 raw=await readBeforePortableMomentsRuntime(name,raw);
 if(name!==ordinaryHostWakeRuntimeSource) return raw;
 return wrangler4164Previous(name,raw,await ordinaryHostWakeRuntimeLayer());
}

const portableMomentsRuntimePath='docs/rendezvous/portable-moments-runtime-source-delta-v1.json';
const portableMomentsRuntimePin='a2ef093b7f592b549f25eba225056b0a754038d2b8b05a348c100008cdb99fec';
const portableMomentsRuntimeSource='src/index.ts';
const portableMomentsRuntimeAdditions=['src/watch-moment/outbound-proof.ts','src/watch-moment/portable-composition.ts'];
const portableMomentsRuntimeReferences=['migrations/0030_portable_moment_outbound_challenges.sql'];

async function portableMomentsRuntimeLayer(){
 const raw=await readFile(join(repo,portableMomentsRuntimePath));
 need(sha(raw)===portableMomentsRuntimePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_PORTABLE_MOMENTS_RUNTIME_SOURCE_ONLY' &&
      delta.base_source==='7421332de4e6d0321376ffc2f470a4ac1dbc706d' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[portableMomentsRuntimeSource]) && sameKeys(delta.source_additions,portableMomentsRuntimeAdditions) &&
      sameKeys(delta.reference_additions,portableMomentsRuntimeReferences));
 return delta;
}

async function readBeforePortableMomentsRuntime(name,raw){
 raw=await readBeforeOrdinaryAlertRuntime(name,raw);
 if(name!==portableMomentsRuntimeSource) return raw;
 return wrangler4164Previous(name,raw,await portableMomentsRuntimeLayer());
}

const ordinaryAlertRuntimePath='docs/rendezvous/ordinary-alert-runtime-source-delta-v1.json';
const ordinaryAlertRuntimePin='343a757d267c781c596fdd0050a57c89eb58dfab8766f13d1c1afde6341e6413';
const ordinaryAlertRuntimeSource='src/index.ts';
const ordinaryAlertRuntimeAdditions=['src/ordinary-alerts/consent.ts','src/ordinary-alerts/runtime.ts'];
const ordinaryAlertRuntimeReferences=['migrations/0031_ordinary_alert_consent.sql','migrations/0032_ordinary_alert_profile_bindings.sql'];

async function ordinaryAlertRuntimeLayer(){
 const raw=await readFile(join(repo,ordinaryAlertRuntimePath));
 need(sha(raw)===ordinaryAlertRuntimePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ALERT_RUNTIME_SOURCE_ONLY' &&
      delta.base_source==='e6b7cb11b01584b0d6db955e26cab70d33ff0dfb' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[ordinaryAlertRuntimeSource]) && sameKeys(delta.source_additions,ordinaryAlertRuntimeAdditions) &&
      sameKeys(delta.reference_additions,ordinaryAlertRuntimeReferences));
 return delta;
}

async function readBeforeOrdinaryAlertRuntime(name,raw){
 raw=await readBeforeOrdinaryAskDJOutbound(name,raw);
 if(name!==ordinaryAlertRuntimeSource) return raw;
 return wrangler4164Previous(name,raw,await ordinaryAlertRuntimeLayer());
}

const ordinaryAlertRotationPath='docs/rendezvous/ordinary-alert-recipient-rotation-source-delta-v1.json';
const ordinaryAlertRotationPin='b5e5c51a189ceb3f628973eedeb09099f32883db6b66d736b532f733d0b65577';
const ordinaryAlertRotationSource='src/ordinary-alerts/consent.ts';
const ordinaryAlertRotationReferences=['migrations/0033_ordinary_alert_recipient_rotations.sql'];

const ordinaryOriginPath='docs/rendezvous/ordinary-host-wake-origin-source-delta-v1.json';
const ordinaryOriginPin='2d2e51303af0020de89e802c07ac7477dedf3601272aa1a7a1ddea9f0c776a8b';
const ordinaryOriginChanges=["src/host-wake-receiving/ordinary-runtime.ts", "src/host-wake-receiving/ordinary-target.ts", "src/host-wake-receiving/ordinary-wake.ts"];
const ordinaryOriginAdditions=["src/host-wake-receiving/ordinary-origin.ts", "src/host-wake-receiving/ordinary-origin-wire.ts"];
const ordinaryOriginReferences=["migrations/0034_ordinary_host_wake_origin.sql"];

async function ordinaryHostWakeOriginLayer(){
 const raw=await readFile(join(repo,ordinaryOriginPath));
 need(sha(raw)===ordinaryOriginPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256','effective_source_map_sha256',
      'changes','source_additions','reference_additions','production_effect_authorized']) &&
      delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_HOST_WAKE_ORIGIN_SOURCE_ONLY' &&
      delta.base_source==='371f4b60fe1f9f293d1af74f080cd64800180be7' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,ordinaryOriginChanges) && sameKeys(delta.source_additions,ordinaryOriginAdditions) &&
      sameKeys(delta.reference_additions,ordinaryOriginReferences));
 return delta;
}

async function ordinaryAlertRotationLayer(){
 const raw=await readFile(join(repo,ordinaryAlertRotationPath));
 need(sha(raw)===ordinaryAlertRotationPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ALERT_RECIPIENT_ROTATION_SOURCE_ONLY' &&
      delta.base_source==='d44050b42c230b3462f5caa1fe365259eeb5a99b' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[ordinaryAlertRotationSource]) && sameKeys(delta.reference_additions,ordinaryAlertRotationReferences));
 return delta;
}

function readBeforeOrdinaryAlertRotation(name,raw,delta){
 if(name!==ordinaryAlertRotationSource) return raw;
 return wrangler4164Previous(name,raw,delta);
}

const ordinaryAlertDeliveryPath='docs/rendezvous/ordinary-alert-delivery-source-delta-v1.json';
const ordinaryAlertDeliveryPin='e4dcbf410defeeda605cb4b32e551a42a380d50d8d47a151c2d67c89916cbe3e';
const ordinaryAlertDeliverySources=portableMomentsRuntimeAdditions;
const ordinaryAlertDeliveryAdditions=['src/ordinary-alerts/delivery.ts'];

async function ordinaryAlertDeliveryLayer(){
 const raw=await readFile(join(repo,ordinaryAlertDeliveryPath));
 need(sha(raw)===ordinaryAlertDeliveryPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ALERT_DELIVERY_SOURCE_ONLY' &&
      delta.base_source==='889423b21717e8a32624e1d7b7eaa50dcf25e0c8' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,ordinaryAlertDeliverySources) && sameKeys(delta.source_additions,ordinaryAlertDeliveryAdditions));
 return delta;
}

function readBeforeOrdinaryAlertDelivery(name,raw,delta){
 if(!ordinaryAlertDeliverySources.includes(name)) return raw;
 return wrangler4164Previous(name,raw,delta);
}

const ordinaryAlertReacquisitionPath='docs/rendezvous/ordinary-alert-recipient-reacquisition-source-delta-v1.json';
const ordinaryAlertReacquisitionPin='6a20ad2888f1094577fd27bdd4cc2d12acdce00d1f25d72e1ba7961928765523';
const ordinaryAlertReacquisitionSource=ordinaryAlertRotationSource;

async function ordinaryAlertReacquisitionLayer(){
 const raw=await readFile(join(repo,ordinaryAlertReacquisitionPath));
 need(sha(raw)===ordinaryAlertReacquisitionPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ALERT_RECIPIENT_REACQUISITION_SOURCE_ONLY' &&
      delta.base_source==='7927ef959f27cec633c33b5452b18c9dad608b89' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[ordinaryAlertReacquisitionSource]));
 return delta;
}

const ordinaryTargetPolicyPath='docs/rendezvous/ordinary-host-wake-target-policy-source-delta-v1.json';
const ordinaryTargetPolicyPin='18088d1d4901f8d9ddc35a8904d298b769cf5240c1dea5c27970976e564326b2';
const ordinaryTargetPolicySources=[
 'src/host-wake-receiving/ordinary-distribution.ts',
 'src/host-wake-receiving/ordinary-runtime.ts',
 'src/host-wake-receiving/ordinary-target.ts',
];

async function ordinaryHostWakeTargetPolicyLayer(){
 const raw=await readFile(join(repo,ordinaryTargetPolicyPath));
 need(sha(raw)===ordinaryTargetPolicyPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256','effective_source_map_sha256',
      'changes','production_effect_authorized']) &&
      delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_HOST_WAKE_TARGET_POLICY_SOURCE_ONLY' &&
      delta.base_source==='224e2b97e219cfa6aa0928e2899e23e7430c724d' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,ordinaryTargetPolicySources));
 return delta;
}

const ordinaryAskDJOutboundPath='docs/rendezvous/ordinary-ask-dj-outbound-source-delta-v1.json';
const ordinaryAskDJOutboundPin='2c123bd71a7a74b4f1391533093161dc15a9f548654400cef656f590c39f7019';
const ordinaryAskDJOutboundSources=['src/index.ts','src/ordinary-alerts/consent.ts','src/ordinary-alerts/delivery.ts','src/services/pushDelivery.ts'];
const ordinaryAskDJOutboundAdditions=['src/ordinary-alerts/ask-dj-outbound.ts','src/ordinary-alerts/ask-dj-wire.ts','src/ordinary-alerts/paired-authority.ts'];
const ordinaryAskDJOutboundReferences=['migrations/0035_ordinary_ask_dj_deliveries.sql'];

async function ordinaryAskDJOutboundLayer(){
 const raw=await readFile(join(repo,ordinaryAskDJOutboundPath));
 need(sha(raw)===ordinaryAskDJOutboundPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256','effective_source_map_sha256',
      'production_effect_authorized','changes','source_additions','reference_additions']) &&
      delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_ASK_DJ_OUTBOUND_SOURCE_ONLY' &&
      delta.base_source==='8ec75311b7c5feafa525bbdf248ff81c2e9ec4b0' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,ordinaryAskDJOutboundSources) && sameKeys(delta.source_additions,ordinaryAskDJOutboundAdditions) &&
      sameKeys(delta.reference_additions,ordinaryAskDJOutboundReferences));
 return delta;
}

async function readBeforeOrdinaryAskDJOutbound(name,raw){
 if(!ordinaryAskDJOutboundSources.includes(name)) return raw;
 return wrangler4164Previous(name,raw,await ordinaryAskDJOutboundLayer());
}

const ordinaryPairedEnrollmentPath='docs/rendezvous/ordinary-paired-enrollment-source-delta-v1.json';
const ordinaryPairedEnrollmentPin='6817ad0add564265afb7f10eb728347cd77f388b5b43e2c3885ba825f6d1cd0a';
const ordinaryPairedEnrollmentSources=['rendezvous-build-inputs.json','src/host-wake-receiving/ordinary-distribution.ts',
 'src/native-push/paired-transport.ts','src/ordinary-alerts/paired-authority.ts','wrangler.jsonc'];
const ordinaryPairedEnrollmentReferences=['coordinator/host-app-wake/source-manifest.json',
 'coordinator/installation-principal/source-manifest.json','coordinator/installation-registry/source-manifest.json',
 'coordinator/principal-possession/source-manifest.json','coordinator/rich-session/source-manifest.json',
 'qualification/watch-moment/source-manifest.json','wrangler.jsonc'];

async function ordinaryPairedEnrollmentLayer(){
 const raw=await readFile(join(repo,ordinaryPairedEnrollmentPath));
 need(sha(raw)===ordinaryPairedEnrollmentPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256','effective_source_map_sha256',
      'production_effect_authorized','changes','reference_changes']) &&
      delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_PAIRED_ENROLLMENT_SOURCE_ONLY' &&
      delta.base_source==='686f20eb25eda781ba0ea6c5a9a74b666633cfc6' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,ordinaryPairedEnrollmentSources) && sameKeys(delta.reference_changes,ordinaryPairedEnrollmentReferences) &&
      JSON.stringify(delta.reference_changes['wrangler.jsonc'])===JSON.stringify(delta.changes['wrangler.jsonc']));
 return delta;
}

const ordinaryApplePushProductionPath='docs/rendezvous/ordinary-apple-push-production-source-delta-v1.json';
const ordinaryApplePushProductionPin='7ea397f5292e865c4549c2b8916d65360d2bc498f8f144a8292820e392e8e64f';
const ordinaryApplePushProductionInputs={
 "changes": [
  "src/apns.ts",
  "src/host-wake-receiving/ordinary-distribution.ts",
  "src/host-wake-receiving/ordinary-paired-witness.ts",
  "src/host-wake-receiving/ordinary-target.ts",
  "src/host-wake-receiving/ordinary-wake.ts",
  "src/live-activity/ordinary-end.ts",
  "src/live-activity/ordinary-runtime.ts",
  "src/ordinary-alerts/ask-dj-outbound.ts",
  "src/surface-push/composition.ts",
  "src/surface-push/handler.ts",
  "src/watch-moment/portable-composition.ts"
 ],
 "reference_changes": [
  ".github/workflows/api-release-artifact.yml",
  ".github/workflows/deploy-api-worker.yml",
  "qualification/watch-moment/source-manifest.json",
  "src/types.ts"
 ],
 "source_additions": [
  "src/ordinary-alerts/provider.ts",
  "src/surface-push/realm-provider.ts"
 ],
 "reference_additions": [
  "deployment/apple-push-production.json"
 ]
};

async function ordinaryApplePushProductionLayer(){
 const raw=await readFile(join(repo,ordinaryApplePushProductionPath));
 need(sha(raw)===ordinaryApplePushProductionPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized',...Object.keys(ordinaryApplePushProductionInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_ORDINARY_APPLE_PUSH_PRODUCTION_SOURCE_ONLY' &&
      delta.base_source==='d24d9b330ed5a1f80a8d0f77fc9cd3af961fb268' && delta.production_effect_authorized===false);
 for(const [role,paths] of Object.entries(ordinaryApplePushProductionInputs))need(sameKeys(delta[role],paths));
 return delta;
}


const applePushWorkerRedirectPath='docs/rendezvous/apple-push-worker-redirect-source-delta-v1.json';
const applePushWorkerRedirectPin='3c4c91d3c6e8dfb7599c8c5dc79e09657d2310c0392fd7828759109529ccdf72';
const applePushWorkerRedirectInputs={
 changes:['coordinator/host-app-wake/service.ts','src/host-wake-receiving/ordinary-wake.ts','src/live-activity/ordinary-end.ts'],
 reference_changes:['coordinator/host-app-wake-receiving/runtime/source-inputs.json',
  'coordinator/host-app-wake/source-manifest.json','coordinator/rich-delivery/source-manifest.json',
  'qualification/watch-moment/source-manifest.json','src/watch-moment/core-authority.ts','src/watch-moment/relay.ts'],
 source_additions:['src/fetch-redirect.ts'],
};

async function applePushWorkerRedirectLayer(){
 const raw=await readFile(join(repo,applePushWorkerRedirectPath));
 need(sha(raw)===applePushWorkerRedirectPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized',...Object.keys(applePushWorkerRedirectInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_APPLE_PUSH_WORKER_REDIRECT_SOURCE_ONLY' &&
      delta.base_source==='4994125f6f6e2954b0b76c8861c44ea3f9aa2ed4' && delta.production_effect_authorized===false);
 for(const [role,paths] of Object.entries(applePushWorkerRedirectInputs))need(sameKeys(delta[role],paths));
 return delta;
}

const workflowActionDependencyPath='docs/rendezvous/workflow-action-dependency-source-delta-v1.json';
const workflowActionDependencyPin='4c558f37bbcda8957b58d4be4a292cf904e6831f064ab34f75068fa53b9a8b28';
const workflowActionDependencyInputs={
 "changes": [
  ".github/workflows/ci-cd.yml"
 ],
 "reference_changes": [
  ".github/workflows/api-release-artifact.yml",
  "coordinator/host-app-wake-receiving/runtime/source-inputs.json",
  "coordinator/host-app-wake/source-manifest.json",
  "coordinator/installation-principal/source-manifest.json",
  "coordinator/installation-registry/source-manifest.json",
  "coordinator/principal-possession/source-manifest.json",
  "coordinator/rich-delivery/source-manifest.json",
  "coordinator/rich-session/source-manifest.json",
  "coordinator/worker-do/source-manifest.json",
  "qualification/watch-moment/source-manifest.json"
 ],
 "other_changes": [
  ".github/workflows/api-production-readiness.yml",
  ".github/workflows/deploy-moment-private-workers.yml",
  ".github/workflows/enroll-private-moment-producer.yml",
  ".github/workflows/host-app-wake-receiving.yml",
  ".github/workflows/host-app-wake-source.yml",
  ".github/workflows/host-wake-private-worker-artifact.yml",
  ".github/workflows/ingest-ordinary-host-wake-distributions.yml",
  ".github/workflows/installation-principal-data.yml",
  ".github/workflows/installation-registry-transactions.yml",
  ".github/workflows/local-native-qualification.yml",
  ".github/workflows/moment-private-worker-artifact.yml",
  ".github/workflows/native-proof-data-journal.yml",
  ".github/workflows/native-proof-transcript.yml",
  ".github/workflows/principal-possession-data.yml",
  ".github/workflows/push-coordinator-source.yml",
  ".github/workflows/rendezvous-qa-build.yml",
  ".github/workflows/rich-delivery-adapter.yml",
  ".github/workflows/rich-session-data-profile.yml",
  ".github/workflows/rotate-private-moment-producer-origin.yml",
  ".github/workflows/stage-moment-callback-custody.yml",
  ".github/workflows/surface-enrollment-source.yml",
  ".github/workflows/tde-observe.yml",
  ".github/workflows/upgrade-moment-private-authority.yml",
  ".github/workflows/watch-moment-alert-source.yml",
  ".github/workflows/widget-first-key-source.yml",
  ".github/workflows/worker-do-registry-source.yml",
  "coordinator/source-manifest.json"
 ]
};

async function workflowActionDependencyLayer(){
 const raw=await readFile(join(repo,workflowActionDependencyPath));
 need(sha(raw)===workflowActionDependencyPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized',...Object.keys(workflowActionDependencyInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_WORKFLOW_ACTION_DEPENDENCIES_NOT_ACTIVATION' &&
      delta.base_source==='f49965c3c590a77c8bd88112bfcf891e022620bb' && delta.production_effect_authorized===false);
 for(const [role,paths] of Object.entries(workflowActionDependencyInputs))need(sameKeys(delta[role],paths));
 return delta;
}

const sharedAlertProviderPath='docs/rendezvous/shared-alert-provider-source-delta-v1.json';
const sharedAlertProviderPin='52014bf2e97c835875540669a9c0bc987f64f42c85b73817bcd1e5dd04ef6827';
const sharedAlertProviderInputs={
 changes:[
  'src/apns.ts',
  'src/host-wake-receiving/ordinary-distribution.ts',
  'src/live-activity/ordinary-end.ts',
  'src/live-activity/ordinary-runtime.ts',
  'src/live-activity/ordinary-target-wire.ts',
  'src/live-activity/ordinary-target.ts',
  'src/native-push/installation-dispatch.ts',
  'src/native-push/paired-transport.ts',
  'src/ordinary-alerts/ask-dj-outbound.ts',
  'src/ordinary-alerts/ask-dj-wire.ts',
  'src/ordinary-alerts/consent.ts',
  'src/ordinary-alerts/delivery.ts',
  'src/ordinary-alerts/paired-authority.ts',
  'src/ordinary-alerts/runtime.ts',
  'src/services/pushDelivery.ts',
  'src/watch-moment/outbound-proof.ts',
  'src/watch-moment/portable-composition.ts',
 ],
 reference_changes:[
  'deployment/apple-push-production.json',
  'qualification/watch-moment/source-manifest.json',
  'src/types.ts',
  'src/watch-moment/producer-proof.ts',
 ],
 source_additions:[
  'migrations/0037_ordinary_macos_alert_distributions.sql',
  'migrations/0038_ordinary_activity_updates.sql',
  'src/live-activity/ordinary-dispatch-support.ts',
  'src/live-activity/ordinary-update.ts',
  'src/native-push/ordinary-mac-distribution.ts',
 ],
 reference_additions:[
  'deployment/host-wake/ingest_ordinary_distributions.py',
  'deployment/host-wake/ordinary_macos_signed_distribution.py',
  'deployment/host-wake/ordinary_signed_distribution.py',
 ],
};

async function sharedAlertProviderLayer(){
 const raw=await readFile(join(repo,sharedAlertProviderPath));
 need(sha(raw)===sharedAlertProviderPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized',...Object.keys(sharedAlertProviderInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_APPLE_PUSH_SCOPED_SOURCE_ONLY' &&
      delta.base_source==='b99371efd41ef6ef84454e5ae0309e9ee822ccfe' && delta.production_effect_authorized===false);
 for(const [role,paths] of Object.entries(sharedAlertProviderInputs))need(sameKeys(delta[role],paths));
 return delta;
}

const watchMomentOwnerReferencePath='docs/rendezvous/watch-moment-owner-reference-delta-v1.json';
const watchMomentOwnerReferencePin='d20b1e6e02701220a2149ddd3b0ddbb2f566d4cf04090d908300b3b844df1867';
const watchMomentOwnerHistory=['.github/workflows/watch-moment-alert-source.yml'];
const watchMomentOwnerReferences=['qualification/watch-moment/source-manifest.json','src/watch-moment/service.ts'];
async function watchMomentOwnerReferenceLayer(){
 const raw=await readFile(join(repo,watchMomentOwnerReferencePath));
 need(sha(raw)===watchMomentOwnerReferencePin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','reference_changes','historical_changes','production_effect_authorized']) &&
      delta.schema_version===1 && delta.scope==='EXACT_WATCH_MOMENT_OWNER_REFERENCES_NOT_ACTIVATION' &&
      delta.base_source==='20f342d30eb8f3baa96470596dd4119b10ce505f' && delta.production_effect_authorized===false &&
      delta.baseline_source_map_sha256===delta.effective_source_map_sha256 &&
      sameKeys(delta.reference_changes,watchMomentOwnerReferences) &&
      sameKeys(delta.historical_changes,watchMomentOwnerHistory));
 return delta;
}
const macMiniProfilePath='docs/rendezvous/ordinary-mac-mini-40589-profile-source-delta-v1.json';
const macMiniProfilePin='a3c870a43349e09c671fc08b114677e8807f09dec7b87dc309bdbd90b56fd5d7';
const macMiniProfileMap='c29f974cf9d3f8c5d69338a3b75bfd87f1edcf0b95b7c4fbcc72676c26c0e503';
const macMiniProfileInputs={changes:['src/native-push/ordinary-mac-distribution.ts', 'src/native-push/paired-transport.ts'],reference_changes:['deployment/host-wake/ordinary_macos_signed_distribution.py']};
async function macMiniProfileLayer(){
 const raw=await readFile(join(repo,macMiniProfilePath));
 need(sha(raw)===macMiniProfilePin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','changes','reference_changes','production_effect_authorized']) &&
      delta.schema_version===1 && delta.scope==='EXACT_MAC_MINI_40589_ORDINARY_ALERT_PROFILE_SOURCE_ONLY' &&
      delta.base_source==='ec90afbb6efb771b22de71117a4d3e80407b2c31' && delta.production_effect_authorized===false &&
      delta.effective_source_map_sha256===macMiniProfileMap);
 for(const [role,names] of Object.entries(macMiniProfileInputs))need(sameKeys(delta[role],names));
 return delta;
}
const macExceptionRetirementPath='docs/rendezvous/retire-device-specific-ordinary-macos-alerts-v1.json';
const macExceptionRetirementPin='e9090741dd26043c62f17cf6ba53f5f561efd672c47dc771bb71dc8d8b736178';
const macExceptionRetirementMap='51de6cdda2109d4b863482d17b5ff14da75e2a6a81e75910741615a4a6d7cfe4';
async function macExceptionRetirementLayer(){
 const raw=await readFile(join(repo,macExceptionRetirementPath));
 need(sha(raw)===macExceptionRetirementPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','changes','reference_changes','production_effect_authorized']) &&
      delta.schema_version===1 && delta.scope==='RETIRE_EXACT_DEVICE_SPECIFIC_MACOS_ALERT_SOURCE_ONLY' &&
      delta.base_source==='6b7300e39d11356d5d2f46dfb91476651a1a80e8' && delta.production_effect_authorized===false &&
      delta.baseline_source_map_sha256===macMiniProfileMap && delta.effective_source_map_sha256===macExceptionRetirementMap);
 for(const [role,names] of Object.entries(macMiniProfileInputs))need(sameKeys(delta[role],names));
 return delta;
}
const integratedFivePushPath='docs/rendezvous/integrated-five-push-source-delta-v1.json';
const integratedFivePushPin='fb0546cc382eca5a05d5ae281792fbbd5d0febffe0493748337c122274dd0d3d';
const integratedFivePushRoles=['changes','reference_changes','historical_changes','source_additions','reference_additions'];
async function integratedFivePushLayer(){
 const raw=await readFile(join(repo,integratedFivePushPath));need(sha(raw)===integratedFivePushPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256','effective_source_map_sha256',
      'production_effect_authorized','migration_authorized',...integratedFivePushRoles]) &&
      delta.schema_version===1 && delta.scope==='EXACT_INTEGRATED_FIVE_PUSH_SOURCE_ONLY_NOT_ACTIVATION' &&
      delta.base_source==='81ba4dbaba8dfc4fe590514464cddc8a9cf1d38f' &&
      delta.baseline_source_map_sha256===macExceptionRetirementMap &&
      delta.production_effect_authorized===false && delta.migration_authorized===false);
 const names=integratedFivePushRoles.flatMap(role=>Object.keys(delta[role]));
 need(new Set(names).size===names.length && !names.includes(integratedFivePushPath));
 return delta;
}
const appleProjectIntakePath='docs/rendezvous/apple-project-intake-source-delta-v1.json';
const appleProjectIntakePin='726966c3cd77b14fdca41f76e74fb618fbd811e0af8849cbea2eb7f6742e9273';
const appleProjectIntakeInputs={"changes":["src/live-activity/ordinary-runtime.ts","src/live-activity/ordinary-update.ts","src/native-push/installation-dispatch.ts"],"reference_changes":["deployment/host-wake/PROJECT_RELEASE_ACTIONS_BRIDGE.md","deployment/host-wake/project_release_actions_evidence.py","deployment/host-wake/test_project_release_actions_evidence.py","qualification/apple-project-release/MAC_WIDGET_ROLE.md","qualification/rendezvous/api-41-source-delta.check.mjs","scripts/test_rendezvous_deployment_plan.py","src/native-push/project-release-catalog.ts","test/native-installation-surface.spec.ts","test/ordinary-activitykit-update-runtime.spec.ts"],"source_additions":["src/native-push/project-mac-widget-role-status.ts"],"reference_additions":["deployment/host-wake/project_release_catalog_writer.py","deployment/host-wake/project_release_controller_authority.py","deployment/host-wake/test_project_release_catalog_writer.py"]};
async function appleProjectIntakeLayer(){
 const raw=await readFile(join(repo,appleProjectIntakePath));need(sha(raw)===appleProjectIntakePin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized','migration_authorized',...Object.keys(appleProjectIntakeInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_APPLE_PROJECT_INTAKE_SOURCE_ONLY_NOT_ACTIVATION' &&
      delta.base_source==='3c90c96e66021cbaa5ace8a7d1d2753feec66b8a' &&
      delta.baseline_source_map_sha256==='ccce0eae3b57192223e5ffcb8cb93e3dd6bddb66e9d9b11fc87a4450a94c39eb' &&
      delta.effective_source_map_sha256==='58fe379032e16191d0a552212f2b6454ee1eb6953920034ec5de33499eeb354b' &&
      delta.production_effect_authorized===false && delta.migration_authorized===false);
 for(const [role,names] of Object.entries(appleProjectIntakeInputs))need(sameKeys(delta[role],names));
 return delta;
}
const intakeHistoryRetentionPath='docs/rendezvous/apple-project-intake-history-retention-delta-v1.json';
const intakeHistoryRetentionPin='3ca5e5a6b2cde5a5e003f63eeac33f4629c96a5198b4a139d9dc19fc8e381e1b';
const intakeHistoryRetentionReferences=['.github/workflows/local-native-qualification.yml','scripts/test_rendezvous_deployment_plan.py'];
async function intakeHistoryRetentionLayer(){
 const raw=await readFile(join(repo,intakeHistoryRetentionPath));need(sha(raw)===intakeHistoryRetentionPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','base_tree','preceding_intake_delta_sha256',
      'unchanged_source_map_sha256','production_effect_authorized','migration_authorized','retained_anchor','reference_changes']) &&
      delta.schema_version===1 && delta.scope==='EXACT_APPLE_PROJECT_INTAKE_HISTORY_RETENTION_ONLY_NOT_ACTIVATION' &&
      delta.base_source==='293a0373cdd947e509f7fa89121c7d018a6f5cfb' && delta.base_tree==='00807aa971dcd405de4f540929182ac9645de1ce' &&
      delta.preceding_intake_delta_sha256===appleProjectIntakePin && delta.unchanged_source_map_sha256==='58fe379032e16191d0a552212f2b6454ee1eb6953920034ec5de33499eeb354b' &&
      delta.production_effect_authorized===false && delta.migration_authorized===false &&
      sameKeys(delta.retained_anchor,['commit','tree']) &&
      delta.retained_anchor.commit==='3c90c96e66021cbaa5ace8a7d1d2753feec66b8a' &&
      delta.retained_anchor.tree==='1205dec2c966aba12865ad31d2ccab5edfcd946e' &&
      sameKeys(delta.reference_changes,intakeHistoryRetentionReferences));
 return delta;
}
const watchActorAckPath='docs/rendezvous/watch-actor-ack-source-delta-v1.json';
const watchActorAckPin='08ca58fd95d585f3de0edf6c628286489da0efee893e6403ffceba65ec4c698e',watchActorAckMap='391ad98d1a20f4be1ba3cdd853de923fb9c60ec68f7a7556ef191bd589185569';
const watchActorAckInputs={changes:["src/repositories/registrations.ts", "src/watch-lifecycle/shared-watch-broker-reviewed.ts", "src/watch-lifecycle/shared-watch-machine-broker.ts", "src/watch-lifecycle/shared-watch-machine-ingress.ts", "src/watch-lifecycle/shared-watch-moment-runtime.ts", "src/watch-lifecycle/shared-watch-reviewed-assembly.ts"],reference_changes:["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "qualification/rendezvous/api-41-source-delta.check.mjs", "scripts/test_rendezvous_deployment_plan.py", "src/watch-lifecycle/shared-watch-admission-journal.ts"],
 source_additions:["src/watch-lifecycle/shared-watch-core-ack-verifier.ts", "src/watch-lifecycle/shared-watch-ordinary-ack-claim.ts", "src/watch-lifecycle/shared-watch-ordinary-ack-write.ts"],reference_additions:["migrations/0045_watch_ordinary_ack_staging.sql", "qualification/watch-moment/restore/shared-watch-enrolled-owner-fence.case.ts", "qualification/watch-moment/restore/shared-watch-ordinary-ack-claim.case.ts"]};
async function watchActorAckLayer(){
 const raw=await readFile(join(repo,watchActorAckPath));need(sha(raw)===watchActorAckPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','base_tree','preceding_history_sha256',
  'baseline_source_map_sha256','effective_source_map_sha256','production_effect_authorized','migration_authorized',
  ...Object.keys(watchActorAckInputs)])&&delta.schema_version===1&&delta.scope==='EXACT_WATCH_ACTOR_ACK_SOURCE_ONLY_NOT_ACTIVATION'&&
  delta.base_source==='b3a8ae28b20100a97f53b3bf1abc2c9cb8d83177'&&delta.base_tree==='97ea30acbf70abeb3476fdbcb5a413bb0e38ec5b'&&
  delta.preceding_history_sha256===intakeHistoryRetentionPin&&
  delta.baseline_source_map_sha256==='58fe379032e16191d0a552212f2b6454ee1eb6953920034ec5de33499eeb354b'&&
  delta.effective_source_map_sha256===watchActorAckMap&&delta.production_effect_authorized===false&&delta.migration_authorized===false&&
  Object.entries(watchActorAckInputs).every(([role,names])=>sameKeys(delta[role],names)));
 return delta;
}
async function readBeforeWatchActorAck(name,delta){
 const raw=await readBeforeWatchReceiptReader(name);
 if(!watchActorAckInputs.changes.includes(name)&&!watchActorAckInputs.reference_changes.includes(name))return raw;
 delta??=await watchActorAckLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after&&
  typeof change.previous_bytes_b64==='string'&&change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
const watchReceiptReaderPath='docs/rendezvous/watch-receipt-reader-source-delta-v1.json';
const watchReceiptReaderPin='21aa5f9d5ea68e9c82220ebca7d89acdc54278077ce1cbb007efca7baa964915',watchReceiptReaderMap='63902753bf05dda186f600ac212464edae18f70dd567a6f2c4acca4c3843a59c';
const watchReceiptReaderInputs={changes:["src/watch-lifecycle/shared-watch-ordinary-ack-claim.ts"],reference_changes:["qualification/rendezvous/api-41-source-delta.check.mjs", "qualification/watch-moment/restore/shared-watch-ordinary-ack-claim.case.ts", "scripts/test_rendezvous_deployment_plan.py"],
 source_additions:["src/watch-lifecycle/shared-watch-ordinary-ack-reader.ts", "src/watch-lifecycle/shared-watch-ordinary-ack-row.ts"],reference_additions:["deployment/watch-lifecycle/WATCH_ORDINARY_ACK_READER.md"]};
async function watchReceiptReaderLayer(){
 const raw=await readFile(join(repo,watchReceiptReaderPath));need(sha(raw)===watchReceiptReaderPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','base_tree','preceding_watch_actor_ack_sha256',
  'baseline_source_map_sha256','effective_source_map_sha256','production_effect_authorized','migration_authorized',
  ...Object.keys(watchReceiptReaderInputs)])&&delta.schema_version===1&&delta.scope==='EXACT_WATCH_RECEIPT_READER_SOURCE_ONLY_NOT_ACTIVATION'&&
  delta.base_source==='89f8994bfd657c57a64a2bbbec323a1485cbe2ec'&&delta.base_tree==='046a3bdcb84890d791bb43716d82618934045d72'&&
  delta.preceding_watch_actor_ack_sha256===watchActorAckPin&&
  delta.baseline_source_map_sha256===watchActorAckMap&&
  delta.effective_source_map_sha256===watchReceiptReaderMap&&delta.production_effect_authorized===false&&delta.migration_authorized===false&&
  Object.entries(watchReceiptReaderInputs).every(([role,names])=>sameKeys(delta[role],names)));
 return delta;
}
const apiReleaseVersionInputPath='docs/rendezvous/api-release-version-input-delta-v1.json',apiReleaseVersionInputPin='2ffd293612645c69cc38e06dcec2b4a79602869926e9bcb712c15134e1456961';
const apiReleaseVersionReferences=['.github/workflows/api-release-artifact.yml','scripts/test_rendezvous_deployment_plan.py'];
const compositionMinuteFixturePath='docs/rendezvous/product-composition-minute-fixture-delta-v1.json',compositionMinuteFixturePin='403f749dfc0a65a46b5b3238f30204bcaf849fb1c8b9f6c0d335e5463fe92d68',compositionMinuteFixtureMap='b0bfb3ce675ea429635c56c799c3f48ab9a15fc6d32808fc923526494c5bf4eb';
const compositionMinuteFixtureSource='qualification/rendezvous/product-composition.check.ts',compositionMinuteFixtureReference='scripts/test_rendezvous_deployment_plan.py';
async function compositionMinuteFixtureLayer(){
 const proof=await readFile(join(repo,compositionMinuteFixturePath));
 need(sha(proof)===compositionMinuteFixturePin);
 const delta=JSON.parse(proof);
 need(sameKeys(delta,['schema_version','scope','base_source','changes','reference_changes',
  'baseline_source_map_sha256','effective_source_map_sha256','activation_allowed'])&&
  delta.schema_version===1&&delta.scope==='EXACT_PRODUCT_COMPOSITION_MINUTE_FIXTURE_NOT_ACTIVATION'&&
  delta.base_source==='9f2a3ae4907ec3147501ebc7699514f1c0314ccc'&&delta.activation_allowed===false&&
  delta.baseline_source_map_sha256===watchReceiptReaderMap&&delta.effective_source_map_sha256===compositionMinuteFixtureMap&&
  sameKeys(delta.changes,[compositionMinuteFixtureSource])&&sameKeys(delta.reference_changes,[compositionMinuteFixtureReference]));
 return delta;
}
const deviceTestPushPath='docs/rendezvous/device-test-push-source-delta-v1.json';
const deviceTestPushPin='2057d5cf385e364af55e30245a3813b4ced4f8d733cc56716297f62f4a5b7a58',deviceTestPushMap='edede3214b57d3c0fd447a950cb757c7d68ad59a82f2f3ddf5e911d802d8ce10';
const deviceTestPushReference='scripts/test_rendezvous_deployment_plan.py';
const deviceTestPushSources=["src/handlers/push.ts","src/index.ts","src/services/pushDelivery.ts"];
async function deviceTestPushLayer(){
 const proof=await readFile(join(repo,deviceTestPushPath));need(sha(proof)===deviceTestPushPin);
 const delta=JSON.parse(proof);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
  'effective_source_map_sha256','production_effect_authorized','changes','reference_changes'])&&delta.schema_version===1&&
  delta.scope==='EXACT_DEVICE_TEST_PUSH_SOURCE_ONLY_NOT_ACTIVATION'&&delta.base_source==='7473aa8f4079a5fc528127faf9226363cfbf3fbd'&&
  delta.baseline_source_map_sha256===compositionMinuteFixtureMap&&delta.effective_source_map_sha256===deviceTestPushMap&&
  delta.production_effect_authorized===false&&sameKeys(delta.changes,deviceTestPushSources)&&
  sameKeys(delta.reference_changes,[deviceTestPushReference]));
 return delta;
}
const brokerCustodyPath='docs/rendezvous/watch-broker-custody-source-delta-v1.json', brokerCustodyPin='59e8b9884f12e215aafa80fd025169ef5e2d146b1821f23b2a7d88f7206c624b';
const brokerCustodyChanged=["deployment/watch-lifecycle/WATCH_MACHINE_PRODUCTION.md", "qualification/watch-moment/shared-machine-broker.check.mjs", "scripts/test_rendezvous_deployment_plan.py", "src/watch-lifecycle/shared-watch-broker-reviewed.ts"];
async function brokerCustodyLayer(){
 const bytes=await readFile(join(repo,brokerCustodyPath));
 need(sha(bytes)===brokerCustodyPin);
 const delta=JSON.parse(bytes);
 need(delta.activation_allowed===false && delta.base_source==='b013d0f5bde08e6e05a942294fd19203cf69793f' &&
      delta.baseline_source_map_sha256===deviceTestPushMap);
 return delta;
}
const askRecipientPath='docs/rendezvous/ask-recipient-source-delta-v1.json',askRecipientPin='0fb5b7048d29654c0bf075cc3d289fcd94b44b17eff41b70d91e816ab49884e5';
const askRecipientChanged=['src/services/pushDelivery.ts','test/moment-outbound-proof.spec.ts','scripts/test_rendezvous_deployment_plan.py'];
async function askRecipientLayer(){
 const bytes=await readFile(join(repo,askRecipientPath));
 need(sha(bytes)===askRecipientPin);
 const delta=JSON.parse(bytes);
 need(delta.activation_allowed===false && delta.base_source==='9ac6005b667ffcc55ab7c953e20d29ae77b8415a' &&
      sameKeys(delta.changes,askRecipientChanged.slice(0,1)) && sameKeys(delta.reference_changes,askRecipientChanged.slice(1)));
 return delta;
}
const mobileProjectReleasePath='docs/rendezvous/mobile-project-release-source-delta-v1.json',mobileProjectReleasePin='d6e1ff5c7e2255654a05a5c26ad6ff8ab1850f734e87960b254914352d50ca26';
const mobileProjectReleaseSources=["src/host-wake-receiving/ordinary-distribution.ts", "src/index.ts", "src/live-activity/ordinary-dispatch-support.ts", "src/live-activity/ordinary-end.ts", "src/live-activity/ordinary-runtime.ts", "src/live-activity/ordinary-target.ts", "src/live-activity/ordinary-update.ts", "src/native-push/paired-transport.ts", "src/native-push/project-release-runtime.ts", "src/ordinary-alerts/delivery.ts", "src/ordinary-alerts/paired-authority.ts", "src/watch-moment/outbound-proof.ts"];
const mobileProjectReleaseRefs=["deployment/apple-push-production.json", "deployment/host-wake/project_release_actions_evidence.py", "deployment/host-wake/test_project_release_actions_evidence.py", "scripts/test_rendezvous_deployment_plan.py", "src/native-push/project-release-catalog.ts", "test/apple-project-release-catalog.spec.ts", "test/ordinary-activitykit-target.spec.ts"];
const mobileProjectReleaseAdditions=[".github/workflows/ingest-project-release.yml", "deployment/host-wake/approved-project-release-controllers.json", "deployment/host-wake/catch_up_project_releases.py", "deployment/host-wake/ingest_project_release.py", "deployment/host-wake/project_release_writer_port.py", "deployment/host-wake/test_catch_up_project_releases.py", "deployment/host-wake/test_ingest_project_release.py", "deployment/host-wake/test_project_release_writer_port.py", "src/native-push/project-release-writer-http.ts", "src/native-push/project-release-writer-oidc.ts", "src/native-push/project-release-writer-storage.ts", "test/project-release-writer-http.spec.ts", "test/project-release-writer-oidc.spec.ts"];
async function mobileProjectReleaseLayer(){
 const bytes=await readFile(join(repo,mobileProjectReleasePath));
 need(sha(bytes)===mobileProjectReleasePin);
 const delta=JSON.parse(bytes);
 need(delta.activation_allowed===false && delta.base_source==='01e80a352addf2ff5da7e5a2590853fe9426c260' &&
      sameKeys(delta.changes,mobileProjectReleaseSources) &&
      sameKeys(delta.reference_changes,mobileProjectReleaseRefs) &&
      sameKeys(delta.reference_additions,mobileProjectReleaseAdditions));
 return delta;
}
const nativePushDiagnosticsPath="docs/rendezvous/native-push-registration-diagnostics-source-delta-v1.json",nativePushDiagnosticsPin="285ca2cd1db6265e5508576c13c3d6d4c66c5d0da308a046b3024c034eac96f2";
const nativePushDiagnosticsSources=["src/native-push/first-key-service.ts", "src/native-push/installation-first-key.ts", "src/native-push/paired-transport.ts"];
const nativePushDiagnosticsAddition="src/native-push/registration-diagnostics.ts";
async function nativePushDiagnosticsLayer(){
 const bytes=await readFile(join(repo,nativePushDiagnosticsPath));
 need(sha(bytes)===nativePushDiagnosticsPin);
 const delta=JSON.parse(bytes.toString('utf8'));
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256','changes','source_additions','reference_changes'])&&delta.schema_version===1&&
  delta.scope==='NATIVE_PUSH_REGISTRATION_DIAGNOSTICS_SOURCE_ONLY'&&delta.base_source==="993446ad48845adc40e1a07ef2aba8cbad424265"&&
  delta.activation_allowed===false&&sameKeys(delta.changes,nativePushDiagnosticsSources)&&
  sameKeys(delta.source_additions,[nativePushDiagnosticsAddition])&&
  sameKeys(delta.reference_changes,['scripts/test_rendezvous_deployment_plan.py']));
 return delta;
}
const relayRegistrationReasonPath="docs/rendezvous/relay-registration-reason-source-delta-v1.json",relayRegistrationReasonPin="034770e206fb5bb8ee26813c08ff32395f966fde59255378f42f516901e6a922";
const relayRegistrationReasonSources=["src/native-push/first-key-service.ts", "src/native-push/paired-transport.ts", "src/native-push/registration-diagnostics.ts"];
const relayRegistrationReasonReference="scripts/test_rendezvous_deployment_plan.py";
async function relayRegistrationReasonLayer(){
 const bytes=await readFile(join(repo,relayRegistrationReasonPath));
 need(sha(bytes)===relayRegistrationReasonPin);
 const delta=JSON.parse(bytes.toString('utf8'));
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256','changes','reference_changes'])&&delta.schema_version===1&&
  delta.scope==='RELAY_REGISTRATION_REASON_SOURCE_ONLY'&&delta.base_source==="abe0055c28b3afa6684e91b41c21dd17114a86e3"&&
  delta.activation_allowed===false&&sameKeys(delta.changes,relayRegistrationReasonSources)&&
  sameKeys(delta.reference_changes,[relayRegistrationReasonReference]));
 return delta;
}
const viteToolchainPath='docs/rendezvous/vite-844-toolchain-source-delta-v1.json';
const viteToolchainPin='ce8045393532f5ba0613d94f3c8b94ebe399ff185024925ebea8fa0b583d33f4';
const viteToolchainProvenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v12.json';
async function viteToolchainLayer(){
 const bytes=await readFile(join(repo,viteToolchainPath));
 need(sha(bytes)===viteToolchainPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='EXACT_VITE_844_TOOLCHAIN_REFRESH_NOT_ACTIVATION'&&
  delta.base_source==='1373f97391935db3f22b233f794daf271d844e3d'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,["package-lock.json", "scripts/qualify_rendezvous_product_build.mjs"])&&
  sameKeys(delta.reference_changes,["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "coordinator/installation-principal/source-manifest.json", "coordinator/host-app-wake/source-manifest.json", "coordinator/principal-possession/source-manifest.json", "coordinator/rich-delivery/source-manifest.json", "coordinator/rich-session/source-manifest.json", "coordinator/worker-do/source-manifest.json", "coordinator/installation-registry/source-manifest.json", "qualification/watch-moment/source-manifest.json", "scripts/test_rendezvous_deployment_plan.py"])&&
  sameKeys(delta.reference_additions,[viteToolchainProvenance]));
 return delta;
}
const wranglerToolchainPath='docs/rendezvous/wrangler-41721-toolchain-source-delta-v1.json';
const wranglerToolchainPin='ffc356fd24f10dfb3d205aada46a568e0359809a0b02258b092194f7bbdfa6be';
const wranglerToolchainProvenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v13.json';
async function wranglerToolchainLayer(){
 const bytes=await readFile(join(repo,wranglerToolchainPath));
 need(sha(bytes)===wranglerToolchainPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='EXACT_WRANGLER_41721_TOOLCHAIN_REFRESH_NOT_ACTIVATION'&&
  delta.base_source==='572bdafe3a46e0a3f177714bfd72bfa54a3638e1'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,["package.json", "package-lock.json", "scripts/qualify_rendezvous_product_build.mjs"])&&
  sameKeys(delta.reference_changes,["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "coordinator/installation-principal/source-manifest.json", "coordinator/host-app-wake/source-manifest.json", "coordinator/principal-possession/source-manifest.json", "coordinator/rich-delivery/source-manifest.json", "coordinator/rich-session/source-manifest.json", "coordinator/worker-do/source-manifest.json", "coordinator/installation-registry/source-manifest.json", "qualification/watch-moment/source-manifest.json", "scripts/test_rendezvous_deployment_plan.py"])&&
  sameKeys(delta.reference_additions,[wranglerToolchainProvenance]));
 return delta;
}
async function readBeforeWranglerToolchain(name,delta){
 return wrangler4164Previous(name,await readBeforeWrangler41731Toolchain(name),delta??await wranglerToolchainLayer());
}
const wrangler41731ToolchainPath='docs/rendezvous/wrangler-41731-toolchain-source-delta-v1.json';
const wrangler41731ToolchainPin='acbf9541f99c11a5f9c8c02619444e7dd82a96148fe5056851d689737403075b';
const wrangler41731ToolchainProvenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v14.json';
async function wrangler41731ToolchainLayer(){
 const bytes=await readFile(join(repo,wrangler41731ToolchainPath));
 need(sha(bytes)===wrangler41731ToolchainPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='EXACT_WRANGLER_41731_TOOLCHAIN_REFRESH_NOT_ACTIVATION'&&
  delta.base_source==='d35ebbd626575bd884a3ff3ccbd2229eefac4714'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,["package.json", "package-lock.json", "scripts/qualify_rendezvous_product_build.mjs"])&&
  sameKeys(delta.reference_changes,["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "coordinator/installation-principal/source-manifest.json", "coordinator/host-app-wake/source-manifest.json", "coordinator/principal-possession/source-manifest.json", "coordinator/rich-delivery/source-manifest.json", "coordinator/rich-session/source-manifest.json", "coordinator/worker-do/source-manifest.json", "coordinator/installation-registry/source-manifest.json", "qualification/watch-moment/source-manifest.json", "scripts/test_rendezvous_deployment_plan.py"])&&
  sameKeys(delta.reference_additions,[wrangler41731ToolchainProvenance]));
 return delta;
}
const macWidgetCDHashPath='docs/rendezvous/mac-widget-cdhash-source-delta-v1.json';
const macWidgetCDHashPin='5a1e31bd59f2904649c845a9dc79c0fbe1502c60d9b4586d4a6ecb2d3cf8cb5e';
const macWidgetCDHashSources=["coordinator/host-app-wake-receiving/native-apple-evidence.d.mts", "coordinator/host-app-wake-receiving/native-apple-evidence.mjs", "coordinator/host-app-wake-receiving/native-assertion-crypto.ts", "src/native-push/first-key-apple.ts", "src/native-push/installation-first-key.ts", "src/native-push/installation-reauthorization.ts", "src/native-push/installation-surface-enrol.ts", "src/native-push/project-mac-widget-role-status.ts", "src/native-push/project-widget-reauthorization.ts", "src/native-push/project-widget-role.ts"];
const macWidgetCDHashReferences=["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "deployment/host-wake/project_release_actions_evidence.py", "deployment/host-wake/test_project_release_catalog_writer.py", "scripts/test_rendezvous_deployment_plan.py", "src/native-push/project-release-catalog.ts", "test/apple-project-release-catalog.spec.ts", "test/native-installation-surface.spec.ts"];
const controllerPath='docs/rendezvous/widget-controller-policy-delta-v1.json';
const controllerPin='e043fef0e2ed1043304bf1f6a6022174882b6d51ef7398fec1d6383fa81addf4';
const controllerRefs=['scripts/test_rendezvous_deployment_plan.py','deployment/host-wake/approved-project-release-controllers.json'];
async function widgetControllerLayer(){
 const bytes=await readFile(join(repo,controllerPath));
 need(sha(bytes)===controllerPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.activation_allowed===false&&delta.base_source==='e883423b7619518ea7242c9ea53335b6bd422e1a'&&
  sameKeys(delta.changes,[])&&sameKeys(delta.reference_changes,controllerRefs));
 return delta;
}
async function macWidgetCDHashLayer(){
 const bytes=await readFile(join(repo,macWidgetCDHashPath));
 need(sha(bytes)===macWidgetCDHashPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='MAC_WIDGET_CDHASH_SOURCE_ONLY'&&
  delta.base_source==='9e8e18a303de8e80767fdc18aa6aaacf92053adf'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,macWidgetCDHashSources)&&sameKeys(delta.reference_changes,macWidgetCDHashReferences));
 return delta;
}
const momentCopyPath='docs/rendezvous/moment-notification-copy-source-delta-v1.json';
const momentCopyPin='8f754435c199e173ce27aebebc8dd996b9bfcf5cff4a08c7fc5051cf4fa1cb7f';
const momentCopyReferences=["qualification/watch-moment/source-manifest.json", "src/watch-moment/payload.ts", "src/watch-moment/wire.ts", "scripts/test_rendezvous_deployment_plan.py"];
const momentCopyAdditions=["src/watch-moment/title-catalogue.ts", "test/watch-moment.spec.ts"];
async function momentCopyLayer(){
 const bytes=await readFile(join(repo,momentCopyPath));
 need(sha(bytes)===momentCopyPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1 && delta.scope==='EXACT_MOMENT_NOTIFICATION_COPY_SOURCE_ONLY' &&
      delta.base_source==='6274944022c6a09eed32dd9eccd3eb8de0d647cc' && delta.activation_allowed===false &&
      sameKeys(delta.reference_changes,momentCopyReferences) && sameKeys(delta.reference_additions,momentCopyAdditions));
 return delta;
}
const djContributionPath='docs/rendezvous/dj-contribution-title-source-delta-v1.json';
const djContributionPin='70b8893c1eaa728fa450469a1e1db8e0a648aef22e69bd4ecc9e13185587884c';
const djContributionReferences=["qualification/watch-moment/source-manifest.json", "src/watch-moment/title-catalogue.ts", "test/watch-moment.spec.ts", "scripts/test_rendezvous_deployment_plan.py", "src/watch-moment/payload.ts"];
async function djContributionLayer(){
 const bytes=await readFile(join(repo,djContributionPath));
 need(sha(bytes)===djContributionPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','reference_changes']) &&
      delta.schema_version===1 && delta.scope==='EXACT_DJ_CONTRIBUTION_TITLE_SOURCE_ONLY' &&
      delta.base_source==='4e2756557ad90e4cfa2c23b0a67f572e8ce4edc9' && delta.activation_allowed===false &&
      sameKeys(delta.reference_changes,djContributionReferences));
 return delta.reference_changes;
}
const applePushRetryPath='docs/rendezvous/apple-push-retry-source-delta-v1.json';
const applePushRetryPin='b0816e3e2c2d65b631ec4447080952efcbdcd64d09bc44a90e54f3b8ae406a33';
const applePushRetryInputs={
 changes:['src/apns.ts','src/handlers/push.ts','src/live-activity/ordinary-update.ts',
  'src/ordinary-alerts/ask-dj-outbound.ts','src/watch-moment/outbound-proof.ts'],
 reference_changes:['qualification/watch-moment/source-manifest.json','scripts/test_rendezvous_deployment_plan.py',
  'src/watch-moment/service.ts','src/watch-moment/store.ts','test/moment-outbound-proof.spec.ts',
  'test/ordinary-activitykit-target.spec.ts','test/ordinary-activitykit-update-runtime.spec.ts'],
 reference_additions:['migrations/0048_ordinary_ask_dj_transient_retries.sql','test/index.spec.ts'],
};
const macAlertMeasurementPath='docs/rendezvous/mac-alert-measurement-source-delta-v1.json';
const macAlertMeasurementPin='33d380f3e5c7c9d863f5d52ed3597dc1792ebdbedd56f22b94ea7f99e304fd35';
const macAlertMeasurementMap='cb3ff4e9a304278896e3ab932779af924989bb4ecd55a609168065c52de645fe';
const macAlertMeasurementInputs={
 changes:['src/native-push/paired-transport.ts'],
 reference_changes:['scripts/test_rendezvous_deployment_plan.py','src/native-push/project-release-catalog.ts',
  'test/apple-project-release-catalog.spec.ts','test/moment-outbound-proof.spec.ts'],
};
async function macAlertMeasurementLayer(){
 const bytes=await readFile(join(repo,macAlertMeasurementPath));
 need(sha(bytes)===macAlertMeasurementPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256',...Object.keys(macAlertMeasurementInputs)]) &&
  delta.schema_version===1 && delta.scope==='EXACT_MAC_ALERT_MEASUREMENT_SOURCE_ONLY' &&
  delta.base_source==='b5bfc1090ee8fc2313dc205f20cc6f1a5ae3a58b' && delta.activation_allowed===false &&
  delta.effective_source_map_sha256===macAlertMeasurementMap);
 for(const [role,names] of Object.entries(macAlertMeasurementInputs))need(sameKeys(delta[role],names));
 return delta;
}
const applePushContinuityPath='docs/rendezvous/apple-push-continuity-source-delta-v1.json';
const applePushContinuityPin='c576b5fbf0d505a4ccc6a1f9e3f2ee6bcdbb4538a83c6081638af40dc1ef85a7';
const applePushContinuityMap='1fd1e66edba001e311a6649fa7586b0a7fd338f107d5762dce22cbfc34e20ef6';
const applePushContinuityInputs={
 changes:['src/host-wake-receiving/ordinary-issuer.ts','src/host-wake-receiving/ordinary-native-role.ts',
  'src/host-wake-receiving/ordinary-origin.ts','src/host-wake-receiving/ordinary-paired-witness.ts',
  'src/host-wake-receiving/ordinary-runtime.ts',
  'src/host-wake-receiving/ordinary-target.ts','src/host-wake-receiving/ordinary-wake.ts',
  'src/live-activity/ordinary-dispatch-support.ts','src/live-activity/ordinary-end.ts','src/live-activity/ordinary-update.ts'],
 source_additions:['src/host-wake-receiving/ordinary-cover-distribution.ts','src/watch-lifecycle/owned-moment-channel.ts'],
 reference_changes:['qualification/watch-moment/restore/native-channel.case.ts','scripts/test_rendezvous_deployment_plan.py',
  'test/ordinary-activitykit-target.spec.ts','test/ordinary-activitykit-update-runtime.spec.ts'],
 reference_additions:['qualification/cross-runtime/run-current.sh','qualification/cross-runtime/run-watch-positive.sh',
  'test/ordinary-host-wake-witness.spec.ts',
  'migrations/0049_ordinary_host_wake_apple_status.sql'],
};
async function applePushContinuityLayer(){
 const bytes=await readFile(join(repo,applePushContinuityPath));
 need(sha(bytes)===applePushContinuityPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256',...Object.keys(applePushContinuityInputs)]) &&
  delta.schema_version===1 && delta.scope==='EXACT_APPLE_PUSH_CONTINUITY_SOURCE_ONLY' &&
  delta.base_source==='3ab684adff082f83ff47cc3bbfb2f8a6f4fe3f0b' && delta.activation_allowed===false &&
  delta.baseline_source_map_sha256===macAlertMeasurementMap && delta.effective_source_map_sha256===applePushContinuityMap);
 for(const [role,names] of Object.entries(applePushContinuityInputs))need(sameKeys(delta[role],names));
 return delta;
}
const macFullSecurityAclPath='docs/rendezvous/mac-full-security-acl-source-delta-v1.json';
const macFullSecurityAclPin='160f239c38f9b1a7fffecc8646e303ae2eb3293e380ceb1fa36bb581a951156a';
const macFullSecurityAclMap='50c87beb16d72368739ff7592da6ffc560c666cf99d82664d9ccb24669c0ca64';
const macFullSecurityAclSource='coordinator/host-app-wake-receiving/native-apple-evidence.mjs';
const macFullSecurityAclReferences=['coordinator/host-app-wake-receiving/runtime/source-inputs.json','scripts/test_rendezvous_deployment_plan.py'];

async function macFullSecurityAclLayer(){
 const bytes=await readFile(join(repo,macFullSecurityAclPath));
 need(sha(bytes)===macFullSecurityAclPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256','changes','reference_changes']) && delta.schema_version===1 &&
  delta.scope==='MAC_FULL_SECURITY_ACL_SOURCE_ONLY' && delta.base_source==='0e4e995855afdb25ba23e28dd2e5c73eb71050f5' &&
  delta.activation_allowed===false && delta.baseline_source_map_sha256===applePushContinuityMap &&
  delta.effective_source_map_sha256===macFullSecurityAclMap &&
  sameKeys(delta.changes,[macFullSecurityAclSource]) && sameKeys(delta.reference_changes,macFullSecurityAclReferences));
 return delta;
}

const activityKitArtworkClockPath='docs/rendezvous/activitykit-artwork-clock-source-delta-v1.json';
const activityKitArtworkClockPin='332816e738dadaa08d3241468e1d94eefb254d411dc8b9999b1693f05ff5cf1a';
const activityKitArtworkClockMap='33d9ad05b584b9a9cdf4f8be851ed8c5cc55dfe5a561567483d861b88d581814';
const activityKitArtworkClockSource='src/live-activity/ordinary-update.ts';
const activityKitArtworkClockReferences=["scripts/test_rendezvous_deployment_plan.py", "test/ordinary-activitykit-target.spec.ts", "test/ordinary-activitykit-update-runtime.spec.ts"];

async function activityKitArtworkClockLayer(){
 const bytes=await readFile(join(repo,activityKitArtworkClockPath));
 need(sha(bytes)===activityKitArtworkClockPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256','changes','reference_changes']) && delta.schema_version===1 &&
  delta.scope==='ACTIVITYKIT_ARTWORK_CLOCK_SOURCE_ONLY' && delta.base_source==='0457460130b90af90935ff8b509c1f2cd3f01c1b' &&
  delta.activation_allowed===false && delta.baseline_source_map_sha256===macFullSecurityAclMap &&
  delta.effective_source_map_sha256===activityKitArtworkClockMap &&
  sameKeys(delta.changes,[activityKitArtworkClockSource]) && sameKeys(delta.reference_changes,activityKitArtworkClockReferences));
 return delta;
}

const catalogReaderActionPath='docs/rendezvous/catalog-reader-action-source-delta-v1.json';
const catalogReaderActionPin='f4321fbd6e4e8001fdfa50e2aa8e5db13402cfdcefe798194e0f46c16bfb0473';
const catalogReaderActionReferences=[".github/workflows/ingest-project-release.yml", "scripts/test_rendezvous_deployment_plan.py"];
const catalogReaderActionWorkflows=[".github/workflows/ingest-ordinary-host-wake-distributions.yml", ".github/workflows/project-release-catalog-canary.yml"];

async function catalogReaderActionLayer(){
 const bytes=await readFile(join(repo,catalogReaderActionPath));
 need(sha(bytes)===catalogReaderActionPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','reference_changes','other_changes']) &&
  delta.schema_version===1 && delta.scope==='CATALOG_READER_ACTION_SOURCE_ONLY' &&
  delta.base_source==='f9e099430dc4b62c08992cb4dc8cd37fafd9f918' && delta.activation_allowed===false &&
  sameKeys(delta.reference_changes,catalogReaderActionReferences) &&
  sameKeys(delta.other_changes,catalogReaderActionWorkflows));
 return delta;
}

const wrangler41770ToolchainPath='docs/rendezvous/wrangler-41770-toolchain-source-delta-v1.json';
const wrangler41770ToolchainPin='e5b491c6e3de22abff686b1cfcefbb661bbfe0dbeb0d48c869b94e8f61e9203e';
const wrangler41770ToolchainProvenance='qualification/rendezvous/compatible-runtime-dependency-provenance-v15.json';
const wrangler41770ToolchainSources=["package.json", "package-lock.json", "scripts/qualify_rendezvous_product_build.mjs"];
const wrangler41770ToolchainReferences=["coordinator/host-app-wake-receiving/runtime/source-inputs.json", "coordinator/host-app-wake/source-manifest.json", "coordinator/installation-principal/source-manifest.json", "coordinator/installation-registry/source-manifest.json", "coordinator/principal-possession/source-manifest.json", "coordinator/rich-delivery/source-manifest.json", "coordinator/rich-session/source-manifest.json", "coordinator/worker-do/source-manifest.json", "qualification/watch-moment/source-manifest.json", "scripts/test_rendezvous_deployment_plan.py"];

async function wrangler41770ToolchainLayer(){
 const bytes=await readFile(join(repo,wrangler41770ToolchainPath));
 need(sha(bytes)===wrangler41770ToolchainPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed',
  'baseline_source_map_sha256','effective_source_map_sha256','changes','reference_changes','reference_additions']) &&
  delta.schema_version===1 && delta.scope==='EXACT_WRANGLER_41770_TOOLCHAIN_REFRESH_NOT_ACTIVATION' &&
  delta.base_source==='27a2fcba33f018d79b56a74565598cb5b3cb6e9e' && delta.activation_allowed===false &&
  sameKeys(delta.changes,wrangler41770ToolchainSources) &&
  sameKeys(delta.reference_changes,wrangler41770ToolchainReferences) &&
  sameKeys(delta.reference_additions,[wrangler41770ToolchainProvenance]));
 return delta;
}

async function readBeforeWrangler41770Toolchain(name){
 const bytes=await readFile(join(repo,name));
 if(!wrangler41770ToolchainSources.includes(name)&&!wrangler41770ToolchainReferences.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,await wrangler41770ToolchainLayer());
}

async function readBeforeCatalogReaderAction(name){
 const bytes=await readBeforeWrangler41770Toolchain(name);
 if(!catalogReaderActionReferences.includes(name)&&!catalogReaderActionWorkflows.includes(name))return bytes;
 const delta=await catalogReaderActionLayer();
 const change=delta.reference_changes[name]??delta.other_changes[name];
 return wrangler4164Previous(name,bytes,{changes:{[name]:change},reference_changes:{}});
}

async function readBeforeActivityKitArtworkClock(name,delta){
 const bytes=await readBeforeCatalogReaderAction(name);
 if(name!==activityKitArtworkClockSource&&!activityKitArtworkClockReferences.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await activityKitArtworkClockLayer());
}

async function readBeforeMacFullSecurityAcl(name,delta){
 const bytes=await readBeforeActivityKitArtworkClock(name);
 if(name!==macFullSecurityAclSource&&!macFullSecurityAclReferences.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await macFullSecurityAclLayer());
}

async function readBeforeApplePushContinuity(name,delta){
 const bytes=await readBeforeMacFullSecurityAcl(name);
 if(!applePushContinuityInputs.changes.includes(name)&&!applePushContinuityInputs.reference_changes.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await applePushContinuityLayer());
}
async function readBeforeMacAlertMeasurement(name,delta){
 const bytes=await readBeforeApplePushContinuity(name);
 if(!macAlertMeasurementInputs.changes.includes(name)&&!macAlertMeasurementInputs.reference_changes.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await macAlertMeasurementLayer());
}
async function applePushRetryLayer(){
 const bytes=await readFile(join(repo,applePushRetryPath));
 need(sha(bytes)===applePushRetryPin);
 const delta=JSON.parse(bytes);
 need(sameKeys(delta,['schema_version','scope','base_source','activation_allowed','baseline_source_map_sha256',
  'effective_source_map_sha256',...Object.keys(applePushRetryInputs)]) &&
  delta.schema_version===1 && delta.scope==='EXACT_APPLE_PUSH_RETRY_SOURCE_ONLY' &&
  delta.base_source==='73ebb45a929b0de07d30a2e70f919253fdbbaf58' && delta.activation_allowed===false);
 for(const [role,names] of Object.entries(applePushRetryInputs))need(sameKeys(delta[role],names));
 return delta;
}
async function readBeforeApplePushRetry(name,delta){
 const bytes=await readBeforeMacAlertMeasurement(name);
 if(!applePushRetryInputs.changes.includes(name)&&!applePushRetryInputs.reference_changes.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await applePushRetryLayer());
}
async function readBeforeDJContribution(name,changes){
 const bytes=await readBeforeApplePushRetry(name);
 if(!djContributionReferences.includes(name))return bytes;
 const change=(changes??await djContributionLayer())[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(bytes)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before &&
      change.before!==change.after);
 return previous;
}
async function readBeforeMomentCopy(name,delta){
 const bytes=await readBeforeDJContribution(name);
 if(!momentCopyReferences.includes(name))return bytes;
 const change=(delta??await momentCopyLayer()).reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(bytes)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before &&
      change.before!==change.after);
 return previous;
}
async function readBeforeMacWidgetCDHash(name,delta){
 let bytes=await readBeforeMomentCopy(name);
 if(controllerRefs.includes(name))bytes=wrangler4164Previous(name,bytes,await widgetControllerLayer());
 if(!macWidgetCDHashSources.includes(name)&&!macWidgetCDHashReferences.includes(name))return bytes;
 return wrangler4164Previous(name,bytes,delta??await macWidgetCDHashLayer());
}

const appleStatusRetryPath='docs/rendezvous/apple-status-retry-source-delta-v1.json';
const appleStatusRetryPin='55401f29f46a0a9a718c27d3f75aba8e9547671b67b589c79983423cb6378476';
const appleStatusRetrySources=["coordinator/host-app-wake-receiving/native-apple-evidence.mjs","src/live-activity/ordinary-update.ts"];
const appleStatusRetryReference='scripts/test_rendezvous_deployment_plan.py';
async function appleStatusRetryLayer(){
 const bytes=await readFile(join(repo,appleStatusRetryPath));
 need(sha(bytes)===appleStatusRetryPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='APPLE_STATUS_RETRY_SOURCE_ONLY'&&
  delta.base_source==='e8e1dbf1403c6822de39d2c9108757d3ae8e0377'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,appleStatusRetrySources)&&
  sameKeys(delta.reference_changes,[appleStatusRetryReference,'test/ordinary-activitykit-update-runtime.spec.ts','coordinator/host-app-wake-receiving/runtime/source-inputs.json']));
 return delta;
}
async function readBeforeAppleStatusRetry(name,delta){
 const bytes=await readBeforeMacWidgetCDHash(name);
 if(!appleStatusRetrySources.includes(name)&&name!==appleStatusRetryReference&&name!=='test/ordinary-activitykit-update-runtime.spec.ts'&&name!=='coordinator/host-app-wake-receiving/runtime/source-inputs.json')return bytes;
 return wrangler4164Previous(name,bytes,delta??await appleStatusRetryLayer());
}

const widgetFirstKeySuccessorPath='docs/rendezvous/widget-first-key-successor-source-delta-v1.json';
const widgetFirstKeySuccessorPin='51af672b1ce88f19917ca98f6f8996a2bfb84935a00c1c57ab7343566f38c58b';
const widgetFirstKeySuccessorSources=["src/native-push/first-key-service.ts"];
const widgetFirstKeySuccessorReference='scripts/test_rendezvous_deployment_plan.py';
async function widgetFirstKeySuccessorLayer(){
 const bytes=await readFile(join(repo,widgetFirstKeySuccessorPath));
 need(sha(bytes)===widgetFirstKeySuccessorPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='WIDGET_FIRST_KEY_SUCCESSOR_SOURCE_ONLY'&&
  delta.base_source==='62e68e095cce47ea5771725c78efbbe5e942675c'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,widgetFirstKeySuccessorSources)&&
  sameKeys(delta.reference_changes,[widgetFirstKeySuccessorReference]));
 return delta;
}
async function readBeforeWidgetFirstKeySuccessor(name,delta){
 const bytes=await readBeforeAppleStatusRetry(name);
 if(!widgetFirstKeySuccessorSources.includes(name)&&name!==widgetFirstKeySuccessorReference)return bytes;
 return wrangler4164Previous(name,bytes,delta??await widgetFirstKeySuccessorLayer());
}

const expiredAppleEvidenceRecoveryPath='docs/rendezvous/expired-apple-evidence-recovery-source-delta-v1.json';
const expiredAppleEvidenceRecoveryPin='90c8a551dc46fad7e8c7f608107dfd328c4a214002fd7fa1e81b6a78877cea21';
const expiredAppleEvidenceRecoverySources=["src/native-push/paired-transport.ts"];
const expiredAppleEvidenceRecoveryReference='scripts/test_rendezvous_deployment_plan.py';
async function expiredAppleEvidenceRecoveryLayer(){
 const bytes=await readFile(join(repo,expiredAppleEvidenceRecoveryPath));
 need(sha(bytes)===expiredAppleEvidenceRecoveryPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='EXPIRED_APPLE_EVIDENCE_RECOVERY_SOURCE_ONLY'&&
  delta.base_source==='d7b12add879f00217244441091e828bd9925689d'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,expiredAppleEvidenceRecoverySources)&&
  sameKeys(delta.reference_changes,[expiredAppleEvidenceRecoveryReference]));
 return delta;
}
async function readBeforeExpiredAppleEvidenceRecovery(name,delta){
 const bytes=await readBeforeWidgetFirstKeySuccessor(name);
 if(!expiredAppleEvidenceRecoverySources.includes(name)&&name!==expiredAppleEvidenceRecoveryReference)return bytes;
 return wrangler4164Previous(name,bytes,delta??await expiredAppleEvidenceRecoveryLayer());
}

const watchWidgetReceiptPath='docs/rendezvous/watch-widget-receipt-restoration-source-delta-v1.json';
const watchWidgetReceiptPin='b7e6fe9c4f2ac6f872631b04dffb11b29080c511bbcb7aac2b9ee8c7d1c90c7d';
const watchWidgetReceiptSources=["src/native-push/first-key-service.ts", "src/native-push/paired-transport.ts"];
const watchWidgetReceiptReference='scripts/test_rendezvous_deployment_plan.py';
async function watchWidgetReceiptLayer(){
 const bytes=await readFile(join(repo,watchWidgetReceiptPath));
 need(sha(bytes)===watchWidgetReceiptPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='WATCH_WIDGET_RECEIPT_RESTORATION_SOURCE_ONLY'&&
  delta.base_source==='0f47bd64fafec37404f4cfd977e00b4554777ec8'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,watchWidgetReceiptSources)&&
  sameKeys(delta.reference_changes,[watchWidgetReceiptReference]));
 return delta;
}
async function readBeforeWatchWidgetReceipt(name,delta){
 const bytes=await readBeforeExpiredAppleEvidenceRecovery(name);
 if(!watchWidgetReceiptSources.includes(name)&&name!==watchWidgetReceiptReference)return bytes;
 return wrangler4164Previous(name,bytes,delta??await watchWidgetReceiptLayer());
}

const relayRenewalFailurePhasesPath='docs/rendezvous/relay-renewal-failure-phases-source-delta-v1.json';
const relayRenewalFailurePhasesPin='ffb27c0584b7ec02dfb5ac344acf822b36613e93acafcfa48897394ab11331f3';
const relayRenewalFailurePhasesSource='src/native-push/paired-transport.ts';
const relayRenewalFailurePhasesReference='scripts/test_rendezvous_deployment_plan.py';
async function relayRenewalFailurePhasesLayer(){
 const bytes=await readFile(join(repo,relayRenewalFailurePhasesPath));
 need(sha(bytes)===relayRenewalFailurePhasesPin);
 const delta=JSON.parse(bytes);
 need(delta.schema_version===1&&delta.scope==='RELAY_RENEWAL_FAILURE_PHASES_SOURCE_ONLY'&&
  delta.base_source==='efb69051d58e8b0e3cffca5ed982e9eb74c54642'&&delta.activation_allowed===false&&
  sameKeys(delta.changes,[relayRenewalFailurePhasesSource])&&
  sameKeys(delta.reference_changes,[relayRenewalFailurePhasesReference]));
 return delta;
}
async function readBeforeRelayRenewalFailurePhases(name,delta){
 const bytes=await readBeforeWatchWidgetReceipt(name);
 if(name!==relayRenewalFailurePhasesSource&&name!==relayRenewalFailurePhasesReference)return bytes;
 return wrangler4164Previous(name,bytes,delta??await relayRenewalFailurePhasesLayer());
}
async function readBeforeWrangler41731Toolchain(name,delta){
 return wrangler4164Previous(name,await readBeforeRelayRenewalFailurePhases(name),delta??await wrangler41731ToolchainLayer());
}
async function readBeforeViteToolchain(name,delta){
 return wrangler4164Previous(name,await readBeforeWranglerToolchain(name),delta??await viteToolchainLayer());
}
async function readBeforeRelayRegistrationReason(name){
 const raw=await readBeforeViteToolchain(name);
 if(!relayRegistrationReasonSources.includes(name)&&name!==relayRegistrationReasonReference)return raw;
 const delta=await relayRegistrationReasonLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeNativePushDiagnostics(name){
 const raw=await readBeforeRelayRegistrationReason(name);
 if(!nativePushDiagnosticsSources.includes(name)&&name!=='scripts/test_rendezvous_deployment_plan.py')return raw;
 const delta=await nativePushDiagnosticsLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeMobileProjectRelease(name){
 const raw=await readBeforeNativePushDiagnostics(name);
 if(!mobileProjectReleaseSources.includes(name)&&!mobileProjectReleaseRefs.includes(name))return raw;
 const delta=await mobileProjectReleaseLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
const internalWatchPath='docs/rendezvous/internal-watch-source-delta-v1.json',internalWatchPin='858b33e6549e0c73f697b2f579b40fc1c4d95e7ba555a3aa5fbe35679f44d83a';
const internalWatchChanged=[
 'src/watch-lifecycle/project-watch-release.ts',
 'src/watch-lifecycle/shared-watch-reviewed-assembly.ts',
 'src/native-push/project-release-catalog.ts',
 'deployment/host-wake/project_release_actions_evidence.py',
 'deployment/host-wake/test_project_release_actions_evidence.py',
 'test/apple-project-release-catalog.spec.ts',
 'test/project-watch-release.spec.ts',
 'scripts/test_rendezvous_deployment_plan.py',
];
async function internalWatchLayer(){
 const bytes=await readFile(join(repo,internalWatchPath));
 need(sha(bytes)===internalWatchPin);
 const delta=JSON.parse(bytes);
 need(delta.activation_allowed===false && delta.base_source==='e447fe1a887bb7d8eda1df6cac41907da7be0128' &&
      sameKeys(delta.changes,internalWatchChanged.slice(0,2)) &&
      sameKeys(delta.reference_changes,internalWatchChanged.slice(2)) &&
      sameKeys(delta.reference_additions,['deployment/host-wake/test_project_release_catalog_canary.py']));
 return delta;
}
async function readBeforeInternalWatch(name){
 const raw=await readBeforeMobileProjectRelease(name);
 if(!internalWatchChanged.includes(name))return raw;
 const delta=await internalWatchLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
const mobileWidgetPath='docs/rendezvous/mobile-widget-source-delta-v1.json',mobileWidgetPin='4d047f1b66c2644e507035780f3c515950e19b56f04ce14dbf578187991e0db9';
const mobileWidgetChanged=[
 'src/native-push/installation-surface-enrol.ts',
 'src/native-push/project-mac-widget-role-status.ts',
 'src/native-push/project-widget-reauthorization.ts',
 'src/native-push/project-widget-role.ts',
 'deployment/host-wake/project_release_actions_evidence.py',
 'deployment/host-wake/test_project_release_actions_evidence.py',
 'src/native-push/project-release-catalog.ts',
 'test/apple-project-release-catalog.spec.ts',
 'test/native-installation-surface.spec.ts',
 'test/surface-provider.spec.ts',
 'scripts/test_rendezvous_deployment_plan.py',
];
async function mobileWidgetLayer(){
 const bytes=await readFile(join(repo,mobileWidgetPath));
 need(sha(bytes)===mobileWidgetPin);
 const delta=JSON.parse(bytes);
 need(delta.activation_allowed===false && delta.base_source==='acd9cf9161cae786d48d8084772edb8c799aee54' &&
      sameKeys(delta.changes,mobileWidgetChanged.slice(0,4)) &&
      sameKeys(delta.reference_changes,mobileWidgetChanged.slice(4)) &&
      sameKeys(delta.reference_additions,['migrations/0046_native_project_mobile_widget_internal.sql']));
 return delta;
}
async function readBeforeMobileWidget(name){
 const raw=await readBeforeInternalWatch(name);
 if(!mobileWidgetChanged.includes(name))return raw;
 const delta=await mobileWidgetLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeAskRecipient(name){
 const raw=await readBeforeMobileWidget(name);
 if(!askRecipientChanged.includes(name))return raw;
 const delta=await askRecipientLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeBrokerCustody(name){
 const raw=await readBeforeAskRecipient(name);
 if(!brokerCustodyChanged.includes(name))return raw;
 const delta=await brokerCustodyLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeDeviceTestPush(name){
 const raw=await readBeforeBrokerCustody(name);
 if(!deviceTestPushSources.includes(name)&&name!==deviceTestPushReference)return raw;
 const delta=await deviceTestPushLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeCompositionMinuteFixture(name){
 const raw=await readBeforeDeviceTestPush(name);
 if(![compositionMinuteFixtureSource,compositionMinuteFixtureReference].includes(name))return raw;
 const delta=await compositionMinuteFixtureLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeApiReleaseVersionInput(name){
 const raw=await readBeforeCompositionMinuteFixture(name);
 if(!apiReleaseVersionReferences.includes(name))return raw;
 const proof=await readFile(join(repo,apiReleaseVersionInputPath));
 need(sha(proof)===apiReleaseVersionInputPin);
 const delta=JSON.parse(proof);
 need(sameKeys(delta,['schema_version','scope','base_source','reference_changes','activation_allowed'])&&
  delta.schema_version===1&&delta.scope==='EXACT_API_RELEASE_VERSION_INPUT_NOT_ACTIVATION'&&
  delta.base_source==='daec40066130628647b9a15501bb7f231371be1e'&&delta.activation_allowed===false&&sameKeys(delta.reference_changes,apiReleaseVersionReferences));
 const change=delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeWatchReceiptReader(name,delta){
 const raw=await readBeforeApiReleaseVersionInput(name);
 if(!watchReceiptReaderInputs.changes.includes(name)&&!watchReceiptReaderInputs.reference_changes.includes(name))return raw;
 delta??=await watchReceiptReaderLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64'])&&sha(raw)===change.after&&change.before!==change.after&&
  typeof change.previous_bytes_b64==='string'&&change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64&&sha(previous)===change.before);
 return previous;
}
async function readBeforeIntakeHistoryRetention(name,delta){
 const raw=await readBeforeWatchActorAck(name);
 if(!intakeHistoryRetentionReferences.includes(name))return raw;
 delta??=await intakeHistoryRetentionLayer();
 const change=delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after && change.after!==change.before &&
      typeof change.previous_bytes_b64==='string' && change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before);
 return previous;
}
async function readBeforeAppleProjectIntake(name,delta){
 need(!name.includes('..')&&!name.startsWith('/'));
 const raw=await readBeforeIntakeHistoryRetention(name);
 if(!appleProjectIntakeInputs.changes.includes(name)&&!appleProjectIntakeInputs.reference_changes.includes(name))return raw;
 delta??=await appleProjectIntakeLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after && change.after!==change.before &&
      typeof change.previous_bytes_b64==='string' && change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before);
 return previous;
}
async function readBeforeIntegratedFivePush(name,delta){
 need(!name.includes('..')&&!name.startsWith('/'));
 const raw=await readBeforeAppleProjectIntake(name);delta??=await integratedFivePushLayer();
 for(const role of integratedFivePushRoles.slice(0,3)){
  if(!Object.hasOwn(delta[role],name))continue;
  const change=delta[role][name];
  need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
       change.before!==change.after && typeof change.previous_bytes_b64==='string' &&
       change.previous_bytes_b64.length<=2*1024*1024);
  const before=Buffer.from(change.previous_bytes_b64,'base64');
  need(before.toString('base64')===change.previous_bytes_b64 && sha(before)===change.before);
  return before;
 }
 return raw;
}
async function readBeforeOrdinaryMacExceptionRetirement(name){
 const raw=await readBeforeIntegratedFivePush(name);
 const role=Object.keys(macMiniProfileInputs).find(key=>macMiniProfileInputs[key].includes(name));
 if(!role)return raw;
 const change=(await macExceptionRetirementLayer())[role][name];
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      typeof change.previous_bytes_b64==='string' && change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}
async function readBeforeOrdinaryMacMiniProfile(name){
 const raw=await readBeforeOrdinaryMacExceptionRetirement(name);
 const role=Object.keys(macMiniProfileInputs).find(key=>macMiniProfileInputs[key].includes(name));
 if(!role)return raw;
 const change=(await macMiniProfileLayer())[role][name];
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      typeof change.previous_bytes_b64==='string' && change.previous_bytes_b64.length<=2*1024*1024);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before &&
      change.before!==change.after);
 return previous;
}
async function readBeforeWatchMomentOwnerReference(name){
 const raw=await readBeforeOrdinaryMacMiniProfile(name);
 const role=watchMomentOwnerReferences.includes(name)?'reference_changes':
      watchMomentOwnerHistory.includes(name)?'historical_changes':null;
 if(!role)return raw;
 const change=(await watchMomentOwnerReferenceLayer())[role][name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before &&
      change.before!==change.after);
 return previous;
}
async function readBeforeSharedAlertProvider(name){
 const raw=await readBeforeWatchMomentOwnerReference(name);
 const role=['changes','reference_changes'].find(key=>sharedAlertProviderInputs[key].includes(name));
 if(!role)return raw;
 const change=(await sharedAlertProviderLayer())[role][name];
 return wrangler4164Previous(name,raw,{changes:{[name]:change},reference_changes:{}});
}

async function readBeforeWorkflowPinRefresh(name){
 const raw=await readBeforeSharedAlertProvider(name);
 const role=Object.keys(workflowActionDependencyInputs).find(key=>workflowActionDependencyInputs[key].includes(name));
 if(!role)return raw;
 const change=(await workflowActionDependencyLayer())[role][name];
 return wrangler4164Previous(name,raw,{changes:{[name]:change},reference_changes:{}});
}

const runtimeDependencyLowerChainPath='docs/rendezvous/cbor-wrangler-dependency-source-delta-v1.json';
const runtimeDependencyLowerChainPin='731138c75ffeb4a7e988ad94ed610d929e30eb4b3556bffdbf6b5e89787e7dd0';
const runtimeDependencyLowerChainInputs={
 "changes": [
  "package-lock.json",
  "package.json",
  "rendezvous-build-inputs.json",
  "scripts/qualify_rendezvous_product_build.mjs"
 ],
 "reference_changes": [
  "THIRD_PARTY_NOTICES.md",
  "coordinator/host-app-wake-receiving/runtime/source-inputs.json",
  "coordinator/host-app-wake/source-manifest.json",
  "coordinator/installation-principal/source-manifest.json",
  "coordinator/installation-registry/source-manifest.json",
  "coordinator/principal-possession/source-manifest.json",
  "coordinator/rich-delivery/source-manifest.json",
  "coordinator/rich-session/source-manifest.json",
  "coordinator/worker-do/source-manifest.json",
  "qualification/watch-moment/source-manifest.json"
 ],
 "other_changes": []
};

async function runtimeDependencyLowerChainLayer(){
 const raw=await readFile(join(repo,runtimeDependencyLowerChainPath));
 need(sha(raw)===runtimeDependencyLowerChainPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized','provenance_sha256',...Object.keys(runtimeDependencyLowerChainInputs)]) &&
      delta.schema_version===1 && delta.scope==='EXACT_RUNTIME_DEPENDENCIES_NOT_ACTIVATION' &&
      delta.base_source==='4e48fda9dc80f6eab20930a6d1b75c9feaf676f9' && delta.production_effect_authorized===false);
 for(const [role,paths] of Object.entries(runtimeDependencyLowerChainInputs))need(sameKeys(delta[role],paths));
 return delta;
}

async function readBeforeWorkflowActionDependency(name){
 const raw=await readBeforePairedTransportRenewal(name);
 const role=Object.keys(runtimeDependencyLowerChainInputs).find(key=>runtimeDependencyLowerChainInputs[key].includes(name));
 if(!role)return raw;
 const change=(await runtimeDependencyLowerChainLayer())[role][name];
 return wrangler4164Previous(name,raw,{changes:{[name]:change},reference_changes:{}});
}

const pairedTransportExpiryPath='docs/rendezvous/paired-transport-expiry-source-delta-v1.json';
const pairedTransportExpirySource='src/native-push/paired-transport.ts';
const pairedTransportExpiryPin='82ae2a978728c717a297cc8f082ec2612f61eda9365a1c16f289884df39f763b';
const pairedTransportRenewalPath='docs/rendezvous/paired-transport-renewal-source-delta-v1.json';
const pairedTransportRenewalPin='fb9585a41eb4f6bcde9ec86971949e751e72691d35e2916614be686eea1703ff';
const pairedTransportRenewalChanges=[
 'coordinator/host-app-wake-receiving/native-apple-evidence.mjs','src/native-push/first-key-apple.ts','src/native-push/installation-first-key.ts',pairedTransportExpirySource,
];
const pairedTransportRenewalAdditions=[
 'coordinator/host-app-wake-receiving/native-apple-evidence.d.mts','migrations/0036_paired_transport_apple_status.sql',
];
const pairedTransportRenewalReferences=['coordinator/host-app-wake-receiving/runtime/source-inputs.json'];

async function pairedTransportRenewalLayer(){
 const raw=await readFile(join(repo,pairedTransportRenewalPath));
 need(sha(raw)===pairedTransportRenewalPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized','changes','source_additions','reference_changes']) &&
      delta.schema_version===1 && delta.scope==='EXACT_PAIRED_TRANSPORT_RENEWAL_SOURCE_ONLY' &&
      delta.base_source==='c5664b8e5296672bf56edae2f93a8d70456a667b' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,pairedTransportRenewalChanges) && sameKeys(delta.source_additions,pairedTransportRenewalAdditions) &&
      sameKeys(delta.reference_changes,pairedTransportRenewalReferences));
 return delta;
}

async function readBeforePairedTransportRenewal(name){
 const raw=await readBeforeWorkflowPinRefresh(name);
 if(!pairedTransportRenewalChanges.includes(name)&&!pairedTransportRenewalReferences.includes(name))return raw;
 const delta=await pairedTransportRenewalLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function pairedTransportExpiryLayer(){
 const raw=await readFile(join(repo,pairedTransportExpiryPath));
 need(sha(raw)===pairedTransportExpiryPin);
 const delta=JSON.parse(raw);
 need(sameKeys(delta,['schema_version','scope','base_source','baseline_source_map_sha256',
      'effective_source_map_sha256','production_effect_authorized','changes']) &&
      delta.schema_version===1 && delta.scope==='EXACT_PAIRED_TRANSPORT_EXPIRY_SOURCE_ONLY' &&
      delta.base_source==='281e54f042c271900f8ce79f204c8225067fa6c2' && delta.production_effect_authorized===false &&
      sameKeys(delta.changes,[pairedTransportExpirySource]));
 return delta;
}

async function readBeforePairedTransportExpiry(name){
 const raw=await readBeforeWorkflowActionDependency(name);
 if(name!==pairedTransportExpirySource)return raw;
 const change=(await pairedTransportExpiryLayer()).changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function readBeforeApplePushWorkerRedirect(name){
 const raw=await readBeforePairedTransportExpiry(name);
 if(!applePushWorkerRedirectInputs.changes.includes(name) &&
    !applePushWorkerRedirectInputs.reference_changes.includes(name))return raw;
 const delta=await applePushWorkerRedirectLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function readBeforeOrdinaryApplePushProduction(name){
 const raw=await readBeforeApplePushWorkerRedirect(name);
 if(!ordinaryApplePushProductionInputs.changes.includes(name) &&
    !ordinaryApplePushProductionInputs.reference_changes.includes(name))return raw;
 const delta=await ordinaryApplePushProductionLayer();
 const change=delta.changes[name]??delta.reference_changes[name];
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
      previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function readBeforeOrdinaryPairedEnrollment(name){
 const raw=await readBeforeOrdinaryApplePushProduction(name);
 if(!ordinaryPairedEnrollmentSources.includes(name) && !ordinaryPairedEnrollmentReferences.includes(name))return raw;
 return wrangler4164Previous(name,raw,await ordinaryPairedEnrollmentLayer());
}

async function readBeforeNeutralPairedRuntime(name,raw){
 raw=await readBeforeOrdinaryActivityKitRuntime(name,raw);
 if(name!==neutralPairedRuntimeSource) return raw;
 return wrangler4164Previous(name,raw,await neutralPairedRuntimeLayer());
}

async function readBeforeDispatchConsent(name,raw){
 raw=await readBeforeNeutralPairedRuntime(name,raw);
 if(!dispatchConsentSources.includes(name)&&!dispatchConsentReferences.includes(name)) return raw;
 return wrangler4164Previous(name,raw,await dispatchConsentLayer());
}

async function readBeforeAskDJCredentialFence(name,raw){
 raw=await readBeforeDispatchConsent(name,raw);
 if(!askDJCredentialFenceSources.includes(name)) return raw;
 return wrangler4164Previous(name,raw,await askDJCredentialFenceLayer());
}

async function readBeforeLiveActivityRelay(name,raw){
 raw=await readBeforeAskDJCredentialFence(name,raw);
 if(name!==liveActivityRelaySource) return raw;
 return wrangler4164Previous(name,raw,await liveActivityRelayLayer());
}

async function readBeforeWidgetTestFlight(name,raw){
 raw=await readBeforeLiveActivityRelay(name,raw);
 if(!watchWidgetInstallationSources.includes(name)) return raw;
 return wrangler4164Previous(name,raw,await widgetTestFlightLayer());
}

async function readBeforeHostWakeIntentDispatch(name,raw){
 raw=await readBeforeWidgetTestFlight(name,raw);
 if(name!==hostWakeIntentDispatchSource) return raw;
 return wrangler4164Previous(name,raw,await hostWakeIntentDispatchLayer());
}

async function foundationPushLocaleLayer(){
 const raw=await readFile(join(repo,foundationPushLocalePath));
 need(sha(raw)===foundationPushLocalePin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_FOUNDATION_PUSH_LOCALE_SOURCE_ONLY' &&
      delta.base_source==='5baf4a3a75626aff6e1307ad294ea6b5513a15f5' && delta.production_effect_authorized===false);
 return delta;
}

const privateMomentBindingPath='docs/rendezvous/private-moment-api-binding-source-delta-v1.json';
const privateMomentBindingPin='4b76a387e21da81b9c6ab28928f9ff1049e580cbb5515ebfb534ee4b2d678cfd';

async function privateMomentBindingLayer(){
 const raw=await readFile(join(repo,privateMomentBindingPath));
 need(sha(raw)===privateMomentBindingPin);
 const delta=JSON.parse(raw);
 need(delta.schema_version===1 && delta.scope==='EXACT_PRIVATE_MOMENT_API_BINDING_SOURCE_ONLY' &&
      delta.base_source==='4f3b55661cfd382879ab4a9bb216b87f5e6084fa' && delta.production_effect_authorized===false);
 return delta;
}

async function readBeforePrivateMomentBinding(name,raw){
 const locale=await foundationPushLocaleLayer();
 const previous=wrangler4164Previous(name,await readBeforeHostWakeIntentDispatch(name,raw),locale);
 return wrangler4164Previous(name,previous,await privateMomentBindingLayer());
}

const hostWakeConsentEffectPath='docs/rendezvous/host-wake-consent-effect-source-delta-v1.json';
const hostWakeConsentEffectPin='e2d53b5f78ff2c7a327d9142027e9f4a10a2513214f70280efd203c4bc6be476';

async function hostWakeConsentEffectLayer(){
 const raw=await readFile(join(repo,hostWakeConsentEffectPath));
 need(sha(raw)===hostWakeConsentEffectPin);
 const layer=JSON.parse(raw);
 need(layer.schema_version===1 && layer.scope==='EXACT_HOST_WAKE_CONSENT_EFFECT_FENCE_SOURCE_ONLY' &&
      layer.base_source==='ce3f0a3d5617123df12b35f8c1f70f00208b868b' && layer.production_effect_authorized===false);
 return layer;
}

async function readBeforeHostWakeConsentEffect(name){
 const raw=await readBeforePrivateMomentBinding(name,await readBeforeOrdinaryPairedEnrollment(name));
 return wrangler4164Previous(name,raw,await hostWakeConsentEffectLayer());
}

async function readBeforeOrdinaryPushCapability(name){
 const raw=await readBeforeHostWakeConsentEffect(name);
 const layer=await ordinaryPushCapabilityLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 if(!change) return raw;
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
     previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function readBeforeOrdinaryPushRevocation(name){
 const raw=await readBeforeOrdinaryPushCapability(name);
 const layer=await ordinaryPushRevocationLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 if(!change) return raw;
 if(name==='package-lock.json') return wrangler4164Previous(name,raw,layer);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
     previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function readBeforeApplePushDelivery(name){
 const raw=await readBeforeOrdinaryPushRevocation(name);
 const layer=await applePushDeliveryLayer();
 const change=layer.changes[name] ?? layer.reference_changes[name];
 if(!change) return raw;
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after &&
     previous.toString('base64')===change.previous_bytes_b64 && sha(previous)===change.before && change.before!==change.after);
 return previous;
}

export async function readBeforeWatchWidgetInstallation(name){
 const raw=await readBeforeApplePushDelivery(name);
 if(!watchWidgetInstallationSources.includes(name)) return raw;
 const change=(await watchWidgetInstallationLayer()).changes[name];
 need(sameKeys(change,['before','after','previous_bytes_b64']) && sha(raw)===change.after);
 const previous=Buffer.from(change.previous_bytes_b64,'base64');
 need(previous.toString('base64')===change.previous_bytes_b64 &&
   sha(previous)===change.before && change.before!==change.after);
 return previous;
}

async function historicalRead(path,delta,encoding){
 const name=resolve(path).slice(repo.length+1);
 const raw=await nativeWidgetPrevious(name,wrangler4164Previous(name,await supportedBuildsPrevious(name,await widgetAdmissionPrevious(name,await readBeforeWatchWidgetInstallation(name))),delta));
 return encoding?raw.toString(encoding):raw;
}
export async function sourceSnapshot(){
 const status=gitRead(['status','--porcelain','--untracked-files=normal']);need(status.status===0&&status.stdout==='');
 const checked=spawnSync('python3',['scripts/validate_rendezvous_deployment_plan.py'],{cwd:repo,encoding:'utf8',timeout:30000});
 need(checked.status===0);const preparation=JSON.parse(checked.stdout);need(preparation.activation_allowed===false);
 const publishedPlan=JSON.parse(await readFile(join(repo,'docs/rendezvous/deployment-preparation-v1.json'))),native=await nativeLayer(),counter=await counterLayer(),ack=await ackLayer(),unique=await uniqueLayer(),policy40533=await policy40533Layer();
 const wrangler4164Raw=await readFile(join(repo,wrangler4164Path));
 const wrangler4164=validateWrangler4164Layer(wrangler4164Raw);
 need(publishedPlan.reference_hashes[wrangler4164Path]===wrangler4164Pin&&
  publishedPlan.reference_hashes[wrangler4164Provenance]===wrangler4164.reference_additions[wrangler4164Provenance]);
 const plan={...publishedPlan,source_hashes:{...publishedPlan.source_hashes},reference_hashes:{...publishedPlan.reference_hashes}};
 const currentToolchain=await wrangler41770ToolchainLayer();
 const currentProvenancePin=currentToolchain.reference_additions[wrangler41770ToolchainProvenance];
 need(plan.reference_hashes[wrangler41770ToolchainPath]===wrangler41770ToolchainPin &&
  plan.source_provenance.wrangler_41770_toolchain_delta_sha256===wrangler41770ToolchainPin &&
  plan.reference_hashes[wrangler41770ToolchainProvenance]===currentProvenancePin &&
  sha(await readFile(join(repo,wrangler41770ToolchainProvenance)))===currentProvenancePin &&
  mapHash(plan.source_hashes)===currentToolchain.effective_source_map_sha256);
 for(const [mapping,changes] of [[plan.source_hashes,currentToolchain.changes],[plan.reference_hashes,currentToolchain.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(mapping[name]===change.after && sha(await readBeforeWrangler41770Toolchain(name))===change.before);
   mapping[name]=change.before;
  }
 }
 need(mapHash(plan.source_hashes)===currentToolchain.baseline_source_map_sha256);
 delete plan.reference_hashes[wrangler41770ToolchainProvenance];
 delete plan.reference_hashes[wrangler41770ToolchainPath];
 const catalogReaderAction=await catalogReaderActionLayer();
 need(plan.reference_hashes[catalogReaderActionPath]===catalogReaderActionPin &&
  plan.source_provenance.catalog_reader_action_delta_sha256===catalogReaderActionPin);
 for(const [name,change] of Object.entries(catalogReaderAction.reference_changes)){
  need(plan.reference_hashes[name]===change.after && sha(await readBeforeCatalogReaderAction(name))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 for(const name of catalogReaderActionWorkflows)await readBeforeCatalogReaderAction(name);
 delete plan.reference_hashes[catalogReaderActionPath];
 const artworkClock=await activityKitArtworkClockLayer();
 need(plan.reference_hashes[activityKitArtworkClockPath]===activityKitArtworkClockPin &&
  plan.source_provenance.activitykit_artwork_clock_delta_sha256===activityKitArtworkClockPin &&
  plan.source_provenance.activitykit_artwork_clock_source_map_sha256===artworkClock.effective_source_map_sha256 &&
  mapHash(plan.source_hashes)===artworkClock.effective_source_map_sha256);
 for(const [mapping,changes] of [[plan.source_hashes,artworkClock.changes],[plan.reference_hashes,artworkClock.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(mapping[name]===change.after && sha(await readBeforeActivityKitArtworkClock(name,artworkClock))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[activityKitArtworkClockPath];
 need(mapHash(plan.source_hashes)===artworkClock.baseline_source_map_sha256);
 const macAcl=await macFullSecurityAclLayer();
 need(plan.reference_hashes[macFullSecurityAclPath]===macFullSecurityAclPin &&
  plan.source_provenance.mac_full_security_acl_delta_sha256===macFullSecurityAclPin &&
  plan.source_provenance.mac_full_security_acl_source_map_sha256===macAcl.effective_source_map_sha256 &&
  mapHash(plan.source_hashes)===macAcl.effective_source_map_sha256);
 for(const [mapping,changes] of [[plan.source_hashes,macAcl.changes],[plan.reference_hashes,macAcl.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(mapping[name]===change.after && sha(await readBeforeMacFullSecurityAcl(name,macAcl))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[macFullSecurityAclPath];
 need(mapHash(plan.source_hashes)===macAcl.baseline_source_map_sha256);
 const continuity=await applePushContinuityLayer();
 const measurement=await macAlertMeasurementLayer();
 need(plan.reference_hashes[applePushContinuityPath]===applePushContinuityPin &&
  plan.source_provenance.apple_push_continuity_delta_sha256===applePushContinuityPin &&
  plan.source_provenance.apple_push_continuity_source_map_sha256===continuity.effective_source_map_sha256 &&
  continuity.baseline_source_map_sha256===measurement.effective_source_map_sha256 &&
  mapHash(plan.source_hashes)===continuity.effective_source_map_sha256);
 for(const [mapping,changed,added] of [[plan.source_hashes,continuity.changes,continuity.source_additions],
   [plan.reference_hashes,continuity.reference_changes,continuity.reference_additions]]){
  for(const [name,change] of Object.entries(changed)){
   need(mapping[name]===change.after && sha(await readBeforeApplePushContinuity(name,continuity))===change.before);
   mapping[name]=change.before;
  }
  for(const [name,pin] of Object.entries(added)){
   need(mapping[name]===pin && sha(await readFile(join(repo,name)))===pin);
   delete mapping[name];
  }
 }
 delete plan.reference_hashes[applePushContinuityPath];
 need(mapHash(plan.source_hashes)===continuity.baseline_source_map_sha256);
 const retry=await applePushRetryLayer();
 need(plan.reference_hashes[macAlertMeasurementPath]===macAlertMeasurementPin &&
  plan.source_provenance.mac_alert_measurement_delta_sha256===macAlertMeasurementPin &&
  plan.source_provenance.mac_alert_measurement_source_map_sha256===measurement.effective_source_map_sha256 &&
  measurement.baseline_source_map_sha256===retry.effective_source_map_sha256 &&
  mapHash(plan.source_hashes)===measurement.effective_source_map_sha256);
 for(const [mapping,changes] of [[plan.source_hashes,measurement.changes],[plan.reference_hashes,measurement.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(mapping[name]===change.after && sha(await readBeforeMacAlertMeasurement(name,measurement))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[macAlertMeasurementPath];
 need(mapHash(plan.source_hashes)===measurement.baseline_source_map_sha256);
 need(plan.reference_hashes[applePushRetryPath]===applePushRetryPin &&
  plan.source_provenance.apple_push_retry_delta_sha256===applePushRetryPin &&
  plan.source_provenance.apple_push_retry_source_map_sha256===retry.effective_source_map_sha256 &&
  mapHash(plan.source_hashes)===retry.effective_source_map_sha256);
 for(const [mapping,changes] of [[plan.source_hashes,retry.changes],[plan.reference_hashes,retry.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(mapping[name]===change.after && sha(await readBeforeApplePushRetry(name,retry))===change.before);
   mapping[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(retry.reference_additions)){
  need(plan.reference_hashes[name]===pin && sha(await readFile(join(repo,name)))===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[applePushRetryPath];
 need(mapHash(plan.source_hashes)===retry.baseline_source_map_sha256);
 const djContribution=await djContributionLayer();
 need(plan.reference_hashes[djContributionPath]===djContributionPin &&
      plan.source_provenance.dj_contribution_title_delta_sha256===djContributionPin);
 for(const [name,change] of Object.entries(djContribution)){
  need(plan.reference_hashes[name]===change.after && sha(await readBeforeDJContribution(name,djContribution))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 delete plan.reference_hashes[djContributionPath];
 const momentCopy=await momentCopyLayer();
 need(plan.reference_hashes[momentCopyPath]===momentCopyPin &&
      plan.source_provenance.moment_notification_copy_delta_sha256===momentCopyPin);
 for(const [name,change] of Object.entries(momentCopy.reference_changes)){
  need(plan.reference_hashes[name]===change.after && sha(await readBeforeMomentCopy(name,momentCopy))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 for(const [name,pin] of Object.entries(momentCopy.reference_additions)){
  need(plan.reference_hashes[name]===pin && sha(await readBeforeDJContribution(name,djContribution))===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[momentCopyPath];
 const controllerDelta=await widgetControllerLayer();
 need(plan.reference_hashes[controllerPath]===controllerPin&&plan.source_provenance.widget_controller_delta_sha256===controllerPin);
 for(const [name,change] of Object.entries(controllerDelta.reference_changes)){
  need(plan.reference_hashes[name]===change.after&&sha(wrangler4164Previous(name,await readBeforeMomentCopy(name,momentCopy),controllerDelta))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 delete plan.reference_hashes[controllerPath];
 const macWidget=await macWidgetCDHashLayer();
 need(plan.reference_hashes[macWidgetCDHashPath]===macWidgetCDHashPin&&
  plan.source_provenance.mac_widget_cdhash_delta_sha256===macWidgetCDHashPin&&
  mapHash(plan.source_hashes)===macWidget.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(macWidget[group])){
   need(mapping[name]===change.after&&sha(await readBeforeMacWidgetCDHash(name,macWidget))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[macWidgetCDHashPath];
 need(mapHash(plan.source_hashes)===macWidget.baseline_source_map_sha256);
 const statusRetry=await appleStatusRetryLayer();
 need(plan.reference_hashes[appleStatusRetryPath]===appleStatusRetryPin&&
  plan.source_provenance.apple_status_retry_delta_sha256===appleStatusRetryPin&&
  mapHash(plan.source_hashes)===statusRetry.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(statusRetry[group])){
   need(mapping[name]===change.after&&sha(await readBeforeAppleStatusRetry(name,statusRetry))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[appleStatusRetryPath];
 need(mapHash(plan.source_hashes)===statusRetry.baseline_source_map_sha256);
 const widgetSuccessor=await widgetFirstKeySuccessorLayer();
 need(plan.reference_hashes[widgetFirstKeySuccessorPath]===widgetFirstKeySuccessorPin&&
  plan.source_provenance.widget_first_key_successor_delta_sha256===widgetFirstKeySuccessorPin&&
  mapHash(plan.source_hashes)===widgetSuccessor.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(widgetSuccessor[group])){
   need(mapping[name]===change.after&&sha(await readBeforeWidgetFirstKeySuccessor(name,widgetSuccessor))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[widgetFirstKeySuccessorPath];
 need(mapHash(plan.source_hashes)===widgetSuccessor.baseline_source_map_sha256);
 const expiredRecovery=await expiredAppleEvidenceRecoveryLayer();
 need(plan.reference_hashes[expiredAppleEvidenceRecoveryPath]===expiredAppleEvidenceRecoveryPin&&
  plan.source_provenance.expired_apple_evidence_recovery_delta_sha256===expiredAppleEvidenceRecoveryPin&&
  mapHash(plan.source_hashes)===expiredRecovery.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(expiredRecovery[group])){
   need(mapping[name]===change.after&&sha(await readBeforeExpiredAppleEvidenceRecovery(name,expiredRecovery))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[expiredAppleEvidenceRecoveryPath];
 need(mapHash(plan.source_hashes)===expiredRecovery.baseline_source_map_sha256);
 const watchRestore=await watchWidgetReceiptLayer();
 need(plan.reference_hashes[watchWidgetReceiptPath]===watchWidgetReceiptPin&&
  plan.source_provenance.watch_widget_receipt_delta_sha256===watchWidgetReceiptPin&&
  mapHash(plan.source_hashes)===watchRestore.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(watchRestore[group])){
   need(mapping[name]===change.after&&sha(await readBeforeWatchWidgetReceipt(name,watchRestore))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[watchWidgetReceiptPath];
 need(mapHash(plan.source_hashes)===watchRestore.baseline_source_map_sha256);
 const relayRenewalPhases=await relayRenewalFailurePhasesLayer();
 need(plan.reference_hashes[relayRenewalFailurePhasesPath]===relayRenewalFailurePhasesPin&&
  plan.source_provenance.relay_renewal_failure_phases_delta_sha256===relayRenewalFailurePhasesPin&&
  mapHash(plan.source_hashes)===relayRenewalPhases.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(relayRenewalPhases[group])){
   need(mapping[name]===change.after&&sha(await readBeforeRelayRenewalFailurePhases(name,relayRenewalPhases))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[relayRenewalFailurePhasesPath];
 need(mapHash(plan.source_hashes)===relayRenewalPhases.baseline_source_map_sha256);
 const nextWranglerRefresh=await wrangler41731ToolchainLayer();
 need(plan.reference_hashes[wrangler41731ToolchainPath]===wrangler41731ToolchainPin&&
  plan.source_provenance.wrangler_41731_toolchain_delta_sha256===wrangler41731ToolchainPin&&
  mapHash(plan.source_hashes)===nextWranglerRefresh.effective_source_map_sha256);
 const nextWranglerProvenancePin=nextWranglerRefresh.reference_additions[wrangler41731ToolchainProvenance];
 need(plan.reference_hashes[wrangler41731ToolchainProvenance]===nextWranglerProvenancePin&&
  sha(await readFile(join(repo,wrangler41731ToolchainProvenance)))===nextWranglerProvenancePin);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(nextWranglerRefresh[group])){
   need(mapping[name]===change.after&&sha(await readBeforeWrangler41731Toolchain(name,nextWranglerRefresh))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[wrangler41731ToolchainProvenance];
 delete plan.reference_hashes[wrangler41731ToolchainPath];
 need(mapHash(plan.source_hashes)===nextWranglerRefresh.baseline_source_map_sha256);
 const wranglerRefresh=await wranglerToolchainLayer();
 need(plan.reference_hashes[wranglerToolchainPath]===wranglerToolchainPin&&
  plan.source_provenance.wrangler_toolchain_delta_sha256===wranglerToolchainPin&&
  mapHash(plan.source_hashes)===wranglerRefresh.effective_source_map_sha256);
 const wranglerProvenancePin=wranglerRefresh.reference_additions[wranglerToolchainProvenance];
 need(plan.reference_hashes[wranglerToolchainProvenance]===wranglerProvenancePin&&
  sha(await readFile(join(repo,wranglerToolchainProvenance)))===wranglerProvenancePin);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(wranglerRefresh[group])){
   need(mapping[name]===change.after&&sha(await readBeforeWranglerToolchain(name,wranglerRefresh))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[wranglerToolchainProvenance];
 delete plan.reference_hashes[wranglerToolchainPath];
 need(mapHash(plan.source_hashes)===wranglerRefresh.baseline_source_map_sha256);
 const vite=await viteToolchainLayer();
 need(plan.reference_hashes[viteToolchainPath]===viteToolchainPin&&
  plan.source_provenance.vite_toolchain_delta_sha256===viteToolchainPin&&
  mapHash(plan.source_hashes)===vite.effective_source_map_sha256);
 const provenancePin=vite.reference_additions[viteToolchainProvenance];
 need(plan.reference_hashes[viteToolchainProvenance]===provenancePin&&
  sha(await readFile(join(repo,viteToolchainProvenance)))===provenancePin);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(vite[group])){
   need(mapping[name]===change.after&&sha(await readBeforeViteToolchain(name,vite))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[viteToolchainProvenance];
 delete plan.reference_hashes[viteToolchainPath];
 need(mapHash(plan.source_hashes)===vite.baseline_source_map_sha256);
 const reason=await relayRegistrationReasonLayer();
 need(plan.reference_hashes[relayRegistrationReasonPath]===relayRegistrationReasonPin&&
  plan.source_provenance.relay_registration_reason_delta_sha256===relayRegistrationReasonPin&&
  mapHash(plan.source_hashes)===reason.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(reason[group])){
   need(mapping[name]===change.after&&sha(await readBeforeRelayRegistrationReason(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[relayRegistrationReasonPath];
 need(mapHash(plan.source_hashes)===reason.baseline_source_map_sha256);
 const diagnostics=await nativePushDiagnosticsLayer();
 need(plan.reference_hashes[nativePushDiagnosticsPath]===nativePushDiagnosticsPin&&
  plan.source_provenance.native_push_registration_diagnostics_delta_sha256===nativePushDiagnosticsPin&&
  mapHash(plan.source_hashes)===diagnostics.effective_source_map_sha256);
 for(const [name,change] of Object.entries(diagnostics.changes)){
  need(plan.source_hashes[name]===change.after&&sha(await readBeforeNativePushDiagnostics(name))===change.before);
  plan.source_hashes[name]=change.before;
 }
 for(const [name,pin] of Object.entries(diagnostics.source_additions)){
  need(plan.source_hashes[name]===pin&&sha(await readBeforeRelayRegistrationReason(name))===pin);
  delete plan.source_hashes[name];
 }
 for(const [name,change] of Object.entries(diagnostics.reference_changes)){
  need(plan.reference_hashes[name]===change.after&&sha(await readBeforeNativePushDiagnostics(name))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 delete plan.reference_hashes[nativePushDiagnosticsPath];
 need(mapHash(plan.source_hashes)===diagnostics.baseline_source_map_sha256);
 const projectDelta=await mobileProjectReleaseLayer();
 need(plan.reference_hashes[mobileProjectReleasePath]===mobileProjectReleasePin &&
      plan.source_provenance.mobile_project_release_delta_sha256===mobileProjectReleasePin &&
      mapHash(plan.source_hashes)===projectDelta.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(projectDelta[group])){
   need(mapping[name]===change.after && sha(await readBeforeMobileProjectRelease(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[mobileProjectReleasePath];
 need(mapHash(plan.source_hashes)===projectDelta.baseline_source_map_sha256);
 for(const [name,value] of Object.entries(projectDelta.reference_additions)){
  need(plan.reference_hashes[name]===value && sha(wrangler4164Previous(name,await readBeforeMomentCopy(name,momentCopy),controllerDelta))===value);
  delete plan.reference_hashes[name];
 }
 const internalDelta=await internalWatchLayer();
 need(plan.reference_hashes[internalWatchPath]===internalWatchPin &&
      plan.source_provenance.internal_watch_delta_sha256===internalWatchPin &&
      mapHash(plan.source_hashes)===internalDelta.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(internalDelta[group])){
   need(mapping[name]===change.after && sha(await readBeforeInternalWatch(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[internalWatchPath];
 need(mapHash(plan.source_hashes)===internalDelta.baseline_source_map_sha256);
 for(const [name,value] of Object.entries(internalDelta.reference_additions)){
  need(plan.reference_hashes[name]===value && sha(await readFile(join(repo,name)))===value);
  delete plan.reference_hashes[name];
 }
 const mobileDelta=await mobileWidgetLayer();
 need(plan.reference_hashes[mobileWidgetPath]===mobileWidgetPin &&
      plan.source_provenance.mobile_widget_delta_sha256===mobileWidgetPin &&
      mapHash(plan.source_hashes)===mobileDelta.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(mobileDelta[group])){
   need(mapping[name]===change.after && sha(await readBeforeMobileWidget(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[mobileWidgetPath];
 need(mapHash(plan.source_hashes)===mobileDelta.baseline_source_map_sha256);
 for(const [name,value] of Object.entries(mobileDelta.reference_additions)){
  need(plan.reference_hashes[name]===value && sha(await readFile(join(repo,name)))===value);
  delete plan.reference_hashes[name];
 }
 const recipient=await askRecipientLayer();
 need(plan.reference_hashes[askRecipientPath]===askRecipientPin &&
      plan.source_provenance.ask_recipient_delta_sha256===askRecipientPin &&
      mapHash(plan.source_hashes)===recipient.effective_source_map_sha256);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(recipient[group])){
   need(mapping[name]===change.after && sha(await readBeforeAskRecipient(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[askRecipientPath];
 need(mapHash(plan.source_hashes)===recipient.baseline_source_map_sha256);
 const brokerCustody=await brokerCustodyLayer();
 need(plan.reference_hashes[brokerCustodyPath]===brokerCustodyPin &&
      plan.source_provenance.watch_broker_custody_delta_sha256===brokerCustodyPin &&
      mapHash(plan.source_hashes)===brokerCustody.effective_source_map_sha256);
 for(const [mapping,changed,added] of [[plan.source_hashes,'changes','source_additions'],
                                      [plan.reference_hashes,'reference_changes','reference_additions']]){
  for(const [name,change] of Object.entries(brokerCustody[changed])){
   need(mapping[name]===change.after && sha(await readBeforeBrokerCustody(name))===change.before);
   mapping[name]=change.before;
  }
  for(const [name,pin] of Object.entries(brokerCustody[added])){
   need(mapping[name]===pin && sha(await readFile(join(repo,name)))===pin);
   delete mapping[name];
  }
 }
 delete plan.reference_hashes[brokerCustodyPath];
 const deviceTest=await deviceTestPushLayer();
 need(plan.reference_hashes[deviceTestPushPath]===deviceTestPushPin&&
  plan.source_provenance.device_test_push_delta_sha256===deviceTestPushPin&&
  plan.source_provenance.device_test_push_source_map_sha256===deviceTestPushMap&&mapHash(plan.source_hashes)===deviceTestPushMap);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(deviceTest[group])){
   need(mapping[name]===change.after&&sha(await readBeforeDeviceTestPush(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[deviceTestPushPath];
 need(mapHash(plan.source_hashes)===deviceTest.baseline_source_map_sha256);
 const fixture=await compositionMinuteFixtureLayer();
 need(plan.reference_hashes[compositionMinuteFixturePath]===compositionMinuteFixturePin&&
  plan.source_provenance.composition_minute_fixture_delta_sha256===compositionMinuteFixturePin&&
  mapHash(plan.source_hashes)===compositionMinuteFixtureMap);
 for(const [mapping,group] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(fixture[group])){
   need(mapping[name]===change.after&&sha(await readBeforeCompositionMinuteFixture(name))===change.before);
   mapping[name]=change.before;
  }
 }
 delete plan.reference_hashes[compositionMinuteFixturePath];
 need(plan.reference_hashes[apiReleaseVersionInputPath]===apiReleaseVersionInputPin&&
  plan.source_provenance.api_release_version_input_delta_sha256===apiReleaseVersionInputPin);
 for(const name of apiReleaseVersionReferences){
  need(plan.reference_hashes[name]===sha(await readBeforeCompositionMinuteFixture(name)));
  plan.reference_hashes[name]=sha(await readBeforeApiReleaseVersionInput(name));
 }
 delete plan.reference_hashes[apiReleaseVersionInputPath];
 const ordinaryAskDJ=await ordinaryAskDJOutboundLayer();
 const enrollment=await ordinaryPairedEnrollmentLayer();
 const production=await ordinaryApplePushProductionLayer();
 const redirect=await applePushWorkerRedirectLayer();
 const expiry=await pairedTransportExpiryLayer();
 const workflow=await runtimeDependencyLowerChainLayer();
 const renewal=await pairedTransportRenewalLayer();
 const actionRefresh=await workflowActionDependencyLayer();
 const sharedAlert=await sharedAlertProviderLayer();
 const integrated=await integratedFivePushLayer();
 need(publishedPlan.activation_allowed===false && publishedPlan.approval===null);
 const watchReceiptReader=await watchReceiptReaderLayer();
 need(plan.reference_hashes[watchReceiptReaderPath]===watchReceiptReaderPin&&
  plan.source_provenance.watch_receipt_reader_delta_sha256===watchReceiptReaderPin&&
  plan.source_provenance.watch_receipt_reader_source_map_sha256===watchReceiptReaderMap&&mapHash(plan.source_hashes)===watchReceiptReaderMap);
 for(const [mapping,role] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(watchReceiptReader[role])){
   need(mapping[name]===change.after&&sha(await readBeforeWatchReceiptReader(name,watchReceiptReader))===change.before);
   mapping[name]=change.before;
  }
 }
 for(const [mapping,role] of [[plan.source_hashes,'source_additions'],[plan.reference_hashes,'reference_additions']]){
  for(const [name,pin] of Object.entries(watchReceiptReader[role])){
   need(mapping[name]===pin&&sha(await readFile(join(repo,name)))===pin);delete mapping[name];
  }
 }
 delete plan.reference_hashes[watchReceiptReaderPath];
 need(mapHash(plan.source_hashes)===watchReceiptReader.baseline_source_map_sha256);
 const watchActorAck=await watchActorAckLayer();
 need(plan.reference_hashes[watchActorAckPath]===watchActorAckPin&&
  plan.source_provenance.watch_actor_ack_delta_sha256===watchActorAckPin&&
  plan.source_provenance.watch_actor_ack_source_map_sha256===watchActorAckMap&&mapHash(plan.source_hashes)===watchActorAckMap);
 for(const [mapping,role] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(watchActorAck[role])){
   need(mapping[name]===change.after&&sha(await readBeforeWatchActorAck(name,watchActorAck))===change.before);
   mapping[name]=change.before;
  }
 }
 for(const [mapping,role] of [[plan.source_hashes,'source_additions'],[plan.reference_hashes,'reference_additions']]){
  for(const [name,pin] of Object.entries(watchActorAck[role])){
   need(mapping[name]===pin&&sha(await readBeforeWatchReceiptReader(name))===pin);delete mapping[name];
  }
 }
 delete plan.reference_hashes[watchActorAckPath];
 need(mapHash(plan.source_hashes)===watchActorAck.baseline_source_map_sha256);
 const intakeHistory=await intakeHistoryRetentionLayer();
 need(plan.reference_hashes[intakeHistoryRetentionPath]===intakeHistoryRetentionPin &&
      plan.source_provenance.apple_project_intake_history_retention_delta_sha256===intakeHistoryRetentionPin &&
      mapHash(plan.source_hashes)===intakeHistory.unchanged_source_map_sha256);
 for(const name of intakeHistoryRetentionReferences){
  const retained=intakeHistory.reference_changes[name];
  need(plan.reference_hashes[name]===retained.after &&
       sha(await readBeforeIntakeHistoryRetention(name,intakeHistory))===retained.before);
  plan.reference_hashes[name]=retained.before;
 }
 delete plan.reference_hashes[intakeHistoryRetentionPath];
 const intake=await appleProjectIntakeLayer();
 need(plan.reference_hashes[appleProjectIntakePath]===appleProjectIntakePin &&
      plan.source_provenance.apple_project_intake_delta_sha256===appleProjectIntakePin &&
      plan.source_provenance.apple_project_intake_source_map_sha256===intake.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===intake.effective_source_map_sha256);
 for(const [mapping,role] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes']]){
  for(const [name,change] of Object.entries(intake[role])){
   need(mapping[name]===change.after && sha(await readBeforeAppleProjectIntake(name,intake))===change.before);
   mapping[name]=change.before;
  }
 }
 for(const [mapping,role] of [[plan.source_hashes,'source_additions'],[plan.reference_hashes,'reference_additions']]){
  for(const [name,pin] of Object.entries(intake[role])){
   need(mapping[name]===pin && sha(await readBeforeMobileWidget(name))===pin);delete mapping[name];
  }
 }
 delete plan.reference_hashes[appleProjectIntakePath];
 need(mapHash(plan.source_hashes)===intake.baseline_source_map_sha256);

 need(plan.reference_hashes[integratedFivePushPath]===integratedFivePushPin &&
      plan.source_provenance.integrated_five_push_delta_sha256===integratedFivePushPin &&
      plan.source_provenance.integrated_five_push_source_map_sha256===integrated.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===integrated.effective_source_map_sha256);
 for(const [mapping,role] of [[plan.source_hashes,'changes'],[plan.reference_hashes,'reference_changes'],
                              [plan.reference_hashes,'historical_changes']]){
  for(const [name,change] of Object.entries(integrated[role])){
   need(mapping[name]===change.after && sha(await readBeforeIntegratedFivePush(name,integrated))===change.before);
   if(role==='historical_changes')delete mapping[name];
   else mapping[name]=change.before;
  }
 }
 for(const [mapping,role] of [[plan.source_hashes,'source_additions'],[plan.reference_hashes,'reference_additions']]){
  for(const [name,pin] of Object.entries(integrated[role])){
   need(mapping[name]===pin && sha(await readBeforeAppleProjectIntake(name,intake))===pin);delete mapping[name];
  }
 }
 delete plan.reference_hashes[integratedFivePushPath];
 const retirement=await macExceptionRetirementLayer();
 need(plan.reference_hashes[macExceptionRetirementPath]===macExceptionRetirementPin &&
      plan.source_provenance.ordinary_macos_device_exception_retirement_delta_sha256===macExceptionRetirementPin &&
      plan.source_provenance.ordinary_macos_device_exception_retirement_source_map_sha256===macExceptionRetirementMap &&
      mapHash(plan.source_hashes)===macExceptionRetirementMap);
 for(const [target,changes] of [[plan.source_hashes,retirement.changes],[plan.reference_hashes,retirement.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeOrdinaryMacExceptionRetirement(name))===change.before);
   target[name]=change.before;
  }
 }
 delete plan.reference_hashes[macExceptionRetirementPath];
 const macMiniProfile=await macMiniProfileLayer();
 need(macMiniProfile.baseline_source_map_sha256===sharedAlert.effective_source_map_sha256 &&
      plan.reference_hashes[macMiniProfilePath]===macMiniProfilePin &&
      plan.source_provenance.ordinary_mac_mini_40589_profile_delta_sha256===macMiniProfilePin &&
      plan.source_provenance.ordinary_mac_mini_40589_profile_source_map_sha256===macMiniProfileMap &&
      mapHash(plan.source_hashes)===macMiniProfileMap);
 for(const [target,changes] of [[plan.source_hashes,macMiniProfile.changes],[plan.reference_hashes,macMiniProfile.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeOrdinaryMacMiniProfile(name))===change.before);
   target[name]=change.before;
  }
 }
 delete plan.reference_hashes[macMiniProfilePath];
 const watchOwner=await watchMomentOwnerReferenceLayer();
 need(watchOwner.baseline_source_map_sha256===sharedAlert.effective_source_map_sha256 &&
      plan.reference_hashes[watchMomentOwnerReferencePath]===watchMomentOwnerReferencePin &&
      plan.source_provenance.watch_moment_owner_reference_delta_sha256===watchMomentOwnerReferencePin);
 for(const [name,change] of Object.entries(watchOwner.reference_changes)){
  need(plan.reference_hashes[name]===change.after && sha(await readBeforeWatchMomentOwnerReference(name))===change.before);
  plan.reference_hashes[name]=change.before;
 }
 for(const name of watchMomentOwnerHistory)await readBeforeWatchMomentOwnerReference(name);
 delete plan.reference_hashes[watchMomentOwnerReferencePath];
 need(sharedAlert.baseline_source_map_sha256===actionRefresh.effective_source_map_sha256 &&
      plan.reference_hashes[sharedAlertProviderPath]===sharedAlertProviderPin &&
      plan.source_provenance.shared_alert_provider_delta_sha256===sharedAlertProviderPin &&
      plan.source_provenance.shared_alert_provider_source_map_sha256===sharedAlert.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===sharedAlert.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,sharedAlert.changes],[plan.reference_hashes,sharedAlert.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeSharedAlertProvider(name))===change.before);
   target[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(sharedAlert.source_additions)){
  need(plan.source_hashes[name]===pin && sha(await readBeforeOrdinaryMacMiniProfile(name))===pin);
  delete plan.source_hashes[name];
 }
 for(const [name,pin] of Object.entries(sharedAlert.reference_additions)){
  need(plan.reference_hashes[name]===pin && sha(await readBeforeOrdinaryMacMiniProfile(name))===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[sharedAlertProviderPath];
 need(actionRefresh.baseline_source_map_sha256===renewal.effective_source_map_sha256 &&
      plan.reference_hashes[workflowActionDependencyPath]===workflowActionDependencyPin &&
      plan.source_provenance.workflow_action_dependency_delta_sha256===workflowActionDependencyPin &&
      plan.source_provenance.workflow_action_dependency_source_map_sha256===actionRefresh.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===actionRefresh.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,actionRefresh.changes],[plan.reference_hashes,actionRefresh.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeWorkflowPinRefresh(name))===change.before);
   target[name]=change.before;
  }
 }
 for(const name of Object.keys(actionRefresh.other_changes))await readBeforeWorkflowPinRefresh(name);
 delete plan.reference_hashes[workflowActionDependencyPath];
 need(renewal.baseline_source_map_sha256===workflow.effective_source_map_sha256 &&
      plan.reference_hashes[pairedTransportRenewalPath]===pairedTransportRenewalPin &&
      plan.source_provenance.paired_transport_renewal_delta_sha256===pairedTransportRenewalPin &&
      plan.source_provenance.paired_transport_renewal_source_map_sha256===renewal.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===renewal.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,renewal.changes],[plan.reference_hashes,renewal.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforePairedTransportRenewal(name))===change.before);
   target[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(renewal.source_additions)){
  need(plan.source_hashes[name]===pin && sha(await readBeforePairedTransportRenewal(name))===pin);
  delete plan.source_hashes[name];
 }
 delete plan.reference_hashes[pairedTransportRenewalPath];
 need(workflow.baseline_source_map_sha256===expiry.effective_source_map_sha256 &&
      plan.reference_hashes[runtimeDependencyLowerChainPath]===runtimeDependencyLowerChainPin &&
      plan.source_provenance.runtime_dependency_lower_chain_delta_sha256===runtimeDependencyLowerChainPin &&
      plan.source_provenance.runtime_dependency_lower_chain_source_map_sha256===workflow.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===workflow.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,workflow.changes],[plan.reference_hashes,workflow.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeWorkflowActionDependency(name))===change.before);
   target[name]=change.before;
  }
 }
 for(const name of Object.keys(workflow.other_changes))await readBeforeWorkflowActionDependency(name);
 const currentDependencyPath='qualification/rendezvous/compatible-runtime-dependency-provenance-v11.json';
 const currentDependencyRaw=await readFile(join(repo,currentDependencyPath));
 const currentDependency=JSON.parse(currentDependencyRaw);
 const previousDependencyPath='qualification/rendezvous/compatible-runtime-dependency-provenance-v10.json';
 need(sha(currentDependencyRaw)===workflow.provenance_sha256 &&
      plan.reference_hashes[currentDependencyPath]===workflow.provenance_sha256 &&
      currentDependency.previous_provenance_sha256===plan.reference_hashes[previousDependencyPath] &&
      currentDependency.scope===workflow.scope && currentDependency.real_native_or_production_effect===false &&
      currentDependency.dependency_lock_sha256===vite.changes['package-lock.json'].before);
 delete plan.reference_hashes[currentDependencyPath];
 delete plan.reference_hashes[runtimeDependencyLowerChainPath];
 const expiryChange=expiry.changes[pairedTransportExpirySource];
 need(expiry.baseline_source_map_sha256===redirect.effective_source_map_sha256 &&
      plan.reference_hashes[pairedTransportExpiryPath]===pairedTransportExpiryPin &&
      plan.source_provenance.paired_transport_expiry_delta_sha256===pairedTransportExpiryPin &&
      plan.source_provenance.paired_transport_expiry_source_map_sha256===expiry.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===expiry.effective_source_map_sha256 &&
      plan.source_hashes[pairedTransportExpirySource]===expiryChange.after &&
      sha(await readBeforePairedTransportExpiry(pairedTransportExpirySource))===expiryChange.before);
 plan.source_hashes[pairedTransportExpirySource]=expiryChange.before;
 delete plan.reference_hashes[pairedTransportExpiryPath];
 need(redirect.baseline_source_map_sha256===production.effective_source_map_sha256 &&
      plan.reference_hashes[applePushWorkerRedirectPath]===applePushWorkerRedirectPin &&
      plan.source_provenance.apple_push_worker_redirect_delta_sha256===applePushWorkerRedirectPin &&
      plan.source_provenance.apple_push_worker_redirect_source_map_sha256===redirect.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===redirect.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,redirect.changes],[plan.reference_hashes,redirect.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeApplePushWorkerRedirect(name))===change.before);
   target[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(redirect.source_additions)){
  need(plan.source_hashes[name]===pin && sha(await readFile(join(repo,name)))===pin);
  delete plan.source_hashes[name];
 }
 delete plan.reference_hashes[applePushWorkerRedirectPath];
 need(production.baseline_source_map_sha256===enrollment.effective_source_map_sha256 &&
      plan.reference_hashes[ordinaryApplePushProductionPath]===ordinaryApplePushProductionPin &&
      plan.source_provenance.ordinary_apple_push_production_delta_sha256===ordinaryApplePushProductionPin &&
      plan.source_provenance.ordinary_apple_push_production_source_map_sha256===production.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===production.effective_source_map_sha256);
 for(const [target,changes,additions] of [[plan.source_hashes,production.changes,production.source_additions],
     [plan.reference_hashes,production.reference_changes,production.reference_additions]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeOrdinaryApplePushProduction(name))===change.before);
   target[name]=change.before;
  }
  for(const [name,pin] of Object.entries(additions)){
   need(target[name]===pin && sha(await readBeforeApplePushWorkerRedirect(name))===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryApplePushProductionPath];
 need(enrollment.baseline_source_map_sha256===ordinaryAskDJ.effective_source_map_sha256 &&
      plan.reference_hashes[ordinaryPairedEnrollmentPath]===ordinaryPairedEnrollmentPin &&
      plan.source_provenance.ordinary_paired_enrollment_delta_sha256===ordinaryPairedEnrollmentPin &&
      plan.source_provenance.ordinary_paired_enrollment_source_map_sha256===enrollment.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===enrollment.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,enrollment.changes],[plan.reference_hashes,enrollment.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after && sha(await readBeforeOrdinaryPairedEnrollment(name))===change.before);
   target[name]=change.before;
  }
 }
 delete plan.reference_hashes[ordinaryPairedEnrollmentPath];
 need(plan.reference_hashes[ordinaryAskDJOutboundPath]===ordinaryAskDJOutboundPin &&
      plan.source_provenance.ordinary_ask_dj_outbound_delta_sha256===ordinaryAskDJOutboundPin &&
      plan.source_provenance.ordinary_ask_dj_outbound_source_map_sha256===ordinaryAskDJ.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryAskDJ.effective_source_map_sha256);
 for(const [name,change] of Object.entries(ordinaryAskDJ.changes)){
  need(plan.source_hashes[name]===change.after);
  wrangler4164Previous(name,await readBeforeOrdinaryApplePushProduction(name),ordinaryAskDJ);
  plan.source_hashes[name]=change.before;
 }
 for(const [target,additions] of [[plan.source_hashes,ordinaryAskDJ.source_additions],[plan.reference_hashes,ordinaryAskDJ.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   need(target[name]===pin && sha(await readBeforeOrdinaryPairedEnrollment(name))===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryAskDJOutboundPath];
 need(mapHash(plan.source_hashes)===ordinaryAskDJ.baseline_source_map_sha256);
 const ordinaryTargetPolicy=await ordinaryHostWakeTargetPolicyLayer();
 need(plan.reference_hashes[ordinaryTargetPolicyPath]===ordinaryTargetPolicyPin &&
      plan.source_provenance.ordinary_host_wake_target_policy_delta_sha256===ordinaryTargetPolicyPin &&
      plan.source_provenance.ordinary_host_wake_target_policy_source_map_sha256===ordinaryTargetPolicy.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryTargetPolicy.effective_source_map_sha256);
 const earlierTargetScopeSources=new Map();
 for(const [name,change] of Object.entries(ordinaryTargetPolicy.changes)){
  need(plan.source_hashes[name]===change.after);
  earlierTargetScopeSources.set(name,wrangler4164Previous(name,await readBeforeOrdinaryPairedEnrollment(name),ordinaryTargetPolicy));
  plan.source_hashes[name]=change.before;
 }
 delete plan.reference_hashes[ordinaryTargetPolicyPath];
 need(mapHash(plan.source_hashes)===ordinaryTargetPolicy.baseline_source_map_sha256);
 const ordinaryReacquisition=await ordinaryAlertReacquisitionLayer();
 need(plan.reference_hashes[ordinaryAlertReacquisitionPath]===ordinaryAlertReacquisitionPin &&
      plan.source_provenance.ordinary_alert_reacquisition_delta_sha256===ordinaryAlertReacquisitionPin &&
      plan.source_provenance.ordinary_alert_reacquisition_source_map_sha256===ordinaryReacquisition.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryReacquisition.effective_source_map_sha256);
 const reacquisitionEntry=ordinaryReacquisition.changes[ordinaryAlertReacquisitionSource];
 need(plan.source_hashes[ordinaryAlertReacquisitionSource]===reacquisitionEntry.after);
 const priorConsent=wrangler4164Previous(ordinaryAlertReacquisitionSource,
  await readBeforeOrdinaryAskDJOutbound(ordinaryAlertReacquisitionSource,await readBeforeOrdinaryApplePushProduction(ordinaryAlertReacquisitionSource)),ordinaryReacquisition);
 plan.source_hashes[ordinaryAlertReacquisitionSource]=reacquisitionEntry.before;
 delete plan.reference_hashes[ordinaryAlertReacquisitionPath];
 need(mapHash(plan.source_hashes)===ordinaryReacquisition.baseline_source_map_sha256);
 const ordinaryDelivery=await ordinaryAlertDeliveryLayer();
 need(plan.reference_hashes[ordinaryAlertDeliveryPath]===ordinaryAlertDeliveryPin &&
      plan.source_provenance.ordinary_alert_delivery_delta_sha256===ordinaryAlertDeliveryPin &&
      plan.source_provenance.ordinary_alert_delivery_source_map_sha256===ordinaryDelivery.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryDelivery.effective_source_map_sha256);
 for(const [name,change] of Object.entries(ordinaryDelivery.changes)){
  need(plan.source_hashes[name]===change.after);
  readBeforeOrdinaryAlertDelivery(name,await readBeforeOrdinaryApplePushProduction(name),ordinaryDelivery);
  plan.source_hashes[name]=change.before;
 }
 for(const [name,pin] of Object.entries(ordinaryDelivery.source_additions)){
  need(plan.source_hashes[name]===pin && sha(await readBeforeOrdinaryAskDJOutbound(name,await readBeforeOrdinaryApplePushProduction(name)))===pin);
  delete plan.source_hashes[name];
 }
 delete plan.reference_hashes[ordinaryAlertDeliveryPath];
 need(mapHash(plan.source_hashes)===ordinaryDelivery.baseline_source_map_sha256);
 const ordinaryOrigin=await ordinaryHostWakeOriginLayer();
 need(plan.reference_hashes[ordinaryOriginPath]===ordinaryOriginPin &&
      plan.source_provenance.ordinary_host_wake_origin_delta_sha256===ordinaryOriginPin &&
      plan.source_provenance.ordinary_host_wake_origin_source_map_sha256===ordinaryOrigin.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryOrigin.effective_source_map_sha256);
 const earlierOriginSources=new Map();
 for(const [name,change] of Object.entries(ordinaryOrigin.changes)){
  need(plan.source_hashes[name]===change.after);
  earlierOriginSources.set(name,wrangler4164Previous(name,
   earlierTargetScopeSources.get(name)??await readBeforeOrdinaryApplePushProduction(name),ordinaryOrigin));
  plan.source_hashes[name]=change.before;
 }
 for(const [target,additions] of [[plan.source_hashes,ordinaryOrigin.source_additions],[plan.reference_hashes,ordinaryOrigin.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   need(target[name]===pin && sha(await readBeforeOrdinaryApplePushProduction(name))===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryOriginPath];
 need(mapHash(plan.source_hashes)===ordinaryOrigin.baseline_source_map_sha256);
 const ordinaryRotation=await ordinaryAlertRotationLayer();
 need(plan.reference_hashes[ordinaryAlertRotationPath]===ordinaryAlertRotationPin &&
      plan.source_provenance.ordinary_alert_rotation_delta_sha256===ordinaryAlertRotationPin &&
      plan.source_provenance.ordinary_alert_rotation_source_map_sha256===ordinaryRotation.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryRotation.effective_source_map_sha256);
 const rotationEntry=ordinaryRotation.changes[ordinaryAlertRotationSource];
 need(plan.source_hashes[ordinaryAlertRotationSource]===rotationEntry.after);
 readBeforeOrdinaryAlertRotation(ordinaryAlertRotationSource,priorConsent,ordinaryRotation);
 plan.source_hashes[ordinaryAlertRotationSource]=rotationEntry.before;
 for(const [name,pin] of Object.entries(ordinaryRotation.reference_additions)){
  need(plan.reference_hashes[name]===pin && sha(await readBeforeOrdinaryApplePushProduction(name))===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[ordinaryAlertRotationPath];
 need(mapHash(plan.source_hashes)===ordinaryRotation.baseline_source_map_sha256);
 const ordinaryAlerts=await ordinaryAlertRuntimeLayer();
 need(plan.reference_hashes[ordinaryAlertRuntimePath]===ordinaryAlertRuntimePin &&
      plan.source_provenance.ordinary_alert_runtime_delta_sha256===ordinaryAlertRuntimePin &&
      plan.source_provenance.ordinary_alert_runtime_source_map_sha256===ordinaryAlerts.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===ordinaryAlerts.effective_source_map_sha256);
 const ordinaryAlertEntry=ordinaryAlerts.changes[ordinaryAlertRuntimeSource];
 need(plan.source_hashes[ordinaryAlertRuntimeSource]===ordinaryAlertEntry.after);
 await readBeforeOrdinaryAlertRuntime(ordinaryAlertRuntimeSource,await readBeforeDeviceTestPush(ordinaryAlertRuntimeSource));
 plan.source_hashes[ordinaryAlertRuntimeSource]=ordinaryAlertEntry.before;
 for(const [target,additions] of [[plan.source_hashes,ordinaryAlerts.source_additions],[plan.reference_hashes,ordinaryAlerts.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   const current=name===ordinaryAlertReacquisitionSource?priorConsent:await readBeforeOrdinaryApplePushProduction(name);
   const raw=readBeforeOrdinaryAlertRotation(name,current,ordinaryRotation);
   need(target[name]===pin && sha(raw)===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryAlertRuntimePath];
 need(mapHash(plan.source_hashes)===ordinaryAlerts.baseline_source_map_sha256);
 const portableMoments=await portableMomentsRuntimeLayer();
 need(plan.reference_hashes[portableMomentsRuntimePath]===portableMomentsRuntimePin &&
      plan.source_provenance.portable_moments_runtime_delta_sha256===portableMomentsRuntimePin &&
      plan.source_provenance.portable_moments_runtime_source_map_sha256===portableMoments.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===portableMoments.effective_source_map_sha256);
 const portableMomentsEntry=portableMoments.changes[portableMomentsRuntimeSource];
 need(plan.source_hashes[portableMomentsRuntimeSource]===portableMomentsEntry.after);
 await readBeforePortableMomentsRuntime(portableMomentsRuntimeSource,await readBeforeDeviceTestPush(portableMomentsRuntimeSource));
 plan.source_hashes[portableMomentsRuntimeSource]=portableMomentsEntry.before;
 for(const [target,additions] of [[plan.source_hashes,portableMoments.source_additions],[plan.reference_hashes,portableMoments.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   const raw=readBeforeOrdinaryAlertDelivery(name,await readBeforeOrdinaryApplePushProduction(name),ordinaryDelivery);
   need(target[name]===pin && sha(raw)===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[portableMomentsRuntimePath];
 need(mapHash(plan.source_hashes)===portableMoments.baseline_source_map_sha256);
 const hostWake=await ordinaryHostWakeRuntimeLayer();
 need(plan.reference_hashes[ordinaryHostWakeRuntimePath]===ordinaryHostWakeRuntimePin &&
      plan.source_provenance.ordinary_host_wake_runtime_delta_sha256===ordinaryHostWakeRuntimePin &&
      plan.source_provenance.ordinary_host_wake_runtime_source_map_sha256===hostWake.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===hostWake.effective_source_map_sha256);
 const hostWakeEntry=hostWake.changes[ordinaryHostWakeRuntimeSource];
 need(plan.source_hashes[ordinaryHostWakeRuntimeSource]===hostWakeEntry.after);
 await readBeforeOrdinaryHostWakeRuntime(ordinaryHostWakeRuntimeSource,await readBeforeDeviceTestPush(ordinaryHostWakeRuntimeSource));
 plan.source_hashes[ordinaryHostWakeRuntimeSource]=hostWakeEntry.before;
 for(const [target,additions] of [[plan.source_hashes,hostWake.source_additions],[plan.reference_hashes,hostWake.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   const raw=earlierOriginSources.get(name)??earlierTargetScopeSources.get(name)??await readBeforeOrdinaryApplePushProduction(name);
   need(target[name]===pin && sha(raw)===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryHostWakeRuntimePath];
 need(mapHash(plan.source_hashes)===hostWake.baseline_source_map_sha256);
 const activity=await ordinaryActivityKitRuntimeLayer();
 need(plan.reference_hashes[ordinaryActivityKitRuntimePath]===ordinaryActivityKitRuntimePin &&
      plan.source_provenance.ordinary_activitykit_runtime_delta_sha256===ordinaryActivityKitRuntimePin &&
      plan.source_provenance.ordinary_activitykit_runtime_source_map_sha256===activity.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===activity.effective_source_map_sha256);
 const activityEntry=activity.changes[ordinaryActivityKitRuntimeSource];
 need(plan.source_hashes[ordinaryActivityKitRuntimeSource]===activityEntry.after);
 await readBeforeOrdinaryActivityKitRuntime(ordinaryActivityKitRuntimeSource,await readBeforeDeviceTestPush(ordinaryActivityKitRuntimeSource));
 plan.source_hashes[ordinaryActivityKitRuntimeSource]=activityEntry.before;
 for(const [target,additions] of [[plan.source_hashes,activity.source_additions],[plan.reference_hashes,activity.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   need(target[name]===pin && sha(await readBeforeOrdinaryApplePushProduction(name))===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[ordinaryActivityKitRuntimePath];
 need(mapHash(plan.source_hashes)===activity.baseline_source_map_sha256);
 const neutral=await neutralPairedRuntimeLayer();
 need(plan.reference_hashes[neutralPairedRuntimePath]===neutralPairedRuntimePin &&
      plan.source_provenance.neutral_paired_runtime_delta_sha256===neutralPairedRuntimePin &&
      plan.source_provenance.neutral_paired_runtime_source_map_sha256===neutral.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===neutral.effective_source_map_sha256);
 const neutralEntry=neutral.changes[neutralPairedRuntimeSource];
 need(plan.source_hashes[neutralPairedRuntimeSource]===neutralEntry.after);
 await readBeforeNeutralPairedRuntime(neutralPairedRuntimeSource,await readBeforeSharedAlertProvider(neutralPairedRuntimeSource));
 plan.source_hashes[neutralPairedRuntimeSource]=neutralEntry.before;
 for(const [target,additions] of [[plan.source_hashes,neutral.source_additions],[plan.reference_hashes,neutral.reference_additions]]){
  for(const [name,pin] of Object.entries(additions)){
   need(target[name]===pin && sha(earlierTargetScopeSources.get(name)??await readBeforeOrdinaryPairedEnrollment(name))===pin);
   delete target[name];
  }
 }
 delete plan.reference_hashes[neutralPairedRuntimePath];
 need(mapHash(plan.source_hashes)===neutral.baseline_source_map_sha256);
 const dispatchConsent=await dispatchConsentLayer();
 need(plan.reference_hashes[dispatchConsentPath]===dispatchConsentPin &&
      plan.source_provenance.host_wake_dispatch_consent_delta_sha256===dispatchConsentPin &&
      plan.source_provenance.host_wake_dispatch_consent_source_map_sha256===dispatchConsent.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===dispatchConsent.effective_source_map_sha256);
 for(const [target,changes] of [[plan.source_hashes,dispatchConsent.changes],[plan.reference_hashes,dispatchConsent.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(target[name]===change.after);
   await readBeforeDispatchConsent(name,await readBeforeOrdinaryApplePushProduction(name));
   target[name]=change.before;
  }
 }
 delete plan.reference_hashes[dispatchConsentPath];
 need(mapHash(plan.source_hashes)===dispatchConsent.baseline_source_map_sha256);
 const askDJCredentialFence=await askDJCredentialFenceLayer();
 need(plan.reference_hashes[askDJCredentialFencePath]===askDJCredentialFencePin &&
      plan.source_provenance.ask_dj_install_credential_fence_delta_sha256===askDJCredentialFencePin &&
      plan.source_provenance.ask_dj_install_credential_fence_source_map_sha256===askDJCredentialFence.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===askDJCredentialFence.effective_source_map_sha256);
 for(const [name,change] of Object.entries(askDJCredentialFence.changes)){
  need(plan.source_hashes[name]===change.after);
  await readBeforeAskDJCredentialFence(name,await readBeforeOrdinaryApplePushProduction(name));
  plan.source_hashes[name]=change.before;
 }
 delete plan.reference_hashes[askDJCredentialFencePath];
 need(mapHash(plan.source_hashes)===askDJCredentialFence.baseline_source_map_sha256);
 const liveActivityRelay=await liveActivityRelayLayer();
 need(plan.reference_hashes[liveActivityRelayPath]===liveActivityRelayPin &&
      plan.source_provenance.live_activity_relay_delta_sha256===liveActivityRelayPin &&
      plan.source_provenance.live_activity_relay_source_map_sha256===liveActivityRelay.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===liveActivityRelay.effective_source_map_sha256);
 const activityChange=liveActivityRelay.changes[liveActivityRelaySource];
 need(plan.source_hashes[liveActivityRelaySource]===activityChange.after);
 await readBeforeLiveActivityRelay(liveActivityRelaySource,await readBeforeOrdinaryApplePushProduction(liveActivityRelaySource));
 plan.source_hashes[liveActivityRelaySource]=activityChange.before;
 delete plan.reference_hashes[liveActivityRelayPath];
 need(mapHash(plan.source_hashes)===liveActivityRelay.baseline_source_map_sha256);
 const widgetTestFlight=await widgetTestFlightLayer();
 need(plan.reference_hashes[widgetTestFlightPath]===widgetTestFlightPin &&
      plan.source_provenance.native_widget_testflight_delta_sha256===widgetTestFlightPin &&
      plan.source_provenance.native_widget_testflight_source_map_sha256===widgetTestFlight.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===widgetTestFlight.effective_source_map_sha256);
 for(const [name,change] of Object.entries(widgetTestFlight.changes)){
  need(plan.source_hashes[name]===change.after);
  await readBeforeWidgetTestFlight(name,await readBeforeOrdinaryApplePushProduction(name));
  plan.source_hashes[name]=change.before;
 }
 delete plan.reference_hashes[widgetTestFlightPath];
 need(mapHash(plan.source_hashes)===widgetTestFlight.baseline_source_map_sha256);
 const intent=await hostWakeIntentDispatchLayer(), change=intent.changes[hostWakeIntentDispatchSource];
 need(plan.reference_hashes[hostWakeIntentDispatchPath]===hostWakeIntentDispatchPin &&
      plan.source_provenance.host_wake_intent_dispatch_delta_sha256===hostWakeIntentDispatchPin &&
      plan.source_provenance.host_wake_intent_dispatch_source_map_sha256===intent.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===intent.effective_source_map_sha256 &&
      plan.source_hashes[hostWakeIntentDispatchSource]===change.after);
 await readBeforeHostWakeIntentDispatch(hostWakeIntentDispatchSource,await readBeforeDeviceTestPush(hostWakeIntentDispatchSource));
 plan.source_hashes[hostWakeIntentDispatchSource]=change.before;
 delete plan.reference_hashes[hostWakeIntentDispatchPath];
 need(mapHash(plan.source_hashes)===intent.baseline_source_map_sha256);
 const locale=await foundationPushLocaleLayer();
 need(plan.reference_hashes[foundationPushLocalePath]===foundationPushLocalePin &&
      plan.source_provenance.foundation_push_locale_delta_sha256===foundationPushLocalePin &&
      plan.source_provenance.foundation_push_locale_source_map_sha256===locale.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===locale.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,locale.changes],[plan.reference_hashes,locale.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   const raw=await readBeforeHostWakeIntentDispatch(name,await readBeforeOrdinaryPairedEnrollment(name));
   wrangler4164Previous(name,raw,locale);
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[foundationPushLocalePath];
 need(mapHash(plan.source_hashes)===locale.baseline_source_map_sha256);
 const privateMoment=await privateMomentBindingLayer();
 need(plan.reference_hashes[privateMomentBindingPath]===privateMomentBindingPin &&
      plan.source_provenance.private_moment_api_binding_delta_sha256===privateMomentBindingPin &&
      plan.source_provenance.private_moment_api_binding_source_map_sha256===privateMoment.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===privateMoment.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,privateMoment.changes],[plan.reference_hashes,privateMoment.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await readBeforePrivateMomentBinding(name,await readBeforeOrdinaryPairedEnrollment(name));
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[privateMomentBindingPath];
 need(mapHash(plan.source_hashes)===privateMoment.baseline_source_map_sha256);
 const consent=await hostWakeConsentEffectLayer();
 need(plan.reference_hashes[hostWakeConsentEffectPath]===hostWakeConsentEffectPin &&
      plan.source_provenance.host_wake_consent_effect_delta_sha256===hostWakeConsentEffectPin &&
      plan.source_provenance.host_wake_consent_effect_source_map_sha256===consent.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===consent.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,consent.changes],[plan.reference_hashes,consent.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await readBeforeHostWakeConsentEffect(name);
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[hostWakeConsentEffectPath];
 need(mapHash(plan.source_hashes)===consent.baseline_source_map_sha256);
 const capability=await ordinaryPushCapabilityLayer();
 need(plan.reference_hashes[ordinaryPushCapabilityPath]===ordinaryPushCapabilityPin &&
      plan.source_provenance.ordinary_push_receipt_capability_delta_sha256===ordinaryPushCapabilityPin &&
      plan.source_provenance.ordinary_push_receipt_capability_source_map_sha256===capability.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===capability.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,capability.changes],[plan.reference_hashes,capability.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await readBeforeOrdinaryPushCapability(name);
   hashes[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(capability.reference_additions)){
  need(plan.reference_hashes[name]===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[ordinaryPushCapabilityPath];
 need(mapHash(plan.source_hashes)===capability.baseline_source_map_sha256);

 const revocation=await ordinaryPushRevocationLayer();
 need(plan.reference_hashes[ordinaryPushRevocationPath]===ordinaryPushRevocationPin &&
      plan.source_provenance.ordinary_push_revocation_delta_sha256===ordinaryPushRevocationPin &&
      plan.source_provenance.ordinary_push_revocation_source_map_sha256===revocation.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===revocation.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,revocation.changes],[plan.reference_hashes,revocation.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await readBeforeOrdinaryPushRevocation(name);
   hashes[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(revocation.reference_additions)){
  need(plan.reference_hashes[name]===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[ordinaryPushRevocationPath];
 need(mapHash(plan.source_hashes)===revocation.baseline_source_map_sha256);

 const delivery=await applePushDeliveryLayer();
 need(plan.reference_hashes[applePushDeliveryPath]===applePushDeliveryPin &&
      plan.source_provenance.apple_push_delivery_wiring_delta_sha256===applePushDeliveryPin &&
      plan.source_provenance.apple_push_delivery_wiring_source_map_sha256===delivery.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===delivery.effective_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,delivery.changes],[plan.reference_hashes,delivery.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await readBeforeApplePushDelivery(name);
   hashes[name]=change.before;
  }
 }
 for(const [name,pin] of Object.entries(delivery.reference_additions)){
  need(plan.reference_hashes[name]===pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[applePushDeliveryPath];
 need(mapHash(plan.source_hashes)===delivery.baseline_source_map_sha256);
 const watchWidget=await watchWidgetInstallationLayer();
 need(plan.reference_hashes[watchWidgetInstallationPath]===watchWidgetInstallationPin &&
      plan.source_provenance.watch_widget_installation_delta_sha256===watchWidgetInstallationPin &&
      plan.source_provenance.watch_widget_installation_source_map_sha256===watchWidget.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===watchWidget.effective_source_map_sha256);
 for(const [name,change] of Object.entries(watchWidget.changes)){
  need(plan.source_hashes[name]===change.after);
  await readBeforeWatchWidgetInstallation(name);
  plan.source_hashes[name]=change.before;
 }
 delete plan.reference_hashes[watchWidgetInstallationPath];
 need(mapHash(plan.source_hashes)===watchWidget.baseline_source_map_sha256);
 const moment=await appleMomentPlatformLayer(),momentChange=moment.reference_changes[appleMomentPlatformReference];
 need(plan.reference_hashes[appleMomentPlatformPath]===appleMomentPlatformPin &&
      plan.source_provenance.apple_moment_platform_delta_sha256===appleMomentPlatformPin &&
      plan.reference_hashes[appleMomentPlatformReference]===momentChange.after);
 await appleMomentPlatformPrevious(appleMomentPlatformReference,await readBeforeApplePushDelivery(appleMomentPlatformReference));
 plan.reference_hashes[appleMomentPlatformReference]=momentChange.before;
 delete plan.reference_hashes[appleMomentPlatformPath];
 const privateReply=await privateAskDJReplyLayer();
 need(plan.reference_hashes[privateAskDJReplyPath]===privateAskDJReplyPin&&
      plan.source_provenance.private_ask_dj_reply_delta_sha256===privateAskDJReplyPin&&
      plan.source_provenance.private_ask_dj_reply_source_map_sha256===privateReply.effective_source_map_sha256&&
      mapHash(plan.source_hashes)===privateReply.effective_source_map_sha256);
 for (const [hashes,changes] of [[plan.source_hashes,privateReply.changes],[plan.reference_hashes,privateReply.reference_changes]]) {
  for (const [name,change] of Object.entries(changes)) {
   need(hashes[name]===change.after);
   await privateAskDJReplyPrevious(name,await appleMomentPlatformPrevious(name,await readBeforeWatchWidgetInstallation(name)),privateReply);
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[privateAskDJReplyPath];
 need(mapHash(plan.source_hashes)===privateReply.baseline_source_map_sha256);
 const npmDependency=await npmDependencyLayer();
 need(plan.reference_hashes[npmDependencyPath]===npmDependencyPin&&
      plan.source_provenance.npm_dependency_delta_sha256===npmDependencyPin&&
      plan.source_provenance.npm_dependency_source_map_sha256===npmDependency.effective_source_map_sha256&&
      mapHash(plan.source_hashes)===npmDependency.effective_source_map_sha256);
 const dependencyProofRaw=await readFile(join(repo,npmDependencyProvenance));
 const dependencyProof=JSON.parse(dependencyProofRaw);
 need(sha(dependencyProofRaw)===npmDependency.reference_additions[npmDependencyProvenance]&&
      plan.reference_hashes[npmDependencyProvenance]===sha(dependencyProofRaw));
 for(const [hashes,changes] of [[plan.source_hashes,npmDependency.changes],[plan.reference_hashes,npmDependency.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   wrangler4164Previous(name,await privateAskDJReplyPrevious(name,await appleMomentPlatformPrevious(name,await readBeforeWatchWidgetInstallation(name)),privateReply),npmDependency);
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[npmDependencyPath];
 delete plan.reference_hashes[npmDependencyProvenance];
 need(mapHash(plan.source_hashes)===npmDependency.baseline_source_map_sha256);
 const mac=await macWidgetLayer();
 need(plan.reference_hashes[macWidgetPath]===macWidgetPin &&
      plan.source_provenance.native_macos_widget_delta_sha256===macWidgetPin &&
      plan.source_provenance.native_macos_widget_source_map_sha256===mac.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===mac.effective_source_map_sha256);
 for (const [hashes,changes] of [[plan.source_hashes,mac.changes],[plan.reference_hashes,mac.reference_changes]]) {
  for (const [name,change] of Object.entries(changes)) {
   need(hashes[name]===change.after);
   await macWidgetPrevious(name,await readBeforeWatchWidgetInstallation(name));
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[macWidgetPath];
 need(mapHash(plan.source_hashes)===mac.baseline_source_map_sha256);
 const rotation=await alertRotationLayer();
 need(plan.reference_hashes[alertRotationPath]===alertRotationPin &&
      plan.source_provenance.alert_token_rotation_delta_sha256===alertRotationPin &&
      plan.source_provenance.alert_token_rotation_source_map_sha256===rotation.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===rotation.effective_source_map_sha256);
 for (const [hashes,changes] of [[plan.source_hashes,rotation.changes],[plan.reference_hashes,rotation.reference_changes]]) {
  for (const [name,change] of Object.entries(changes)) {
   need(hashes[name]===change.after);
   await alertRotationPrevious(name,await readBeforeWatchWidgetInstallation(name));
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[alertRotationPath];
 need(mapHash(plan.source_hashes)===rotation.baseline_source_map_sha256);
 const widget=await widgetAdmissionLayer();
 need(plan.reference_hashes[widgetAdmissionPath]===widgetAdmissionPin &&
      plan.source_provenance.native_widget_continuous_admission_delta_sha256===widgetAdmissionPin &&
      plan.source_provenance.native_widget_continuous_admission_source_map_sha256===widget.effective_source_map_sha256 &&
      mapHash(plan.source_hashes)===widget.effective_source_map_sha256);
 for (const [hashes,changes] of [[plan.source_hashes,widget.changes],[plan.reference_hashes,widget.reference_changes]]) {
  for (const [name,change] of Object.entries(changes)) {
   need(hashes[name]===change.after);
   await widgetAdmissionPrevious(name,await readBeforeWatchWidgetInstallation(name));
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[widgetAdmissionPath];
 need(mapHash(plan.source_hashes)===widget.baseline_source_map_sha256);
 const push = await applePushRoutingLayer();
 need(plan.reference_hashes[applePushRoutingPath] === applePushRoutingPin &&
      publishedPlan.source_provenance.apple_push_routing_delta_sha256 === applePushRoutingPin &&
      publishedPlan.source_provenance.apple_push_routing_source_map_sha256 === push.effective_source_map_sha256 &&
      mapHash(plan.source_hashes) === push.effective_source_map_sha256);
 for (const [name,change] of Object.entries(push.changes)) {
  need(plan.source_hashes[name] === change.after);
  await applePushRoutingPrevious(name,await privateAskDJReplyPrevious(name,await readBeforeWatchWidgetInstallation(name),privateReply));
  plan.source_hashes[name] = change.before;
 }
 for (const [name,pin] of Object.entries(push.reference_additions)) {
  need(plan.reference_hashes[name] === pin && sha(await readBeforeWatchWidgetInstallation(name)) === pin);
  delete plan.reference_hashes[name];
 }
 delete plan.reference_hashes[applePushRoutingPath];
 need(mapHash(plan.source_hashes) === push.baseline_source_map_sha256);
 const supported = await supportedBuildsLayer();
 need(publishedPlan.reference_hashes[supportedBuildsPath] === supportedBuildsPin &&
      publishedPlan.source_provenance.native_ios_supported_builds_delta_sha256 === supportedBuildsPin &&
      publishedPlan.source_provenance.native_ios_supported_builds_source_map_sha256 === supported.effective_source_map_sha256 &&
      supported.effective_source_map_sha256 === mapHash(plan.source_hashes));
 for (const [hashes, changes] of [[plan.source_hashes, supported.changes], [plan.reference_hashes, supported.reference_changes]]) {
  for (const [name, change] of Object.entries(changes)) {
   need(hashes[name] === change.after);
   await supportedBuildsPrevious(name, await widgetAdmissionPrevious(name, await readBeforeWatchWidgetInstallation(name)));
   hashes[name] = change.before;
  }
 }
 delete plan.reference_hashes[supportedBuildsPath];
 const wrangler4164SourceMap = mapHash(plan.source_hashes);
 need(wrangler4164SourceMap === supported.baseline_source_map_sha256);
 for(const [hashes,changes] of [[plan.source_hashes,wrangler4164.changes],[plan.reference_hashes,wrangler4164.reference_changes]]){
  for(const [name,change] of Object.entries(changes)){
   need(hashes[name]===change.after);
   await historicalRead(join(repo,name),wrangler4164);
   hashes[name]=change.before;
  }
 }
 delete plan.reference_hashes[wrangler4164Path];
 delete plan.reference_hashes[wrangler4164Provenance];
 delete plan.reference_hashes['qualification/rendezvous/compatible-runtime-dependency-provenance-v7.json'];
 const wrangler4164PreviousSources={...plan.source_hashes};
 need(mapHash(wrangler4164PreviousSources)===wrangler4164.baseline_source_map_sha256&&
  wrangler4164SourceMap===wrangler4164.effective_source_map_sha256&&
  publishedPlan.source_provenance.wrangler_4164_delta_sha256===wrangler4164Pin&&
  publishedPlan.source_provenance.wrangler_4164_source_map_sha256===wrangler4164.effective_source_map_sha256);
 for(const[name,c]of Object.entries(policy40533.changes)){need(plan.source_hashes[name]===c.after);plan.source_hashes[name]=c.before;}
 for(const[name,c]of Object.entries(policy40533.reference_changes)){need(plan.reference_hashes[name]===c.after);plan.reference_hashes[name]=c.before;}
 for(const[name,pin]of Object.entries(policy40533.reference_additions)){need(plan.reference_hashes[name]===pin);delete plan.reference_hashes[name];}
 const uniquePublishedSources={...plan.source_hashes};
 for(const[name,c]of Object.entries(unique.changes)){need(plan.source_hashes[name]===c.after);plan.source_hashes[name]=c.before;}
 for(const[name,pin]of Object.entries(unique.additions)){need(plan.source_hashes[name]===pin);delete plan.source_hashes[name];}
 for(const[name,c]of Object.entries(unique.reference_changes)){need(plan.reference_hashes[name]===c.after);plan.reference_hashes[name]=c.before;}
 const ackPublishedSources={...plan.source_hashes};
 for(const[name,c]of Object.entries(ack.changes)){need(plan.source_hashes[name]===c.after);plan.source_hashes[name]=c.before;}
 for(const[name,c]of Object.entries(ack.reference_changes)){need(plan.reference_hashes[name]===c.after);plan.reference_hashes[name]=c.before;}
 const counterPublishedSources={...plan.source_hashes};
 for(const[name,c]of Object.entries(counter.changes)){need(plan.source_hashes[name]===c.after);plan.source_hashes[name]=c.before;}
 for(const[name,c]of Object.entries(counter.reference_changes)){need(plan.reference_hashes[name]===c.after);plan.reference_hashes[name]=c.before;}
 for(const[name,c]of Object.entries(native.reference_changes)){need(plan.reference_hashes[name]===c.after);plan.reference_hashes[name]=c.before;}

 const rootPath='docs/rendezvous/closed-enrollment-service-product-observations-v2.json';
 const rootRaw=await readFile(join(repo,rootPath));
 need(plan.reference_hashes[rootPath]===sha(rootRaw));
 const root=JSON.parse(rootRaw);
 // Retain both historical proofs and exact separately validated deltas.
 // No current checkout/JSON may replace an original proof or authorize native.
 const delta=preparation.qualification_workflow_delta;
 need(delta&&Object.keys(delta).join(',')==='.github/workflows/ci-cd.yml');
 const closedPath='docs/rendezvous/host-wake-closed-root-source-delta-v1.json';
 const closedRaw=await readFile(join(repo,closedPath)),provenance=preparation.source_provenance;
 need(plan.reference_hashes[closedPath]===sha(closedRaw)&&sha(closedRaw)===provenance.closed_receiving_root_delta_sha256);
 const closed=JSON.parse(closedRaw);
 need(closed.scope==='EXACT_CLOSED_RECEIVING_ROOT_SOURCE_DELTA_NOT_ACTIVATION'&&closed.public_activation_allowed===false);
 need(closed.baseline_source_map_sha256===provenance.qualified_source_map_sha256&&closed.effective_source_map_sha256===provenance.closed_receiving_root_source_map_sha256);
 const retentionPath='docs/rendezvous/active-ci-retention-source-delta-v1.json',retentionRaw=await readFile(join(repo,retentionPath));
 need(plan.reference_hashes[retentionPath]===sha(retentionRaw)&&sha(retentionRaw)===provenance.active_ci_retention_delta_sha256);
 const retention=JSON.parse(retentionRaw);
 need(retention.scope==='EXACT_ACTIVE_CI_RETENTION_SOURCE_ONLY_NOT_RUNTIME'&&retention.public_activation_allowed===false);
 need(retention.baseline_source_map_sha256===closed.effective_source_map_sha256&&retention.effective_source_map_sha256===provenance.active_ci_retention_source_map_sha256);
 const categoryPath='docs/rendezvous/native-first-category-source-delta-v1.json',categoryRaw=await readFile(join(repo,categoryPath));
 need(plan.reference_hashes[categoryPath]===sha(categoryRaw)&&sha(categoryRaw)===provenance.native_first_category_delta_sha256);
 const category=JSON.parse(categoryRaw);need(category.scope==='EXACT_PRIVATE_FIRST_CATEGORY_SOURCE_NOT_ACTIVATION'&&category.public_activation_allowed===false);
 need(category.baseline_source_map_sha256===retention.effective_source_map_sha256&&category.effective_source_map_sha256===provenance.native_first_category_source_map_sha256);
 const mountPath='docs/rendezvous/private-receiving-mount-source-delta-v1.json',mountRaw=await readFile(join(repo,mountPath));
 need(plan.reference_hashes[mountPath]===sha(mountRaw)&&sha(mountRaw)===provenance.private_receiving_mount_delta_sha256);
 const mount=JSON.parse(mountRaw);need(mount.scope==='EXACT_PRIVATE_RECEIVING_MOUNT_NOT_EFFECT_AUTHORIZATION'&&mount.private_http_mount_selected===true&&mount.production_effect_authorized===false);
 need(mount.baseline_source_map_sha256===category.effective_source_map_sha256&&mount.effective_source_map_sha256===provenance.private_receiving_mount_source_map_sha256);
 const dependencyPath='docs/rendezvous/pkijs-wrangler-dependency-refresh-source-delta-v1.json',dependencyRaw=await readFile(join(repo,dependencyPath));
 need(plan.reference_hashes[dependencyPath]===sha(dependencyRaw)&&sha(dependencyRaw)===provenance.dependency_refresh_delta_sha256);
 const dependency=JSON.parse(dependencyRaw);need(dependency.scope==='EXACT_PKIJS_WRANGLER_DEPENDENCY_REFRESH_NOT_ACTIVATION'&&dependency.public_activation_allowed===false&&dependency.production_effect_authorized===false);
 need(dependency.baseline_source_map_sha256===mount.effective_source_map_sha256&&dependency.effective_source_map_sha256===provenance.dependency_refresh_source_map_sha256);
 const watchPath='docs/rendezvous/watch-topic-source-delta-v1.json',watchRaw=await readFile(join(repo,watchPath));
 need(plan.reference_hashes[watchPath]===sha(watchRaw)&&sha(watchRaw)===provenance.watch_topic_delta_sha256);
 const watch=JSON.parse(watchRaw);need(watch.scope==='EXACT_WATCH_TOPIC_ALIGNMENT_NOT_ACTIVATION'&&watch.public_activation_allowed===false&&watch.production_effect_authorized===false);
 need(watch.baseline_source_map_sha256===dependency.effective_source_map_sha256&&watch.effective_source_map_sha256===provenance.watch_topic_source_map_sha256);
 const receiptPath='docs/rendezvous/watch-registration-receipt-source-delta-v1.json',receiptRaw=await readFile(join(repo,receiptPath));
 need(plan.reference_hashes[receiptPath]===sha(receiptRaw)&&sha(receiptRaw)===provenance.watch_registration_receipt_delta_sha256);
 const receipt=JSON.parse(receiptRaw);need(receipt.scope==='EXACT_WATCH_REGISTRATION_RECEIPT_NOT_ACTIVATION'&&receipt.public_activation_allowed===false&&receipt.production_effect_authorized===false);
 need(receipt.baseline_source_map_sha256===watch.effective_source_map_sha256&&receipt.effective_source_map_sha256===provenance.watch_registration_receipt_source_map_sha256);
 const releaseRetentionPath='docs/rendezvous/release-ci-retention-source-delta-v1.json',releaseRetentionRaw=await readFile(join(repo,releaseRetentionPath));
 need(plan.reference_hashes[releaseRetentionPath]===sha(releaseRetentionRaw)&&sha(releaseRetentionRaw)===provenance.release_ci_retention_delta_sha256);
 const releaseRetention=JSON.parse(releaseRetentionRaw);need(releaseRetention.scope==='EXACT_RELEASE_CI_RETENTION_SOURCE_ONLY_NOT_RUNTIME'&&releaseRetention.public_activation_allowed===false);
 need(releaseRetention.baseline_source_map_sha256===receipt.effective_source_map_sha256&&releaseRetention.effective_source_map_sha256===provenance.release_ci_retention_source_map_sha256);
 const bindingsPath='docs/rendezvous/closed-production-bindings-source-delta-v1.json';
 const bindingsRaw=await readFile(join(repo,bindingsPath));
 need(plan.reference_hashes[bindingsPath]===sha(bindingsRaw)&&sha(bindingsRaw)===provenance.closed_production_bindings_delta_sha256);
 const bindings=JSON.parse(bindingsRaw);
 need(bindings.scope==='EXACT_CLOSED_PRODUCTION_BINDINGS_SOURCE_ONLY'&&bindings.public_activation_allowed===false&&bindings.production_effect_authorized===false);
 need(bindings.baseline_source_map_sha256===releaseRetention.effective_source_map_sha256&&bindings.effective_source_map_sha256===provenance.closed_production_bindings_source_map_sha256);
 const toolchainPath='docs/rendezvous/toolchain-development-dependency-refresh-v1.json';
 const toolchainRaw=await readFile(join(repo,toolchainPath));
 need(plan.reference_hashes[toolchainPath]===sha(toolchainRaw)&&sha(toolchainRaw)===provenance.toolchain_refresh_delta_sha256);
 const toolchain=JSON.parse(toolchainRaw);
 need(toolchain.scope==='EXACT_TOOLCHAIN_AND_DEVELOPMENT_DEPENDENCY_REFRESH_NOT_ACTIVATION'&&toolchain.public_activation_allowed===false);
 need(toolchain.baseline_source_map_sha256===bindings.effective_source_map_sha256&&toolchain.effective_source_map_sha256===provenance.toolchain_refresh_source_map_sha256);
 const toolchainFiles=["package-lock.json","package.json","scripts/qualify_rendezvous_product_build.mjs"];
 need(Object.keys(toolchain.changes).length===toolchainFiles.length&&toolchainFiles.every(name=>Object.hasOwn(toolchain.changes,name)&&Object.hasOwn(root.source_hashes,name)));
 const maintenancePath='docs/rendezvous/api-maintenance-source-delta-v1.json';
 const maintenanceRaw=await readFile(join(repo,maintenancePath));
 need(plan.reference_hashes[maintenancePath]===sha(maintenanceRaw)&&sha(maintenanceRaw)===provenance.api_maintenance_delta_sha256);
 const maintenance=JSON.parse(maintenanceRaw);
 need(maintenance.scope==='EXACT_API_MAINTENANCE_SOURCE_ONLY_NOT_ACTIVATION'&&maintenance.public_activation_allowed===false);
 need(maintenance.baseline_source_map_sha256===toolchain.effective_source_map_sha256&&maintenance.effective_source_map_sha256===provenance.api_maintenance_source_map_sha256);
 const maintenanceFiles=["src/auth.ts","src/handlers/install.ts","src/messages.ts","src/repositories/installTokens.ts","src/repositories/registrations.ts"];
 need(Object.keys(maintenance.changes).length===maintenanceFiles.length&&maintenanceFiles.every(name=>Object.hasOwn(maintenance.changes,name)&&Object.hasOwn(root.source_hashes,name)));
 const stablePath='docs/rendezvous/stable-api-release-source-delta-v1.json';
 const stableRaw=await readFile(join(repo,stablePath));
 need(plan.reference_hashes[stablePath]===sha(stableRaw)&&sha(stableRaw)===provenance.stable_release_delta_sha256);
 const stable=JSON.parse(stableRaw);
 need(stable.scope==='EXACT_STABLE_API_RELEASE_METADATA_NOT_ACTIVATION'&&stable.public_activation_allowed===false);
 need(stable.baseline_source_map_sha256===maintenance.effective_source_map_sha256&&stable.effective_source_map_sha256===provenance.stable_release_source_map_sha256);
 const stableFiles=["package-lock.json","package.json","scripts/qualify_rendezvous_product_build.mjs","src/releaseMetadata.ts"];
 need(Object.keys(stable.changes).length===stableFiles.length&&stableFiles.every(name=>Object.hasOwn(stable.changes,name)&&Object.hasOwn(root.source_hashes,name)));
 const erasurePath='docs/rendezvous/push-erasure-source-delta-v1.json';
 const erasureRaw=await readFile(join(repo,erasurePath));
 need(plan.reference_hashes[erasurePath]===sha(erasureRaw)&&sha(erasureRaw)===provenance.push_erasure_delta_sha256);
 const erasure=JSON.parse(erasureRaw);
 need(erasure.scope==='EXACT_PUSH_ERASURE_SOURCE_NOT_RENDEZVOUS_ACTIVATION'&&erasure.public_activation_allowed===false);
 need(erasure.baseline_source_map_sha256===stable.effective_source_map_sha256&&erasure.effective_source_map_sha256===provenance.push_erasure_source_map_sha256);
 const keyAddressPath='docs/rendezvous/shared-key-address-delta-v1.json';
 const keyAddressRaw=await readFile(join(repo,keyAddressPath));
 need(plan.reference_hashes[keyAddressPath]===sha(keyAddressRaw)&&sha(keyAddressRaw)===provenance.shared_key_address_delta_sha256);
 const keyAddress=JSON.parse(keyAddressRaw);
 need(keyAddress.scope==='EXACT_SHARED_KEY_ADDRESS_DERIVATION_NOT_ACTIVATION'&&keyAddress.public_activation_allowed===false);
 need(keyAddress.baseline_source_map_sha256===erasure.effective_source_map_sha256&&keyAddress.effective_source_map_sha256===provenance.shared_key_address_source_map_sha256);
 const testFlightPath='docs/rendezvous/testflight-release-source-delta-v1.json';
 const testFlightRaw=await readFile(join(repo,testFlightPath));
 need(plan.reference_hashes[testFlightPath]===sha(testFlightRaw)&&sha(testFlightRaw)===provenance.testflight_profile_delta_sha256);
 const testFlight=JSON.parse(testFlightRaw);
 need(testFlight.scope==='EXACT_TESTFLIGHT_RELEASE_PROFILE_NOT_ACTIVATION'&&testFlight.public_activation_allowed===false);
 need(testFlight.baseline_source_map_sha256===keyAddress.effective_source_map_sha256&&testFlight.effective_source_map_sha256===provenance.testflight_profile_source_map_sha256);
 const publicTrialPath='docs/rendezvous/public-testflight-trial-source-delta-v1.json';
 const publicTrialRaw=await readFile(join(repo,publicTrialPath));
 need(plan.reference_hashes[publicTrialPath]===sha(publicTrialRaw)&&sha(publicTrialRaw)===provenance.public_trial_delta_sha256);
 const publicTrial=JSON.parse(publicTrialRaw);
 need(publicTrial.scope==='PUBLIC_TESTFLIGHT_TRIAL_CONFIGURED_NOT_DEPLOYED');
 need(publicTrial.baseline_source_map_sha256===testFlight.effective_source_map_sha256&&publicTrial.effective_source_map_sha256===provenance.public_trial_source_map_sha256);
 const alwaysOnPath='docs/rendezvous/always-on-testflight-source-delta-v1.json';
 const alwaysOnRaw=await readFile(join(repo,alwaysOnPath));
 need(plan.reference_hashes[alwaysOnPath]===sha(alwaysOnRaw)&&sha(alwaysOnRaw)===provenance.always_on_testflight_delta_sha256);
 const alwaysOn=JSON.parse(alwaysOnRaw);
 need(alwaysOn.scope==='PUBLIC_TESTFLIGHT_ALWAYS_ON_SOURCE_NOT_DEPLOYED');
 need(alwaysOn.baseline_source_map_sha256===publicTrial.effective_source_map_sha256&&alwaysOn.effective_source_map_sha256===provenance.always_on_testflight_source_map_sha256);
 const wranglerPath='docs/rendezvous/wrangler-4160-toolchain-source-delta-v1.json';
 const wranglerRaw=await readFile(join(repo,wranglerPath));
 need(plan.reference_hashes[wranglerPath]===sha(wranglerRaw)&&sha(wranglerRaw)===provenance.wrangler_4160_delta_sha256);
 const wrangler=JSON.parse(wranglerRaw);
 need(wrangler.scope==='EXACT_WRANGLER_4160_TOOLCHAIN_REFRESH_NOT_ACTIVATION'&&wrangler.public_activation_allowed===false);
 need(wrangler.baseline_source_map_sha256===alwaysOn.effective_source_map_sha256&&wrangler.effective_source_map_sha256===provenance.wrangler_4160_source_map_sha256);
 const governancePath='docs/rendezvous/org-governance-source-delta-v1.json';
 const governanceRaw=await readFile(join(repo,governancePath));
 need(plan.reference_hashes[governancePath]===sha(governanceRaw)&&sha(governanceRaw)===provenance.org_governance_delta_sha256);
 const governance=JSON.parse(governanceRaw);
 need(governance.scope==='EXACT_ORGANIZATION_GOVERNANCE_SOURCE_ONLY_NOT_ACTIVATION'&&governance.public_activation_allowed===false&&governance.production_effect_authorized===false);
 need(governance.baseline_source_map_sha256===wrangler.effective_source_map_sha256&&governance.effective_source_map_sha256===provenance.org_governance_source_map_sha256);
 const transitionPath='docs/rendezvous/core-governance-transition-source-delta-v1.json';
 const transitionRaw=await readFile(join(repo,transitionPath));
 need(plan.reference_hashes[transitionPath]===sha(transitionRaw)&&sha(transitionRaw)===provenance.core_governance_transition_delta_sha256);
 const transition=JSON.parse(transitionRaw);
 need(transition.scope==='EXACT_CORE_GOVERNANCE_WORKFLOW_TRANSITION_NOT_ACTIVATION'&&transition.public_activation_allowed===false&&transition.production_effect_authorized===false);
 need(transition.baseline_source_map_sha256===governance.effective_source_map_sha256&&transition.effective_source_map_sha256===provenance.core_governance_transition_source_map_sha256);
 const guardPath='docs/rendezvous/api-guard-reference-source-delta-v1.json';
 const guardRaw=await readFile(join(repo,guardPath));
 need(sha(guardRaw)==='a8ab1f34ef94c7c2ea44095d0b990b1d8ce25a59956aef83d32fda06aa38b32a'&&plan.reference_hashes[guardPath]===sha(guardRaw)&&provenance.api_guard_reference_delta_sha256===sha(guardRaw));
 const guard=JSON.parse(guardRaw),guardManifests=['coordinator/installation-principal/source-manifest.json','coordinator/principal-possession/source-manifest.json'];
 need(Object.keys(guard).sort().join(',')==='guard,manifest_changes,production_effect_authorized,public_activation_allowed,schema_version,scope'&&guard.schema_version===1&&guard.scope==='EXACT_API_GUARD_REFERENCE_SOURCE_ONLY_NOT_ACTIVATION'&&guard.public_activation_allowed===false&&guard.production_effect_authorized===false);
 need(Object.keys(guard.manifest_changes).sort().join(',')===guardManifests.join(',')&&Object.keys(guard.guard).sort().join(',')==='after,before,path');
 need(guard.guard.path==='scripts/check_reusable_workflow_refs.sh'&&guard.guard.before==='dd4f8093413999259d55bf950c2237f72d3e459bea0c43fae380b6774b8834b5'&&guard.guard.after==='6b127d78cfdfbcc65669ab43d2ab1967371cb9e136c691d882bf102adf68149c'&&sha(await readFile(join(repo,guard.guard.path)))===guard.guard.after);
 const orgReleasePath='docs/rendezvous/api-org-only-release-source-delta-v1.json';
 const orgReleaseRaw=await readFile(join(repo,orgReleasePath));
 need(sha(orgReleaseRaw)==='9cdcbdcf78e1990adb86daa388feed9bc4f92a40b3140dddce05acf61bd16e00'&&plan.reference_hashes[orgReleasePath]===sha(orgReleaseRaw)&&provenance.api_org_release_delta_sha256===sha(orgReleaseRaw));
 const orgRelease=JSON.parse(orgReleaseRaw),orgReleaseFiles=['.github/workflows/api-worker-post-deployment-smoke.yml','.github/workflows/deploy-api-worker.yml'];
 need(Object.keys(orgRelease).sort().join(',')==='production_effect_authorized,public_activation_allowed,reference_changes,schema_version,scope'&&orgRelease.schema_version===1&&orgRelease.scope==='EXACT_API_ORG_ONLY_RELEASE_SOURCE_NOT_ACTIVATION'&&orgRelease.public_activation_allowed===false&&orgRelease.production_effect_authorized===false);
 need(JSON.stringify(Object.keys(orgRelease.reference_changes).sort())===JSON.stringify(orgReleaseFiles));
 const identityPath='docs/rendezvous/api-core-identity-source-delta-v1.json';
 const identityRaw=await readFile(join(repo,identityPath));
 need(sha(identityRaw)==='dc2ef35dd624d60efb99b3048e3617bc214578e57449dc9e2a73e8901719e2ab'&&plan.reference_hashes[identityPath]===sha(identityRaw)&&provenance.api_core_identity_delta_sha256===sha(identityRaw));
 const identity=JSON.parse(identityRaw);
 need(identity.scope==='EXACT_API_CORE_IDENTITY_SOURCE_ONLY_NOT_ACTIVATION'&&identity.public_activation_allowed===false&&identity.production_effect_authorized===false);
 const authorityPath='docs/rendezvous/api-org-core-authority-source-delta-v1.json';
 const authorityRaw=await readFile(join(repo,authorityPath));
 need(sha(authorityRaw)==='a4a87feb002f94f8a8db3afe3414372ea51ae11b04dd7167f0f832d4c1967de1'&&plan.reference_hashes[authorityPath]===sha(authorityRaw)&&provenance.api_org_core_authority_delta_sha256===sha(authorityRaw));
 const authority=JSON.parse(authorityRaw);
 need(Object.keys(authority).sort().join(',')==='production_effect_authorized,public_activation_allowed,reference_changes,schema_version,scope'&&authority.schema_version===1&&authority.scope==='EXACT_API_ORGANIZATION_CORE_AUTHORITY_NOT_ACTIVATION'&&authority.public_activation_allowed===false&&authority.production_effect_authorized===false&&JSON.stringify(Object.keys(authority.reference_changes).sort())===JSON.stringify(orgReleaseFiles));
 for(const name of orgReleaseFiles){const c=orgRelease.reference_changes[name],a=authority.reference_changes[name],current=await historicalRead(join(repo,name),wrangler4164,'utf8'),oldNames="['pcvantol/djconnect', 'djconnect-music-dj/djconnect']",newNames="['djconnect-music-dj/djconnect']";need(Object.keys(c).sort().join(',')==='after,before'&&c.before===identity.reference_changes[name].after&&Object.keys(a).sort().join(',')==='after,before'&&a.before===c.after&&current.split(newNames).length===2&&sha(Buffer.from(current.replace(newNames,oldNames)))===a.before&&sha(Buffer.from(current))===a.after&&plan.reference_hashes[name]===a.after);}
 const summaryPath='docs/rendezvous/api-governance-summary-pin-source-delta-v1.json';
 const summaryRaw=await readFile(join(repo,summaryPath));
 need(sha(summaryRaw)==='15a78327a997ada80926e8443715787951b2a18967a7ddaac90fa373cd6efd32'&&plan.reference_hashes[summaryPath]===sha(summaryRaw)&&provenance.api_governance_summary_pin_delta_sha256===sha(summaryRaw));
 const summary=JSON.parse(summaryRaw);
 need(Object.keys(summary).sort().join(',')==='manifest_changes,production_effect_authorized,public_activation_allowed,schema_version,scope,workflow_changes'&&summary.schema_version===1&&summary.scope==='EXACT_API_GOVERNANCE_SUMMARY_PIN_SOURCE_ONLY_NOT_ACTIVATION'&&summary.public_activation_allowed===false&&summary.production_effect_authorized===false);
 const canonicalPath='docs/rendezvous/api-canonical-workflow-pin-reset-v1.json',canonicalRaw=await readFile(join(repo,canonicalPath));
 need(sha(canonicalRaw)==='56fde11218670c5e22d23e9fe43eac373cec36e80501eafb563cf668f8369c8e'&&plan.reference_hashes[canonicalPath]===sha(canonicalRaw)&&provenance.canonical_workflow_pin_reset_sha256===sha(canonicalRaw));
 const canonical=JSON.parse(canonicalRaw);
 need(Object.keys(canonical).sort().join(',')==='consumed_blobs,manifest_changes,new_pin,old_pin,production_effect_authorized,public_activation_allowed,schema_version,scope,workflow_changes'&&canonical.schema_version===1&&canonical.scope==='EXACT_CANONICAL_WORKFLOW_PIN_RESET_NOT_ACTIVATION'&&canonical.old_pin==='4025a68add8ba98f1f2e0307d7f3998e45c0d9ef'&&canonical.new_pin==='ef8fe39c66689822887fee3720c7500eaa76955a'&&canonical.public_activation_allowed===false&&canonical.production_effect_authorized===false);
 const canonicalPrevious=(name,raw)=>{
  const change=canonical.workflow_changes[name]||canonical.manifest_changes[name];if(!change)return raw;
  need(sha(Buffer.from(raw))===change.after);
  if(canonical.workflow_changes[name]){
   need(Object.keys(change).sort().join(',')==='after,before,replacements'&&Number.isInteger(change.replacements)&&[1,2].includes(change.replacements));
   const before='@'+canonical.old_pin,after='@'+canonical.new_pin;
   need(raw.split(after).length===change.replacements+1&&!raw.includes(before));raw=raw.split(after).join(before);
  }else{
   need(Object.keys(change).sort().join(',')==='after,before,replacements'&&Array.isArray(change.replacements));const seen=new Set();
   for(const item of change.replacements){const pin=canonical.workflow_changes[item.input];need(Object.keys(item).sort().join(',')==='after,before,input'&&pin&&!seen.has(item.input));seen.add(item.input);const before=JSON.stringify(item.input)+': '+JSON.stringify(pin.before),after=JSON.stringify(item.input)+': '+JSON.stringify(pin.after);need(item.before===before&&item.after===after&&raw.split(after).length===2);raw=raw.replace(after,before);}
  }
  need(sha(Buffer.from(raw))===change.before);return raw;
 };
 const delta41Path='docs/rendezvous/api-4-1-org-policy-source-delta-v1.json',delta41Raw=await readFile(join(repo,delta41Path));
 need(sha(delta41Raw)==='91645102ead4fa549b1b71c5d131516ea14b3024c9213518e27bb1aeee01e010'&&plan.reference_hashes[delta41Path]===sha(delta41Raw)&&provenance.api_41_org_policy_source_delta_sha256===sha(delta41Raw));
 const delta41=JSON.parse(delta41Raw),delta41Workflows=[".github/workflows/ci-cd.yml", ".github/workflows/codeql.yml", ".github/workflows/host-app-wake-receiving.yml", ".github/workflows/host-app-wake-source.yml", ".github/workflows/installation-principal-data.yml", ".github/workflows/installation-registry-transactions.yml", ".github/workflows/native-proof-data-journal.yml", ".github/workflows/native-proof-transcript.yml", ".github/workflows/post-merge-release-evidence.yml", ".github/workflows/principal-possession-data.yml", ".github/workflows/push-coordinator-source.yml", ".github/workflows/reusable-workflow-guard.yml", ".github/workflows/rich-delivery-adapter.yml", ".github/workflows/rich-session-data-profile.yml", ".github/workflows/semgrep.yml", ".github/workflows/surface-enrollment-source.yml", ".github/workflows/trusted-delivery.yml", ".github/workflows/watch-moment-alert-source.yml", ".github/workflows/widget-first-key-source.yml", ".github/workflows/worker-do-registry-source.yml"],delta41Versions=["package-lock.json", "package.json", "scripts/qualify_rendezvous_product_build.mjs", "src/releaseMetadata.ts"];
 need(Object.keys(delta41).sort().join(',')==='production_effect_authorized,public_activation_allowed,schema_version,scope,version_source_changes,workflow_changes'&&delta41.schema_version===1&&delta41.scope==='EXACT_API_4_1_ORGANIZATION_PIN_SOURCE_ONLY_NOT_ACTIVATION'&&delta41.public_activation_allowed===false&&delta41.production_effect_authorized===false);
 need(JSON.stringify(Object.keys(delta41.workflow_changes).sort())===JSON.stringify(delta41Workflows)&&JSON.stringify(Object.keys(delta41.version_source_changes).sort())===JSON.stringify(delta41Versions));
 need(JSON.stringify(Object.keys(canonical.workflow_changes).sort())===JSON.stringify(delta41Workflows));
 const delta41Previous={};
 for(const [name,change] of Object.entries(delta41.workflow_changes)){
  need(Object.keys(change).sort().join(',')==='after,before,replacements'&&Array.isArray(change.replacements)&&change.replacements.length>0);
  let current=canonicalPrevious(name,await historicalRead(join(repo,name),wrangler4164,'utf8'));need(sha(Buffer.from(current))===change.after);
  for(const item of change.replacements){need(Object.keys(item).sort().join(',')==='after,before'&&typeof item.before==='string'&&typeof item.after==='string'&&item.before!==item.after&&current.split(item.after).length===2);current=current.replace(item.after,item.before);}
  need(sha(Buffer.from(current))===change.before);delta41Previous[name]=current;
 }
 for(const [name,change] of Object.entries(delta41.version_source_changes))need(Object.keys(change).sort().join(',')==='after,before'&&sha(await historicalRead(join(repo,name),wrangler4164))===change.after);
 const manifest41Path='docs/rendezvous/api-4-1-manifest-refresh-delta-v1.json',manifest41Raw=await readFile(join(repo,manifest41Path));
 need(sha(manifest41Raw)==='339f9911e7dcd8a7a5d6aaca6edba4dd574261318faf24647aa228429b40f760'&&plan.reference_hashes[manifest41Path]===sha(manifest41Raw)&&provenance.api_41_manifest_refresh_delta_sha256===sha(manifest41Raw));
 const manifest41=JSON.parse(manifest41Raw),manifest41Files=['coordinator/host-app-wake-receiving/runtime/source-inputs.json','coordinator/host-app-wake/source-manifest.json','coordinator/installation-principal/source-manifest.json','coordinator/installation-registry/source-manifest.json','coordinator/principal-possession/source-manifest.json','coordinator/rich-delivery/source-manifest.json','coordinator/rich-session/source-manifest.json','coordinator/source-manifest.json','coordinator/worker-do/source-manifest.json','qualification/watch-moment/source-manifest.json'].sort(),manifest41Previous={};
 need(Object.keys(manifest41).sort().join(',')==='manifest_changes,production_effect_authorized,public_activation_allowed,schema_version,scope'&&manifest41.schema_version===1&&manifest41.scope==='EXACT_API_4_1_ACTIVE_MANIFEST_PINS_NOT_ACTIVATION'&&manifest41.public_activation_allowed===false&&manifest41.production_effect_authorized===false&&JSON.stringify(Object.keys(manifest41.manifest_changes).sort())===JSON.stringify(manifest41Files));
 need(JSON.stringify(Object.keys(canonical.manifest_changes).sort())===JSON.stringify(manifest41Files));
 for(const [name,change] of Object.entries(manifest41.manifest_changes)){
  need(Object.keys(change).sort().join(',')==='after,before,replacements'&&Array.isArray(change.replacements)&&change.replacements.length>0);
  let current=canonicalPrevious(name,await historicalRead(join(repo,name),wrangler4164,'utf8'));need(sha(Buffer.from(current))===change.after);const seen=new Set();
  for(const item of change.replacements){const pin=delta41.workflow_changes[item.input]||delta41.version_source_changes[item.input];need(Object.keys(item).sort().join(',')==='after,before,input'&&pin&&!seen.has(item.input));seen.add(item.input);const before=JSON.stringify(item.input)+': '+JSON.stringify(pin.before),after=JSON.stringify(item.input)+': '+JSON.stringify(pin.after);need(item.before===before&&item.after===after&&current.split(after).length===2);current=current.replace(after,before);}
  need(sha(Buffer.from(current))===change.before);manifest41Previous[name]=current;
 }
 const sharedPath='docs/rendezvous/api-shared-governance-source-delta-v1.json';
 const sharedRaw=await readFile(join(repo,sharedPath));
 need(sha(sharedRaw)==='b9e44f138b5824cc29ca5fd99c3d822491486f2a720bb675303e65dc50a65376'&&plan.reference_hashes[sharedPath]===sha(sharedRaw)&&provenance.api_shared_governance_delta_sha256===sha(sharedRaw));
 const shared=JSON.parse(sharedRaw);
 need(shared.schema_version===1&&shared.scope==='EXACT_API_SHARED_GOVERNANCE_SOURCE_ONLY_NOT_ACTIVATION'&&shared.public_activation_allowed===false&&shared.production_effect_authorized===false);
 const sharedFiles=[".github/workflows/ci-cd.yml",".github/workflows/codeql.yml",".github/workflows/host-app-wake-receiving.yml",".github/workflows/host-app-wake-source.yml",".github/workflows/installation-principal-data.yml",".github/workflows/installation-registry-transactions.yml",".github/workflows/native-proof-data-journal.yml",".github/workflows/native-proof-transcript.yml",".github/workflows/principal-possession-data.yml",".github/workflows/push-coordinator-source.yml",".github/workflows/reusable-workflow-guard.yml",".github/workflows/rich-delivery-adapter.yml",".github/workflows/rich-session-data-profile.yml",".github/workflows/semgrep.yml",".github/workflows/surface-enrollment-source.yml",".github/workflows/watch-moment-alert-source.yml",".github/workflows/widget-first-key-source.yml",".github/workflows/worker-do-registry-source.yml"];
 need(JSON.stringify(Object.keys(shared.workflow_changes).sort())===JSON.stringify(sharedFiles));
 need(JSON.stringify(Object.keys(summary.workflow_changes).sort())===JSON.stringify(sharedFiles));
 const sharedOld='pcvantol/djconnect/.github/workflows/software-assurance-governance.yml@aabd5de46ae438478eb894707e5b1ea27aca8508';
 const sharedNew='djconnect-music-dj/djconnect-shared-workflows/.github/workflows/software-assurance-governance-aabd.yml@b4e6470be61fee895af0e13ca1a63f101f03d647';
 const sharedPrevious={};
 for(const name of sharedFiles){
  const current=delta41Previous[name],latest=summary.workflow_changes[name],change=shared.workflow_changes[name];
  const newest='2a1c6fd2841b08630aee01402850f56840b50f70',previous='b4e6470be61fee895af0e13ca1a63f101f03d647';
  need(Object.keys(latest).sort().join(',')==='after,before'&&current.split(newest).length===2&&sha(Buffer.from(current))===latest.after);
  const text=current.replace(newest,previous);need(sha(Buffer.from(text))===latest.before);
  need(Object.keys(change).sort().join(',')==='after,before'&&text.split(sharedNew).length===2&&sha(Buffer.from(text))===change.after);
  sharedPrevious[name]=text.replace(sharedNew,sharedOld);
  need(sha(Buffer.from(sharedPrevious[name]))===change.before);
 }
 const sharedManifests=["coordinator/host-app-wake-receiving/runtime/source-inputs.json","coordinator/host-app-wake/source-manifest.json","coordinator/installation-principal/source-manifest.json","coordinator/installation-registry/source-manifest.json","coordinator/principal-possession/source-manifest.json","coordinator/rich-delivery/source-manifest.json","coordinator/rich-session/source-manifest.json","coordinator/source-manifest.json","coordinator/worker-do/source-manifest.json","qualification/watch-moment/source-manifest.json"];
 need(JSON.stringify(Object.keys(shared.manifest_changes).sort())===JSON.stringify(sharedManifests));
 need(JSON.stringify(Object.keys(summary.manifest_changes).sort())===JSON.stringify(sharedManifests));
 for(const name of sharedManifests){
  let text=manifest41Previous[name];need(typeof text==='string');
  const latest=summary.manifest_changes[name],latestWorkflow=summary.workflow_changes[latest.workflow];
  need(Object.keys(latest).sort().join(',')==='after,before,workflow'&&latestWorkflow&&sha(Buffer.from(text))===latest.after&&text.split(latestWorkflow.after).length===2);
  text=text.replace(latestWorkflow.after,latestWorkflow.before);need(sha(Buffer.from(text))===latest.before);
  const change=shared.manifest_changes[name],workflow=shared.workflow_changes[change.workflow];need(latest.workflow===change.workflow);
  if(guardManifests.includes(name)){
   const update=guard.manifest_changes[name];
   need(Object.keys(update).sort().join(',')==='after,before'&&sha(Buffer.from(text))===update.after&&latest.before===update.after&&text.split(guard.guard.after).length===2);
   text=text.replace(guard.guard.after,guard.guard.before);
   need(sha(Buffer.from(text))===update.before&&update.before===change.after);
  }
  need(Object.keys(change).sort().join(',')==='after,before,workflow'&&workflow&&text.split(workflow.after).length===2&&sha(Buffer.from(text))===change.after);
  sharedPrevious[name]=text.replace(workflow.after,workflow.before);
  need(sha(Buffer.from(sharedPrevious[name]))===change.before);
 }
 need(JSON.stringify(Object.keys(shared.source_changes))===JSON.stringify(['.github/workflows/ci-cd.yml']));
 const sharedReferenceFiles=['.github/workflows/reusable-workflow-guard.yml',...sharedManifests.filter(name=>name!=='coordinator/source-manifest.json')].sort();
 need(JSON.stringify(Object.keys(shared.reference_changes).sort())===JSON.stringify(sharedReferenceFiles));
 for(const [name,change] of Object.entries({...shared.source_changes,...shared.reference_changes})){
  const entry=shared.workflow_changes[name]||shared.manifest_changes[name];
  need(entry&&change.before===entry.before&&change.after===entry.after&&Object.keys(change).sort().join(',')==='after,before');
 }

 const transitionFiles=[".github/workflows/ci-cd.yml",".github/workflows/host-app-wake-receiving.yml",".github/workflows/host-app-wake-source.yml",".github/workflows/installation-principal-data.yml",".github/workflows/installation-registry-transactions.yml",".github/workflows/native-proof-data-journal.yml",".github/workflows/native-proof-transcript.yml",".github/workflows/principal-possession-data.yml",".github/workflows/push-coordinator-source.yml",".github/workflows/reusable-workflow-guard.yml",".github/workflows/rich-delivery-adapter.yml",".github/workflows/rich-session-data-profile.yml",".github/workflows/surface-enrollment-source.yml",".github/workflows/watch-moment-alert-source.yml",".github/workflows/worker-do-registry-source.yml"];
 need(Object.keys(transition.workflow_changes).length===transitionFiles.length&&transitionFiles.every(name=>Object.hasOwn(transition.workflow_changes,name)));
 const oldGovernance='software-assurance-governance.yml@dd02d6470f061e6e755e6fb47ae5331c34f89875';
 const newGovernance='software-assurance-governance.yml@aabd5de46ae438478eb894707e5b1ea27aca8508';
 for(const name of transitionFiles){
  const text=sharedPrevious[name],change=transition.workflow_changes[name];
  need(text.split(newGovernance).length===2&&sha(Buffer.from(text))===change.after&&sha(Buffer.from(text.replace(newGovernance,oldGovernance)))===change.before);
 }
 need(Object.keys(transition.auxiliary_changes).length===1&&Object.hasOwn(transition.auxiliary_changes,'coordinator/source-manifest.json'));
 need(sha(Buffer.from(sharedPrevious['coordinator/source-manifest.json']))===transition.auxiliary_changes['coordinator/source-manifest.json'].after);
 for(const [name,pin] of Object.entries(root.source_hashes))if(!name.startsWith('node_modules/')){
  let expected=pin;
  if(Object.hasOwn(delta,name)){need(delta[name].before===expected);expected=delta[name].after;}
  if(Object.hasOwn(closed.changes,name)){need(closed.changes[name].before===expected);expected=closed.changes[name].after;}
  if(Object.hasOwn(retention.changes,name)){need(retention.changes[name].before===expected);expected=retention.changes[name].after;}
  if(Object.hasOwn(category.changes,name)){need(category.changes[name].before===expected);expected=category.changes[name].after;}
  if(Object.hasOwn(mount.changes,name)){need(mount.changes[name].before===expected);expected=mount.changes[name].after;}
  if(Object.hasOwn(dependency.source_changes,name)){need(dependency.source_changes[name].before===expected);expected=dependency.source_changes[name].after;}
  if(Object.hasOwn(watch.source_changes,name)){need(watch.source_changes[name].before===expected);expected=watch.source_changes[name].after;}
  if(Object.hasOwn(receipt.source_changes,name)){need(receipt.source_changes[name].before===expected);expected=receipt.source_changes[name].after;}
  if(Object.hasOwn(releaseRetention.changes,name)){need(releaseRetention.changes[name].before===expected);expected=releaseRetention.changes[name].after;}
  if(Object.hasOwn(bindings.changes,name)){need(bindings.changes[name].before===expected);expected=bindings.changes[name].after;}
  if(Object.hasOwn(toolchain.changes,name)){need(toolchain.changes[name].before===expected);expected=toolchain.changes[name].after;}
  if(Object.hasOwn(maintenance.changes,name)){need(maintenance.changes[name].before===expected);expected=maintenance.changes[name].after;}
  if(Object.hasOwn(stable.changes,name)){need(stable.changes[name].before===expected);expected=stable.changes[name].after;}
  if(Object.hasOwn(erasure.changes,name)){need(erasure.changes[name].before===expected);expected=erasure.changes[name].after;}
  if(Object.hasOwn(keyAddress.changes,name)){need(keyAddress.changes[name].before===expected);expected=keyAddress.changes[name].after;}
  if(Object.hasOwn(testFlight.changes,name)){need(testFlight.changes[name].before===expected);expected=testFlight.changes[name].after;}
  if(Object.hasOwn(publicTrial.source_changes,name)){need(publicTrial.source_changes[name].before===expected);expected=publicTrial.source_changes[name].after;}
  if(Object.hasOwn(alwaysOn.source_changes,name)){need(alwaysOn.source_changes[name].before===expected);expected=alwaysOn.source_changes[name].after;}
  if(Object.hasOwn(wrangler.changes,name)){need(wrangler.changes[name].before===expected);expected=wrangler.changes[name].after;}
  if(Object.hasOwn(governance.source_changes,name)){need(governance.source_changes[name].before===expected);expected=governance.source_changes[name].after;}
  if(Object.hasOwn(transition.source_changes,name)){need(transition.source_changes[name].before===expected);expected=transition.source_changes[name].after;}
  if(Object.hasOwn(shared.source_changes,name)){need(shared.source_changes[name].before===expected);expected=shared.source_changes[name].after;}
  if(Object.hasOwn(summary.workflow_changes,name)){need(summary.workflow_changes[name].before===expected);expected=summary.workflow_changes[name].after;}
  const final41=delta41.workflow_changes[name]||delta41.version_source_changes[name];if(final41){need(final41.before===expected);expected=final41.after;}
  if(canonical.workflow_changes[name]){need(canonical.workflow_changes[name].before===expected);expected=canonical.workflow_changes[name].after;}
  if(native.changes[name]){need(native.changes[name].before===expected);expected=native.changes[name].after;}
  need(plan.source_hashes[name]===expected);
 }
 const previousSources={...plan.source_hashes};
 for(const[name,c]of Object.entries(native.changes)){need(previousSources[name]===c.after);previousSources[name]=c.before;}
 for(const[name,pin]of Object.entries(native.additions)){need(previousSources[name]===pin);delete previousSources[name];}
 need(mapHash(previousSources)===native.baseline_source_map_sha256&&mapHash(plan.source_hashes)===native.effective_source_map_sha256&&
  provenance.installation_native_widget_source_delta_sha256===nativeDeltaPin&&provenance.installation_native_widget_source_map_sha256===native.effective_source_map_sha256&&
  publishedPlan.reference_hashes[nativeDeltaPath]===nativeDeltaPin);
 for(const[name,pin]of Object.entries(native.reference_additions))need(plan.reference_hashes[name]===pin);
 need(mapHash(plan.source_hashes)===counter.baseline_source_map_sha256&&counter.baseline_source_map_sha256===native.effective_source_map_sha256&&
  mapHash(counterPublishedSources)===counter.effective_source_map_sha256&&provenance.native_widget_counter_integrity_delta_sha256===counterDeltaPin&&
  provenance.native_widget_counter_integrity_source_map_sha256===counter.effective_source_map_sha256&&publishedPlan.reference_hashes[counterDeltaPath]===counterDeltaPin);
 need(mapHash(counterPublishedSources)===ack.baseline_source_map_sha256&&ack.baseline_source_map_sha256===counter.effective_source_map_sha256&&
  mapHash(ackPublishedSources)===ack.effective_source_map_sha256&&provenance.native_ack_key_bounds_delta_sha256===ackDeltaPin&&
  provenance.native_ack_key_bounds_source_map_sha256===ack.effective_source_map_sha256&&publishedPlan.reference_hashes[ackDeltaPath]===ackDeltaPin);
 need(mapHash(ackPublishedSources)===unique.baseline_source_map_sha256&&unique.baseline_source_map_sha256===ack.effective_source_map_sha256&&
  mapHash(uniquePublishedSources)===unique.effective_source_map_sha256&&provenance.native_apple_identity_uniqueness_delta_sha256===uniqueDeltaPin&&
  provenance.native_apple_identity_uniqueness_source_map_sha256===unique.effective_source_map_sha256&&publishedPlan.reference_hashes[uniqueDeltaPath]===uniqueDeltaPin);
 need(mapHash(uniquePublishedSources)===policy40533.baseline_source_map_sha256&&policy40533.baseline_source_map_sha256===unique.effective_source_map_sha256&&
  mapHash(wrangler4164PreviousSources)===policy40533.effective_source_map_sha256&&provenance.native_ios40533_policy_delta_sha256===policy40533DeltaPin&&
  provenance.native_ios40533_policy_source_map_sha256===policy40533.effective_source_map_sha256&&publishedPlan.reference_hashes[policy40533DeltaPath]===policy40533DeltaPin);
 const pins={...root.source_hashes,...publishedPlan.source_hashes,...publishedPlan.reference_hashes};
 const installed=Object.keys(root.source_hashes).filter(p=>p.startsWith('node_modules/'));need(installed.length===50);
 for(const [name,change] of Object.entries(dependency.installed_changes)){need(name==='node_modules/pkijs/build/index.js'&&pins[name]===change.before);pins[name]=change.after;}
 for(const [name,change] of Object.entries(dependencyProof.installed_changes)){
  need(name==='node_modules/asn1js/build/index.js'&&pins[name]===change.before);
  pins[name]=change.after;
 }
 const changedCbor=Object.entries(currentDependency.installed_changes);
 need(changedCbor.length===8 && Object.keys(currentDependency.installed_inputs_sha256).length===installed.length);
 for(const [name,change] of changedCbor){
  need(name.startsWith('node_modules/cbor/lib/') && pins[name]===change.before &&
       currentDependency.installed_inputs_sha256[name]===change.after && change.before!==change.after);
  pins[name]=change.after;
 }
 for(const name of installed)need(pins[name]===currentDependency.installed_inputs_sha256[name]);
 await checkSourcePins(pins,repo);
 for(const p of toolFiles)pins[p]=sha(await readFile(join(repo,p)));
 const head=gitRead(['rev-parse','HEAD']);need(head.status===0&&/^[0-9a-f]{40}\n$/.test(head.stdout));
 return {head:head.stdout.trim(),pins};
}
export async function startLocalRuntime(){
 return startRuntime(false);
}
export async function startLocal40381Runtime(){
 return startRuntime(true);
}
async function startRuntime(private40381){
 const snapshot=await sourceSnapshot(),scratch=await mkdtemp(join(tmpdir(),'djc-native-local-'));await chmod(scratch,0o700);
 let runtime;
 try{
  const inputs=JSON.parse(await readFile(join(repo,'rendezvous-build-inputs.json')));
  const stage=private40381?await stage40381(snapshot,repo,scratch):undefined;
  const source=stage?.root??repo;
  const bridge=randomBytes(32).toString('base64url');
  const driver=`import {createProductRendezvousHandler} from ${JSON.stringify(join(source,'src/rendezvous/composition.ts'))};
export {RequestAdmission,AllocationBudget,AllocationIndex,EnrollmentCoordinator,BudgetedTransactionCoordinator} from ${JSON.stringify(join(source,'src/index.ts'))};
export default {async fetch(request,env){
 if(request.headers.get('X-Local-Bridge')!==env.LOCAL_BRIDGE)return new Response(null,{status:503});
 const path=new URL(request.url).pathname;
 if(!${JSON.stringify(ROUTES)}.includes(path)||request.method!=='POST')return new Response(null,{status:400});
 const headers=new Headers({'Content-Type':'application/json','CF-Connecting-IP':'192.0.2.20'});
 if(['/create','/poll','/consume','/cancel'].includes(path))headers.set('Origin','https://vibecast.tv');
 const incoming=new Request('https://api.djconnect.dev/v1/rendezvous'+path,{method:'POST',headers,body:request.body,cf:{colo:'AMS'}});
 return createProductRendezvousHandler(env)(incoming);
}};`;
  await writeFile(join(scratch,'driver.ts'),driver,{mode:0o600});
  const aliases=Object.fromEntries(Object.entries(inputs.aliases).map(([k,v])=>[k,resolve(source,v)]));
  if(stage)Object.assign(aliases,{cbor:join(repo,'node_modules/cbor/lib/cbor.js'),asn1js:createRequire(import.meta.url).resolve('asn1js'),pkijs:createRequire(import.meta.url).resolve('pkijs')});
  const config={name:'djc-private-native-local',main:join(scratch,'driver.ts'),compatibility_date:'2026-06-20',compatibility_flags:['nodejs_compat'],workers_dev:false,send_metrics:false,alias:aliases};
  await writeFile(join(scratch,'wrangler.json'),JSON.stringify(config),{mode:0o600});
  const built=spawnSync(process.execPath,[join(repo,'node_modules/wrangler/bin/wrangler.js'),'deploy','--dry-run','--config',join(scratch,'wrangler.json'),'--outdir',join(scratch,'build'),'--metafile',join(scratch,'meta.json')],{cwd:repo,encoding:'utf8',timeout:120000,env:{...process.env,WRANGLER_SEND_METRICS:'false'}});
  need(built.status===0); // Build output is deliberately never logged (paths/contents may be private).
  const bundle=await readFile(join(scratch,'build/driver.js'),'utf8');
  need(!bundle.includes('SoftwareEnrollment')&&!bundle.includes('SOFTWARE_STUB_COMPOSITION'));
  const metadata=JSON.parse(await readFile(join(scratch,'meta.json')));
  const entry=Object.values(metadata.outputs).find(o=>o.entryPoint);need(entry&&entry.exports.length===6&&entry.exports.includes('default'));
  if(stage){await stage.verify();check40381Graph(metadata,stage,snapshot,repo,scratch);}
  for(const p of Object.keys(metadata.inputs)){
   need(!/(?:-harness|\.check\.|fixtures|pre-qr-replacement-reference)/i.test(p));
   if(p.startsWith('node-built-in-modules:'))continue;
   const absolute=resolve(scratch,p);
   need(absolute===join(scratch,'driver.ts')||Object.hasOwn(snapshot.pins,absolute.slice(repo.length+1))&&absolute.startsWith(repo+'/')||stage&&absolute.startsWith(stage.root+'/')&&Object.hasOwn(stage.pins,absolute.slice(stage.root.length+1)));
  }
  const require=createRequire(import.meta.resolve('wrangler'));
  const {Miniflare,Log,LogLevel,convertV4MiniflareOptions}=require('miniflare');
  const until=Date.now()+900000;
  const bindings={LOCAL_BRIDGE:bridge,RENDEZVOUS_EDGE_POLICY:'djc-direct-edge-identity/1-candidate',RENDEZVOUS_IP_HASH_KEY:randomBytes(32).toString('base64'),RECEIPT_ACTIVE_KEY:randomBytes(32).toString('base64'),COMPOSED_POLICY_ENABLED:'djc-http-composition-qualification/1',REQUEST_POLICY_ENABLED:'djc-request-admission-qualification/2',ALLOCATION_POLICY_ENABLED:'djc-allocation-qualification/1',INDEX_POLICY_ENABLED:'djc-index-qualification/1',ASSERTION_POLICY_ENABLED:'ios-dev-qualification/1',ASSERTION_POLICY_EXPIRES_AT:String(until),ENROLLMENT_POLICY_REVISION:stage?'private-40381-registration-recover/1':'local-native-file-experiment/1'};
  const egress={allowed:0,denied:0};
  const outbound=async request=>{egress[allowedStatusRequest(request)?'allowed':'denied']++;return statusOnlyOutbound(request);};
  runtime=new Miniflare({...convertV4MiniflareOptions({host:'127.0.0.1',inspectorHost:'127.0.0.1',durableObjectsPersist:false,unsafeInspectDurableObjects:true,log:new Log(LogLevel.NONE),workers:[{name:'local-native',compatibilityDate:'2026-06-20',compatibilityFlags:['nodejs_compat'],modulesRoot:join(scratch,'build'),modules:[{type:'ESModule',path:join(scratch,'build/driver.mjs'),contents:bundle}],bindings,durableObjects:Object.fromEntries(Object.entries(inputs.local_test_bindings).map(([k,className])=>[k,{className,useSQLite:true}])),outboundService:outbound},
   // Separate QA-only positive interception control; no DOs, secrets or arbitrary URL.
   {name:'guard-control',modulesRoot:scratch,modules:[{type:'ESModule',path:join(scratch,'guard.mjs'),contents:"export default {fetch(){return fetch('https://egress-denied.example.invalid/qualification');}}"}],outboundService:outbound}]}),enableDevRegistry:false});
  const url=await runtime.ready;need(url.hostname==='127.0.0.1');
  let inspectorDisabled=false;try{await runtime.getInspectorURL();}catch{inspectorDisabled=true;}need(inspectorDisabled);
  const control=await runtime.getWorker('guard-control');need((await control.fetch('https://local.invalid/')).status===503&&egress.denied===1&&egress.allowed===0);
  egress.denied=0;
  const worker=await runtime.getWorker('local-native');
  need((await worker.fetch('https://local.invalid/attestation/challenge',{method:'POST',body:'{}'})).status===503);
  need((await fetch(new URL('/attestation/challenge',url),{method:'POST',body:'{}',redirect:'manual'})).status===503);
  const send=(route,body)=>worker.fetch('https://local.invalid'+route,{method:'POST',headers:{'X-Local-Bridge':bridge},body});
  const request=stage?registrationRecoverController(send):send;
  return {
   snapshot,bundle_sha256:sha(bundle),
   ...(stage?{private_profile:{...stage.receipt,metafile_sha256:sha(JSON.stringify(metadata))}}:{}),
   egressObservation(){return {...egress};},
   async verifySources(){need(JSON.stringify(await sourceSnapshot())===JSON.stringify(snapshot));if(stage)await stage.verify();need(Date.now()<until);},
   async request(route,body){need(ROUTES.includes(route)&&body instanceof Uint8Array);if(stage){need(Date.now()<until);await stage.verify();}return request(route,body);},
   // Host-only observations, never RPC or wire parameters. Used by negative CI tests.
   async enrollmentObservation(keyId){
    const address=sha(JSON.stringify(['development','ios-dev-qualification/1',keyId]));
    const storage=await runtime.unsafeGetDurableObjectStorage('local-native','EnrollmentCoordinator',{name:'djc-rendezvous-key/1/'+address});
    return {keys:await storage.exec('SELECT COUNT(*) AS n FROM key_state'),operations:await storage.exec('SELECT expires_at,value FROM enrollment_operation')};
   },
   async stop(){await runtime.dispose();await rm(scratch,{recursive:true,force:true});},
  };
 }catch(error){if(runtime)await runtime.dispose();await rm(scratch,{recursive:true,force:true});throw error;}
}
