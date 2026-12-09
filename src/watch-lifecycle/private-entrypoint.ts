import { WorkerEntrypoint } from "cloudflare:workers";
import type { WatchMachineContext } from "./access-ingress";
import { watchDispatchScopeBinding, watchRestoreActorName, type WatchDispatchScope } from "./dispatch-identity";
import { decodeLifecycleClaims } from "./proof";
import { decodeEvent } from "../watch-moment/wire";

interface PreferenceActorBinding {
	preference(context: WatchMachineContext, scope: WatchDispatchScope,
		body: Uint8Array<ArrayBuffer>, proof: Uint8Array<ArrayBuffer>): Promise<Response>;
}

interface WatchPrivateBindings {
	WATCH_LIFECYCLE_AUDIENCE?: string;
	WATCH_PAIRING_AUTHORITY?: {
		/** The receiver is a lookup hint; the authority must independently admit the current pairing. */
		resolvePreferenceScope(context: WatchMachineContext, receiver: string): Promise<WatchDispatchScope | null>;
	};
	WATCH_PREFERENCE_ACTOR?: Pick<DurableObjectNamespace, "idFromName"> & {
		get(id: DurableObjectId): PreferenceActorBinding;
	};
}

const headers = { "cache-control": "no-store", "x-content-type-options": "nosniff" };
const unavailable = () => Response.json({ error: "watch_preference_unavailable" }, { status: 403, headers });

/** Named RPC entrypoint only. Authority bindings must be supplied by an admitted deployment. */
export class WatchPrivatePreference extends WorkerEntrypoint<WatchPrivateBindings> {
	async preference(input: WatchMachineContext, bytes: Uint8Array, signature: Uint8Array): Promise<Response> {
		const { WATCH_LIFECYCLE_AUDIENCE: audience, WATCH_PAIRING_AUTHORITY: pairing, WATCH_PREFERENCE_ACTOR: actors } = this.env;
		if (!audience || !pairing || !actors || !(bytes instanceof Uint8Array) || bytes.length > 2048 ||
			!(signature instanceof Uint8Array) || signature.length !== 64) return unavailable();
		let writeForwarded = false;
		try {
			const context = Object.freeze({
				installation: input.installation,
				credentialId: input.credentialId,
				credentialGeneration: input.credentialGeneration,
				action: input.action,
				expiresAt: input.expiresAt,
				submitBeforeMs: input.submitBeforeMs,
			});
			const current = () => Number.isSafeInteger(context.submitBeforeMs) && Date.now() < context.submitBeforeMs &&
				Number.isSafeInteger(context.expiresAt) && Math.floor(Date.now() / 1000) < context.expiresAt;
			if (!current() || !context.credentialId || !Number.isSafeInteger(context.credentialGeneration) ||
				context.credentialGeneration < 1 ||
				(context.action !== "preference-read" && context.action !== "preference-write")) return unavailable();

			const body = new Uint8Array(bytes);
			const proof = new Uint8Array(signature);
			const claims = decodeLifecycleClaims(body, audience, Math.floor(Date.now() / 1000));
			if (claims.installation !== context.installation || claims.action !== context.action) return unavailable();
			const resolved = await pairing.resolvePreferenceScope(context, claims.receiver);
			if (!resolved) return unavailable();
			const scope = Object.freeze({
				installation: resolved.installation,
				receiver: resolved.receiver,
				incarnation: resolved.incarnation,
				epoch: resolved.epoch,
				key_fingerprint: resolved.key_fingerprint,
			});
			const expected = watchDispatchScopeBinding(claims);
			if (expected === null || expected !== watchDispatchScopeBinding(scope)) return unavailable();
			const name = await watchRestoreActorName(scope);
			if (!name || !current() || claims.expiry <= Math.floor(Date.now() / 1000)) return unavailable();
			const actor = actors.get(actors.idFromName(name));
			writeForwarded = context.action === "preference-write";
			const response = await actor.preference(context, scope, body, proof);
			if (!current() || claims.expiry <= Math.floor(Date.now() / 1000)) throw new Error("Watch private admission expired");
			return response;
		} catch {
			return writeForwarded
				? Response.json({ error: "watch_preference_outcome_unknown" }, { status: 503, headers })
				: unavailable();
		}
	}
}

export default { fetch: () => new Response(null, { status: 404 }) };

// A sibling named source-only service binding, not a direct HTTP mount.
// This context must come from an independently checked short-lived Core machine
// ingress. It is not preference auth, an install bearer, or a device claim.
interface WatchMomentMachineContext {
 installation:string;
 credentialId:string;
 credentialGeneration:number;
 expiresAt:number;
 submitBeforeMs:number;
}
interface WatchMomentActorBinding {
 moment(context:WatchMomentMachineContext,scope:WatchDispatchScope,action:"challenge"|"dispatch",data:unknown):Promise<Response>;
}
interface WatchMomentPrivateBindings {
 WATCH_MOMENTS_PAIRING_AUTHORITY?: {
  // The parsed device is merely a lookup hint; returns an independently admitted current receiver.
  resolveMomentScope(context:WatchMomentMachineContext,device:string):Promise<WatchDispatchScope|null>;
 };
 WATCH_MOMENTS_ACTOR?: Pick<DurableObjectNamespace,"idFromName">&{get(id:DurableObjectId):WatchMomentActorBinding};
}

/** No positive scope if either private owner binding is absent. The stable
 * recipient actor still independently revalidates the protected grant, Core
 * signature, current preference and APNs recipient immediately before effect. */
export class WatchPrivateMoments extends WorkerEntrypoint<WatchMomentPrivateBindings> {
 async moment(input:WatchMomentMachineContext,action:"challenge"|"dispatch",data:unknown):Promise<Response> {
  const authority=this.env.WATCH_MOMENTS_PAIRING_AUTHORITY,actors=this.env.WATCH_MOMENTS_ACTOR;
  const denied=()=>Response.json({error:"watch_moment_owner_unavailable"},{status:403,headers});
  if(!authority||!actors||(action!=="challenge"&&action!=="dispatch")||!input||typeof input!=="object")return denied();
  try {
   const context=Object.freeze({installation:input.installation,credentialId:input.credentialId,
    credentialGeneration:input.credentialGeneration,expiresAt:input.expiresAt,submitBeforeMs:input.submitBeforeMs});
   const current=()=>Number.isSafeInteger(context.submitBeforeMs)&&Date.now()<context.submitBeforeMs&&
    Number.isSafeInteger(context.expiresAt)&&Math.floor(Date.now()/1000)<context.expiresAt&&
    typeof context.credentialId==="string"&&context.credentialId.length>0&&Number.isSafeInteger(context.credentialGeneration)&&context.credentialGeneration>0;
   if(!current())return denied();
   const event=decodeEvent(action==="dispatch"?(data as {event?:unknown}|null)?.event:data);
   if(event.ha_install_id!==context.installation||!/^djconnect-watchos-[A-Za-z0-9]{12}$/.test(event.device_id))return denied();
   const resolved=await authority.resolveMomentScope(context,event.device_id);
   if(!resolved||resolved.installation!==context.installation||!current())return denied();
   const scope=Object.freeze({installation:resolved.installation,receiver:resolved.receiver,incarnation:resolved.incarnation,
    epoch:resolved.epoch,key_fingerprint:resolved.key_fingerprint});
   const name=await watchRestoreActorName(scope);
   if(!name||!current())return denied();
   const response=await actors.get(actors.idFromName(name)).moment(context,scope,action,data);
   return current()?response:Response.json({error:"watch_moment_outcome_unknown"},{status:503,headers});
  } catch {return denied();}
 }
}
