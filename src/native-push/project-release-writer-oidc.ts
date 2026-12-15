import {base64Url, sha256Hex} from "../crypto";
import {parseStrictJson} from "../surface-push/wire";

const issuer = "https://token.actions.githubusercontent.com";
const endpoint = issuer + "/.well-known/jwks";
const repository = "djconnect-music-dj/djconnect-api";
const environment = "host-wake-distribution-catalog-production";
const branch = "refs/heads/main";
const workflow = repository + "/.github/workflows/ingest-project-release.yml@" + branch;
const id = /^[1-9][0-9]{0,19}$/;
const sha = /^[a-f0-9]{40}$/;
const encoded = /^[A-Za-z0-9_-]+$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", {fatal:true,ignoreBOM:true});

function segment(value: string) {
 if (!encoded.test(value)) throw new TypeError("invalid workflow token");
 const decoded = Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), ch => ch.charCodeAt(0));
 if (base64Url(decoded.buffer) !== value) throw new TypeError("noncanonical workflow token");
 return decoded;
}

function object(value: unknown): Record<string, unknown> {
 if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError("invalid workflow claims");
 return value as Record<string, unknown>;
}

export async function projectCatalogAudience(body: string) {
 // Restrict each job token to the exact operation, including the complete batch.
 return "urn:djconnect:project-release-catalog:v1:" + await sha256Hex(body);
}

export async function catalogWriterKey(kid: string, signal: AbortSignal, fetcher: typeof fetch = fetch) {
 const response = await fetcher(endpoint, {
  redirect:"manual",cache:"no-store",headers:{accept:"application/json"},signal,
 });
 if (response.status !== 200 || response.redirected || (response.url && response.url !== endpoint)) {
  void response.body?.cancel().catch(() => undefined);
  return null;
 }
 const reader = response.body?.getReader();
 if (!reader) return null;
 const buffer = new Uint8Array(64 * 1024);
 let length = 0;
 try {
  for (;;) {
   signal.throwIfAborted();
   const part = await reader.read();
   if (part.done) break;
   if (part.value.length > buffer.length - length) return null;
   buffer.set(part.value,length);
   length += part.value.length;
  }
 } finally {
  void reader.cancel().catch(() => undefined);
 }
 const {keys} = object(parseStrictJson(decoder.decode(buffer.subarray(0,length))));
 if (!Array.isArray(keys) || keys.length > 32) return null;
 const matches = keys.map(object).filter(key => key.kid === kid);
 if (matches.length !== 1) return null;
 const {kty, alg, use, n, e} = matches[0];
 if (kty !== "RSA" || alg !== "RS256" || use !== "sig" ||
     typeof n !== "string" || n.length < 342 || n.length > 683 || !encoded.test(n) ||
     typeof e !== "string" || e.length > 8 || !encoded.test(e)) return null;
 const key = await crypto.subtle.importKey("jwk",{kty,alg,n,e},
  {name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
 signal.throwIfAborted();
 return (key.algorithm as {modulusLength: number}).modulusLength >= 2048 ? key : null;
}

export async function verifyProjectCatalogWriter(
 token: string, body: string, signal: AbortSignal,
 resolveKey = catalogWriterKey, now = Date.now,
): Promise<{current: () => boolean} | null> {
 try {
  if (token.length > 8192 || signal.aborted) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerPart,payloadPart,signature] = parts;
  const header = object(parseStrictJson(decoder.decode(segment(headerPart))));
  if (header.alg !== "RS256" || header.crit !== undefined ||
      typeof header.kid !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(header.kid)) return null;
  const claims = object(parseStrictJson(decoder.decode(segment(payloadPart))));
  const {iat,nbf,exp} = claims;
  if (claims.iss !== issuer || claims.aud !== await projectCatalogAudience(body) ||
      (claims.sub !== "repo:" + repository + ":environment:" + environment &&
       claims.sub !== "repo:djconnect-music-dj@354616622/djconnect-api@1275206655:environment:" + environment) ||
      claims.repository !== repository || claims.repository_id !== "1275206655" ||
      claims.repository_owner_id !== "354616622" || claims.environment !== environment ||
      claims.workflow_ref !== workflow || claims.ref !== branch || claims.ref_type !== "branch" ||
      (claims.ref_protected !== true && claims.ref_protected !== "true") ||
      claims.runner_environment !== "github-hosted" ||
      (claims.event_name !== "schedule" && claims.event_name !== "workflow_dispatch") ||
      typeof claims.workflow_sha !== "string" || !sha.test(claims.workflow_sha) || claims.sha !== claims.workflow_sha ||
      typeof claims.run_id !== "string" || !id.test(claims.run_id) ||
      typeof iat !== "number" || typeof nbf !== "number" || typeof exp !== "number" ||
      !Number.isSafeInteger(iat) || !Number.isSafeInteger(nbf) || !Number.isSafeInteger(exp) ||
      iat >= exp || nbf >= exp || exp - iat > 600) return null;
  const current = () => {
   const seconds = Math.floor(now()/1000);
   return !signal.aborted && iat <= seconds && nbf <= seconds && seconds < exp;
  };
  if (!current()) return null;
  const key = await resolveKey(header.kid,AbortSignal.any([signal,AbortSignal.timeout(3000)]));
  if (!key || key.type !== "public" ||
      !await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,segment(signature),encoder.encode(headerPart+"."+payloadPart)) ||
      !current()) return null;
  return {current};
 } catch {
  return null;
 }
}
